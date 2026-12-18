"""Temporary public exposure for the isolated enhanced Xray stack.

The enhanced inbounds are loopback-only.  Phone testing needs a public TLS
entrypoint, and the three no-registration tunnel providers used here all
terminate TLS at their edge and carry HTTP/WebSocket (or HTTP/2 for gRPC)
traffic:

* ``srv.us``       -- SSH reverse tunnel; one connection can expose two ports.
* ``cloudflared``  -- quick ``*.trycloudflare.com`` tunnels (no account).
* ``tunnl.gg``     -- SSH reverse tunnels to ``proxy.tunnl.gg`` (random URL).

A private nginx reverse proxy on loopback multiplexes all enhanced nodes by
path/service behind three loopback ports:

* ``127.0.0.1:11500`` -- HTTP/1.1 proxy for WS-TLS, HTTPUpgrade-TLS and
  XHTTP-TLS (XHTTP uses a prefix location because it appends session/sequence
  path segments).
* ``127.0.0.1:11501`` -- cleartext HTTP/2 (h2c) proxy for gRPC-TLS.
* ``127.0.0.1:11502`` -- TLS HTTP/2 proxy for cloudflared gRPC quick origin.

The capability matrix is explicit: srv.us carries WS/HTTPUpgrade/XHTTP and
gRPC; cloudflared quick tunnels carry WS/HTTPUpgrade only (its edge rejects
``application/grpc`` with HTTP 403 and buffers XHTTP streaming); tunnl.gg
carries XHTTP only (its edge redirects browser-like WebSocket/HTTPUpgrade
clients to a warning page and forwards HTTP/1.1 only).  Unsupported channels
are neither spawned nor advertised and every omission carries a documented
reason in metadata.  The proxy only talks to the loopback enhanced Xray
inbounds.  Raw TLS/REALITY cannot traverse these TLS-terminating HTTP tunnels
and QUIC cannot traverse SSH/HTTP tunnels.  All state lives under
``<enhanced_root>/public/`` (mode 700) and all top-level files are mode 600.
Nothing here touches the legacy stack.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

from . import process
from .state import file_lock, read_dict

ENHANCED_PUBLIC_LINKS_NAME = "ENHANCED-PUBLIC-LINKS.txt"
PUBLIC_DIR_NAME = "public"

PROVIDERS = ("srvus", "cloudflared", "tunnlgg")
# Logical tunnel channels.  A provider only uses the channels required by the
# variants it can actually carry; unsupported channels are never spawned or
# advertised.
PROVIDER_CHANNELS = ("http", "grpc")
PUBLIC_VARIANTS = ("ws-tls", "grpc-tls", "httpupgrade-tls", "xhttp-tls")
VARIANT_CHANNELS = {
    "ws-tls": "http",
    "grpc-tls": "grpc",
    "httpupgrade-tls": "http",
    "xhttp-tls": "http",
}
PROVIDER_VARIANTS = {
    "srvus": ("ws-tls", "grpc-tls", "httpupgrade-tls", "xhttp-tls"),
    "cloudflared": ("ws-tls", "httpupgrade-tls"),
    "tunnlgg": ("xhttp-tls",),
}

PROXY_HTTP1_PORT = 11500
PROXY_H2C_PORT = 11501
PROXY_TLS_H2_PORT = 11502
PROXY_PORTS = {
    "http1": PROXY_HTTP1_PORT,
    "h2c": PROXY_H2C_PORT,
    "tls_h2": PROXY_TLS_H2_PORT,
}
CLOUDFLARED_METRICS_PORTS = {"http": 20251, "grpc": 20252}

SRVUS_HOST = "srv.us"
TUNNL_HOST = "proxy.tunnl.gg"

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_SRVUS_HOST_RE = re.compile(r"(?m)^\s*([12]):\s*https://([a-z0-9]+\.srv\.us)\b")
_TRYCF_HOST_RE = re.compile(r"https://([a-z0-9-]+\.trycloudflare\.com)\b")
_TUNNL_HOST_RE = re.compile(r"https://([a-z0-9-]+\.tunnl\.gg)\b")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{48,}")

PUBLIC_VARIANT_OMISSION_REASONS = {
    "reality": (
        "REALITY requires raw TLS passthrough; srv.us/cloudflared/tunnl.gg "
        "terminate TLS for HTTP/WebSocket ingress"
    ),
    "vision-tls": (
        "raw TLS/TCP requires TCP passthrough; these HTTP tunnel providers "
        "terminate TLS at their edge"
    ),
    "quic": "QUIC/UDP cannot traverse HTTP/SSH reverse tunnels",
}

PUBLIC_PROVIDER_OMISSION_REASONS = {
    ("cloudflared", "grpc-tls"): (
        "cloudflared quick tunnel edge rejects application/grpc requests with "
        "HTTP 403"
    ),
    ("cloudflared", "xhttp-tls"): (
        "cloudflared quick tunnel buffers XHTTP streaming GET responses; live "
        "XHTTP clients time out in auto, packet-up, stream-up and stream-one modes"
    ),
    ("tunnlgg", "ws-tls"): (
        "tunnl.gg edge forces a browser User-Agent warning page; standard VLESS "
        "WebSocket links cannot carry the required tunnl-skip-browser-warning header"
    ),
    ("tunnlgg", "httpupgrade-tls"): (
        "tunnl.gg edge forces a browser User-Agent warning page; standard VLESS "
        "HTTPUpgrade links cannot carry the required tunnl-skip-browser-warning header"
    ),
    ("tunnlgg", "grpc-tls"): (
        "tunnl.gg edge forwards only HTTP/1.1 and cannot carry HTTP/2 gRPC"
    ),
}


def variant_supported(provider: str, variant: str) -> bool:
    return variant in PROVIDER_VARIANTS.get(provider, ())


def variant_channel(variant: str) -> str:
    return VARIANT_CHANNELS.get(variant, "http")


def required_channels(provider: str, variants: list[str]) -> list[str]:
    supported = PROVIDER_VARIANTS.get(provider, ())
    needed = {
        variant_channel(variant)
        for variant in variants
        if variant in supported
    }
    return [channel for channel in PROVIDER_CHANNELS if channel in needed]


def public_paths(root: Path | str) -> dict[str, Path]:
    root = Path(root)
    pub = root / PUBLIC_DIR_NAME
    return {
        "root": pub,
        "nginx_conf": pub / "nginx.conf",
        "nginx_pid": pub / "nginx.pid",
        "nginx_out": pub / "nginx.out",
        "nginx_access_log": pub / "nginx-access.log",
        "nginx_error_log": pub / "nginx-error.log",
        "proxy_cert": pub / "proxy_cert.pem",
        "proxy_key": pub / "proxy_key.pem",
        "state": pub / "state.json",
        "lock": pub / ".public.lock",
        "tmp": pub / "tmp",
        "srvus_key": pub / "srvus_ed25519",
        "srvus_known": pub / "srvus_known_hosts",
        "srvus_log": pub / "srvus.log",
        "cloudflared_http_log": pub / "cloudflared_http.log",
        "cloudflared_grpc_log": pub / "cloudflared_grpc.log",
        "tunnl_http_key": pub / "tunnl_http_ed25519",
        "tunnl_http_known": pub / "tunnl_http_known_hosts",
        "tunnl_http_log": pub / "tunnl_http.log",
        "tunnl_grpc_key": pub / "tunnl_grpc_ed25519",
        "tunnl_grpc_known": pub / "tunnl_grpc_known_hosts",
        "tunnl_grpc_log": pub / "tunnl_grpc.log",
        "subscription_root": pub / "subscription",
        "subscription_www": pub / "subscription" / "www",
        "subscription_views": pub / "subscription" / "www" / "sub",
        "subscription_tokens": pub / "subscription" / "tokens.json",
        "subscription_lock": pub / "subscription" / ".lock",
    }


def public_link_path(workspace: Path | str) -> Path:
    return Path(workspace) / ENHANCED_PUBLIC_LINKS_NAME


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _mode(path: Path) -> int | None:
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


def _atomic_private_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _write_private_if_changed(path: Path, content: str, mode: int = 0o600) -> bool:
    """Write private text; return True only when existing content changed."""
    existed = path.exists()
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    if existing != content:
        _atomic_private_write(path, content.encode("utf-8"), mode=mode)
        return True
    if _mode(path) != mode:
        os.chmod(path, mode)
    return not existed


def _write_state_if_changed(path: Path, state: dict) -> None:
    desired = json.dumps(state, indent=2, sort_keys=True) + "\n"
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    if existing != desired or _mode(path) != 0o600:
        _atomic_private_write(path, desired.encode("utf-8"), mode=0o600)


def _truncate_private(path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    return fd


def _precreate_private(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _sanitize(text: object, limit: int = 240) -> str:
    raw = _ANSI_RE.sub("", str(text or ""))
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    value = lines[-1] if lines else "unknown error"
    value = _LONG_TOKEN_RE.sub("<redacted>", value)
    return value[:limit]


def _log_reason(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    clean = _ANSI_RE.sub("", text).strip()
    if not clean:
        return ""
    lines = [line.strip() for line in clean.splitlines() if line.strip()]
    return _sanitize(lines[-1] if lines else "")


def _clean_env() -> dict[str, str]:
    return {
        key: value for key, value in os.environ.items()
        if key.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    }


def _tcp_port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    return (
        isinstance(pid, int)
        and not isinstance(pid, bool)
        and pid > 0
        and process.pid_alive(pid)
    )


def _cmdline(pid: int) -> bytes:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return b""


def _nginx_alive(pid: int, conf_path: Path) -> bool:
    if not _pid_alive(pid):
        return False
    raw = _cmdline(pid)
    return b"nginx" in raw and str(conf_path).encode() in raw


def _provider_marker(provider: str, paths: dict[str, Path], channel: str) -> bytes:
    if provider == "srvus":
        return str(paths["srvus_key"]).encode()
    if provider == "cloudflared":
        return f"127.0.0.1:{CLOUDFLARED_METRICS_PORTS[channel]}".encode()
    if provider == "tunnlgg":
        key = paths["tunnl_http_key" if channel == "http" else "tunnl_grpc_key"]
        return str(key).encode()
    return b""


def _provider_alive(provider: str, pid: int, paths: dict[str, Path], channel: str) -> bool:
    if not _pid_alive(pid):
        return False
    raw = _cmdline(pid)
    if provider == "cloudflared":
        return b"cloudflared" in raw and _provider_marker(provider, paths, channel) in raw
    if provider == "srvus":
        return b"ssh" in raw and _provider_marker(provider, paths, channel) in raw
    if provider == "tunnlgg":
        return b"ssh" in raw and _provider_marker(provider, paths, channel) in raw
    return False


def _dependencies() -> dict:
    return {
        "nginx": shutil.which("nginx") or "",
        "ssh": shutil.which("ssh") or "",
        "ssh-keygen": shutil.which("ssh-keygen") or "",
        "openssl": shutil.which("openssl") or "",
        "cloudflared": shutil.which("cloudflared") or "",
    }


def _provider_dependency_ok(provider: str, deps: dict) -> tuple[bool, str]:
    if not deps["nginx"]:
        return False, "nginx not installed"
    if not deps["openssl"]:
        return False, "openssl not installed"
    if provider == "cloudflared":
        if not deps["cloudflared"]:
            return False, "cloudflared not installed"
        return True, ""
    if not deps["ssh"] or not deps["ssh-keygen"]:
        return False, "ssh/ssh-keygen not installed"
    return True, ""


def _providers_setting() -> tuple[list[str], str]:
    raw = os.environ.get("ENHANCED_PUBLIC_PROVIDERS")
    if raw is None:
        return list(PROVIDERS), ""
    tokens = [part.strip().lower() for part in raw.split(",") if part.strip()]
    if not tokens or tokens in (["off"], ["none"], ["0"], ["false"]):
        return [], "disabled by ENHANCED_PUBLIC_PROVIDERS"
    selected: list[str] = []
    unknown: list[str] = []
    for token in tokens:
        if token == "all":
            names = list(PROVIDERS)
        elif token in ("srv.us", "srvus"):
            names = ["srvus"]
        elif token == "cloudflared":
            names = ["cloudflared"]
        elif token in ("tunnl", "tunnl.gg", "tunnlgg"):
            names = ["tunnlgg"]
        else:
            unknown.append(token)
            continue
        for name in names:
            if name not in selected:
                selected.append(name)
    if unknown:
        return [], f"invalid ENHANCED_PUBLIC_PROVIDERS value(s): {', '.join(unknown)}"
    return selected, ""


def _ensure_ssh_key(path: Path) -> tuple[bool, str]:
    if not path.exists():
        keygen = shutil.which("ssh-keygen")
        if not keygen:
            return False, "ssh-keygen not installed"
        try:
            result = subprocess.run(
                [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                env=_clean_env(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, _sanitize(str(exc))
        if result.returncode != 0:
            return False, _sanitize(result.stderr or result.stdout or "ssh-keygen failed")
    os.chmod(path, 0o600)
    pub = path.with_name(path.name + ".pub")
    if pub.exists():
        os.chmod(pub, 0o600)
    return True, ""


def _ensure_known_host(path: Path) -> None:
    _precreate_private(path)
    os.chmod(path, 0o600)


def _ensure_proxy_cert(paths: dict[str, Path]) -> tuple[bool, str]:
    cert = paths["proxy_cert"]
    key = paths["proxy_key"]
    if cert.exists() and key.exists():
        os.chmod(cert, 0o600)
        os.chmod(key, 0o600)
        return True, ""
    openssl = shutil.which("openssl")
    if not openssl:
        return False, "openssl not installed"
    try:
        result = subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(key), "-out", str(cert),
                "-days", "30", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            env=_clean_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, _sanitize(str(exc))
    if result.returncode != 0 or not cert.exists() or not key.exists():
        return False, _sanitize(result.stderr or result.stdout or "openssl failed")
    os.chmod(cert, 0o600)
    os.chmod(key, 0o600)
    return True, ""


def _nginx_config(
    paths: dict[str, Path],
    slots: list,
    creds: dict,
    meta: dict,
) -> tuple[bool, str]:
    variants = [v for v in PUBLIC_VARIANTS if v in (meta.get("variants") or [])]
    pmap = meta.get("port_map") if isinstance(meta.get("port_map"), dict) else {}
    node_names = ["direct"] + [slot.country.upper() for slot in slots]
    nodes = []
    for node in node_names:
        entry = creds.get(node)
        node_ports = pmap.get(node)
        if not isinstance(entry, dict) or not isinstance(node_ports, dict):
            continue
        node_paths = entry.get("paths") if isinstance(entry.get("paths"), dict) else {}
        if not node_paths:
            continue
        nodes.append((node, node_paths, node_ports))
    if not nodes:
        return False, "no enhanced nodes configured for public proxy"

    lines = [
        "user root;",
        "worker_processes 1;",
        "daemon off;",
        f"pid {paths['nginx_pid']};",
        f"error_log {paths['nginx_error_log']} info;",
        "events { worker_connections 1024; }",
        "http {",
        f"  access_log {paths['nginx_access_log']};",
        f"  client_body_temp_path {paths['tmp'] / 'body'};",
        f"  proxy_temp_path {paths['tmp'] / 'proxy'};",
        f"  fastcgi_temp_path {paths['tmp'] / 'fastcgi'};",
        f"  uwsgi_temp_path {paths['tmp'] / 'uwsgi'};",
        f"  scgi_temp_path {paths['tmp'] / 'scgi'};",
        "  map $http_upgrade $connection_upgrade { default upgrade; \"\" close; }",
        "  limit_req_zone $uri zone=subscription_path:10m rate=60r/m;",
        "  server {",
        f"    listen 127.0.0.1:{PROXY_HTTP1_PORT};",
        "    location = /healthz { return 200 \"ok\\n\"; }",
        "    location = /sub {",
        "      access_log off;",
        "      error_log /dev/null crit;",
        "      return 404;",
        "    }",
        "    location ~ \"/sub/[A-Za-z0-9_-]{43}$\" {",
        "      if ($request_method !~ ^(GET|HEAD)$) { return 405; }",
        f"      root {paths['subscription_www']};",
        "      try_files $uri =404;",
        "      default_type text/plain;",
        "      charset utf-8;",
        "      add_header Cache-Control \"no-store\" always;",
        "      add_header Profile-Update-Interval \"1\" always;",
        "      add_header X-Content-Type-Options \"nosniff\" always;",
        "      limit_req zone=subscription_path burst=10 nodelay;",
        "      limit_req_status 429;",
        "      limit_req_log_level warn;",
        "      access_log off;",
        "      error_log /dev/null crit;",
        "    }",
        "    location ~ ^/sub/ {",
        "      access_log off;",
        "      error_log /dev/null crit;",
        "      return 404;",
        "    }",
    ]
    if "ws-tls" in variants or "httpupgrade-tls" in variants:
        for node, node_paths, node_ports in nodes:
            for variant, path_key, port_key in (
                ("ws-tls", "ws", "ws-tls"),
                ("httpupgrade-tls", "httpupgrade", "httpupgrade-tls"),
            ):
                path = node_paths.get(path_key)
                port = node_ports.get(port_key)
                if variant not in variants or not isinstance(path, str) or not isinstance(port, int):
                    continue
                lines += [
                    f"    location = {path} {{",
                    f"      proxy_pass https://127.0.0.1:{port};",
                    "      proxy_http_version 1.1;",
                    "      proxy_set_header Upgrade $http_upgrade;",
                    "      proxy_set_header Connection $connection_upgrade;",
                    "      proxy_set_header Host $http_host;",
                    "      proxy_ssl_server_name on;",
                    "      proxy_ssl_name localhost;",
                    "      proxy_ssl_verify off;",
                    "      proxy_buffering off;",
                    "      proxy_request_buffering off;",
                    "      proxy_read_timeout 3600s;",
                    "      proxy_send_timeout 3600s;",
                    "    }",
                ]
    if "xhttp-tls" in variants:
        for node, node_paths, node_ports in nodes:
            path = node_paths.get("xhttp")
            port = node_ports.get("xhttp-tls")
            if not isinstance(path, str) or not isinstance(port, int):
                continue
            # XHTTP appends /<session>/<seq> to the configured path, so this
            # must be a prefix location rather than an exact match.
            lines += [
                f"    location ^~ {path} {{",
                f"      proxy_pass https://127.0.0.1:{port};",
                "      proxy_http_version 1.1;",
                "      proxy_set_header Host $http_host;",
                "      proxy_ssl_server_name on;",
                "      proxy_ssl_name localhost;",
                "      proxy_ssl_verify off;",
                "      proxy_buffering off;",
                "      proxy_request_buffering off;",
                "      proxy_read_timeout 3600s;",
                "      proxy_send_timeout 3600s;",
                "      client_max_body_size 64m;",
                "    }",
            ]
    lines += [
        "    location / { return 404; }",
        "  }",
    ]

    def grpc_locations(indent: str) -> list[str]:
        result: list[str] = []
        if "grpc-tls" not in variants:
            return result
        for node, node_paths, node_ports in nodes:
            service = node_paths.get("grpc")
            port = node_ports.get("grpc-tls")
            if not isinstance(service, str) or not isinstance(port, int):
                continue
            service = service.strip("/")
            if not service or "/" in service:
                continue
            result += [
                f"{indent}location /{service}/ {{",
                f"{indent}  grpc_pass grpcs://127.0.0.1:{port};",
                f"{indent}  grpc_ssl_server_name on;",
                f"{indent}  grpc_ssl_name localhost;",
                f"{indent}  grpc_ssl_verify off;",
                f"{indent}  grpc_read_timeout 3600s;",
                f"{indent}  grpc_send_timeout 3600s;",
                f"{indent}}}",
            ]
        return result

    lines += [
        "  server {",
        f"    listen 127.0.0.1:{PROXY_H2C_PORT} http2;",
    ] + grpc_locations("    ") + [
        "    location / { return 404; }",
        "  }",
        "  server {",
        f"    listen 127.0.0.1:{PROXY_TLS_H2_PORT} ssl http2;",
        f"    ssl_certificate {paths['proxy_cert']};",
        f"    ssl_certificate_key {paths['proxy_key']};",
        "    ssl_protocols TLSv1.2 TLSv1.3;",
    ] + grpc_locations("    ") + [
        "    location / { return 404; }",
        "  }",
        "}",
        "",
    ]
    return True, "\n".join(lines)


def _spawn(cmd: list[str], log_path: Path) -> int:
    fd = _truncate_private(log_path)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=fd,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=_clean_env(),
        )
    finally:
        os.close(fd)
    return proc.pid


def _start_nginx(paths: dict[str, Path], deps: dict, conf_text: str) -> tuple[int, str]:
    conf_changed = _write_private_if_changed(paths["nginx_conf"], conf_text, mode=0o600)
    state = read_dict(paths["state"])
    ng = state.get("nginx") if isinstance(state.get("nginx"), dict) else {}
    old_pid = int(ng.get("pid") or 0) if not isinstance(ng.get("pid"), bool) else 0
    alive = _nginx_alive(old_pid, paths["nginx_conf"])
    ports_ok = all(_tcp_port_open(port) for port in PROXY_PORTS.values())
    if alive and not conf_changed and ports_ok:
        return old_pid, ""
    if alive:
        process.terminate_pids([old_pid])
    else:
        pidfile_pid = process.read_pidfile(paths["nginx_pid"])
        if _nginx_alive(pidfile_pid, paths["nginx_conf"]):
            process.terminate_pids([pidfile_pid])
    # Never let a stale pidfile survive into the new master's startup.
    paths["nginx_pid"].unlink(missing_ok=True)
    for path in (
        paths["nginx_pid"], paths["nginx_access_log"], paths["nginx_error_log"],
        paths["nginx_out"],
    ):
        _precreate_private(path)
    _truncate_private(paths["nginx_out"])
    _ensure_private_dir(paths["tmp"])
    for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        _ensure_private_dir(paths["tmp"] / name)
    try:
        test = subprocess.run(
            [deps["nginx"], "-t", "-c", str(paths["nginx_conf"])],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            env=_clean_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 0, _sanitize(str(exc))
    if test.returncode != 0:
        return 0, _sanitize(test.stderr or test.stdout or "nginx -t failed")
    fd = _truncate_private(paths["nginx_out"])
    try:
        proc = subprocess.Popen(
            [deps["nginx"], "-c", str(paths["nginx_conf"])],
            stdin=subprocess.DEVNULL,
            stdout=fd,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=_clean_env(),
        )
    except OSError as exc:
        os.close(fd)
        return 0, f"nginx failed to start: {_sanitize(str(exc))}"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if not process.pid_alive(proc.pid):
            return 0, "nginx exited during startup: " + (
                _log_reason(paths["nginx_error_log"]) or _log_reason(paths["nginx_out"])
            )
        if all(_tcp_port_open(port) for port in PROXY_PORTS.values()):
            return proc.pid, ""
        time.sleep(0.1)
    process.terminate_pids([proc.pid])
    return 0, "nginx did not open loopback proxy ports"


def _ssh_common(key: Path, known: Path) -> list[str]:
    return [
        "-i", str(key),
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={known}",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=15",
        "-o", "ExitOnForwardFailure=yes",
    ]


def _spawn_provider_channel(
    provider: str,
    channel: str,
    paths: dict[str, Path],
    deps: dict,
    *,
    channels: list[str] | None = None,
) -> int:
    if provider == "srvus":
        _ensure_known_host(paths["srvus_known"])
        wanted = list(channels) if channels is not None else [channel]
        cmd = [
            deps["ssh"], "-T", *_ssh_common(paths["srvus_key"], paths["srvus_known"]),
        ]
        if "http" in wanted:
            cmd += ["-R", f"1:localhost:{PROXY_HTTP1_PORT}"]
        if "grpc" in wanted:
            cmd += ["-R", f"2:localhost:{PROXY_H2C_PORT}"]
        cmd.append(SRVUS_HOST)
        return _spawn(cmd, paths["srvus_log"])
    if provider == "cloudflared":
        log_key = "cloudflared_http_log" if channel == "http" else "cloudflared_grpc_log"
        if channel == "http":
            cmd = [
                deps["cloudflared"], "tunnel", "--no-autoupdate",
                "--metrics", f"127.0.0.1:{CLOUDFLARED_METRICS_PORTS[channel]}",
                "--url", f"http://127.0.0.1:{PROXY_HTTP1_PORT}",
            ]
        else:
            cmd = [
                deps["cloudflared"], "tunnel", "--no-autoupdate",
                "--protocol", "http2", "--http2-origin", "--no-tls-verify",
                "--metrics", f"127.0.0.1:{CLOUDFLARED_METRICS_PORTS[channel]}",
                "--url", f"https://127.0.0.1:{PROXY_TLS_H2_PORT}",
            ]
        return _spawn(cmd, paths[log_key])
    if provider == "tunnlgg":
        key = paths["tunnl_http_key" if channel == "http" else "tunnl_grpc_key"]
        known = paths["tunnl_http_known" if channel == "http" else "tunnl_grpc_known"]
        log = paths["tunnl_http_log" if channel == "http" else "tunnl_grpc_log"]
        backend = PROXY_HTTP1_PORT if channel == "http" else PROXY_H2C_PORT
        _ensure_known_host(known)
        cmd = [
            deps["ssh"], "-tt", *_ssh_common(key, known),
            "-R", f"80:localhost:{backend}",
            TUNNL_HOST,
        ]
        return _spawn(cmd, log)
    raise ValueError(f"unsupported public provider: {provider}")


def _provider_log(paths: dict[str, Path], provider: str, channel: str) -> Path:
    if provider == "srvus":
        return paths["srvus_log"]
    if provider == "cloudflared":
        return paths["cloudflared_http_log" if channel == "http" else "cloudflared_grpc_log"]
    return paths["tunnl_http_log" if channel == "http" else "tunnl_grpc_log"]


def _scan_provider_host(paths: dict[str, Path], provider: str, channel: str) -> str:
    path = _provider_log(paths, provider, channel)
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = _ANSI_RE.sub("", raw)
    host = ""
    if provider == "srvus":
        mapping = {}
        for match in _SRVUS_HOST_RE.finditer(text):
            mapping[match.group(1)] = match.group(2).lower()
        host = mapping.get("1" if channel == "http" else "2", "")
    elif provider == "cloudflared":
        matches = list(_TRYCF_HOST_RE.finditer(text))
        host = matches[-1].group(1).lower() if matches else ""
    elif provider == "tunnlgg":
        matches = list(_TUNNL_HOST_RE.finditer(text))
        host = matches[-1].group(1).lower() if matches else ""
    if host and len(host) <= 253 and _HOST_RE.fullmatch(host) and "." in host:
        return host
    return ""


def _refresh_channel_host(
    paths: dict[str, Path],
    provider: str,
    channel: str,
    entry: dict,
) -> bool:
    """Adopt a rotated ephemeral hostname from the provider log."""
    host = _scan_provider_host(paths, provider, channel)
    if host and host != entry.get("host"):
        entry["host"] = host
        entry["reason"] = ""
        return True
    return False


def _provider_entry(state: dict, provider: str) -> dict:
    providers = state.setdefault("providers", {})
    pdata = providers.get(provider)
    if not isinstance(pdata, dict):
        pdata = {}
        providers[provider] = pdata
    return pdata


def _channel_entry(pdata: dict, channel: str) -> dict:
    entry = pdata.get(channel)
    if not isinstance(entry, dict):
        entry = {}
        pdata[channel] = entry
    pid = entry.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 0:
        entry["pid"] = 0
    if not isinstance(entry.get("host"), str):
        entry["host"] = ""
    if not isinstance(entry.get("reason"), str):
        entry["reason"] = ""
    return entry


def _read_state(paths: dict[str, Path]) -> dict:
    state = read_dict(paths["state"])
    return state if isinstance(state, dict) else {}


def _build_status(
    paths: dict[str, Path],
    state: dict,
    requested: list[str],
    settings_reason: str,
    deps: dict,
    variants: list[str],
) -> dict:
    provider_status: dict[str, dict] = {}
    hosts: dict[str, str] = {}
    for provider in PROVIDERS:
        dep_ok, dep_reason = _provider_dependency_ok(provider, deps)
        pdata = state.get("providers", {}).get(provider, {})
        if not isinstance(pdata, dict):
            pdata = {}
        supported = [
            variant for variant in PROVIDER_VARIANTS[provider]
            if variant in variants
        ]
        required = required_channels(provider, variants)
        p_hosts: dict[str, str] = {}
        channels: dict[str, dict] = {}
        entry_reasons: list[str] = []
        any_alive = False
        for channel in required:
            entry = pdata.get(channel) if isinstance(pdata.get(channel), dict) else {}
            raw_pid = entry.get("pid")
            pid = (
                raw_pid
                if isinstance(raw_pid, int) and not isinstance(raw_pid, bool)
                else 0
            )
            host = entry.get("host") if isinstance(entry.get("host"), str) else ""
            alive = pid > 0 and _provider_alive(provider, pid, paths, channel)
            any_alive = any_alive or alive
            if alive and not host:
                host = _scan_provider_host(paths, provider, channel)
            if alive and host:
                p_hosts[channel] = host
                if provider in requested:
                    hosts[f"{provider}_{channel}"] = host
                channels[channel] = {"active": True, "host": host}
            else:
                p_hosts[channel] = ""
                channels[channel] = {"active": False, "host": ""}
            if entry.get("reason"):
                entry_reasons.append(str(entry["reason"]))
        active = any(p_hosts.values())
        complete = bool(
            active and required
            and all(p_hosts.get(channel) for channel in required)
        )
        is_requested = provider in requested
        if not is_requested:
            reason = "not requested"
        elif not dep_ok:
            reason = dep_reason
        elif not supported or not required:
            reason = "no compatible enhanced variants enabled"
        elif complete:
            reason = ""
        elif active:
            missing = [
                channel for channel in required if not p_hosts.get(channel)
            ]
            reason = f"partially ready; missing {','.join(missing)} hostname"
        elif entry_reasons:
            reason = entry_reasons[-1]
        elif any_alive:
            reason = "tunnel active; waiting for public hostname"
        else:
            reason = "not started"
        omitted = [
            {
                "variant": variant,
                "reason": PUBLIC_PROVIDER_OMISSION_REASONS.get(
                    (provider, variant),
                    "transport is not supported by this public tunnel provider",
                ),
            }
            for variant in variants
            if variant in PUBLIC_VARIANTS
            and not variant_supported(provider, variant)
        ]
        provider_status[provider] = {
            "requested": is_requested,
            "available": dep_ok,
            "active": active,
            "complete": complete,
            "variants": supported,
            "required_channels": required,
            "hosts": p_hosts,
            "channels": channels,
            "omitted": omitted,
            "reason": reason,
        }

    active_any = any(
        provider_status[p]["active"] for p in requested if p in provider_status
    )
    complete_all = bool(requested) and all(
        provider_status[p]["complete"] for p in requested
    )
    reasons = []
    if settings_reason:
        reasons.append(settings_reason)
    else:
        for provider in requested:
            item = provider_status[provider]
            if not item["complete"] and item["reason"]:
                reasons.append(f"{provider}: {item['reason']}")
    if not reasons and not active_any:
        reasons.append("no public tunnel hostnames active")
    status = {
        "enabled": bool(requested),
        "requested": list(requested),
        "available": {key: bool(value) for key, value in deps.items()},
        "variants": list(variants),
        "proxy_ports": dict(PROXY_PORTS),
        "providers": provider_status,
        "hosts": hosts,
        "active": active_any,
        "complete": complete_all,
        "reason": "; ".join(reasons),
        "health": {
            provider: (
                dict(state.get("health", {}).get(provider) or {})
                if isinstance(state.get("health"), dict)
                else {}
            )
            for provider in PROVIDERS
        },
    }
    return status


def _stop_processes(paths: dict[str, Path], state: dict) -> int:
    stopped = 0
    pids: list[int] = []
    ng = state.get("nginx") if isinstance(state.get("nginx"), dict) else {}
    ng_pid = ng.get("pid")
    if isinstance(ng_pid, int) and not isinstance(ng_pid, bool) and _nginx_alive(ng_pid, paths["nginx_conf"]):
        pids.append(ng_pid)
    pidfile_pid = process.read_pidfile(paths["nginx_pid"])
    if pidfile_pid and pidfile_pid not in pids and _nginx_alive(pidfile_pid, paths["nginx_conf"]):
        pids.append(pidfile_pid)
    providers = state.get("providers") if isinstance(state.get("providers"), dict) else {}
    for provider in PROVIDERS:
        pdata = providers.get(provider) if isinstance(providers.get(provider), dict) else {}
        for channel in PROVIDER_CHANNELS:
            entry = pdata.get(channel) if isinstance(pdata.get(channel), dict) else {}
            pid = entry.get("pid")
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                continue
            if pid in pids:
                continue
            if _provider_alive(provider, pid, paths, channel):
                pids.append(pid)
    seen: set[int] = set()
    unique = []
    for pid in pids:
        if pid not in seen:
            seen.add(pid)
            unique.append(pid)
    if unique:
        process.terminate_pids(unique)
        stopped = len(unique)
    paths["nginx_pid"].unlink(missing_ok=True)
    return stopped


def stop_public(root: Path | str) -> int:
    root = Path(root)
    paths = public_paths(root)
    if not paths["root"].exists():
        return 0
    with file_lock(paths["lock"]):
        state = _read_state(paths)
        stopped = _stop_processes(paths, state)
        paths["state"].unlink(missing_ok=True)
        return stopped


def restart_provider(
    root: Path | str,
    slots: list,
    meta: dict,
    provider: str,
) -> dict:
    """Restart only ``provider`` and wait for fresh public hostnames.

    The health supervisor calls this after consecutive synthetic failures.
    Other providers' processes and state entries are never touched.
    """
    root = Path(root)
    paths = public_paths(root)
    with file_lock(paths["lock"]):
        state = _read_state(paths)
        providers = (
            state.get("providers")
            if isinstance(state.get("providers"), dict) else {}
        )
        pdata = (
            providers.get(provider)
            if isinstance(providers.get(provider), dict) else {}
        )
        pids: set[int] = set()
        for channel, entry in list(pdata.items()):
            if not isinstance(entry, dict):
                continue
            pid = entry.get("pid")
            if (
                isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                and _provider_alive(provider, pid, paths, channel)
            ):
                pids.add(pid)
        if pids:
            process.terminate_pids(sorted(pids))
        for channel, entry in list(pdata.items()):
            if isinstance(entry, dict):
                entry["pid"] = 0
                entry["host"] = ""
                entry["reason"] = "restarting after health failure"
        _write_state_if_changed(paths["state"], state)
    return public_control(root, slots, meta, start=True)


def public_control(
    root: Path | str,
    slots: list,
    meta: dict,
    *,
    start: bool = False,
) -> dict:
    root = Path(root)
    paths = public_paths(root)
    requested, settings_reason = _providers_setting()
    deps = _dependencies()
    variants = [
        variant for variant in PUBLIC_VARIANTS
        if variant in (meta.get("variants") or [])
    ]
    state = _read_state(paths)

    if not requested:
        if start and paths["root"].exists():
            with file_lock(paths["lock"]):
                state = _read_state(paths)
                _stop_processes(paths, state)
                paths["state"].unlink(missing_ok=True)
                state = {}
        return _build_status(paths, state, requested, settings_reason, deps, variants)

    if not start:
        return _build_status(paths, state, requested, settings_reason, deps, variants)

    global_ok = bool(deps["nginx"] and deps["openssl"])
    if not global_ok or not variants:
        reason = settings_reason
        if not reason and not variants:
            reason = "no HTTP/WebSocket-compatible enhanced variants enabled"
        if not reason:
            reason = "nginx/openssl not installed"
        return _build_status(paths, state, requested, reason, deps, variants)

    with file_lock(paths["lock"]):
        state = _read_state(paths)
        _ensure_private_dir(paths["root"])
        _ensure_private_dir(paths["tmp"])
        for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            _ensure_private_dir(paths["tmp"] / name)
        for path in (
            paths["nginx_pid"], paths["nginx_access_log"], paths["nginx_error_log"],
            paths["nginx_out"], paths["state"],
        ):
            _precreate_private(path)
        for key in ("subscription_root", "subscription_www", "subscription_views"):
            _ensure_private_dir(paths[key])
        cert_ok, cert_reason = _ensure_proxy_cert(paths)
        if not cert_ok:
            return _build_status(paths, state, requested, cert_reason, deps, variants)
        creds = read_dict(Path(root) / "credentials.json")
        conf_ok, conf_text_or_reason = _nginx_config(paths, slots, creds, meta)
        if not conf_ok:
            return _build_status(paths, state, requested, conf_text_or_reason, deps, variants)
        nginx_pid, nginx_reason = _start_nginx(paths, deps, conf_text_or_reason)
        if not nginx_pid:
            return _build_status(paths, state, requested, nginx_reason, deps, variants)
        state["nginx"] = {
            "pid": nginx_pid,
            "config_sha256": hashlib.sha256(conf_text_or_reason.encode("utf-8")).hexdigest(),
        }
        state["started"] = int(time.time())
        providers_state = state.setdefault("providers", {})
        if not isinstance(providers_state, dict):
            providers_state = {}
            state["providers"] = providers_state

        # Stop providers that are no longer requested and retire channels that
        # are not required by the requested variants or provider capabilities.
        retired_pids: set[int] = set()
        for provider in PROVIDERS:
            pdata = _provider_entry(state, provider)
            required = (
                set(required_channels(provider, variants))
                if provider in requested else set()
            )
            for channel in list(pdata):
                if channel in required:
                    continue
                entry = pdata.get(channel)
                pid = entry.get("pid") if isinstance(entry, dict) else 0
                if (
                    isinstance(pid, int) and not isinstance(pid, bool)
                    and pid > 0
                    and pid not in retired_pids
                    and _provider_alive(provider, pid, paths, channel)
                ):
                    retired_pids.add(pid)
                    process.terminate_pids([pid])
                del pdata[channel]

        for provider in requested:
            dep_ok, dep_reason = _provider_dependency_ok(provider, deps)
            pdata = _provider_entry(state, provider)
            required = required_channels(provider, variants)
            if not dep_ok:
                for channel in required:
                    _channel_entry(pdata, channel)["reason"] = dep_reason
                continue
            if not required:
                continue
            if provider == "srvus":
                key_ok, key_reason = _ensure_ssh_key(paths["srvus_key"])
                if not key_ok:
                    for channel in required:
                        _channel_entry(pdata, channel)["reason"] = key_reason
                    continue
                pid = 0
                for channel in required:
                    entry = _channel_entry(pdata, channel)
                    if not pid:
                        pid = entry.get("pid") or 0
                alive = bool(pid) and _provider_alive("srvus", pid, paths, "http")
                if alive:
                    for channel in required:
                        entry = _channel_entry(pdata, channel)
                        entry["pid"] = pid
                        _refresh_channel_host(paths, "srvus", channel, entry)
                        if entry["host"]:
                            entry["reason"] = ""
                else:
                    if pid and _provider_alive("srvus", pid, paths, "http"):
                        process.terminate_pids([pid])
                    new_pid = _spawn_provider_channel(
                        "srvus", "http", paths, deps, channels=required,
                    )
                    for channel in required:
                        pdata[channel] = {
                            "pid": new_pid, "host": "", "reason": "",
                        }
                continue

            # cloudflared and tunnl.gg expose one origin per required channel.
            for channel in required:
                entry = _channel_entry(pdata, channel)
                if provider == "tunnlgg":
                    key = paths[
                        "tunnl_http_key" if channel == "http" else "tunnl_grpc_key"
                    ]
                    key_ok, key_reason = _ensure_ssh_key(key)
                    if not key_ok:
                        entry["reason"] = key_reason
                        continue
                pid = entry.get("pid") or 0
                alive = bool(pid) and _provider_alive(
                    provider, pid, paths, channel,
                )
                if alive:
                    _refresh_channel_host(paths, provider, channel, entry)
                    if entry.get("host"):
                        entry["reason"] = ""
                    continue
                if (
                    pid and not isinstance(pid, bool)
                    and _provider_alive(provider, pid, paths, channel)
                ):
                    process.terminate_pids([pid])
                new_pid = _spawn_provider_channel(provider, channel, paths, deps)
                entry["pid"] = new_pid
                entry["host"] = ""
                entry["reason"] = ""

        # Wait for newly started processes to print their public hostnames.
        deadline = time.time() + 30.0
        while time.time() < deadline:
            waiting = False
            for provider in requested:
                dep_ok, _ = _provider_dependency_ok(provider, deps)
                if not dep_ok:
                    continue
                pdata = _provider_entry(state, provider)
                for channel in required_channels(provider, variants):
                    entry = _channel_entry(pdata, channel)
                    pid = entry.get("pid") or 0
                    if not pid:
                        continue
                    if not _provider_alive(provider, pid, paths, channel):
                        entry["pid"] = 0
                        entry["host"] = ""
                        entry["reason"] = (
                            _log_reason(_provider_log(paths, provider, channel))
                            or "tunnel process exited"
                        )
                        continue
                    if entry.get("host"):
                        continue
                    host = _scan_provider_host(paths, provider, channel)
                    if host:
                        entry["host"] = host
                        entry["reason"] = ""
                    else:
                        waiting = True
            if not waiting:
                break
            time.sleep(0.25)

        state["updated"] = int(time.time())
        _write_state_if_changed(paths["state"], state)
        return _build_status(paths, state, requested, settings_reason, deps, variants)
