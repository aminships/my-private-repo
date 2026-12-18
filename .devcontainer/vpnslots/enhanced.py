"""Isolated enhanced Xray stack.

This module is deliberately separate from the legacy direct node, slot ingress
and per-slot state. It owns its own state directory (``<state_root>/enhanced``,
mode 700), its own loopback ports, its own Xray config/process, and its own
handoff files (``ENHANCED-LINKS.txt`` and ``ENHANCED-LINKS.json``). Nothing in
this module modifies ``ALL-LINKS.txt``, ``/var/lib/vpn-slots/xray.json`` or
``/usr/local/etc/xray/config.json``.

Enhanced slot inbounds route only to the existing per-slot namespace SOCKS
endpoints. Enhanced direct inbounds route to ``freedom``. Unknown traffic is
routed to a first-outbound ``blackhole`` so a routing mistake fails closed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid as uuidlib
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from . import process, public_artifacts, public_exposure, public_subscription
from .config import (
    COUNTRY_INDEX,
    DEFAULT_STATE_ROOT,
    DEFAULT_WORKSPACE,
    SlotConfig,
    normalize_tcp443_policy,
)
from .credentials import new_uuid, valid_uuid
from .netns import run
from .state import file_lock, read_dict, read_json, write_json, write_text

ENHANCED_DIR_NAME = "enhanced"
ENHANCED_SCHEMA = "enhanced-links-v1"
ENHANCED_LINKS_NAME = "ENHANCED-LINKS.txt"
ENHANCED_LINKS_JSON_NAME = "ENHANCED-LINKS.json"
ENHANCED_BASE_PORT = 11400
ENHANCED_TEST_PORT_OFFSET = 2000
DEFAULT_REALITY_SNI = "www.microsoft.com"
DEFAULT_REALITY_DEST_PORT = 443
VARIANTS = (
    "ws-tls",
    "grpc-tls",
    "httpupgrade-tls",
    "reality",
    "vision-tls",
    "quic",
    "xhttp-tls",
)
VARIANT_INDEX = {name: index for index, name in enumerate(VARIANTS)}
XRAY_BIN = "xray"
CLOUDFLARED_MODES = ("off", "auto", "quick", "named")

_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{1,255}$")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
_DEST_RE = re.compile(r"^([A-Za-z0-9.-]+):(\d{1,5})$")
_SHORT_ID_RE = re.compile(r"^[0-9a-f]{2,16}$")
_TRYCF_RE = re.compile(r"https://([a-z0-9-]+\.trycloudflare\.com)")
_TLS_CERT_MARKER = "BEGIN CERTIFICATE"
_KEY_MARKER = "PRIVATE KEY"
_SECRET_MARKERS = ("PRIVATE KEY", "privateKey", "private_key", "TUNNEL_TOKEN")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


# --------------------------------------------------------------------- paths
def enhanced_root(state_root: Path | str = DEFAULT_STATE_ROOT) -> Path:
    return Path(state_root) / ENHANCED_DIR_NAME


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _chmod_private(path: Path, mode: int = 0o600) -> None:
    try:
        if path.exists():
            os.chmod(path, mode)
    except OSError:
        pass


def _paths(root: Path) -> dict[str, Path]:
    root = Path(root)
    return {
        "root": root,
        "certs": root / "certs",
        "cert": root / "certs" / "cert.pem",
        "key": root / "certs" / "key.pem",
        "credentials": root / "credentials.json",
        "reality": root / "reality.json",
        "server": root / "server.json",
        "meta": root / "meta.json",
        "xray_log": root / "xray.log",
        "cloudflared_config": root / "cloudflared.yml",
        "cloudflared_log": root / "cloudflared.log",
        "cloudflared_pid": root / "cloudflared.pid",
        "render_lock": root / ".render.lock",
        "cloudflared_lock": root / ".cloudflared.lock",
        "credentials_lock": root / ".credentials.lock",
        "reality_lock": root / ".reality.lock",
    }


def int_link_path(workspace: Path | str = DEFAULT_WORKSPACE) -> Path:
    return Path(workspace) / ENHANCED_LINKS_NAME


def enhanced_json_path(workspace: Path | str = DEFAULT_WORKSPACE) -> Path:
    return Path(workspace) / ENHANCED_LINKS_JSON_NAME


def _write_text_if_changed(path: Path, content: str, mode: int = 0o600) -> bool:
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    mode_ok = False
    try:
        mode_ok = (os.stat(path).st_mode & 0o777) == mode
    except OSError:
        pass
    if existing != content or not mode_ok:
        write_text(path, content, mode=mode)
        return True
    return False


def _write_json_if_changed(path: Path, value: dict, mode: int = 0o600) -> bool:
    existing = read_json(path, None)
    mode_ok = False
    try:
        mode_ok = (os.stat(path).st_mode & 0o777) == mode
    except OSError:
        pass
    if existing != value or not mode_ok:
        write_json(path, value, mode=mode)
        return True
    return False


def _sanitize_reason(text: object, limit: int = 240) -> str:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    value = lines[-1] if lines else "unknown error"
    value = re.sub(r"(?i)(privateKey|token|uuid)\s*[:=]\s*\S+", r"\1=<redacted>", value)
    value = re.sub(r"[A-Za-z0-9_-]{40,}", "<redacted>", value)
    return value[:limit]


# --------------------------------------------------------------- credentials
def _new_token() -> str:
    return uuidlib.uuid4().hex[:12]


def ensure_credentials(root: Path, slots: list[SlotConfig]) -> dict:
    root = Path(root)
    paths = _paths(root)
    _ensure_private_dir(root)
    with file_lock(paths["credentials_lock"]):
        current = read_dict(paths["credentials"])
        updated = dict(current)
        changed = not paths["credentials"].exists()
        wanted = ["direct"] + [slot.country for slot in slots]
        for node in wanted:
            entry = current.get(node)
            if not isinstance(entry, dict):
                entry = {}
                changed = True
            uuid_value = entry.get("uuid")
            if not isinstance(uuid_value, str) or not valid_uuid(uuid_value):
                uuid_value = new_uuid()
                changed = True
            node_paths = entry.get("paths")
            if not isinstance(node_paths, dict):
                node_paths = {}
            new_paths = dict(node_paths)
            for key, prefix in (
                ("ws", f"enh-ws-{node.lower()}"),
                ("httpupgrade", f"enh-hu-{node.lower()}"),
                ("xhttp", f"enh-xhttp-{node.lower()}"),
            ):
                value = new_paths.get(key)
                if not isinstance(value, str) or not _PATH_RE.fullmatch(value):
                    value = f"/{prefix}-{_new_token()}"
                    new_paths[key] = value
                    changed = True
            service = new_paths.get("grpc")
            if not isinstance(service, str) or not _SERVICE_RE.fullmatch(service):
                new_paths["grpc"] = f"enh-grpc-{node.lower()}-{_new_token()}"
                changed = True
            updated[node] = {"uuid": uuid_value, "paths": new_paths}
        if updated != current or changed:
            write_json(paths["credentials"], updated, mode=0o600)
        else:
            _chmod_private(paths["credentials"], 0o600)
    return updated


# ---------------------------------------------------------------------- certs
def _cert_sha256(cert_path: Path) -> str:
    try:
        res = subprocess.run(
            ["openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
            capture_output=True,
            timeout=15,
        )
        if res.returncode == 0 and res.stdout:
            return hashlib.sha256(res.stdout).hexdigest()
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        res = run([XRAY_BIN, "tls", "hash", "--cert", str(cert_path)], timeout=20)
        if res.returncode == 0:
            match = re.search(r"Leaf SHA256:\s*([0-9a-fA-F]{64})", res.stdout + res.stderr)
            if match:
                return match.group(1).lower()
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        return hashlib.sha256(cert_path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _generate_cert_with_xray(root: Path, cert_path: Path, key_path: Path) -> bool:
    try:
        res = run(
            [XRAY_BIN, "tls", "cert", "-json", "-domain=localhost", "-expire=8760h"],
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if res.returncode != 0:
        return False
    try:
        payload = json.loads(res.stdout)
    except ValueError:
        return False
    cert_val = payload.get("certificate")
    key_val = payload.get("key")
    if isinstance(cert_val, list):
        cert_text = "\n".join(str(line) for line in cert_val) + "\n"
    elif isinstance(cert_val, str):
        cert_text = cert_val if cert_val.endswith("\n") else cert_val + "\n"
    else:
        cert_text = ""
    if isinstance(key_val, list):
        key_text = "\n".join(str(line) for line in key_val) + "\n"
    elif isinstance(key_val, str):
        key_text = key_val if key_val.endswith("\n") else key_val + "\n"
    else:
        key_text = ""
    if _TLS_CERT_MARKER not in cert_text or _KEY_MARKER not in key_text:
        return False
    _ensure_private_dir(cert_path.parent)
    write_text(cert_path, cert_text, mode=0o600)
    write_text(key_path, key_text, mode=0o600)
    return True


def _generate_cert_with_openssl(cert_path: Path, key_path: Path) -> bool:
    _ensure_private_dir(cert_path.parent)
    with tempfile.TemporaryDirectory(
        prefix=".certgen-", dir=str(cert_path.parent)
    ) as tmp:
        tmp_cert = Path(tmp) / "cert.pem"
        tmp_key = Path(tmp) / "key.pem"
        try:
            res = subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(tmp_key), "-out", str(tmp_cert),
                    "-days", "3650", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        if res.returncode != 0:
            return False
        try:
            cert_text = tmp_cert.read_text(encoding="utf-8")
            key_text = tmp_key.read_text(encoding="utf-8")
        except OSError:
            return False
    if _TLS_CERT_MARKER not in cert_text or _KEY_MARKER not in key_text:
        return False
    write_text(cert_path, cert_text, mode=0o600)
    write_text(key_path, key_text, mode=0o600)
    return True


def ensure_tls_cert(root: Path) -> dict:
    root = Path(root)
    paths = _paths(root)
    _ensure_private_dir(paths["certs"])
    cert_path = paths["cert"]
    key_path = paths["key"]
    valid = False
    if cert_path.exists() and key_path.exists():
        try:
            cert_text = cert_path.read_text(encoding="utf-8", errors="replace")
            key_text = key_path.read_text(encoding="utf-8", errors="replace")
            valid = _TLS_CERT_MARKER in cert_text and _KEY_MARKER in key_text
        except OSError:
            valid = False
    if not valid:
        if not _generate_cert_with_xray(root, cert_path, key_path):
            if not _generate_cert_with_openssl(cert_path, key_path):
                raise RuntimeError(
                    "cannot generate self-signed TLS certificate (xray tls and openssl failed)"
                )
    _chmod_private(cert_path, 0o600)
    _chmod_private(key_path, 0o600)
    sha = _cert_sha256(cert_path)
    return {
        "cert": str(cert_path),
        "key": str(key_path),
        "sni": "localhost",
        "sha256": sha,
        "self_signed": True,
    }


# -------------------------------------------------------------------- reality
def reality_settings_from_env() -> tuple[str, str]:
    sni = (os.environ.get("ENHANCED_REALITY_SNI") or DEFAULT_REALITY_SNI).strip()
    if not sni or not _HOST_RE.fullmatch(sni) or len(sni) > 253:
        raise ValueError(f"invalid ENHANCED_REALITY_SNI: {sni!r}")
    dest = (os.environ.get("ENHANCED_REALITY_DEST") or "").strip()
    if not dest:
        dest = f"{sni}:{DEFAULT_REALITY_DEST_PORT}"
    elif ":" not in dest:
        dest = f"{dest}:{DEFAULT_REALITY_DEST_PORT}"
    match = _DEST_RE.fullmatch(dest)
    if not match:
        raise ValueError(f"invalid ENHANCED_REALITY_DEST: {dest!r}")
    port = int(match.group(2))
    if port < 1 or port > 65535:
        raise ValueError(f"invalid ENHANCED_REALITY_DEST port: {port}")
    return sni, dest


def _parse_x25519(text: str) -> tuple[str, str]:
    private = ""
    public = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("PrivateKey:"):
            private = line.split(":", 1)[1].strip()
        elif line.startswith("Password (PublicKey):") or line.startswith("PublicKey:"):
            public = line.split(":", 1)[1].strip()
        elif line.startswith("Public key:"):
            public = line.split(":", 1)[1].strip()
    return private, public


def ensure_reality(root: Path, *, sni: str | None = None, dest: str | None = None) -> dict:
    root = Path(root)
    paths = _paths(root)
    _ensure_private_dir(root)
    if sni is None or dest is None:
        env_sni, env_dest = reality_settings_from_env()
        sni = sni if sni is not None else env_sni
        dest = dest if dest is not None else env_dest
    if not _HOST_RE.fullmatch(sni or ""):
        raise ValueError(f"invalid REALITY SNI: {sni!r}")
    if not _DEST_RE.fullmatch(dest or ""):
        raise ValueError(f"invalid REALITY DEST: {dest!r}")
    with file_lock(paths["reality_lock"]):
        current = read_dict(paths["reality"])
        private = current.get("private_key") if isinstance(current.get("private_key"), str) else ""
        public = current.get("public_key") if isinstance(current.get("public_key"), str) else ""
        short_id = current.get("short_id") if isinstance(current.get("short_id"), str) else ""
        if not private or not public:
            try:
                res = run([XRAY_BIN, "x25519"], timeout=20)
            except (OSError, subprocess.SubprocessError) as exc:
                return {
                    "supported": False,
                    "reason": f"xray x25519 unavailable: {exc}",
                    "sni": sni,
                    "dest": dest,
                }
            if res.returncode != 0:
                return {
                    "supported": False,
                    "reason": _sanitize_reason(res.stderr or res.stdout or "xray x25519 failed"),
                    "sni": sni,
                    "dest": dest,
                }
            private, public = _parse_x25519(res.stdout)
            if not private or not public:
                return {
                    "supported": False,
                    "reason": "xray x25519 produced no key pair",
                    "sni": sni,
                    "dest": dest,
                }
        if not _SHORT_ID_RE.fullmatch(short_id) or len(short_id) % 2 != 0:
            short_id = uuidlib.uuid4().hex[:16]
        desired = {
            "private_key": private,
            "public_key": public,
            "short_id": short_id,
            "sni": sni,
            "dest": dest,
        }
        if desired != current or not paths["reality"].exists():
            write_json(paths["reality"], desired, mode=0o600)
        else:
            _chmod_private(paths["reality"], 0o600)
    return {"supported": True, **desired}


# --------------------------------------------------------------------- config
def target_nodes(slots: list[SlotConfig]) -> list[tuple[str, SlotConfig | None]]:
    return [("direct", None)] + [(slot.country.upper(), slot) for slot in slots]


def port_base(slots: list[SlotConfig]) -> int:
    test_mode = any(bool(slot.test_mode) for slot in slots)
    return ENHANCED_BASE_PORT + (ENHANCED_TEST_PORT_OFFSET if test_mode else 0)


def _node_index(node: str, slots: list[SlotConfig]) -> int:
    if node == "direct":
        return 0
    for slot in slots:
        if slot.country.upper() == node.upper():
            return COUNTRY_INDEX.get(slot.country.upper(), 1)
    return 0


def variant_port(node: str, variant: str, slots: list[SlotConfig]) -> int:
    return port_base(slots) + _node_index(node, slots) * 10 + VARIANT_INDEX[variant]


def port_map(slots: list[SlotConfig], variants: list[str]) -> dict:
    return {
        node: {variant: variant_port(node, variant, slots) for variant in variants}
        for node, _ in target_nodes(slots)
    }


def _tls_settings(cert_path: Path, key_path: Path, alpn: list[str] | None = None) -> dict:
    value = {
        "certificates": [{
            "certificateFile": str(cert_path),
            "keyFile": str(key_path),
        }]
    }
    if alpn:
        value["alpn"] = list(alpn)
    return value


def _build_inbound(
    node: str,
    variant: str,
    creds_entry: dict,
    port: int,
    cert_path: Path,
    key_path: Path,
    reality: dict,
) -> dict:
    tag = f"enh-{node.lower()}-{variant}"
    user = {"id": creds_entry["uuid"]}
    if variant in ("reality", "vision-tls"):
        user["flow"] = "xtls-rprx-vision"
    node_paths = creds_entry.get("paths", {})
    stream: dict
    if variant == "ws-tls":
        stream = {
            "network": "ws",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path, ["http/1.1"]),
            "wsSettings": {"path": node_paths["ws"]},
        }
    elif variant == "grpc-tls":
        stream = {
            "network": "grpc",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path, ["h2"]),
            "grpcSettings": {"serviceName": node_paths["grpc"]},
        }
    elif variant == "httpupgrade-tls":
        stream = {
            "network": "httpupgrade",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path, ["http/1.1"]),
            "httpupgradeSettings": {"path": node_paths["httpupgrade"]},
        }
    elif variant == "xhttp-tls":
        stream = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path, ["h2", "http/1.1"]),
            "xhttpSettings": {
                "path": node_paths["xhttp"],
                "mode": "auto",
            },
        }
    elif variant == "reality":
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "dest": reality["dest"],
                "xver": 0,
                "serverNames": [reality["sni"]],
                "privateKey": reality["private_key"],
                "shortIds": [reality["short_id"]],
            },
        }
    elif variant == "vision-tls":
        stream = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path, ["http/1.1"]),
        }
    elif variant == "quic":
        stream = {
            "network": "quic",
            "security": "tls",
            "tlsSettings": _tls_settings(cert_path, key_path),
            "quicSettings": {
                "security": "none",
                "key": "",
                "header": {"type": "none"},
            },
        }
    else:
        raise ValueError(f"unsupported enhanced variant: {variant}")
    return {
        "tag": tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": {"clients": [user], "decryption": "none"},
        "streamSettings": stream,
    }


def build_server_config(
    slots: list[SlotConfig],
    creds: dict,
    cert_path: Path,
    key_path: Path,
    reality: dict,
    variants: list[str],
) -> dict:
    inbounds: list[dict] = []
    outbounds: list[dict] = [{"tag": "blocked", "protocol": "blackhole"}]
    rules: list[dict] = []
    pmap = port_map(slots, variants)
    nodes = target_nodes(slots)

    direct_tags: list[str] = []
    direct_inbounds: list[dict] = []
    for node, slot in nodes:
        entry = creds.get(node)
        if not isinstance(entry, dict):
            raise RuntimeError(f"missing enhanced credentials for {node}")
        if slot is None:
            direct_inbounds.append({"node": node, "entry": entry})
            continue
        slot_inbounds: list[dict] = []
        slot_tags: list[str] = []
        for variant in variants:
            inbound = _build_inbound(
                node, variant, entry, pmap[node][variant],
                cert_path, key_path, reality,
            )
            inbounds.append(inbound)
            slot_inbounds.append(inbound)
            slot_tags.append(inbound["tag"])
        outbound_tag = f"slot-{slot.country.lower()}-socks"
        outbounds.append({
            "tag": outbound_tag,
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": slot.ns_ip,
                    "port": slot.socks_port,
                }]
            },
        })
        rules.append({
            "type": "field",
            "inboundTag": slot_tags,
            "outboundTag": outbound_tag,
        })

    # Build direct inbounds after the loop above so direct routing is explicit.
    for item in direct_inbounds:
        node = item["node"]
        entry = item["entry"]
        for variant in variants:
            inbound = _build_inbound(
                node, variant, entry, pmap[node][variant],
                cert_path, key_path, reality,
            )
            inbounds.append(inbound)
            direct_tags.append(inbound["tag"])
    outbounds.append({"tag": "direct-freedom", "protocol": "freedom", "settings": {}})
    if direct_tags:
        rules.insert(0, {
            "type": "field",
            "inboundTag": direct_tags,
            "outboundTag": "direct-freedom",
        })
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }


def _test_config(config: dict, root: Path) -> tuple[bool, str]:
    fd, name = tempfile.mkstemp(
        prefix=".enhanced-candidate-", suffix=".json", dir=str(root)
    )
    tmp = Path(name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(config, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            res = run([XRAY_BIN, "run", "-test", "-c", str(tmp)], timeout=30)
        except FileNotFoundError:
            return False, "xray binary not found"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)
        output = (res.stdout + "\n" + res.stderr).strip()
        return res.returncode == 0, output
    finally:
        tmp.unlink(missing_ok=True)


def _test_file_config(path: Path) -> tuple[bool, str]:
    try:
        res = run([XRAY_BIN, "run", "-test", "-c", str(path)], timeout=30)
    except FileNotFoundError:
        return False, "xray binary not found"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    output = (res.stdout + "\n" + res.stderr).strip()
    return res.returncode == 0, output


# --------------------------------------------------------------- cloudflared
def _cloudflared_alive(pid: int) -> bool:
    if pid <= 0 or not process.pid_alive(pid):
        return False
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"cloudflared" in raw


def _read_pid(path: Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError, TypeError):
        return 0


def _server_name(hostname: str) -> str:
    return hostname.strip().lower().rstrip(".")


def _valid_public_host(value: str) -> bool:
    host = _server_name(value)
    return bool(host) and len(host) <= 253 and bool(_HOST_RE.fullmatch(host)) and "." in host


def _cloudflared_settings() -> dict:
    mode = (os.environ.get("ENHANCED_CLOUDFLARED_MODE") or "auto").strip().lower()
    token = (
        os.environ.get("ENHANCED_CLOUDFLARED_TOKEN")
        or os.environ.get("CLOUDFLARE_TUNNEL_TOKEN")
        or ""
    ).strip()
    domain = (os.environ.get("ENHANCED_CLOUDFLARED_DOMAIN") or "").strip()
    grpc_domain = (os.environ.get("ENHANCED_CLOUDFLARED_GRPC_DOMAIN") or "").strip()
    hu_domain = (os.environ.get("ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN") or "").strip()
    target = (os.environ.get("ENHANCED_CLOUDFLARED_TARGET") or "direct").strip()
    if target.lower() != "direct":
        target = target.upper()
    else:
        target = "direct"
    return {
        "mode": mode,
        "token": token,
        "domain": domain,
        "grpc_domain": grpc_domain,
        "hu_domain": hu_domain,
        "target": target,
    }


def _cloudflared_routes(settings: dict, variants: list[str]) -> dict:
    domain = settings["domain"]
    routes = {"ws-tls": _server_name(domain)}
    if settings["grpc_domain"]:
        routes["grpc-tls"] = _server_name(settings["grpc_domain"])
    if settings["hu_domain"]:
        routes["httpupgrade-tls"] = _server_name(settings["hu_domain"])
    return {k: v for k, v in routes.items() if k in variants and v}


def _cloudflared_yaml(routes: dict, ports: dict) -> str:
    lines = ["ingress:"]
    for variant in ("ws-tls", "grpc-tls", "httpupgrade-tls"):
        host = routes.get(variant)
        port = ports.get(variant)
        if not host or not port:
            continue
        lines += [
            f"  - hostname: {host}",
            f"    service: https://127.0.0.1:{port}",
            "    originRequest:",
            "      noTLSVerify: true",
        ]
    lines.append("  - service: http_status:404")
    return "\n".join(lines) + "\n"


def _cloudflared_pid_active(root: Path) -> int:
    paths = _paths(root)
    pid = _read_pid(paths["cloudflared_pid"])
    if _cloudflared_alive(pid):
        return pid
    if pid:
        paths["cloudflared_pid"].unlink(missing_ok=True)
    return 0


def _parse_quick_hostname(root: Path) -> str:
    paths = _paths(root)
    try:
        text = paths["cloudflared_log"].read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    matches = list(_TRYCF_RE.finditer(text))
    return matches[-1].group(1) if matches else ""


def cloudflared_control(
    root: Path,
    slots: list[SlotConfig],
    pmap: dict,
    variants: list[str],
    *,
    start: bool = False,
) -> dict:
    root = Path(root)
    paths = _paths(root)
    settings = _cloudflared_settings()
    mode = settings["mode"]
    binary = shutil.which("cloudflared")
    target = settings["target"]
    nodes = {node for node, _ in target_nodes(slots)}
    if target not in nodes:
        target = "direct"
    status = {
        "mode": mode,
        "available": bool(binary),
        "configured": False,
        "active": False,
        "target": target,
        "routes": {},
        "reason": "",
    }
    if mode not in CLOUDFLARED_MODES:
        status["reason"] = (
            f"invalid ENHANCED_CLOUDFLARED_MODE={mode!r}; "
            f"supported: {', '.join(CLOUDFLARED_MODES)}"
        )
        return status
    if mode == "off":
        status["reason"] = "disabled by ENHANCED_CLOUDFLARED_MODE=off"
        return status
    if not binary:
        status["reason"] = "cloudflared not installed"
        return status

    effective = mode
    if mode == "auto":
        token = settings["token"]
        domain = settings["domain"]
        if token and domain:
            effective = "named"
        elif token and not domain:
            status["reason"] = "named tunnel missing ENHANCED_CLOUDFLARED_DOMAIN"
            return status
        elif domain and not token:
            status["reason"] = "named tunnel missing ENHANCED_CLOUDFLARED_TOKEN"
            return status
        else:
            status["reason"] = (
                "cloudflared not configured "
                "(set token+domain for named, or ENHANCED_CLOUDFLARED_MODE=quick)"
            )
            return status

    with file_lock(paths["cloudflared_lock"]):
        _ensure_private_dir(root)
        if effective == "named":
            settings["mode"] = "named"
            token = settings["token"]
            domain = settings["domain"]
            if not token:
                status["configured"] = True
                status["reason"] = "named tunnel missing ENHANCED_CLOUDFLARED_TOKEN"
                return status
            if not domain:
                status["configured"] = True
                status["reason"] = "named tunnel missing ENHANCED_CLOUDFLARED_DOMAIN"
                return status
            for label, value in (
                ("domain", domain),
                ("grpc domain", settings["grpc_domain"]),
                ("httpupgrade domain", settings["hu_domain"]),
            ):
                if value and not _valid_public_host(value):
                    status["reason"] = f"invalid Cloudflare {label}: {value!r}"
                    return status
            if target not in pmap:
                status["reason"] = f"Cloudflare target not configured: {target}"
                return status
            routes = _cloudflared_routes(settings, variants)
            if not routes:
                status["reason"] = "no supported variant available for Cloudflare named tunnel"
                return status
            config_path = paths["cloudflared_config"]
            desired_yaml = _cloudflared_yaml(routes, pmap[target])
            config_changed = _write_text_if_changed(config_path, desired_yaml, mode=0o600)
            status["configured"] = True
            status["routes"] = routes
            pid = _cloudflared_pid_active(root)
            if start:
                if pid and config_changed:
                    process.terminate_pids([pid])
                    pid = 0
                    paths["cloudflared_pid"].unlink(missing_ok=True)
                if not pid:
                    _write_text_if_changed(paths["cloudflared_log"], "", mode=0o600)
                    fd = os.open(
                        paths["cloudflared_log"],
                        os.O_WRONLY | os.O_APPEND | os.O_CREAT,
                        0o600,
                    )
                    os.fchmod(fd, 0o600)
                    env = os.environ.copy()
                    env["TUNNEL_TOKEN"] = token
                    try:
                        with os.fdopen(fd, "ab") as log_fh:
                            proc = subprocess.Popen(
                                [
                                    binary, "tunnel", "--no-autoupdate",
                                    "--config", str(config_path), "run",
                                ],
                                stdin=subprocess.DEVNULL,
                                stdout=log_fh,
                                stderr=subprocess.STDOUT,
                                start_new_session=True,
                                env=env,
                            )
                    except OSError as exc:
                        status["reason"] = f"cloudflared failed to start: {exc}"
                        return status
                    write_text(paths["cloudflared_pid"], f"{proc.pid}\n", mode=0o600)
                    time.sleep(0.3)
                    if _cloudflared_alive(proc.pid):
                        pid = proc.pid
                    else:
                        paths["cloudflared_pid"].unlink(missing_ok=True)
                        status["reason"] = "cloudflared exited during startup"
                        return status
            status["active"] = bool(pid)
            if pid:
                status["pid"] = pid
            else:
                status["reason"] = "named tunnel configured; not started (run enhanced-apply)"
            return status

        # quick mode
        if "ws-tls" not in variants:
            status["configured"] = True
            status["reason"] = "quick tunnel requires ws-tls variant"
            return status
        if target not in pmap or "ws-tls" not in pmap[target]:
            status["reason"] = f"quick tunnel target not configured: {target}"
            return status
        port = pmap[target]["ws-tls"]
        status["configured"] = True
        pid = _cloudflared_pid_active(root)
        if start and not pid:
            _write_text_if_changed(paths["cloudflared_log"], "", mode=0o600)
            fd = os.open(
                paths["cloudflared_log"],
                os.O_WRONLY | os.O_APPEND | os.O_CREAT,
                0o600,
            )
            os.fchmod(fd, 0o600)
            try:
                with os.fdopen(fd, "ab") as log_fh:
                    proc = subprocess.Popen(
                        [
                            binary, "tunnel", "--no-autoupdate",
                            "--no-tls-verify", "--url",
                            f"https://127.0.0.1:{port}",
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=log_fh,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
            except OSError as exc:
                status["reason"] = f"cloudflared failed to start: {exc}"
                return status
            write_text(paths["cloudflared_pid"], f"{proc.pid}\n", mode=0o600)
            deadline = time.time() + 3.0
            while time.time() < deadline:
                if not _cloudflared_alive(proc.pid):
                    break
                if _parse_quick_hostname(root):
                    break
                time.sleep(0.2)
            if _cloudflared_alive(proc.pid):
                pid = proc.pid
            else:
                paths["cloudflared_pid"].unlink(missing_ok=True)
                status["reason"] = "cloudflared quick tunnel exited during startup"
                return status
        status["active"] = bool(pid)
        if pid:
            status["pid"] = pid
            host = _parse_quick_hostname(root)
            if host:
                status["routes"] = {"ws-tls": host}
            else:
                status["reason"] = "quick tunnel active; public hostname pending"
        else:
            status["reason"] = "quick tunnel configured; not started (run enhanced-apply)"
        return status


# ---------------------------------------------------------------------- links
def _q(value: object) -> str:
    return quote(str(value), safe="")


def _vless_uri(uuid_value: str, host: str, port: int, params: list[tuple[str, str]], label: str) -> str:
    query = "&".join(f"{_q(k)}={_q(v)}" for k, v in params)
    return f"vless://{uuid_value}@{host}:{port}?{query}#{quote(label, safe='-._~')}"


def _xhttp_extra() -> dict:
    return {
        "noGRPCHeader": True,
        "headers": {
            "User-Agent": "xray-public-xhttp",
            "tunnl-skip-browser-warning": "1",
        },
    }


def _xhttp_extra_json() -> str:
    return json.dumps(_xhttp_extra(), separators=(",", ":"))


def _local_uri(
    variant: str,
    uuid_value: str,
    node_paths: dict,
    port: int,
    reality: dict,
    label: str,
) -> tuple[str, str]:
    if variant == "ws-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", "localhost"), ("fp", "chrome"), ("alpn", "http/1.1"),
            ("type", "ws"), ("host", "localhost"),
            ("path", node_paths["ws"]), ("allowInsecure", "1"),
        ]
        security = "tls"
    elif variant == "grpc-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", "localhost"), ("fp", "chrome"), ("alpn", "h2"),
            ("type", "grpc"), ("serviceName", node_paths["grpc"]),
            ("mode", "gun"), ("allowInsecure", "1"),
        ]
        security = "tls"
    elif variant == "httpupgrade-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", "localhost"), ("fp", "chrome"), ("alpn", "http/1.1"),
            ("type", "httpupgrade"), ("host", "localhost"),
            ("path", node_paths["httpupgrade"]), ("allowInsecure", "1"),
        ]
        security = "tls"
    elif variant == "xhttp-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", "localhost"), ("fp", "hellogolang"), ("alpn", "http/1.1"),
            ("type", "xhttp"), ("host", "localhost"),
            ("path", node_paths["xhttp"]), ("mode", "auto"),
            ("extra", _xhttp_extra_json()), ("allowInsecure", "1"),
        ]
        security = "tls"
    elif variant == "reality":
        params = [
            ("flow", "xtls-rprx-vision"), ("encryption", "none"),
            ("security", "reality"), ("sni", reality.get("sni", DEFAULT_REALITY_SNI)),
            ("fp", "chrome"), ("pbk", reality.get("public_key", "")),
            ("sid", reality.get("short_id", "")), ("spx", "/"), ("type", "tcp"),
        ]
        security = "reality"
    elif variant == "vision-tls":
        params = [
            ("flow", "xtls-rprx-vision"), ("encryption", "none"),
            ("security", "tls"), ("sni", "localhost"), ("fp", "chrome"),
            ("allowInsecure", "1"), ("type", "tcp"),
        ]
        security = "tls"
    elif variant == "quic":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", "localhost"), ("fp", "chrome"), ("allowInsecure", "1"),
            ("type", "quic"), ("quicSecurity", "none"),
            ("key", ""), ("headerType", "none"),
        ]
        security = "tls"
    else:
        raise ValueError(f"unsupported variant: {variant}")
    return _vless_uri(uuid_value, "127.0.0.1", port, params, label), security


def _cdn_uri(
    variant: str,
    uuid_value: str,
    node_paths: dict,
    host: str,
    label: str,
) -> tuple[str, str]:
    if variant == "ws-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", host), ("fp", "chrome"), ("alpn", "http/1.1"),
            ("type", "ws"), ("host", host), ("path", node_paths["ws"]),
        ]
    elif variant == "grpc-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", host), ("fp", "chrome"), ("alpn", "h2"),
            ("type", "grpc"), ("serviceName", node_paths["grpc"]), ("mode", "gun"),
        ]
    elif variant == "httpupgrade-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", host), ("fp", "chrome"), ("alpn", "http/1.1"),
            ("type", "httpupgrade"), ("host", host),
            ("path", node_paths["httpupgrade"]),
        ]
    elif variant == "xhttp-tls":
        params = [
            ("encryption", "none"), ("security", "tls"),
            ("sni", host), ("fp", "hellogolang"), ("alpn", "http/1.1"),
            ("type", "xhttp"), ("host", host),
            ("path", node_paths["xhttp"]), ("mode", "auto"),
            ("extra", _xhttp_extra_json()),
        ]
    else:
        raise ValueError(f"variant {variant} cannot be exposed through public HTTP ingress")
    return _vless_uri(uuid_value, host, 443, params, label), "tls"


def _slot_healthy(slot: SlotConfig) -> bool:
    from . import links as legacy_links

    return bool(legacy_links._slot_is_healthy(slot, legacy_links.DEFAULT_STALE_AFTER))


def write_enhanced_links(
    workspace: Path | str = DEFAULT_WORKSPACE,
    slots: list[SlotConfig] | None = None,
    state_root: Path | str | None = None,
    *,
    meta: dict | None = None,
) -> tuple[Path, Path, dict]:
    workspace = Path(workspace)
    slots = list(slots or [])
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    root = enhanced_root(state_root)
    paths = _paths(root)
    if meta is None:
        meta = read_dict(paths["meta"])
    if not isinstance(meta, dict) or not meta:
        meta = {
            "schema": ENHANCED_SCHEMA,
            "generated": int(time.time()),
            "config": str(paths["server"]),
            "valid": False,
            "variants": [],
            "omitted": [{
                "node": "all",
                "variant": "all",
                "reason": "enhanced stack not rendered",
            }],
            "tls": {},
            "reality": {},
            "cloudflared": {},
            "port_map": {},
        }
    creds = read_dict(paths["credentials"])
    variants = [v for v in (meta.get("variants") or []) if v in VARIANTS]
    pmap = meta.get("port_map") if isinstance(meta.get("port_map"), dict) else {}
    tls_info = meta.get("tls") if isinstance(meta.get("tls"), dict) else {}
    reality_info = meta.get("reality") if isinstance(meta.get("reality"), dict) else {}
    cloud_info = meta.get("cloudflared") if isinstance(meta.get("cloudflared"), dict) else {}
    cloud_active = bool(cloud_info.get("active"))
    cloud_target = cloud_info.get("target")
    cloud_routes = cloud_info.get("routes") if isinstance(cloud_info.get("routes"), dict) else {}
    generated = meta.get("generated")
    if isinstance(generated, bool) or not isinstance(generated, (int, float)) or not math.isfinite(generated):
        generated = int(time.time())

    omitted: list[dict] = []
    for item in meta.get("omitted") or []:
        if isinstance(item, dict):
            omitted.append({
                "node": str(item.get("node", "all")),
                "variant": str(item.get("variant", "all")),
                "reason": _sanitize_reason(item.get("reason", "omitted")),
            })

    node_rows: list[dict] = []
    ready_nodes: list[tuple[str, dict, dict]] = []
    for node, slot in target_nodes(slots):
        if slot is not None and not _slot_healthy(slot):
            omitted.append({
                "node": node,
                "variant": "all",
                "reason": "slot is not HEALTHY/fresh with a live tunnel",
            })
            continue
        entry = creds.get(node)
        if not isinstance(entry, dict) or not valid_uuid(entry.get("uuid", "")):
            omitted.append({
                "node": node,
                "variant": "all",
                "reason": "missing enhanced credentials",
            })
            continue
        node_paths = entry.get("paths") if isinstance(entry.get("paths"), dict) else {}
        ready_nodes.append((node, entry, node_paths))
        node_ports = pmap.get(node) if isinstance(pmap.get(node), dict) else {}
        for variant in variants:
            port = node_ports.get(variant)
            if not isinstance(port, int) or isinstance(port, bool) or port <= 0:
                continue
            try:
                uri, security = _local_uri(
                    variant, entry["uuid"], node_paths, port, reality_info,
                    f"enhanced-{node.lower()}-{variant}",
                )
            except (KeyError, ValueError) as exc:
                omitted.append({
                    "node": node,
                    "variant": variant,
                    "reason": _sanitize_reason(f"cannot build link: {exc}"),
                })
                continue
            label = f"enhanced-{node.lower()}-{variant}"
            node_rows.append({
                "label": label,
                "node": node.lower(),
                "transport": variant,
                "security": security,
                "exposure": "local",
                "host": "127.0.0.1",
                "port": port,
                "sni": "localhost" if security == "tls" else reality_info.get("sni", ""),
                "uri": uri,
            })
            if (
                cloud_active
                and node == cloud_target
                and variant in cloud_routes
                and isinstance(cloud_routes.get(variant), str)
                and cloud_routes[variant]
            ):
                host = _server_name(cloud_routes[variant])
                cdn_label = f"enhanced-{node.lower()}-{variant}-cdn"
                try:
                    cdn_uri, cdn_security = _cdn_uri(
                        variant, entry["uuid"], node_paths, host, cdn_label,
                    )
                except (KeyError, ValueError) as exc:
                    omitted.append({
                        "node": node,
                        "variant": variant,
                        "reason": _sanitize_reason(f"cannot build CDN link: {exc}"),
                    })
                    continue
                node_rows.append({
                    "label": cdn_label,
                    "node": node.lower(),
                    "transport": variant,
                    "security": cdn_security,
                    "exposure": "cdn",
                    "host": host,
                    "port": 443,
                    "sni": host,
                    "uri": cdn_uri,
                })

    public_info = meta.get("public") if isinstance(meta.get("public"), dict) else {}
    public_hosts = public_info.get("hosts") if isinstance(public_info.get("hosts"), dict) else {}
    public_providers = (
        public_info.get("providers") if isinstance(public_info.get("providers"), dict) else {}
    )
    public_rows: list[dict] = []
    public_links: list[str] = []
    public_omitted: list[dict] = []
    for provider in public_exposure.PROVIDERS:
        provider_info = (
            public_providers.get(provider)
            if isinstance(public_providers.get(provider), dict) else {}
        )
        for variant in variants:
            if variant not in public_exposure.PUBLIC_VARIANTS:
                reason = public_exposure.PUBLIC_VARIANT_OMISSION_REASONS.get(
                    variant,
                    "transport is not compatible with HTTP/WebSocket public tunnels",
                )
                public_omitted.append({
                    "provider": provider,
                    "node": "all",
                    "variant": variant,
                    "reason": _sanitize_reason(reason),
                })
                continue
            if not public_exposure.variant_supported(provider, variant):
                reason = public_exposure.PUBLIC_PROVIDER_OMISSION_REASONS.get(
                    (provider, variant),
                    "transport is not supported by this public tunnel provider",
                )
                public_omitted.append({
                    "provider": provider,
                    "node": "all",
                    "variant": variant,
                    "reason": _sanitize_reason(reason),
                })
                continue
            channel = public_exposure.variant_channel(variant)
            host = public_hosts.get(f"{provider}_{channel}")
            if not isinstance(host, str) or not host:
                if provider_info.get("requested") is False:
                    reason = (
                        public_info.get("reason")
                        or provider_info.get("reason")
                    )
                else:
                    reason = (
                        provider_info.get("reason")
                        or public_info.get("reason")
                    )
                reason = reason or "public tunnel not active"
                public_omitted.append({
                    "provider": provider,
                    "node": "all",
                    "variant": variant,
                    "reason": _sanitize_reason(reason),
                })
                continue
            host = _server_name(host)
            if not _valid_public_host(host):
                public_omitted.append({
                    "provider": provider,
                    "node": "all",
                    "variant": variant,
                    "reason": "invalid public tunnel hostname",
                })
                continue
            for node, entry, node_paths in ready_nodes:
                label = f"{provider}-{node.lower()}-{variant}"
                try:
                    uri, security = _cdn_uri(
                        variant, entry["uuid"], node_paths, host, label,
                    )
                except (KeyError, ValueError) as exc:
                    public_omitted.append({
                        "provider": provider,
                        "node": node,
                        "variant": variant,
                        "reason": _sanitize_reason(f"cannot build public link: {exc}"),
                    })
                    continue
                public_rows.append({
                    "label": label,
                    "provider": provider,
                    "node": node.lower(),
                    "transport": variant,
                    "security": security,
                    "exposure": provider,
                    "host": host,
                    "port": 443,
                    "sni": host,
                    "uri": uri,
                })
                public_links.append(uri)

    # ENHANCED-LINKS.txt is a pure handoff list: one raw vless:// URI per
    # line, no header/omission comments. Metadata belongs in the JSON manifest.
    txt_lines = [row["uri"] for row in node_rows]
    txt_path = int_link_path(workspace)
    json_path = enhanced_json_path(workspace)
    _write_text_if_changed(
        txt_path,
        "\n".join(txt_lines) + ("\n" if txt_lines else ""),
        mode=0o600,
    )
    public_txt_path = public_exposure.public_link_path(workspace)
    if public_links:
        _write_text_if_changed(
            public_txt_path, "\n".join(public_links) + "\n", mode=0o600,
        )
    else:
        public_txt_path.unlink(missing_ok=True)
    manifest = {
        "schema": ENHANCED_SCHEMA,
        "generated": int(generated),
        "config": meta.get("config", ""),
        "valid": bool(meta.get("valid", False)),
        "tls": {
            "cert_sha256": tls_info.get("sha256", ""),
            "sni": tls_info.get("sni", "localhost"),
            "self_signed": bool(tls_info.get("self_signed", True)),
        },
        "reality": {
            "supported": bool(reality_info.get("supported", False)),
            "active": bool(reality_info.get("active", False)),
            "fallback": bool(reality_info.get("fallback", False)),
            "sni": reality_info.get("sni", ""),
            "dest": reality_info.get("dest", ""),
            "public_key": reality_info.get("public_key", ""),
            "short_id": reality_info.get("short_id", ""),
        },
        "transports": variants,
        "omitted": omitted,
        "cloudflared": {
            key: value for key, value in cloud_info.items()
            if key in ("mode", "available", "configured", "active", "target", "routes", "reason")
        },
        "public": {
            "enabled": bool(public_info.get("enabled", False)),
            "active": bool(public_info.get("active", False)),
            "complete": bool(public_info.get("complete", False)),
            "requested": list(public_info.get("requested") or []),
            "proxy_ports": dict(public_info.get("proxy_ports") or {}),
            "hosts": {
                str(key): str(value) for key, value in public_hosts.items()
                if isinstance(key, str) and isinstance(value, str)
            },
            "providers": public_providers,
            "health": (
                public_info.get("health")
                if isinstance(public_info.get("health"), dict) else {}
            ),
            "omitted": public_omitted,
            "reason": (
                _sanitize_reason(public_info["reason"])
                if public_info.get("reason") else ""
            ),
            "txt": str(public_txt_path),
        },
        "nodes": node_rows,
        "links": [row["uri"] for row in node_rows],
        "link_count": len(node_rows),
        "public_nodes": public_rows,
        "public_links": public_links,
        "public_link_count": len(public_links),
    }
    manifest["public"]["artifacts"] = public_artifacts.write_public_artifacts(
        workspace,
        manifest,
        health=(
            public_info.get("health")
            if isinstance(public_info.get("health"), dict) else {}
        ),
    )
    # Subscription views refresh from the same manifest and canonical row
    # order as the provider artifacts above. Tokens persist; only derived
    # payloads and the private URL file change.
    manifest["public"]["subscription"] = (
        public_subscription.write_subscription_artifacts(
            workspace, root, manifest,
        )
    )
    _write_json_if_changed(json_path, manifest, mode=0o600)
    return txt_path, json_path, manifest


# ---------------------------------------------------------------------- render
def render_enhanced(
    slots: list[SlotConfig],
    workspace: Path | str = DEFAULT_WORKSPACE,
    state_root: Path | str | None = None,
) -> dict:
    slots = list(slots)
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    workspace = Path(workspace)
    state_root = Path(state_root)
    root = enhanced_root(state_root)
    paths = _paths(root)
    _ensure_private_dir(root)
    _ensure_private_dir(paths["certs"])
    with file_lock(paths["render_lock"]):
        old_meta = read_dict(paths["meta"])
        creds = ensure_credentials(root, slots)
        tls = ensure_tls_cert(root)
        sni, dest = reality_settings_from_env()
        reality = ensure_reality(root, sni=sni, dest=dest)
        omitted: list[dict] = []
        variants = ["ws-tls", "grpc-tls", "httpupgrade-tls"]
        if reality.get("supported"):
            variants.append("reality")
        else:
            omitted.append({
                "variant": "reality",
                "reason": reality.get("reason", "REALITY unavailable"),
            })
            variants.append("vision-tls")
        variants.append("xhttp-tls")
        cert_path = Path(tls["cert"])
        key_path = Path(tls["key"])

        def build(selected_variants: list[str]) -> dict:
            return build_server_config(
                slots, creds, cert_path, key_path, reality, selected_variants,
            )

        config = build(variants)
        ok, output = _test_config(config, root)
        if not ok and "reality" in variants:
            reason = _sanitize_reason(output)
            variants = [v for v in variants if v != "reality"] + ["vision-tls"]
            reality_for_vision = dict(reality)
            reality_for_vision["supported"] = False
            config = build_server_config(
                slots, creds, cert_path, key_path, reality_for_vision, variants,
            )
            ok, output = _test_config(config, root)
            if ok:
                omitted.append({"variant": "reality", "reason": f"fallback vision-tls: {reason}"})
                reality["supported"] = False
                reality["reason"] = reason
            else:
                reality["supported"] = False
        if not ok:
            raise RuntimeError(
                f"enhanced Xray config rejected: {_sanitize_reason(output)}"
            )
        if "quic" not in variants:
            quic_variants = variants + ["quic"]
            quic_config = build(quic_variants)
            quic_ok, quic_output = _test_config(quic_config, root)
            if quic_ok:
                variants = quic_variants
                config = quic_config
            else:
                omitted.append({
                    "variant": "quic",
                    "reason": "xray run -test rejected quic transport: "
                    + _sanitize_reason(quic_output),
                })
        existing = read_json(paths["server"], None)
        changed = existing != config or not paths["server"].exists()
        if changed:
            write_json(paths["server"], config, mode=0o600)
        else:
            _chmod_private(paths["server"], 0o600)
        generated = old_meta.get("generated") if isinstance(old_meta, dict) else None
        if (
            not changed
            and isinstance(generated, (int, float))
            and not isinstance(generated, bool)
        ):
            generated = int(generated)
        else:
            generated = int(time.time())
        pmap = port_map(slots, variants)
        meta = {
            "schema": ENHANCED_SCHEMA,
            "generated": generated,
            "root": str(root),
            "config": str(paths["server"]),
            "valid": True,
            "variants": variants,
            "omitted": omitted,
            "tls": {
                "cert": str(cert_path),
                "sha256": tls.get("sha256", ""),
                "sni": "localhost",
                "self_signed": True,
            },
            "reality": {
                "supported": bool(reality.get("supported")),
                "active": "reality" in variants,
                "fallback": "vision-tls" in variants and "reality" not in variants,
                "sni": reality.get("sni", sni),
                "dest": reality.get("dest", dest),
                "public_key": reality.get("public_key", ""),
                "short_id": reality.get("short_id", ""),
            },
            "port_map": pmap,
            "quic": {
                "supported": "quic" in variants,
                "reason": next(
                    (item["reason"] for item in omitted if item.get("variant") == "quic"),
                    "",
                ),
            },
        }
        meta["cloudflared"] = cloudflared_control(
            root, slots, pmap, variants, start=False,
        )
        meta["public"] = public_exposure.public_control(
            root, slots, meta, start=False,
        )
        running = bool(process.pids_for_xray(paths["server"]))
        meta["running"] = running
        meta["config_changed"] = changed
        _write_json_if_changed(paths["meta"], meta, mode=0o600)
        txt_path, json_path, manifest = write_enhanced_links(
            workspace, slots, state_root, meta=meta,
        )
        result = dict(meta)
        result["links"] = {
            "txt": str(txt_path),
            "json": str(json_path),
            "count": manifest["link_count"],
            "public_txt": str(public_exposure.public_link_path(workspace)),
            "public_count": manifest["public_link_count"],
            "artifacts": (
                manifest.get("public", {}).get("artifacts", {})
                if isinstance(manifest.get("public"), dict) else {}
            ),
        }
        return result


# --------------------------------------------------------------- process mgmt
def _tcp_port_open(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _start_enhanced_xray(root: Path, config_path: Path, meta: dict) -> int:
    paths = _paths(root)
    fd = os.open(paths["xray_log"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    try:
        with os.fdopen(fd, "ab") as log_fh:
            proc = subprocess.Popen(
                [XRAY_BIN, "run", "-c", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
    except OSError as exc:
        raise RuntimeError(f"cannot start enhanced xray: {exc}") from exc
    first_port = 0
    port_info = meta.get("port_map", {}).get("direct", {})
    for variant in meta.get("variants", []):
        value = port_info.get(variant)
        if isinstance(value, int):
            first_port = value
            break
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if not process.pid_alive(proc.pid):
            raise RuntimeError("enhanced xray exited during startup")
        if not first_port or _tcp_port_open("127.0.0.1", first_port):
            return proc.pid
        time.sleep(0.1)
    raise RuntimeError(f"enhanced xray did not open 127.0.0.1:{first_port}")


def ensure_enhanced(
    workspace: Path | str = DEFAULT_WORKSPACE,
    slots: list[SlotConfig] | None = None,
    state_root: Path | str | None = None,
    *,
    start: bool = True,
    log=print,
) -> dict:
    slots = list(slots or [])
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    meta = render_enhanced(slots, workspace, state_root)
    if not start:
        return meta
    root = enhanced_root(state_root)
    paths = _paths(root)
    config_path = paths["server"]
    pids = process.pids_for_xray(config_path)
    if meta.get("config_changed") and pids:
        process.terminate_pids(pids)
        pids = []
    if not pids:
        try:
            _start_enhanced_xray(root, config_path, meta)
            meta["running"] = True
            meta["error"] = ""
        except Exception as exc:  # noqa: BLE001 - isolated from legacy stack
            meta["running"] = False
            meta["error"] = _sanitize_reason(str(exc))
            meta["cloudflared"] = cloudflared_control(
                root, slots, meta.get("port_map", {}), meta.get("variants", []),
                start=False,
            )
            meta["public"] = public_exposure.public_control(
                root, slots, meta, start=False,
            )
            _write_json_if_changed(paths["meta"], meta, mode=0o600)
            write_enhanced_links(workspace, slots, state_root, meta=meta)
            log(f"[enhanced] xray start failed: {meta['error']}")
            raise RuntimeError(meta["error"]) from exc
    else:
        meta["running"] = True
        meta["error"] = ""
    cloud = cloudflared_control(
        root, slots, meta.get("port_map", {}), meta.get("variants", []), start=True,
    )
    meta["cloudflared"] = cloud
    public = public_exposure.public_control(root, slots, meta, start=True)
    meta["public"] = public
    _write_json_if_changed(paths["meta"], meta, mode=0o600)
    txt_path, json_path, manifest = write_enhanced_links(
        workspace, slots, state_root, meta=meta,
    )
    log(
        f"[enhanced] running={meta['running']} variants={','.join(meta.get('variants', []))} "
        f"links={manifest['link_count']} public_links={manifest['public_link_count']} "
        f"cloudflared={cloud.get('mode')}:{cloud.get('reason') or 'active'} "
        f"public={public.get('active')}:{public.get('reason') or 'active'}"
    )
    result = dict(meta)
    result["links"] = {
        "txt": str(txt_path),
        "json": str(json_path),
        "count": manifest["link_count"],
        "public_txt": str(public_exposure.public_link_path(workspace)),
        "public_count": manifest["public_link_count"],
        "artifacts": (
            manifest.get("public", {}).get("artifacts", {})
            if isinstance(manifest.get("public"), dict) else {}
        ),
    }
    return result


def refresh_enhanced_links(
    workspace: Path | str = DEFAULT_WORKSPACE,
    slots: list[SlotConfig] | None = None,
    state_root: Path | str | None = None,
) -> tuple[Path, Path, dict]:
    slots = list(slots or [])
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    meta = read_dict(_paths(enhanced_root(state_root))["meta"])
    return write_enhanced_links(workspace, slots, state_root, meta=meta)


def stop_enhanced(
    workspace: Path | str = DEFAULT_WORKSPACE,
    state_root: Path | str | None = None,
) -> dict:
    root = enhanced_root(state_root or DEFAULT_STATE_ROOT)
    paths = _paths(root)
    stopped_xray = 0
    stopped_cloudflared = 0
    stopped_public = 0
    if root.exists():
        pids = process.pids_for_xray(paths["server"])
        if pids:
            stopped_xray = len(pids)
            process.terminate_pids(pids)
        pid = _read_pid(paths["cloudflared_pid"])
        if _cloudflared_alive(pid):
            stopped_cloudflared = 1
            process.terminate_pids([pid])
        paths["cloudflared_pid"].unlink(missing_ok=True)
        stopped_public = public_exposure.stop_public(root)
    workspace = Path(workspace)
    int_link_path(workspace).unlink(missing_ok=True)
    enhanced_json_path(workspace).unlink(missing_ok=True)
    public_exposure.public_link_path(workspace).unlink(missing_ok=True)
    public_artifacts.remove_public_artifacts(workspace)
    public_subscription.remove_derived(workspace, root)
    return {
        "xray_stopped": stopped_xray,
        "cloudflared_stopped": stopped_cloudflared,
        "public_stopped": stopped_public,
    }


# --------------------------------------------------------------------- status
def _mode(path: Path) -> int | None:
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


def status_enhanced(
    slots: list[SlotConfig] | None = None,
    workspace: Path | str = DEFAULT_WORKSPACE,
    state_root: Path | str | None = None,
) -> dict:
    slots = list(slots or [])
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    workspace = Path(workspace)
    root = enhanced_root(state_root)
    paths = _paths(root)
    meta = read_dict(paths["meta"])
    config_path = paths["server"]
    pids = process.pids_for_xray(config_path) if config_path.exists() else []
    cloud = meta.get("cloudflared") if isinstance(meta.get("cloudflared"), dict) else {}
    public = public_exposure.public_control(root, slots, meta, start=False)
    txt_path = int_link_path(workspace)
    json_path = enhanced_json_path(workspace)
    public_txt_path = public_exposure.public_link_path(workspace)
    manifest = read_dict(json_path)
    txt_lines = []
    public_lines = []
    try:
        txt_lines = [
            line for line in txt_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.startswith("vless://")
        ]
    except OSError:
        pass
    try:
        public_lines = [
            line for line in public_txt_path.read_text(
                encoding="utf-8", errors="replace",
            ).splitlines()
            if line.startswith("vless://")
        ]
    except OSError:
        pass
    artifact_status: dict[str, dict] = {}
    for name, path in public_artifacts.artifact_paths(workspace).items():
        artifact_lines: list[str] = []
        try:
            artifact_lines = [
                line for line in path.read_text(
                    encoding="utf-8", errors="replace",
                ).splitlines()
                if line.startswith("vless://")
            ]
        except OSError:
            pass
        artifact_status[name] = {
            "path": str(path),
            "present": path.exists(),
            "count": len(artifact_lines),
            "mode": oct(_mode(path)) if _mode(path) is not None else None,
        }
    subscription = public_subscription.status(workspace, root, public, manifest)
    return {
        "root": str(root),
        "root_mode": oct(_mode(root)) if _mode(root) is not None else None,
        "config": str(config_path),
        "config_present": config_path.exists(),
        "config_mode": oct(_mode(config_path)) if _mode(config_path) is not None else None,
        "valid": bool(meta.get("valid", False)),
        "running": bool(pids),
        "variants": meta.get("variants", []),
        "omitted": meta.get("omitted", []),
        "subscription": subscription,
        "tls": {
            "cert_sha256": (meta.get("tls") or {}).get("sha256", "")
            if isinstance(meta.get("tls"), dict) else "",
            "self_signed": True,
        },
        "reality": meta.get("reality", {}),
        "quic": meta.get("quic", {}),
        "cloudflared": cloud,
        "public": public,
        "links": {
            "txt": str(txt_path),
            "txt_present": txt_path.exists(),
            "txt_count": len(txt_lines),
            "json": str(json_path),
            "json_present": json_path.exists(),
            "json_count": manifest.get("link_count", 0) if isinstance(manifest, dict) else 0,
            "public_txt": str(public_txt_path),
            "public_txt_present": public_txt_path.exists(),
            "public_count": len(public_lines),
            "artifacts": artifact_status,
        },
        "tcp443_policy_default": normalize_tcp443_policy(
            os.environ.get("VPN_SLOT_TCP443_POLICY")
        ),
        "tcp443_policies": {
            slot.country: slot.tcp443_policy for slot in slots
        },
    }


# --------------------------------------------------------------------- verify
def _reserved_legacy_ports(slots: list[SlotConfig]) -> set[int]:
    # Exact legacy direct/slot ingress, namespace SOCKS, probe and test-mode
    # ports, plus the livecheck/verify client SOCKS/DNS ports.
    ports = {10000} | set(range(22000, 22400))
    for slot in slots:
        ports.update({
            slot.xray_port,
            slot.xray_port + 1000,
            slot.socks_port,
            slot.socks_port + 1000,
            slot.xray_port + 800,       # default probe base 10900 + index
            slot.xray_port + 1800,      # test-mode probe base 11900 + index
        })
    return ports


def _verify_routing(config: dict, slots: list[SlotConfig], variants: list[str]) -> tuple[bool, str]:
    inbounds = config.get("inbounds")
    outbounds = config.get("outbounds")
    routing = config.get("routing")
    if not isinstance(inbounds, list) or not isinstance(outbounds, list) or not isinstance(routing, dict):
        return False, "config is missing inbounds/outbounds/routing"
    rules = routing.get("rules")
    if not isinstance(rules, list):
        return False, "routing.rules missing"
    outbound_by_tag = {
        o.get("tag"): o for o in outbounds if isinstance(o, dict) and isinstance(o.get("tag"), str)
    }
    if not isinstance(outbounds[0], dict) or outbounds[0].get("protocol") != "blackhole":
        return False, "first outbound is not blackhole"
    direct_tags = {f"enh-direct-{v}" for v in variants}
    slot_outbounds: dict[str, str] = {}
    for slot in slots:
        tag = f"slot-{slot.country.lower()}-socks"
        outbound = outbound_by_tag.get(tag)
        if not isinstance(outbound, dict):
            return False, f"missing outbound {tag}"
        settings = outbound.get("settings")
        servers = settings.get("servers") if isinstance(settings, dict) else None
        if not isinstance(servers, list) or not servers:
            return False, f"{tag} has no servers"
        server = servers[0] if isinstance(servers[0], dict) else {}
        if server.get("address") != slot.ns_ip or server.get("port") != slot.socks_port:
            return False, f"{tag} does not target {slot.ns_ip}:{slot.socks_port}"
        slot_outbounds[slot.country.upper()] = tag
    seen_tags = set()
    for inbound in inbounds:
        if not isinstance(inbound, dict):
            return False, "malformed inbound"
        if inbound.get("listen") != "127.0.0.1":
            return False, f"inbound {inbound.get('tag')} is not loopback-only"
        tag = inbound.get("tag")
        if not isinstance(tag, str) or tag in seen_tags:
            return False, f"duplicate or missing inbound tag {tag!r}"
        seen_tags.add(tag)
        if inbound.get("protocol") != "vless":
            return False, f"inbound {tag} protocol is not vless"
    routed: dict[str, str] = {}
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        tags = rule.get("inboundTag")
        target = rule.get("outboundTag")
        if not isinstance(tags, list) or not isinstance(target, str):
            continue
        for tag in tags:
            if isinstance(tag, str) and tag in seen_tags:
                routed[tag] = target
    for tag in direct_tags:
        if tag not in seen_tags:
            return False, f"missing direct inbound {tag}"
        if routed.get(tag) != "direct-freedom":
            return False, f"direct inbound {tag} is not routed to freedom"
    for slot in slots:
        expected = slot_outbounds[slot.country.upper()]
        for variant in variants:
            tag = f"enh-{slot.country.lower()}-{variant}"
            if tag not in seen_tags:
                return False, f"missing slot inbound {tag}"
            if routed.get(tag) != expected:
                return False, f"slot inbound {tag} routed to {routed.get(tag)!r}, expected {expected}"
    return True, "slot inbounds route only to their namespace SOCKS; direct routes to freedom; unmatched defaults to blackhole"


def _tls_client_settings(tls_sha: str) -> dict:
    settings = {
        "serverName": "localhost",
        "fingerprint": "chrome",
    }
    if tls_sha:
        # Xray 26.x removed allowInsecure in favour of exact certificate
        # pinning; the self-signed local certificate hash is public metadata.
        settings["pinnedPeerCertSha256"] = tls_sha
    return settings


def _client_config_for_variant(
    variant: str,
    uuid_value: str,
    node_paths: dict,
    port: int,
    socks_port: int,
    reality: dict,
    tls_sha: str = "",
) -> dict:
    user = {"id": uuid_value, "encryption": "none"}
    if variant in ("reality", "vision-tls"):
        user["flow"] = "xtls-rprx-vision"
    outbound = {
        "tag": "vless-out",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": port,
                "users": [user],
            }]
        },
    }
    if variant == "ws-tls":
        outbound["streamSettings"] = {
            "network": "ws",
            "security": "tls",
            "tlsSettings": {
                **_tls_client_settings(tls_sha),
                "alpn": ["http/1.1"],
            },
            "wsSettings": {"path": node_paths["ws"], "headers": {"Host": "localhost"}},
        }
    elif variant == "grpc-tls":
        outbound["streamSettings"] = {
            "network": "grpc",
            "security": "tls",
            "tlsSettings": _tls_client_settings(tls_sha),
            "grpcSettings": {"serviceName": node_paths["grpc"]},
        }
    elif variant == "httpupgrade-tls":
        outbound["streamSettings"] = {
            "network": "httpupgrade",
            "security": "tls",
            "tlsSettings": {
                **_tls_client_settings(tls_sha),
                "alpn": ["http/1.1"],
            },
            "httpupgradeSettings": {
                "path": node_paths["httpupgrade"],
                "host": "localhost",
            },
        }
    elif variant == "xhttp-tls":
        outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                **_tls_client_settings(tls_sha),
                "fingerprint": "hellogolang",
                "alpn": ["http/1.1"],
            },
            "xhttpSettings": {
                "host": "localhost",
                "path": node_paths["xhttp"],
                "mode": "auto",
                "extra": _xhttp_extra(),
            },
        }
    elif variant == "reality":
        outbound["streamSettings"] = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": reality.get("sni", DEFAULT_REALITY_SNI),
                "fingerprint": "chrome",
                "publicKey": reality.get("public_key", ""),
                "shortId": reality.get("short_id", ""),
                "spiderX": "/",
            },
        }
    elif variant == "vision-tls":
        outbound["streamSettings"] = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": _tls_client_settings(tls_sha),
        }
    elif variant == "quic":
        outbound["streamSettings"] = {
            "network": "quic",
            "security": "tls",
            "tlsSettings": _tls_client_settings(tls_sha),
            "quicSettings": {
                "security": "none",
                "key": "",
                "header": {"type": "none"},
            },
        }
    else:
        raise ValueError(f"unsupported variant: {variant}")
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [outbound],
    }

def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _smoke_variant(
    variant: str,
    uuid_value: str,
    node_paths: dict,
    port: int,
    reality: dict,
    *,
    tls_sha: str = "",
    url: str = "https://api.ipify.org",
) -> dict:
    row = {"variant": variant, "ok": False, "http_code": 0, "error": ""}
    socks_port = _free_port()
    with tempfile.TemporaryDirectory(prefix="vpnslots-enhanced-smoke-") as tmp:
        config_path = Path(tmp) / "client.json"
        write_json(
            config_path,
            _client_config_for_variant(
                variant, uuid_value, node_paths, port, socks_port, reality,
                tls_sha,
            ),
            mode=0o600,
        )
        ok, output = _test_file_config(config_path)
        if not ok:
            row["error"] = f"client config rejected: {_sanitize_reason(output)}"
            return row
        log_path = Path(tmp) / "client.log"
        log_path.touch(mode=0o600)
        env = {k: v for k, v in os.environ.items() if k.lower() not in (
            "http_proxy", "https_proxy", "all_proxy",
        )}
        try:
            with open(log_path, "ab") as log_fh:
                proc = subprocess.Popen(
                    [XRAY_BIN, "run", "-c", str(config_path)],
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
        except OSError as exc:
            row["error"] = f"client start failed: {exc}"
            return row
        try:
            deadline = time.time() + 3.0
            ready = False
            while time.time() < deadline:
                if not process.pid_alive(proc.pid):
                    break
                if _tcp_port_open("127.0.0.1", socks_port):
                    ready = True
                    break
                time.sleep(0.1)
            if not ready:
                row["error"] = "client SOCKS listener did not open"
                return row
            try:
                curl = subprocess.run(
                    [
                        "curl", "-sS", "--socks5-hostname",
                        f"127.0.0.1:{socks_port}", "-m", "20",
                        "-o", "/dev/null", "-w", "%{http_code}", url,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=25,
                    env=env,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                row["error"] = _sanitize_reason(str(exc))
                return row
            code = curl.stdout.strip()
            try:
                row["http_code"] = int(code) if code else 0
            except ValueError:
                row["http_code"] = 0
            if curl.returncode == 0 and row["http_code"] > 0:
                row["ok"] = True
            else:
                row["error"] = _sanitize_reason(curl.stderr or f"curl rc={curl.returncode}")
            return row
        finally:
            try:
                os.killpg(os.getpgid(proc.pid), 15)
            except OSError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass


def verify_enhanced(
    slots: list[SlotConfig],
    workspace: Path | str = DEFAULT_WORKSPACE,
    state_root: Path | str | None = None,
    *,
    smoke: bool = False,
) -> dict:
    slots = list(slots)
    if state_root is None:
        state_root = slots[0].state_root if slots else DEFAULT_STATE_ROOT
    workspace = Path(workspace)
    state_root = Path(state_root)
    root = enhanced_root(state_root)
    paths = _paths(root)
    checks: list[dict] = []

    def add(name: str, ok: bool, detail: str, **extra) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail, **extra})

    root_mode = _mode(root)
    add(
        "private_state_dir",
        root_mode == 0o700,
        f"{root} mode={oct(root_mode) if root_mode is not None else 'missing'} (expected 0o700)",
    )
    private_files = {
        "credentials": paths["credentials"],
        "reality": paths["reality"],
        "server": paths["server"],
        "meta": paths["meta"],
        "cert": paths["cert"],
        "key": paths["key"],
    }
    bad_modes = []
    for name, path in private_files.items():
        if not path.exists():
            bad_modes.append(f"{name}:missing")
            continue
        mode = _mode(path)
        if mode != 0o600:
            bad_modes.append(f"{name}:{oct(mode) if mode is not None else '?'}")
    add(
        "private_files",
        not bad_modes,
        "all enhanced state files are mode 600" if not bad_modes else ", ".join(bad_modes),
    )

    config_path = paths["server"]
    ok, output = _test_file_config(config_path) if config_path.exists() else (
        False, "config missing",
    )
    add(
        "xray_config_test",
        ok,
        f"xray run -test {'passed' if ok else 'failed: ' + _sanitize_reason(output)}",
    )

    meta = read_dict(paths["meta"])
    variants = [v for v in (meta.get("variants") or []) if v in VARIANTS]
    config_data = read_dict(config_path) if config_path.exists() else {}
    routing_ok, routing_detail = _verify_routing(config_data, slots, variants)
    add("routing_isolation", routing_ok, routing_detail)

    reserved = _reserved_legacy_ports(slots)
    ports = [
        port for node_ports in (meta.get("port_map") or {}).values()
        if isinstance(node_ports, dict) for port in node_ports.values()
        if isinstance(port, int) and not isinstance(port, bool)
    ]
    collisions = sorted(set(ports) & reserved)
    legacy_configs = {
        Path("/var/lib/vpn-slots/xray.json"),
        Path("/usr/local/etc/xray/config.json"),
    }
    config_path_ok = (
        config_path == root / "server.json"
        and config_path not in legacy_configs
        and root.name == ENHANCED_DIR_NAME
    )
    ports_ok = bool(ports) and len(set(ports)) == len(ports) and not collisions
    add(
        "state_and_port_isolation",
        config_path_ok and ports_ok,
        (
            f"state={root}, ports={sorted(set(ports))}"
            if config_path_ok and ports_ok
            else f"config_path_ok={config_path_ok}, unique_ports={len(set(ports)) == len(ports)}, collisions={collisions}"
        ),
    )

    txt_path = int_link_path(workspace)
    json_path = enhanced_json_path(workspace)
    manifest = read_dict(json_path)
    links_ok = (
        txt_path.exists()
        and _mode(txt_path) == 0o600
        and json_path.exists()
        and _mode(json_path) == 0o600
        and manifest.get("schema") == ENHANCED_SCHEMA
    )
    txt_lines: list[str] = []
    try:
        if txt_path.exists():
            txt_lines = txt_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        links_ok = False
    manifest_links = manifest.get("links") if isinstance(manifest.get("links"), list) else []
    txt_pure = all(line.startswith("vless://") for line in txt_lines)
    links_ok = links_ok and txt_pure and txt_lines == manifest_links
    secret_leak = False
    for path in (txt_path, json_path):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            secret_leak = secret_leak or any(marker in text for marker in _SECRET_MARKERS)
        except OSError:
            links_ok = False
    add(
        "enhanced_links_private",
        links_ok and not secret_leak,
        (
            f"txt={txt_path} ({len(txt_lines)} pure vless links), json={json_path}"
            if links_ok and not secret_leak
            else f"links_ok={links_ok}, txt_pure={txt_pure}, secret_marker={secret_leak}"
        ),
    )

    public_paths = public_exposure.public_paths(root)
    public_dir = public_paths["root"]
    public_bad: list[str] = []
    if public_dir.exists():
        dir_mode = _mode(public_dir)
        if dir_mode != 0o700:
            public_bad.append(
                f"dir:{oct(dir_mode) if dir_mode is not None else '?'}"
            )
        for path in sorted(public_dir.rglob("*")):
            mode = _mode(path)
            if path.is_dir():
                if mode != 0o700:
                    public_bad.append(
                        f"{path.relative_to(public_dir)}:{oct(mode) if mode is not None else '?'}"
                    )
            elif path.is_file() and mode != 0o600:
                public_bad.append(
                    f"{path.relative_to(public_dir)}:{oct(mode) if mode is not None else '?'}"
                )
    add(
        "public_state_private",
        not public_bad,
        (
            "public exposure state is mode 700/600"
            if not public_bad
            else ", ".join(public_bad)
        ),
    )

    loopback_bad: list[str] = []
    conf_path = public_paths["nginx_conf"]
    if conf_path.exists():
        try:
            conf_lines = conf_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            conf_lines = []
        for line in conf_lines:
            stripped = line.strip()
            if not stripped.startswith("listen "):
                continue
            if not re.fullmatch(
                r"listen 127\.0\.0\.1:1150[0-2]( http2| ssl http2)?;",
                stripped,
            ):
                loopback_bad.append(stripped)
    add(
        "public_proxy_loopback",
        not loopback_bad,
        (
            "public proxy only listens on 127.0.0.1:11500-11502"
            if not loopback_bad
            else "unexpected listen directives: " + ", ".join(loopback_bad)
        ),
    )

    public_txt_path = public_exposure.public_link_path(workspace)
    public_manifest_links = (
        manifest.get("public_links") if isinstance(manifest.get("public_links"), list) else []
    )
    public_txt_lines: list[str] = []
    public_links_ok = True
    if public_txt_path.exists():
        try:
            public_txt_lines = public_txt_path.read_text(
                encoding="utf-8", errors="replace",
            ).splitlines()
        except OSError:
            public_links_ok = False
        public_links_ok = (
            public_links_ok
            and _mode(public_txt_path) == 0o600
            and all(line.startswith("vless://") for line in public_txt_lines)
            and public_txt_lines == public_manifest_links
        )
    else:
        public_links_ok = not public_manifest_links
    public_secret_leak = False
    if public_txt_path.exists():
        try:
            public_text = public_txt_path.read_text(encoding="utf-8", errors="replace")
            public_secret_leak = any(marker in public_text for marker in _SECRET_MARKERS)
        except OSError:
            public_links_ok = False
    add(
        "public_links_private",
        public_links_ok and not public_secret_leak,
        (
            f"{public_txt_path} ({len(public_txt_lines)} pure public vless links)"
            if public_links_ok and not public_secret_leak
            else (
                f"public_links_ok={public_links_ok}, "
                f"secret_marker={public_secret_leak}"
            )
        ),
    )

    artifact_paths = public_artifacts.artifact_paths(workspace)
    expected_provider_counts: dict[str, int] = {}
    for provider in public_exposure.PROVIDERS:
        expected_provider_counts[provider] = len([
            row for row in (manifest.get("public_nodes") or [])
            if isinstance(row, dict)
            and row.get("provider") == provider
            and isinstance(row.get("uri"), str)
            and row["uri"].startswith("vless://")
        ])
    artifact_bad: list[str] = []
    artifact_secret = False
    artifact_text: dict[str, str] = {}
    artifact_lines: dict[str, list[str]] = {}
    for name, path in artifact_paths.items():
        if not path.exists():
            artifact_bad.append(f"{name}:missing")
            continue
        mode = _mode(path)
        if mode != 0o600:
            artifact_bad.append(
                f"{name}:{oct(mode) if mode is not None else '?'}"
            )
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            artifact_bad.append(f"{name}:unreadable")
            continue
        artifact_text[name] = text
        if (
            any(marker in text for marker in _SECRET_MARKERS)
            or "allowInsecure" in text
        ):
            artifact_secret = True
        if name == "metadata":
            continue
        lines = text.splitlines()
        artifact_lines[name] = lines
        if not all(line.startswith("vless://") for line in lines):
            artifact_bad.append(f"{name}:non-vless")
    for provider in public_exposure.PROVIDERS:
        lines = artifact_lines.get(provider, [])
        if len(lines) != expected_provider_counts[provider]:
            artifact_bad.append(
                f"{provider}:{len(lines)}!={expected_provider_counts[provider]}"
            )
    all_artifact_lines = artifact_lines.get("all", [])
    expected_total = sum(expected_provider_counts.values())
    if len(all_artifact_lines) != expected_total:
        artifact_bad.append(f"all:{len(all_artifact_lines)}!={expected_total}")
    ordered_artifact_lines: list[str] = []
    for provider in public_exposure.PROVIDERS:
        ordered_artifact_lines.extend(artifact_lines.get(provider, []))
    if all_artifact_lines != ordered_artifact_lines:
        artifact_bad.append("all:order")
    add(
        "public_artifacts_private",
        not artifact_bad and not artifact_secret,
        (
            f"provider files {expected_provider_counts} total={expected_total}, "
            "mode 600, pure vless, no allowInsecure"
            if not artifact_bad and not artifact_secret
            else (
                f"bad={artifact_bad}, "
                f"secret_or_allowInsecure={artifact_secret}"
            )
        ),
    )

    metadata_bad: list[str] = []
    metadata_text = artifact_text.get("metadata", "")
    metadata: dict = {}
    if not metadata_text:
        metadata_bad.append("missing")
    else:
        try:
            loaded = json.loads(metadata_text)
        except ValueError:
            loaded = None
        if not isinstance(loaded, dict):
            metadata_bad.append("invalid-json")
        else:
            metadata = loaded
            if metadata.get("schema") != public_artifacts.ARTIFACT_SCHEMA:
                metadata_bad.append("schema")
            if metadata.get("total_links") != expected_total:
                metadata_bad.append(
                    f"total_links:{metadata.get('total_links')}!={expected_total}"
                )
            provider_meta = (
                metadata.get("providers")
                if isinstance(metadata.get("providers"), dict) else {}
            )
            for provider in public_exposure.PROVIDERS:
                item = (
                    provider_meta.get(provider)
                    if isinstance(provider_meta.get(provider), dict) else {}
                )
                if item.get("count") != expected_provider_counts[provider]:
                    metadata_bad.append(f"{provider}_count")
            if (
                "vless://" in metadata_text
                or "allowInsecure" in metadata_text
                or _UUID_RE.search(metadata_text)
                or any(marker in metadata_text for marker in _SECRET_MARKERS)
            ):
                metadata_bad.append("secret_or_uri_leak")
    add(
        "public_metadata_private",
        not metadata_bad,
        (
            f"metadata.json total_links={metadata.get('total_links')} secret-free"
            if not metadata_bad
            else "metadata problems: " + ", ".join(metadata_bad)
        ),
    )

    subscription_paths = public_paths
    tokens_path = subscription_paths["subscription_tokens"]
    tokens_data = read_dict(tokens_path)
    raw_tokens = (
        tokens_data.get("tokens")
        if isinstance(tokens_data.get("tokens"), dict) else {}
    )
    tokens: dict[str, str] = {}
    subscription_private_bad: list[str] = []
    if not tokens_path.exists():
        subscription_private_bad.append("tokens:missing")
    else:
        token_mode = _mode(tokens_path)
        if token_mode != 0o600:
            subscription_private_bad.append(
                f"tokens:{oct(token_mode) if token_mode is not None else '?'}"
            )
        if tokens_data.get("schema") != public_subscription.TOKEN_SCHEMA:
            subscription_private_bad.append("tokens:schema")
        if set(raw_tokens) != set(public_subscription.VIEWS):
            subscription_private_bad.append("tokens:views")
        seen_tokens: set[str] = set()
        for view in public_subscription.VIEWS:
            value = raw_tokens.get(view)
            if (
                not isinstance(value, str)
                or not public_subscription.TOKEN_RE.fullmatch(value)
            ):
                subscription_private_bad.append(f"tokens:{view}:invalid")
                continue
            if value in seen_tokens:
                subscription_private_bad.append(f"tokens:{view}:duplicate")
                continue
            seen_tokens.add(value)
            tokens[view] = value
    for key in ("subscription_root", "subscription_www", "subscription_views"):
        directory = subscription_paths[key]
        if not directory.is_dir():
            subscription_private_bad.append(f"{key}:missing")
        else:
            directory_mode = _mode(directory)
            if directory_mode != 0o700:
                subscription_private_bad.append(
                    f"{key}:{oct(directory_mode) if directory_mode is not None else '?'}"
                )
    rows = public_subscription.ordered_rows(manifest)
    expected_views = {
        provider: [row["uri"] for row in rows.get(provider, [])]
        for provider in public_exposure.PROVIDERS
    }
    expected_views["all"] = [
        uri
        for provider in public_exposure.PROVIDERS
        for uri in expected_views[provider]
    ]
    subscription_counts: dict[str, int] = {}
    if len(tokens) == len(public_subscription.VIEWS):
        views_dir = subscription_paths["subscription_views"]
        for view in public_subscription.VIEWS:
            payload_path = views_dir / tokens[view]
            expected_lines = expected_views[view]
            subscription_counts[view] = len(expected_lines)
            if not expected_lines:
                if payload_path.exists():
                    subscription_private_bad.append(f"{view}:should-be-absent")
                continue
            if not payload_path.exists():
                subscription_private_bad.append(f"{view}:missing")
                continue
            payload_mode = _mode(payload_path)
            if payload_mode != 0o600:
                subscription_private_bad.append(
                    f"{view}:{oct(payload_mode) if payload_mode is not None else '?'}"
                )
            try:
                raw_payload = payload_path.read_text(encoding="ascii")
            except (OSError, UnicodeError):
                subscription_private_bad.append(f"{view}:unreadable")
                continue
            expected_bytes = ("\n".join(expected_lines) + "\n").encode("utf-8")
            expected_encoded = base64.b64encode(expected_bytes).decode("ascii")
            if raw_payload != expected_encoded:
                subscription_private_bad.append(f"{view}:mismatch")
        if views_dir.is_dir():
            allowed_names = set(tokens.values())
            for entry in views_dir.iterdir():
                if entry.name not in allowed_names:
                    subscription_private_bad.append("views:stale-entry")
                    break
    add(
        "public_subscription_views",
        not subscription_private_bad,
        (
            f"tokens/views private; decoded counts={subscription_counts}"
            if not subscription_private_bad
            else "subscription view problems: "
            + ", ".join(subscription_private_bad)
        ),
    )

    subscription_public = (
        manifest.get("public")
        if isinstance(manifest.get("public"), dict) else {}
    )
    subscription_ready = public_subscription.readiness(subscription_public)
    url_file = public_subscription.subscription_url_path(workspace)
    url_bad: list[str] = []
    if subscription_ready["available"]:
        if len(tokens) != len(public_subscription.VIEWS):
            url_bad.append("tokens")
        else:
            expected_urls = [
                f"https://{subscription_ready['host']}/sub/{tokens[view]}"
                for view in public_subscription.VIEWS
            ]
            if not url_file.exists():
                url_bad.append("missing")
            else:
                url_mode = _mode(url_file)
                if url_mode != 0o600:
                    url_bad.append(
                        f"mode:{oct(url_mode) if url_mode is not None else '?'}"
                    )
                try:
                    url_text = url_file.read_text(encoding="utf-8")
                except OSError:
                    url_text = ""
                if url_text != "\n".join(expected_urls) + "\n":
                    url_bad.append("mismatch")
    elif url_file.exists():
        url_bad.append("stale")
    add(
        "public_subscription_url_private",
        not url_bad,
        (
            "private URL file matches current srvus hostname"
            if subscription_ready["available"] and not url_bad
            else (
                f"subscription not ready ({subscription_ready['reason']}); no URL file"
                if not subscription_ready["available"] and not url_bad
                else "subscription URL problems: " + ", ".join(url_bad)
            )
        ),
    )

    proxy_bad: list[str] = []
    subscription_conf = ""
    if conf_path.exists():
        try:
            subscription_conf = conf_path.read_text(
                encoding="utf-8", errors="replace",
            )
        except OSError:
            subscription_conf = ""
        required_snippets = (
            "limit_req_zone $uri zone=subscription_path:",
            "location ~ \"/sub/[A-Za-z0-9_-]{43}$\" {",
            f"root {subscription_paths['subscription_www']};",
            "try_files $uri =404;",
            "default_type text/plain;",
            "charset utf-8;",
            'add_header Cache-Control "no-store" always;',
            'add_header Profile-Update-Interval "1" always;',
            "limit_req zone=subscription_path burst=10 nodelay;",
            "limit_req_status 429;",
            "access_log off;",
            "error_log /dev/null crit;",
            "if ($request_method !~ ^(GET|HEAD)$) { return 405; }",
        )
        for snippet in required_snippets:
            if snippet not in subscription_conf:
                proxy_bad.append("missing-directive")
                break
        if any(
            token and token in subscription_conf
            for token in tokens.values()
        ):
            proxy_bad.append("token-in-config")
    add(
        "public_subscription_proxy",
        not proxy_bad,
        (
            "subscription route enforces headers, rate limit, 405/404 and log suppression"
            if not proxy_bad
            else "subscription proxy problems: " + ", ".join(proxy_bad)
            if subscription_conf
            else "nginx config not rendered yet"
        ),
    )

    secret_bad: list[str] = []
    token_values = [
        tokens[view] for view in public_subscription.VIEWS if view in tokens
    ]
    scan_targets: list[tuple[str, Path]] = []
    for label, path in (
        ("manifest", enhanced_json_path(workspace)),
        ("metadata", public_artifacts.artifact_paths(workspace)["metadata"]),
    ):
        if path.exists():
            scan_targets.append((label, path))
    if public_dir.exists():
        for path in sorted(public_dir.rglob("*")):
            if not path.is_file():
                continue
            try:
                relative = path.relative_to(public_dir).as_posix()
            except ValueError:
                continue
            if relative.startswith("subscription/"):
                continue
            scan_targets.append((f"public/{relative}", path))
    scanned_paths = {path for _, path in scan_targets}
    for base, label in ((state_root, "state-log"), (workspace, "workspace-log")):
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.log")):
            if not path.is_file() or path in scanned_paths:
                continue
            try:
                relative = path.relative_to(base).as_posix()
            except ValueError:
                continue
            if relative.startswith("public/"):
                continue
            scan_targets.append((f"{label}/{relative}", path))
            scanned_paths.add(path)
    for label, path in scan_targets:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(token and token in text for token in token_values):
            secret_bad.append(f"token-in:{label}")
    status_text = json.dumps(status_enhanced(slots, workspace, state_root))
    if any(token and token in status_text for token in token_values):
        secret_bad.append("token-in:status")
    if "/sub/" in status_text:
        secret_bad.append("url-in:status")
    add(
        "public_subscription_secret_hygiene",
        not secret_bad,
        (
            "no subscription tokens or URLs in logs, state, metadata, manifest or status"
            if not secret_bad
            else "subscription secret hygiene problems: " + ", ".join(secret_bad)
        ),
    )

    xhttp_bad: list[str] = []
    xhttp_seen = 0
    for line in all_artifact_lines:
        query = parse_qs(urlparse(line).query)
        if (query.get("type") or [""])[0] != "xhttp":
            continue
        xhttp_seen += 1
        if (query.get("mode") or [""])[0] not in (
            "auto", "packet-up", "stream-up", "stream-one",
        ):
            xhttp_bad.append("mode")
        extra_raw = (query.get("extra") or [""])[0]
        try:
            extra = json.loads(extra_raw)
        except ValueError:
            xhttp_bad.append("extra-json")
            continue
        headers = extra.get("headers") if isinstance(extra, dict) else None
        if not isinstance(extra, dict) or extra.get("noGRPCHeader") is not True:
            xhttp_bad.append("noGRPCHeader")
        if not isinstance(headers, dict):
            xhttp_bad.append("headers")
        else:
            if headers.get("User-Agent") != "xray-public-xhttp":
                xhttp_bad.append("User-Agent")
            if headers.get("tunnl-skip-browser-warning") != "1":
                xhttp_bad.append("tunnl-skip-browser-warning")
    add(
        "public_xhttp_headers",
        not xhttp_bad,
        (
            f"{xhttp_seen} XHTTP links retain noGRPCHeader and required headers"
            if not xhttp_bad
            else "XHTTP header problems: " + ", ".join(sorted(set(xhttp_bad)))
        ),
    )

    pids = process.pids_for_xray(config_path) if config_path.exists() else []
    running = bool(pids)
    add(
        "enhanced_xray_running",
        running or not smoke,
        f"running pid(s)={pids}" if running else "not running",
    )

    smoke_rows: list[dict] = []
    if smoke:
        if not running:
            add("loopback_smoke", False, "enhanced xray is not running; run enhanced-apply first")
        else:
            creds = read_dict(paths["credentials"])
            entry = creds.get("direct") if isinstance(creds.get("direct"), dict) else {}
            node_paths = entry.get("paths") if isinstance(entry.get("paths"), dict) else {}
            pmap = meta.get("port_map") if isinstance(meta.get("port_map"), dict) else {}
            direct_ports = pmap.get("direct") if isinstance(pmap.get("direct"), dict) else {}
            reality_info = meta.get("reality") if isinstance(meta.get("reality"), dict) else {}
            tls_info = meta.get("tls") if isinstance(meta.get("tls"), dict) else {}
            tls_sha = tls_info.get("sha256", "") if isinstance(tls_info.get("sha256"), str) else ""
            for variant in variants:
                port = direct_ports.get(variant)
                if not isinstance(port, int):
                    smoke_rows.append({
                        "variant": variant, "ok": False, "http_code": 0,
                        "error": "no port configured",
                    })
                    continue
                smoke_rows.append(_smoke_variant(
                    variant, entry.get("uuid", ""), node_paths, port, reality_info,
                    tls_sha=tls_sha,
                ))
            passed = all(row.get("ok") for row in smoke_rows) and bool(smoke_rows)
            add(
                "loopback_smoke",
                passed,
                (
                    "all direct local variants passed loopback SOCKS smoke"
                    if passed
                    else "; ".join(
                        f"{row['variant']}: {row['error'] or row['http_code']}"
                        for row in smoke_rows if not row.get("ok")
                    ) or "no variants tested"
                ),
                rows=smoke_rows,
            )
    else:
        add("loopback_smoke", True, "skipped (pass --smoke to run local client probes)")

    overall = all(item["ok"] for item in checks)
    return {
        "ok": overall,
        "generated": int(time.time()),
        "root": str(root),
        "config": str(config_path),
        "running": running,
        "variants": variants,
        "checks": checks,
        "smoke": smoke_rows,
    }
