"""Direct Codespace egress node.

The direct node stays in the host network namespace and shares nothing with
the VPN Gate slots. It owns one VLESS WebSocket inbound, one ``freedom``
outbound, one persistent srv.us key/hostname, and one SSH reverse tunnel that
forwards directly to the local Xray port (no nginx hop).
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
import uuid as uuidlib
from pathlib import Path

from . import process
from .config import DEFAULT_WORKSPACE
from .credentials import (
    generate_ed25519_key,
    new_uuid,
    new_wspath,
    read_secret,
    valid_private_key,
    valid_uuid,
    valid_wspath,
)
from .netns import run
from .state import file_lock, read_json, write_json, write_text

DEFAULT_PORT = 10000
DEFAULT_CONFIG_PATH = Path("/usr/local/etc/xray/config.json")
TUNNEL_HOST_RE = re.compile(r"https://([a-z0-9]+\.srv\.us)")
HOST_RE = re.compile(r"[a-z0-9]+\.srv\.us")


def state_dir(workspace: Path = DEFAULT_WORKSPACE) -> Path:
    return Path(workspace) / ".node-state"


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def ensure_credentials(workspace: Path = DEFAULT_WORKSPACE) -> dict[str, str]:
    state = state_dir(workspace)
    _ensure_dir(state)
    with file_lock(state / "credentials.lock"):
        key = state / "id_ed25519_srvus"
        key_text = read_secret(key)
        if not valid_private_key(key_text):
            generate_ed25519_key(key)
            # A new key rotates the srv.us hostname; force the tunnel and
            # hostname to be re-established with the new key.
            script = state / "srvus-tunnel.sh"
            process.terminate_pids(process.pids_for_script(script))
            script.unlink(missing_ok=True)
            (state / "tunnel.pid").unlink(missing_ok=True)
            (state / "hostname").unlink(missing_ok=True)
            # Old logs may still contain the previous srv.us hostname; never
            # let read_hostname() recover a hostname that belongs to the
            # rotated-away key.
            (state / "srvus.log").unlink(missing_ok=True)
        os.chmod(key, 0o600)

        known_hosts = state / "known_hosts"
        if not known_hosts.exists():
            write_text(known_hosts, "")
        else:
            os.chmod(known_hosts, 0o600)

        uuid_path = state / "uuid-direct"
        uuid_value = read_secret(uuid_path)
        if not valid_uuid(uuid_value):
            uuid_value = new_uuid()
            write_text(uuid_path, uuid_value)
        os.chmod(uuid_path, 0o600)

        wspath_path = state / "wspath-direct"
        wspath = read_secret(wspath_path)
        if not valid_wspath(wspath):
            wspath = new_wspath("xr-direct")
            write_text(wspath_path, wspath)
        os.chmod(wspath_path, 0o600)
    return {
        "key": str(key),
        "uuid": uuid_value,
        "wspath": wspath,
    }


def _chmod_private(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass


def read_hostname(workspace: Path = DEFAULT_WORKSPACE) -> str:
    state = state_dir(workspace)
    hostname_path = state / "hostname"
    try:
        value = hostname_path.read_text(encoding="utf-8", errors="replace").strip()
        if HOST_RE.fullmatch(value):
            _chmod_private(hostname_path)
            return value
        match = TUNNEL_HOST_RE.search(value)
        if match:
            host = match.group(1)
            write_text(hostname_path, host + "\n")
            return host
    except OSError:
        pass
    try:
        text = (state / "srvus.log").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    matches = list(TUNNEL_HOST_RE.finditer(text))
    if not matches:
        return ""
    host = matches[-1].group(1)
    try:
        write_text(hostname_path, host + "\n")
    except OSError:
        pass
    return host


def xray_config(uuid: str, wspath: str, port: int = DEFAULT_PORT) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "vless-direct-in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": uuid}],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {"path": wspath},
            },
        }],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["vless-direct-in"],
                "outboundTag": "direct",
            }],
        },
    }


def _install_config(path: Path, desired: dict) -> bool:
    if read_json(path) == desired:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    # Xray selects its config parser from the file extension, so the
    # temporary file must keep the .json suffix.
    candidate = path.with_name(
        f"{path.stem}.candidate.{os.getpid()}.{uuidlib.uuid4().hex}.json"
    )
    try:
        write_json(candidate, desired)
        res = run(["xray", "run", "-test", "-c", str(candidate)], timeout=30)
        if res.returncode != 0:
            raise RuntimeError((res.stdout + res.stderr).strip() or "xray config rejected")
        os.replace(candidate, path)
        os.chmod(path, 0o600)
    finally:
        candidate.unlink(missing_ok=True)
    return True


def _ensure_xray(config_path: Path, desired: dict, log_path: Path) -> None:
    changed = _install_config(config_path, desired)
    pids = process.pids_for_xray(config_path)
    if changed and pids:
        process.terminate_pids(pids)
        pids = []
    if pids:
        return
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "ab") as log_fh:
        proc = subprocess.Popen(
            ["xray", "run", "-c", str(config_path)],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    for _ in range(20):
        if process.pid_alive(proc.pid):
            return
        time.sleep(0.1)
    raise RuntimeError("xray direct node failed to start")


def _write_tunnel_script(workspace: Path, key_file: Path, port: int) -> tuple[Path, bool]:
    state = state_dir(workspace)
    path = state / "srvus-tunnel.sh"
    log = shlex.quote(str(state / "srvus.log"))
    host_file = shlex.quote(str(state / "hostname"))
    body = f"""#!/bin/bash
umask 077
exec 9>/run/srvus-direct-tunnel.lock
chmod 600 /run/srvus-direct-tunnel.lock 2>/dev/null || true
flock -n 9 || exit 0
touch {log} {host_file}
chmod 600 {log} {host_file} 2>/dev/null || true
while :; do
  ssh -T -i {shlex.quote(str(key_file))} \\
    -o IdentitiesOnly=yes \\
    -o StrictHostKeyChecking=accept-new \\
    -o UserKnownHostsFile={shlex.quote(str(state / "known_hosts"))} \\
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \\
    -o ConnectTimeout=15 -o ExitOnForwardFailure=yes \\
    -R 1:localhost:{port} srv.us 2>&1 | \\
  while IFS= read -r line; do
    host="$(printf '%s\\n' "$line" | grep -oE 'https://[a-z0-9]+[.]srv[.]us' | head -n1 || true)"
    if [ -n "$host" ]; then
      out={host_file}
      printf '%s\\n' "${{host#https://}}" > "$out.$$"
      chmod 600 "$out.$$" 2>/dev/null || true
      mv -f "$out.$$" "$out"
    fi
    printf '%s\\n' "$line" | sed -E 's#https://[a-z0-9]+[.]srv[.]us#https://<redacted>.srv.us#g' >> {log}
  done
  sleep 3
done
"""
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = ""
    changed = existing != body
    if changed:
        write_text(path, body, mode=0o700)
    else:
        os.chmod(path, 0o700)
    return path, changed


def tunnel_alive(workspace: Path = DEFAULT_WORKSPACE) -> bool:
    return bool(process.pids_for_script(state_dir(workspace) / "srvus-tunnel.sh"))


TUNNEL_HOSTNAME_GRACE = 60.0


def _start_tunnel(workspace: Path, script: Path) -> None:
    state = state_dir(workspace)
    for name in ("hostname", "srvus.log", "tunnel.started"):
        _chmod_private(state / name)
    pids = process.pids_for_script(script)
    if pids:
        if read_hostname(workspace) or not process.restart_grace_elapsed(
            state / "tunnel.started", TUNNEL_HOSTNAME_GRACE
        ):
            write_text(state / "tunnel.pid", f"{pids[0]}\n")
            return
        # The tunnel process is alive but its private hostname state is
        # missing or corrupt. Restart it after the grace window so srv.us can
        # issue a fresh hostname instead of advertising nothing indefinitely.
        process.terminate_pids(pids)
        (state / "hostname").unlink(missing_ok=True)
        (state / "tunnel.pid").unlink(missing_ok=True)
    fd = os.open(state / "srvus.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "ab") as log_fh:
        proc = subprocess.Popen(
            [str(script)],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    write_text(state / "tunnel.started", f"{int(time.time())}\n")
    write_text(state / "tunnel.pid", f"{proc.pid}\n")


def stop_tunnel(workspace: Path = DEFAULT_WORKSPACE) -> None:
    script = state_dir(workspace) / "srvus-tunnel.sh"
    process.terminate_pids(process.pids_for_script(script))
    (state_dir(workspace) / "tunnel.pid").unlink(missing_ok=True)


def stop_xray(workspace: Path = DEFAULT_WORKSPACE,
              config_path: Path = DEFAULT_CONFIG_PATH) -> None:
    process.terminate_pids(process.pids_for_xray(config_path))


def ensure_direct(
    workspace: Path = DEFAULT_WORKSPACE,
    *,
    port: int = DEFAULT_PORT,
    config_path: Path = DEFAULT_CONFIG_PATH,
    start: bool = True,
) -> dict:
    state = state_dir(workspace)
    _ensure_dir(state)
    with file_lock(state / "direct.lock"):
        creds = ensure_credentials(workspace)
        read_hostname(workspace)
        desired = xray_config(creds["uuid"], creds["wspath"], port)
        script, script_changed = _write_tunnel_script(workspace, Path(creds["key"]), port)
        if start:
            _ensure_xray(config_path, desired, state / "xray.log")
            pids = process.pids_for_script(script)
            if script_changed and pids:
                process.terminate_pids(pids)
            _start_tunnel(workspace, script)
        result = {
            "hostname": read_hostname(workspace),
            "xray": bool(process.pids_for_xray(config_path)) if start else False,
            "tunnel": tunnel_alive(workspace) if start else False,
            "config": str(config_path),
        }
    return result


def direct_link(workspace: Path = DEFAULT_WORKSPACE) -> str:
    state = state_dir(workspace)
    uuid_value = read_secret(state / "uuid-direct")
    path = read_secret(state / "wspath-direct")
    host = read_hostname(workspace)
    if not valid_uuid(uuid_value) or not valid_wspath(path) or not host:
        return ""
    return (
        f"vless://{uuid_value}@{host}:443?encryption=none&security=tls"
        f"&sni={host}&alpn=http%2F1.1&fp=chrome&type=ws&host={host}"
        f"&path=%2F{path.lstrip('/')}#Codespace-Direct"
    )


def status(
    workspace: Path = DEFAULT_WORKSPACE,
    *,
    port: int = DEFAULT_PORT,
    config_path: Path = DEFAULT_CONFIG_PATH,
) -> dict:
    return {
        "hostname": read_hostname(workspace),
        "xray": bool(process.pids_for_xray(config_path)),
        "tunnel": tunnel_alive(workspace),
        "port": port,
        "state_dir": str(state_dir(workspace)),
    }
