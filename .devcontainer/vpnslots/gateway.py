"""Gateway layer: per-slot srv.us tunnels and Xray VLESS ingress.

Each slot gets its own SSH key, public hostname, UUID, WebSocket path, local
Xray inbound and SOCKS outbound into the slot namespace. The generated Xray
config is written under the state root (mode 600) and validated before it is
applied. ``render`` is side-effect free apart from writing that config; the
long-running daemon uses ``ensure_ready`` to keep ingress and tunnels alive.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
import uuid as uuidlib
from pathlib import Path
from typing import Iterable

from . import process
from .config import SlotConfig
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
from .state import file_lock, read_dict, read_json, write_json, write_text

STATE_ROOT = Path("/var/lib/vpn-slots")
LIVE_XRAY = Path("/usr/local/etc/xray/slots.json")
TUNNEL_HOST_RE = re.compile(r"https://([a-z0-9]+\.srv\.us)")


def _slot_secret(slot: SlotConfig, name: str, default: str = "") -> str:
    path = slot.state_dir / name
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def ensure_credentials(slot: SlotConfig) -> dict[str, str]:
    slot.ensure()
    values = {}
    with file_lock(slot.state_dir / "credentials.lock"):
        uuid_path = slot.state_dir / "uuid"
        uuid_value = read_secret(uuid_path)
        if not valid_uuid(uuid_value):
            uuid_value = new_uuid()
            write_text(uuid_path, uuid_value)
        os.chmod(uuid_path, 0o600)
        values["uuid"] = uuid_value

        path_file = slot.state_dir / "wspath"
        wspath = read_secret(path_file)
        if not valid_wspath(wspath):
            wspath = new_wspath(f"vless-{slot.country.lower()}")
            write_text(path_file, wspath)
        os.chmod(path_file, 0o600)
        values["wspath"] = wspath

        key_text = read_secret(slot.key_file)
        if not valid_private_key(key_text):
            generate_ed25519_key(slot.key_file)
            # A new key produces a new srv.us hostname. Stop the old tunnel
            # and drop stale host/script files so the next ensure reconnects
            # with the new key instead of keeping the old connection alive.
            script = slot.state_dir / "tunnel.sh"
            process.terminate_pids(process.pids_for_script(script))
            script.unlink(missing_ok=True)
            (slot.state_dir / "tunnel.pid").unlink(missing_ok=True)
            slot.hostname_file.unlink(missing_ok=True)
            # Old logs may still contain the previous srv.us hostname; never
            # let read_hostname() recover a hostname that belongs to the
            # rotated-away key.
            slot.tunnel_log.unlink(missing_ok=True)
        # ssh refuses to use a private key readable by other users.
        os.chmod(slot.key_file, 0o600)
        known_hosts = slot.state_dir / "known_hosts"
        if not known_hosts.exists():
            write_text(known_hosts, "")
        else:
            os.chmod(known_hosts, 0o600)
        for private in (
            slot.hostname_file,
            slot.tunnel_log,
            slot.state_dir / "tunnel.started",
            slot.state_dir / "tunnel.pid",
        ):
            try:
                if private.exists():
                    os.chmod(private, 0o600)
            except OSError:
                pass
        values["key"] = str(slot.key_file)
    return values


def make_link(slot: SlotConfig, hostname: str | None = None) -> str:
    creds = ensure_credentials(slot)
    host = hostname or read_hostname(slot)
    if not host:
        raise RuntimeError(f"{slot.country}: no srv.us hostname yet")
    path = creds["wspath"].lstrip("/")
    return (
        f"vless://{creds['uuid']}@{host}:443?encryption=none&security=tls"
        f"&sni={host}&alpn=http%2F1.1&fp=chrome&type=ws&host={host}"
        f"&path=%2F{path}#srvus-{slot.country}"
    )


def read_hostname(slot: SlotConfig) -> str:
    try:
        bare = slot.hostname_file.read_text(encoding="utf-8", errors="replace").strip()
        if re.fullmatch(r"[a-z0-9]+\.srv\.us", bare):
            try:
                os.chmod(slot.hostname_file, 0o600)
            except OSError:
                pass
            return bare
        match = TUNNEL_HOST_RE.search(bare)
        if match:
            host = match.group(1)
            write_text(slot.hostname_file, host + "\n")
            return host
    except OSError:
        pass
    for path in (slot.hostname_file, slot.tunnel_log):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        matches = list(TUNNEL_HOST_RE.finditer(text))
        if matches:
            host = matches[-1].group(1)
            try:
                write_text(slot.hostname_file, host + "\n")
            except OSError:
                pass
            return host
    return ""


def xray_config(slots: Iterable[SlotConfig]) -> dict:
    inbounds = []
    outbounds = []
    rules = []
    for slot in slots:
        creds = ensure_credentials(slot)
        tag_in = f"slot-{slot.country.lower()}-in"
        tag_out = f"slot-{slot.country.lower()}-socks"
        inbounds.append({
            "tag": tag_in,
            "listen": "127.0.0.1",
            "port": slot.xray_port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": creds["uuid"]}],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "ws",
                "wsSettings": {"path": creds["wspath"]},
            },
        })
        outbounds.append({
            "tag": tag_out,
            "protocol": "socks",
            "settings": {
                "servers": [{"address": slot.ns_ip, "port": slot.socks_port}],
            },
        })
        rules.append({
            "type": "field",
            "inboundTag": [tag_in],
            "outboundTag": tag_out,
        })
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }


def _install_config(path: Path, desired: dict) -> bool:
    """Atomically install and validate the slot ingress config.

    The candidate file keeps a .json suffix because Xray picks its parser by
    extension. A rejected config is discarded without touching the active file.
    """
    if read_json(path) == desired:
        os.chmod(path, 0o600)
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    candidate = path.with_name(
        f"{path.stem}.candidate.{os.getpid()}.{uuidlib.uuid4().hex}.json"
    )
    try:
        write_json(candidate, desired)
        res = run(["xray", "run", "-test", "-c", str(candidate)], timeout=30)
        if res.returncode != 0:
            raise RuntimeError((res.stdout + res.stderr).strip() or "slots xray config rejected")
        os.replace(candidate, path)
        os.chmod(path, 0o600)
    finally:
        candidate.unlink(missing_ok=True)
    return True


def render(slots: list[SlotConfig], root: Path = STATE_ROOT) -> Path:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = root / "xray.json"
    with file_lock(root / ".ingress.lock"):
        _install_config(path, xray_config(slots))
    return path


def validate(config_path: Path) -> tuple[bool, str]:
    res = run(["xray", "run", "-test", "-c", str(config_path)], timeout=30)
    output = (res.stdout + res.stderr).strip()
    return res.returncode == 0, output


def _write_tunnel_script(slot: SlotConfig) -> tuple[Path, bool]:
    ensure_credentials(slot)
    path = slot.state_dir / "tunnel.sh"
    log = shlex.quote(str(slot.tunnel_log))
    host_file = shlex.quote(str(slot.hostname_file))
    lock = shlex.quote(str(slot.state_dir / "tunnel.lock"))
    body = f"""#!/bin/bash
umask 077
exec 9>{lock}
chmod 600 {lock} 2>/dev/null || true
flock -n 9 || exit 0
touch {log} {host_file}
chmod 600 {log} {host_file} 2>/dev/null || true
while :; do
  ssh -T -i {shlex.quote(str(slot.key_file))} \\
    -o IdentitiesOnly=yes \\
    -o StrictHostKeyChecking=accept-new \\
    -o UserKnownHostsFile={shlex.quote(str(slot.state_dir / "known_hosts"))} \\
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \\
    -o ConnectTimeout=15 -o ExitOnForwardFailure=yes \\
    -R 1:localhost:{slot.xray_port} srv.us 2>&1 | \\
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


def tunnel_script(slot: SlotConfig) -> Path:
    path, _ = _write_tunnel_script(slot)
    return path


def _tunnel_script_path(slot: SlotConfig) -> Path:
    return slot.state_dir / "tunnel.sh"


def tunnel_pid(slot: SlotConfig) -> int:
    pids = process.pids_for_script(_tunnel_script_path(slot))
    if pids:
        try:
            write_text(slot.state_dir / "tunnel.pid", f"{pids[0]}\n")
        except OSError:
            pass
        return pids[0]
    return 0


def tunnel_alive(slot: SlotConfig) -> bool:
    return bool(process.pids_for_script(_tunnel_script_path(slot)))


TUNNEL_HOSTNAME_GRACE = 60.0


def start_tunnel(slot: SlotConfig) -> int:
    script, changed = _write_tunnel_script(slot)
    pids = process.pids_for_script(script)
    if changed and pids:
        process.terminate_pids(pids)
        pids = []
    if pids:
        if read_hostname(slot) or not process.restart_grace_elapsed(
            slot.state_dir / "tunnel.started", TUNNEL_HOSTNAME_GRACE
        ):
            write_text(slot.state_dir / "tunnel.pid", f"{pids[0]}\n")
            return pids[0]
        # The tunnel process is alive but its private hostname state is
        # missing or corrupt. Restart it after the grace window so srv.us can
        # issue a fresh hostname instead of advertising nothing indefinitely.
        process.terminate_pids(pids)
        slot.hostname_file.unlink(missing_ok=True)
        (slot.state_dir / "tunnel.pid").unlink(missing_ok=True)
    fd = os.open(slot.tunnel_log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "ab") as log_fh:
        proc = subprocess.Popen(
            [str(script)],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    write_text(slot.state_dir / "tunnel.started", f"{int(time.time())}\n")
    write_text(slot.state_dir / "tunnel.pid", f"{proc.pid}\n")
    return proc.pid


def stop_tunnel(slot: SlotConfig) -> None:
    script = _tunnel_script_path(slot)
    process.terminate_pids(process.pids_for_script(script))
    (slot.state_dir / "tunnel.pid").unlink(missing_ok=True)


def start_tunnels(slots: list[SlotConfig]) -> dict[str, int]:
    return {slot.country: start_tunnel(slot) for slot in slots}


def stop_tunnels(slots: list[SlotConfig]) -> None:
    for slot in slots:
        stop_tunnel(slot)


def wait_hostnames(slots: list[SlotConfig], timeout: int = 60) -> dict[str, str]:
    deadline = time.time() + timeout
    result: dict[str, str] = {}
    while time.time() < deadline and len(result) < len(slots):
        for slot in slots:
            if slot.country in result:
                continue
            host = read_hostname(slot)
            if host:
                result[slot.country] = host
        time.sleep(1)
    return result


def _spawn_xray(config_path: Path, log_path: Path | None = None) -> int:
    log_path = log_path or (config_path.parent / "xray.log")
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
    return proc.pid


def start_xray(config_path: Path, log_path: Path | None = None) -> int:
    process.terminate_pids(process.pids_for_xray(config_path))
    return _spawn_xray(config_path, log_path)


def ensure_xray(config_path: Path, log_path: Path | None = None,
                *, restart: bool = False) -> int:
    pids = process.pids_for_xray(config_path)
    if restart and pids:
        process.terminate_pids(pids)
        pids = []
    if pids:
        return pids[0]
    return _spawn_xray(config_path, log_path)


def stop_xray(config_path: Path) -> None:
    process.terminate_pids(process.pids_for_xray(config_path))


def _ensure_ingress(slots: list[SlotConfig], root: Path) -> tuple[Path, bool]:
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = root / "xray.json"
    changed = _install_config(path, xray_config(slots))
    ensure_xray(path, root / "xray.log", restart=changed)
    return path, changed


def ensure_ingress(slots: list[SlotConfig], root: Path = STATE_ROOT) -> tuple[Path, bool]:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    with file_lock(root / ".ingress.lock"):
        return _ensure_ingress(slots, root)


def ensure_ready(slots: list[SlotConfig], root: Path = STATE_ROOT) -> dict:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    with file_lock(root / ".ingress.lock"):
        path, changed = _ensure_ingress(slots, root)
        tunnels = {slot.country: start_tunnel(slot) for slot in slots}
    return {
        "xray": str(path),
        "config_changed": changed,
        "tunnels": tunnels,
    }


def status(slots: list[SlotConfig]) -> list[dict]:
    out = []
    for slot in slots:
        status = read_dict(slot.status_json)
        out.append({
            "country": slot.country,
            "state": status.get("state", "UNKNOWN"),
            "reason": status.get("reason", ""),
            "relay": status.get("relay", ""),
            "score": status.get("score"),
            "recovery_seconds": status.get("recovery_seconds"),
            "hostname": read_hostname(slot),
            "tunnel": tunnel_alive(slot),
            "socks_listener": f"{slot.ns_ip}:{slot.socks_port}",
            "updated": status.get("updated"),
        })
    return out
