"""End-to-end live checks through the public srv.us endpoints.

Each check starts a temporary local Xray client that speaks the real
VLESS+WS+TLS path, then verifies the SOCKS exit, country/relay match, UDP DNS
and a measured 2 MB transfer. Secrets are read from state but never printed or
written to evidence files.
"""

from __future__ import annotations

import json
import math
import os
import random
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from . import direct
from .api import TCP443_PORT, normalize_protocol
from .config import DEFAULT_WORKSPACE, SlotConfig
from .gateway import ensure_credentials, read_hostname
from .netns import run
from .state import read_dict, write_json

_NO_PROXY_ENV = {
    "http_proxy", "https_proxy", "all_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
}


def _clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.lower() not in _NO_PROXY_ENV}


def _dns_query(port: int, timeout: float = 8.0) -> bool:
    tid = random.getrandbits(16)
    packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for label in "example.com".split("."):
        packet += bytes([len(label)]) + label.encode()
    packet += b"\x00" + struct.pack("!HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, ("127.0.0.1", port))
        response, _ = sock.recvfrom(2048)
    except OSError:
        return False
    finally:
        sock.close()
    return len(response) > 12 and response[:2] == packet[:2]


def _client_config(host: str, uuid: str, wspath: str,
                   socks_port: int, dns_port: int = 0) -> dict:
    inbounds = [{
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
    }]
    if dns_port:
        inbounds.append({
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "port": dns_port,
            "protocol": "dokodemo-door",
            "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"},
        })
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [{
            "tag": "vless-out",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": 443,
                    "users": [{"id": uuid, "encryption": "none"}],
                }],
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {
                    "serverName": host,
                    "allowInsecure": False,
                    "alpn": ["http/1.1"],
                    "fingerprint": "chrome",
                },
                "wsSettings": {
                    "path": wspath,
                    "headers": {"Host": host},
                },
            },
        }],
    }


def _start_client(tmp: str, host: str, uuid: str, wspath: str,
                  socks_port: int, dns_port: int = 0) -> tuple[subprocess.Popen, int]:
    config_path = Path(tmp) / "client.json"
    config_path.write_text(
        json.dumps(_client_config(host, uuid, wspath, socks_port, dns_port))
    )
    config_path.chmod(0o600)
    test = run(["xray", "run", "-test", "-c", str(config_path)], timeout=20)
    if test.returncode != 0:
        raise RuntimeError("client config rejected")
    log = open(Path(tmp) / "client.log", "ab")
    proc = subprocess.Popen(
        ["xray", "run", "-c", str(config_path)],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    log.close()
    for _ in range(40):
        try:
            with socket.create_connection(("127.0.0.1", socks_port), timeout=0.5):
                return proc, 0
        except OSError:
            time.sleep(0.2)
    return proc, 1


def _stop_client(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), 15)
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), 9)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _socks_curl(port: int, url: str, args: list[str] | None = None,
                timeout: int = 30) -> subprocess.CompletedProcess:
    argv = [
        "curl", "-sS", "--socks5-hostname", f"127.0.0.1:{port}",
        "-m", str(timeout), *(args or []), url,
    ]
    return subprocess.run(
        argv, capture_output=True, text=True, env=_clean_env(), timeout=timeout + 5,
    )


def _finite_number(text: str, *, positive: bool = False) -> float | None:
    try:
        value = float(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    if positive and value <= 0:
        return None
    return value


def check_slot(slot: SlotConfig, *, offset: int = 0) -> dict:
    host = read_hostname(slot)
    result = {
        "country": slot.country,
        "hostname_resolves": False,
        "socks_exit": "",
        "exit_country": "",
        "expected_relay": "",
        "dns_udp": False,
        "e2e_ttfb_ms": 0,
        "e2e_mbps": 0.0,
        "e2e_bytes": 0,
        "error": "",
        "tcp443_policy": slot.tcp443_policy,
        "expected_tcp443": False,
    }
    if not host:
        result["error"] = "no hostname"
        return result
    try:
        creds = ensure_credentials(slot)
    except Exception as exc:  # noqa: BLE001 - report broken credential state
        result["error"] = f"credentials: {exc}"[:200]
        return result
    # Credential self-healing can rotate a key and invalidate the old
    # hostname, so resolve the hostname only after the credentials are usable.
    host = read_hostname(slot)
    if not host:
        result["error"] = "no hostname"
        return result
    try:
        socket.getaddrinfo(host, 443)
        result["hostname_resolves"] = True
    except OSError as exc:
        result["error"] = f"DNS: {exc}"
        return result

    current = read_dict(slot.current_json)
    result["expected_relay"] = current.get("ip", "")
    try:
        current_port = int(current.get("remote_port") or 0)
    except (TypeError, ValueError):
        current_port = 0
    result["expected_tcp443"] = (
        current_port == TCP443_PORT
        and normalize_protocol(str(current.get("protocol") or "")) == "tcp"
    )
    socks_port = 22100 + offset
    dns_port = 22200 + offset
    with tempfile.TemporaryDirectory(prefix=f"vpnslots-live-{slot.country.lower()}-") as tmp:
        proc = None
        try:
            proc, failed = _start_client(
                tmp, host, creds["uuid"], creds["wspath"], socks_port, dns_port,
            )
            if failed:
                result["error"] = "client did not open SOCKS listener"
                return result
            curl = _socks_curl(socks_port, "https://api.ipify.org", timeout=25)
            if curl.returncode == 0:
                result["socks_exit"] = curl.stdout.strip()
            else:
                result["error"] = (curl.stderr or "socks request failed").strip()[:160]
            for _ in range(3):
                info = _socks_curl(socks_port, "https://ipinfo.io/json", timeout=25)
                if info.returncode == 0:
                    try:
                        payload = json.loads(info.stdout)
                        result["socks_exit"] = payload.get("ip", result["socks_exit"])
                        result["exit_country"] = str(payload.get("country", "")).upper()
                    except ValueError:
                        pass
                if result["exit_country"]:
                    break
                time.sleep(1)
            for _ in range(2):
                speed = _socks_curl(
                    socks_port,
                    "https://speed.cloudflare.com/__down?bytes=2000000",
                    ["-o", "/dev/null",
                     "-w", "%{time_starttransfer} %{time_total} %{size_download}"],
                    timeout=30,
                )
                if speed.returncode == 0:
                    parts = speed.stdout.split()
                    if len(parts) == 3:
                        ttfb_s = _finite_number(parts[0])
                        total_s = _finite_number(parts[1], positive=True)
                        size_s = _finite_number(parts[2])
                        if ttfb_s is None or total_s is None or size_s is None:
                            result["error"] = "malformed speed metrics"
                        else:
                            result["e2e_ttfb_ms"] = int(ttfb_s * 1000)
                            result["e2e_bytes"] = int(size_s)
                            mbps = round(
                                result["e2e_bytes"] * 8 / total_s / 1_000_000, 2
                            )
                            result["e2e_mbps"] = mbps if math.isfinite(mbps) else 0.0
                if result["e2e_bytes"] >= 500_000:
                    break
                time.sleep(1)
            for _ in range(3):
                if _dns_query(dns_port):
                    result["dns_udp"] = True
                    break
                time.sleep(0.5)
        except Exception as exc:  # noqa: BLE001 - report failure in payload
            result["error"] = str(exc)[:200]
        finally:
            if proc:
                _stop_client(proc)
    return result


def check_direct(workspace: Path = DEFAULT_WORKSPACE) -> dict:
    result = {
        "hostname_resolves": False,
        "hostname": "",
        "exit_ip": "",
        "exit_org": "",
        "baseline_ip": "",
        "ok": False,
        "error": "",
    }
    host = direct.read_hostname(workspace)
    result["hostname"] = host
    if not host:
        result["error"] = "no hostname"
        return result
    try:
        creds = direct.ensure_credentials(workspace)
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)[:200]
        return result
    host = direct.read_hostname(workspace)
    result["hostname"] = host
    if not host:
        result["error"] = "no hostname"
        return result
    try:
        socket.getaddrinfo(host, 443)
        result["hostname_resolves"] = True
    except OSError as exc:
        result["error"] = f"DNS: {exc}"
        return result
    socks_port = 22000
    with tempfile.TemporaryDirectory(prefix="vpnslots-direct-") as tmp:
        proc = None
        try:
            proc, failed = _start_client(
                tmp, host, creds["uuid"], creds["wspath"], socks_port,
            )
            if failed:
                result["error"] = "client did not open SOCKS listener"
                return result
            baseline = subprocess.run(
                ["curl", "-sS", "--noproxy", "*", "-m", "10",
                 "https://ipinfo.io/json"],
                capture_output=True, text=True, env=_clean_env(), timeout=15,
            )
            if baseline.returncode == 0:
                try:
                    payload = json.loads(baseline.stdout)
                    result["baseline_ip"] = str(payload.get("ip", ""))
                except ValueError:
                    pass
            via = _socks_curl(socks_port, "https://ipinfo.io/json", timeout=25)
            if via.returncode != 0:
                result["error"] = (via.stderr or "socks request failed").strip()[:160]
                return result
            payload = json.loads(via.stdout)
            result["exit_ip"] = str(payload.get("ip", ""))
            result["exit_org"] = str(payload.get("org", ""))
            if not result["exit_ip"]:
                result["error"] = "no exit IP"
                return result
            dc_org = any(token in result["exit_org"].lower()
                         for token in ("microsoft", "azure"))
            if result["baseline_ip"]:
                result["ok"] = result["exit_ip"] == result["baseline_ip"]
            else:
                result["ok"] = dc_org
        except Exception as exc:  # noqa: BLE001
            result["error"] = str(exc)[:200]
        finally:
            if proc:
                _stop_client(proc)
    return result


def run_live(slots: list[SlotConfig], out: Path | None = None) -> dict:
    rows = []
    for i, slot in enumerate(slots):
        row = check_slot(slot, offset=i * 2)
        row["exit_matches_country"] = row["exit_country"] == slot.country
        row["exit_matches_relay"] = bool(
            row["socks_exit"] and row["expected_relay"]
            and row["socks_exit"] == row["expected_relay"]
        )
        rows.append(row)
        print(f"[live] {slot.country}: hostname={row['hostname_resolves']} "
              f"exit={row['socks_exit'] or '-'} country={row['exit_country'] or '-'} "
              f"dns_udp={row['dns_udp']} country_match={row['exit_matches_country']} "
              f"e2e={row['e2e_mbps']}Mbps/{row['e2e_ttfb_ms']}ms {row['error']}",
              flush=True)
    payload = {"generated": int(time.time()), "slots": rows}
    out = out or (slots[0].state_root / "live-e2e.json")
    write_json(out, payload)
    return payload


def verify_live(
    slots: list[SlotConfig],
    workspace: Path = DEFAULT_WORKSPACE,
    out: Path | None = None,
) -> tuple[dict, bool]:
    workspace = Path(workspace)
    direct_row = check_direct(workspace)
    print(f"[verify] direct: hostname={direct_row['hostname_resolves']} "
          f"exit={direct_row['exit_ip'] or '-'} org={direct_row['exit_org'] or '-'} "
          f"ok={direct_row['ok']} {direct_row['error']}", flush=True)
    rows = []
    for i, slot in enumerate(slots):
        row = check_slot(slot, offset=i * 2)
        row["exit_matches_country"] = row["exit_country"] == slot.country
        row["exit_matches_relay"] = bool(
            row["socks_exit"] and row["expected_relay"]
            and row["socks_exit"] == row["expected_relay"]
        )
        rows.append(row)
        print(f"[verify] {slot.country}: hostname={row['hostname_resolves']} "
              f"exit={row['socks_exit'] or '-'} country={row['exit_country'] or '-'} "
              f"dns_udp={row['dns_udp']} relay_match={row['exit_matches_relay']} "
              f"e2e={row['e2e_mbps']}Mbps/{row['e2e_ttfb_ms']}ms {row['error']}",
              flush=True)
    slots_ok = all(
        row["hostname_resolves"] and row["socks_exit"] and row["dns_udp"]
        and row["exit_matches_country"] and row["e2e_bytes"] >= 500_000
        for row in rows
    )
    ok = bool(direct_row["ok"] and slots_ok)
    payload = {
        "generated": int(time.time()),
        "ok": ok,
        "direct": direct_row,
        "slots": rows,
    }
    out = out or (slots[0].state_root / "live-e2e.json" if slots else
                  workspace / ".node-state" / "live-e2e.json")
    write_json(out, payload)
    return payload, ok
