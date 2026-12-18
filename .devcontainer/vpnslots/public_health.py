"""Synthetic health checks and self-healing for public tunnel providers.

The existing daemon already restarts a tunnel process within one 5-second tick
when it dies.  This module covers the harder failure: the process is alive but
the public path is broken (edge outage, stale hostname, dead origin).  Every
provider hostname is probed at most once per 30 seconds:

* HTTP channels: ``https://<host>/healthz`` must return HTTP 200.
* The srv.us gRPC channel: an HTTP/2 request to the hostname must return any
  valid HTTP response.  The srv.us edge advertises ``http/1.1`` in ALPN while
  forwarding raw HTTP/2 bytes to the loopback h2c origin, so the probe uses
  ``curl --no-alpn --http2-prior-knowledge`` to speak HTTP/2 directly.

Three consecutive failures trigger a restart of only the affected provider.
Restarts use exponential backoff (60s, 120s, 240s ... capped at 600s) and all
state lives under ``<enhanced_root>/public/state.json``.  A successful probe
clears failures and backoff.  Probe errors never raise into the daemon loop.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import public_exposure
from .state import file_lock, read_dict

PROBE_INTERVAL = 30.0
FAILURE_THRESHOLD = 3
BACKOFF_BASE = 60.0
BACKOFF_MAX = 600.0
PROBE_TIMEOUT = 8.0
USER_AGENT = "srvus-health/1.0"

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{48,}")


def _sanitize(value: object, limit: int = 200) -> str:
    text = _ANSI_RE.sub("", str(value or "")).strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    text = lines[-1] if lines else ""
    return _LONG_TOKEN_RE.sub("<redacted>", text)[:limit]


def _now() -> int:
    return int(time.time())


def _health_entry(state: dict, provider: str) -> dict:
    health = state.setdefault("health", {})
    if not isinstance(health, dict):
        health = {}
        state["health"] = health
    entry = health.get(provider)
    if not isinstance(entry, dict):
        entry = {}
        health[provider] = entry
    return entry


def _probe_http(host: str, timeout: float = PROBE_TIMEOUT) -> dict:
    request = urllib.request.Request(
        f"https://{host}/healthz",
        headers={"User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(
            request, timeout=timeout, context=ssl.create_default_context(),
        ) as response:
            code = int(getattr(response, "status", 0) or 0)
            if code == 200:
                return {"ok": True, "code": code, "error": ""}
            return {"ok": False, "code": code, "error": f"HTTP {code}"}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "code": int(exc.code or 0), "error": f"HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001 - a probe failure is data, not a crash
        return {"ok": False, "code": 0, "error": _sanitize(exc)}


def _curl_supports_http2(curl: str) -> bool:
    try:
        result = subprocess.run(
            [curl, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            env=public_exposure._clean_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and "HTTP2" in result.stdout


def _probe_grpc_http2(host: str, timeout: float = PROBE_TIMEOUT) -> dict:
    curl = shutil.which("curl")
    if not curl:
        return {
            "ok": False, "code": 0, "skipped": True,
            "error": "curl not installed",
        }
    if not _curl_supports_http2(curl):
        return {
            "ok": False, "code": 0, "skipped": True,
            "error": "curl without HTTP/2 support",
        }
    try:
        result = subprocess.run(
            [
                curl, "-sS", "-o", os.devnull, "-w", "%{http_code}",
                # srv.us advertises http/1.1 ALPN even for the gRPC host and
                # forwards the raw stream to the h2c origin; disable ALPN and
                # speak HTTP/2 prior knowledge instead of falling back to 1.1.
                "--no-alpn", "--http2-prior-knowledge",
                "--connect-timeout", "5",
                "--max-time", str(int(timeout)),
                f"https://{host}/",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout + 4,
            env=public_exposure._clean_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "code": 0, "error": _sanitize(exc)}
    raw = (result.stdout or "").strip()
    code = int(raw) if raw.isdigit() else 0
    if result.returncode == 0 and 100 <= code <= 599:
        return {"ok": True, "code": code, "error": ""}
    return {
        "ok": False,
        "code": code,
        "error": _sanitize(result.stderr or f"curl exit {result.returncode}"),
    }


def probe_provider(provider: str, hosts: dict[str, str]) -> dict:
    channels: dict[str, dict] = {}
    for channel in public_exposure.PROVIDER_CHANNELS:
        host = hosts.get(channel)
        if not isinstance(host, str) or not host:
            continue
        if channel == "grpc":
            channels[channel] = _probe_grpc_http2(host)
        else:
            channels[channel] = _probe_http(host)
    tested = [item for item in channels.values() if not item.get("skipped")]
    ok = bool(tested) and all(item.get("ok") for item in tested)
    return {"ok": ok, "tested": bool(tested), "channels": channels}


def _write_state_if_changed(path: Path, state: dict) -> None:
    desired = json.dumps(state, indent=2, sort_keys=True) + "\n"
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    if existing == desired and (os.stat(path).st_mode & 0o777) == 0o600:
        return
    public_exposure._atomic_private_write(path, desired.encode("utf-8"), mode=0o600)


def tick(
    root: Path | str,
    slots: list | None = None,
    *,
    now: float | None = None,
    log=None,
) -> dict:
    """Run one due-probe cycle.  Returns a small summary for tests/logging."""
    root = Path(root)
    paths = public_exposure.public_paths(root)
    meta = read_dict(root / "meta.json")
    if not isinstance(meta, dict) or not meta:
        return {"probed": [], "restarted": []}
    variants = [
        variant for variant in public_exposure.PUBLIC_VARIANTS
        if variant in (meta.get("variants") or [])
    ]
    requested, _ = public_exposure._providers_setting()
    if not requested or not variants:
        return {"probed": [], "restarted": []}
    state = read_dict(paths["state"])
    if not state:
        return {"probed": [], "restarted": []}
    current = int(now if now is not None else time.time())
    status = public_exposure._build_status(
        paths, state, requested, "", public_exposure._dependencies(), variants,
    )
    updates: dict[str, dict] = {}
    restarts: list[str] = []
    for provider in requested:
        info = status.get("providers", {}).get(provider)
        if not isinstance(info, dict) or not info.get("complete"):
            continue
        entry = _health_entry(state, provider)
        if current < int(entry.get("next_probe") or 0):
            continue
        probe = probe_provider(provider, info.get("hosts") or {})
        entry["last_probe"] = current
        entry["next_probe"] = current + int(PROBE_INTERVAL)
        entry["channels"] = probe["channels"]
        if not probe["tested"]:
            # No usable probe (for example curl without HTTP/2).  Keep the
            # previous verdict instead of restarting on missing evidence.
            updates[provider] = dict(entry)
            continue
        if probe["ok"]:
            entry["healthy"] = True
            entry["failures"] = 0
            entry["last_ok"] = current
            entry["restarts"] = 0
            entry["backoff_until"] = 0
        else:
            failures = int(entry.get("failures") or 0) + 1
            entry["failures"] = failures
            entry["healthy"] = False
            backoff_until = int(entry.get("backoff_until") or 0)
            if failures >= FAILURE_THRESHOLD and current >= backoff_until:
                restarts_count = int(entry.get("restarts") or 0) + 1
                entry["restarts"] = restarts_count
                entry["last_restart"] = current
                entry["failures"] = 0
                entry["backoff_until"] = current + int(min(
                    BACKOFF_BASE * (2 ** (restarts_count - 1)), BACKOFF_MAX,
                ))
                restarts.append(provider)
        updates[provider] = dict(entry)

    if updates:
        with file_lock(paths["lock"]):
            latest = read_dict(paths["state"])
            if latest:
                health = latest.setdefault("health", {})
                if not isinstance(health, dict):
                    health = {}
                    latest["health"] = health
                for provider, entry in updates.items():
                    health[provider] = entry
                latest["updated"] = current
                _write_state_if_changed(paths["state"], latest)

    for provider in restarts:
        if log is not None:
            log(f"[health] {provider} failed {FAILURE_THRESHOLD} probes; restarting")
        try:
            public_exposure.restart_provider(root, list(slots or []), meta, provider)
        except Exception as exc:  # noqa: BLE001 - keep other providers alive
            if log is not None:
                log(f"[health] {provider} restart failed: {_sanitize(exc)}")
    return {"probed": list(updates), "restarted": restarts}


def run_loop(root: Path | str, slots: list, stop, log=print) -> None:
    """Background loop used by the daemon; ticks once per second."""
    while not stop.is_set():
        try:
            tick(root, slots, log=log)
        except Exception as exc:  # noqa: BLE001 - supervision must not die
            log(f"[health] probe cycle failed: {_sanitize(exc)}")
        stop.wait(1.0)
