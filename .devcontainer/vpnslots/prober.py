"""Active prober ladder: TCP, real OpenVPN handshake, throughput, score.

A candidate is not promotable until it has passed a real handshake and a timed
2 MB transfer. Stages are intentionally separate so a cheap TCP failure does not
pay for a tunnel, and a handshake failure does not pay for a transfer.
"""

from __future__ import annotations

import concurrent.futures
import json
import math
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import process
from .api import RelayCandidate, fetch_candidates, rank_candidates
from .config import SlotConfig
from .netns import Netns, probe_netns, run, wait_for
from .state import write_text

PORTS = (443, 1194)
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=2000000"
SPEED_BYTES = 2_000_000
# Require at least 90% of the requested 2 MB to count as a completed transfer.
MIN_TRANSFER_BYTES = 1_800_000


@dataclass
class ProbeResult:
    candidate: dict
    tcp_ok: bool = False
    tcp_port: int = 0
    tcp_ms: int = 0
    handshake_ok: bool = False
    handshake_s: float = 0.0
    ttfb_ms: int = 0
    throughput_mbps: float = 0.0
    bytes: int = 0
    error: str = ""
    local_fault: bool = False
    stage: str = "tcp"
    scored_at: int = field(default_factory=lambda: int(time.time()))

    @property
    def promotable(self) -> bool:
        """A relay is promotable only after the timed transfer passed."""
        return (
            self.handshake_ok
            and self.bytes >= MIN_TRANSFER_BYTES
            and math.isfinite(self.throughput_mbps)
            and self.throughput_mbps > 0
        )

    @property
    def score(self) -> float:
        if not self.handshake_ok:
            return -1.0
        try:
            if not (
                math.isfinite(self.throughput_mbps)
                and math.isfinite(self.handshake_s)
                and math.isfinite(self.ttfb_ms)
            ):
                return -1.0
            score = 100.0
            score += self.throughput_mbps * 20.0
            score -= self.ttfb_ms / 100.0
            score -= self.handshake_s * 2.0
        except (TypeError, ValueError, OverflowError):
            return -1.0
        if not math.isfinite(score):
            return -1.0
        return round(score, 3)

    def as_dict(self) -> dict:
        value = asdict(self)
        value["score"] = self.score
        return value


_LOCAL_FAULT_MARKERS = (
    "cannot open tun", "operation not permitted", "permission denied",
    "no such file", "address already in use", "cannot allocate",
    "error opening configuration", "options error", "netns", "namespace",
    "route", "device or resource busy",
)


def _looks_local_fault(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _LOCAL_FAULT_MARKERS)


def _finite_metric(text: str, *, positive: bool = False) -> float | None:
    try:
        value = float(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    if positive and value <= 0:
        return None
    return value


def _kill_pid(pid: int, ns: str | None = None) -> None:
    # Only signal a live OpenVPN process. A stale or recycled pidfile entry
    # must never be allowed to terminate the daemon or an unrelated process.
    if pid <= 0 or not process.pid_alive(pid, "openvpn"):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    for _ in range(20):
        if not process.pid_alive(pid, "openvpn"):
            return
        time.sleep(0.1)
    if process.pid_alive(pid, "openvpn"):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _clean_tuns(ns: Netns) -> None:
    res = ns.exec(["ip", "-o", "link", "show"])
    for line in res.stdout.splitlines():
        match = re.match(r"\d+:\s+(tun\d+):", line)
        if match:
            ns.exec(["ip", "link", "del", match.group(1)])


def _wait_log(log_path: Path, success: str, failure: str, timeout: float) -> tuple[bool, str]:
    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if success in text:
            return True, text
        if failure and failure in text:
            return False, text
        time.sleep(0.2)
    return False, text


def _read_pid(path: Path) -> int:
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return 0


def _profile_path(slot: SlotConfig, candidate: RelayCandidate) -> Path:
    digest = re.sub(r"[^A-Za-z0-9_.-]", "_", candidate.fingerprint)
    return slot.state_dir / "probe" / f"{digest}.ovpn"


def _probe_log_path(slot: SlotConfig, candidate: RelayCandidate) -> Path:
    digest = re.sub(r"[^A-Za-z0-9_.-]", "_", candidate.fingerprint)
    return slot.state_dir / "probe" / f"{digest}.log"


def _start_openvpn(slot: SlotConfig, ns: Netns, profile: Path, log: Path,
                   pidfile: Path, *, redirect: bool) -> int:
    ns.up()
    relay_ip = ""
    for line in profile.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip().startswith("remote "):
            parts = line.split()
            if len(parts) >= 2:
                relay_ip = parts[1]
                break
    if not relay_ip:
        raise ValueError("profile has no remote line")
    ns.relay_route(relay_ip)
    _clean_tuns(ns)
    write_text(log, "")
    # Remove any stale pidfile before OpenVPN can report the old pid as its
    # own or leave that pid to be killed by the probe cleanup path.
    pidfile.unlink(missing_ok=True)
    argv = [
        "ip", "netns", "exec", ns.name, "openvpn",
        "--config", str(profile),
        "--daemon",
        "--writepid", str(pidfile),
        "--log", str(log),
        "--auth-nocache",
        "--connect-retry-max", "1",
        "--connect-timeout", "8",
        "--ping", "1",
        "--ping-exit", "8",
        "--verb", "3",
    ]
    if redirect:
        argv += ["--redirect-gateway", "def1"]
    else:
        argv += ["--route-nopull"]
    res = run(argv, timeout=20)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "openvpn failed to start")
    for _ in range(20):
        pid = _read_pid(pidfile)
        if pid:
            return pid
        time.sleep(0.1)
    return 0


def _stop_openvpn(ns: Netns, pidfile: Path) -> None:
    pid = _read_pid(pidfile)
    _kill_pid(pid)
    pidfile.unlink(missing_ok=True)
    ns.flush_default()
    _clean_tuns(ns)


def tcp_probe(candidate: RelayCandidate, timeout: float = 1.5) -> ProbeResult:
    result = ProbeResult(candidate=candidate.as_dict(), stage="tcp")
    ports = list(PORTS)
    if candidate.remote_port and candidate.remote_port not in ports:
        ports.append(candidate.remote_port)
    for port in ports:
        argv = [
            "timeout", str(timeout), "bash", "-c",
            f"exec 3<>/dev/tcp/{shlex.quote(candidate.ip)}/{port}",
        ]
        started = time.monotonic()
        res = run(argv, timeout=timeout + 1)
        elapsed = int((time.monotonic() - started) * 1000)
        if res.returncode == 0:
            result.tcp_ok = True
            result.tcp_port = port
            result.tcp_ms = elapsed
            return result
    result.error = "tcp unreachable on 443/1194"
    return result


def handshake_probe(candidate: RelayCandidate, slot: SlotConfig,
                    ns: Netns, timeout: int = 10) -> ProbeResult:
    result = ProbeResult(candidate=candidate.as_dict(), tcp_ok=True, stage="handshake")
    if not candidate.config_text:
        result.error = "missing profile"
        return result
    profile = _profile_path(slot, candidate)
    profile.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(profile.parent, 0o700)
    write_text(profile, candidate.config_text)
    log = _probe_log_path(slot, candidate)
    pidfile = profile.with_suffix(".pid")
    pid = 0
    try:
        started = time.monotonic()
        pid = _start_openvpn(slot, ns, profile, log, pidfile, redirect=False)
        ok, text = _wait_log(log, "Initialization Sequence Completed", "AUTH_FAILED", timeout)
        result.handshake_s = round(time.monotonic() - started, 2)
        if ok:
            result.handshake_ok = True
            result.stage = "handshake"
            return result
        if _looks_local_fault(text):
            result.local_fault = True
        if "AUTH_FAILED" in text:
            result.error = "auth failed"
        elif "TLS Error" in text or "TLS handshake failed" in text:
            result.error = "tls handshake failed"
        elif "Connection timed out" in text or "TLS key negotiation failed" in text:
            result.error = "handshake timeout"
        else:
            result.error = "handshake did not complete"
        return result
    except Exception as exc:  # noqa: BLE001 - report stage failure
        result.error = str(exc)[:200]
        result.local_fault = _looks_local_fault(result.error)
        return result
    finally:
        _kill_pid(pid)
        pidfile.unlink(missing_ok=True)
        ns.flush_default()
        _clean_tuns(ns)
        profile.unlink(missing_ok=True)
        log.unlink(missing_ok=True)


def throughput_probe(candidate: RelayCandidate, slot: SlotConfig,
                     ns: Netns, timeout: int = 35) -> ProbeResult:
    # A relay is not promotable until the timed transfer succeeds. Keep this
    # false on every early failure path so a broken tunnel cannot be scored as
    # handshake-complete merely because the handshake stage ran earlier.
    result = ProbeResult(candidate=candidate.as_dict(), tcp_ok=True,
                         handshake_ok=False, stage="throughput")
    profile = _profile_path(slot, candidate)
    profile.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(profile.parent, 0o700)
    write_text(profile, candidate.config_text)
    log = _probe_log_path(slot, candidate)
    pidfile = profile.with_suffix(".pid")
    pid = 0
    try:
        pid = _start_openvpn(slot, ns, profile, log, pidfile, redirect=True)
        ok, text = _wait_log(log, "Initialization Sequence Completed", "AUTH_FAILED", 10)
        if not ok:
            result.error = "tunnel did not establish for throughput"
            result.local_fault = _looks_local_fault(text)
            return result
        if not wait_for(ns.has_default, timeout=8):
            route = ns.exec(["ip", "route", "show"]).stdout
            result.error = f"tunnel has no default route: {route[:160]}"
            return result
        argv = [
            "ip", "netns", "exec", ns.name,
            "env", "-u", "http_proxy", "-u", "https_proxy",
            "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY",
            "-u", "all_proxy", "-u", "ALL_PROXY",
            "curl", "-sS", "--noproxy", "*", "-m", str(timeout),
            "-o", "/dev/null",
            "-w", "%{time_starttransfer} %{time_total} %{size_download} %{http_code}",
            SPEED_URL,
        ]
        res = run(argv, timeout=timeout + 5)
        if res.returncode != 0:
            result.error = (res.stderr or "curl failed").strip()[:200]
            return result
        parts = res.stdout.split()
        if len(parts) != 4:
            result.error = f"unexpected curl output: {res.stdout[:100]}"
            return result
        ttfb, total, size, code = parts
        ttfb_s = _finite_metric(ttfb)
        total_s = _finite_metric(total, positive=True)
        size_bytes = _finite_metric(size)
        if ttfb_s is None or total_s is None or size_bytes is None:
            result.error = "malformed throughput metrics"
            return result
        result.ttfb_ms = int(ttfb_s * 1000)
        result.bytes = int(size_bytes)
        if code != "200" or result.bytes < MIN_TRANSFER_BYTES:
            result.error = f"short transfer (http={code}, bytes={result.bytes})"
            return result
        throughput = round(result.bytes * 8 / total_s / 1_000_000, 2)
        if not math.isfinite(throughput) or throughput <= 0:
            result.error = "non-finite throughput metric"
            return result
        result.throughput_mbps = throughput
        result.handshake_ok = True
        result.stage = "throughput"
        return result
    except Exception as exc:  # noqa: BLE001
        result.error = str(exc)[:200]
        result.local_fault = _looks_local_fault(result.error)
        return result
    finally:
        _kill_pid(pid)
        pidfile.unlink(missing_ok=True)
        ns.flush_default()
        _clean_tuns(ns)
        profile.unlink(missing_ok=True)
        log.unlink(missing_ok=True)


def probe_candidates(
    slot: SlotConfig,
    candidates: list[RelayCandidate],
    *,
    top_n: int = 6,
    do_throughput: bool = True,
    log=print,
) -> list[ProbeResult]:
    ns = probe_netns(slot)
    try:
        ns.up()
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            tcp_results = list(pool.map(tcp_probe, candidates))
        reachable = sorted(
            (r for r in tcp_results if r.tcp_ok),
            key=lambda r: (r.tcp_ms, r.candidate["api_ping_ms"]),
        )[:top_n]
        log(f"[probe {slot.country}] tcp: {len(reachable)}/{len(candidates)} reachable")
        by_fp = {c.fingerprint: c for c in candidates}
        handshake_results: list[ProbeResult] = []
        for result in reachable:
            candidate = by_fp[result.candidate["fingerprint"]]
            hs = handshake_probe(candidate, slot, ns, timeout=slot.start_timeout)
            hs.tcp_ok = True
            hs.tcp_port = result.tcp_port
            hs.tcp_ms = result.tcp_ms
            handshake_results.append(hs)
            log(f"[probe {slot.country}] handshake {candidate.endpoint}: "
                f"{'ok' if hs.handshake_ok else 'fail'} ({hs.error or str(hs.handshake_s) + 's'})")
        if not do_throughput:
            return sorted(handshake_results, key=lambda r: r.score, reverse=True)
        final: list[ProbeResult] = []
        for hs in sorted(handshake_results, key=lambda r: r.handshake_s):
            if not hs.handshake_ok:
                final.append(hs)
                continue
            candidate = by_fp[hs.candidate["fingerprint"]]
            tp = throughput_probe(candidate, slot, ns)
            tp.tcp_ok = True
            tp.tcp_port = hs.tcp_port
            tp.tcp_ms = hs.tcp_ms
            tp.handshake_s = hs.handshake_s
            final.append(tp)
            log(f"[probe {slot.country}] throughput {candidate.endpoint}: "
                f"{tp.throughput_mbps} Mbps, ttfb={tp.ttfb_ms}ms ({tp.error or 'ok'})")
        return sorted(final, key=lambda r: r.score, reverse=True)
    finally:
        ns.down()


def _candidate_from_dict(value: dict) -> RelayCandidate:
    return RelayCandidate(
        hostname=value.get("hostname", ""),
        ip=value.get("ip", ""),
        country=value.get("country", ""),
        country_long=value.get("country_long", ""),
        api_ping=int(value.get("api_ping_ms", -1)),
        api_speed=int(value.get("api_speed_bps", -1)),
        score=int(value.get("score", -1)),
        sessions=int(value.get("sessions", -1)),
        operator=value.get("operator", ""),
        config_b64="",
        config_text="",
        protocol=value.get("protocol", "unknown"),
        remote_port=int(value.get("remote_port", 0)),
    )


def load_candidates(slot: SlotConfig, *, timeout: int = 40) -> list[RelayCandidate]:
    candidates = fetch_candidates(slot.country, timeout=timeout)
    return rank_candidates(candidates, tcp443_policy=slot.tcp443_policy)
