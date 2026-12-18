"""Per-slot lifecycle engine.

One engine owns exactly one country, one namespace, one state directory, and
one OpenVPN process. Failures stop at the slot boundary; there is no code path
that sends traffic over the host default route when a slot is unhealthy.
"""

from __future__ import annotations

import math
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from . import process
from .api import (
    TCP443_PORT,
    RelayCandidate,
    fetch_candidates,
    normalize_protocol,
    order_candidates,
    rank_candidates_with_policy,
)
from .bans import BanStore
from .config import SlotConfig
from .netns import Netns, run, slot_netns
from .prober import ProbeResult, probe_candidates
from .state import append_event, read_dict, read_json, slot_lock, write_json, write_text

STATES = ("STOPPED", "PROBING", "STARTING", "HEALTHY", "DEGRADED", "BANNED", "FAIL_CLOSED")
HEALTH_TARGETS = ("1.1.1.1:443", "8.8.8.8:443")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


def _as_str(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else (default if value is None else str(value))


class SlotEngine:
    def __init__(
        self,
        slot: SlotConfig,
        *,
        log: Callable[[str], None] = print,
        fetcher: Callable[[SlotConfig], list[RelayCandidate]] | None = None,
        prober: Callable[..., list[ProbeResult]] | None = None,
    ):
        self.slot = slot
        self.log = log
        self.ns: Netns = slot_netns(slot)
        self.bans = BanStore(slot.banned_json, slot.ban_ttl, slot.max_bans)
        self.fetcher = fetcher or self._fetch
        self.prober = prober or probe_candidates
        self.champion_since = 0.0
        self.last_health = ""
        self.failed_at = 0.0
        slot.ensure()

    # ------------------------------------------------------------------ state
    def _status(self) -> dict:
        return read_dict(self.slot.status_json)

    def set_state(self, state: str, *, reason: str = "", **extra) -> None:
        if state not in STATES:
            raise ValueError(f"invalid state: {state}")
        status = self._status()
        status.update({
            "country": self.slot.country,
            "slot": self.slot.country.lower(),
            "state": state,
            "reason": reason,
            "updated": int(time.time()),
            "tcp443_policy": self.slot.tcp443_policy,
            **extra,
        })
        if state == "HEALTHY" and self.failed_at:
            status["recovery_seconds"] = round(time.time() - self.failed_at, 1)
            self.failed_at = 0.0
        write_json(self.slot.status_json, status)
        append_event(self.slot.state_dir / "events.jsonl",
                     {"event": state, "country": self.slot.country, "reason": reason, **extra})

    def current(self) -> dict:
        return read_dict(self.slot.current_json)

    def _write_current(self, candidate: RelayCandidate, result: ProbeResult) -> None:
        record = {
            "country": self.slot.country,
            "hostname": candidate.hostname,
            "ip": candidate.ip,
            "remote_port": candidate.remote_port,
            "operator": candidate.operator,
            "protocol": candidate.protocol,
            "fingerprint": candidate.fingerprint,
            "api_ping_ms": candidate.api_ping,
            "api_speed_bps": candidate.api_speed,
            "handshake_s": result.handshake_s,
            "throughput_mbps": result.throughput_mbps,
            "ttfb_ms": result.ttfb_ms,
            "score": result.score,
            "started_at": int(time.time()),
            "netns": self.slot.netns,
            "socks_port": self.slot.socks_port,
        }
        write_json(self.slot.current_json, record)

    def clear_current(self) -> None:
        self.slot.current_json.unlink(missing_ok=True)

    # --------------------------------------------------------------- OpenVPN
    def ovpn_pid(self) -> int:
        try:
            return int(self.slot.openvpn_pid.read_text().strip())
        except (OSError, ValueError):
            return 0

    def ovpn_alive(self) -> bool:
        pid = self.ovpn_pid()
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            return True
        return comm == "openvpn"

    def _clean_tuns(self) -> None:
        res = self.ns.exec(["ip", "-o", "link", "show"])
        for line in res.stdout.splitlines():
            match = re.match(r"\d+:\s+(tun\d+):", line)
            if match:
                self.ns.exec(["ip", "link", "del", match.group(1)])

    def stop_openvpn(self) -> None:
        pid = self.ovpn_pid()
        # Never signal a recycled or corrupt pidfile entry belonging to some
        # other process (for example the daemon itself).
        if pid > 0 and process.pid_alive(pid, "openvpn"):
            try:
                os.kill(pid, 15)
            except OSError:
                pass
            for _ in range(30):
                if not process.pid_alive(pid, "openvpn"):
                    break
                time.sleep(0.1)
            else:
                if process.pid_alive(pid, "openvpn"):
                    try:
                        os.kill(pid, 9)
                    except OSError:
                        pass
        self.slot.openvpn_pid.unlink(missing_ok=True)
        self.ns.flush_default()
        self._clean_tuns()

    def _socks_pids(self) -> list[int]:
        res = run(["ip", "netns", "pids", self.slot.netns])
        pids = []
        for token in res.stdout.split():
            try:
                pid = int(token)
            except ValueError:
                continue
            try:
                comm = Path(f"/proc/{pid}/comm").read_text().strip()
            except OSError:
                continue
            if comm == "xray":
                pids.append(pid)
        return pids

    def socks_alive(self) -> bool:
        return bool(self._socks_pids()) and self.ns.socks_open(self.slot.socks_port)

    def ensure_socks(self) -> bool:
        if self.socks_alive():
            return True
        self.stop_socks()
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks-in",
                "listen": self.slot.ns_ip,
                "port": self.slot.socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }],
            "outbounds": [{
                "tag": "freedom-out",
                "protocol": "freedom",
                "settings": {},
                "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
            }],
        }
        write_json(self.slot.socks_json, cfg)
        try:
            fd = os.open(self.slot.socks_log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "ab") as log_fh:
                subprocess.Popen(
                    ["ip", "netns", "exec", self.slot.netns, "setsid", "xray", "run", "-c", str(self.slot.socks_json)],
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
        except OSError as exc:
            self.log(f"[{self.slot.country}] cannot start socks: {exc}")
            return False
        for _ in range(20):
            if self.socks_alive():
                return True
            time.sleep(0.25)
        self.log(f"[{self.slot.country}] socks did not bind {self.slot.ns_ip}:{self.slot.socks_port}")
        return False

    def stop_socks(self) -> None:
        for pid in self._socks_pids():
            try:
                os.kill(pid, 15)
            except OSError:
                continue
        for _ in range(20):
            if not self._socks_pids():
                return
            time.sleep(0.1)
        for pid in self._socks_pids():
            try:
                os.kill(pid, 9)
            except OSError:
                pass

    def _start_openvpn(self, candidate: RelayCandidate) -> None:
        self.ns.up()
        self.ns.relay_route(candidate.ip)
        write_text(self.slot.current_ovpn, candidate.config_text)
        log = self.slot.openvpn_log
        # Pre-create the log privately; OpenVPN may otherwise create it with
        # the caller's ambient umask when run outside the supervised umask.
        write_text(log, "")
        argv = [
            "ip", "netns", "exec", self.slot.netns, "openvpn",
            "--config", str(self.slot.current_ovpn),
            "--daemon",
            "--writepid", str(self.slot.openvpn_pid),
            "--log", str(log),
            "--auth-nocache",
                "--connect-retry-max", "1",
            "--connect-timeout", "8",
            "--ping", "1",
            "--ping-exit", "8",
            "--redirect-gateway", "def1",
            "--verb", "3",
        ]
        res = run(argv, timeout=20)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or "openvpn failed to start")

    # ---------------------------------------------------------------- health
    def health(self) -> tuple[bool, str]:
        if not self.ovpn_alive():
            return False, "openvpn process missing"
        if not self.ns.exists():
            return False, "namespace missing"
        if not self.ns.has_default():
            return False, "no tunnel default route"
        if not self.socks_alive():
            return False, "socks listener missing"
        for target in HEALTH_TARGETS:
            if self.ns.tcp_ok(target):
                # Some VPN Gate relays filter or rate-limit UDP DNS while the
                # tunnel itself is healthy. Treat that as a degraded signal,
                # not a hard failure: tearing the tunnel down would interrupt
                # TCP traffic and cannot improve the relay-side policy.
                if not self.ns.dns_udp_ok(timeout=1.5):
                    return True, "udp dns degraded"
                return True, "ok"
        return False, "tunnel tcp health failed"

    def _wait_healthy(self, timeout: int) -> tuple[bool, str]:
        deadline = time.time() + timeout
        last = "not started"
        while time.time() < deadline:
            ok, reason = self.health()
            last = reason
            if ok:
                return True, reason
            time.sleep(0.5)
        return False, last

    # --------------------------------------------------------------- promote
    def start(self, candidate: RelayCandidate, result: ProbeResult, reason: str = "") -> bool:
        self.set_state("STARTING", reason=reason, relay=candidate.endpoint)
        try:
            self.ns.up()
            if not self.ensure_socks():
                self.fail_closed("socks listener could not start")
                return False
            self.stop_openvpn()
            self._start_openvpn(candidate)
        except Exception as exc:  # noqa: BLE001 - local start failure
            self.log(f"[{self.slot.country}] start failed: {exc}")
            self.fail_closed(f"start failed: {exc}")
            return False
        ok, why = self._wait_healthy(self.slot.start_timeout)
        if not ok:
            self.log(f"[{self.slot.country}] unhealthy after start: {why}")
            if self.ovpn_alive() and self.ns.has_default():
                self.bans.add(candidate.fingerprint, candidate.ip, "health")
                self.set_state("BANNED", reason=f"relay unhealthy: {why}",
                               relay=candidate.endpoint)
            else:
                self.set_state("DEGRADED", reason=f"local or start fault: {why}",
                               relay=candidate.endpoint)
            self.fail_closed(f"relay unhealthy: {why}")
            return False
        self._write_current(candidate, result)
        self.champion_since = time.time()
        state = "HEALTHY" if why == "ok" else "DEGRADED"
        detail = why if why == "ok" else (reason + "; " + why if reason else why)
        if state == "DEGRADED" and not self.failed_at:
            self.failed_at = time.time()
        self.set_state(state, reason=detail,
                       relay=candidate.endpoint, fingerprint=candidate.fingerprint,
                       score=result.score)
        self.log(f"[{self.slot.country}] {state} {candidate.endpoint} "
                 f"{result.throughput_mbps} Mbps ttfb={result.ttfb_ms}ms ({detail})")
        return True

    def fail_closed(self, reason: str) -> None:
        if not self.failed_at:
            self.failed_at = time.time()
        try:
            self.stop_openvpn()
            self.stop_socks()
        except Exception:  # noqa: BLE001
            pass
        self.ns.flush_default()
        self.clear_current()
        self.set_state("FAIL_CLOSED", reason=reason)
        self.log(f"[{self.slot.country}] FAIL_CLOSED: {reason}")

    # --------------------------------------------------------------- probing
    def _fetch(self) -> list[RelayCandidate]:
        ranked, _ = rank_candidates_with_policy(
            fetch_candidates(self.slot.country),
            banned=self.bans.active() | self.bans.active_ips(),
            tcp443_policy=self.slot.tcp443_policy,
        )
        return ranked

    @staticmethod
    def _result_is_tcp443(result: ProbeResult) -> bool:
        value = result.candidate if isinstance(result.candidate, dict) else {}
        try:
            port = int(value.get("remote_port") or 0)
        except (TypeError, ValueError):
            port = 0
        return (
            port == TCP443_PORT
            and normalize_protocol(_as_str(value.get("protocol"), "")) == "tcp"
        )

    def _policy_order_results(self, results: list[ProbeResult]) -> list[ProbeResult]:
        policy = self.slot.tcp443_policy
        if policy == "off":
            return list(results)
        tcp443 = [r for r in results if self._result_is_tcp443(r)]
        legacy = [r for r in results if not self._result_is_tcp443(r)]
        if policy == "prefer":
            return (tcp443 + legacy) if tcp443 else list(results)
        return tcp443 if tcp443 else list(results)

    def _cached_results(self) -> list[ProbeResult]:
        raw = read_json(self.slot.probe_json, {})
        if not isinstance(raw, dict):
            return []
        items = raw.get("results", [])
        if not isinstance(items, list):
            return []
        results = []
        for item in items:
            if not isinstance(item, dict):
                continue
            candidate = item.get("candidate")
            if not isinstance(candidate, dict):
                continue
            try:
                handshake_ok = item.get("handshake_ok") is True
                result = ProbeResult(
                    candidate=dict(candidate),
                    tcp_ok=item.get("tcp_ok") is True,
                    tcp_port=_as_int(item.get("tcp_port"), 0),
                    tcp_ms=_as_int(item.get("tcp_ms"), 0),
                    handshake_ok=handshake_ok,
                    handshake_s=_as_float(item.get("handshake_s"), 0.0),
                    ttfb_ms=_as_int(item.get("ttfb_ms"), 0),
                    throughput_mbps=_as_float(item.get("throughput_mbps"), 0.0),
                    bytes=_as_int(item.get("bytes"), 0),
                    error=_as_str(item.get("error"), ""),
                    local_fault=item.get("local_fault") is True,
                    stage=_as_str(item.get("stage"), "tcp"),
                    scored_at=_as_int(item.get("scored_at"), 0),
                )
                _ = result.score
            except (TypeError, ValueError):
                continue
            results.append(result)
        return sorted(results, key=lambda r: r.score, reverse=True)

    def _merge_results(self, results: list[ProbeResult]) -> list[ProbeResult]:
        """Preserve earlier measured relays across a newer probe cycle.

        A failed API snapshot must not erase the last known-good cached relay.
        New measurements win for the same fingerprint, then the cache is
        bounded to the best-scoring entries.
        """
        merged: dict[str, ProbeResult] = {}
        for item in self._cached_results():
            value = item.candidate if isinstance(item.candidate, dict) else {}
            fingerprint = _as_str(value.get("fingerprint"), "")
            if fingerprint:
                merged[fingerprint] = item
        for item in results:
            value = item.candidate if isinstance(item.candidate, dict) else {}
            fingerprint = _as_str(value.get("fingerprint"), "")
            if fingerprint:
                merged[fingerprint] = item
        return sorted(merged.values(), key=lambda r: r.score, reverse=True)[:50]

    def _save_results(self, results: list[ProbeResult]) -> None:
        results = self._merge_results(results)
        write_json(self.slot.probe_json, {
            "country": self.slot.country,
            "updated": int(time.time()),
            "results": [r.as_dict() for r in results],
        })

    def _candidate_from_result(self, result: ProbeResult) -> RelayCandidate:
        value = result.candidate if isinstance(result.candidate, dict) else {}
        return RelayCandidate(
            hostname=_as_str(value.get("hostname"), ""),
            ip=_as_str(value.get("ip"), ""),
            country=_as_str(value.get("country"), self.slot.country),
            country_long=_as_str(value.get("country_long"), ""),
            api_ping=_as_int(value.get("api_ping_ms"), -1),
            api_speed=_as_int(value.get("api_speed_bps"), -1),
            score=_as_int(value.get("score"), -1),
            sessions=_as_int(value.get("sessions"), -1),
            operator=_as_str(value.get("operator"), ""),
            config_b64="",
            config_text=_as_str(value.get("config_text"), ""),
            protocol=_as_str(value.get("protocol"), "unknown"),
            remote_port=max(0, _as_int(value.get("remote_port"), 0)),
        )

    def _try_results(self, results: list[ProbeResult], reason: str) -> bool:
        banned = self.bans.active()
        ordered = self._policy_order_results(results)
        if (
            results
            and self.slot.tcp443_policy == "require"
            and not any(self._result_is_tcp443(r) for r in results)
        ):
            self.log(
                f"[{self.slot.country}] TCP/443 policy require: "
                "no TCP/443 candidates available; falling back to legacy set"
            )
        for result in ordered:
            if not result.promotable:
                continue
            candidate = result.candidate if isinstance(result.candidate, dict) else {}
            config_text = candidate.get("config_text")
            ip = candidate.get("ip")
            fingerprint = candidate.get("fingerprint")
            if not isinstance(config_text, str) or not config_text.strip():
                continue
            if not isinstance(ip, str) or not ip.strip():
                continue
            if not isinstance(fingerprint, str) or not fingerprint:
                continue
            if fingerprint in banned:
                continue
            try:
                relay = self._candidate_from_result(result)
            except (TypeError, ValueError):
                continue
            # Never promote malformed, cross-country, or ban-evading cached
            # candidate metadata.
            if relay.ip != ip or relay.country != self.slot.country:
                continue
            if relay.fingerprint != fingerprint or relay.fingerprint in banned:
                continue
            if self.start(relay, result, reason=reason):
                return True
        return False

    def _probe_and_promote(self, reason: str) -> bool:
        self.set_state("PROBING", reason=reason)
        try:
            candidates = self.fetcher()
        except Exception as exc:  # noqa: BLE001 - API outage
            self.log(f"[{self.slot.country}] API failure: {exc}")
            self.fail_closed(f"API failure: {exc}")
            return False
        candidates = [c for c in candidates if c.fingerprint not in self.bans.active()]
        candidates, policy_meta = order_candidates(
            candidates, tcp443_policy=self.slot.tcp443_policy
        )
        if not candidates:
            self.fail_closed(f"no candidates for {self.slot.country}")
            return False
        if policy_meta["fallback"]:
            self.log(
                f"[{self.slot.country}] TCP/443 policy require: "
                "no TCP/443 candidates available; falling back to legacy set"
            )
        elif policy_meta["omitted_non_tcp443"]:
            self.log(
                f"[{self.slot.country}] TCP/443 policy require: "
                f"using {len(candidates)} TCP/443 candidates"
            )
        self.log(f"[{self.slot.country}] probing {len(candidates)} candidates")
        try:
            results = self.prober(self.slot, candidates, log=self.log)
        except Exception as exc:  # noqa: BLE001 - local probe fault
            self.log(f"[{self.slot.country}] probe failure: {exc}")
            self.fail_closed(f"probe failure: {exc}")
            return False
        results = [
            r for r in results
            if isinstance(r, ProbeResult) and isinstance(r.candidate, dict)
        ]
        if not results:
            self.fail_closed("probe produced no results")
            return False
        for result in results:
            result.candidate["config_text"] = next(
                (c.config_text for c in candidates
                 if c.fingerprint == _as_str(result.candidate.get("fingerprint"), "")), ""
            )
        self._save_results(results)
        for result in results:
            if result.handshake_ok:
                continue
            value = result.candidate
            fingerprint = _as_str(value.get("fingerprint"), "")
            ip = _as_str(value.get("ip"), "")
            reason_type = "throughput" if result.stage == "throughput" else "handshake"
            if fingerprint and not result.local_fault:
                self.bans.add(fingerprint, ip, reason_type)
            elif result.local_fault:
                self.log(f"[{self.slot.country}] local probe fault, not banning {ip}")
        if self._try_results(results, reason="measured winner"):
            return True
        self.fail_closed("all probed relays failed")
        return False

    # --------------------------------------------------------------- cycles
    def run_cycle(self) -> str:
        with slot_lock(self.slot.lock_file) as acquired:
            if not acquired:
                self.log(f"[{self.slot.country}] another process owns the slot")
                return "LOCKED"
            try:
                self.ns.up()
                if not self.ensure_socks():
                    self.fail_closed("socks listener could not start")
                    return "FAIL_CLOSED"
            except Exception as exc:  # noqa: BLE001 - local isolation fault
                self.fail_closed(f"namespace setup failed: {exc}")
                return "FAIL_CLOSED"
            current = self.current()
            current_ip = current.get("ip")
            has_current = bool(
                current.get("country") == self.slot.country
                and isinstance(current_ip, str)
                and current_ip.strip()
            )
            if has_current:
                ok, reason = self.health()
                self.last_health = reason
                if ok:
                    state = "HEALTHY" if reason == "ok" else "DEGRADED"
                    if state == "DEGRADED":
                        self.failed_at = self.failed_at or time.time()
                    self.set_state(state, reason=reason)
                    if state == "HEALTHY":
                        if not self.champion_since:
                            started = _as_float(current.get("started_at"), 0.0)
                            self.champion_since = started if started > 0 else time.time()
                        self._maybe_challenger()
                        return str(self._status().get("state") or state)
                    return state
                self.failed_at = self.failed_at or time.time()
                self.set_state("DEGRADED", reason=reason)
                self.stop_openvpn()
            if self._try_results(self._cached_results(), reason="cached failover"):
                return str(self._status().get("state") or "HEALTHY")
            if self._probe_and_promote("no healthy relay"):
                return str(self._status().get("state") or "HEALTHY")
            return "FAIL_CLOSED"

    def _champion_snapshot(
        self, current: dict
    ) -> tuple[RelayCandidate, ProbeResult] | None:
        """Capture enough of the healthy champion to roll back a failed challenger."""
        champion_fp = _as_str(current.get("fingerprint"), "")
        champion_cfg = ""
        try:
            champion_cfg = self.slot.current_ovpn.read_text(
                encoding="utf-8", errors="replace"
            )
        except OSError:
            pass
        for item in self._cached_results():
            if not item.handshake_ok:
                continue
            value = item.candidate if isinstance(item.candidate, dict) else {}
            if champion_fp and _as_str(value.get("fingerprint"), "") == champion_fp:
                candidate = self._candidate_from_result(item)
                if champion_cfg:
                    candidate.config_text = champion_cfg
                if candidate.config_text and candidate.ip:
                    return candidate, item
                break
        ip = _as_str(current.get("ip"), "")
        if not ip or not champion_cfg:
            return None
        remote_port = max(0, _as_int(current.get("remote_port"), 0))
        if remote_port == 0 and champion_fp:
            port_text = champion_fp.rsplit("/", 1)[0].rsplit(":", 1)[-1]
            remote_port = max(0, _as_int(port_text, 0))
        candidate_dict = {
            "hostname": _as_str(current.get("hostname"), ""),
            "ip": ip,
            "country": self.slot.country,
            "country_long": "",
            "api_ping_ms": _as_int(current.get("api_ping_ms"), -1),
            "api_speed_bps": _as_int(current.get("api_speed_bps"), -1),
            "score": _as_int(current.get("score"), -1),
            "sessions": 0,
            "operator": _as_str(current.get("operator"), ""),
            "protocol": _as_str(current.get("protocol"), "unknown"),
            "config_text": champion_cfg,
            "remote_port": remote_port,
            "fingerprint": champion_fp or f"{ip}:{remote_port}/{self.slot.country}",
        }
        result = ProbeResult(
            candidate=candidate_dict,
            tcp_ok=True,
            handshake_ok=True,
            handshake_s=_as_float(current.get("handshake_s"), 0.0),
            ttfb_ms=_as_int(current.get("ttfb_ms"), 0),
            throughput_mbps=_as_float(current.get("throughput_mbps"), 0.0),
            stage="throughput",
        )
        return self._candidate_from_result(result), result

    def _maybe_challenger(self) -> None:
        if time.time() - self.champion_since < 300:
            return
        current = self.current()
        best = next(
            (r for r in self._policy_order_results(self._cached_results()) if r.promotable),
            None,
        )
        if not best:
            return
        best_value = best.candidate if isinstance(best.candidate, dict) else {}
        if _as_str(best_value.get("fingerprint"), "") == _as_str(
            current.get("fingerprint"), ""
        ):
            return
        if best.score <= _as_float(current.get("score"), 0.0) * 1.20:
            return
        candidate = self._candidate_from_result(best)
        if not candidate.config_text or not candidate.ip:
            return
        champion = self._champion_snapshot(current)
        self.log(f"[{self.slot.country}] challenger {candidate.endpoint} "
                 f"score {best.score} beats champion {current.get('score')}")
        if self.start(candidate, best, reason="challenger promotion"):
            return
        if champion is None:
            return
        champion_candidate, champion_result = champion
        self.log(f"[{self.slot.country}] challenger failed; restoring champion "
                 f"{champion_candidate.endpoint}")
        if self.start(champion_candidate, champion_result, reason="champion restore"):
            self.log(f"[{self.slot.country}] champion restored {champion_candidate.endpoint}")
        else:
            self.log(f"[{self.slot.country}] champion restore failed")

    def loop(self, stop_when: Callable[[], bool] | None = None) -> None:
        while not (stop_when and stop_when()):
            started = time.time()
            try:
                self.run_cycle()
            except Exception as exc:  # noqa: BLE001 - keep the slot loop alive
                self.log(f"[{self.slot.country}] cycle error: {exc}")
                try:
                    self.fail_closed(f"cycle error: {exc}")
                except Exception:  # noqa: BLE001
                    pass
            elapsed = time.time() - started
            time.sleep(max(1.0, self.slot.check_every - elapsed))


def run_engines(slots: list[SlotConfig], *, log: Callable[[str], None] = print) -> None:
    import threading

    threads = []
    for slot in slots:
        engine = SlotEngine(slot, log=log)
        thread = threading.Thread(
            target=engine.loop,
            name=f"slot-{slot.country}",
            daemon=False,
        )
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()
