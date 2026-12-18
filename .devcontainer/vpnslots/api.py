"""VPN Gate API fetching, parsing, and deterministic ranking.

This module is intentionally side-effect free except for the HTTP request. The
prober and engine consume RelayCandidate objects; tests can construct them
directly.
"""

from __future__ import annotations

import base64
import csv
import re
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable

API_URL = "https://www.vpngate.net/api/iphone/"
UA = "srvus-vless-node/1.0 (+https://github.com/amin828763-ops/srvus-vless-node)"


@dataclass
class RelayCandidate:
    hostname: str
    ip: str
    country: str
    country_long: str
    api_ping: int
    api_speed: int
    score: int
    sessions: int
    operator: str
    config_b64: str
    config_text: str = ""
    protocol: str = "unknown"
    remote_port: int = 0
    dns: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        port = self.remote_port or 0
        return f"{self.ip}:{port}/{self.country}"

    @property
    def endpoint(self) -> str:
        return f"{self.ip}:{self.remote_port}" if self.remote_port else self.ip

    def as_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "ip": self.ip,
            "country": self.country,
            "country_long": self.country_long,
            "api_ping_ms": self.api_ping,
            "api_speed_bps": self.api_speed,
            "score": self.score,
            "sessions": self.sessions,
            "operator": self.operator,
            "protocol": self.protocol,
            "remote_port": self.remote_port,
            "fingerprint": self.fingerprint,
        }


def _to_int(value: object, default: int = -1) -> int:
    try:
        return int(float(value))  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return default


def parse_rows(raw: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("*") or line.startswith("#"):
            continue
        try:
            fields = next(csv.reader([line]))
        except csv.Error:
            continue
        if len(fields) >= 15:
            rows.append(fields)
    return rows


def decode_config(b64: str) -> str:
    try:
        return base64.b64decode(b64, validate=False).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - malformed remote data
        return ""


def valid_config(text: str) -> bool:
    return "remote " in text and "client" in text and "dev " in text


def parse_config(text: str) -> tuple[str, int, list[str]]:
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", text, re.MULTILINE)
    proto = re.search(r"^proto\s+(\S+)", text, re.MULTILINE)
    dns = re.findall(r"^dhcp-option\s+DNS\s+(\S+)", text, re.MULTILINE)
    port = int(remote.group(2)) if remote else 0
    return (proto.group(1) if proto else "unknown"), port, dns


def parse_row(fields: list[str]) -> RelayCandidate:
    (hostname, ip, score, ping, speed, country_long, country_short,
     sessions, _uptime, _users, _traffic, _log_type, operator, _message, b64) = fields[:15]
    config = decode_config(b64)
    proto, port, dns = parse_config(config)
    return RelayCandidate(
        hostname=hostname,
        ip=ip.strip(),
        country=country_short.strip().upper(),
        country_long=country_long.strip(),
        api_ping=_to_int(ping),
        api_speed=_to_int(speed),
        score=_to_int(score),
        sessions=_to_int(sessions),
        operator=operator.strip(),
        config_b64=b64.strip(),
        config_text=config if valid_config(config) else "",
        protocol=proto,
        remote_port=port,
        dns=dns,
    )


def fetch_raw(timeout: int = 40) -> str:
    req = urllib.request.Request(API_URL, headers={"User-Agent": UA})
    # The Codespace environment may export HTTP(S)_PROXY. The VPN Gate API is
    # public; bypass any ambient proxy so the measurement is the real path.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def fetch_candidates(
    country: str,
    timeout: int = 40,
    *,
    raw: str | None = None,
    require_config: bool = True,
) -> list[RelayCandidate]:
    raw = fetch_raw(timeout) if raw is None else raw
    country = country.upper()
    out: list[RelayCandidate] = []
    for fields in parse_rows(raw):
        try:
            candidate = parse_row(fields)
        except (ValueError, IndexError):
            continue
        if candidate.country != country:
            continue
        if candidate.api_ping <= 0 or candidate.api_speed <= 0:
            continue
        if require_config and not candidate.config_text:
            continue
        out.append(candidate)
    return out


TCP443_PORT = 443
TCP443_POLICIES = ("off", "prefer", "require")


def normalize_protocol(proto: str | None) -> str:
    """Normalize OpenVPN protocol aliases such as tcp-client to tcp."""
    value = (proto or "").strip().lower()
    if value.startswith("tcp"):
        return "tcp"
    if value.startswith("udp"):
        return "udp"
    if value.startswith("tcp4") or value.startswith("tcp6"):
        return "tcp"
    if value.startswith("udp4") or value.startswith("udp6"):
        return "udp"
    return value or "unknown"


def is_tcp443_candidate(candidate: RelayCandidate) -> bool:
    """True only for an explicit TCP relay on port 443."""
    return (
        int(candidate.remote_port or 0) == TCP443_PORT
        and normalize_protocol(candidate.protocol) == "tcp"
    )


def _validate_policy(policy: str | None) -> str:
    value = "off" if policy is None or not str(policy).strip() else str(policy).strip().lower()
    if value not in TCP443_POLICIES:
        raise ValueError(
            f"unsupported TCP/443 policy: {policy!r} "
            f"(supported: {', '.join(TCP443_POLICIES)})"
        )
    return value


def order_candidates(
    candidates: Iterable[RelayCandidate],
    *,
    tcp443_policy: str = "off",
) -> tuple[list[RelayCandidate], dict]:
    """Stable-partition ranked candidates according to the TCP/443 policy.

    ``off`` preserves legacy ordering. ``prefer`` moves TCP/443 candidates
    ahead of the rest while preserving the relative order inside each group.
    ``require`` keeps only TCP/443 candidates when at least one exists, and
    gracefully falls back to the complete legacy set when none exists.
    """
    policy = _validate_policy(tcp443_policy)
    pool = list(candidates)
    tcp443 = [c for c in pool if is_tcp443_candidate(c)]
    legacy = [c for c in pool if not is_tcp443_candidate(c)]
    meta = {
        "policy": policy,
        "requested": len(pool),
        "tcp443_count": len(tcp443),
        "fallback": False,
        "omitted_non_tcp443": 0,
    }
    if policy == "off":
        return pool, meta
    if policy == "prefer":
        return (tcp443 + legacy) if tcp443 else pool, meta
    # require
    if tcp443:
        meta["omitted_non_tcp443"] = len(legacy)
        return tcp443, meta
    meta["fallback"] = True
    return pool, meta


def rank_candidates_with_policy(
    candidates: Iterable[RelayCandidate],
    *,
    banned: set[str] | None = None,
    tcp443_policy: str = "off",
) -> tuple[list[RelayCandidate], dict]:
    banned = banned or set()
    pool = [
        c for c in candidates
        if c.fingerprint not in banned and c.ip not in banned
    ]
    pool.sort(key=lambda c: (c.api_ping, -c.api_speed, -c.score, c.ip))
    return order_candidates(pool, tcp443_policy=tcp443_policy)


def rank_candidates(
    candidates: Iterable[RelayCandidate],
    *,
    banned: set[str] | None = None,
    tcp443_policy: str = "off",
) -> list[RelayCandidate]:
    ranked, _ = rank_candidates_with_policy(
        candidates, banned=banned, tcp443_policy=tcp443_policy
    )
    return ranked
