"""Deduplicated, expiring relay bans.

The legacy supervisor used a rolling text file of IPs. That has two problems:
one relay can occupy several slots, and a local namespace failure can ban a
healthy relay. This store keys bans by a stable fingerprint and records why the
ban happened plus an expiry.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .state import read_json, write_json

RELAY_ERRORS = {"handshake", "health", "timeout", "auth", "tunnel"}
LOCAL_ERRORS = {"netns", "route", "socks", "dns", "config"}


@dataclass
class BanEntry:
    fingerprint: str
    ip: str
    reason: str
    created_at: int
    expires_at: int
    source: str = "relay"


class BanStore:
    def __init__(self, path: Path, ttl: int = 3600, max_entries: int = 8):
        self.path = path
        self.ttl = ttl
        self.max_entries = max_entries
        self._entries: dict[str, BanEntry] = {}
        self._load()

    def _load(self) -> None:
        raw = read_json(self.path, [])
        if not isinstance(raw, list):
            raw = []
        now = int(time.time())
        for item in raw:
            if not isinstance(item, dict):
                continue
            try:
                entry = BanEntry(
                    fingerprint=str(item["fingerprint"]),
                    ip=str(item["ip"]),
                    reason=str(item.get("reason", "unknown")),
                    created_at=int(item.get("created_at", now)),
                    expires_at=int(item.get("expires_at", now + self.ttl)),
                    source=str(item.get("source", "relay")),
                )
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            if entry.expires_at > now:
                self._entries[entry.fingerprint] = entry
        self._prune()

    def _prune(self, protect: str | None = None) -> None:
        now = int(time.time())
        self._entries = {
            k: v for k, v in self._entries.items() if v.expires_at > now
        }
        excess = len(self._entries) - self.max_entries
        if excess > 0:
            ordered = sorted(
                enumerate(self._entries.values()),
                key=lambda item: (item[1].created_at, item[0]),
            )
            for _, entry in ordered:
                if excess <= 0:
                    break
                if protect is not None and entry.fingerprint == protect:
                    continue
                self._entries.pop(entry.fingerprint, None)
                excess -= 1

    def active(self) -> set[str]:
        self._prune()
        return set(self._entries)

    def active_ips(self) -> set[str]:
        self._prune()
        return {e.ip for e in self._entries.values()}

    def add(
        self,
        fingerprint: str,
        ip: str,
        reason: str,
        source: str = "relay",
        ttl: int | None = None,
    ) -> bool:
        """Add a ban. Returns False for local faults and duplicate entries."""

        if source == "local" or reason in LOCAL_ERRORS:
            return False
        self._prune()
        if fingerprint in self._entries:
            return False
        now = int(time.time())
        ttl = self.ttl if ttl is None else ttl
        self._entries[fingerprint] = BanEntry(
            fingerprint=fingerprint,
            ip=ip,
            reason=reason,
            created_at=now,
            expires_at=now + ttl,
            source=source,
        )
        self._prune(protect=fingerprint)
        self.save()
        return True

    def remove(self, fingerprint: str) -> bool:
        self._prune()
        if fingerprint not in self._entries:
            return False
        del self._entries[fingerprint]
        self.save()
        return True

    def clear(self) -> None:
        self._entries.clear()
        self.save()

    def as_list(self) -> list[dict[str, Any]]:
        self._prune()
        return [asdict(e) for e in self._entries.values()]

    def save(self) -> None:
        write_json(self.path, self.as_list())
