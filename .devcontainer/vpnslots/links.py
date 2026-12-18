"""Single handoff link file: raw VLESS URIs only.

``ALL-LINKS.txt`` is intentionally comment-free and blank-line-free so it can
be copied or imported directly. It contains the direct node first, followed by
each slot whose tunnel is currently healthy and fresh. FAIL_CLOSED, PROBING
and stale slots are omitted rather than advertised as working.
"""

from __future__ import annotations

import math
import os
import time
from pathlib import Path

from . import direct, gateway
from .config import DEFAULT_WORKSPACE, SlotConfig
from .state import read_dict, write_text

ALL_LINKS_NAME = "ALL-LINKS.txt"
DEFAULT_STALE_AFTER = 120.0


def link_path(workspace: Path = DEFAULT_WORKSPACE) -> Path:
    return Path(workspace) / ALL_LINKS_NAME


def _slot_is_healthy(slot: SlotConfig, stale_after: float) -> bool:
    status = read_dict(slot.status_json)
    current = read_dict(slot.current_json)
    # Only fully healthy slots are advertised. FAIL_CLOSED, PROBING,
    # DEGRADED and stale slots are omitted from the handoff file.
    if status.get("state") != "HEALTHY":
        return False
    if status.get("country") != slot.country or current.get("country") != slot.country:
        return False
    if not current.get("ip"):
        return False
    updated = status.get("updated")
    if not isinstance(updated, (int, float)) or isinstance(updated, bool):
        return False
    try:
        age = time.time() - float(updated)
    except (TypeError, ValueError, OverflowError):
        return False
    if not math.isfinite(age) or abs(age) > stale_after:
        return False
    return gateway.tunnel_alive(slot)


def all_links(
    workspace: Path = DEFAULT_WORKSPACE,
    slots: list[SlotConfig] | None = None,
    *,
    stale_after: float = DEFAULT_STALE_AFTER,
) -> list[str]:
    lines: list[str] = []
    direct_value = direct.direct_link(workspace)
    if direct_value.startswith("vless://"):
        lines.append(direct_value)
    for slot in slots or []:
        if not _slot_is_healthy(slot, stale_after):
            continue
        try:
            link = gateway.make_link(slot)
        except RuntimeError:
            continue
        if link.startswith("vless://"):
            lines.append(link)
    return lines


def write_all_links(
    workspace: Path = DEFAULT_WORKSPACE,
    slots: list[SlotConfig] | None = None,
    *,
    stale_after: float = DEFAULT_STALE_AFTER,
) -> tuple[Path, int]:
    path = link_path(workspace)
    lines = all_links(workspace, slots, stale_after=stale_after)
    content = "\n".join(lines) + ("\n" if lines else "")
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    mode_ok = False
    try:
        mode_ok = (os.stat(path).st_mode & 0o777) == 0o600
    except OSError:
        pass
    if existing != content or not mode_ok:
        write_text(path, content, mode=0o600)
    return path, len(lines)


def read_links(workspace: Path = DEFAULT_WORKSPACE) -> list[str]:
    try:
        text = link_path(workspace).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line for line in text.splitlines() if line.strip()]
