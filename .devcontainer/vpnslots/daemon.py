"""Unified long-running supervisor.

One process owns the direct node, the slot ingress/tunnels, the per-slot state
machine threads, and the pure handoff link file. The shell guardian and
supervisor restart this process if it ever exits, so a running Codespace cannot
silently lose the node stack.  A background health thread probes the public
tunnel providers every 30 seconds and restarts only the affected provider
after consecutive failures.
"""

from __future__ import annotations

import signal
import threading
import time
from pathlib import Path

from . import direct, enhanced, gateway, links, public_health
from .config import DEFAULT_WORKSPACE, SlotConfig
from .engine import SlotEngine


def _log(message: str) -> None:
    print(message, flush=True)


def _ensure_once(workspace: Path, slots: list[SlotConfig], root: Path) -> None:
    try:
        direct.ensure_direct(workspace)
    except Exception as exc:  # noqa: BLE001 - keep supervising other components
        _log(f"[supervisor] direct ensure failed: {exc}")
    try:
        gateway.ensure_ready(slots, root)
    except Exception as exc:  # noqa: BLE001
        _log(f"[supervisor] slot ingress ensure failed: {exc}")
    try:
        links.write_all_links(workspace, slots)
    except Exception as exc:  # noqa: BLE001
        _log(f"[supervisor] link file update failed: {exc}")
    try:
        enhanced.ensure_enhanced(
            workspace, slots, root, start=True, log=_log,
        )
    except Exception as exc:  # noqa: BLE001 - enhanced is isolated
        _log(f"[supervisor] enhanced stack ensure failed: {exc}")


def run_daemon(
    slots: list[SlotConfig],
    *,
    workspace: Path = DEFAULT_WORKSPACE,
    interval: float = 5.0,
) -> int:
    root = slots[0].state_root if slots else Path("/var/lib/vpn-slots")
    stop = threading.Event()

    def _signal(_signum=None, _frame=None):
        stop.set()

    signal.signal(signal.SIGTERM, _signal)
    signal.signal(signal.SIGINT, _signal)

    _ensure_once(workspace, slots, root)
    engines = [SlotEngine(slot, log=_log) for slot in slots]
    threads = []
    for engine in engines:
        thread = threading.Thread(
            target=engine.loop,
            args=(stop.is_set,),
            name=f"slot-{engine.slot.country}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)
    health_thread = threading.Thread(
        target=public_health.run_loop,
        # run_loop/tick operate on the isolated enhanced root, not the legacy
        # slot state root that also holds meta.json for legacy slots.
        args=(enhanced.enhanced_root(root), slots, stop, _log),
        name="public-health",
        daemon=True,
    )
    health_thread.start()
    _log(f"[supervisor] daemon started for {', '.join(s.country for s in slots)}")

    next_ensure = time.monotonic() + interval
    while not stop.is_set():
        now = time.monotonic()
        if now >= next_ensure:
            _ensure_once(workspace, slots, root)
            next_ensure = now + interval
        try:
            links.write_all_links(workspace, slots)
        except Exception as exc:  # noqa: BLE001
            _log(f"[supervisor] link file update failed: {exc}")
        try:
            enhanced.refresh_enhanced_links(workspace, slots, root)
        except Exception as exc:  # noqa: BLE001 - enhanced is isolated
            _log(f"[supervisor] enhanced link update failed: {exc}")
        stop.wait(0.5)
    _log("[supervisor] daemon stopping")
    return 0
