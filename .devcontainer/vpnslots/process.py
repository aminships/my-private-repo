"""Small Linux process helpers shared by the direct node and slot gateway."""

from __future__ import annotations

import math
import os
import signal
import time
from pathlib import Path


def _argv(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def _iter_pids() -> list[int]:
    pids = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    for entry in entries:
        if entry.isdigit():
            pids.append(int(entry))
    return pids


def pid_alive(pid: int, comm: str | None = None) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    if comm:
        try:
            actual = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
        except OSError:
            return False
        return actual == comm
    return True


def restart_grace_elapsed(marker: Path, grace: float = 60.0) -> bool:
    """Return True when a restart marker is missing, invalid or older than grace."""
    try:
        started = float(marker.read_text(encoding="utf-8").strip())
    except (OSError, ValueError, OverflowError):
        return True
    if not math.isfinite(started):
        return True
    return time.time() - started >= grace


def read_pidfile(path: Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0


def pids_for_script(script: Path) -> list[int]:
    target = str(script)
    resolved = str(script.resolve())
    found = []
    for pid in _iter_pids():
        if pid == os.getpid():
            continue
        argv = _argv(pid)
        if not argv:
            continue
        if any(arg in (target, resolved) for arg in argv[1:]):
            found.append(pid)
    return found


def pids_for_xray(config_path: Path) -> list[int]:
    target = str(config_path)
    found = []
    for pid in _iter_pids():
        argv = _argv(pid)
        if not argv or Path(argv[0]).name != "xray":
            continue
        if "run" in argv and target in argv and "-test" not in argv:
            found.append(pid)
    return found


def pids_for_daemon() -> list[int]:
    """Find the unified ``python3 -m vpnslots ... daemon`` process."""
    found = []
    for pid in _iter_pids():
        if pid == os.getpid():
            continue
        argv = _argv(pid)
        if len(argv) < 4 or not Path(argv[0]).name.startswith("python"):
            continue
        try:
            module_index = argv.index("-m")
        except ValueError:
            continue
        if module_index + 1 >= len(argv) or argv[module_index + 1] != "vpnslots":
            continue
        if "daemon" in argv[module_index + 2:]:
            found.append(pid)
    return found


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except OSError:
        return False


def terminate_pids(pids: list[int], *, timeout: float = 5.0, group: bool = True) -> None:
    """Stop pids and, when they lead a session, their entire process group.

    Tunnels and Xray processes are spawned with ``start_new_session=True``.
    Signalling only the wrapper shell would leave its child ``ssh`` or Xray
    alive, so group leaders are terminated as a unit.
    """

    my_pgid = os.getpgrp()
    targets: list[tuple[str, int]] = []
    seen: set[int] = set()
    for pid in pids:
        if pid <= 0 or pid in seen or not pid_alive(pid):
            continue
        seen.add(pid)
        pgid = None
        if group:
            try:
                candidate = os.getpgid(pid)
            except OSError:
                candidate = -1
            if candidate == pid and candidate != my_pgid:
                pgid = candidate
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
            targets.append(("pgid", pgid))
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            targets.append(("pid", pid))

    def _alive(kind: str, ident: int) -> bool:
        return _group_alive(ident) if kind == "pgid" else pid_alive(ident)

    deadline = time.time() + timeout
    while targets and time.time() < deadline:
        targets = [(kind, ident) for kind, ident in targets if _alive(kind, ident)]
        if targets:
            time.sleep(0.1)
    for kind, ident in targets:
        try:
            if kind == "pgid":
                os.killpg(ident, signal.SIGKILL)
            else:
                os.kill(ident, signal.SIGKILL)
        except OSError:
            pass
