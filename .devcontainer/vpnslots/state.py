"""Advisory file locks and crash-safe atomic state writes.

Every mutating operation takes an exclusive lock on the slot directory. State
files are written through a uniquely named temporary file and ``os.replace`` so
concurrent writers cannot collide on a shared ``.tmp`` path or leave a
half-written JSON file that the supervisor later trusts.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, ValueError, OSError):
        return default


def read_dict(path: Path, default: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read a JSON object, ignoring malformed or non-object state."""
    value = read_json(path, None)
    if isinstance(value, dict):
        return value
    return dict(default) if default is not None else {}


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    payload = json.dumps(value, indent=2, sort_keys=True) + "\n"
    _atomic_write(path, payload.encode("utf-8"), mode)


def write_text(path: Path, text: str, mode: int = 0o600) -> None:
    _atomic_write(path, text.encode("utf-8"), mode)


def append_event(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    event = {"ts": int(time.time()), **event}
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (json.dumps(event, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


@contextlib.contextmanager
def file_lock(path: Path, blocking: bool = True) -> Iterator[bool]:
    """Acquire an advisory exclusive lock on a dedicated lock file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        flags = fcntl.LOCK_EX
        if not blocking:
            flags |= fcntl.LOCK_NB
        try:
            fcntl.flock(fd, flags)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


@contextlib.contextmanager
def slot_lock(path: Path, blocking: bool = False) -> Iterator[bool]:
    """Acquire an advisory lock on the slot.

    Yields True when the lock was acquired. The caller should skip work when it
    receives False (another supervisor owns the slot).
    """
    with file_lock(path, blocking=blocking) as acquired:
        yield acquired


def prune_old_files(directory: Path, prefix: str, keep: int = 5) -> None:
    try:
        files = sorted(
            (p for p in directory.iterdir() if p.is_file() and p.name.startswith(prefix)),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return
    for old in files[keep:]:
        try:
            old.unlink()
        except OSError:
            pass
