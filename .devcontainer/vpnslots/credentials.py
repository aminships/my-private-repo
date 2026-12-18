"""Credential validation and generation helpers.

State directories are private, but a crash or manual edit can still leave an
empty or malformed credential file behind. These helpers distinguish usable
material from corrupt state so the node can regenerate credentials instead of
publishing broken links or failing forever.
"""

from __future__ import annotations

import base64
import re
import tempfile
import uuid as uuidlib
from pathlib import Path

from .netns import run
from .state import write_text

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
WSPATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{1,255}$")


def read_secret(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def valid_uuid(value: str) -> bool:
    return bool(UUID_RE.fullmatch(value or ""))


def valid_wspath(value: str) -> bool:
    return bool(WSPATH_RE.fullmatch(value or ""))


def valid_private_key(text: str) -> bool:
    stripped = (text or "").strip()
    lines = stripped.splitlines()
    if len(lines) < 3:
        return False
    if lines[0].strip() != "-----BEGIN OPENSSH PRIVATE KEY-----":
        return False
    if lines[-1].strip() != "-----END OPENSSH PRIVATE KEY-----":
        return False
    body = "".join(line.strip() for line in lines[1:-1])
    try:
        decoded = base64.b64decode(body, validate=True)
    except (ValueError, TypeError):
        return False
    return decoded.startswith(b"openssh-key-v1\0")


def generate_ed25519_key(private_path: Path) -> None:
    """Generate a fresh unencrypted ed25519 key and replace both key files."""
    private_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".keygen-", dir=str(private_path.parent)
    ) as tmp:
        tmp_key = Path(tmp) / private_path.name
        res = run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(tmp_key)],
            timeout=20,
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or "ssh-keygen failed")
        key_text = tmp_key.read_text(encoding="utf-8")
        pub_path = tmp_key.with_name(tmp_key.name + ".pub")
        pub_text = pub_path.read_text(encoding="utf-8") if pub_path.exists() else ""
    write_text(private_path, key_text, mode=0o600)
    if pub_text:
        write_text(
            private_path.with_name(private_path.name + ".pub"),
            pub_text,
            mode=0o600,
        )


def new_uuid() -> str:
    return str(uuidlib.uuid4())


def new_wspath(prefix: str) -> str:
    return f"/{prefix}-{uuidlib.uuid4().hex[:12]}"
