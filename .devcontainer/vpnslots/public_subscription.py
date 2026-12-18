"""Private V2Ray subscription views served by the existing srv.us ingress.

The public HTTP tunnel is the only external ingress: srv.us forwards to the
loopback nginx proxy, which serves exactly ``/sub/<token>`` from private files
under ``<enhanced_root>/public/subscription/``.  Each view (aggregate plus one
per provider) has its own persisted 256-bit token in ``tokens.json`` (mode
600).  Payloads are standard padded Base64 of LF-separated ``vless://`` lines
and are replaced atomically; a view with no links has no payload file so the
endpoint returns 404 instead of an empty subscription.

Tokens, payloads and the repo-root ``SUBSCRIPTION-URL.txt`` are never included
in normal status, metadata, manifests or logs.  ``SUBSCRIPTION-URL.txt`` is
mode 600, gitignored and regenerated only when the srv.us HTTP hostname and
tokens are ready.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from pathlib import Path

from . import public_artifacts, public_exposure
from .state import file_lock, read_dict

VIEWS = ("all",) + tuple(public_exposure.PROVIDERS)
TOKEN_SCHEMA = "public-subscription-tokens-v1"
SUBSCRIPTION_URL_NAME = "SUBSCRIPTION-URL.txt"
TOKEN_BYTES = 32
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_SRVUS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.srv\.us$"
)
_URL_RE = re.compile(r"https?://\S+|vless://\S+")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{40,}")
_MAX_HOST_LEN = 253


def _safe_reason(value: object) -> str:
    text = _URL_RE.sub("<redacted-url>", str(value or ""))
    text = _LONG_TOKEN_RE.sub("<redacted>", text)
    return text.strip()[:240]


def subscription_url_path(workspace: Path | str) -> Path:
    return Path(workspace) / SUBSCRIPTION_URL_NAME


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _mode(path: Path) -> int | None:
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


def _write_json_if_changed(path: Path, value: dict, mode: int = 0o600) -> bool:
    desired = json.dumps(value, indent=2, sort_keys=True) + "\n"
    return public_artifacts._write_text_if_changed(path, desired, mode=mode)


def _write_text_if_changed(path: Path, content: str, mode: int = 0o600) -> bool:
    return public_artifacts._write_text_if_changed(path, content, mode=mode)


def _valid_srvus_host(value: object) -> bool:
    if not isinstance(value, str):
        return False
    host = value.strip().lower()
    if not host or len(host) > _MAX_HOST_LEN:
        return False
    return bool(_SRVUS_HOST_RE.fullmatch(host))


def _new_token(used: set[str]) -> str:
    for _ in range(1000):
        token = secrets.token_urlsafe(TOKEN_BYTES)
        if TOKEN_RE.fullmatch(token) and token not in used:
            return token
    raise RuntimeError("unable to generate a unique subscription token")


def _stored_tokens(path: Path) -> dict[str, str]:
    """Return only syntactically valid, unique persisted tokens."""
    data = read_dict(path)
    raw = data.get("tokens") if isinstance(data.get("tokens"), dict) else {}
    tokens: dict[str, str] = {}
    used: set[str] = set()
    for view in VIEWS:
        value = raw.get(view)
        if (
            isinstance(value, str)
            and TOKEN_RE.fullmatch(value)
            and value not in used
        ):
            tokens[view] = value
            used.add(value)
    return tokens


def _ensure_tokens(path: Path) -> dict[str, str]:
    """Load persisted tokens, repairing only missing/invalid/duplicate entries."""
    tokens = _stored_tokens(path)
    used = set(tokens.values())
    for view in VIEWS:
        if view not in tokens:
            value = _new_token(used)
            tokens[view] = value
            used.add(value)
    canonical = {view: tokens[view] for view in VIEWS}
    _write_json_if_changed(
        path,
        {"schema": TOKEN_SCHEMA, "tokens": canonical},
        mode=0o600,
    )
    return canonical


def ordered_rows(manifest: dict) -> dict[str, list[dict]]:
    """Canonical provider rows matching the public provider artifact files."""
    return public_artifacts.ordered_provider_rows(manifest)


def _view_lines(manifest: dict) -> dict[str, list[str]]:
    rows = ordered_rows(manifest)
    lines: dict[str, list[str]] = {}
    for provider in public_exposure.PROVIDERS:
        lines[provider] = [row["uri"] for row in rows[provider]]
    lines["all"] = [
        uri
        for provider in public_exposure.PROVIDERS
        for uri in lines[provider]
    ]
    return {view: lines[view] for view in VIEWS}


def readiness(public_info: object) -> dict:
    """Report whether the required srv.us HTTP ingress is ready.

    The tunnel lifecycle stays owned by ``public_exposure``; this check never
    starts a provider or falls back to another tunnel.
    """
    if not isinstance(public_info, dict) or not public_info:
        return {
            "available": False,
            "reason": "public exposure state unavailable; srvus HTTP ingress required",
            "host": "",
        }
    if not public_info.get("enabled", False):
        detail = _safe_reason(public_info.get("reason") or "")
        if "disabled" in detail.lower():
            reason = f"srvus HTTP ingress {detail}"
        else:
            reason = "srvus HTTP ingress disabled: " + (
                detail or "public exposure disabled"
            )
        return {
            "available": False,
            "reason": reason,
            "host": "",
        }
    requested = public_info.get("requested")
    if not isinstance(requested, list) or "srvus" not in requested:
        reason = _safe_reason(public_info.get("reason") or "provider not requested")
        return {
            "available": False,
            "reason": f"srvus HTTP ingress unavailable: {reason}",
            "host": "",
        }
    providers = (
        public_info.get("providers")
        if isinstance(public_info.get("providers"), dict) else {}
    )
    srvus = (
        providers.get("srvus")
        if isinstance(providers.get("srvus"), dict) else {}
    )
    if srvus.get("requested") is False:
        return {
            "available": False,
            "reason": "srvus HTTP ingress unavailable: provider not requested",
            "host": "",
        }
    hosts = (
        public_info.get("hosts")
        if isinstance(public_info.get("hosts"), dict) else {}
    )
    host = hosts.get("srvus_http")
    if not host:
        provider_hosts = (
            srvus.get("hosts") if isinstance(srvus.get("hosts"), dict) else {}
        )
        host = provider_hosts.get("http")
    if not _valid_srvus_host(host):
        reason = (
            _safe_reason(srvus.get("reason") or "")
            or _safe_reason(public_info.get("reason") or "")
            or "no active public hostname"
        )
        return {
            "available": False,
            "reason": f"srvus HTTP ingress unavailable: {reason}",
            "host": "",
        }
    return {"available": True, "reason": "", "host": str(host).strip().lower()}


def _write_view_payloads(
    paths: dict[str, Path],
    tokens: dict[str, str],
    lines: dict[str, list[str]],
) -> None:
    views_dir = paths["subscription_views"]
    _ensure_private_dir(views_dir)
    for view in VIEWS:
        payload_path = views_dir / tokens[view]
        view_lines = lines[view]
        if view_lines:
            raw = "\n".join(view_lines) + "\n"
            encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            _write_text_if_changed(payload_path, encoded, mode=0o600)
        else:
            payload_path.unlink(missing_ok=True)
    keep = {tokens[view] for view in VIEWS}
    for path in views_dir.iterdir():
        if path.name in keep or not path.is_file():
            continue
        path.unlink(missing_ok=True)


def _view_file_status(path: Path) -> dict:
    if not path.exists():
        return {"present": False, "count": 0}
    count = 0
    try:
        raw = path.read_text(encoding="ascii")
        decoded = base64.b64decode(raw, validate=True).decode("utf-8")
        count = len([
            line for line in decoded.splitlines()
            if line.startswith("vless://")
        ])
    except (OSError, UnicodeError, ValueError):
        pass
    return {"present": True, "count": count}


def status(
    workspace: Path | str,
    root: Path | str,
    public_info: object,
    manifest: dict | None = None,
) -> dict:
    """Return a token-free subscription summary for status/verification."""
    workspace = Path(workspace)
    root = Path(root)
    paths = public_exposure.public_paths(root)
    ready = readiness(public_info)
    stored = _stored_tokens(paths["subscription_tokens"])
    tokens_ready = len(stored) == len(VIEWS)
    views_status: dict[str, dict] = {}
    for view in VIEWS:
        token = stored.get(view)
        if token:
            views_status[view] = _view_file_status(
                paths["subscription_views"] / token,
            )
        else:
            views_status[view] = {"present": False, "count": 0}
    url_file = subscription_url_path(workspace)
    available = bool(ready["available"] and tokens_ready)
    reason = ready["reason"]
    if ready["available"] and not tokens_ready:
        reason = "subscription tokens not initialized"
    return {
        "available": available,
        "reason": reason,
        "url_file_present": url_file.exists(),
        "views": views_status,
    }


def write_subscription_artifacts(
    workspace: Path | str,
    root: Path | str,
    manifest: dict,
) -> dict:
    """Persist tokens and atomically refresh every subscription view."""
    workspace = Path(workspace)
    root = Path(root)
    paths = public_exposure.public_paths(root)
    _ensure_private_dir(paths["root"])
    _ensure_private_dir(paths["subscription_root"])
    _ensure_private_dir(paths["subscription_www"])
    _ensure_private_dir(paths["subscription_views"])
    lines = _view_lines(manifest)
    public_info = (
        manifest.get("public") if isinstance(manifest.get("public"), dict) else {}
    )
    ready = readiness(public_info)
    with file_lock(paths["subscription_lock"]):
        tokens = _ensure_tokens(paths["subscription_tokens"])
        _write_view_payloads(paths, tokens, lines)
        url_file = subscription_url_path(workspace)
        if ready["available"]:
            url_lines = [
                f"https://{ready['host']}/sub/{tokens[view]}"
                for view in VIEWS
            ]
            _write_text_if_changed(
                url_file, "\n".join(url_lines) + "\n", mode=0o600,
            )
        else:
            url_file.unlink(missing_ok=True)
    return status(workspace, root, public_info, manifest)


def rotate_token(
    workspace: Path | str,
    root: Path | str,
    view: str,
) -> str:
    """Regenerate one persisted token and drop its old payload file.

    The caller refreshes link artifacts to publish the new token.  The new
    token is returned only to internal callers; CLI output prints full URLs
    directly and never logs the token.
    """
    if view not in VIEWS:
        raise ValueError(f"unknown subscription view: {view}")
    root = Path(root)
    paths = public_exposure.public_paths(root)
    _ensure_private_dir(paths["root"])
    _ensure_private_dir(paths["subscription_root"])
    _ensure_private_dir(paths["subscription_www"])
    _ensure_private_dir(paths["subscription_views"])
    with file_lock(paths["subscription_lock"]):
        tokens = _ensure_tokens(paths["subscription_tokens"])
        old = tokens[view]
        used = set(tokens.values())
        replacement = _new_token(used)
        tokens[view] = replacement
        _write_json_if_changed(
            paths["subscription_tokens"],
            {"schema": TOKEN_SCHEMA, "tokens": {v: tokens[v] for v in VIEWS}},
            mode=0o600,
        )
        (paths["subscription_views"] / old).unlink(missing_ok=True)
    return replacement


def current_urls(
    workspace: Path | str,
    root: Path | str,
    manifest: dict | None = None,
) -> list[str]:
    """Return the current operator-facing URLs using persisted tokens."""
    workspace = Path(workspace)
    root = Path(root)
    paths = public_exposure.public_paths(root)
    if manifest is None:
        manifest = read_dict(workspace / "ENHANCED-LINKS.json")
    public_info = (
        manifest.get("public") if isinstance(manifest.get("public"), dict) else {}
    )
    ready = readiness(public_info)
    if not ready["available"]:
        raise ValueError(ready["reason"])
    stored = _stored_tokens(paths["subscription_tokens"])
    if len(stored) != len(VIEWS):
        raise ValueError("subscription tokens not initialized")
    return [
        f"https://{ready['host']}/sub/{stored[view]}"
        for view in VIEWS
    ]


def remove_derived(workspace: Path | str, root: Path | str) -> int:
    """Remove URL file and payloads while preserving tokens and state."""
    workspace = Path(workspace)
    root = Path(root)
    paths = public_exposure.public_paths(root)
    removed = 0
    if not paths["root"].exists():
        return removed
    _ensure_private_dir(paths["subscription_root"])
    with file_lock(paths["subscription_lock"]):
        views_dir = paths["subscription_views"]
        if views_dir.exists():
            for path in views_dir.iterdir():
                if path.is_file():
                    path.unlink(missing_ok=True)
                    removed += 1
        url_file = subscription_url_path(workspace)
        if url_file.exists():
            url_file.unlink(missing_ok=True)
            removed += 1
    return removed
