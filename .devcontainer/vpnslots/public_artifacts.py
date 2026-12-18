"""Per-provider public link artifacts.

The verified public matrix is split into one pure handoff file per tunnel
provider plus an aggregate file and a secret-free metadata manifest:

* ``srvus-links.txt``       -- srv.us links
* ``cloudflared-links.txt`` -- cloudflared quick-tunnel links
* ``tunnlgg-links.txt``     -- tunnl.gg links
* ``ALL-PUBLIC-LINKS.txt``  -- every public link, provider-major
* ``metadata.json``         -- counts, hosts, health and omission reasons

Every file is written atomically with mode 0600 and contains only raw
``vless://`` URIs (one per line, no headers or comments).  A provider with no
healthy hostname gets an empty file instead of retaining dead links, so a
rotated ephemeral hostname disappears on the next refresh.

Deterministic order inside each provider file is node-major (Direct, JP, AU,
KR) with transports in ``ws-tls``, ``grpc-tls``, ``httpupgrade-tls``,
``xhttp-tls`` order.  ``metadata.json`` never contains UUIDs, full URIs or
private key material.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from . import public_exposure

ARTIFACT_SCHEMA = "public-links-v1"
PROVIDER_FILES = {
    "srvus": "srvus-links.txt",
    "cloudflared": "cloudflared-links.txt",
    "tunnlgg": "tunnlgg-links.txt",
}
ALL_FILE = "ALL-PUBLIC-LINKS.txt"
METADATA_FILE = "metadata.json"

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_SECRET_MARKERS = (
    "PRIVATE KEY", "privateKey", "private_key", "TUNNEL_TOKEN",
    "allowInsecure", "vless://",
)
# Canonical node order is independent of the slot list / config order.
_NODE_ORDER = ("direct", "jp", "au", "kr")


def artifact_paths(workspace: Path | str) -> dict[str, Path]:
    workspace = Path(workspace)
    paths = {
        provider: workspace / name
        for provider, name in PROVIDER_FILES.items()
    }
    paths["all"] = workspace / ALL_FILE
    paths["metadata"] = workspace / METADATA_FILE
    return paths


def _mode(path: Path) -> int | None:
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return None


def _atomic_private_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent),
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


def _write_text_if_changed(path: Path, content: str, mode: int = 0o600) -> bool:
    existed = path.exists()
    try:
        existing = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        existing = None
    if existing != content:
        _atomic_private_write(path, content.encode("utf-8"), mode=mode)
        return True
    if _mode(path) != mode:
        os.chmod(path, mode)
    return not existed


def _write_json_if_changed(path: Path, value: dict, mode: int = 0o600) -> bool:
    desired = json.dumps(value, indent=2, sort_keys=True) + "\n"
    return _write_text_if_changed(path, desired, mode=mode)


def _scrub(value: object) -> str:
    text = str(value or "")
    text = _UUID_RE.sub("<redacted>", text)
    for marker in _SECRET_MARKERS:
        if marker in text:
            text = text.replace(marker, "<redacted>")
    return text[:240]


def node_order(manifest: dict) -> list[str]:
    seen: list[str] = []
    for row in manifest.get("nodes") or []:
        if not isinstance(row, dict):
            continue
        node = row.get("node")
        if isinstance(node, str) and node and node not in seen:
            seen.append(node)
    ordered = [node for node in _NODE_ORDER if node in seen]
    ordered.extend(node for node in seen if node not in _NODE_ORDER)
    return ordered or ["direct"]


def ordered_provider_rows(manifest: dict) -> dict[str, list[dict]]:
    rows = [
        row for row in manifest.get("public_nodes") or []
        if isinstance(row, dict)
    ]
    nodes = node_order(manifest)
    node_index = {node: index for index, node in enumerate(nodes)}
    variant_index = {
        variant: index
        for index, variant in enumerate(public_exposure.PUBLIC_VARIANTS)
    }
    result: dict[str, list[dict]] = {}
    for provider in public_exposure.PROVIDERS:
        selected = [
            row for row in rows
            if row.get("provider") == provider
            and isinstance(row.get("uri"), str)
            and row["uri"].startswith("vless://")
        ]
        selected.sort(key=lambda row: (
            node_index.get(row.get("node"), len(nodes)),
            variant_index.get(row.get("transport"), len(variant_index)),
        ))
        result[provider] = selected
    return result


def _provider_metadata(
    manifest: dict,
    provider: str,
    rows: list[dict],
    health: dict,
) -> dict:
    public = manifest.get("public") if isinstance(manifest.get("public"), dict) else {}
    providers = (
        public.get("providers") if isinstance(public.get("providers"), dict) else {}
    )
    info = (
        providers.get(provider)
        if isinstance(providers.get(provider), dict) else {}
    )
    variants = [
        variant for variant in public_exposure.PUBLIC_VARIANTS
        if variant in (info.get("variants") or [])
    ]
    hosts = {
        str(key): _scrub(value)
        for key, value in (info.get("hosts") or {}).items()
        if isinstance(key, str) and isinstance(value, str) and value
    }
    entry_health = (
        health.get(provider) if isinstance(health.get(provider), dict) else {}
    )
    omitted: list[dict] = []
    seen: set[str] = set()
    for item in public.get("omitted") or []:
        if not isinstance(item, dict) or item.get("provider") != provider:
            continue
        variant = str(item.get("variant", ""))
        if not variant or variant in seen:
            continue
        seen.add(variant)
        omitted.append({
            "variant": variant,
            "reason": _scrub(item.get("reason", "")),
        })
    return {
        "file": PROVIDER_FILES[provider],
        "count": len(rows),
        "variants": variants,
        "required_channels": [
            channel for channel in public_exposure.required_channels(
                provider, variants,
            )
        ],
        "hosts": hosts,
        "active": bool(info.get("active", False)),
        "complete": bool(info.get("complete", False)),
        "reason": _scrub(info.get("reason", "")),
        "health": {
            "healthy": entry_health.get("healthy"),
            "failures": int(entry_health.get("failures") or 0),
            "last_probe": int(entry_health.get("last_probe") or 0),
            "last_ok": int(entry_health.get("last_ok") or 0),
            "last_restart": int(entry_health.get("last_restart") or 0),
            "restarts": int(entry_health.get("restarts") or 0),
            "backoff_until": int(entry_health.get("backoff_until") or 0),
        },
        "omitted": omitted,
    }


def build_metadata(
    manifest: dict,
    health: dict | None = None,
) -> dict:
    public = manifest.get("public") if isinstance(manifest.get("public"), dict) else {}
    if not isinstance(health, dict):
        health = (
            public.get("health") if isinstance(public.get("health"), dict) else {}
        )
    rows_by_provider = ordered_provider_rows(manifest)
    nodes = node_order(manifest)
    providers: dict[str, dict] = {}
    for provider in public_exposure.PROVIDERS:
        providers[provider] = _provider_metadata(
            manifest, provider, rows_by_provider[provider], health,
        )
    total = sum(len(rows) for rows in rows_by_provider.values())
    expected = 0
    for provider in public_exposure.PROVIDERS:
        info = providers[provider]
        expected += len(nodes) * len(info["variants"])
    return {
        "schema": ARTIFACT_SCHEMA,
        "generated": int(manifest.get("generated") or 0),
        "nodes": nodes,
        "total_links": total,
        "expected_links": expected,
        "provider_matrix": {
            provider: list(public_exposure.PROVIDER_VARIANTS[provider])
            for provider in public_exposure.PROVIDERS
        },
        "proxy_ports": {
            str(key): int(value)
            for key, value in (public.get("proxy_ports") or {}).items()
            if isinstance(value, int) and not isinstance(value, bool)
        },
        "providers": providers,
        "files": {
            **{provider: PROVIDER_FILES[provider] for provider in public_exposure.PROVIDERS},
            "all": ALL_FILE,
            "metadata": METADATA_FILE,
        },
        "reason": _scrub(public.get("reason", "")),
    }


def write_public_artifacts(
    workspace: Path | str,
    manifest: dict,
    *,
    health: dict | None = None,
) -> dict:
    """Atomically rewrite all per-provider files and the metadata manifest."""
    paths = artifact_paths(workspace)
    rows_by_provider = ordered_provider_rows(manifest)
    written: dict[str, dict] = {}
    aggregate: list[str] = []
    for provider in public_exposure.PROVIDERS:
        lines = [row["uri"] for row in rows_by_provider[provider]]
        aggregate.extend(lines)
        content = "\n".join(lines) + ("\n" if lines else "")
        _write_text_if_changed(paths[provider], content, mode=0o600)
        written[provider] = {
            "path": str(paths[provider]),
            "count": len(lines),
            "mode": _mode(paths[provider]),
        }
    all_content = "\n".join(aggregate) + ("\n" if aggregate else "")
    _write_text_if_changed(paths["all"], all_content, mode=0o600)
    written["all"] = {
        "path": str(paths["all"]),
        "count": len(aggregate),
        "mode": _mode(paths["all"]),
    }
    metadata = build_metadata(manifest, health=health)
    _write_json_if_changed(paths["metadata"], metadata, mode=0o600)
    written["metadata"] = {
        "path": str(paths["metadata"]),
        "count": metadata["total_links"],
        "mode": _mode(paths["metadata"]),
    }
    return written


def remove_public_artifacts(workspace: Path | str) -> list[str]:
    removed: list[str] = []
    for path in artifact_paths(workspace).values():
        try:
            path.unlink()
            removed.append(str(path))
        except FileNotFoundError:
            continue
    return removed
