import json
import os
import tempfile
import unittest
from pathlib import Path

from vpnslots import public_artifacts, public_exposure

NODES = ("direct", "jp", "au", "kr")
UUID = "11111111-2222-3333-4444-555555555555"
ALL_HOSTS = {
    "srvus": {"http": "srvus-http.srv.us", "grpc": "srvus-grpc.srv.us"},
    "cloudflared": {"http": "cf-http.trycloudflare.com"},
    "tunnlgg": {"http": "th-http.tunnl.gg"},
}


def make_manifest(hosts=None, *, health=None, reason="", nodes=NODES):
    hosts = ALL_HOSTS if hosts is None else hosts
    public_nodes = []
    public_links = []
    public_hosts = {}
    public_providers = {}
    public_omitted = []
    node_rows = [
        {
            "label": f"enhanced-{node}-ws-tls",
            "node": node,
            "transport": "ws-tls",
            "uri": f"vless://{UUID}@127.0.0.1:11400?type=ws#{node}-local",
        }
        for node in nodes
    ]
    for provider in public_exposure.PROVIDERS:
        public_omitted.append({
            "provider": provider, "node": "all", "variant": "reality",
            "reason": "REALITY requires raw TLS passthrough",
        })
    for (provider, variant), text in (
        public_exposure.PUBLIC_PROVIDER_OMISSION_REASONS.items()
    ):
        public_omitted.append({
            "provider": provider, "node": "all", "variant": variant,
            "reason": text,
        })
    for provider in public_exposure.PROVIDERS:
        supported = [
            variant for variant in public_exposure.PUBLIC_VARIANTS
            if variant in public_exposure.PROVIDER_VARIANTS[provider]
        ]
        required = public_exposure.required_channels(
            provider, list(public_exposure.PUBLIC_VARIANTS),
        )
        provider_hosts = {
            channel: hosts.get(provider, {}).get(channel, "")
            for channel in required
        }
        active_hosts = {
            channel: host for channel, host in provider_hosts.items() if host
        }
        for channel, host in active_hosts.items():
            public_hosts[f"{provider}_{channel}"] = host
        for variant in public_exposure.PUBLIC_VARIANTS:
            if variant not in supported:
                continue
            channel = public_exposure.variant_channel(variant)
            host = active_hosts.get(channel)
            if not host:
                continue
            for node in nodes:
                if variant == "xhttp-tls":
                    uri = (
                        f"vless://{UUID}@{host}:443?encryption=none&security=tls"
                        f"&sni={host}&type=xhttp&host={host}&path=/x&mode=auto"
                        f"&extra=%7B%7D#{provider}-{node}-{variant}"
                    )
                else:
                    uri = (
                        f"vless://{UUID}@{host}:443?encryption=none&security=tls"
                        f"&sni={host}&type=ws&host={host}&path=/w"
                        f"#{provider}-{node}-{variant}"
                    )
                public_nodes.append({
                    "label": f"{provider}-{node}-{variant}",
                    "provider": provider,
                    "node": node,
                    "transport": variant,
                    "security": "tls",
                    "exposure": provider,
                    "host": host,
                    "port": 443,
                    "sni": host,
                    "uri": uri,
                })
                public_links.append(uri)
        complete = all(active_hosts.get(channel) for channel in required)
        public_providers[provider] = {
            "requested": True,
            "available": True,
            "active": bool(active_hosts),
            "complete": bool(complete),
            "variants": supported,
            "required_channels": required,
            "hosts": {key: value for key, value in provider_hosts.items() if value},
            "reason": "" if complete else "partially ready",
        }
    return {
        "schema": "enhanced-links-v1",
        "generated": 1700000000,
        "nodes": node_rows,
        "public_nodes": public_nodes,
        "public_links": public_links,
        "public_link_count": len(public_links),
        "public": {
            "enabled": True,
            "active": True,
            "complete": True,
            "requested": list(public_exposure.PROVIDERS),
            "proxy_ports": {"http1": 11500, "h2c": 11501, "tls_h2": 11502},
            "hosts": public_hosts,
            "providers": public_providers,
            "omitted": public_omitted,
            "health": health or {},
            "reason": reason,
        },
    }


class PublicArtifactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.paths = public_artifacts.artifact_paths(self.workspace)

    def _read(self, name):
        return self.paths[name].read_text(encoding="utf-8")

    def test_full_matrix_counts_modes_order_and_metadata_hygiene(self):
        manifest = make_manifest(health={
            "cloudflared": {
                "healthy": False, "failures": 2, "last_probe": 1700000000,
                "last_ok": 1699999970, "last_restart": 1699999000,
                "restarts": 1, "backoff_until": 1699999060,
            },
        })
        written = public_artifacts.write_public_artifacts(
            self.workspace, manifest,
        )
        expected = {"srvus": 16, "cloudflared": 8, "tunnlgg": 4, "all": 28}
        for name, count in expected.items():
            text = self._read(name)
            lines = text.splitlines()
            self.assertEqual(len(lines), count, name)
            self.assertTrue(all(line.startswith("vless://") for line in lines))
            self.assertNotIn("allowInsecure", text)
            self.assertFalse(any(line.startswith("#") for line in lines))
            self.assertFalse(any(not line.strip() for line in lines))
            self.assertEqual(os.stat(self.paths[name]).st_mode & 0o777, 0o600)
            self.assertEqual(written[name]["count"], count)
        variants = ("ws-tls", "grpc-tls", "httpupgrade-tls", "xhttp-tls")
        srvus_labels = [
            line.rsplit("#", 1)[1] for line in self._read("srvus").splitlines()
        ]
        self.assertEqual(
            srvus_labels,
            [
                f"srvus-{node}-{variant}"
                for node in NODES
                for variant in variants
            ],
        )
        cloud_labels = [
            line.rsplit("#", 1)[1]
            for line in self._read("cloudflared").splitlines()
        ]
        self.assertEqual(
            cloud_labels,
            [
                f"cloudflared-{node}-{variant}"
                for node in NODES
                for variant in ("ws-tls", "httpupgrade-tls")
            ],
        )
        self.assertEqual(
            self._read("all").splitlines(),
            self._read("srvus").splitlines()
            + self._read("cloudflared").splitlines()
            + self._read("tunnlgg").splitlines(),
        )
        metadata_text = self._read("metadata")
        metadata = json.loads(metadata_text)
        self.assertEqual(metadata["schema"], public_artifacts.ARTIFACT_SCHEMA)
        self.assertEqual(metadata["total_links"], 28)
        self.assertEqual(metadata["expected_links"], 28)
        self.assertEqual(metadata["nodes"], list(NODES))
        self.assertEqual(metadata["providers"]["srvus"]["count"], 16)
        self.assertEqual(metadata["providers"]["cloudflared"]["count"], 8)
        self.assertEqual(metadata["providers"]["tunnlgg"]["count"], 4)
        self.assertEqual(
            metadata["providers"]["cloudflared"]["health"]["failures"], 2,
        )
        self.assertFalse(
            metadata["providers"]["cloudflared"]["health"]["healthy"],
        )
        self.assertEqual(
            metadata["provider_matrix"]["tunnlgg"], ["xhttp-tls"],
        )
        self.assertEqual(metadata["proxy_ports"]["http1"], 11500)
        self.assertEqual(metadata["files"]["all"], "ALL-PUBLIC-LINKS.txt")
        self.assertNotIn(UUID, metadata_text)
        self.assertNotIn("vless://", metadata_text)
        self.assertNotIn("allowInsecure", metadata_text)
        self.assertNotIn("PRIVATE KEY", metadata_text)
        self.assertEqual(
            os.stat(self.paths["metadata"]).st_mode & 0o777, 0o600,
        )
        omitted = {
            item["variant"]
            for item in metadata["providers"]["tunnlgg"]["omitted"]
        }
        self.assertIn("grpc-tls", omitted)
        self.assertIn("reality", omitted)

    def test_canonical_node_order_does_not_follow_config_slot_order(self):
        manifest = make_manifest(nodes=("direct", "jp", "kr", "au"))
        public_artifacts.write_public_artifacts(self.workspace, manifest)
        srvus_labels = [
            line.rsplit("#", 1)[1] for line in self._read("srvus").splitlines()
        ]
        self.assertEqual(
            srvus_labels,
            [
                f"srvus-{node}-{variant}"
                for node in ("direct", "jp", "au", "kr")
                for variant in (
                    "ws-tls", "grpc-tls", "httpupgrade-tls", "xhttp-tls",
                )
            ],
        )
        metadata = json.loads(self._read("metadata"))
        self.assertEqual(metadata["nodes"], ["direct", "jp", "au", "kr"])

    def test_missing_provider_writes_empty_file_and_rotation_removes_stale_host(self):
        hosts = {
            "srvus": {"http": "a.srv.us", "grpc": "b.srv.us"},
            "cloudflared": {"http": "first.trycloudflare.com"},
            "tunnlgg": {},
        }
        public_artifacts.write_public_artifacts(
            self.workspace, make_manifest(hosts),
        )
        self.assertTrue(self.paths["tunnlgg"].exists())
        self.assertEqual(self._read("tunnlgg"), "")
        self.assertEqual(len(self._read("all").splitlines()), 24)
        self.assertEqual(
            os.stat(self.paths["tunnlgg"]).st_mode & 0o777, 0o600,
        )
        metadata = json.loads(self._read("metadata"))
        self.assertEqual(metadata["providers"]["tunnlgg"]["count"], 0)
        self.assertEqual(metadata["total_links"], 24)

        hosts["cloudflared"]["http"] = "second.trycloudflare.com"
        public_artifacts.write_public_artifacts(
            self.workspace, make_manifest(hosts),
        )
        for name in ("cloudflared", "all", "metadata"):
            text = self._read(name)
            self.assertNotIn("first.trycloudflare.com", text)
            self.assertIn("second.trycloudflare.com", text)

        hosts["cloudflared"]["http"] = ""
        public_artifacts.write_public_artifacts(
            self.workspace, make_manifest(hosts),
        )
        self.assertEqual(self._read("cloudflared"), "")
        self.assertNotIn("second.trycloudflare.com", self._read("all"))

    def test_metadata_scrubs_leaked_uri_uuid_and_private_markers(self):
        manifest = make_manifest(reason=(
            f"upstream failed for vless://{UUID}@host PRIVATE KEY"
        ))
        public_artifacts.write_public_artifacts(self.workspace, manifest)
        text = self._read("metadata")
        self.assertNotIn(UUID, text)
        self.assertNotIn("vless://", text)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertIn("<redacted>", text)

    def test_remove_public_artifacts(self):
        public_artifacts.write_public_artifacts(
            self.workspace, make_manifest(),
        )
        removed = public_artifacts.remove_public_artifacts(self.workspace)
        self.assertEqual(len(removed), 5)
        for path in self.paths.values():
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
