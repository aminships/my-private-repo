import contextlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from vpnslots import cli, daemon, enhanced
from vpnslots.config import make_slots
from vpnslots.state import read_dict, read_json, write_json


class EnhancedTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "state"
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.slots = make_slots(
            "JP,KR", state_root=self.root, workspace=self.workspace,
        )
        for slot in self.slots:
            slot.ensure()
        self.sha_patch = mock.patch.object(
            enhanced, "_cert_sha256", return_value="ab" * 32,
        )
        self.sha_patch.start()
        self.addCleanup(self.sha_patch.stop)
        self.which_patch = mock.patch.object(
            enhanced.shutil, "which", return_value=None,
        )
        self.which_patch.start()
        self.addCleanup(self.which_patch.stop)
        clean_env = {
            "ENHANCED_CLOUDFLARED_MODE": "",
            "ENHANCED_CLOUDFLARED_TOKEN": "",
            "CLOUDFLARE_TUNNEL_TOKEN": "",
            "ENHANCED_CLOUDFLARED_DOMAIN": "",
            "ENHANCED_CLOUDFLARED_GRPC_DOMAIN": "",
            "ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN": "",
            "ENHANCED_CLOUDFLARED_TARGET": "",
            "ENHANCED_REALITY_SNI": "",
            "ENHANCED_REALITY_DEST": "",
            "ENHANCED_PUBLIC_PROVIDERS": "off",
        }
        self.env_patch = mock.patch.dict(os.environ, clean_env, clear=False)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self._seed_enhanced()
        self.test_config_patch = mock.patch.object(
            enhanced, "_test_config", side_effect=self._fake_test_config,
        )
        self.test_config_patch.start()
        self.addCleanup(self.test_config_patch.stop)

    def _seed_enhanced(self):
        root = enhanced.enhanced_root(self.root)
        enhanced._ensure_private_dir(root)
        enhanced._ensure_private_dir(root / "certs")
        (root / "certs" / "cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (root / "certs" / "key.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        write_json(root / "reality.json", {
            "private_key": "FAKE_PRIVATE_KEY_VALUE_1234567890abcdef",
            "public_key": "FAKE_PUBLIC_KEY_VALUE_1234567890abcdef",
            "short_id": "0123456789abcdef",
            "sni": "www.microsoft.com",
            "dest": "www.microsoft.com:443",
        })

    @staticmethod
    def _fake_test_config(config, root):
        if any(str(ib.get("tag", "")).endswith("-quic")
               for ib in config.get("inbounds", [])):
            return False, "The feature QUIC transport has been removed"
        return True, ""

    def _mark_healthy(self, slot, ip="198.51.100.10"):
        write_json(slot.status_json, {
            "country": slot.country,
            "state": "HEALTHY",
            "updated": int(time.time()),
        })
        write_json(slot.current_json, {"country": slot.country, "ip": ip})

    def _render(self):
        return enhanced.render_enhanced(self.slots, self.workspace, self.root)

    @staticmethod
    def _link_query(uri):
        return {
            key: values[-1]
            for key, values in parse_qs(
                urlsplit(uri).query, keep_blank_values=True,
            ).items()
        }


class EnhancedRenderTests(EnhancedTestBase):
    def test_render_produces_isolated_private_config_and_links(self):
        legacy_config = self.root / "xray.json"
        legacy_links = self.workspace / "ALL-LINKS.txt"
        legacy_config.write_text('{"legacy": true}\n', encoding="utf-8")
        legacy_links.write_text("vless://legacy-link\n", encoding="utf-8")
        info = self._render()
        self.assertTrue(info["valid"])
        self.assertEqual(
            info["variants"],
            [
                "ws-tls", "grpc-tls", "httpupgrade-tls", "reality",
                "xhttp-tls",
            ],
        )
        self.assertEqual([o["variant"] for o in info["omitted"]], ["quic"])
        self.assertIn("cloudflared not installed", info["cloudflared"]["reason"])
        self.assertFalse(info["cloudflared"]["active"])
        self.assertEqual(info["links"]["count"], 5)

        root = enhanced.enhanced_root(self.root)
        paths = enhanced._paths(root)
        self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)
        for path in (
            paths["server"], paths["credentials"], paths["reality"],
            paths["meta"], paths["cert"], paths["key"],
            self.workspace / "ENHANCED-LINKS.txt",
            self.workspace / "ENHANCED-LINKS.json",
        ):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)

        cfg = read_json(paths["server"])
        ports = {ib["port"] for ib in cfg["inbounds"]}
        self.assertTrue(all(ib["listen"] == "127.0.0.1" for ib in cfg["inbounds"]))
        self.assertEqual(len(ports), len(cfg["inbounds"]))
        self.assertIn(11400, ports)
        self.assertIn(11406, ports)
        self.assertIn(11410, ports)
        self.assertIn(11430, ports)
        self.assertEqual(cfg["outbounds"][0], {"tag": "blocked", "protocol": "blackhole"})
        xhttp = [
            ib for ib in cfg["inbounds"]
            if ib["tag"] == "enh-direct-xhttp-tls"
        ][0]
        self.assertEqual(xhttp["streamSettings"]["network"], "xhttp")
        self.assertEqual(
            xhttp["streamSettings"]["tlsSettings"]["alpn"],
            ["h2", "http/1.1"],
        )
        self.assertEqual(
            xhttp["streamSettings"]["xhttpSettings"]["mode"], "auto",
        )
        self.assertTrue(
            xhttp["streamSettings"]["xhttpSettings"]["path"].startswith(
                "/enh-xhttp-direct-"
            )
        )
        socks = [o for o in cfg["outbounds"] if o["tag"] == "slot-jp-socks"][0]
        self.assertEqual(socks["protocol"], "socks")
        self.assertEqual(
            socks["settings"]["servers"],
            [{"address": "10.210.0.0" if False else self.slots[0].ns_ip,
              "port": self.slots[0].socks_port}],
        )
        rules = cfg["routing"]["rules"]
        jp_tags = [ib["tag"] for ib in cfg["inbounds"] if ib["tag"].startswith("enh-jp-")]
        self.assertTrue(any(
            set(rule.get("inboundTag", [])) == set(jp_tags)
            and rule.get("outboundTag") == "slot-jp-socks"
            for rule in rules
        ))
        direct_tags = [ib["tag"] for ib in cfg["inbounds"] if ib["tag"].startswith("enh-direct-")]
        self.assertTrue(any(
            set(rule.get("inboundTag", [])) == set(direct_tags)
            and rule.get("outboundTag") == "direct-freedom"
            for rule in rules
        ))

        txt = (self.workspace / "ENHANCED-LINKS.txt").read_text(encoding="utf-8")
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        lines = txt.splitlines()
        self.assertEqual(len(lines), 5)
        self.assertTrue(all(line.startswith("vless://") for line in lines))
        self.assertFalse(any(line.startswith("#") for line in lines))
        self.assertNotIn("# enhanced-links-v1", txt)
        self.assertNotIn("label=", txt)
        self.assertNotIn("omitted", txt)
        self.assertEqual(manifest["schema"], "enhanced-links-v1")
        self.assertEqual(manifest["link_count"], 5)
        self.assertEqual(manifest["links"], lines)
        self.assertEqual(txt, "\n".join(lines) + "\n")
        self.assertNotIn("PRIVATE KEY", txt)
        self.assertNotIn("private_key", txt)
        self.assertNotIn("FAKE_PRIVATE_KEY", txt)
        self.assertNotIn("FAKE_PRIVATE_KEY", json.dumps(manifest))
        self.assertNotIn("FAKE_PRIVATE_KEY_VALUE", paths["meta"].read_text())
        labels = {node["label"] for node in manifest["nodes"]}
        self.assertIn("enhanced-direct-ws-tls", labels)
        self.assertIn("enhanced-direct-xhttp-tls", labels)
        self.assertTrue(any(node["transport"] == "reality" for node in manifest["nodes"]))
        self.assertTrue(any(item["variant"] == "quic" for item in manifest["omitted"]))
        self.assertIn("allowInsecure=1", txt)
        xhttp_uri = next(
            line for line in lines if line.endswith("#enhanced-direct-xhttp-tls")
        )
        xhttp_query = self._link_query(xhttp_uri)
        self.assertEqual(xhttp_query["type"], "xhttp")
        self.assertEqual(xhttp_query["mode"], "auto")
        self.assertEqual(xhttp_query["host"], "localhost")
        self.assertEqual(xhttp_query["alpn"], "http/1.1")
        self.assertEqual(xhttp_query["fp"], "hellogolang")
        extra = json.loads(xhttp_query["extra"])
        self.assertTrue(extra["noGRPCHeader"])
        self.assertEqual(extra["headers"]["User-Agent"], "xray-public-xhttp")
        self.assertEqual(extra["headers"]["tunnl-skip-browser-warning"], "1")
        # Legacy artifacts are byte-for-byte untouched.
        self.assertEqual(legacy_config.read_text(), '{"legacy": true}\n')
        self.assertEqual(legacy_links.read_text(), "vless://legacy-link\n")

    def test_public_links_are_pure_and_cover_all_three_providers(self):
        info = self._render()
        meta = dict(info)
        hosts = {
            "srvus_http": "srvus-http.srv.us",
            "srvus_grpc": "srvus-grpc.srv.us",
            "cloudflared_http": "cf-http.trycloudflare.com",
            "tunnlgg_http": "th-http.tunnl.gg",
        }
        provider_hosts = {
            "srvus": {"http": hosts["srvus_http"], "grpc": hosts["srvus_grpc"]},
            "cloudflared": {"http": hosts["cloudflared_http"]},
            "tunnlgg": {"http": hosts["tunnlgg_http"]},
        }
        meta["public"] = {
            "enabled": True,
            "active": True,
            "complete": True,
            "requested": list(enhanced.public_exposure.PROVIDERS),
            "proxy_ports": {"http1": 11500, "h2c": 11501, "tls_h2": 11502},
            "hosts": hosts,
            "providers": {
                provider: {
                    "requested": True, "available": True, "active": True,
                    "complete": True,
                    "hosts": provider_hosts[provider],
                    "variants": list(
                        enhanced.public_exposure.PROVIDER_VARIANTS[provider]
                    ),
                    "required_channels": (
                        enhanced.public_exposure.required_channels(
                            provider, list(enhanced.public_exposure.PUBLIC_VARIANTS),
                        )
                    ),
                    "reason": "",
                }
                for provider in enhanced.public_exposure.PROVIDERS
            },
            "reason": "",
        }
        _, _, manifest = enhanced.write_enhanced_links(
            self.workspace, self.slots, self.root, meta=meta,
        )
        public_txt = self.workspace / "ENHANCED-PUBLIC-LINKS.txt"
        text = public_txt.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(len(lines), 7)
        self.assertTrue(all(line.startswith("vless://") for line in lines))
        self.assertFalse(any(line.startswith("#") for line in lines))
        self.assertFalse(any("127.0.0.1" in line for line in lines))
        self.assertFalse(any("allowInsecure" in line for line in lines))
        self.assertEqual(os.stat(public_txt).st_mode & 0o777, 0o600)
        self.assertEqual(manifest["public_links"], lines)
        self.assertEqual(manifest["public_link_count"], 7)
        artifacts = enhanced.public_artifacts.artifact_paths(self.workspace)
        for name, count in {
            "srvus": 4, "cloudflared": 2, "tunnlgg": 1, "all": 7,
        }.items():
            text = artifacts[name].read_text(encoding="utf-8")
            self.assertEqual(len(text.splitlines()), count, name)
            self.assertTrue(
                all(line.startswith("vless://") for line in text.splitlines())
            )
            self.assertNotIn("allowInsecure", text)
            self.assertEqual(os.stat(artifacts[name]).st_mode & 0o777, 0o600)
        metadata_text = artifacts["metadata"].read_text(encoding="utf-8")
        metadata = json.loads(metadata_text)
        self.assertEqual(metadata["total_links"], 7)
        self.assertEqual(metadata["providers"]["srvus"]["count"], 4)
        self.assertEqual(metadata["providers"]["cloudflared"]["count"], 2)
        self.assertEqual(metadata["providers"]["tunnlgg"]["count"], 1)
        self.assertNotIn("vless://", metadata_text)
        self.assertNotIn("allowInsecure", metadata_text)
        self.assertEqual(
            os.stat(artifacts["metadata"]).st_mode & 0o777, 0o600,
        )
        self.assertEqual(manifest["link_count"], 5)
        self.assertEqual(manifest["public"]["reason"], "")
        self.assertEqual(
            {node["exposure"] for node in manifest["public_nodes"]},
            {"srvus", "cloudflared", "tunnlgg"},
        )
        expected_labels = {
            "srvus-direct-ws-tls",
            "srvus-direct-grpc-tls",
            "srvus-direct-httpupgrade-tls",
            "srvus-direct-xhttp-tls",
            "cloudflared-direct-ws-tls",
            "cloudflared-direct-httpupgrade-tls",
            "tunnlgg-direct-xhttp-tls",
        }
        self.assertEqual(
            {node["label"] for node in manifest["public_nodes"]},
            expected_labels,
        )
        for label in expected_labels:
            self.assertIn(f"#{label}", text)
        self.assertIn("@srvus-http.srv.us:443?", text)
        self.assertIn("@srvus-grpc.srv.us:443?", text)
        self.assertIn("@cf-http.trycloudflare.com:443?", text)
        self.assertIn("@th-http.tunnl.gg:443?", text)
        self.assertNotIn("@cf-grpc.trycloudflare.com", text)
        self.assertNotIn("@th-grpc.tunnl.gg", text)
        self.assertNotIn("cloudflared-direct-grpc-tls", text)
        self.assertNotIn("cloudflared-direct-xhttp-tls", text)
        self.assertNotIn("tunnlgg-direct-ws-tls", text)
        self.assertNotIn("tunnlgg-direct-httpupgrade-tls", text)
        self.assertNotIn("tunnlgg-direct-grpc-tls", text)
        xhttp_uri = next(
            line for line in lines
            if line.endswith("#tunnlgg-direct-xhttp-tls")
        )
        xhttp_query = self._link_query(xhttp_uri)
        self.assertEqual(xhttp_query["type"], "xhttp")
        self.assertEqual(xhttp_query["mode"], "auto")
        self.assertEqual(xhttp_query["host"], "th-http.tunnl.gg")
        self.assertEqual(xhttp_query["sni"], "th-http.tunnl.gg")
        self.assertEqual(xhttp_query["alpn"], "http/1.1")
        self.assertEqual(xhttp_query["fp"], "hellogolang")
        extra = json.loads(xhttp_query["extra"])
        self.assertTrue(extra["noGRPCHeader"])
        self.assertEqual(extra["headers"]["User-Agent"], "xray-public-xhttp")
        self.assertEqual(extra["headers"]["tunnl-skip-browser-warning"], "1")
        expected_omissions = {
            ("srvus", "reality"),
            ("cloudflared", "reality"),
            ("tunnlgg", "reality"),
            ("cloudflared", "grpc-tls"),
            ("cloudflared", "xhttp-tls"),
            ("tunnlgg", "ws-tls"),
            ("tunnlgg", "httpupgrade-tls"),
            ("tunnlgg", "grpc-tls"),
        }
        omissions = manifest["public"]["omitted"]
        self.assertEqual(
            {(item["provider"], item["variant"]) for item in omissions},
            expected_omissions,
        )
        self.assertTrue(all(item["reason"] for item in omissions))
        self.assertNotIn("FAKE_PRIVATE_KEY", text)
        self.assertNotIn("FAKE_PRIVATE_KEY", (self.workspace / "ENHANCED-LINKS.json").read_text())

    def test_only_healthy_slots_are_advertised(self):
        self._mark_healthy(self.slots[0])
        with mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=True):
            info = self._render()
        self.assertEqual(info["links"]["count"], 10)
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        labels = [node["label"] for node in manifest["nodes"]]
        self.assertIn("enhanced-jp-ws-tls", labels)
        self.assertIn("enhanced-direct-ws-tls", labels)
        self.assertFalse(any("kr" in label for label in labels))
        self.assertTrue(any(
            item.get("node") == "KR" and "not HEALTHY" in item.get("reason", "")
            for item in manifest["omitted"]
        ))
        write_json(self.slots[0].status_json, {
            "country": "JP", "state": "DEGRADED", "updated": int(time.time()),
        })
        with mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=True):
            info = self._render()
        self.assertEqual(info["links"]["count"], 5)

    def test_quic_is_enabled_only_when_xray_accepts_it(self):
        with mock.patch.object(enhanced, "_test_config", return_value=(True, "")):
            info = self._render()
        self.assertIn("quic", info["variants"])
        self.assertFalse(any(item["variant"] == "quic" for item in info["omitted"]))
        cfg = read_json(enhanced._paths(enhanced.enhanced_root(self.root))["server"])
        quic = [ib for ib in cfg["inbounds"] if ib["tag"].endswith("-quic")]
        self.assertTrue(quic)
        self.assertEqual(quic[0]["streamSettings"]["network"], "quic")
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        self.assertIn("quic", manifest["transports"])
        self.assertTrue(any("type=quic" in link for link in manifest["links"]))

    def test_reality_unavailable_falls_back_to_vision_tls(self):
        with mock.patch.object(enhanced, "ensure_reality", return_value={
            "supported": False,
            "reason": "xray x25519 unavailable: test",
            "sni": "www.microsoft.com",
            "dest": "www.microsoft.com:443",
        }):
            info = self._render()
        self.assertIn("vision-tls", info["variants"])
        self.assertNotIn("reality", info["variants"])
        self.assertTrue(info["reality"]["fallback"])
        self.assertFalse(info["reality"]["active"])
        self.assertTrue(any(
            item["variant"] == "reality" and "x25519" in item["reason"]
            for item in info["omitted"]
        ))
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        self.assertTrue(any("flow=xtls-rprx-vision" in link and
                            "security=tls" in link
                            for link in manifest["links"]))

    def test_reality_validation_failure_falls_back_to_vision_tls(self):
        def fake_test(config, root):
            tags = [ib.get("tag", "") for ib in config.get("inbounds", [])]
            if any(tag.endswith("-quic") for tag in tags):
                return False, "quic removed"
            if any(tag.endswith("-reality") for tag in tags):
                return False, "reality config rejected"
            return True, ""

        with mock.patch.object(enhanced, "_test_config", side_effect=fake_test):
            info = self._render()
        self.assertIn("vision-tls", info["variants"])
        self.assertNotIn("reality", info["variants"])
        self.assertTrue(any(
            item["variant"] == "reality"
            and item["reason"].startswith("fallback vision-tls:")
            for item in info["omitted"]
        ))

    def test_invalid_config_fails_closed_without_overwriting_previous(self):
        paths = enhanced._paths(enhanced.enhanced_root(self.root))
        enhanced._ensure_private_dir(enhanced.enhanced_root(self.root))
        write_json(paths["server"], {"previous": "good"})
        with mock.patch.object(enhanced, "_test_config", return_value=(False, "bad config")):
            with self.assertRaises(RuntimeError):
                self._render()
        self.assertEqual(read_json(paths["server"]), {"previous": "good"})
        self.assertFalse((self.workspace / "ENHANCED-LINKS.txt").exists())

    def test_reality_sni_and_dest_are_configurable_and_private(self):
        with mock.patch.dict(os.environ, {
            "ENHANCED_REALITY_SNI": "www.example.com",
            "ENHANCED_REALITY_DEST": "www.example.com:8443",
        }):
            info = self._render()
        self.assertEqual(info["reality"]["sni"], "www.example.com")
        self.assertEqual(info["reality"]["dest"], "www.example.com:8443")
        cfg = read_json(enhanced._paths(enhanced.enhanced_root(self.root))["server"])
        reality_in = [ib for ib in cfg["inbounds"] if ib["tag"].endswith("-reality")][0]
        rs = reality_in["streamSettings"]["realitySettings"]
        self.assertEqual(rs["serverNames"], ["www.example.com"])
        self.assertEqual(rs["dest"], "www.example.com:8443")
        self.assertEqual(rs["privateKey"], "FAKE_PRIVATE_KEY_VALUE_1234567890abcdef")
        manifest_text = (self.workspace / "ENHANCED-LINKS.json").read_text()
        self.assertNotIn("FAKE_PRIVATE_KEY_VALUE_1234567890abcdef", manifest_text)
        self.assertIn("www.example.com", manifest_text)
        with self.assertRaises(ValueError):
            with mock.patch.dict(os.environ, {"ENHANCED_REALITY_SNI": "bad host"}):
                enhanced.reality_settings_from_env()

    def test_cli_enhanced_render_and_status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([
                "--countries", "JP,KR", "--state-root", str(self.root),
                "--workspace", str(self.workspace), "enhanced-render",
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["links"]["count"], 5)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([
                "--countries", "JP,KR", "--state-root", str(self.root),
                "--workspace", str(self.workspace), "enhanced-status",
            ])
        self.assertEqual(rc, 0)
        status = json.loads(out.getvalue())
        self.assertTrue(status["config_present"])
        self.assertEqual(status["root_mode"], "0o700")
        self.assertEqual(status["links"]["txt_count"], 5)
        self.assertNotIn("uuid", json.dumps(status).lower())


class EnhancedCloudflaredTests(EnhancedTestBase):
    def test_cloudflared_named_requires_token_and_domain(self):
        with mock.patch.object(
            enhanced.shutil, "which", return_value="/usr/bin/cloudflared",
        ):
            with mock.patch.dict(os.environ, {
                "ENHANCED_CLOUDFLARED_MODE": "auto",
                "ENHANCED_CLOUDFLARED_TOKEN": "",
                "ENHANCED_CLOUDFLARED_DOMAIN": "",
            }):
                info = self._render()
            cloud = info["cloudflared"]
            self.assertTrue(cloud["available"])
            self.assertFalse(cloud["configured"])
            self.assertFalse(cloud["active"])
            self.assertIn("not configured", cloud["reason"])

            with mock.patch.dict(os.environ, {
                "ENHANCED_CLOUDFLARED_MODE": "named",
                "ENHANCED_CLOUDFLARED_TOKEN": "secret-token-value",
                "ENHANCED_CLOUDFLARED_DOMAIN": "",
            }):
                info = self._render()
            self.assertIn("DOMAIN", info["cloudflared"]["reason"])
            with mock.patch.dict(os.environ, {
                "ENHANCED_CLOUDFLARED_MODE": "named",
                "ENHANCED_CLOUDFLARED_TOKEN": "",
                "ENHANCED_CLOUDFLARED_DOMAIN": "vpn.example.com",
            }):
                info = self._render()
            self.assertIn("TOKEN", info["cloudflared"]["reason"])

    def test_cloudflared_named_routes_build_cdn_links_without_leaking_token(self):
        env = {
            "ENHANCED_CLOUDFLARED_MODE": "named",
            "ENHANCED_CLOUDFLARED_TOKEN": "secret-token-value",
            "ENHANCED_CLOUDFLARED_DOMAIN": "vpn.example.com",
            "ENHANCED_CLOUDFLARED_GRPC_DOMAIN": "grpc.example.com",
            "ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN": "hu.example.com",
        }
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(enhanced.shutil, "which", return_value="/usr/bin/cloudflared"), \
             mock.patch.object(enhanced, "_cloudflared_pid_active", return_value=4242):
            info = self._render()
        cloud = info["cloudflared"]
        self.assertTrue(cloud["active"])
        self.assertEqual(cloud["routes"], {
            "ws-tls": "vpn.example.com",
            "grpc-tls": "grpc.example.com",
            "httpupgrade-tls": "hu.example.com",
        })
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        cdn_nodes = [node for node in manifest["nodes"] if node["exposure"] == "cdn"]
        self.assertEqual({node["transport"] for node in cdn_nodes},
                         {"ws-tls", "grpc-tls", "httpupgrade-tls"})
        self.assertTrue(all(node["host"] in (
            "vpn.example.com", "grpc.example.com", "hu.example.com",
        ) and node["port"] == 443 for node in cdn_nodes))
        for node in cdn_nodes:
            self.assertNotIn("allowInsecure", node["uri"])
        paths = enhanced._paths(enhanced.enhanced_root(self.root))
        yaml = paths["cloudflared_config"].read_text()
        self.assertIn("hostname: vpn.example.com", yaml)
        self.assertIn("service: https://127.0.0.1:11400", yaml)
        self.assertNotIn("secret-token-value", yaml)
        self.assertEqual(os.stat(paths["cloudflared_config"]).st_mode & 0o777, 0o600)
        for text in (
            (self.workspace / "ENHANCED-LINKS.txt").read_text(),
            (self.workspace / "ENHANCED-LINKS.json").read_text(),
            paths["meta"].read_text(),
            json.dumps(info),
        ):
            self.assertNotIn("secret-token-value", text)
            self.assertNotIn("FAKE_PRIVATE_KEY_VALUE", text)

    def test_cloudflared_named_start_passes_token_via_env_only(self):
        with mock.patch.dict(os.environ, {
            "ENHANCED_CLOUDFLARED_MODE": "named",
            "ENHANCED_CLOUDFLARED_TOKEN": "secret-token-value",
            "ENHANCED_CLOUDFLARED_DOMAIN": "vpn.example.com",
        }):
            info = self._render()
            paths = enhanced._paths(enhanced.enhanced_root(self.root))
            fake_proc = mock.MagicMock(pid=777)
            with mock.patch.object(enhanced.shutil, "which", return_value="/usr/bin/cloudflared"), \
                 mock.patch.object(enhanced, "_cloudflared_pid_active", return_value=0), \
                 mock.patch.object(enhanced, "_cloudflared_alive", return_value=True), \
                 mock.patch.object(enhanced.subprocess, "Popen", return_value=fake_proc) as popen, \
                 mock.patch.object(enhanced.time, "sleep"):
                cloud = enhanced.cloudflared_control(
                    enhanced.enhanced_root(self.root), self.slots,
                    info["port_map"], info["variants"], start=True,
                )
        self.assertTrue(cloud["active"])
        call = popen.call_args
        self.assertNotIn("secret-token-value", call.args[0])
        self.assertEqual(call.kwargs["env"]["TUNNEL_TOKEN"], "secret-token-value")
        self.assertNotIn("secret-token-value", json.dumps(cloud))
        self.assertEqual(paths["cloudflared_pid"].read_text().strip(), "777")
        self.assertEqual(os.stat(paths["cloudflared_pid"]).st_mode & 0o777, 0o600)

    def test_cloudflared_quick_discovers_trycloudflare_hostname(self):
        env = {
            "ENHANCED_CLOUDFLARED_MODE": "quick",
            "ENHANCED_CLOUDFLARED_TARGET": "direct",
        }
        paths = enhanced._paths(enhanced.enhanced_root(self.root))
        paths["cloudflared_log"].write_text(
            "INF https://abc-def.trycloudflare.com ready\n", encoding="utf-8",
        )
        with mock.patch.dict(os.environ, env), \
             mock.patch.object(enhanced.shutil, "which", return_value="/usr/bin/cloudflared"), \
             mock.patch.object(enhanced, "_cloudflared_pid_active", return_value=555):
            info = self._render()
        cloud = info["cloudflared"]
        self.assertTrue(cloud["active"])
        self.assertEqual(cloud["routes"], {"ws-tls": "abc-def.trycloudflare.com"})
        manifest = read_json(self.workspace / "ENHANCED-LINKS.json")
        cdn = [node for node in manifest["nodes"] if node["exposure"] == "cdn"]
        self.assertEqual(len(cdn), 1)
        self.assertEqual(cdn[0]["host"], "abc-def.trycloudflare.com")
        self.assertEqual(cdn[0]["transport"], "ws-tls")


class EnhancedProcessAndVerifyTests(EnhancedTestBase):
    def test_ensure_starts_xray_and_verify_reports_ok(self):
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[]), \
             mock.patch.object(enhanced, "_start_enhanced_xray", return_value=1234) as start:
            info = enhanced.ensure_enhanced(
                self.workspace, self.slots, self.root, start=True, log=lambda _: None,
            )
        start.assert_called_once()
        self.assertTrue(info["running"])
        self.assertEqual(info["links"]["count"], 5)
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[1234]), \
             mock.patch.object(enhanced, "_test_file_config", return_value=(True, "")):
            report = enhanced.verify_enhanced(
                self.slots, self.workspace, self.root, smoke=False,
            )
        self.assertTrue(report["ok"])
        checks = {item["name"]: item["ok"] for item in report["checks"]}
        self.assertTrue(checks["private_state_dir"])
        self.assertTrue(checks["xray_config_test"])
        self.assertTrue(checks["routing_isolation"])
        self.assertTrue(checks["state_and_port_isolation"])
        self.assertTrue(checks["enhanced_links_private"])
        self.assertTrue(checks["enhanced_xray_running"])
        self.assertTrue(checks["loopback_smoke"])

    def test_verify_smoke_calls_local_clients_and_requires_success(self):
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[]), \
             mock.patch.object(enhanced, "_start_enhanced_xray", return_value=1234):
            enhanced.ensure_enhanced(
                self.workspace, self.slots, self.root, start=True, log=lambda _: None,
            )
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[1234]), \
             mock.patch.object(enhanced, "_test_file_config", return_value=(True, "")), \
             mock.patch.object(
                 enhanced, "_smoke_variant",
                 side_effect=lambda variant, *a, **k: {
                     "variant": variant, "ok": True, "http_code": 200, "error": "",
                 },
             ) as smoke:
            report = enhanced.verify_enhanced(
                self.slots, self.workspace, self.root, smoke=True,
            )
        self.assertTrue(report["ok"])
        self.assertEqual(smoke.call_count, 5)
        self.assertEqual(len(report["smoke"]), 5)
        self.assertTrue(all(row["ok"] for row in report["smoke"]))

    def test_verify_detects_subscription_token_leak_without_echoing_it(self):
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[]), \
             mock.patch.object(enhanced, "_start_enhanced_xray", return_value=1234):
            enhanced.ensure_enhanced(
                self.workspace, self.slots, self.root, start=True, log=lambda _: None,
            )
        root = enhanced.enhanced_root(self.root)
        paths = enhanced.public_exposure.public_paths(root)
        tokens = json.loads(
            paths["subscription_tokens"].read_text(encoding="utf-8")
        )["tokens"]
        (paths["root"] / "leak.log").write_text(
            f"GET /sub/{tokens['all']} HTTP/1.1\n", encoding="utf-8",
        )
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[1234]), \
             mock.patch.object(enhanced, "_test_file_config", return_value=(True, "")):
            report = enhanced.verify_enhanced(
                self.slots, self.workspace, self.root, smoke=False,
            )
        self.assertFalse(report["ok"])
        checks = {item["name"]: item["ok"] for item in report["checks"]}
        self.assertIn("public_subscription_secret_hygiene", checks)
        self.assertFalse(checks["public_subscription_secret_hygiene"])
        self.assertNotIn(tokens["all"], json.dumps(report))

        (paths["root"] / "leak.log").unlink()
        (self.root / "supervisor.log").write_text(
            f"subscription fetch https://srvus-http.srv.us/sub/{tokens['all']}\n",
            encoding="utf-8",
        )
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[1234]), \
             mock.patch.object(enhanced, "_test_file_config", return_value=(True, "")):
            report = enhanced.verify_enhanced(
                self.slots, self.workspace, self.root, smoke=False,
            )
        checks = {item["name"]: item["ok"] for item in report["checks"]}
        self.assertFalse(checks["public_subscription_secret_hygiene"])
        self.assertNotIn(tokens["all"], json.dumps(report))

    def test_loopback_routing_verification_detects_routing_to_freedom(self):
        info = self._render()
        paths = enhanced._paths(enhanced.enhanced_root(self.root))
        cfg = read_json(paths["server"])
        for rule in cfg["routing"]["rules"]:
            if rule.get("outboundTag") == "slot-jp-socks":
                rule["outboundTag"] = "direct-freedom"
                break
        ok, detail = enhanced._verify_routing(cfg, self.slots, info["variants"])
        self.assertFalse(ok)
        self.assertIn("expected slot-jp-socks", detail)

    def test_stop_enhanced_stops_only_enhanced_and_keeps_legacy_links(self):
        self._render()
        legacy = self.workspace / "ALL-LINKS.txt"
        legacy.write_text("vless://legacy\n")
        paths = enhanced._paths(enhanced.enhanced_root(self.root))
        paths["cloudflared_pid"].write_text("555\n")
        with mock.patch.object(enhanced.process, "pids_for_xray", return_value=[111]), \
             mock.patch.object(enhanced.process, "terminate_pids") as terminate, \
             mock.patch.object(enhanced, "_cloudflared_alive", return_value=True):
            result = enhanced.stop_enhanced(self.workspace, self.root)
        self.assertEqual(
            result,
            {
                "xray_stopped": 1,
                "cloudflared_stopped": 1,
                "public_stopped": 0,
            },
        )
        terminate.assert_any_call([111])
        terminate.assert_any_call([555])
        self.assertFalse((self.workspace / "ENHANCED-LINKS.txt").exists())
        self.assertFalse((self.workspace / "ENHANCED-LINKS.json").exists())
        self.assertFalse((self.workspace / "ENHANCED-PUBLIC-LINKS.txt").exists())
        for path in enhanced.public_artifacts.artifact_paths(
            self.workspace,
        ).values():
            self.assertFalse(path.exists(), path)
        self.assertEqual(legacy.read_text(), "vless://legacy\n")

    def test_render_does_not_touch_legacy_slot_state(self):
        for slot in self.slots:
            (slot.state_dir / "uuid").write_text("legacy-uuid\n")
            (slot.state_dir / "status.json").write_text('{"state": "STOPPED"}\n')
        self._render()
        for slot in self.slots:
            self.assertEqual((slot.state_dir / "uuid").read_text(), "legacy-uuid\n")
            self.assertEqual(
                (slot.state_dir / "status.json").read_text(),
                '{"state": "STOPPED"}\n',
            )


class DaemonIsolationTests(unittest.TestCase):
    def test_enhanced_failure_does_not_stop_legacy_ensure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            ws = Path(tmp) / "ws"
            ws.mkdir()
            slots = make_slots("JP", state_root=root, workspace=ws)
            out = io.StringIO()
            with mock.patch("vpnslots.daemon.direct.ensure_direct") as direct_mock, \
                 mock.patch("vpnslots.daemon.gateway.ensure_ready") as gateway_mock, \
                 mock.patch("vpnslots.daemon.links.write_all_links") as links_mock, \
                 mock.patch(
                     "vpnslots.daemon.enhanced.ensure_enhanced",
                     side_effect=RuntimeError("enhanced exploded"),
                 ), contextlib.redirect_stdout(out):
                daemon._ensure_once(ws, slots, root)
        direct_mock.assert_called_once_with(ws)
        gateway_mock.assert_called_once_with(slots, root)
        links_mock.assert_called_once_with(ws, slots)
        self.assertIn("enhanced stack ensure failed", out.getvalue())
        self.assertIn("enhanced exploded", out.getvalue())


@unittest.skipUnless(shutil.which("xray"), "xray not installed")
class ActualXrayIntegrationTests(unittest.TestCase):
    def test_real_render_validates_with_xray_without_network_or_legacy_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            ws = Path(tmp) / "ws"
            ws.mkdir()
            slots = make_slots("JP", state_root=root, workspace=ws)
            for slot in slots:
                slot.ensure()
            legacy_links = ws / "ALL-LINKS.txt"
            legacy_links.write_text("vless://legacy\n")
            info = enhanced.render_enhanced(slots, ws, root)
            self.assertTrue(info["valid"])
            self.assertEqual(ws.joinpath("ALL-LINKS.txt").read_text(), "vless://legacy\n")
            self.assertTrue(
                any(v in info["variants"] for v in ("reality", "vision-tls"))
            )
            self.assertTrue(any(
                item["variant"] == "quic" for item in info["omitted"]
            ))
            ok, output = enhanced._test_file_config(Path(info["config"]))
            self.assertTrue(ok, output[-500:])
            self.assertEqual(os.stat(enhanced.enhanced_root(root)).st_mode & 0o777, 0o700)
            report = enhanced.verify_enhanced(slots, ws, root, smoke=False)
            self.assertFalse(report["running"])
            self.assertTrue(report["ok"])


if __name__ == "__main__":
    unittest.main()
