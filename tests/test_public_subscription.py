import base64
import contextlib
import io
import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests.test_public_artifacts import ALL_HOSTS, make_manifest
from vpnslots import (
    cli,
    enhanced,
    public_artifacts,
    public_exposure,
    public_subscription,
    state,
)

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class SubscriptionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.root = Path(self.tmp.name) / "enhanced"
        self.paths = public_exposure.public_paths(self.root)

    def write(self, manifest):
        return public_subscription.write_subscription_artifacts(
            self.workspace, self.root, manifest,
        )

    def tokens(self):
        data = json.loads(self.paths["subscription_tokens"].read_text())
        return data["tokens"]

    def payload_path(self, view):
        return self.paths["subscription_views"] / self.tokens()[view]

    def decode(self, view):
        raw = self.payload_path(view).read_text()
        self.assertEqual(raw, raw.strip())
        self.assertNotIn("\n", raw)
        self.assertRegex(raw, r"^[A-Za-z0-9+/]+={0,2}$")
        return base64.b64decode(raw, validate=True).decode("utf-8")


class SubscriptionFormatTests(SubscriptionTestBase):
    def test_views_encode_standard_padded_base64_canonical_order_and_private_modes(self):
        manifest = make_manifest()
        self.write(manifest)
        tokens = self.tokens()
        self.assertEqual(set(tokens), set(public_subscription.VIEWS))
        self.assertEqual(len(set(tokens.values())), len(tokens))
        for token in tokens.values():
            self.assertRegex(token, TOKEN_RE)

        expected = {}
        for provider in public_exposure.PROVIDERS:
            expected[provider] = [
                row["uri"] for row in public_subscription.ordered_rows(manifest)[provider]
            ]
        expected["all"] = [
            uri for provider in public_exposure.PROVIDERS
            for uri in expected[provider]
        ]
        for view, lines in expected.items():
            decoded = self.decode(view)
            self.assertEqual(decoded, "\n".join(lines) + "\n", view)
            self.assertTrue(decoded.endswith("\n"))
            self.assertNotIn("\r", decoded)
            self.assertEqual(os.stat(self.payload_path(view)).st_mode & 0o777, 0o600)
            raw = self.payload_path(view).read_text()
            self.assertEqual(
                raw, base64.b64encode(decoded.encode("utf-8")).decode("ascii")
            )
            expected_padding = (-len(decoded.encode("utf-8"))) % 3
            self.assertEqual(len(raw) - len(raw.rstrip("=")), expected_padding)
            if expected_padding:
                self.assertTrue(raw.endswith("="))
            else:
                self.assertNotIn("=", raw)

        self.assertEqual(
            os.stat(self.paths["subscription_tokens"]).st_mode & 0o777, 0o600,
        )
        for directory in (
            self.paths["subscription_root"],
            self.paths["subscription_www"],
            self.paths["subscription_views"],
        ):
            self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700, directory)

        url_file = public_subscription.subscription_url_path(self.workspace)
        self.assertEqual(os.stat(url_file).st_mode & 0o777, 0o600)
        expected_urls = [
            f"https://srvus-http.srv.us/sub/{tokens[view]}"
            for view in public_subscription.VIEWS
        ]
        self.assertEqual(url_file.read_text().splitlines(), expected_urls)

        summary = public_subscription.status(
            self.workspace, self.root, manifest["public"], manifest,
        )
        serialized = json.dumps(summary)
        self.assertTrue(summary["available"])
        self.assertEqual(summary["reason"], "")
        self.assertTrue(summary["url_file_present"])
        for view in public_subscription.VIEWS:
            self.assertEqual(summary["views"][view]["count"], len(expected[view]))
            self.assertTrue(summary["views"][view]["present"])
            self.assertNotIn(tokens[view], serialized)
            self.assertNotIn("/sub/", serialized)

    def test_empty_views_are_removed_for_404_while_tokens_persist(self):
        hosts = {
            "srvus": {"http": "srvus-http.srv.us", "grpc": "srvus-grpc.srv.us"},
            "cloudflared": {"http": "cf.trycloudflare.com"},
            "tunnlgg": {},
        }
        self.write(make_manifest(hosts))
        tokens = self.tokens()
        self.assertFalse((self.paths["subscription_views"] / tokens["tunnlgg"]).exists())
        self.assertTrue((self.paths["subscription_views"] / tokens["all"]).exists())
        self.assertTrue((self.paths["subscription_views"] / tokens["srvus"]).exists())
        self.assertEqual(
            len(self.decode("all").splitlines()),
            len(self.decode("srvus").splitlines())
            + len(self.decode("cloudflared").splitlines()),
        )

        self.write(make_manifest(hosts, nodes=()))
        for view in public_subscription.VIEWS:
            self.assertFalse(
                (self.paths["subscription_views"] / self.tokens()[view]).exists(),
                view,
            )
            self.assertEqual(
                public_subscription.status(
                    self.workspace, self.root, make_manifest(hosts, nodes=())["public"],
                    make_manifest(hosts, nodes=()),
                )["views"][view]["count"],
                0,
            )
        self.assertEqual(self.tokens(), tokens)

    def test_srvus_ingress_dependency_preserves_tokens_and_recovers_same_url(self):
        manifest = make_manifest()
        self.write(manifest)
        tokens = self.tokens()
        url_file = public_subscription.subscription_url_path(self.workspace)
        original_urls = url_file.read_text()

        unavailable = make_manifest()
        unavailable["public"]["hosts"].pop("srvus_http")
        unavailable["public"]["providers"]["srvus"]["hosts"].pop("http")
        unavailable["public"]["providers"]["srvus"]["complete"] = False
        unavailable["public"]["providers"]["srvus"]["reason"] = "waiting for public hostname"
        self.write(unavailable)
        self.assertEqual(self.tokens(), tokens)
        self.assertFalse(url_file.exists())
        self.assertTrue((self.paths["subscription_views"] / tokens["cloudflared"]).exists())
        summary = public_subscription.status(
            self.workspace, self.root, unavailable["public"], unavailable,
        )
        self.assertFalse(summary["available"])
        self.assertIn("srvus", summary["reason"].lower())
        self.assertNotIn(tokens["all"], json.dumps(summary))

        self.write(manifest)
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(url_file.read_text(), original_urls)
        self.assertTrue(
            public_subscription.status(
                self.workspace, self.root, manifest["public"], manifest,
            )["available"]
        )

        moved = make_manifest()
        moved["public"]["hosts"]["srvus_http"] = "replacement.srv.us"
        self.write(moved)
        self.assertEqual(self.tokens(), tokens)
        self.assertIn("https://replacement.srv.us/sub/", url_file.read_text())
        self.assertNotIn("srvus-http.srv.us", url_file.read_text())

    def test_public_readiness_reports_disabled_and_wrong_provider_reasons(self):
        manifest = make_manifest()
        disabled = {
            "enabled": False, "requested": [], "hosts": {},
            "reason": "disabled by ENHANCED_PUBLIC_PROVIDERS",
        }
        result = public_subscription.readiness(disabled)
        self.assertFalse(result["available"])
        self.assertIn("disabled", result["reason"].lower())
        self.assertIn("srvus", result["reason"].lower())
        self.assertIn("http", result["reason"].lower())

        no_srvus = {
            "enabled": True, "requested": ["cloudflared"],
            "hosts": {"cloudflared_http": "cf.trycloudflare.com"},
            "providers": {},
            "reason": "",
        }
        result = public_subscription.readiness(no_srvus)
        self.assertFalse(result["available"])
        self.assertIn("srvus", result["reason"].lower())

        no_http = {
            "enabled": True, "requested": ["srvus"], "hosts": {},
            "providers": {"srvus": {"reason": "only gRPC"}},
            "reason": "",
        }
        result = public_subscription.readiness(no_http)
        self.assertFalse(result["available"])
        self.assertIn("http", result["reason"].lower())
        self.assertNotIn("https://", json.dumps(result))


class SubscriptionLifecycleTests(SubscriptionTestBase):
    def test_update_is_atomic_and_old_body_remains_readable_during_write(self):
        manifest = make_manifest()
        self.write(manifest)
        token = self.tokens()["all"]
        path = self.paths["subscription_views"] / token
        old = path.read_text()

        updated = make_manifest({
            **ALL_HOSTS,
            "cloudflared": {"http": "replacement.trycloudflare.com"},
        })
        entered = threading.Event()
        release = threading.Event()
        real_fsync = os.fsync

        def slow_fsync(fd):
            entered.set()
            self.assertTrue(release.wait(5), "timed out waiting to release fsync")
            return real_fsync(fd)

        writer = threading.Thread(target=self.write, args=(updated,))
        with mock.patch.object(state.os, "fsync", side_effect=slow_fsync):
            writer.start()
            self.assertTrue(entered.wait(3), "writer never reached fsync")
            self.assertEqual(path.read_text(), old)
            release.set()
            writer.join(timeout=5)
        self.assertFalse(writer.is_alive())
        new = path.read_text()
        self.assertNotEqual(new, old)
        decoded = base64.b64decode(new, validate=True).decode("utf-8")
        self.assertIn("replacement.trycloudflare.com", decoded)
        self.assertNotIn("cf-http.trycloudflare.com", decoded)

    def test_invalid_or_duplicate_tokens_are_replaced_and_stale_payloads_removed(self):
        manifest = make_manifest()
        self.write(manifest)
        original = self.tokens()
        old_files = {
            path.name for path in self.paths["subscription_views"].iterdir()
        }
        corrupted = dict(original)
        corrupted["srvus"] = corrupted["all"]
        corrupted["tunnlgg"] = "too-short"
        self.paths["subscription_tokens"].write_text(json.dumps({
            "schema": public_subscription.TOKEN_SCHEMA,
            "tokens": corrupted,
        }))
        self.write(manifest)
        repaired = self.tokens()
        self.assertEqual(repaired["all"], original["all"])
        self.assertEqual(repaired["cloudflared"], original["cloudflared"])
        self.assertNotEqual(repaired["srvus"], repaired["all"])
        self.assertNotEqual(repaired["tunnlgg"], corrupted["tunnlgg"])
        self.assertEqual(len(set(repaired.values())), len(repaired))
        self.assertTrue(all(TOKEN_RE.fullmatch(token) for token in repaired.values()))
        new_files = {
            path.name for path in self.paths["subscription_views"].iterdir()
        }
        self.assertEqual(new_files, set(repaired.values()))
        self.assertTrue(old_files - new_files)
        for token in repaired.values():
            self.assertNotIn(token, self.paths["subscription_tokens"].read_text().replace(token, "", 1))

    def test_remove_derived_keeps_tokens_and_removes_url_file(self):
        manifest = make_manifest()
        self.write(manifest)
        tokens = self.tokens()
        urls = public_subscription.subscription_url_path(self.workspace)
        self.assertTrue(urls.exists())
        public_subscription.remove_derived(self.workspace, self.root)
        self.assertFalse(urls.exists())
        self.assertEqual(list(self.paths["subscription_views"].glob("*")), [])
        self.assertEqual(self.tokens(), tokens)

    def test_status_never_leaks_tokens_even_when_views_missing(self):
        manifest = make_manifest()
        self.write(manifest)
        tokens = self.tokens()
        for token in tokens.values():
            (self.paths["subscription_views"] / token).unlink()
        summary = public_subscription.status(
            self.workspace, self.root, manifest["public"], manifest,
        )
        serialized = json.dumps(summary)
        self.assertFalse(summary["views"]["all"]["present"])
        for token in tokens.values():
            self.assertNotIn(token, serialized)
        self.assertNotIn("/sub/", serialized)

class SubscriptionIntegrationTests(SubscriptionTestBase):
    def test_provider_rotation_updates_only_affected_views_and_keeps_urls_fixed(self):
        self.write(make_manifest())
        tokens = self.tokens()
        url_file = public_subscription.subscription_url_path(self.workspace)
        initial_urls = url_file.read_text()
        srvus_before = self.payload_path("srvus").read_bytes()
        cloud_before = self.decode("cloudflared")
        tunnl_before = self.decode("tunnlgg")

        updated_hosts = {
            "srvus": {"http": "srvus-http.srv.us", "grpc": "srvus-grpc.srv.us"},
            "cloudflared": {"http": "rotated.trycloudflare.com"},
            "tunnlgg": {"http": "rotated.tunnl.gg"},
        }
        self.write(make_manifest(updated_hosts))
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(url_file.read_text(), initial_urls)
        self.assertEqual(self.payload_path("srvus").read_bytes(), srvus_before)
        cloud_after = self.decode("cloudflared")
        tunnl_after = self.decode("tunnlgg")
        self.assertNotEqual(cloud_after, cloud_before)
        self.assertNotEqual(tunnl_after, tunnl_before)
        self.assertIn("rotated.trycloudflare.com", cloud_after)
        self.assertNotIn("cf-http.trycloudflare.com", cloud_after)
        self.assertIn("rotated.tunnl.gg", tunnl_after)
        self.assertEqual(
            self.decode("all"),
            self.decode("srvus") + self.decode("cloudflared") + self.decode("tunnlgg"),
        )

    def test_metadata_manifest_and_status_never_include_tokens_or_urls(self):
        manifest = make_manifest()
        public_artifacts.write_public_artifacts(self.workspace, manifest)
        self.write(manifest)
        summary = public_subscription.status(
            self.workspace, self.root, manifest["public"], manifest,
        )
        manifest_copy = dict(manifest)
        manifest_copy["public"] = dict(manifest["public"])
        manifest_copy["public"]["subscription"] = summary
        texts = {
            "metadata": (self.workspace / "metadata.json").read_text(),
            "manifest": json.dumps(manifest_copy, sort_keys=True),
            "status": json.dumps(summary),
        }
        for name, text in texts.items():
            for token in self.tokens().values():
                self.assertNotIn(token, text, name)
            self.assertNotIn("/sub/", text, name)
            self.assertNotIn("https://srvus-http.srv.us/sub/", text, name)

    def test_subscription_write_leaves_existing_artifacts_byte_for_byte(self):
        manifest = make_manifest()
        public_artifacts.write_public_artifacts(self.workspace, manifest)
        artifact_paths = public_artifacts.artifact_paths(self.workspace)
        before = {name: path.read_bytes() for name, path in artifact_paths.items()}
        self.write(manifest)
        for name, path in artifact_paths.items():
            self.assertEqual(path.read_bytes(), before[name], name)

    def test_current_urls_and_rotation_use_persisted_tokens_and_drop_old_payload(self):
        manifest = make_manifest()
        self.write(manifest)
        tokens = self.tokens()
        urls = public_subscription.current_urls(self.workspace, self.root, manifest)
        self.assertEqual(
            urls,
            public_subscription.subscription_url_path(self.workspace).read_text().splitlines(),
        )
        moved = make_manifest({
            **ALL_HOSTS,
            "srvus": {"http": "replacement.srv.us", "grpc": "srvus-grpc.srv.us"},
        })
        self.assertEqual(
            public_subscription.current_urls(self.workspace, self.root, moved),
            [
                f"https://replacement.srv.us/sub/{tokens[view]}"
                for view in public_subscription.VIEWS
            ],
        )

        old_srvus = tokens["srvus"]
        self.assertTrue((self.paths["subscription_views"] / old_srvus).exists())
        replacement = public_subscription.rotate_token(
            self.workspace, self.root, "srvus",
        )
        self.assertRegex(replacement, TOKEN_RE)
        self.assertNotEqual(replacement, old_srvus)
        rotated = self.tokens()
        for view in public_subscription.VIEWS:
            if view == "srvus":
                self.assertEqual(rotated[view], replacement)
            else:
                self.assertEqual(rotated[view], tokens[view])
        self.assertFalse((self.paths["subscription_views"] / old_srvus).exists())
        self.write(manifest)
        self.assertTrue((self.paths["subscription_views"] / replacement).exists())
        url_text = public_subscription.subscription_url_path(self.workspace).read_text()
        self.assertIn(replacement, url_text)
        self.assertNotIn(old_srvus, url_text)

        unavailable = make_manifest()
        unavailable["public"]["enabled"] = False
        unavailable["public"]["reason"] = "disabled by test"
        with self.assertRaises(ValueError) as ctx:
            public_subscription.current_urls(self.workspace, self.root, unavailable)
        self.assertIn("disabled", str(ctx.exception))

    def test_readiness_reason_redacts_token_and_full_url(self):
        manifest = make_manifest()
        self.write(manifest)
        token = self.tokens()["all"]
        unavailable = make_manifest()
        unavailable["public"]["hosts"].pop("srvus_http")
        unavailable["public"]["providers"]["srvus"]["hosts"].pop("http")
        unavailable["public"]["providers"]["srvus"]["reason"] = (
            f"broke https://evil.example/sub/{token} and {token}"
        )
        summary = public_subscription.status(
            self.workspace, self.root, unavailable["public"], unavailable,
        )
        serialized = json.dumps(summary)
        self.assertFalse(summary["available"])
        self.assertNotIn(token, serialized)
        self.assertNotIn("https://", serialized)
        self.assertNotIn("/sub/", serialized)

    def test_cli_enhanced_subscription_url_and_status_hygiene(self):
        state_root = Path(self.tmp.name) / "clistate"
        enhanced_root = enhanced.enhanced_root(state_root)
        enhanced._ensure_private_dir(enhanced_root)
        public = make_manifest()["public"]
        meta = {
            "schema": enhanced.ENHANCED_SCHEMA,
            "generated": 1700000000,
            "valid": True,
            "variants": [],
            "omitted": [],
            "tls": {},
            "reality": {},
            "cloudflared": {},
            "port_map": {},
            "public": public,
        }
        meta_path = enhanced._paths(enhanced_root)["meta"]
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        common = [
            "--countries", "JP,KR",
            "--state-root", str(state_root),
            "--workspace", str(self.workspace),
        ]
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([*common, "enhanced-subscription-url"])
        self.assertEqual(rc, 0, err.getvalue())
        urls = out.getvalue().splitlines()
        paths = public_exposure.public_paths(enhanced_root)
        tokens = json.loads(paths["subscription_tokens"].read_text())["tokens"]
        self.assertEqual(
            urls,
            [
                f"https://srvus-http.srv.us/sub/{tokens[view]}"
                for view in public_subscription.VIEWS
            ],
        )
        for token in tokens.values():
            self.assertRegex(token, TOKEN_RE)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([*common, "enhanced-status"])
        self.assertEqual(rc, 0)
        status_text = out.getvalue()
        self.assertIn('"subscription"', status_text)
        for token in tokens.values():
            self.assertNotIn(token, status_text)
        self.assertNotIn("/sub/", status_text)
        manifest_text = (self.workspace / "ENHANCED-LINKS.json").read_text()
        for token in tokens.values():
            self.assertNotIn(token, manifest_text)
        self.assertNotIn("/sub/", manifest_text)

        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([
                *common, "enhanced-subscription-url", "--rotate", "tunnlgg",
            ])
        self.assertEqual(rc, 0, err.getvalue())
        rotated = json.loads(paths["subscription_tokens"].read_text())["tokens"]
        self.assertNotEqual(rotated["tunnlgg"], tokens["tunnlgg"])
        for view in public_subscription.VIEWS:
            if view != "tunnlgg":
                self.assertEqual(rotated[view], tokens[view])
        self.assertIn(rotated["tunnlgg"], out.getvalue())
        self.assertNotIn(tokens["tunnlgg"], out.getvalue())

        unavailable = make_manifest()
        unavailable_public = unavailable["public"]
        unavailable_public["requested"] = ["cloudflared"]
        unavailable_public["providers"]["srvus"]["requested"] = False
        unavailable_public["providers"]["srvus"]["complete"] = False
        unavailable_public["providers"]["srvus"]["hosts"].pop("http", None)
        unavailable_public["hosts"].pop("srvus_http", None)
        meta["public"] = unavailable_public
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main([*common, "enhanced-subscription-url"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("srvus", err.getvalue().lower())
        self.assertFalse(public_subscription.subscription_url_path(self.workspace).exists())
        self.assertEqual(
            json.loads(paths["subscription_tokens"].read_text())["tokens"],
            rotated,
        )
        for token in rotated.values():
            self.assertNotIn(token, err.getvalue())




if __name__ == "__main__":
    unittest.main()
