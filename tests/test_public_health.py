import contextlib
import io
import json
import signal
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from vpnslots import daemon, enhanced, public_exposure, public_health


class HealthTickTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "enhanced"
        paths = public_exposure.public_paths(self.root)
        paths["root"].mkdir(parents=True)
        self.state_path = paths["state"]
        self.state_path.write_text(json.dumps({
            "providers": {}, "nginx": {"pid": 1},
        }), encoding="utf-8")
        (self.root / "meta.json").write_text(json.dumps({
            "variants": list(public_exposure.PUBLIC_VARIANTS),
            "port_map": {},
        }), encoding="utf-8")
        hosts = {
            "srvus": {"http": "a.srv.us", "grpc": "b.srv.us"},
            "cloudflared": {"http": "a.trycloudflare.com"},
            "tunnlgg": {"http": "a.tunnl.gg"},
        }
        self.status = {
            "providers": {
                provider: {"complete": True, "hosts": hosts[provider]}
                for provider in public_exposure.PROVIDERS
            },
        }
        self.status_patch = mock.patch.object(
            public_exposure, "_build_status", return_value=self.status,
        )
        self.status_patch.start()
        self.addCleanup(self.status_patch.stop)
        self.settings_patch = mock.patch.object(
            public_exposure, "_providers_setting",
            return_value=(list(public_exposure.PROVIDERS), ""),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.restart_patch = mock.patch.object(
            public_exposure, "restart_provider", return_value={},
        )
        self.restart = self.restart_patch.start()
        self.addCleanup(self.restart_patch.stop)

    def _state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    @staticmethod
    def _probe(provider, _hosts):
        failure = provider == "cloudflared"
        return {
            "ok": not failure,
            "tested": True,
            "channels": {"http": {"ok": not failure, "code": 0}},
        }

    def test_three_failures_restart_only_affected_provider_with_backoff(self):
        with mock.patch.object(
            public_health, "probe_provider", side_effect=self._probe,
        ) as probe:
            self.assertEqual(
                public_health.tick(self.root, [], now=1000)["restarted"], [],
            )
            self.restart.assert_not_called()
            health = self._state()["health"]["cloudflared"]
            self.assertFalse(health["healthy"])
            self.assertEqual(health["failures"], 1)
            self.assertEqual(health["last_probe"], 1000)
            self.assertEqual(health["next_probe"], 1030)
            self.assertTrue(self._state()["health"]["srvus"]["healthy"])
            self.assertEqual(self._state()["health"]["srvus"]["failures"], 0)

            self.assertEqual(
                public_health.tick(self.root, [], now=1001)["probed"], [],
            )
            self.assertEqual(probe.call_count, 3)

            public_health.tick(self.root, [], now=1030)
            self.restart.assert_not_called()
            self.assertEqual(
                self._state()["health"]["cloudflared"]["failures"], 2,
            )
            public_health.tick(self.root, [], now=1060)
            self.restart.assert_called_once()
            self.assertEqual(self.restart.call_args.args[3], "cloudflared")
            health = self._state()["health"]["cloudflared"]
            self.assertEqual(health["failures"], 0)
            self.assertEqual(health["restarts"], 1)
            self.assertEqual(health["last_restart"], 1060)
            self.assertEqual(health["backoff_until"], 1120)
            # Other providers were not restarted.
            self.assertEqual(
                sorted(
                    p for p in public_exposure.PROVIDERS
                    if p != "cloudflared"
                    and any(
                        call.args[3] == p
                        for call in self.restart.call_args_list
                    )
                ),
                [],
            )

            before = self.restart.call_count
            public_health.tick(self.root, [], now=1090)
            public_health.tick(self.root, [], now=1120)
            health = self._state()["health"]["cloudflared"]
            self.assertEqual(health["failures"], 2)
            self.assertEqual(self.restart.call_count, before)
            public_health.tick(self.root, [], now=1150)
            self.assertEqual(self.restart.call_count, before + 1)
            health = self._state()["health"]["cloudflared"]
            self.assertEqual(health["restarts"], 2)
            self.assertEqual(health["backoff_until"], 1150 + 120)
            self.assertEqual(
                self.restart.call_args.args[3], "cloudflared",
            )

    def test_success_clears_failures_restarts_and_backoff(self):
        state = self._state()
        state["health"] = {
            "cloudflared": {
                "healthy": False, "failures": 2, "restarts": 3,
                "backoff_until": 5000, "next_probe": 0,
            },
        }
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        ok = {
            "ok": True, "tested": True,
            "channels": {"http": {"ok": True, "code": 200}},
        }
        with mock.patch.object(
            public_health, "probe_provider", return_value=ok,
        ):
            result = public_health.tick(self.root, [], now=1000)
        self.assertEqual(result["restarted"], [])
        health = self._state()["health"]["cloudflared"]
        self.assertTrue(health["healthy"])
        self.assertEqual(health["failures"], 0)
        self.assertEqual(health["restarts"], 0)
        self.assertEqual(health["backoff_until"], 0)
        self.assertEqual(health["last_ok"], 1000)

    def test_skipped_probe_keeps_previous_verdict_without_failing(self):
        self.settings_patch.stop()
        self.settings_patch = mock.patch.object(
            public_exposure, "_providers_setting",
            return_value=(["cloudflared"], ""),
        )
        self.settings_patch.start()
        state = self._state()
        state["health"] = {
            "cloudflared": {
                "healthy": True, "failures": 1, "next_probe": 0,
            },
        }
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        skipped = {
            "ok": False, "tested": False,
            "channels": {"grpc": {"ok": False, "skipped": True}},
        }
        with mock.patch.object(
            public_health, "probe_provider", return_value=skipped,
        ):
            public_health.tick(self.root, [], now=1000)
        health = self._state()["health"]["cloudflared"]
        self.assertTrue(health["healthy"])
        self.assertEqual(health["failures"], 1)
        self.assertEqual(health["last_probe"], 1000)
        self.assertEqual(health["next_probe"], 1030)
        self.restart.assert_not_called()

    def test_incomplete_or_disabled_public_skips_probing(self):
        self.status["providers"]["cloudflared"]["complete"] = False
        with mock.patch.object(
            public_health, "probe_provider", side_effect=self._probe,
        ) as probe:
            result = public_health.tick(self.root, [], now=1000)
            probed = sorted(call.args[0] for call in probe.call_args_list)
        self.assertEqual(probed, ["srvus", "tunnlgg"])
        self.assertNotIn("cloudflared", result["probed"])
        self.assertNotIn("cloudflared", self._state().get("health", {}))
        with mock.patch.object(
            public_exposure, "_providers_setting", return_value=([], ""),
        ), mock.patch.object(public_health, "probe_provider") as probe:
            result = public_health.tick(self.root, [], now=1100)
        probe.assert_not_called()
        self.assertEqual(result, {"probed": [], "restarted": []})

    def test_missing_state_or_meta_is_a_noop(self):
        (self.root / "meta.json").unlink()
        with mock.patch.object(public_health, "probe_provider") as probe:
            self.assertEqual(
                public_health.tick(self.root, [], now=1000),
                {"probed": [], "restarted": []},
            )
        probe.assert_not_called()


class ProbeTests(unittest.TestCase):
    @staticmethod
    def _response(status):
        response = mock.MagicMock()
        response.status = status
        context = mock.MagicMock()
        context.__enter__.return_value = response
        return context

    def test_probe_http_requires_200(self):
        with mock.patch.object(
            public_health.urllib.request, "urlopen",
            return_value=self._response(200),
        ) as urlopen:
            result = public_health._probe_http("a.trycloudflare.com")
        self.assertEqual(result, {"ok": True, "code": 200, "error": ""})
        request = urlopen.call_args.args[0]
        self.assertEqual(
            request.full_url, "https://a.trycloudflare.com/healthz",
        )
        self.assertEqual(
            request.get_header("User-agent"), public_health.USER_AGENT,
        )
        with mock.patch.object(
            public_health.urllib.request, "urlopen",
            return_value=self._response(503),
        ):
            result = public_health._probe_http("a.trycloudflare.com")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], 503)
        with mock.patch.object(
            public_health.urllib.request, "urlopen",
            side_effect=urllib.error.HTTPError("u", 500, "err", {}, None),
        ):
            result = public_health._probe_http("a.trycloudflare.com")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], 500)
        with mock.patch.object(
            public_health.urllib.request, "urlopen",
            side_effect=OSError("connection refused"),
        ):
            result = public_health._probe_http("a.trycloudflare.com")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], 0)
        self.assertIn("connection refused", result["error"])

    def test_curl_http2_detection(self):
        with mock.patch.object(
            public_health.subprocess, "run",
            return_value=SimpleNamespace(
                returncode=0, stdout="curl 8.5.0 ... nghttp2 Features: HTTP2",
            ),
        ):
            self.assertTrue(public_health._curl_supports_http2("/usr/bin/curl"))
        with mock.patch.object(
            public_health.subprocess, "run",
            return_value=SimpleNamespace(returncode=0, stdout="curl 8.5.0"),
        ):
            self.assertFalse(public_health._curl_supports_http2("/usr/bin/curl"))

    def test_probe_grpc_uses_http2_and_accepts_any_http_status(self):
        with mock.patch.object(
            public_health.shutil, "which", return_value="/usr/bin/curl",
        ), mock.patch.object(
            public_health, "_curl_supports_http2", return_value=True,
        ), mock.patch.object(
            public_health.subprocess, "run",
            return_value=SimpleNamespace(
                returncode=0, stdout="404", stderr="",
            ),
        ) as run:
            result = public_health._probe_grpc_http2("b.srv.us")
        self.assertEqual(result, {"ok": True, "code": 404, "error": ""})
        cmd = run.call_args.args[0]
        self.assertIn("--http2-prior-knowledge", cmd)
        self.assertIn("--no-alpn", cmd)
        self.assertNotIn("--http2", cmd)
        self.assertIn("https://b.srv.us/", cmd)
        with mock.patch.object(
            public_health.shutil, "which", return_value="/usr/bin/curl",
        ), mock.patch.object(
            public_health, "_curl_supports_http2", return_value=True,
        ), mock.patch.object(
            public_health.subprocess, "run",
            return_value=SimpleNamespace(
                returncode=6, stdout="000", stderr="Could not resolve host",
            ),
        ):
            result = public_health._probe_grpc_http2("b.srv.us")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], 0)
        self.assertIn("Could not resolve host", result["error"])

    def test_probe_grpc_skips_when_curl_or_http2_is_missing(self):
        with mock.patch.object(
            public_health.shutil, "which", return_value=None,
        ), mock.patch.object(
            public_health.subprocess, "run",
        ) as run:
            result = public_health._probe_grpc_http2("b.srv.us")
        self.assertTrue(result["skipped"])
        self.assertFalse(result["ok"])
        run.assert_not_called()
        with mock.patch.object(
            public_health.shutil, "which", return_value="/usr/bin/curl",
        ), mock.patch.object(
            public_health, "_curl_supports_http2", return_value=False,
        ), mock.patch.object(
            public_health.subprocess, "run",
        ) as run:
            result = public_health._probe_grpc_http2("b.srv.us")
        self.assertTrue(result["skipped"])
        self.assertFalse(result["ok"])
        run.assert_not_called()

    def test_probe_provider_combines_channels(self):
        with mock.patch.object(
            public_health, "_probe_http",
            return_value={"ok": True, "code": 200, "error": ""},
        ) as http, mock.patch.object(
            public_health, "_probe_grpc_http2",
            return_value={"ok": True, "code": 404, "error": ""},
        ) as grpc:
            result = public_health.probe_provider(
                "srvus", {"http": "a.srv.us", "grpc": "b.srv.us"},
            )
        self.assertTrue(result["ok"])
        self.assertTrue(result["tested"])
        self.assertEqual(set(result["channels"]), {"http", "grpc"})
        http.assert_called_once_with("a.srv.us")
        grpc.assert_called_once_with("b.srv.us")
        with mock.patch.object(
            public_health, "_probe_http",
            return_value={"ok": False, "code": 0, "error": "down"},
        ), mock.patch.object(
            public_health, "_probe_grpc_http2",
            return_value={"ok": True, "code": 404, "error": ""},
        ):
            result = public_health.probe_provider(
                "srvus", {"http": "a.srv.us", "grpc": "b.srv.us"},
            )
        self.assertFalse(result["ok"])
        self.assertTrue(result["tested"])
        with mock.patch.object(
            public_health, "_probe_grpc_http2",
            return_value={"ok": False, "skipped": True, "code": 0},
        ):
            result = public_health.probe_provider(
                "srvus", {"grpc": "b.srv.us"},
            )
        self.assertFalse(result["tested"])
        self.assertFalse(result["ok"])


class DaemonHealthRootTests(unittest.TestCase):
    def test_run_daemon_passes_enhanced_root_to_health_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_root = tmp_path / "state"
            workspace = tmp_path / "ws"
            workspace.mkdir()
            slot = SimpleNamespace(country="JP", state_root=state_root)
            captured = {}
            handlers = {}

            def fake_signal(signum, handler):
                handlers[signum] = handler

            def fake_run_loop(root, slots, stop, log):
                captured["root"] = Path(root)
                captured["slots"] = slots
                handlers[signal.SIGTERM](None, None)

            with mock.patch(
                "vpnslots.daemon.signal.signal", side_effect=fake_signal,
            ), mock.patch(
                "vpnslots.daemon.direct.ensure_direct",
            ), mock.patch(
                "vpnslots.daemon.gateway.ensure_ready",
            ), mock.patch(
                "vpnslots.daemon.links.write_all_links",
            ), mock.patch(
                "vpnslots.daemon.enhanced.ensure_enhanced",
            ), mock.patch(
                "vpnslots.daemon.enhanced.refresh_enhanced_links",
            ), mock.patch(
                "vpnslots.daemon.SlotEngine",
            ), mock.patch(
                "vpnslots.daemon.public_health.run_loop",
                side_effect=fake_run_loop,
            ), contextlib.redirect_stdout(io.StringIO()):
                rc = daemon.run_daemon(
                    [slot], workspace=workspace, interval=0.01,
                )
        self.assertEqual(rc, 0)
        self.assertEqual(captured["root"], enhanced.enhanced_root(state_root))
        self.assertEqual(captured["root"], state_root / "enhanced")
        self.assertNotEqual(captured["root"], state_root)
        self.assertEqual(captured["slots"], [slot])


if __name__ == "__main__":
    unittest.main()
