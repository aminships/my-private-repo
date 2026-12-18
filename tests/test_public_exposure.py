import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from vpnslots import public_exposure


class PublicSettingTests(unittest.TestCase):
    def test_default_selects_all_three_providers(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            selected, reason = public_exposure._providers_setting()
        self.assertEqual(selected, ["srvus", "cloudflared", "tunnlgg"])
        self.assertEqual(reason, "")

    def test_off_and_invalid_values_disable_cleanly(self):
        with mock.patch.dict(os.environ, {"ENHANCED_PUBLIC_PROVIDERS": "off"}):
            self.assertEqual(public_exposure._providers_setting()[0], [])
        with mock.patch.dict(os.environ, {"ENHANCED_PUBLIC_PROVIDERS": "bogus"}):
            selected, reason = public_exposure._providers_setting()
        self.assertEqual(selected, [])
        self.assertIn("invalid", reason)

    def test_aliases_map_to_expected_providers(self):
        with mock.patch.dict(os.environ, {
            "ENHANCED_PUBLIC_PROVIDERS": "srv.us,tunnl.gg,cloudflared",
        }):
            selected, reason = public_exposure._providers_setting()
        self.assertEqual(selected, ["srvus", "tunnlgg", "cloudflared"])
        self.assertEqual(reason, "")


class PublicCapabilityTests(unittest.TestCase):
    def test_matrix_and_required_channels(self):
        self.assertEqual(
            public_exposure.PROVIDER_VARIANTS,
            {
                "srvus": (
                    "ws-tls", "grpc-tls", "httpupgrade-tls", "xhttp-tls",
                ),
                "cloudflared": ("ws-tls", "httpupgrade-tls"),
                "tunnlgg": ("xhttp-tls",),
            },
        )
        self.assertEqual(
            public_exposure.required_channels(
                "srvus", list(public_exposure.PUBLIC_VARIANTS),
            ),
            ["http", "grpc"],
        )
        self.assertEqual(
            public_exposure.required_channels(
                "cloudflared", list(public_exposure.PUBLIC_VARIANTS),
            ),
            ["http"],
        )
        self.assertEqual(
            public_exposure.required_channels(
                "tunnlgg", list(public_exposure.PUBLIC_VARIANTS),
            ),
            ["http"],
        )
        self.assertEqual(
            public_exposure.required_channels("srvus", ["xhttp-tls"]),
            ["http"],
        )
        self.assertEqual(
            public_exposure.required_channels("srvus", ["grpc-tls"]),
            ["grpc"],
        )
        self.assertEqual(
            public_exposure.required_channels("cloudflared", ["grpc-tls"]),
            [],
        )
        self.assertEqual(
            public_exposure.required_channels("tunnlgg", ["ws-tls"]),
            [],
        )
        self.assertTrue(
            public_exposure.variant_supported("cloudflared", "httpupgrade-tls")
        )
        self.assertFalse(
            public_exposure.variant_supported("cloudflared", "xhttp-tls")
        )
        self.assertEqual(
            public_exposure.variant_channel("xhttp-tls"), "http",
        )

    def test_every_unsupported_pair_has_documented_reason(self):
        for provider in public_exposure.PROVIDERS:
            for variant in public_exposure.PUBLIC_VARIANTS:
                if public_exposure.variant_supported(provider, variant):
                    continue
                reason = public_exposure.PUBLIC_PROVIDER_OMISSION_REASONS.get(
                    (provider, variant), "",
                )
                self.assertTrue(reason, f"missing reason for {provider}/{variant}")
        for variant in ("reality", "vision-tls", "quic"):
            self.assertTrue(
                public_exposure.PUBLIC_VARIANT_OMISSION_REASONS.get(variant),
                f"missing reason for {variant}",
            )


class PublicParsingTests(unittest.TestCase):
    def test_provider_host_parsing_from_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            paths["root"].mkdir(parents=True)
            paths["srvus_log"].write_text(
                "Warning: Permanently added\n"
                "1: https://abc123.srv.us/\n"
                "2: https://def456.srv.us/\n",
                encoding="utf-8",
            )
            paths["cloudflared_http_log"].write_text(
                "INF | https://two-words.trycloudflare.com |\n",
                encoding="utf-8",
            )
            paths["cloudflared_grpc_log"].write_text(
                "INF \x1b[32mhttps://grpc-quick.trycloudflare.com\x1b[0m ready\n",
                encoding="utf-8",
            )
            paths["tunnl_http_log"].write_text(
                "\x1b[38;5;141mhttps://wild-tiger-eaf0b898.tunnl.gg\x1b[0m\n",
                encoding="utf-8",
            )
            paths["tunnl_grpc_log"].write_text(
                "URL https://warm-tiger-c2425cde.tunnl.gg\n",
                encoding="utf-8",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "srvus", "http"),
                "abc123.srv.us",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "srvus", "grpc"),
                "def456.srv.us",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "cloudflared", "http"),
                "two-words.trycloudflare.com",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "cloudflared", "grpc"),
                "grpc-quick.trycloudflare.com",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "tunnlgg", "http"),
                "wild-tiger-eaf0b898.tunnl.gg",
            )
            self.assertEqual(
                public_exposure._scan_provider_host(paths, "tunnlgg", "grpc"),
                "warm-tiger-c2425cde.tunnl.gg",
            )


class PublicNginxConfigTests(unittest.TestCase):
    def test_nginx_config_is_loopback_only_and_routes_all_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = public_exposure.public_paths(Path(tmp) / "enhanced")
            slots = [SimpleNamespace(country="JP")]
            creds = {
                "direct": {"paths": {
                    "ws": "/enh-ws-direct-abc",
                    "httpupgrade": "/enh-hu-direct-def",
                    "grpc": "enh-grpc-direct-ghi",
                    "xhttp": "/enh-xhttp-direct-jkl",
                }},
                "JP": {"paths": {
                    "ws": "/enh-ws-jp-abc",
                    "httpupgrade": "/enh-hu-jp-def",
                    "grpc": "enh-grpc-jp-ghi",
                    "xhttp": "/enh-xhttp-jp-mno",
                }},
            }
            meta = {
                "variants": [
                    "ws-tls", "grpc-tls", "httpupgrade-tls", "reality",
                    "xhttp-tls",
                ],
                "port_map": {
                    "direct": {
                        "ws-tls": 11400, "grpc-tls": 11401,
                        "httpupgrade-tls": 11402, "xhttp-tls": 11406,
                    },
                    "JP": {
                        "ws-tls": 11410, "grpc-tls": 11411,
                        "httpupgrade-tls": 11412, "xhttp-tls": 11416,
                    },
                },
            }
            ok, conf = public_exposure._nginx_config(paths, slots, creds, meta)
        self.assertTrue(ok)
        listens = [
            line.strip() for line in conf.splitlines()
            if line.strip().startswith("listen ")
        ]
        self.assertEqual(listens, [
            "listen 127.0.0.1:11500;",
            "listen 127.0.0.1:11501 http2;",
            "listen 127.0.0.1:11502 ssl http2;",
        ])
        self.assertNotIn("0.0.0.0", conf)
        for path in ("/enh-ws-direct-abc", "/enh-ws-jp-abc",
                     "/enh-hu-direct-def", "/enh-hu-jp-def"):
            self.assertIn(f"location = {path} {{", conf)
        for path in ("/enh-xhttp-direct-jkl", "/enh-xhttp-jp-mno"):
            self.assertIn(f"location ^~ {path} {{", conf)
            self.assertNotIn(f"location = {path} {{", conf)
        xhttp_block = conf.split(
            "location ^~ /enh-xhttp-direct-jkl {", 1,
        )[1].split("    }", 1)[0]
        self.assertIn("proxy_pass https://127.0.0.1:11406;", xhttp_block)
        self.assertIn("proxy_http_version 1.1;", xhttp_block)
        self.assertIn("proxy_buffering off;", xhttp_block)
        self.assertIn("proxy_request_buffering off;", xhttp_block)
        self.assertIn("client_max_body_size 64m;", xhttp_block)
        self.assertIn("proxy_pass https://127.0.0.1:11416;", conf)
        for service in ("enh-grpc-direct-ghi", "enh-grpc-jp-ghi"):
            self.assertIn(f"location /{service}/ {{", conf)
        self.assertIn("grpc_pass grpcs://127.0.0.1:11411;", conf)
        self.assertIn("proxy_pass https://127.0.0.1:11402;", conf)
        self.assertNotIn("11403", conf)
        self.assertNotIn("11413", conf)

    def test_nginx_config_serves_private_subscription_route_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            slots = [SimpleNamespace(country="JP")]
            creds = {
                "direct": {"paths": {
                    "ws": "/enh-ws-direct-abc",
                    "httpupgrade": "/enh-hu-direct-def",
                    "grpc": "enh-grpc-direct-ghi",
                    "xhttp": "/enh-xhttp-direct-jkl",
                }},
                "JP": {"paths": {
                    "ws": "/enh-ws-jp-abc",
                    "httpupgrade": "/enh-hu-jp-def",
                    "grpc": "enh-grpc-jp-ghi",
                    "xhttp": "/enh-xhttp-jp-mno",
                }},
            }
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {
                    "direct": {
                        "ws-tls": 11400, "grpc-tls": 11401,
                        "httpupgrade-tls": 11402, "xhttp-tls": 11406,
                    },
                    "JP": {
                        "ws-tls": 11410, "grpc-tls": 11411,
                        "httpupgrade-tls": 11412, "xhttp-tls": 11416,
                    },
                },
            }
            ok, conf = public_exposure._nginx_config(paths, slots, creds, meta)
        self.assertTrue(ok)
        self.assertIn("limit_req_zone $uri zone=subscription_path:", conf)
        self.assertIn('location ~ "/sub/[A-Za-z0-9_-]{43}$" {', conf)
        self.assertIn(f"root {paths['subscription_www']};", conf)
        self.assertIn("try_files $uri =404;", conf)
        self.assertIn("default_type text/plain;", conf)
        self.assertIn("charset utf-8;", conf)
        self.assertIn('add_header Cache-Control "no-store" always;', conf)
        self.assertIn('add_header Profile-Update-Interval "1" always;', conf)
        self.assertIn("limit_req zone=subscription_path burst=10 nodelay;", conf)
        self.assertIn("limit_req_status 429;", conf)
        self.assertIn("limit_req_log_level warn;", conf)
        self.assertIn(
            "if ($request_method !~ ^(GET|HEAD)$) { return 405; }", conf,
        )
        sub_block = conf.split(
            'location ~ "/sub/[A-Za-z0-9_-]{43}$" {', 1,
        )[1].split("    }", 1)[0]
        self.assertIn("access_log off;", sub_block)
        self.assertIn("error_log /dev/null crit;", sub_block)
        fallback = conf.split("location ~ ^/sub/ {", 1)[1].split("    }", 1)[0]
        self.assertIn("access_log off;", fallback)
        self.assertIn("error_log /dev/null crit;", fallback)
        self.assertIn("return 404;", fallback)
        listens = [
            line.strip() for line in conf.splitlines()
            if line.strip().startswith("listen ")
        ]
        self.assertEqual(listens, [
            "listen 127.0.0.1:11500;",
            "listen 127.0.0.1:11501 http2;",
            "listen 127.0.0.1:11502 ssl http2;",
        ])


class PublicStatusTests(unittest.TestCase):
    def _state(self):
        hosts = {
            "srvus_http": "abc.srv.us",
            "srvus_grpc": "def.srv.us",
            "cloudflared_http": "a.trycloudflare.com",
            "cloudflared_grpc": "b.trycloudflare.com",
            "tunnlgg_http": "a.tunnl.gg",
            "tunnlgg_grpc": "b.tunnl.gg",
        }
        state = {"providers": {}}
        for provider in public_exposure.PROVIDERS:
            pdata = {}
            for channel in ("http", "grpc"):
                pdata[channel] = {
                    "pid": 1000 + len(pdata) + len(provider),
                    "host": hosts[f"{provider}_{channel}"],
                    "reason": "",
                }
            state["providers"][provider] = pdata
        return state, hosts

    def test_status_reports_hosts_only_for_requested_providers(self):
        paths = public_exposure.public_paths(Path("/nonexistent-state/enhanced"))
        state, hosts = self._state()
        deps = {name: "/bin/" + name for name in (
            "nginx", "ssh", "ssh-keygen", "openssl", "cloudflared",
        )}
        with mock.patch.object(public_exposure, "_provider_alive", return_value=True):
            status = public_exposure._build_status(
                paths, state, list(public_exposure.PROVIDERS), "", deps,
                list(public_exposure.PUBLIC_VARIANTS),
            )
        self.assertTrue(status["active"])
        self.assertTrue(status["complete"])
        self.assertEqual(
            status["hosts"],
            {
                "srvus_http": "abc.srv.us",
                "srvus_grpc": "def.srv.us",
                "cloudflared_http": "a.trycloudflare.com",
                "tunnlgg_http": "a.tunnl.gg",
            },
        )
        self.assertEqual(status["reason"], "")
        self.assertEqual(
            status["providers"]["srvus"]["required_channels"],
            ["http", "grpc"],
        )
        self.assertEqual(
            status["providers"]["cloudflared"]["required_channels"], ["http"],
        )
        self.assertEqual(
            status["providers"]["tunnlgg"]["required_channels"], ["http"],
        )
        self.assertEqual(
            status["providers"]["cloudflared"]["channels"].keys(), {"http"},
        )
        self.assertEqual(
            status["providers"]["tunnlgg"]["channels"].keys(), {"http"},
        )
        self.assertEqual(
            {
                item["variant"]
                for item in status["providers"]["cloudflared"]["omitted"]
            },
            {"grpc-tls", "xhttp-tls"},
        )
        self.assertEqual(
            {
                item["variant"]
                for item in status["providers"]["tunnlgg"]["omitted"]
            },
            {"ws-tls", "httpupgrade-tls", "grpc-tls"},
        )
        self.assertEqual(status["providers"]["srvus"]["omitted"], [])
        with mock.patch.object(public_exposure, "_provider_alive", return_value=True):
            partial = public_exposure._build_status(
                paths, state, ["srvus"], "", deps,
                list(public_exposure.PUBLIC_VARIANTS),
            )
        self.assertEqual(
            partial["hosts"],
            {"srvus_http": "abc.srv.us", "srvus_grpc": "def.srv.us"},
        )
        self.assertTrue(partial["complete"])
        self.assertFalse(partial["providers"]["cloudflared"]["requested"])

    def test_status_ignores_unrequired_channels_and_requires_compatible_variants(self):
        paths = public_exposure.public_paths(Path("/nonexistent-state/enhanced"))
        state, _ = self._state()
        del state["providers"]["cloudflared"]["grpc"]
        del state["providers"]["tunnlgg"]["grpc"]
        deps = {name: "/bin/" + name for name in (
            "nginx", "ssh", "ssh-keygen", "openssl", "cloudflared",
        )}
        with mock.patch.object(public_exposure, "_provider_alive", return_value=True):
            status = public_exposure._build_status(
                paths, state, list(public_exposure.PROVIDERS), "", deps,
                list(public_exposure.PUBLIC_VARIANTS),
            )
        self.assertTrue(status["complete"])
        self.assertNotIn("cloudflared_grpc", status["hosts"])
        self.assertNotIn("tunnlgg_grpc", status["hosts"])
        with mock.patch.object(public_exposure, "_provider_alive", return_value=True):
            incompatible = public_exposure._build_status(
                paths, state, ["tunnlgg"], "", deps, ["ws-tls"],
            )
        self.assertFalse(incompatible["active"])
        self.assertFalse(incompatible["complete"])
        self.assertEqual(incompatible["hosts"], {})
        self.assertEqual(
            incompatible["providers"]["tunnlgg"]["required_channels"], [],
        )
        self.assertIn(
            "no compatible", incompatible["providers"]["tunnlgg"]["reason"],
        )
        self.assertTrue(
            incompatible["providers"]["tunnlgg"]["omitted"][0]["reason"]
        )

    def test_start_without_dependencies_skips_and_creates_no_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            with mock.patch.dict(os.environ, {
                "ENHANCED_PUBLIC_PROVIDERS": "srvus,cloudflared,tunnlgg",
            }), mock.patch.object(public_exposure.shutil, "which", return_value=None):
                status = public_exposure.public_control(
                    root, [], meta, start=True,
                )
            self.assertFalse(status["active"])
            self.assertTrue(status["enabled"])
            self.assertIn("nginx", status["reason"])
            self.assertFalse((root / "public").exists())

    def test_off_mode_stops_cleanly_and_reports_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            with mock.patch.dict(os.environ, {
                "ENHANCED_PUBLIC_PROVIDERS": "off",
            }):
                status = public_exposure.public_control(
                    root, [], {"variants": [], "port_map": {}}, start=True,
                )
            self.assertFalse(status["enabled"])
            self.assertFalse(status["active"])
            self.assertIn("disabled", status["reason"])
            self.assertEqual(public_exposure.stop_public(root), 0)


class PublicLifecycleTests(unittest.TestCase):
    def test_start_spawns_only_required_channels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            deps = {
                name: "/bin/" + name
                for name in (
                    "nginx", "ssh", "ssh-keygen", "openssl", "cloudflared",
                )
            }
            spawned = []
            ports = {
                ("srvus", "http"): "srv-http.srv.us",
                ("srvus", "grpc"): "srv-grpc.srv.us",
                ("cloudflared", "http"): "cf-http.trycloudflare.com",
                ("tunnlgg", "http"): "th-http.tunnl.gg",
            }
            next_pid = iter(range(2000, 3000))

            def fake_spawn(provider, channel, paths, deps, *, channels=None):
                spawned.append((provider, channel, channels))
                return next(next_pid)

            with mock.patch.dict(os.environ, {
                "ENHANCED_PUBLIC_PROVIDERS": "srvus,cloudflared,tunnlgg",
            }), \
                 mock.patch.object(
                     public_exposure, "_dependencies", return_value=deps,
                 ), \
                 mock.patch.object(
                     public_exposure, "_provider_alive", return_value=True,
                 ), \
                 mock.patch.object(
                     public_exposure, "_ensure_proxy_cert",
                     return_value=(True, ""),
                 ), \
                 mock.patch.object(
                     public_exposure, "_nginx_config",
                     return_value=(True, "events {}\n"),
                 ), \
                 mock.patch.object(
                     public_exposure, "_start_nginx", return_value=(999, ""),
                 ), \
                 mock.patch.object(
                     public_exposure, "_ensure_ssh_key",
                     return_value=(True, ""),
                 ), \
                 mock.patch.object(
                     public_exposure, "_spawn_provider_channel",
                     side_effect=fake_spawn,
                 ), \
                 mock.patch.object(
                     public_exposure, "_scan_provider_host",
                     side_effect=lambda paths, provider, channel: ports.get(
                         (provider, channel), ""
                     ),
                 ), \
                 mock.patch.object(
                     public_exposure.process, "terminate_pids",
                 ) as terminate:
                status = public_exposure.public_control(
                    root, [], meta, start=True,
                )
            self.assertTrue(status["complete"])
            self.assertEqual(status["reason"], "")
            self.assertEqual(spawned, [
                ("srvus", "http", ["http", "grpc"]),
                ("cloudflared", "http", None),
                ("tunnlgg", "http", None),
            ])
            terminate.assert_not_called()
            paths = public_exposure.public_paths(root)
            state = public_exposure.read_dict(paths["state"])
            srvus = state["providers"]["srvus"]
            self.assertEqual(srvus["http"]["pid"], 2000)
            self.assertEqual(srvus["grpc"]["pid"], 2000)
            cloudflared = state["providers"]["cloudflared"]
            self.assertEqual(cloudflared["http"]["pid"], 2001)
            self.assertNotIn("grpc", cloudflared)
            tunnlgg = state["providers"]["tunnlgg"]
            self.assertEqual(tunnlgg["http"]["pid"], 2002)
            self.assertNotIn("grpc", tunnlgg)
            self.assertEqual(
                status["hosts"]["cloudflared_http"], "cf-http.trycloudflare.com",
            )
            self.assertNotIn("cloudflared_grpc", status["hosts"])
            self.assertNotIn("tunnlgg_grpc", status["hosts"])


class PublicRotationAndRestartTests(unittest.TestCase):
    def test_refresh_channel_host_adopts_rotation_and_clears_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = public_exposure.public_paths(Path(tmp) / "enhanced")
            entry = {"host": "old.trycloudflare.com", "reason": "stale"}
            with mock.patch.object(
                public_exposure, "_scan_provider_host",
                return_value="new.trycloudflare.com",
            ):
                self.assertTrue(public_exposure._refresh_channel_host(
                    paths, "cloudflared", "http", entry,
                ))
            self.assertEqual(
                entry, {"host": "new.trycloudflare.com", "reason": ""},
            )
            entry["reason"] = "keep"
            with mock.patch.object(
                public_exposure, "_scan_provider_host",
                return_value="new.trycloudflare.com",
            ):
                self.assertFalse(public_exposure._refresh_channel_host(
                    paths, "cloudflared", "http", entry,
                ))
            self.assertEqual(entry["reason"], "keep")
            with mock.patch.object(
                public_exposure, "_scan_provider_host", return_value="",
            ):
                self.assertFalse(public_exposure._refresh_channel_host(
                    paths, "cloudflared", "http", entry,
                ))
            self.assertEqual(entry["host"], "new.trycloudflare.com")
            self.assertEqual(entry["reason"], "keep")

    def _restart_state(self, paths):
        state = {"providers": {
            "srvus": {
                "http": {"pid": 500, "host": "a.srv.us", "reason": ""},
                "grpc": {"pid": 500, "host": "b.srv.us", "reason": ""},
            },
            "cloudflared": {
                "http": {
                    "pid": 600, "host": "c.trycloudflare.com", "reason": "",
                },
            },
            "tunnlgg": {
                "http": {"pid": 700, "host": "d.tunnl.gg", "reason": ""},
            },
        }}
        public_exposure._write_state_if_changed(paths["state"], state)
        return state

    def test_restart_provider_terminates_only_target_channel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            paths["root"].mkdir(parents=True)
            self._restart_state(paths)
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            with mock.patch.object(
                public_exposure, "_provider_alive", return_value=True,
            ), mock.patch.object(
                public_exposure.process, "terminate_pids",
            ) as terminate, mock.patch.object(
                public_exposure, "public_control", return_value={"ok": True},
            ) as start:
                result = public_exposure.restart_provider(
                    root, [], meta, "cloudflared",
                )
            self.assertEqual(result, {"ok": True})
            terminate.assert_called_once_with([600])
            after = public_exposure._read_state(paths)
            cloudflared = after["providers"]["cloudflared"]["http"]
            self.assertEqual(cloudflared["pid"], 0)
            self.assertEqual(cloudflared["host"], "")
            self.assertIn("restarting", cloudflared["reason"])
            self.assertEqual(
                after["providers"]["srvus"]["http"],
                {"pid": 500, "host": "a.srv.us", "reason": ""},
            )
            self.assertEqual(
                after["providers"]["srvus"]["grpc"],
                {"pid": 500, "host": "b.srv.us", "reason": ""},
            )
            self.assertEqual(
                after["providers"]["tunnlgg"]["http"],
                {"pid": 700, "host": "d.tunnl.gg", "reason": ""},
            )
            start.assert_called_once_with(root, [], meta, start=True)

    def test_restart_provider_srvus_terminates_shared_ssh_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            paths["root"].mkdir(parents=True)
            self._restart_state(paths)
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            with mock.patch.object(
                public_exposure, "_provider_alive", return_value=True,
            ), mock.patch.object(
                public_exposure.process, "terminate_pids",
            ) as terminate, mock.patch.object(
                public_exposure, "public_control", return_value={"ok": True},
            ):
                public_exposure.restart_provider(root, [], meta, "srvus")
            terminate.assert_called_once_with([500])
            after = public_exposure._read_state(paths)
            for channel in ("http", "grpc"):
                entry = after["providers"]["srvus"][channel]
                self.assertEqual(entry["pid"], 0)
                self.assertEqual(entry["host"], "")
                self.assertIn("restarting", entry["reason"])
            self.assertEqual(
                after["providers"]["cloudflared"]["http"]["pid"], 600,
            )
            self.assertEqual(after["providers"]["tunnlgg"]["http"]["pid"], 700)

    def test_restart_provider_ignores_already_dead_pids(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            paths["root"].mkdir(parents=True)
            self._restart_state(paths)
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            with mock.patch.object(
                public_exposure, "_provider_alive", return_value=False,
            ), mock.patch.object(
                public_exposure.process, "terminate_pids",
            ) as terminate, mock.patch.object(
                public_exposure, "public_control", return_value={"ok": True},
            ):
                public_exposure.restart_provider(root, [], meta, "tunnlgg")
            terminate.assert_not_called()
            after = public_exposure._read_state(paths)
            self.assertEqual(after["providers"]["tunnlgg"]["http"]["pid"], 0)

    def test_public_control_adopts_rotated_host_without_respawning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enhanced"
            paths = public_exposure.public_paths(root)
            paths["root"].mkdir(parents=True)
            paths["state"].write_text(json.dumps({
                "providers": {
                    "cloudflared": {
                        "http": {
                            "pid": 600,
                            "host": "old.trycloudflare.com",
                            "reason": "",
                        },
                    },
                },
            }), encoding="utf-8")
            meta = {
                "variants": list(public_exposure.PUBLIC_VARIANTS),
                "port_map": {},
            }
            deps = {
                name: "/bin/" + name
                for name in (
                    "nginx", "ssh", "ssh-keygen", "openssl", "cloudflared",
                )
            }
            with mock.patch.dict(os.environ, {
                "ENHANCED_PUBLIC_PROVIDERS": "cloudflared",
            }), mock.patch.object(
                public_exposure, "_dependencies", return_value=deps,
            ), mock.patch.object(
                public_exposure, "_provider_alive", return_value=True,
            ), mock.patch.object(
                public_exposure, "_ensure_proxy_cert",
                return_value=(True, ""),
            ), mock.patch.object(
                public_exposure, "_nginx_config",
                return_value=(True, "events {}\n"),
            ), mock.patch.object(
                public_exposure, "_start_nginx", return_value=(999, ""),
            ), mock.patch.object(
                public_exposure, "_scan_provider_host",
                return_value="rotated.trycloudflare.com",
            ), mock.patch.object(
                public_exposure, "_spawn_provider_channel",
                side_effect=AssertionError("must not respawn"),
            ):
                status = public_exposure.public_control(
                    root, [], meta, start=True,
                )
            self.assertTrue(status["complete"])
            self.assertEqual(
                status["hosts"]["cloudflared_http"],
                "rotated.trycloudflare.com",
            )
            state = public_exposure._read_state(paths)
            entry = state["providers"]["cloudflared"]["http"]
            self.assertEqual(entry["pid"], 600)
            self.assertEqual(entry["host"], "rotated.trycloudflare.com")
            self.assertEqual(entry["reason"], "")


if __name__ == "__main__":
    unittest.main()
