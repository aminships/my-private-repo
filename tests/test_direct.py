import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import direct

UUID = "22222222-2222-2222-2222-222222222222"


class DirectNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name)
        direct.ensure_credentials(self.workspace)
        state = direct.state_dir(self.workspace)
        (state / "uuid-direct").write_text(UUID + "\n")
        (state / "wspath-direct").write_text("/xr-direct-testpath\n")
        (state / "hostname").write_text("direct123.srv.us\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_credentials_are_preserved_and_private(self):
        creds = direct.ensure_credentials(self.workspace)
        self.assertEqual(creds["uuid"], UUID)
        self.assertEqual(creds["wspath"], "/xr-direct-testpath")
        self.assertTrue((direct.state_dir(self.workspace) / "hostname").exists())
        self.assertTrue((direct.state_dir(self.workspace) / "id_ed25519_srvus")
                        .read_text().startswith("-----BEGIN OPENSSH PRIVATE KEY-----"))
        for name in ("id_ed25519_srvus", "uuid-direct", "wspath-direct"):
            mode = os.stat(direct.state_dir(self.workspace) / name).st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_xray_config_has_single_ws_inbound_and_freedom(self):
        cfg = direct.xray_config(UUID, "/xr-direct-testpath", 10000)
        self.assertEqual(len(cfg["inbounds"]), 1)
        inbound = cfg["inbounds"][0]
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertEqual(inbound["port"], 10000)
        self.assertEqual(inbound["streamSettings"]["network"], "ws")
        self.assertEqual(inbound["streamSettings"]["wsSettings"]["path"],
                         "/xr-direct-testpath")
        self.assertEqual([o["protocol"] for o in cfg["outbounds"]], ["freedom"])
        self.assertNotIn("residential", str(cfg).lower())

    def test_direct_link_uses_preserved_credentials_and_hostname(self):
        link = direct.direct_link(self.workspace)
        self.assertTrue(link.startswith(f"vless://{UUID}@direct123.srv.us:443?"))
        self.assertIn("type=ws", link)
        self.assertIn("path=%2Fxr-direct-testpath", link)
        self.assertTrue(link.endswith("#Codespace-Direct"))

    def test_config_install_uses_json_candidate_suffix(self):
        path = Path(self.tmp.name) / "xray" / "config.json"
        desired = direct.xray_config(UUID, "/xr-direct-testpath", 10000)
        self.assertTrue(direct._install_config(path, desired))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertFalse(direct._install_config(path, desired))
        self.assertEqual(list(path.parent.glob("*.candidate*")), [])

    def test_fresh_workspace_generates_private_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            creds = direct.ensure_credentials(workspace)
            state = direct.state_dir(workspace)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o700)
            self.assertTrue((state / "id_ed25519_srvus").read_text().startswith(
                "-----BEGIN OPENSSH PRIVATE KEY-----"))
            for name in ("id_ed25519_srvus", "uuid-direct", "wspath-direct"):
                self.assertEqual(os.stat(state / name).st_mode & 0o777, 0o600)
            self.assertRegex(
                creds["uuid"],
                r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            )
            self.assertTrue(creds["wspath"].startswith("/xr-direct-"))
            self.assertEqual(direct.ensure_credentials(workspace), creds)

    def test_credentials_self_heal_and_stop_old_tunnel(self):
        state = direct.state_dir(self.workspace)
        old_key = (state / "id_ed25519_srvus").read_text()
        (state / "uuid-direct").write_text("  \n")
        (state / "wspath-direct").write_text("bad path\n")
        (state / "id_ed25519_srvus").write_text("garbage\n")
        (state / "hostname").write_text("stale.srv.us\n")
        (state / "srvus.log").write_text("banner https://stale.srv.us\n")
        (state / "srvus-tunnel.sh").write_text("old\n")
        (state / "tunnel.pid").write_text("42424\n")
        with mock.patch.object(
            direct.process, "pids_for_script", return_value=[42424]
        ) as pids_mock, mock.patch.object(
            direct.process, "terminate_pids"
        ) as terminate_mock:
            creds = direct.ensure_credentials(self.workspace)
        pids_mock.assert_called_once_with(state / "srvus-tunnel.sh")
        terminate_mock.assert_called_once_with([42424])
        self.assertRegex(
            creds["uuid"],
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )
        self.assertTrue(creds["wspath"].startswith("/xr-direct-"))
        self.assertNotEqual((state / "id_ed25519_srvus").read_text(), old_key)
        self.assertTrue((state / "id_ed25519_srvus").read_text().startswith(
            "-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertFalse((state / "hostname").exists())
        self.assertFalse((state / "srvus.log").exists())
        self.assertFalse((state / "srvus-tunnel.sh").exists())
        self.assertFalse((state / "tunnel.pid").exists())

    def test_concurrent_credentials_are_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            results = []
            errors = []

            def worker():
                try:
                    results.append(direct.ensure_credentials(workspace))
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{type(exc).__name__}: {exc}")

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(len({row["uuid"] for row in results}), 1)
            self.assertEqual(len({row["wspath"] for row in results}), 1)

    def test_direct_link_rejects_invalid_or_binary_credentials(self):
        state = direct.state_dir(self.workspace)
        (state / "uuid-direct").write_text("\n")
        self.assertEqual(direct.direct_link(self.workspace), "")
        (state / "uuid-direct").write_text(UUID + "\n")
        (state / "wspath-direct").write_text("/bad path\n")
        self.assertEqual(direct.direct_link(self.workspace), "")
        (state / "wspath-direct").write_bytes(b"/xr-direct-\xff\n")
        self.assertEqual(direct.direct_link(self.workspace), "")

    def test_read_hostname_repairs_invalid_file_and_binary_log(self):
        state = direct.state_dir(self.workspace)
        (state / "hostname").write_text("garbage\n")
        (state / "srvus.log").write_bytes(b"banner https://direct999.srv.us\n")
        self.assertEqual(direct.read_hostname(self.workspace), "direct999.srv.us")
        self.assertEqual((state / "hostname").read_text(), "direct999.srv.us\n")
        self.assertEqual(os.stat(state / "hostname").st_mode & 0o777, 0o600)

    def test_start_tunnel_forces_private_log_mode(self):
        state = direct.state_dir(self.workspace)
        state.mkdir(parents=True, exist_ok=True)
        log = state / "srvus.log"
        log.write_text("old\n")
        os.chmod(log, 0o666)
        script = state / "srvus-tunnel.sh"
        script.write_text("#!/bin/bash\n", encoding="utf-8")

        class FakeProc:
            pid = 4343

        with mock.patch.object(
            direct.process, "pids_for_script", return_value=[]
        ), mock.patch.object(
            direct.subprocess, "Popen", return_value=FakeProc()
        ):
            direct._start_tunnel(self.workspace, script)
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)
        self.assertEqual((state / "tunnel.pid").read_text().strip(), "4343")

    def test_existing_tunnel_private_files_are_hardened(self):
        state = direct.state_dir(self.workspace)
        state.mkdir(parents=True, exist_ok=True)
        hostname = state / "hostname"
        hostname.write_text("direct555.srv.us\n", encoding="utf-8")
        log = state / "srvus.log"
        log.write_text("old\n", encoding="utf-8")
        started = state / "tunnel.started"
        started.write_text("1\n", encoding="utf-8")
        for path in (hostname, log, started):
            os.chmod(path, 0o644)
        script = state / "srvus-tunnel.sh"
        with mock.patch.object(
            direct.process, "pids_for_script", return_value=[4242]
        ):
            direct._start_tunnel(self.workspace, script)
        for path in (hostname, log, started):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        self.assertEqual((state / "tunnel.pid").read_text().strip(), "4242")

    def test_tunnel_restarts_when_live_hostname_missing_after_grace(self):
        state = direct.state_dir(self.workspace)
        script = state / "srvus-tunnel.sh"
        script.write_text("#!/bin/bash\n", encoding="utf-8")
        (state / "hostname").write_text("garbage\n", encoding="utf-8")
        (state / "srvus.log").write_text(
            "banner https://<redacted>.srv.us\n", encoding="utf-8"
        )
        (state / "tunnel.started").write_text("0\n", encoding="utf-8")

        class FakeProc:
            pid = 4545

        with mock.patch.object(
            direct.process, "pids_for_script", return_value=[4242]
        ), mock.patch.object(
            direct.process, "terminate_pids"
        ) as terminate_mock, mock.patch.object(
            direct.subprocess, "Popen", return_value=FakeProc()
        ) as popen_mock:
            direct._start_tunnel(self.workspace, script)
        terminate_mock.assert_called_once_with([4242])
        popen_mock.assert_called_once()
        self.assertFalse((state / "hostname").exists())
        self.assertEqual((state / "tunnel.pid").read_text().strip(), "4545")
        self.assertGreater(
            int((state / "tunnel.started").read_text().strip()), 0
        )

    def test_tunnel_waits_for_grace_before_restarting_missing_hostname(self):
        state = direct.state_dir(self.workspace)
        script = state / "srvus-tunnel.sh"
        script.write_text("#!/bin/bash\n", encoding="utf-8")
        (state / "hostname").write_text("garbage\n", encoding="utf-8")
        (state / "srvus.log").write_text(
            "banner https://<redacted>.srv.us\n", encoding="utf-8"
        )
        (state / "tunnel.started").write_text(
            f"{int(__import__('time').time())}\n", encoding="utf-8"
        )
        with mock.patch.object(
            direct.process, "pids_for_script", return_value=[4242]
        ), mock.patch.object(
            direct.process, "terminate_pids"
        ) as terminate_mock, mock.patch.object(
            direct.subprocess, "Popen"
        ) as popen_mock:
            direct._start_tunnel(self.workspace, script)
        terminate_mock.assert_not_called()
        popen_mock.assert_not_called()
        self.assertEqual((state / "tunnel.pid").read_text().strip(), "4242")


if __name__ == "__main__":
    unittest.main()
