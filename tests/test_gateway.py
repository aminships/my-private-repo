import contextlib
import io
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import cli, gateway
from vpnslots.config import make_slot
from vpnslots.gateway import make_link, render, status, validate, xray_config
from vpnslots.state import read_json, write_json


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "state"
        self.slots = [
            make_slot("JP", 1, state_root=self.root),
            make_slot("KR", 3, state_root=self.root),
        ]
        for slot in self.slots:
            slot.ensure()
            gateway.ensure_credentials(slot)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unique_inbound_and_outbound_per_slot(self):
        cfg = xray_config(self.slots)
        self.assertEqual(len(cfg["inbounds"]), 2)
        self.assertEqual(len(cfg["outbounds"]), 2)
        tags = [i["tag"] for i in cfg["inbounds"]]
        self.assertEqual(len(set(tags)), 2)
        ports = [i["port"] for i in cfg["inbounds"]]
        self.assertEqual(len(set(ports)), 2)
        for inbound in cfg["inbounds"]:
            self.assertEqual(inbound["streamSettings"]["network"], "ws")
        for outbound in cfg["outbounds"]:
            self.assertEqual(outbound["protocol"], "socks")

    def test_render_is_private_and_valid(self):
        path = render(self.slots, self.root)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        ok, output = validate(path)
        self.assertTrue(ok, output)

    def test_link_and_hostname(self):
        slot = self.slots[0]
        slot.hostname_file.write_text("abc123.srv.us\n")
        link = make_link(slot)
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("@abc123.srv.us:443", link)
        self.assertIn("type=ws", link)

    def test_status_has_no_secret_fields(self):
        slot = self.slots[0]
        slot.hostname_file.write_text("abc123.srv.us\n")
        row = status([slot])[0]
        self.assertNotIn("uuid", row)
        self.assertNotIn("wspath", row)

    def test_rejected_ingress_config_preserves_active_file(self):
        path = render(self.slots, self.root)
        before = path.read_text()
        failed = subprocess.CompletedProcess([], 1, "", "config rejected")
        with mock.patch.object(gateway, "run", return_value=failed):
            with self.assertRaises(RuntimeError):
                gateway._install_config(path, {"inbounds": []})
        self.assertEqual(path.read_text(), before)
        self.assertEqual(list(self.root.glob("*.candidate*")), [])

    def test_fresh_slot_credentials_are_generated_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("AU", 2, state_root=Path(tmp) / "state")
            creds = gateway.ensure_credentials(slot)
            self.assertEqual(os.stat(slot.state_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(slot.key_file).st_mode & 0o777, 0o600)
            self.assertTrue(slot.key_file.read_text().startswith(
                "-----BEGIN OPENSSH PRIVATE KEY-----"))
            for name in ("uuid", "wspath"):
                self.assertEqual(
                    os.stat(slot.state_dir / name).st_mode & 0o777, 0o600)
            self.assertRegex(
                creds["uuid"],
                r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            )
            self.assertTrue(creds["wspath"].startswith("/vless-au-"))
            self.assertEqual(gateway.ensure_credentials(slot), creds)

    def test_credentials_self_heal_and_rotate_on_corrupt_key(self):
        slot = self.slots[0]
        old_uuid = (slot.state_dir / "uuid").read_text().strip()
        old_key = slot.key_file.read_text()
        (slot.state_dir / "uuid").write_text("")
        (slot.state_dir / "wspath").write_text("   \n")
        slot.key_file.write_text("garbage\n")
        slot.hostname_file.write_text("stale123.srv.us\n")
        slot.tunnel_log.write_text("banner https://stale123.srv.us\n")
        (slot.state_dir / "tunnel.sh").write_text("old\n")
        creds = gateway.ensure_credentials(slot)
        self.assertNotEqual(creds["uuid"], old_uuid)
        self.assertRegex(
            creds["uuid"],
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )
        self.assertTrue(creds["wspath"].startswith("/vless-jp-"))
        self.assertNotEqual(slot.key_file.read_text(), old_key)
        self.assertTrue(slot.key_file.read_text().startswith(
            "-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertFalse(slot.hostname_file.exists())
        self.assertFalse(slot.tunnel_log.exists())
        self.assertFalse((slot.state_dir / "tunnel.sh").exists())
        for name in ("uuid", "wspath", "id_ed25519_srvus"):
            self.assertEqual(
                os.stat(slot.state_dir / name).st_mode & 0o777, 0o600)

    def test_concurrent_credentials_are_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("KR", 3, state_root=Path(tmp) / "state")
            results = []
            errors = []

            def worker():
                try:
                    results.append(gateway.ensure_credentials(slot))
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

    def test_read_hostname_repairs_invalid_file_from_log(self):
        slot = self.slots[0]
        slot.hostname_file.write_text("garbage\n")
        slot.tunnel_log.write_text("banner https://good123.srv.us\n")
        self.assertEqual(gateway.read_hostname(slot), "good123.srv.us")
        self.assertEqual(slot.hostname_file.read_text(), "good123.srv.us\n")
        self.assertEqual(os.stat(slot.hostname_file).st_mode & 0o777, 0o600)

    def test_existing_private_state_files_are_hardened(self):
        slot = self.slots[0]
        gateway.ensure_credentials(slot)
        slot.hostname_file.write_text("fine123.srv.us\n", encoding="utf-8")
        slot.tunnel_log.write_text("banner\n", encoding="utf-8")
        started = slot.state_dir / "tunnel.started"
        started.write_text("1\n", encoding="utf-8")
        for path in (slot.hostname_file, slot.tunnel_log, started):
            os.chmod(path, 0o644)
        self.assertEqual(gateway.read_hostname(slot), "fine123.srv.us")
        self.assertEqual(
            os.stat(slot.hostname_file).st_mode & 0o777, 0o600
        )
        for path in (slot.hostname_file, slot.tunnel_log, started):
            os.chmod(path, 0o644)
        gateway.ensure_credentials(slot)
        for path in (slot.hostname_file, slot.tunnel_log, started):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)

    def test_concurrent_install_config_has_unique_candidates(self):
        path = self.root / "xray.json"
        errors = []
        success = subprocess.CompletedProcess([], 0, "", "")

        def worker(worker_id):
            try:
                for step in range(10):
                    gateway._install_config(
                        path, {"inbounds": [{"port": worker_id * 100 + step}]}
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")

        with mock.patch.object(gateway, "run", return_value=success):
            threads = [
                threading.Thread(target=worker, args=(i,)) for i in range(6)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(list(self.root.glob("*.candidate*")), [])
        self.assertIn("inbounds", read_json(path, {}))

    def test_cli_render_uses_state_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            out = io.StringIO()
            with mock.patch.object(
                gateway, "render", return_value=root / "xray.json"
            ) as render_mock, mock.patch.object(
                gateway, "validate", return_value=(True, "")
            ), contextlib.redirect_stdout(out):
                rc = cli.main([
                    "--countries", "JP",
                    "--state-root", str(root),
                    "--workspace", tmp,
                    "render",
                ])
            self.assertEqual(rc, 0)
            render_mock.assert_called_once()
            self.assertEqual(Path(render_mock.call_args.args[1]), root)

    def test_key_rotation_stops_old_tunnel_process(self):
        slot = self.slots[0]
        old_uuid = (slot.state_dir / "uuid").read_text().strip()
        slot.key_file.write_text("not-a-private-key\n")
        slot.hostname_file.write_text("stale123.srv.us\n")
        (slot.state_dir / "tunnel.sh").write_text("old script\n")
        (slot.state_dir / "tunnel.pid").write_text("42424\n")
        with mock.patch.object(
            gateway.process, "pids_for_script", return_value=[42424]
        ) as pids_mock, mock.patch.object(
            gateway.process, "terminate_pids"
        ) as terminate_mock:
            creds = gateway.ensure_credentials(slot)
        pids_mock.assert_called_once_with(slot.state_dir / "tunnel.sh")
        terminate_mock.assert_called_once_with([42424])
        self.assertEqual(creds["uuid"], old_uuid)
        self.assertTrue(slot.key_file.read_text().startswith(
            "-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertFalse(slot.hostname_file.exists())
        self.assertFalse((slot.state_dir / "tunnel.sh").exists())
        self.assertFalse((slot.state_dir / "tunnel.pid").exists())

    def test_binary_state_self_heals_and_hostname_repairs(self):
        slot = self.slots[0]
        slot.hostname_file.write_bytes(b"\xff\xfe\x00garbage")
        slot.tunnel_log.write_bytes(b"banner https://binhost.srv.us\n")
        self.assertEqual(gateway.read_hostname(slot), "binhost.srv.us")
        self.assertEqual(slot.hostname_file.read_text().strip(), "binhost.srv.us")
        (slot.state_dir / "uuid").write_bytes(b"\xff\xfe")
        (slot.state_dir / "wspath").write_bytes(b"/bad path\xff")
        slot.key_file.write_bytes(b"\xff\xfe")
        creds = gateway.ensure_credentials(slot)
        self.assertRegex(
            creds["uuid"],
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )
        self.assertTrue(creds["wspath"].startswith("/vless-jp-"))
        self.assertTrue(slot.key_file.read_text().startswith(
            "-----BEGIN OPENSSH PRIVATE KEY-----"))

    def test_start_tunnel_forces_private_log_mode(self):
        slot = self.slots[0]
        slot.tunnel_log.parent.mkdir(parents=True, exist_ok=True)
        slot.tunnel_log.write_text("old\n")
        os.chmod(slot.tunnel_log, 0o666)
        fake = mock.MagicMock(pid=4242)

        class FakeProc:
            pid = 4242

        with mock.patch.object(
            gateway.process, "pids_for_script", return_value=[]
        ), mock.patch.object(
            gateway.subprocess, "Popen", return_value=FakeProc()
        ):
            pid = gateway.start_tunnel(slot)
        self.assertEqual(pid, 4242)
        self.assertEqual(os.stat(slot.tunnel_log).st_mode & 0o777, 0o600)
        self.assertEqual(
            (slot.state_dir / "tunnel.pid").read_text().strip(), "4242"
        )

    def test_start_tunnel_restarts_when_live_hostname_missing_after_grace(self):
        slot = self.slots[0]
        gateway._write_tunnel_script(slot)
        slot.hostname_file.write_text("garbage\n", encoding="utf-8")
        slot.tunnel_log.write_text(
            "banner https://<redacted>.srv.us\n", encoding="utf-8"
        )
        (slot.state_dir / "tunnel.started").write_text("0\n", encoding="utf-8")

        class FakeProc:
            pid = 4646

        with mock.patch.object(
            gateway.process, "pids_for_script", return_value=[4242]
        ), mock.patch.object(
            gateway.process, "terminate_pids"
        ) as terminate_mock, mock.patch.object(
            gateway.subprocess, "Popen", return_value=FakeProc()
        ) as popen_mock:
            pid = gateway.start_tunnel(slot)
        self.assertEqual(pid, 4646)
        terminate_mock.assert_called_once_with([4242])
        popen_mock.assert_called_once()
        self.assertFalse(slot.hostname_file.exists())
        self.assertGreater(
            int((slot.state_dir / "tunnel.started").read_text().strip()), 0
        )

    def test_start_tunnel_waits_for_grace_before_restarting_missing_hostname(self):
        import time as time_module
        slot = self.slots[0]
        gateway._write_tunnel_script(slot)
        slot.hostname_file.write_text("garbage\n", encoding="utf-8")
        slot.tunnel_log.write_text(
            "banner https://<redacted>.srv.us\n", encoding="utf-8"
        )
        (slot.state_dir / "tunnel.started").write_text(
            f"{int(time_module.time())}\n", encoding="utf-8"
        )
        with mock.patch.object(
            gateway.process, "pids_for_script", return_value=[4242]
        ), mock.patch.object(
            gateway.process, "terminate_pids"
        ) as terminate_mock, mock.patch.object(
            gateway.subprocess, "Popen"
        ) as popen_mock:
            pid = gateway.start_tunnel(slot)
        self.assertEqual(pid, 4242)
        terminate_mock.assert_not_called()
        popen_mock.assert_not_called()

    def test_status_tolerates_malformed_non_object_state(self):
        slot = self.slots[0]
        write_json(slot.status_json, ["not", "an", "object"])
        self.assertEqual(status([slot])[0]["state"], "UNKNOWN")
        slot.status_json.write_text("{broken", encoding="utf-8")
        self.assertEqual(status([slot])[0]["state"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
