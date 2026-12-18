import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import vpnslots.netns as netns_module
from vpnslots.config import make_slot
from vpnslots.netns import slot_netns


@unittest.skipUnless(os.geteuid() == 0, "network namespace tests require root")
class NetnsIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.a = make_slot("JP", 20, state_root=Path(self.tmp.name),
                           netns_prefix="itest", subnet_base="10.213.0.0/16",
                           probe_subnet_base="10.252.0.0/16", test_mode=True)
        self.b = make_slot("KR", 21, state_root=Path(self.tmp.name),
                           netns_prefix="itest", subnet_base="10.213.0.0/16",
                           probe_subnet_base="10.252.0.0/16", test_mode=True)
        self.na, self.nb = slot_netns(self.a), slot_netns(self.b)

    def tearDown(self):
        for ns in (self.na, self.nb):
            try:
                ns.down()
            except Exception:
                pass
        self.tmp.cleanup()

    def test_isolated_namespaces_and_fail_closed(self):
        self.na.up()
        self.nb.up()
        self.assertNotEqual(self.na.name, self.nb.name)
        self.assertNotEqual(self.na.host_veth, self.nb.host_veth)
        self.assertFalse(self.na.has_default())
        self.assertFalse(self.nb.has_default())
        self.assertFalse(self.na.dns_udp_ok(timeout=1))

        proc = subprocess.Popen(
            ["ip", "netns", "exec", self.na.name, "sleep", "30"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            self.assertTrue(self.nb.exec(["true"]).returncode == 0)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        curl = self.na.exec([
            "curl", "-sS", "--noproxy", "*", "-m", "2",
            "-o", "-", "https://api.ipify.org",
        ])
        self.assertNotEqual(curl.returncode, 0)
        self.assertEqual(curl.stdout.strip(), "")

    def test_repeated_up_keeps_existing_addresses(self):
        self.na.up()
        real_run = netns_module.run
        commands = []

        def record(argv, **kwargs):
            commands.append(argv)
            return real_run(argv, **kwargs)

        with mock.patch.object(netns_module, "run", side_effect=record):
            self.na.up()
        self.assertFalse(
            any("flush" in argv for argv in commands),
            f"repeated up() flushed a live namespace address: {commands}",
        )
        host_addr = real_run(
            ["ip", "-4", "-o", "addr", "show", "dev", self.na.host_veth]
        )
        self.assertIn(self.na.host_ip, host_addr.stdout)

    def test_up_recovers_from_stale_peer_name_inside_namespace(self):
        netns_module.run(["ip", "netns", "add", self.na.name])
        created = netns_module.run([
            "ip", "netns", "exec", self.na.name,
            "ip", "link", "add", self.na.ns_veth, "type", "dummy",
        ])
        self.assertEqual(created.returncode, 0, created.stderr)
        self.na.up()
        self.assertTrue(self.na.has_default() is False)
        addr = netns_module.run([
            "ip", "netns", "exec", self.na.name,
            "ip", "-4", "-o", "addr", "show", "dev", self.na.ns_veth,
        ])
        self.assertIn(self.na.ns_ip, addr.stdout)
        self.assertIn(self.na.host_ip, netns_module.run(
            ["ip", "-4", "-o", "addr", "show", "dev", self.na.host_veth]
        ).stdout)


if __name__ == "__main__":
    unittest.main()
