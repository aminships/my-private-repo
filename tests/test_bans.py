import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnslots.bans import BanStore


class BanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "banned.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_local_fault_is_not_a_ban(self):
        store = BanStore(self.path)
        self.assertFalse(store.add("a:443/JP", "192.0.2.1", "netns", source="local"))
        self.assertEqual(store.active(), set())

    def test_duplicate_is_deduplicated(self):
        store = BanStore(self.path)
        self.assertTrue(store.add("a:443/JP", "192.0.2.1", "handshake"))
        self.assertFalse(store.add("a:443/JP", "192.0.2.1", "handshake"))
        self.assertEqual(len(store.active()), 1)

    def test_ttl_expiry(self):
        store = BanStore(self.path, ttl=1)
        store.add("a:443/JP", "192.0.2.1", "handshake")
        self.assertEqual(len(store.active()), 1)
        entry = store.as_list()[0]
        entry["expires_at"] = int(time.time()) - 1
        from vpnslots.state import write_json
        write_json(self.path, [entry])
        self.assertEqual(BanStore(self.path).active(), set())

    def test_max_entries_keeps_newest(self):
        store = BanStore(self.path, max_entries=2)
        for i in range(4):
            store.add(f"r{i}:443/JP", f"192.0.2.{i}", "timeout")
        self.assertEqual(len(store.active()), 2)

    def test_persists_across_instances(self):
        store = BanStore(self.path)
        store.add("a:443/JP", "192.0.2.1", "handshake")
        self.assertEqual(BanStore(self.path).active(), {"a:443/JP"})

    def test_same_second_add_keeps_new_entry(self):
        with mock.patch("vpnslots.bans.time.time", return_value=100000.0):
            store = BanStore(self.path, max_entries=2)
            for i in range(3):
                self.assertTrue(store.add(f"r{i}:443/JP", f"192.0.2.{i}", "timeout"))
            self.assertEqual(store.active(), {"r1:443/JP", "r2:443/JP"})

    def test_malformed_ban_file_is_ignored(self):
        from vpnslots.state import write_json
        write_json(self.path, {"not": "a list"})
        self.assertEqual(BanStore(self.path).active(), set())
        write_json(self.path, [
            None,
            {"fingerprint": "ok:443/JP", "ip": "192.0.2.1",
             "reason": "handshake", "created_at": int(time.time()),
             "expires_at": int(time.time()) + 60},
        ])
        self.assertEqual(BanStore(self.path).active(), {"ok:443/JP"})

    def test_non_finite_timestamp_entries_are_ignored(self):
        from vpnslots.state import write_json
        now = int(time.time())
        write_json(self.path, [
            {"fingerprint": "bad:443/JP", "ip": "192.0.2.2",
             "reason": "handshake", "created_at": float("inf"),
             "expires_at": float("inf")},
            {"fingerprint": "bad2:443/JP", "ip": "192.0.2.3",
             "reason": "handshake", "created_at": now,
             "expires_at": float("inf")},
            {"fingerprint": "ok:443/JP", "ip": "192.0.2.1",
             "reason": "handshake", "created_at": now,
             "expires_at": now + 60},
        ])
        self.assertEqual(BanStore(self.path).active(), {"ok:443/JP"})


if __name__ == "__main__":
    unittest.main()
