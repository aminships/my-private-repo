import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import links
from vpnslots.config import make_slots
from vpnslots.state import write_json

DIRECT_LINK = (
    "vless://11111111-1111-1111-1111-111111111111@direct123.srv.us:443"
    "?encryption=none&security=tls&type=ws#Codespace-Direct"
)


class LinkFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.root = Path(self.tmp.name) / "slots"
        self.slots = make_slots(state_root=self.root, workspace=self.workspace)
        for slot in self.slots:
            slot.ensure()
            links.gateway.ensure_credentials(slot)
            (slot.state_dir / "uuid").write_text("11111111-1111-1111-1111-111111111111\n")
            (slot.state_dir / "wspath").write_text(f"/vless-{slot.country.lower()}-test\n")
            slot.hostname_file.write_text(f"{slot.country.lower()}node.srv.us\n")

    def tearDown(self):
        self.tmp.cleanup()

    def _set_slot(self, slot, *, state="HEALTHY", updated=None, current=True):
        write_json(slot.status_json, {
            "country": slot.country,
            "state": state,
            "updated": int(time.time()) if updated is None else updated,
        })
        if current:
            write_json(slot.current_json, {
                "country": slot.country,
                "ip": "198.51.100.10",
            })

    def _write(self, stale_after=120.0):
        with mock.patch("vpnslots.links.direct.direct_link", return_value=DIRECT_LINK), \
             mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=True):
            return links.write_all_links(
                self.workspace, self.slots, stale_after=stale_after,
            )

    def test_file_contains_only_raw_links_and_is_private(self):
        for slot in self.slots:
            self._set_slot(slot)
        path, count = self._write()
        self.assertEqual(path, self.workspace / "ALL-LINKS.txt")
        self.assertEqual(count, 4)
        raw = path.read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("\n"))
        self.assertNotIn("\n\n", raw)
        lines = raw.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0], DIRECT_LINK)
        for line in lines:
            self.assertTrue(line.startswith("vless://"), line)
            self.assertNotIn("\r", line)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(links.read_links(self.workspace), lines)

    def test_only_healthy_slots_are_advertised(self):
        self._set_slot(self.slots[0], state="HEALTHY")
        self._set_slot(self.slots[1], state="FAIL_CLOSED", current=False)
        self._set_slot(self.slots[2], state="DEGRADED")
        path, count = self._write()
        raw = path.read_text(encoding="utf-8")
        self.assertEqual(count, 2)
        self.assertIn("#srvus-JP", raw)
        self.assertNotIn("#srvus-KR", raw)
        self.assertNotIn("#srvus-AU", raw)

    def test_stale_or_mismatched_slots_are_omitted(self):
        self._set_slot(self.slots[0], updated=int(time.time()) - 1000)
        self._set_slot(self.slots[1])
        write_json(self.slots[1].status_json, {
            "country": "AU",
            "state": "HEALTHY",
            "updated": int(time.time()),
        })
        self._set_slot(self.slots[2], current=False)
        path, count = self._write()
        self.assertEqual(count, 1)
        self.assertEqual(path.read_text(encoding="utf-8").splitlines(), [DIRECT_LINK])

    def test_empty_result_is_empty_private_file(self):
        with mock.patch("vpnslots.links.direct.direct_link", return_value=""), \
             mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=False):
            path, count = links.write_all_links(self.workspace, self.slots)
        self.assertEqual(count, 0)
        self.assertEqual(path.read_text(encoding="utf-8"), "")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_corrupt_existing_link_file_is_replaced(self):
        for slot in self.slots:
            self._set_slot(slot)
        path = self.workspace / "ALL-LINKS.txt"
        path.write_bytes(b"\xff\xfe\x00not-utf8\n")
        os.chmod(path, 0o600)
        path, count = self._write()
        self.assertEqual(count, 4)
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0], DIRECT_LINK)
        self.assertTrue(all(line.startswith("vless://") for line in lines))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_read_links_tolerates_invalid_utf8(self):
        path = self.workspace / "ALL-LINKS.txt"
        path.write_bytes(b"\xff\xfe\nvless://example\n")
        self.assertEqual(links.read_links(self.workspace), ["\ufffd\ufffd", "vless://example"])

    def test_malformed_state_is_omitted_without_crashing(self):
        slot = self.slots[0]
        with mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=True):
            slot.status_json.write_text("[]", encoding="utf-8")
            self.assertFalse(links._slot_is_healthy(slot, 120))
            write_json(slot.current_json, {
                "country": slot.country, "ip": "198.51.100.10",
            })
            for updated in (float("nan"), float("inf"), True, "bad",
                            int(time.time()) + 1000):
                write_json(slot.status_json, {
                    "state": "HEALTHY",
                    "country": slot.country,
                    "updated": updated,
                })
                self.assertFalse(links._slot_is_healthy(slot, 120))
            write_json(slot.status_json, {
                "state": "HEALTHY",
                "country": slot.country,
                "updated": int(time.time()),
            })
            write_json(slot.current_json, ["not", "an", "object"])
            self.assertFalse(links._slot_is_healthy(slot, 120))
        path, count = self._write()
        self.assertEqual(count, 1)
        self.assertEqual(path.read_text(encoding="utf-8").splitlines(),
                         [DIRECT_LINK])


if __name__ == "__main__":
    unittest.main()
