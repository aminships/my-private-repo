import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from vpnslots import cli

from vpnslots.config import (
    COUNTRY_INDEX,
    DEFAULT_COUNTRIES,
    MAX_SLOTS,
    make_slot,
    make_slots,
)


class ConfigTests(unittest.TestCase):
    def test_default_slots_are_jp_kr_au(self):
        slots = make_slots()
        self.assertEqual(DEFAULT_COUNTRIES, ("JP", "KR", "AU"))
        self.assertEqual([s.country for s in slots], ["JP", "KR", "AU"])
        self.assertEqual(len({s.netns for s in slots}), 3)
        self.assertEqual(len({s.subnet for s in slots}), 3)
        self.assertEqual(len({s.socks_port for s in slots}), 3)
        self.assertEqual(slots[0].workspace, Path(__file__).resolve().parents[1])

    def test_indices_preserve_live_paths(self):
        self.assertEqual(COUNTRY_INDEX, {"JP": 1, "AU": 2, "KR": 3})
        slots = {s.country: s for s in make_slots()}
        self.assertEqual(slots["JP"].xray_port, 10101)
        self.assertEqual(slots["KR"].xray_port, 10103)
        self.assertEqual(slots["AU"].xray_port, 10102)

    def test_state_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", COUNTRY_INDEX["JP"], state_root=Path(tmp))
            slot.ensure()
            self.assertEqual(slot.current_json, Path(tmp) / "jp" / "current.json")
            self.assertEqual(slot.banned_json.parent, Path(tmp) / "jp")
            self.assertEqual(slot.lock_file.name, "slot.lock")
            self.assertEqual(os.stat(slot.state_dir).st_mode & 0o777, 0o700)

    def test_test_mode_offsets_ports(self):
        prod = make_slot("AU", COUNTRY_INDEX["AU"])
        test = make_slot("AU", COUNTRY_INDEX["AU"], test_mode=True)
        self.assertEqual(test.xray_port, prod.xray_port + 1000)
        self.assertEqual(test.socks_port, prod.socks_port + 1000)

    def test_rejects_unsupported_country(self):
        with self.assertRaises(ValueError):
            make_slot("DE", 0)
        with self.assertRaises(ValueError):
            make_slot("US", 0)
        with self.assertRaises(ValueError):
            make_slots("JP,US")

    def test_rejects_more_than_three_slots(self):
        with self.assertRaises(ValueError):
            make_slots("JP,KR,AU,JP")
        self.assertEqual(MAX_SLOTS, 3)

    def test_rejects_duplicate_and_empty_slot_lists(self):
        with self.assertRaises(ValueError):
            make_slots("JP,JP")
        with self.assertRaises(ValueError):
            make_slots("")
        with self.assertRaises(ValueError):
            make_slots(())
        with self.assertRaises(ValueError):
            make_slots(("JP", "JP"))
        with self.assertRaises(ValueError):
            make_slots(["JP", "DE"])
        with self.assertRaises(ValueError):
            make_slots(("JP", "KR", "AU", "US"))

    def test_cli_rejects_invalid_countries_without_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["--countries", "JP,US", "status"])
        self.assertEqual(rc, 2)
        self.assertIn("unsupported country", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_tuple_and_whitespace_country_lists(self):
        self.assertEqual(
            [s.country for s in make_slots(("JP", "KR", "AU"))],
            ["JP", "KR", "AU"],
        )
        self.assertEqual(
            [s.country for s in make_slots(" jp , kr ")],
            ["JP", "KR"],
        )


if __name__ == "__main__":
    unittest.main()
