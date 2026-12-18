import unittest
from pathlib import Path
import tempfile

from vpnslots.config import make_slots
from vpnslots.verify import (
    _probe_checks,
    _recovery_check,
    check_bans,
    check_fallback,
    check_secret_hygiene,
    check_terms,
)
from vpnslots.state import write_json

REPO_ROOT = Path(__file__).resolve().parents[1]


class VerifyUnitTests(unittest.TestCase):
    def test_bans_check_passes(self):
        self.assertEqual(check_bans().status, "PASS")

    def test_fallback_is_explicit(self):
        self.assertEqual(check_fallback(make_slots()).status, "PASS")

    def test_terms_documented(self):
        self.assertEqual(check_terms(REPO_ROOT).status, "PASS")

    def test_secret_hygiene_detects_uuid(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots(state_root=Path(tmp))
            slot = slots[0]
            slot.ensure()
            write_json(slot.status_json, {
                "state": "HEALTHY",
                "uuid": "12345678-1234-1234-1234-123456789abc",
            })
            self.assertEqual(check_secret_hygiene([slot], REPO_ROOT).status, "FAIL")

    def test_secret_hygiene_ignores_uuid_shaped_hostname_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots(state_root=Path(tmp))
            slot = slots[0]
            slot.ensure()
            (slot.state_dir / "socks.log").write_text(
                "2026/12/17 10:25:25.017378 from tcp:10.210.1.1:57746 accepted "
                "tcp:pv-dbb91af53268-a37l-5a02a2b1-237d-4f42-9bff-78bd414f4c37.freebuff.site:443 "
                "[socks-in >> freedom-out]\n"
                "2026/12/17 10:31:43.695417 from tcp:10.210.1.1:31566 accepted "
                "tcp:ws-01a27aa5-4871-7476-b685-aff2aa7a1be5.arena.site:443 "
                "[socks-in >> freedom-out]\n",
                encoding="utf-8",
            )
            self.assertEqual(check_secret_hygiene([slot], REPO_ROOT).status, "PASS")

    def test_secret_hygiene_detects_uuid_tokens_in_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots(state_root=Path(tmp))
            slot = slots[0]
            slot.ensure()
            (slot.state_dir / "socks.log").write_text(
                "accepted tcp:12345678-1234-1234-1234-123456789abc:443\n",
                encoding="utf-8",
            )
            self.assertEqual(check_secret_hygiene([slot], REPO_ROOT).status, "FAIL")

    def test_probe_checks_reject_malformed_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots("JP", state_root=Path(tmp))
            slot = slots[0]
            slot.ensure()
            slot.probe_json.write_text('["not", "an", "object"]', encoding="utf-8")
            checks = {c.name: c.status for c in _probe_checks([slot])}
            self.assertEqual(checks["Real handshake"], "SKIP")
            self.assertEqual(checks["Measured throughput"], "SKIP")

            write_json(slot.probe_json, {"results": [
                None,
                {
                    "handshake_ok": True,
                    "handshake_s": "nan",
                    "bytes": 2_000_000,
                    "throughput_mbps": 5.0,
                },
            ]})
            checks = {c.name: c.status for c in _probe_checks([slot])}
            self.assertEqual(checks["Real handshake"], "FAIL")

            write_json(slot.probe_json, {"results": [{
                "handshake_ok": True,
                "handshake_s": 1.2,
                "bytes": 2_000_000,
                "throughput_mbps": "inf",
            }]})
            checks = {c.name: c.status for c in _probe_checks([slot])}
            self.assertEqual(checks["Measured throughput"], "FAIL")

            write_json(slot.probe_json, {"results": [{
                "handshake_ok": True,
                "handshake_s": 1.2,
                "bytes": 2_000_000,
                "throughput_mbps": 5.0,
            }]})
            checks = {c.name: c.status for c in _probe_checks([slot])}
            self.assertEqual(checks["Real handshake"], "PASS")
            self.assertEqual(checks["Measured throughput"], "PASS")

    def test_recovery_check_rejects_malformed_metric(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots("JP", state_root=Path(tmp))
            slot = slots[0]
            slot.ensure()
            write_json(slot.status_json, {"recovery_seconds": "nan"})
            self.assertEqual(_recovery_check([slot]).status, "FAIL")
            write_json(slot.status_json, {"recovery_seconds": True})
            self.assertEqual(_recovery_check([slot]).status, "FAIL")
            write_json(slot.status_json, {"recovery_seconds": 60})
            self.assertEqual(_recovery_check([slot]).status, "PASS")
            write_json(slot.status_json, ["not", "an", "object"])
            self.assertEqual(_recovery_check([slot]).status, "SKIP")


if __name__ == "__main__":
    unittest.main()
