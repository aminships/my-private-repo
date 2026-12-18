import math
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnslots.config import make_slot
from vpnslots.engine import SlotEngine, _as_float
from vpnslots.prober import ProbeResult
from vpnslots.state import read_json, write_json


def probe(candidate, handshake=True, score=100.0):
    result = ProbeResult(candidate=candidate.as_dict(), handshake_ok=handshake,
                         throughput_mbps=3.0, ttfb_ms=900, bytes=2_000_000)
    result.candidate["config_text"] = candidate.config_text
    return result


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.slot = make_slot("JP", 1, state_root=Path(self.tmp.name))
        self.slot.ensure()
        self.engine = SlotEngine(self.slot, log=lambda _: None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fail_closed_sets_state_and_removes_current(self):
        write_json(self.slot.current_json, {"country": "JP"})
        with mock.patch.object(self.engine, "stop_openvpn"), \
             mock.patch.object(self.engine, "stop_socks"), \
             mock.patch.object(self.engine.ns, "flush_default"):
            self.engine.fail_closed("socks listener missing")
        status = read_json(self.slot.status_json)
        self.assertEqual(status["state"], "FAIL_CLOSED")
        self.assertIn("socks", status["reason"])
        self.assertFalse(self.slot.current_json.exists())

    def test_cached_results_roundtrip(self):
        candidate = _candidate()
        result = probe(candidate)
        self.engine._save_results([result])
        cached = self.engine._cached_results()
        self.assertEqual(len(cached), 1)
        self.assertTrue(cached[0].handshake_ok)
        self.assertEqual(cached[0].candidate["config_text"], "client\n")

    def test_probe_cache_keeps_prior_good_relay(self):
        good = _candidate()
        self.engine._save_results([probe(good, score=120.0)])
        failed = _candidate(ip="198.51.100.22", port=443)
        self.engine._save_results([probe(failed, handshake=False)])
        cached = self.engine._cached_results()
        self.assertEqual(len(cached), 2)
        fingerprints = {item.candidate["fingerprint"] for item in cached}
        self.assertIn(good.fingerprint, fingerprints)
        self.assertIn(failed.fingerprint, fingerprints)
        self.assertEqual(cached[0].candidate["fingerprint"], good.fingerprint)

    def test_candidate_from_result_preserves_profile(self):
        candidate = _candidate()
        result = probe(candidate)
        rebuilt = self.engine._candidate_from_result(result)
        self.assertEqual(rebuilt.config_text, "client\n")
        self.assertEqual(rebuilt.fingerprint, candidate.fingerprint)

    def test_start_openvpn_creates_private_log_file(self):
        candidate = _candidate()
        with mock.patch.object(self.engine.ns, "up"), \
             mock.patch.object(self.engine.ns, "relay_route"), \
             mock.patch(
                 "vpnslots.engine.run",
                 return_value=subprocess.CompletedProcess([], 0, "", ""),
             ):
            self.engine._start_openvpn(candidate)
        self.assertEqual(
            os.stat(self.slot.openvpn_log).st_mode & 0o777, 0o600
        )
        self.assertEqual(
            os.stat(self.slot.current_ovpn).st_mode & 0o777, 0o600
        )

    def test_recovery_seconds_recorded(self):
        self.engine.failed_at = 1000.0
        with mock.patch("vpnslots.engine.time.time", return_value=1060.0):
            self.engine.set_state("HEALTHY", reason="ok")
        status = read_json(self.slot.status_json)
        self.assertEqual(status["recovery_seconds"], 60.0)

    def test_as_float_rejects_non_finite_values(self):
        for value in ("nan", "inf", "-inf", float("nan"), float("inf"),
                      None, "bad", object()):
            self.assertEqual(_as_float(value, 7.5), 7.5)
        self.assertEqual(_as_float("2.5", 0.0), 2.5)

    def test_malformed_current_and_probe_state_are_ignored(self):
        self.slot.current_json.write_text("[]", encoding="utf-8")
        self.assertEqual(self.engine.current(), {})
        self.slot.probe_json.write_text('["not", "an", "object"]', encoding="utf-8")
        self.assertEqual(self.engine._cached_results(), [])
        write_json(self.slot.probe_json, {"results": [
            None,
            {"candidate": "not-a-dict"},
            {
                "candidate": _candidate().as_dict(),
                "handshake_ok": True,
                "handshake_s": "nan",
                "throughput_mbps": "inf",
                "bytes": "bad",
                "tcp_ms": "nan",
                "tcp_ok": 1,
                "local_fault": "yes",
                "stage": "throughput",
            },
        ]})
        cached = self.engine._cached_results()
        self.assertEqual(len(cached), 1)
        self.assertTrue(math.isfinite(cached[0].score))
        self.assertEqual(cached[0].handshake_s, 0.0)
        self.assertEqual(cached[0].throughput_mbps, 0.0)
        self.assertEqual(cached[0].bytes, 0)
        self.assertEqual(cached[0].tcp_ms, 0)
        self.assertFalse(cached[0].tcp_ok)
        self.assertFalse(cached[0].local_fault)

    def test_try_results_requires_promotable_consistent_candidate(self):
        base = _candidate().as_dict()
        base["config_text"] = "client\n"

        def make(candidate, **overrides):
            values = {
                "candidate": dict(candidate),
                "handshake_ok": True,
                "handshake_s": 1.0,
                "throughput_mbps": 3.0,
                "ttfb_ms": 900,
                "bytes": 2_000_000,
                "stage": "throughput",
            }
            values.update(overrides)
            return ProbeResult(**values)

        malformed = []
        missing_config = dict(base)
        missing_config.pop("config_text")
        malformed.append(make(missing_config))
        blank_config = dict(base)
        blank_config["config_text"] = "   "
        malformed.append(make(blank_config))
        wrong_fp = dict(base)
        wrong_fp["fingerprint"] = "198.51.100.10:999/JP"
        malformed.append(make(wrong_fp))
        wrong_country = dict(base)
        wrong_country["country"] = "KR"
        wrong_country["fingerprint"] = "198.51.100.10:443/KR"
        malformed.append(make(wrong_country))
        bad_port = dict(base)
        bad_port["remote_port"] = "bad"
        malformed.append(make(bad_port))
        malformed.append(make(base, bytes=500_000))
        malformed.append(make(base, throughput_mbps=0.0))
        malformed.append(make(base, handshake_ok=False))

        with mock.patch.object(self.engine, "start", return_value=True) as start:
            self.assertFalse(self.engine._try_results(malformed, "bad cache"))
            start.assert_not_called()
            self.assertTrue(self.engine._try_results([probe(_candidate())], "valid"))
            start.assert_called_once()

    def test_failed_challenger_restores_champion(self):
        champion = _candidate(ip="198.51.100.10", port=443)
        challenger = _candidate(ip="198.51.100.20", port=443)
        self.engine._save_results([probe(challenger)])
        write_json(self.slot.current_json, {
            "country": "JP",
            "ip": champion.ip,
            "fingerprint": champion.fingerprint,
            "score": 100,
            "hostname": champion.hostname,
            "started_at": int(time.time()) - 1000,
        })
        self.slot.current_ovpn.write_text("champion config\n", encoding="utf-8")
        self.engine.champion_since = time.time() - 1000
        calls = []

        def fake_start(candidate, result, reason=""):
            calls.append((candidate.fingerprint, reason))
            if candidate.fingerprint == challenger.fingerprint:
                self.engine.set_state("FAIL_CLOSED", reason="challenger failed")
                return False
            self.engine.set_state("HEALTHY", reason="champion restored")
            return True

        with mock.patch.object(self.engine, "start", side_effect=fake_start):
            self.engine._maybe_challenger()
        self.assertEqual(calls, [
            (challenger.fingerprint, "challenger promotion"),
            (champion.fingerprint, "champion restore"),
        ])
        self.assertEqual(read_json(self.slot.status_json)["state"], "HEALTHY")

    def test_run_cycle_returns_actual_state_after_failed_challenger(self):
        champion = _candidate(ip="198.51.100.10", port=443)
        challenger = _candidate(ip="198.51.100.20", port=443)
        self.engine._save_results([probe(challenger)])
        write_json(self.slot.current_json, {
            "country": "JP",
            "ip": champion.ip,
            "fingerprint": champion.fingerprint,
            "score": 100,
            "hostname": champion.hostname,
            "started_at": int(time.time()) - 1000,
        })
        self.slot.current_ovpn.write_text("champion config\n", encoding="utf-8")
        self.engine.champion_since = time.time() - 1000
        calls = []

        def fake_start(candidate, result, reason=""):
            calls.append(candidate.fingerprint)
            self.engine.set_state("FAIL_CLOSED", reason="restore failed")
            return False

        with mock.patch.object(self.engine.ns, "up"), \
             mock.patch.object(self.engine, "ensure_socks", return_value=True), \
             mock.patch.object(self.engine, "health", return_value=(True, "ok")), \
             mock.patch.object(self.engine, "start", side_effect=fake_start):
            result = self.engine.run_cycle()
        self.assertEqual(calls, [challenger.fingerprint, champion.fingerprint])
        self.assertEqual(result, "FAIL_CLOSED")
        self.assertEqual(read_json(self.slot.status_json)["state"], "FAIL_CLOSED")

    def test_stop_openvpn_does_not_signal_recycled_pid(self):
        proc = subprocess.Popen(["sleep", "30"])
        try:
            self.slot.openvpn_pid.write_text(f"{proc.pid}\n", encoding="utf-8")
            with mock.patch.object(self.engine.ns, "flush_default"), \
                 mock.patch.object(self.engine, "_clean_tuns"):
                self.engine.stop_openvpn()
            self.assertIsNone(proc.poll())
            self.assertFalse(self.slot.openvpn_pid.exists())
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_run_cycle_tolerates_malformed_state(self):
        self.slot.current_json.write_text("[]", encoding="utf-8")
        self.slot.probe_json.write_text('{"results": "bad"}', encoding="utf-8")
        self.slot.status_json.write_text("[]", encoding="utf-8")

        def fail_fetch():
            raise RuntimeError("api down")

        self.engine.fetcher = fail_fetch
        with mock.patch.object(self.engine.ns, "up"), \
             mock.patch.object(self.engine, "ensure_socks", return_value=True), \
             mock.patch.object(self.engine, "stop_openvpn"), \
             mock.patch.object(self.engine, "stop_socks"), \
             mock.patch.object(self.engine.ns, "flush_default"):
            result = self.engine.run_cycle()
        self.assertEqual(result, "FAIL_CLOSED")
        status = read_json(self.slot.status_json)
        self.assertEqual(status["state"], "FAIL_CLOSED")
        self.assertIn("api down", status["reason"])


def _candidate(ip="198.51.100.10", port=443):
    from vpnslots.api import RelayCandidate
    return RelayCandidate(
        "vpn1", ip, "JP", "Japan", 20, 100, 1, 1,
        "op", "b64", "client\n", protocol="tcp", remote_port=port,
    )


if __name__ == "__main__":
    unittest.main()
