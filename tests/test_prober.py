import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import prober
from vpnslots.api import RelayCandidate
from vpnslots.config import make_slot
from vpnslots.prober import ProbeResult, _wait_log, probe_candidates, tcp_probe


class ProberTests(unittest.TestCase):
    def test_wait_log_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_text("... Initialization Sequence Completed ...")
            ok, _ = _wait_log(path, "Initialization Sequence Completed", "AUTH_FAILED", 1)
            self.assertTrue(ok)

    def test_wait_log_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_text("AUTH_FAILED")
            ok, _ = _wait_log(path, "Initialization Sequence Completed", "AUTH_FAILED", 1)
            self.assertFalse(ok)

    def test_tcp_failure_is_recorded(self):
        candidate = RelayCandidate(
            "x", "127.0.0.1", "JP", "Japan", 1, 1, 1, 1, "", "", "client\n",
            remote_port=9,
        )
        result = tcp_probe(candidate, timeout=0.1)
        self.assertFalse(result.tcp_ok)
        self.assertIn("tcp unreachable", result.error)

    def test_score_requires_handshake(self):
        result = ProbeResult(candidate={}, handshake_ok=False)
        self.assertEqual(result.score, -1.0)

    def test_profile_path_is_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            from vpnslots.prober import _profile_path
            candidate = RelayCandidate(
                "x", "198.51.100.10", "JP", "Japan", 1, 1, 1, 1, "", "", "client\n",
                remote_port=443,
            )
            path = _profile_path(slot, candidate)
            self.assertTrue(str(path).endswith(".ovpn"))
            self.assertNotIn("/", path.name)

    def test_probe_candidates_does_not_promote_failed_throughput(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            candidate = RelayCandidate(
                "vpn1", "198.51.100.10", "JP", "Japan", 20, 100, 1, 1,
                "op", "b64", "client\nremote 198.51.100.10 443\n",
                protocol="tcp", remote_port=443,
            )
            fake_ns = mock.MagicMock()

            def fake_tcp(cand, timeout=1.5):
                return ProbeResult(
                    candidate=candidate.as_dict(), tcp_ok=True,
                    tcp_port=443, tcp_ms=10, stage="tcp",
                )

            def fake_handshake(cand, slot_arg, ns, timeout=10):
                return ProbeResult(
                    candidate=candidate.as_dict(), tcp_ok=True,
                    handshake_ok=True, handshake_s=1.2, stage="handshake",
                )

            def fake_throughput(cand, slot_arg, ns, timeout=35):
                return ProbeResult(
                    candidate=candidate.as_dict(), tcp_ok=True,
                    handshake_ok=False, bytes=100_000,
                    error="short transfer", stage="throughput",
                )

            with mock.patch.object(prober, "probe_netns", return_value=fake_ns), \
                 mock.patch.object(prober, "tcp_probe", side_effect=fake_tcp), \
                 mock.patch.object(prober, "handshake_probe", side_effect=fake_handshake), \
                 mock.patch.object(prober, "throughput_probe", side_effect=fake_throughput):
                results = probe_candidates(slot, [candidate], log=lambda _: None)
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].handshake_ok)
            self.assertFalse(results[0].promotable)
            self.assertEqual(results[0].score, -1.0)
            self.assertEqual(results[0].error, "short transfer")

    def test_throughput_probe_failures_are_not_promotable(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            candidate = RelayCandidate(
                "vpn1", "198.51.100.10", "JP", "Japan", 20, 100, 1, 1,
                "op", "b64", "client\nremote 198.51.100.10 443\n",
                protocol="tcp", remote_port=443,
            )
            ns = mock.MagicMock()
            common = [
                mock.patch.object(prober, "_start_openvpn", return_value=1234),
                mock.patch.object(prober, "_kill_pid"),
                mock.patch.object(prober, "_clean_tuns"),
            ]
            with common[0], common[1], common[2], \
                 mock.patch.object(prober, "_wait_log", return_value=(False, "")):
                failed = prober.throughput_probe(candidate, slot, ns)
            self.assertFalse(failed.handshake_ok)
            self.assertFalse(failed.promotable)
            self.assertIn("did not establish", failed.error)

            short = subprocess.CompletedProcess(
                [], 0, "0.10 1.0 100000 200\n", ""
            )
            with common[0], common[1], common[2], \
                 mock.patch.object(prober, "_wait_log", return_value=(True, "")), \
                 mock.patch.object(prober, "wait_for", return_value=True), \
                 mock.patch.object(prober, "run", return_value=short):
                failed_short = prober.throughput_probe(candidate, slot, ns)
            self.assertFalse(failed_short.handshake_ok)
            self.assertFalse(failed_short.promotable)
            self.assertIn("short transfer", failed_short.error)

            success = subprocess.CompletedProcess(
                [], 0, "0.12 1.5 2000000 200\n", ""
            )
            with common[0], common[1], common[2], \
                 mock.patch.object(prober, "_wait_log", return_value=(True, "")), \
                 mock.patch.object(prober, "wait_for", return_value=True), \
                 mock.patch.object(prober, "run", return_value=success):
                passed = prober.throughput_probe(candidate, slot, ns)
            self.assertTrue(passed.handshake_ok)
            self.assertTrue(passed.promotable)
            self.assertEqual(passed.bytes, 2_000_000)
            self.assertGreater(passed.throughput_mbps, 0)

    def test_promotable_requires_timed_transfer(self):
        self.assertFalse(ProbeResult(
            candidate={}, handshake_ok=True, bytes=0, throughput_mbps=5.0,
        ).promotable)
        self.assertFalse(ProbeResult(
            candidate={}, handshake_ok=True, bytes=2_000_000,
            throughput_mbps=float("nan"),
        ).promotable)
        self.assertFalse(ProbeResult(
            candidate={}, handshake_ok=True, bytes=2_000_000,
            throughput_mbps=float("inf"),
        ).promotable)
        self.assertTrue(ProbeResult(
            candidate={}, handshake_ok=True, bytes=2_000_000,
            throughput_mbps=5.0,
        ).promotable)

    def test_score_stays_finite_for_extreme_metrics(self):
        self.assertEqual(ProbeResult(
            candidate={}, handshake_ok=True, throughput_mbps=1e308,
            bytes=2_000_000,
        ).score, -1.0)
        self.assertEqual(ProbeResult(
            candidate={}, handshake_ok=True, throughput_mbps=float("inf"),
            bytes=2_000_000,
        ).score, -1.0)
        self.assertEqual(ProbeResult(
            candidate={}, handshake_ok=True, throughput_mbps=5.0,
            handshake_s=float("nan"), ttfb_ms=100,
        ).score, -1.0)

    def test_throughput_probe_rejects_non_finite_metrics(self):
        candidate = RelayCandidate(
            "vpn1", "198.51.100.10", "JP", "Japan", 20, 100, 1, 1,
            "op", "b64", "client\nremote 198.51.100.10 443\n",
            protocol="tcp", remote_port=443,
        )
        outputs = [
            "nan 1.0 2000000 200\n",
            "inf 1.0 2000000 200\n",
            "0.10 nan 2000000 200\n",
            "0.10 inf 2000000 200\n",
            "0.10 1e309 2000000 200\n",
            "0.10 1.0 nan 200\n",
            "0.10 1.0 inf 200\n",
            "0.10 1.0 1e309 200\n",
            "-0.10 1.0 2000000 200\n",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            ns = mock.MagicMock()
            for output in outputs:
                with self.subTest(output=output):
                    completed = subprocess.CompletedProcess([], 0, output, "")
                    with mock.patch.object(
                        prober, "_start_openvpn", return_value=1234
                    ), mock.patch.object(prober, "_kill_pid"), \
                         mock.patch.object(prober, "_clean_tuns"), \
                         mock.patch.object(
                             prober, "_wait_log", return_value=(True, "")
                         ), mock.patch.object(
                             prober, "wait_for", return_value=True
                         ), mock.patch.object(
                             prober, "run", return_value=completed
                         ):
                        result = prober.throughput_probe(candidate, slot, ns)
                    self.assertFalse(result.handshake_ok)
                    self.assertFalse(result.promotable)
                    self.assertFalse(result.score > 0)
                    self.assertTrue(result.error)

    def test_start_openvpn_removes_stale_pidfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            profile = Path(tmp) / "candidate.ovpn"
            profile.write_text(
                "client\nremote 198.51.100.10 443\n", encoding="utf-8"
            )
            log = Path(tmp) / "candidate.log"
            pidfile = Path(tmp) / "candidate.pid"
            pidfile.write_text("999999\n", encoding="utf-8")
            ns = mock.MagicMock()

            def fake_run(argv, timeout=30):
                if argv[:2] == ["ip", "netns"] and "exec" in argv:
                    pass
                self.assertFalse(pidfile.exists())
                pidfile.write_text("5555\n", encoding="utf-8")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(prober, "_clean_tuns"), \
                 mock.patch.object(prober, "run", side_effect=fake_run):
                pid = prober._start_openvpn(
                    slot, ns, profile, log, pidfile, redirect=True
                )
            self.assertEqual(pid, 5555)
            self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)

    def test_kill_pid_ignores_unrelated_process(self):
        victim = subprocess.Popen(["sleep", "30"])
        try:
            prober._kill_pid(victim.pid)
            self.assertIsNone(victim.poll())
        finally:
            victim.terminate()
            victim.wait()


if __name__ == "__main__":
    unittest.main()
