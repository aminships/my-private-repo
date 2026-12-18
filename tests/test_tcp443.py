import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import cli, prober
from vpnslots.api import (
    RelayCandidate,
    is_tcp443_candidate,
    normalize_protocol,
    order_candidates,
    rank_candidates,
    rank_candidates_with_policy,
)
from vpnslots.config import make_slot, normalize_tcp443_policy
from vpnslots.engine import SlotEngine
from vpnslots.prober import ProbeResult
from vpnslots.state import read_json


def candidate(ip, *, protocol="tcp", port=443, ping=10, speed=100, score=100):
    config = "client\ndev tun\nproto tcp\nremote %s %s\n" % (ip, port)
    return RelayCandidate(
        hostname=f"vpn{ip}",
        ip=ip,
        country="JP",
        country_long="Japan",
        api_ping=ping,
        api_speed=speed,
        score=score,
        sessions=1,
        operator="op",
        config_b64="",
        config_text=config,
        protocol=protocol,
        remote_port=port,
    )


def promotable(cand, *, bytes_count=2_000_000, throughput=5.0):
    result = ProbeResult(
        candidate=cand.as_dict(),
        tcp_ok=True,
        tcp_port=cand.remote_port,
        handshake_ok=True,
        handshake_s=1.0,
        ttfb_ms=500,
        throughput_mbps=throughput,
        bytes=bytes_count,
        stage="throughput",
    )
    result.candidate["config_text"] = cand.config_text
    return result


class Tcp443PolicyConfigTests(unittest.TestCase):
    def test_default_and_validation(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VPN_SLOT_TCP443_POLICY", None)
            self.assertEqual(normalize_tcp443_policy(None), "prefer")
            self.assertEqual(
                make_slot("JP", 1, state_root=Path("/tmp/unused-policy-test")).tcp443_policy,
                "prefer",
            )
        self.assertEqual(normalize_tcp443_policy("off"), "off")
        self.assertEqual(normalize_tcp443_policy(" PREFER "), "prefer")
        self.assertEqual(normalize_tcp443_policy("require"), "require")
        with self.assertRaises(ValueError):
            normalize_tcp443_policy("always")

    def test_env_policy_is_used_and_explicit_argument_wins(self):
        with mock.patch.dict(os.environ, {"VPN_SLOT_TCP443_POLICY": "require"}):
            slot = make_slot("JP", 1, state_root=Path("/tmp/unused-policy-test"))
            self.assertEqual(slot.tcp443_policy, "require")
            explicit = make_slot(
                "JP", 1, state_root=Path("/tmp/unused-policy-test"),
                tcp443_policy="off",
            )
            self.assertEqual(explicit.tcp443_policy, "off")
        with mock.patch.dict(os.environ, {"VPN_SLOT_TCP443_POLICY": "invalid"}):
            with self.assertRaises(ValueError):
                make_slot("JP", 1, state_root=Path("/tmp/unused-policy-test"))

    def test_cli_rejects_invalid_policy_without_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main([
                "--countries", "JP", "--tcp443-policy", "nonsense", "status",
            ])
        self.assertEqual(rc, 2)
        self.assertIn("unsupported TCP/443 policy", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_cli_policy_flag_is_passed_to_slots(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch("vpnslots.cli.links.write_all_links", return_value=(Path(tmp) / "ALL-LINKS.txt", 0)), \
             mock.patch("vpnslots.cli.links.link_path", return_value=Path(tmp) / "ALL-LINKS.txt"), \
             mock.patch("vpnslots.cli.links.read_links", return_value=[]), \
             mock.patch("vpnslots.cli.gateway.status", return_value=[]), \
             mock.patch("vpnslots.cli.direct.status", return_value={}), \
             mock.patch(
                 "vpnslots.cli.enhanced.status_enhanced",
                 side_effect=lambda slots, ws, root: {
                     "policies": {s.country: s.tcp443_policy for s in slots}
                 },
             ), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            rc = cli.main([
                "--countries", "JP", "--state-root", tmp,
                "--workspace", tmp, "--tcp443-policy", "require", "status",
            ])
        self.assertEqual(rc, 0)
        self.assertIn('"JP": "require"', out.getvalue())


class Tcp443OrderingTests(unittest.TestCase):
    def test_protocol_normalization_and_classification(self):
        self.assertEqual(normalize_protocol("tcp-client"), "tcp")
        self.assertEqual(normalize_protocol("TCP4"), "tcp")
        self.assertEqual(normalize_protocol("udp"), "udp")
        self.assertEqual(normalize_protocol(""), "unknown")
        self.assertTrue(is_tcp443_candidate(candidate("1.1.1.1", protocol="tcp-client", port=443)))
        self.assertFalse(is_tcp443_candidate(candidate("1.1.1.1", protocol="udp", port=443)))
        self.assertFalse(is_tcp443_candidate(candidate("1.1.1.1", protocol="tcp", port=1194)))

    def test_policy_ordering_and_require_fallback(self):
        tcp1 = candidate("198.51.100.1", protocol="tcp", port=443)
        udp443 = candidate("198.51.100.2", protocol="udp", port=443)
        tcp1194 = candidate("198.51.100.3", protocol="tcp", port=1194)
        tcp2 = candidate("198.51.100.4", protocol="tcp-client", port=443)
        pool = [tcp1, udp443, tcp1194, tcp2]

        off, meta_off = order_candidates(pool, tcp443_policy="off")
        self.assertEqual(off, pool)
        self.assertFalse(meta_off["fallback"])

        prefer, meta_prefer = order_candidates(pool, tcp443_policy="prefer")
        self.assertEqual(prefer, [tcp1, tcp2, udp443, tcp1194])
        self.assertEqual(meta_prefer["tcp443_count"], 2)
        self.assertFalse(meta_prefer["fallback"])

        require, meta_require = order_candidates(pool, tcp443_policy="require")
        self.assertEqual(require, [tcp1, tcp2])
        self.assertEqual(meta_require["omitted_non_tcp443"], 2)
        self.assertFalse(meta_require["fallback"])

        legacy_only = [udp443, tcp1194]
        fallback, meta_fallback = order_candidates(legacy_only, tcp443_policy="require")
        self.assertEqual(fallback, legacy_only)
        self.assertTrue(meta_fallback["fallback"])

    def test_rank_candidates_preserves_legacy_sort_and_bans(self):
        slow_tcp443 = candidate("198.51.100.1", ping=50, port=443)
        fast_udp443 = candidate("198.51.100.2", protocol="udp", ping=10, port=443)
        legacy = rank_candidates([slow_tcp443, fast_udp443])
        self.assertEqual([c.ip for c in legacy], ["198.51.100.2", "198.51.100.1"])
        preferred, meta = rank_candidates_with_policy(
            [slow_tcp443, fast_udp443], tcp443_policy="prefer",
        )
        self.assertEqual([c.ip for c in preferred], ["198.51.100.1", "198.51.100.2"])
        self.assertEqual(meta["policy"], "prefer")
        filtered = rank_candidates(
            [slow_tcp443, fast_udp443],
            banned={slow_tcp443.fingerprint},
            tcp443_policy="prefer",
        )
        self.assertEqual([c.ip for c in filtered], ["198.51.100.2"])

    def test_prober_load_candidates_uses_slot_policy(self):
        mixed = [
            candidate("198.51.100.1", ping=1, protocol="udp", port=443),
            candidate("198.51.100.2", ping=20, protocol="tcp", port=443),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            prefer = make_slot("JP", 1, state_root=Path(tmp), tcp443_policy="prefer")
            require = make_slot("JP", 1, state_root=Path(tmp), tcp443_policy="require")
            with mock.patch.object(prober, "fetch_candidates", return_value=mixed):
                loaded = prober.load_candidates(prefer)
                self.assertEqual([c.ip for c in loaded], ["198.51.100.2", "198.51.100.1"])
                loaded_req = prober.load_candidates(require)
                self.assertEqual([c.ip for c in loaded_req], ["198.51.100.2"])


class Tcp443EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.slot = make_slot(
            "JP", 1, state_root=Path(self.tmp.name), workspace=Path(self.tmp.name),
            tcp443_policy="prefer",
        )
        self.slot.ensure()
        self.logs = []
        self.engine = SlotEngine(self.slot, log=self.logs.append)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fetch_and_try_results_order_prefer(self):
        non_tcp = candidate("198.51.100.1", protocol="udp", port=443, ping=1)
        tcp = candidate("198.51.100.2", protocol="tcp", port=443, ping=20)
        with mock.patch("vpnslots.engine.fetch_candidates", return_value=[non_tcp, tcp]):
            ranked = self.engine._fetch()
        self.assertEqual([c.ip for c in ranked], ["198.51.100.2", "198.51.100.1"])
        calls = []
        with mock.patch.object(
            self.engine, "start", side_effect=lambda cand, result, reason="": calls.append(cand.ip) or True,
        ):
            ok = self.engine._try_results(
                [promotable(non_tcp), promotable(tcp)], "test",
            )
        self.assertTrue(ok)
        self.assertEqual(calls, ["198.51.100.2"])

    def test_require_restricts_when_tcp443_present(self):
        slot = make_slot(
            "JP", 1, state_root=Path(self.tmp.name), workspace=Path(self.tmp.name),
            tcp443_policy="require",
        )
        engine = SlotEngine(slot, log=self.logs.append)
        non_tcp = candidate("198.51.100.1", protocol="udp", port=443)
        tcp = candidate("198.51.100.2", protocol="tcp", port=443, ping=50)
        with mock.patch("vpnslots.engine.fetch_candidates", return_value=[non_tcp, tcp]):
            ranked = engine._fetch()
        self.assertEqual([c.ip for c in ranked], ["198.51.100.2"])

    def test_require_logs_graceful_fallback_when_absent(self):
        slot = make_slot(
            "JP", 1, state_root=Path(self.tmp.name), workspace=Path(self.tmp.name),
            tcp443_policy="require",
        )
        engine = SlotEngine(slot, log=self.logs.append)
        non_tcp = candidate("198.51.100.1", protocol="udp", port=443, ping=1)
        with mock.patch.object(engine, "fetcher", return_value=[non_tcp]), \
             mock.patch.object(engine, "prober", return_value=[]) as prober_mock, \
             mock.patch.object(engine, "fail_closed") as fail_mock:
            engine._probe_and_promote("test")
        self.assertTrue(prober_mock.called)
        self.assertTrue(fail_mock.called)
        self.assertTrue(any("falling back to legacy set" in line for line in self.logs))

    def test_healthy_champion_is_not_restarted_by_policy(self):
        write_current = {
            "country": "JP",
            "ip": "198.51.100.9",
            "fingerprint": "198.51.100.9:443/JP",
            "remote_port": 1194,
            "protocol": "tcp",
            "started_at": 1,
        }
        from vpnslots.state import write_json
        write_json(self.slot.current_json, write_current)
        with mock.patch.object(self.engine, "ensure_socks", return_value=True), \
             mock.patch.object(self.engine, "current", return_value=write_current), \
             mock.patch.object(self.engine, "health", return_value=(True, "ok")), \
             mock.patch.object(self.engine, "_maybe_challenger") as challenger, \
             mock.patch.object(self.engine, "stop_openvpn") as stop_mock, \
             mock.patch.object(self.engine, "start") as start_mock:
            state = self.engine.run_cycle()
        self.assertEqual(state, "HEALTHY")
        challenger.assert_called_once()
        stop_mock.assert_not_called()
        start_mock.assert_not_called()
        status = read_json(self.slot.status_json)
        self.assertEqual(status.get("tcp443_policy"), "prefer")


if __name__ == "__main__":
    unittest.main()
