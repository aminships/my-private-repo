import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import process


class ProcessTests(unittest.TestCase):
    def test_restart_grace_rejects_non_finite_and_corrupt_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "tunnel.started"
            self.assertTrue(process.restart_grace_elapsed(marker, 60))
            for value in ("nan", "inf", "-inf", "garbage", ""):
                marker.write_text(value, encoding="utf-8")
                self.assertTrue(
                    process.restart_grace_elapsed(marker, 60), value
                )
            marker.write_text(str(int(time.time())), encoding="utf-8")
            self.assertFalse(process.restart_grace_elapsed(marker, 60))
            marker.write_text(str(int(time.time()) - 120), encoding="utf-8")
            self.assertTrue(process.restart_grace_elapsed(marker, 60))

    def test_pids_for_daemon_matches_only_python_module_daemon(self):
        table = {
            10: ["python3", "-m", "vpnslots", "--countries", "JP,KR,AU", "daemon"],
            11: ["python3", "-m", "other", "vpnslots", "daemon"],
            12: ["python3", "-c", "x", "vpnslots", "daemon"],
            13: ["/usr/bin/sleep", "30", "vpnslots", "daemon"],
            14: ["python3", "-m", "vpnslots", "--countries", "JP", "status"],
            15: ["python3", "-m", "vpnslots", "daemon"],
        }
        with mock.patch.object(process, "os") as os_mock, \
             mock.patch.object(process, "_iter_pids", return_value=list(table)), \
             mock.patch.object(
                 process, "_argv", side_effect=lambda pid: table.get(pid, [])
             ):
            os_mock.getpid.return_value = 10
            found = process.pids_for_daemon()
        self.assertEqual(found, [15])


if __name__ == "__main__":
    unittest.main()
