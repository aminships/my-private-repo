import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from vpnslots.state import (
    append_event,
    read_dict,
    read_json,
    slot_lock,
    write_json,
    write_text,
)


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_atomic_json_roundtrip_and_mode(self):
        path = self.root / "current.json"
        write_json(path, {"country": "JP", "ok": True})
        self.assertEqual(read_json(path)["country"], "JP")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertFalse((self.root / "current.json.tmp").exists())

    def test_text_mode(self):
        path = self.root / "secret"
        write_text(path, "x")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_lock_is_exclusive(self):
        path = self.root / "slot.lock"
        with slot_lock(path) as first:
            self.assertTrue(first)
            with slot_lock(path) as second:
                self.assertFalse(second)
        with slot_lock(path) as third:
            self.assertTrue(third)

    def test_corrupt_json_returns_default(self):
        path = self.root / "bad.json"
        path.write_text("{")
        self.assertEqual(read_json(path, {"x": 1}), {"x": 1})

    def test_append_event_is_private(self):
        path = self.root / "events.jsonl"
        append_event(path, {"event": "HEALTHY", "country": "JP"})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(len(path.read_text().splitlines()), 1)

    def test_read_dict_ignores_malformed_and_non_object_state(self):
        path = self.root / "state.json"
        path.write_text("{broken", encoding="utf-8")
        self.assertEqual(read_dict(path), {})
        default = {"state": "UNKNOWN"}
        self.assertEqual(read_dict(path, default), default)
        write_json(path, ["not", "an", "object"])
        self.assertEqual(read_dict(path, default), default)
        default["state"] = "mutated"
        self.assertEqual(read_dict(path, {"state": "UNKNOWN"}),
                         {"state": "UNKNOWN"})

    def test_concurrent_atomic_writes_never_collide(self):
        json_path = self.root / "shared.json"
        text_path = self.root / "shared.txt"
        errors = []

        def worker(worker_id):
            try:
                for step in range(40):
                    write_json(json_path, {
                        "worker": worker_id,
                        "step": step,
                        "values": list(range(16)),
                    })
                    write_text(text_path, f"{worker_id}-{step}\n")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [
            threading.Thread(target=worker, args=(i,)) for i in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn(payload["worker"], range(8))
        self.assertIn(payload["step"], range(40))
        self.assertEqual(os.stat(json_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(text_path).st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])
        self.assertEqual(list(self.root.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
