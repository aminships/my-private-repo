import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class AutostartTests(unittest.TestCase):
    def test_devcontainer_starts_stack_on_start_and_attach(self):
        config = json.loads(
            (REPO_ROOT / ".devcontainer" / "devcontainer.json").read_text()
        )
        self.assertEqual(config["postStartCommand"],
                         "bash .devcontainer/bootstrap.sh")
        self.assertEqual(config["postAttachCommand"],
                         "bash .devcontainer/bootstrap.sh")
        self.assertTrue(config["privileged"])
        self.assertEqual(config["remoteUser"], "root")

    def test_entrypoints_use_final_slot_set(self):
        bootstrap = (REPO_ROOT / ".devcontainer" / "bootstrap.sh").read_text()
        supervisor = (REPO_ROOT / ".devcontainer" / "supervisor.sh").read_text()
        self.assertIn('VPN_SLOT_COUNTRIES-JP,KR,AU', bootstrap)
        self.assertIn('VPN_SLOT_COUNTRIES-JP,KR,AU', supervisor)
        self.assertIn("daemon", supervisor)

    def test_supervisor_and_cron_guard_are_installed(self):
        bootstrap = (REPO_ROOT / ".devcontainer" / "bootstrap.sh").read_text()
        supervisor = (REPO_ROOT / ".devcontainer" / "supervisor.sh").read_text()
        guardian = (REPO_ROOT / ".devcontainer" / "guardian.sh").read_text()
        dockerfile = (REPO_ROOT / ".devcontainer" / "Dockerfile").read_text()
        self.assertIn("/etc/cron.d/srvus-vless-node", bootstrap)
        self.assertIn("VPN_SLOT_GUARDIAN_LOCK=${guardian_lock_env}", bootstrap)
        self.assertIn("guardian.sh", bootstrap)
        self.assertIn("supervisor.sh", guardian)
        self.assertIn("8>&-", guardian)
        self.assertIn("daemon", supervisor)
        self.assertIn("cron", dockerfile)
        self.assertIn("shellcheck", dockerfile)
        self.assertIn("jq", dockerfile)
        self.assertIn("nginx", dockerfile)
        self.assertIn("openssl", dockerfile)
        self.assertIn("cloudflared", dockerfile)
        self.assertIn("CLOUDFLARED_VERSION=", dockerfile)
        makefile = (REPO_ROOT / "Makefile").read_text()
        self.assertIn("'run' 'Alias for start (bootstrap.sh)'", makefile)
        self.assertIn("run: start", makefile)

    def test_legacy_residential_files_are_removed(self):
        for name in (
            "bootstrap-multi.sh",
            "vpngate-netns.sh",
            "vpngate-supervisor.sh",
            "vpngate-select.py",
        ):
            self.assertFalse((REPO_ROOT / ".devcontainer" / name).exists(), name)

    def test_all_links_is_the_only_generated_link_artifact(self):
        makefile = (REPO_ROOT / "Makefile").read_text()
        self.assertIn("ALL-LINKS.txt", makefile)
        self.assertNotIn("VLESS-LINK.txt", makefile)
        self.assertNotIn("SLOT-LINKS.txt", makefile)

    def test_bootstrap_lock_is_global_and_not_inherited_by_guardian(self):
        bootstrap = (REPO_ROOT / ".devcontainer" / "bootstrap.sh").read_text()
        self.assertIn("BOOTSTRAP_LOCK=", bootstrap)
        self.assertIn('exec 7>"$BOOTSTRAP_LOCK"', bootstrap)
        self.assertIn("flock -n 7", bootstrap)
        self.assertIn("7>&-", bootstrap)
        self.assertIn("VPN_SLOT_BOOTSTRAP_LOCK=${bootstrap_lock_env}", bootstrap)
        for line in bootstrap.splitlines():
            stripped = line.strip()
            if "service cron start" in line or stripped.startswith("/usr/sbin/cron "):
                self.assertIn("7>&-", line)
        self.assertIn('touch "$STATE_ROOT/bootstrap.log"', bootstrap)
        self.assertIn('chmod 600 "$STATE_ROOT/bootstrap.log"', bootstrap)
        self.assertIn('touch "$STATE_ROOT/supervisor.log"', bootstrap)
        self.assertIn('chmod 600 "$STATE_ROOT/supervisor.log"', bootstrap)
        self.assertIn("root umask 077; VPN_SLOT_QUIET=1", bootstrap)
        for name in ("guardian.sh", "supervisor.sh"):
            text = (REPO_ROOT / ".devcontainer" / name).read_text()
            self.assertIn('source "$SCRIPT_DIR/lib.sh"', text)
            self.assertIn("validate_country_config", text)

    def test_entrypoints_reject_invalid_country_config_before_starting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = dict(os.environ)
            env.update({
                "VPN_SLOT_COUNTRIES": "JP,US",
                "VPN_SLOT_STATE_ROOT": str(root / "state"),
                "VPN_SLOT_LOCK": str(root / "supervisor.lock"),
                "VPN_SLOT_GUARDIAN_LOCK": str(root / "guardian.lock"),
                "VPN_SLOT_BOOTSTRAP_LOCK": str(root / "bootstrap.lock"),
            })
            for countries in ("JP,US", "", "JP,KR,AU,US", "JP,JP"):
                env["VPN_SLOT_COUNTRIES"] = countries
                for name in ("bootstrap.sh", "guardian.sh", "supervisor.sh", "verify.sh"):
                    with self.subTest(countries=countries, script=name):
                        result = subprocess.run(
                            ["bash", str(REPO_ROOT / ".devcontainer" / name)],
                            env=env, capture_output=True, text=True, timeout=15,
                        )
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertIn("invalid VPN_SLOT_COUNTRIES", result.stderr)
                        self.assertNotIn("Traceback", result.stderr)
                self.assertFalse((root / "state").exists())


if __name__ == "__main__":
    unittest.main()
