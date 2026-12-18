"""Offline selector and refusal controls. Simulate tool results without executing products."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("profile_check", HERE / "check_release_crypto_profile.py")
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class Selection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.manifest = self.root / "target/release/hegemon-release-artifacts.json"
        self.manifest.parent.mkdir(parents=True)
        self.product = self.root / "protocol/versioning/src/lib.rs"
        self.checker = self.root / "scripts/check_v012_release.py"
        for name in (*profile.V012_CONTROLS, profile.NTIME_CONFIG, profile.COMBINED_CONFIG):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("control")
        self.product.write_text('pub const RELEASE_VERSION: &str = "0.12.0";')
        self.target = "x86_64-unknown-linux-gnu"
        self.rows = []
        for package, name in profile.PRIVATE_LAUNCH_ARTIFACTS:
            binary = self.manifest.parent / name
            binary.write_text(name + "\n" + profile.PROFILE_MARKER + "\n")
            self.rows.append(dict(package=package, binary=name, sha256=profile.sha256_file(binary),
                                  path=binary.relative_to(self.root).as_posix()))
        self.manifest.write_text(json.dumps(dict(target_triple=self.target, artifacts=self.rows)))
        self.steps = []
        self.exit_code = 1
        self.rejection = "Independent production approval absent"
        self.verify_code = 0
        self.refusal = profile.UNAPPROVED_PROFILE_REFUSAL
        self.after_authorizer = lambda: None

    def simulate(self, cmd, **kwargs):
        if cmd[0] != sys.executable:
            binary = Path(cmd[0]).name
            self.assertIn(binary, [item["binary"] for item in self.rows])
            self.assertEqual(cmd[1:], ["print-crypto-profile" if binary == "wallet" else "--print-crypto-profile"])
            self.steps.append(binary)
            return subprocess.CompletedProcess(cmd, 1, "", self.refusal)
        self.assertEqual(kwargs["cwd"], self.root)
        self.assertEqual(cmd[1:3], ["-I", "-B"])
        manifest = self.manifest.relative_to(self.root).as_posix()
        if Path(cmd[3]).name == "release_artifact_manifest.py":
            self.steps.append("verify")
            expected = ["verify", "--manifest", manifest]
            for item in self.rows:
                expected += ["--expect", "{package}:{binary}:{path}".format(**item)]
            self.assertEqual(cmd[4:], expected)
            return subprocess.CompletedProcess(cmd, self.verify_code, self.manifest.read_text(), "")
        self.assertEqual(cmd[3:], [str(self.root / "scripts/check_private_spend_launch_authorization.py"),
                                    "--require-authorized", "--artifact-manifest", manifest])
        self.steps.append("authorize")
        self.after_authorizer()
        return subprocess.CompletedProcess(cmd, self.exit_code, '{"production_authorized":true}', self.rejection)

    def refused(self, reason, *extra):
        with patch.object(profile, "SOURCE_ROOT", self.root), \
             patch.object(profile, "rustc_host", return_value=self.target), \
             patch.object(profile, "ntime_helper", side_effect=AssertionError("historical fallback")), \
             patch.object(profile.subprocess, "run", side_effect=self.simulate), \
             patch.object(sys, "argv", ["checker", "--root", str(self.root), "--manifest",
                                        str(self.manifest), "--require-executed", *extra]), \
             self.assertRaisesRegex(SystemExit, reason):
            profile.main()

    def test_dispatch_and_order(self):
        self.refused("Independent production approval absent", "--private-spend-launch")
        self.assertEqual(self.steps, ["verify", "hegemon-node", "wallet", "walletd",
                                      "private-spend", "authorize", "verify"])

    def test_unexpected_authorizer_success(self):
        self.exit_code, self.rejection = 0, ""
        self.refused("reviewed production receipt verifier")
        self.assertEqual(self.steps[-2:], ["authorize", "verify"])

    def test_manifest_failure_before_product(self):
        self.verify_code = 1
        self.refused("manifest verification failed")
        self.assertEqual(self.steps, ["verify"])

    def test_exact_refusal(self):
        self.refusal += " extra"
        self.refused("profile command failed")
        self.assertEqual(self.steps, ["verify", "hegemon-node"])

    def test_artifact_mutation(self):
        self.after_authorizer = lambda: (self.manifest.parent / "wallet").write_bytes(b"changed")
        self.refused("digest differs")

    def test_control_mutation(self):
        self.after_authorizer = lambda: self.checker.write_text("changed")
        self.refused("authority changed")

    def test_manifest_mutation(self):
        self.after_authorizer = lambda: self.manifest.write_text(self.manifest.read_text() + "\n")
        self.refused("authority changed")

    def test_missing_contract(self):
        (self.root / "config/mainnet/0.12/release-candidate.json").unlink()
        self.refused("missing or linked release control")
        self.assertEqual(self.steps, [])

    def test_independent_selection_inputs(self):
        directory = self.root / "config/mainnet/0.12"
        directory.rename(directory.with_name("hidden"))
        self.checker.unlink()
        self.assertTrue(profile.v012_selected(self.root))
        self.product.unlink()
        self.assertFalse(profile.v012_selected(self.root))
        self.checker.touch()
        self.assertTrue(profile.v012_selected(self.root))
        self.checker.unlink()
        directory.mkdir()
        self.assertTrue(profile.v012_selected(self.root))

    def test_review_cannot_authorize(self):
        self.refused("review-only", "--allow-unapproved-profile")
        self.assertEqual(self.steps, [])

    def test_audit_never_accepts_a_simulated_success(self):
        text = (HERE / "security-audit.sh").read_text()
        start = text.index("release_crypto_profile() {")
        function = text[start:text.index("\n}", start) + 2]
        command = function + """
PROJECT_ROOT=$1
BINARY_MANIFEST=test
ALLOW_UNAPPROVED_PROFILE=false
python3() { printf '%s\\n' "$@" >&2; return 0; }
release_crypto_profile
"""
        result = subprocess.run(["bash", "-c", command, "audit", str(self.root)],
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr.count("--private-spend-launch"), 1)
        self.assertIn("independent review", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
