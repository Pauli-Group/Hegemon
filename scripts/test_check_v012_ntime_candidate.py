#!/usr/bin/env python3
"""Full-history v0.12 nTime controls. Run from the root of the candidate checkout.

Execute the 18 original synthetic controls without copying their assertions.
Exercise the original live-root assertion as an exact historical refusal and
check the current subject separately. The positive historical run and the
independent current inventory comparison remain separate required checks.
"""
import hashlib
from pathlib import Path
import re
import sys
import tempfile
import types
import unittest

ROOT = Path.cwd().resolve()
SCRIPTS = ROOT / "scripts"
DISPATCH = "scripts/check_private_spend_launch_authorization.py"
HISTORICAL = "7f5265e5ddc8ec947bbc93df31df276c0fae787bfdcbc7b1e5a2547958ae60ab"
CURRENT = "8e0fdb5e6701f524f4b0a4499d57af3cb5100343b3b4463d6af5dc7b0c2a091f"
SOURCE_SHA = "8f4492ab58d17f718328fb9705fa9991203ba9f0de00ce60b619f5d8a9a46658"
LEGACY_PINS = {
    "test_check_ntime_rolling_candidate.py": "9e9d3e5f2b38f4ae2470d56395042a85435044d591abeb367846c723b1cb8b45",
    "check_ntime_rolling_candidate.py": "5f2543fa9e2c61245f94f09c8e12eb195f167165eecbe16946cd78f3a7d12cb5",
    "qualify_ntime_rolling.py": "5c9940197b6a7277d04b009796c169da6d82fcd8e3a3f0ffc9991723ad62b974",
}


def checked(path, digest=None):
    if path.is_symlink() or not path.is_file() or path.resolve() != path:
        raise ValueError("missing or linked control " + str(path))
    raw = path.read_bytes()
    if digest is not None and hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("control digest differs " + str(path))
    return raw


def load(path, raw):
    module = types.ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def historical_controls():
    raw = {name: checked(SCRIPTS / name, pin) for name, pin in LEGACY_PINS.items()}
    # The original test uses importlib to load the gate and the runner. Keep
    # any pre-existing bytecode cache out of those two imports.
    with tempfile.TemporaryDirectory() as empty:
        previous = sys.pycache_prefix
        try:
            sys.pycache_prefix = empty
            name = "test_check_ntime_rolling_candidate.py"
            legacy = load(SCRIPTS / name, raw[name])
        finally:
            sys.pycache_prefix = previous
    for name, pin in LEGACY_PINS.items():
        checked(SCRIPTS / name, pin)
    return legacy


def current_scope():
    # The current scope binds the test. Follow the release contract's pin in
    # the opposite direction instead of introducing a reciprocal test digest.
    checker = checked(SCRIPTS / "check_v012_release.py")
    pins = re.findall(rb'^CONTRACT_SHA256 = "([a-f0-9]{64})"$', checker, re.M)
    if len(pins) != 1:
        raise ValueError("missing or ambiguous release contract")
    digest = pins[0].decode()
    data = checked(ROOT / "config/mainnet/0.12/release-candidate.json", digest)
    contract = old.gate.strict_json(data)
    scope_path = SCRIPTS / "check_v012_scope.py"
    scope_pin = contract["controls"]["scripts/check_v012_scope.py"]
    if not isinstance(scope_pin, str) or not re.fullmatch("[0-9a-f]{64}", scope_pin):
        raise ValueError("missing current scope control pin")
    return load(scope_path, checked(scope_path, scope_pin)), digest


old = historical_controls()


class CurrentCandidate(old.CandidatePolicyControls):
    def test_real_pending_source_has_exact_unchanged_proof_identity_and_no_authority(self):
        # The inherited name is historical. Its real descriptor is frozen.
        gate = old.gate
        self.assertEqual(gate.git(ROOT, "rev-parse", "--is-shallow-repository").strip(), b"false")
        self.assertEqual(gate.IMMUTABLE[DISPATCH], HISTORICAL)
        self.assertEqual(gate.sha(gate.git(ROOT, "show", gate.BASE + ":" + DISPATCH)), HISTORICAL)
        self.assertEqual(gate.sha(checked(ROOT / DISPATCH)), CURRENT)
        self.assertNotEqual(CURRENT, HISTORICAL)
        self.assertEqual(gate.load_config(ROOT)["status"], "frozen")
        # Run the unmodified original method, including its 41-input checks.
        # A missing base, another failure, or an unexpected success must fail.
        with self.assertRaises(gate.CandidateError) as refusal:
            super().test_real_pending_source_has_exact_unchanged_proof_identity_and_no_authority()
        self.assertEqual(str(refusal.exception), "historical source authority changed: " + DISPATCH)

    def test_live_current_identity_inventory_and_no_authority(self):
        path = Path(__file__).resolve().with_name("check_v012_ntime_source.py")
        guard = load(path, checked(path, SOURCE_SHA))
        scope, digest = current_scope()
        gate = old.gate
        config = gate.load_config(ROOT)
        current = guard.verify_source(ROOT)
        snapshot = scope.snapshot(ROOT)
        self.assertEqual(snapshot["contract_sha256"], digest)
        self.assertEqual(snapshot["source_head"], gate.git(ROOT, "rev-parse", "HEAD").decode().strip())
        self.assertEqual(snapshot["source_index_tree"], gate.git(ROOT, "rev-parse", "HEAD^{tree}").decode().strip())
        self.assertEqual(snapshot["scope"], "source-observations-only")
        self.assertEqual(snapshot["software_version"], "0.12.3")
        self.assertEqual(current["scope"], "source-preparation-only")
        self.assertEqual(current["software_version"], snapshot["software_version"])
        for key in ("proof_relation_digest", "cargo_lock_sha256", "proof_source_input_count"):
            self.assertEqual(current[key], snapshot[key])
        self.assertEqual(current["proof_source_input_count"], 41)
        self.assertEqual(current["historical_proof_source_input_count"], 41)
        self.assertEqual(current["historical_relation_digest"], gate.RELATION)
        self.assertEqual(current["archived_lock_sha256"], gate.LOCK)
        self.assertNotEqual(current["proof_relation_digest"], gate.RELATION)
        self.assertNotEqual(current["cargo_lock_sha256"], gate.LOCK)
        self.assertEqual(snapshot["historical_candidate_sha256"], gate.binding(config))
        self.assertEqual(snapshot["historical_inventory_sha256"], config["source_inventory_sha256"])
        self.assertEqual(snapshot["source_count"], len(config["source_inventory"]) + snapshot["additions"])
        self.assertEqual(snapshot["removals"], 0)
        self.assertEqual(snapshot["excluded_count"], 26)
        inherited = snapshot["inherited"]
        self.assertEqual(inherited["dispatch_before"], HISTORICAL)
        self.assertEqual(inherited["dispatch_current"], CURRENT)
        workflow = ".github/workflows/release.yml"
        self.assertEqual(inherited["workflow_before"], gate.IMMUTABLE[workflow])
        self.assertEqual(inherited["workflow_current"], gate.sha(checked(ROOT / workflow)))
        self.assertNotEqual(inherited["workflow_current"], inherited["workflow_before"])
        preparation = ".github/workflows/prepare-premainnet-release.yml"
        historical = [r["sha256"] for r in config["source_inventory"] if r["path"] == preparation]
        self.assertEqual(historical, [inherited["preparation_before"]])
        self.assertEqual(inherited["preparation_current"], gate.sha(checked(ROOT / preparation)))
        self.assertNotEqual(inherited["preparation_current"], inherited["preparation_before"])
        self.assertEqual(inherited["fixed"], 17)
        self.assertEqual(inherited["evidence_files"], 503)
        for key in (*gate.BOUNDARIES, "behavior_verified", "rules_preimage_hash_verified",
                    "release_artifacts_qualified"):
            self.assertIs(snapshot[key], False, key)
        for key in (*guard.BOUNDARIES, "behavior_verified", "rules_preimage_hash_verified",
                    "production_authorized", "publishable"):
            self.assertIs(current[key], False, key)


def main():
    if len(sys.argv) != 1:
        raise SystemExit("Run all candidate controls without selection arguments.")
    loader = unittest.TestLoader()
    original = set(loader.getTestCaseNames(old.CandidatePolicyControls))
    present = set(loader.getTestCaseNames(CurrentCandidate))
    if len(original) != 19 or present != original | {"test_live_current_identity_inventory_and_no_authority"}:
        raise SystemExit("candidate test inventory differs")
    suite = loader.loadTestsFromTestCase(CurrentCandidate)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped or result.testsRun != 20 or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit("incomplete candidate controls")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
