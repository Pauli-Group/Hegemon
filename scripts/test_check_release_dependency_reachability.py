#!/usr/bin/env python3
"""Negative release-dependency scope regressions; no builds or network."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import sys

if sys.version_info >= (3, 11):
    import tomllib
else:
    # Python 3.10 is used by the offline Linux builder. Require the same
    # TOML decoding API and never fall back on a parse failure.
    try:
        import tomli as tomllib
    except ModuleNotFoundError as exc:
        if exc.name != "tomli":
            raise
        from pip._vendor import tomli as tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_dependency_scope", ROOT / "scripts/check_release_dependency_reachability.py")
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)

# Exact retired inputs from 3060bc67abbdad4eea66283e18c708bfe8e2aac2.
# These are inert test data. Never install this policy or resolve this lock.
HISTORY = ROOT / "scripts/tests/fixtures/expired-release-scope"
DISTINCT_DIGEST_MANIFEST = "scripts/maintenance/digest/Cargo.toml"
HISTORICAL_POLICY_SHA256 = "d4a854163f99fed1d1d5b88adc15da13c3b2d71b2daa4eb3722c20a2367ee53c"
# The successor also removed the affected serde_json and url versions.
# They were never waived. These lock assertions complement the real audit.
OTHER_AFFECTED = {("serde_json", "1.0.150"), ("url", "2.5.8")}


class CurrentReleaseTests(unittest.TestCase):
    def current_policy(self):
        policy = json.loads((ROOT / "config/dependency-audit-waivers.json").read_bytes())
        self.assertEqual(policy["waivers"], [])
        self.assertNotIn(scope.BINDING_KEY, policy)
        return policy

    def test_current_release_has_neither_waivers_nor_affected_versions(self):
        def forbidden(*args, **kwargs):
            self.fail("no waiver requires a packaged graph exception")

        self.assertEqual(scope.check(ROOT, self.current_policy(), runner=forbidden), 0)
        document = tomllib.loads((ROOT / "Cargo.lock").read_bytes().decode("utf-8"))
        locked = {(p["name"], p["version"]) for p in document["package"]}
        self.assertTrue(locked)
        for advisory, name, version, _ in scope.FINDINGS:
            with self.subTest(advisory=advisory):
                self.assertNotIn((name, version), locked)
        self.assertFalse(locked & OTHER_AFFECTED, locked & OTHER_AFFECTED)

    def test_current_producer_and_historical_scope_remain_distinct(self):
        self.current_policy()
        producer = "scripts/build_release_artifacts.sh"
        contract = json.loads((ROOT / "config/mainnet/0.12/release-candidate.json").read_bytes())
        current = ROOT / producer
        self.assertFalse(current.is_symlink())
        digest = hashlib.sha256(current.read_bytes()).hexdigest()
        self.assertEqual(digest, "02fd3a7b29d6a56c5b611dfe482790c77f3a8a811eaf94d8235357d9f8511534")
        self.assertEqual(digest, contract["controls"][producer])
        commands = tuple(line.strip() for line in current.read_text().splitlines()
                         if line.strip().startswith("build_release "))
        self.assertEqual(commands, scope.BUILD_COMMANDS)
        # A new release input must be accounted for explicitly, even if its
        # historical counterpart is retained for the expired policy tests.
        historical = json.loads((HISTORY / "expired-policy.json").read_bytes())
        inputs = historical[scope.BINDING_KEY]["source_sha256"]
        self.assertEqual(scope.source_paths(ROOT), set(inputs) | {DISTINCT_DIGEST_MANIFEST})
        self.assertEqual({name for name, expected in inputs.items()
                          if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected},
                         {"Cargo.lock", "tests/Cargo.toml", producer})

    def test_maintenance_digest_uses_only_release_locked_dependencies(self):
        # This standalone workspace is outside the three packaged Cargo graphs.
        # Bind its entire resolution, including build and platform dependencies.
        manifest = ROOT / DISTINCT_DIGEST_MANIFEST
        helper = manifest.with_name("Cargo.lock").read_bytes()
        release = (ROOT / "Cargo.lock").read_bytes()
        self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(),
                         "06ac763c6cfa34c56de1302a3deebc239b700073fc4f13fd8dec51bb042042a9")
        self.assertEqual(hashlib.sha256(helper).hexdigest(),
                         "312b87bf89d9c45dfc3564e4d846040aa6329c3a3a3ff31e319b2758a74a2acb")
        self.assertEqual(hashlib.sha256(release).hexdigest(),
                         "8f4f4dc1ec04de2f32bf3728f037d2f784880a3b43a7a5027d728d0fb64aaf2d")

        def packages(raw):
            return tomllib.loads(raw.decode("utf-8"))["package"]

        def identity(package):
            return tuple(package[key] for key in ("name", "version", "source", "checksum"))

        locked = {identity(p) for p in packages(release) if "checksum" in p}
        rows = packages(helper)
        self.assertEqual([p["name"] for p in rows if "source" not in p], ["hegemon-maintenance-digest"])
        dependencies = {identity(p) for p in rows if "source" in p}
        self.assertEqual(len(dependencies), 10)
        self.assertFalse(dependencies - locked, dependencies - locked)

    def test_current_gate_rejects_all_four_historical_findings(self):
        self.current_policy()
        audit = {"vulnerabilities": {"list": []}, "warnings": {"unsound": []}}
        for advisory, name, version, kind in scope.FINDINGS:
            items = (audit["vulnerabilities"]["list"] if kind == "vulnerability"
                     else audit["warnings"][kind])
            items.append({"advisory": {"id": advisory},
                          "package": {"name": name, "version": version}})
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "audit.json"
            report.write_text(json.dumps(audit))
            proc = subprocess.run(["bash", str(ROOT / "scripts/dependency-audit-gate.sh"),
                                   "--audit-json", str(report)], cwd=ROOT,
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("4 blocking findings, 0 waived, 4 unwaived", proc.stdout)
        for advisory, name, version, kind in scope.FINDINGS:
            self.assertIn(f" - {kind} {advisory} {name} {version}", proc.stdout)


class ReleaseDependencyReachabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="release-dependency-scope-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        raw = (HISTORY / "expired-policy.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), HISTORICAL_POLICY_SHA256)
        self.policy = json.loads(raw)
        historical = {"Cargo.lock": HISTORY / "Cargo.lock.txt",
                      "tests/Cargo.toml": HISTORY / "tests-Cargo.toml.txt",
                      "scripts/build_release_artifacts.sh": HISTORY / "build_release_artifacts.sh.txt"}
        for name in self.policy[scope.BINDING_KEY]["source_sha256"]:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(historical.get(name, ROOT / name).read_bytes())
        self.paths = set(self.policy[scope.BINDING_KEY]["source_sha256"])
        self.patch = patch.object(scope, "source_paths", return_value=self.paths)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_current_producer_rejected_by_expired_source_binding(self):
        name = "scripts/build_release_artifacts.sh"
        (self.root / name).write_bytes((ROOT / name).read_bytes())
        with self.assertRaisesRegex(scope.ReachabilityError, "source binding changed: " + name):
            scope.validate_sources(self.root, self.policy[scope.BINDING_KEY])

    def test_historical_exception_is_expired_before_graph_resolution(self):
        def forbidden(*args, **kwargs):
            self.fail("expired policy reached graph resolution")

        with self.assertRaisesRegex(scope.ReachabilityError, "expired or exceeds"):
            scope.check(self.root, self.policy, runner=forbidden)

    def exercise_graph_phase(self, runner):
        # The former scope can no longer pass the real policy gate. Unit-test
        # the graph loop in isolation using only its reviewed source binding.
        # Both the initial validation and the post-resolution rehash are real.
        binding = self.policy[scope.BINDING_KEY]
        scope.validate_sources(self.root, binding)
        with patch.object(scope, "validate_policy", return_value=binding) as policy_phase:
            try:
                return scope.check(self.root, self.policy, runner=runner)
            finally:
                policy_phase.assert_called_once_with(self.root, self.policy)

    @staticmethod
    def clean_runner(command, **kwargs):
        package = command[command.index("-p") + 1]
        return subprocess.CompletedProcess(command, 0, f"{package} v0.10.0 (/selected)\nserde v1.0.228\n", "")

    def test_all_twelve_exact_graph_commands(self):
        seen = []
        def runner(command, **kwargs):
            seen.append(command)
            return self.clean_runner(command, **kwargs)
        self.assertEqual(self.exercise_graph_phase(runner), 12)
        expected = {(t, p, flags) for t in scope.TARGETS for p, flags in scope.PACKAGES}
        actual = set()
        for command in seen:
            self.assertIn("--locked", command)
            self.assertEqual(command[command.index("--edges")+1], "normal,build")
            package = command[command.index("-p")+1]
            flags = tuple(command[command.index("{p}")+1:])
            actual.add((command[command.index("--target")+1], package, flags))
        self.assertEqual(actual, expected)

    def test_each_reviewed_absent_dependency_activation_rejects(self):
        for name in scope.EXCLUDED:
            with self.subTest(package=name):
                def runner(command, **kwargs):
                    result = self.clean_runner(command, **kwargs)
                    result.stdout += f"{name} v1.1.4\n"
                    return result
                with self.assertRaisesRegex(scope.ReachabilityError, "dependency activated"):
                    self.exercise_graph_phase(runner)

    def test_graph_resolution_failure_rejects(self):
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 101, "", "missing dependency")
        with self.assertRaisesRegex(scope.ReachabilityError, "failed dependency resolution"):
            self.exercise_graph_phase(runner)

    def test_empty_and_malformed_graphs_reject(self):
        for text in ("", "not a Cargo package", "wallet v0.10.0\n"):
            with self.subTest(text=text):
                def runner(command, **kwargs):
                    return subprocess.CompletedProcess(command, 0, text, "")
                with self.assertRaisesRegex(scope.ReachabilityError, "malformed|missing selected"):
                    self.exercise_graph_phase(runner)

    def test_lock_drift_rejects(self):
        (self.root / "Cargo.lock").write_text("changed proof relation")
        with self.assertRaisesRegex(scope.ReachabilityError, "source binding changed: Cargo.lock"):
            scope.validate_sources(self.root, self.policy[scope.BINDING_KEY])

    def test_repinning_changed_lock_also_rejects(self):
        self.policy[scope.BINDING_KEY]["source_sha256"]["Cargo.lock"] = "0"*64
        with self.assertRaisesRegex(scope.ReachabilityError, "proof-bound Cargo.lock identity"):
            scope.validate_sources(self.root, self.policy[scope.BINDING_KEY])

    def test_packaging_feature_drift_rejects_even_if_hash_rebound(self):
        name = "scripts/build_release_artifacts.sh"
        path = self.root / name
        path.write_text(path.read_text().replace("--features rpc-client", "--features rpc-client,http3"))
        self.policy[scope.BINDING_KEY]["source_sha256"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(scope.ReachabilityError, "packaging package/feature commands differ"):
            scope.validate_sources(self.root, self.policy[scope.BINDING_KEY])

    def test_package_feature_matrix_drift_rejects(self):
        self.policy[scope.BINDING_KEY]["packages"][0]["feature_args"] = ["--all-features"]
        with self.assertRaisesRegex(scope.ReachabilityError, "package/features or exclusions changed"):
            scope.check(self.root, self.policy, runner=self.clean_runner)

    def test_incomplete_target_scope_rejects(self):
        self.policy[scope.BINDING_KEY]["targets"].pop()
        with self.assertRaisesRegex(scope.ReachabilityError, "four-platform scope"):
            scope.check(self.root, self.policy, runner=self.clean_runner)

    def test_source_manifest_or_guard_drift_rejects(self):
        for name in ("node/Cargo.toml", "scripts/check_release_dependency_reachability.py"):
            with self.subTest(path=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n# changed\n")
                with self.assertRaisesRegex(scope.ReachabilityError, "source binding changed"):
                    scope.validate_sources(self.root, self.policy[scope.BINDING_KEY])
                path.write_bytes(original)

    def test_removed_binding_cannot_turn_reviewed_exception_into_generic_waiver(self):
        del self.policy[scope.BINDING_KEY]
        with self.assertRaisesRegex(scope.ReachabilityError, "source-bound release scope"):
            scope.check(self.root, self.policy, runner=self.clean_runner)

    def test_omitted_or_duplicate_exact_exception_rejects(self):
        for duplicate in (False, True):
            policy = copy.deepcopy(self.policy)
            if duplicate:
                policy["waivers"].append(copy.deepcopy(policy["waivers"][0]))
            else:
                policy["waivers"].pop()
            with self.assertRaisesRegex(scope.ReachabilityError, "four reviewed exact findings"):
                scope.check(self.root, policy, runner=self.clean_runner)

    def test_expired_and_excessive_expiry_reject(self):
        for expiry in ("2026-11-01", "2026-12-15"):
            policy = copy.deepcopy(self.policy)
            policy["waivers"][0]["expires"] = expiry
            with self.assertRaisesRegex(scope.ReachabilityError, "expired or exceeds"):
                scope.check(self.root, policy, runner=self.clean_runner)

    def test_sources_rechecked_after_resolution(self):
        seen = []
        def runner(command, **kwargs):
            seen.append(command)
            if len(seen) == 12:
                (self.root / "Cargo.lock").write_text("concurrent lock edit")
            return self.clean_runner(command, **kwargs)
        with self.assertRaisesRegex(scope.ReachabilityError, "source binding changed: Cargo.lock"):
            self.exercise_graph_phase(runner)
        self.assertEqual(len(seen), 12)

    def test_existing_generic_policy_does_not_invoke_cargo(self):
        def runner(*args, **kwargs):
            self.fail("ordinary legacy policy fixture should not invoke cargo")
        self.assertEqual(scope.check(self.root, {"waivers": []}, runner=runner), 0)

    def test_audit_gate_cannot_bypass_missing_source_binding(self):
        policy = copy.deepcopy(self.policy)
        del policy[scope.BINDING_KEY]
        policy_path = self.root / "policy.json"
        audit_path = self.root / "audit.json"
        policy_path.write_text(json.dumps(policy))
        audit_path.write_text(json.dumps({"vulnerabilities": {"list": []}, "warnings": {}}))
        proc = subprocess.run(["bash", str(ROOT / "scripts/dependency-audit-gate.sh"), "--policy", str(policy_path), "--audit-json", str(audit_path)], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("source-bound release scope", proc.stderr)


if __name__ == "__main__":
    unittest.main()
