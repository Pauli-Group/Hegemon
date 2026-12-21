"""Fail-closed controls for local v0.12 qualification and the public CI dispatch."""
from pathlib import Path
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().with_name("check_v012_release.py")
spec = importlib.util.spec_from_file_location("release", path)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Controls(unittest.TestCase):
    def test_source_contract(self):
        data = check.contract()
        self.assertEqual(data["identity"]["proof"], "SMZL")
        self.assertEqual(data["identity"]["version"], "0.12.3")
        self.assertEqual(data["identity"]["mode"], "release")
        self.assertEqual(data["final_identity"], data["identity"])
        self.assertIsNone(data["approval"])
        self.assertFalse(data["production_authorized"])

    def test_only_the_software_label_changes_in_v0122_pins(self):
        pins = (check.ROOT / check.PINS).read_bytes()
        self.assertEqual(pins.count(b'"version": "0.12.3"'), 1)
        previous = pins.replace(b'"version": "0.12.3"', b'"version": "0.12.2"')
        self.assertEqual(check.sha(previous),
                         "08bd652e9f6411a28744510ff5946d6df9e335a1e06b456719153bf1e4252b25")
        self.assertEqual(check.digest(check.ROOT / check.MANIFEST),
                         json.loads(pins)["manifest_sha256"])

    def test_current_relation_and_fixed_proof_set(self):
        data = check.contract()
        proof = check.verify_backend_fixture(data, data["identity"])
        self.assertEqual(len(proof["cases"]), 5)
        self.assertEqual(len(proof["source_inputs"]), 41)
        for update in ({"proof_fixture": "release-evidence/v0.11-current-proof-fixture/manifest.json"},
                       {"controls": {check.FIXTURE: "0" * 64}}):
            with self.assertRaisesRegex(ValueError, "wrong backend fixture"):
                check.verify_backend_fixture(dict(data, **update), data["identity"])
        for key, value in (("LOCK", "0" * 64), ("RELATION", "0" * 128)):
            with patch.object(check, key, value), self.assertRaisesRegex(ValueError, "or lock differs"):
                check.verify_backend_fixture(data, data["identity"])
        with self.assertRaisesRegex(ValueError, "or lock differs"):
            check.verify_backend_fixture(data, dict(data["identity"], relation_digest="0" * 128))

    def test_mutated_current_proof_fails(self):
        import shutil
        verifier = check.load_module("check_v0115_current_binary_proofs")
        historical, _, _, _ = verifier.load_modules(check.ROOT)
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d).resolve() / "fixture"
            shutil.copytree((check.ROOT / check.FIXTURE).parent, directory)
            path = directory / "ordinary.proof"
            raw = bytearray(path.read_bytes())
            raw[len(raw) // 2] ^= 1
            path.write_bytes(raw)
            with self.assertRaisesRegex(historical.CheckError, "fixture bytes or hash changed"):
                historical.validate_fixture(directory / "manifest.json", check.ROOT)

    def test_changed_contract(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / check.CONTRACT
            target.parent.mkdir(parents=True)
            value = check.contract()
            with patch.object(check, "ROOT", Path(d)):
                with self.assertRaises(ValueError):
                    check.contract()
                for update in ({"production_authorized":True}, {"approval":"operator"},
                               {"final_identity":None},
                               {"final_identity":dict(value["identity"], mode="provisional")}):
                    target.write_text(json.dumps(dict(value, **update)))
                    with self.assertRaisesRegex(ValueError, "source contract"):
                        check.contract()

    def test_no_caller_authority(self):
        with patch.object(check, "source", return_value={}):
            for argv in ([], ["qualify"], ["--require-authorized","--help"],
                         ["--require-authorized","--approval","approved.json"],
                         ["--require-authorized","--require-authorized"],
                         ["--require-authorized","--artifact-manifest="],
                         ["--require-authorized","--artifact-manifest","fake.json"]):
                with self.subTest(argv=argv), self.assertRaises(ValueError):
                    check.authorize(argv)
            with self.assertRaisesRegex(ValueError, "source authorization denied.*Independent production approval absent"):
                check.authorize(["--require-authorized"])

    def test_context_cannot_promote(self):
        with patch.object(check, "source", return_value={}), \
                patch.object(check, "INDEPENDENT_APPROVAL_SHA256", "b"*64), \
                self.assertRaisesRegex(ValueError, "independent launch validation"):
            check.authorize(["--require-authorized"])

    def test_production_entry_never_exposes_local_commands(self):
        for argv in (["source"], ["qualify"], ["--help"], ["--require-authorized","qualify"]):
            command = [sys.executable, "-I", "-B",
                       str(path.with_name("check_private_spend_launch_authorization.py")), *argv]
            child = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(child.returncode, 1)
            self.assertIn(b"SMZL release check failed", child.stderr)

    def test_qualification_uses_authorized_platform_paths(self):
        package = check.load_module("package_v012_candidate")
        policy = check.load_module("v012_authorization")
        for host in policy.TARGETS:
            with self.subTest(host=host), tempfile.TemporaryDirectory() as d, patch.object(check, "ROOT", Path(d)):
                intel = host == "x86_64-apple-darwin"
                prefix = "target/x86_64-apple-darwin/release" if intel else "target/release"
                suffix = ".exe" if "windows" in host else ""
                fmt = "pe" if suffix else ("mach-o" if "apple" in host else "elf")
                directory = Path(d) / prefix
                directory.mkdir(parents=True)
                path = directory / "hegemon-release-artifacts.json"
                rows = [dict(package=p, binary=b, path=f, size=1, native_format=fmt, sha256=check.sha(b.encode()))
                        for p, b, f in package.build.products(host)]
                data = dict(schema_version=1, target_triple=host, cargo_lock_sha256=check.LOCK, artifacts=rows)
                policy.check_products(data, host, check.LOCK)
                path.write_text(json.dumps(data))
                record = dict(target_triple=host, artifact_manifest_sha256=check.digest(path))
                node = directory / ("hegemon-node" + suffix)
                self.assertEqual(check.qualification_products(package, record), (node, path, rows[0]["sha256"]))
                path.write_text(json.dumps(data) + " ")
                with self.assertRaisesRegex(ValueError, "qualification manifest"):
                    check.qualification_products(package, record)
                wrong = "target/release" if intel else "target/x86_64-apple-darwin/release"
                rows[0]["path"] = wrong + "/" + node.name
                path.write_text(json.dumps(data))
                record["artifact_manifest_sha256"] = check.digest(path)
                with self.assertRaisesRegex(ValueError, "qualification manifest"):
                    check.qualification_products(package, record)
                with self.assertRaisesRegex(ValueError, "wrong or aliased"):
                    policy.check_products(data, host, check.LOCK)

    def test_failed_package_cannot_create_receipt(self):
        with tempfile.TemporaryDirectory() as d, patch.object(check,"source",return_value={}):
            output = Path(d)/"results"
            with self.assertRaisesRegex(ValueError, "one native package"):
                check.qualify(Path(d), output)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
