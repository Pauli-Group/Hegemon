"""Production boundaries. No generated approval, launch or network calls."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import v012_authorization as gate
import check_v012_release as rel

ROOT = rel.ROOT
PINS = json.loads((ROOT / rel.PINS).read_bytes())


class Boundary(unittest.TestCase):
    def test_subject_and_predecessor(self):
        current = gate.proposal(ROOT, PINS)
        self.assertEqual(current["identity"], PINS)
        self.assertNotIn("approval", current)
        old = json.loads((ROOT / gate.HISTORICAL).read_bytes())["release"]["identity"]
        self.assertEqual(old["network_profile"], "pre-mainnet")
        for key in ("chain_id", "genesis_hash", "manifest_digest", "relation_digest"):
            self.assertNotEqual(old[key], PINS[key])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "identity"):
                gate.proposal(ROOT, dict(PINS, **{key: old[key]}))

    def test_invalid_authority(self):
        with tempfile.TemporaryDirectory() as folder:
            for pin in (None, "", "0" * 64, "b" * 64, "x" * 64):
                with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "independent launch"):
                    gate.verify(Path(folder).resolve(), {}, None, pin)
            path = Path(folder).resolve() / gate.INDEX
            path.parent.mkdir(parents=True)
            path.write_bytes(b'{"production_authorized":true}')
            with self.assertRaisesRegex(ValueError, "digest differs"):
                gate.verify(Path(folder).resolve(), {}, None, "b" * 64)
            with self.assertRaisesRegex(ValueError, "fields differ"):
                gate.verify(Path(folder).resolve(), {}, None, gate.sha(path.read_bytes()))

    def test_no_json_ambiguity(self):
        for data in (b'{"x":1,"x":2}', b'{"value":NaN}', b'{}{}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError):
                gate.parse(data)

    def test_evidence_alias_and_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            name = gate.RECORDS + "sample.json"
            path = root / name
            path.parent.mkdir(parents=True)
            data = b'{"sample":1}'
            path.write_bytes(data)
            pin = dict(path=name, bytes=len(data), sha256=gate.sha(data))
            evidence = gate.Evidence(root, {name})
            for change in (dict(bytes=True), dict(bytes=1), dict(path="../sample.json"),
                           dict(sha256="a"*64), dict(path="outside.json")):
                with self.assertRaises(ValueError):
                    evidence.read(dict(pin, **change))
            self.assertEqual(evidence.read(pin), {"sample": 1})
            with self.assertRaises(ValueError):
                evidence.read(pin)

    def test_archive_identity_and_platforms(self):
        for host in gate.TARGETS:
            prefix = "target/x86_64-apple-darwin" if host == "x86_64-apple-darwin" else "target"
            ext = ".exe" if "windows" in host else ""
            fmt = "pe" if ext else ("mach-o" if "apple" in host else "elf")
            rows = [dict(binary=b, package="wallet" if b == "private-spend" else b,
                         native_format=fmt, path=prefix + "/release/" + b + ext,
                         size=1, sha256=gate.sha(b.encode())) for b in gate.PRODUCTS]
            record = dict(schema_version=1, target_triple=host, cargo_lock_sha256=rel.LOCK,
                          artifacts=rows)
            self.assertEqual(tuple(gate.check_products(record, host, rel.LOCK)), gate.PRODUCTS)
            for edit in (dict(native_format="other"), dict(binary="wallet"),
                         dict(sha256=rows[2]["sha256"]), dict(size=True), dict(path="other")):
                bad = copy.deepcopy(record)
                bad["artifacts"][0].update(edit)
                with self.assertRaises(ValueError):
                    gate.check_products(bad, host, rel.LOCK)
            for bad in (dict(artifacts=rows[:-1]), dict(target_triple="unsupported"),
                        dict(cargo_lock_sha256="a"*64), dict(schema_version=True)):
                with self.assertRaises(ValueError):
                    gate.check_products(dict(record, **bad), host, rel.LOCK)

    def test_historical_or_local_never_promotes(self):
        for receipt in ({}, {"production_authorized": True},
                        {"schema": "hegemon.smzl.authorization.v1", "source_authorized": True}):
            with self.assertRaises(ValueError):
                rel.checked_profile(receipt)

    def test_scope_has_no_implicit_waivers(self):
        policy = rel.load_module("check_private_spend_launch_authorization")
        self.assertEqual(len(policy.LIFECYCLE_GATES), 35)
        self.assertEqual(len(policy.EXTERNAL_GATES), 25)
        external = policy.EXTERNAL_GATES | {"reward_maturity_wait"}
        self.assertEqual(len(external), 26)
        self.assertEqual(len(policy.DEFERRED_GATES), 9)
        self.assertIn("treasury_payout", policy.LIFECYCLE_GATES)
        with self.assertRaisesRegex(ValueError, "35-gate"):
            policy.lifecycle_checks({"gates": dict.fromkeys(external, True)})
        with self.assertRaisesRegex(ValueError, "source gates"):
            gate.source_gates(None, {}, {}, policy)


if __name__ == "__main__":
    unittest.main(verbosity=2)
