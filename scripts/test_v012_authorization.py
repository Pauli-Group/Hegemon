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

    def test_full_action_coverage(self):
        policy = rel.load_module("check_private_spend_launch_authorization")
        cases = gate.action_cases(policy)
        self.assertEqual(cases, dict(fee_fund_1="ordinary", fee_fund_2="ordinary", claim_lock="lock",
                                     claim="claim", refund_lock="lock", refund="refund",
                                     approval1="approval", approval2="approval", final="final"))
        for dropped in cases:
            subset = {name: {} for name in cases if name != dropped}
            with self.subTest(dropped=dropped), self.assertRaisesRegex(ValueError, "proof inventory"):
                gate.action_evidence(None, {"proofs": subset}, PINS, "", policy)
        # One per type satisfies the old set check but loses three distinct submissions.
        by_case = {kind: {"case": kind} for kind in cases.values()}
        self.assertEqual(len(by_case), 6)
        with self.assertRaisesRegex(ValueError, "proof inventory"):
            gate.action_evidence(None, {"proofs": by_case}, PINS, "", policy)

    def test_body_framing(self):
        self.assertEqual(gate.body_actions(b"\x00"), [])
        self.assertEqual(gate.body_actions(b"\x08\x04x\x08yz"), [b"x", b"yz"])
        for bad in (b"", b"\x01\x00", b"\x04\x00", b"\x04\x08x", b"\x00x", b"\x04\x07"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                gate.body_actions(bad)

    def test_wire_joins_only(self):
        # Synthetic framing only. These are not cryptographic proofs or a qualified run.
        policy = rel.load_module("check_private_spend_launch_authorization")
        scope = gate.sha(b"unit")
        genesis = "0x" + PINS["genesis_hash"]

        def compact(n):
            return ((n << 2) | 2).to_bytes(4, "little")

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / gate.RECORDS).mkdir(parents=True)
            records = set()

            def pin(name, raw):
                name = gate.RECORDS + name
                records.add(name)
                (root / name).write_bytes(raw)
                return dict(path=name, bytes=len(raw), sha256=gate.sha(raw))

            proofs, bodies, parent = {}, [], genesis
            for height, (name, kind) in enumerate(gate.action_cases(policy).items(), 1):
                block = "0x" + gate.sha(name.encode())
                proof = b"SMZL" + bytes([height]) + bytes(171276)
                carrier = (b"HGPSLC02" + bytes.fromhex("01000c00070001000f000800020c0100")
                           + bytes.fromhex(PINS["relation_digest"])[:48] + bytes.fromhex(PINS["chain_id"])
                           + bytes.fromhex(parent[2:]) + (height - 1).to_bytes(8, "little")
                           + bytes(5640) + proof)
                wire = (bytes(52) + b"\x01\x00\x0f\x00" + bytes(52) + compact(len(carrier))
                        + carrier + bytes(9))
                body = b"\x04" + compact(len(wire)) + wire
                bodies.append(pin(name + ".json", gate.encode(dict(
                    scope_sha256=scope, height=height, block_hash=block, parent_hash=parent,
                    body_hex=body.hex(), body_sha256=gate.sha(body)))))
                proofs[name] = dict(case=kind, proof=pin(name + "-p.bin", proof),
                                    carrier=pin(name + "-c.bin", carrier), action=pin(name + "-a.bin", wire),
                                    height=height, block_hash=block, reference_parent_height=height - 1,
                                    reference_parent_hash=parent, wallet_local_proof_verify=True)
                parent = block

            def check(rows, chain=bodies):
                e = gate.Evidence(root, records)
                gate.action_evidence(e, dict(canonical_bodies=chain, proofs=rows), PINS, scope, policy)
                self.assertFalse(e.unused)

            check(proofs)
            for field, value in (("case", "final"), ("wallet_local_proof_verify", False),
                                 ("height", 2), ("reference_parent_height", True),
                                 ("reference_parent_hash", genesis), ("block_hash", genesis),
                                 ("carrier", proofs["final"]["carrier"]), ("action", proofs["final"]["action"])):
                change = dict(proofs, approval1=dict(proofs["approval1"], **{field: value}))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    check(change)
            with self.assertRaisesRegex(ValueError, "block linkage"):
                check(proofs, bodies[1:])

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
