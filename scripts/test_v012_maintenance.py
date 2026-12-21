"""Finite format and scope controls only. No valid proofs, votes or production evidence."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_v012_release as release
import v012_authorization as gate
import v012_maintenance as maintenance
import v012_reward as reward
import test_v012_reward as wire

POLICY = release.load_module("check_private_spend_launch_authorization")
PINS = gate.parse((release.ROOT / release.PINS).read_bytes())


def base_subject():
    return dict(registry=gate.proposal(release.ROOT, PINS), inventory_sha256=maintenance.NATIVE,
                lifecycle=sorted(POLICY.LIFECYCLE_GATES), proof_cases=list(POLICY.CASES),
                composite_components=list(POLICY.COMPOSITE_COMPONENTS),
                composite_obligations=sorted(POLICY.COMPOSITE_OBLIGATIONS),
                external_gates=sorted(POLICY.EXTERNAL_GATES | {"reward_maturity_wait"}),
                cargo_lock_sha256=release.LOCK, producer="synthetic")


class Memory:
    """Inert records keyed by test name. The real descriptor reader has separate tests."""
    def __init__(self):
        self.values = {}

    def put(self, key, value):
        self.values[key] = value
        return key

    def read(self, key, suffix=".json"):
        return self.values[key]


class Maintenance(unittest.TestCase):
    def test_contract_separation(self):
        full = base_subject()
        selected = maintenance.subject(full)
        self.assertEqual(len(full["lifecycle"]), 35)
        self.assertEqual(set(selected["lifecycle"]), POLICY.LIFECYCLE_GATES - {"treasury_payout"})
        self.assertEqual(set(full["composite_obligations"]) - set(selected["composite_obligations"]),
                         {"exact_custody_restore"})
        self.assertNotIn("custody_restore", selected["composite_components"])
        self.assertEqual(selected["external_gates"], full["external_gates"])
        self.assertEqual(selected["proof_cases"], full["proof_cases"])
        self.assertEqual(selected["maintenance"]["unexercised"],
                         ["official_treasury_restore", "official_treasury_withdrawal"])
        for field in ("version", "funding_sha256"):
            bad = copy.deepcopy(full)
            bad["registry"]["identity"][field] = "changed"
            with self.assertRaises(ValueError):
                maintenance.subject(bad)
        with self.assertRaises(ValueError):
            maintenance.subject(dict(full, inventory_sha256="f" * 64))

    def test_scope_fails_on_unrelated_addition_removal_mode_or_changed_blob(self):
        rows = [(n, "100644", "2" * 40) for n in maintenance.EDITABLE]
        extra = ("consensus/src/treasury.rs", "100644", "a" * 40)
        def check(items):
            data = "".join(f"{mode} {oid} 0\t{name}\0" for name, mode, oid in items).encode()
            with patch.object(subprocess, "check_output", return_value=data):
                maintenance.eligible(Path("."), set())
        with patch.object(maintenance, "FROZEN", maintenance.frozen_digest(rows + [extra])):
            check(rows + [extra])
            for altered in (rows, rows[1:] + [extra], rows + [extra, ("unexpected", "100644", "c" * 40)],
                            rows + [(extra[0], "100755", extra[2])], rows + [(extra[0], extra[1], "b" * 40)]):
                with self.assertRaises(ValueError):
                    check(altered)

    def test_authenticated_schema_never_falls_back(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            ix = root / gate.INDEX
            ix.parent.mkdir(parents=True)
            for schema, subject in ((maintenance.SCHEMA, base_subject()),
                                    ("hegemon.smzl.production-evidence.v1", maintenance.subject(base_subject())),
                                    ("unsupported", base_subject())):
                ix.write_bytes(gate.encode(dict(schema=schema, subject=subject, producer="synthetic",
                                                gates={}, source={}, platforms={}, g7={})))
                def material(root, source, policy, mode):
                    return (maintenance.subject(base_subject()) if mode else base_subject()), {gate.INDEX}
                with patch.object(gate, "material", side_effect=material), self.assertRaisesRegex(
                        ValueError, "unknown distribution|stale or untracked"):
                    gate.verify(root, {}, POLICY, gate.sha(ix.read_bytes()), maintenance=maintenance, reward=reward)
                with self.assertRaisesRegex(ValueError, "digest differs"):
                    gate.verify(root, {}, POLICY, "1" * 64, maintenance=maintenance, reward=reward)

    def test_release_tag(self):
        release.check_release_tag({})
        release.check_release_tag(dict(GITHUB_REF="refs/tags/v0.12.3", GITHUB_REF_TYPE="tag"))
        for env in (dict(GITHUB_REF="refs/tags/v0.12.2"), dict(GITHUB_REF_TYPE="tag"),
                    dict(GITHUB_REF="refs/tags/v0.12.3", GITHUB_REF_NAME="v1")):
            with self.assertRaisesRegex(ValueError, "tag differs"):
                release.check_release_tag(env)

    def test_profile_is_distribution_only(self):
        receipt = dict(schema=maintenance.RECEIPT, source_authorized=True, artifact_authorized=True,
                       public_cutover_authorized=False, treasury_custody_verified=False)
        result = release.checked_profile(receipt)
        self.assertIs(result["maintenance_distribution_authority"], True)
        profile = release.load_module("check_release_crypto_profile")
        with self.assertRaisesRegex(SystemExit, "does not authorize"):
            profile.require_launch(result)
        with patch.object(profile, "private_launch_profile", return_value=result), patch.object(
                sys, "argv", ["profile", "--manifest", "unused", "--private-spend-launch"]):
            with self.assertRaisesRegex(SystemExit, "does not authorize"):
                profile.main()
        full = dict(schema="hegemon.smzl.authorization.v1", source_authorized=True, artifact_authorized=True)
        profile.require_launch(release.checked_profile(full))
        for name in ("production_authority", "private_spend_launch_authority", "public_cutover_authorized"):
            self.assertIs(result[name], False)
        for k in ("source_authorized", "artifact_authorized", "public_cutover_authorized",
                  "treasury_custody_verified"):
            with self.assertRaises(ValueError):
                release.checked_profile(dict(receipt, **{k: not receipt[k]}))


class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = e = Memory()
        cls.subject = selected = maintenance.subject(base_subject())
        host = gate.TARGETS[-1]
        products = dict(schema_version=1, target_triple=host, cargo_lock_sha256=release.LOCK,
                        artifacts=[dict(binary=n, package="wallet" if n == "private-spend" else n,
                                        path="target/release/" + n, size=1, native_format="elf",
                                        sha256=gate.sha(n.encode())) for n in gate.PRODUCTS])
        hashes = gate.check_products(products, host, release.LOCK)
        scope = gate.sha(gate.encode([selected, products]))
        status = dict(height=0, peers=0, mining=False, rpc="safe", pow_bits=0x1903130f,
                      **{k:"0x" + PINS[k] for k in ("genesis_hash", "chain_id", "manifest_digest")})
        e.put("h0", dict(status=status, closed=True, scope_sha256=scope, node_sha256=hashes["hegemon-node"],
                         pins=PINS, relation=dict(relation_digest=PINS["relation_digest"], public_words=86,
                                                  max_carrier_bytes=177632, max_proof_bytes=171848)))
        observations = set(selected["lifecycle"] + selected["composite_obligations"] + selected["external_gates"])
        observations.update(["actual_backend_verification", "address_migration", "legacy_isolation"])
        cls.record = dict(products=products, h0="h0", lifecycle="run", review=None,
                          observations={n:e.put(n, dict(case=n, scope_sha256=scope, passed=True,
                                                        exit=0, log=e.put(n+".log", b"inert"))) for n in observations})
        chain = ["0x" + PINS["genesis_hash"]]
        bodies, proofs, batches = [], {}, []
        cases = list(gate.action_cases(POLICY).items())
        action_results = {}
        def observed(label, output, **fields):
            capture = {k: fields[k] for k in ("scope_sha256", "product_sha256", "event")}
            log = gate.encode(dict(capture, exit=0, output=output))
            return e.put(label, dict(fields, log=e.put(label+".log", log)))
        def view(height):
            return maintenance.state_view(reward, e.read(str(height))["header_hex"])
        for h in range(1,181):
            actions = []
            if 121 <= h < 121 + len(cases):
                name, kind = cases[h-121]
                # Structural wire test. Inert bytes have no cryptographic validity.
                carrier = bytearray(POLICY.current_action_carrier(wire.spend(0)))
                carrier[24:72] = bytes.fromhex(PINS["relation_digest"])[:48]
                carrier[72:104] = bytes.fromhex(PINS["chain_id"])
                carrier[104:136] = bytes.fromhex(chain[-1][2:])
                carrier[136:144] = (h-1).to_bytes(8, "little")
                carrier[-1] = h
                carrier = bytes(carrier)
                action = wire.pending(carrier, [carrier[432:480], carrier[480:528]], spend=True)
                actions.append(action)
            if not h % 60:
                actions.append(wire.mint(wire.note(token=h)))
            block, header = wire.make_header(h, chain[-1], actions)
            if 121 <= h < 121 + len(cases):
                proofs[name] = dict(case=kind, proof=e.put(name+".proof", carrier[5784:]),
                                    carrier=e.put(name+".carrier", carrier), action=e.put(name+".action", action),
                                    height=h, block_hash=block, reference_parent_height=h-1,
                                    reference_parent_hash=chain[-1], wallet_local_proof_verify=True)
                fields = dict(scope_sha256=scope, name=name, case=kind, action_sha256=gate.sha(action),
                              proof_sha256=gate.sha(carrier[5784:]), carrier_sha256=gate.sha(carrier),
                              height=h, block_hash=block, reference_parent_hash=chain[-1])
                native = dict(fields, product_sha256=hashes["hegemon-node"])
                aid = gate.sha(name.encode())
                cmd = {"approval":"treasury-approve", "final":"treasury-finalize"}.get(kind, kind)
                tx = action[:48].hex()
                attempt = dict(attempt_id=aid, tx_id=tx, reference_parent_height=h-1,
                               inputs_consumed=True, reservation_active=True,
                               mined_in=dict(height=h, block_hash=block[2:]))
                built = dict(command=cmd, stdout="candidate "+aid, attempt=attempt, export_sha256=gate.sha(action))
                accepted = dict(result=dict(success=True, tx_hash="0x"+tx, error=None),
                                pending_sha256=gate.sha(action), inclusion=maintenance.state_view(reward, header))
                inert = wire.pending(carrier[:-1]+b"\x00", [carrier[432:480], carrier[480:528]], spend=True)
                rejection = dict(control=e.put(name+".control", inert), before=view(h-1), after=view(h-1),
                                 result=dict(success=False, tx_hash=None,
                                     error="native V8 pending proof/state preflight rejected: V8 stablecoin proof "
                                           "rejected: constraint system violated: smallwood piop transcript hash mismatch"))
                action_results[name] = dict(
                    construction=observed(name+".build", built, **fields, event="disposable_wallet_build",
                                          selector=list(POLICY.CASES).index(kind),
                                          product_sha256=hashes["private-spend"]),
                    admission=observed(name+".accept", accepted, **native, event="native_admission",
                                       proof_verified=True, state_admitted=True),
                    rejection=observed(name+".reject", rejection, **native, event="invalid_proof_control",
                                       invalid_proof_rejected=True, state_unchanged=True))
            body = wire.compact(len(actions)) + b"".join(wire.compact(len(a))+a for a in actions)
            row = dict(height=h, scope_sha256=scope, block_hash=block, header_hex=header, parent_hash=chain[-1],
                       body_hex=body.hex(), body_sha256=gate.sha(body))
            bodies.append(e.put(str(h),row))
            if not h % 60:
                batches.append(dict(height=h, block_hash=block, body_sha256=gate.sha(body),
                                    **reward.check_body(h, actions)))
            chain.append(block)
        orphan = wire.note(token=99)
        mint = wire.mint(orphan)
        raw = b"\x04" + wire.compact(len(mint)) + mint
        detached, header = wire.make_header(60, chain[59], [mint], nonce=2)
        losing = dict(height=60, block_hash=detached, header_hex=header, parent_hash=chain[59], scope_sha256=scope,
                      body_sha256=gate.sha(raw), body_hex=raw.hex())
        maturity = dict(commitment=batches[0]["commitment"], immature_tip=chain[178], eligible_parent=chain[179],
                        inclusion_height=180, detached_block=losing["block_hash"], detached_commitment=orphan[144:200].hex(),
                        detached_excluded=True)
        common = dict(scope_sha256=scope, product_sha256=hashes["hegemon-node"],
                      commitment=batches[0]["commitment"], source_block=chain[60], detached_excluded=True)
        adoption = dict(old_tip=detached, old_header=maintenance.state_view(reward, header),
                        new_tip=chain[61], new_header=view(61), canonical_at_60=chain[60])
        reads = dict(detach=observed("detach", adoption, **common, event="detach", detached_block=losing["block_hash"],
                                     detached_commitment=maturity["detached_commitment"],
                                     detached_body_sha256=gate.sha(raw), parent_hash=chain[59]))
        for event, h in (("immature",178),("mature",179)):
            readback = dict(header=view(h), queried=[maturity["commitment"],maturity["detached_commitment"]],
                            present=[maturity["commitment"]] if h == 179 else [])
            reads[event] = observed(event, readback, **common, event=event, height=h, tip=chain[h], canonical_member=(h==179))
        history = [[chain[i],e.read(str(i))["body_sha256"]] for i in range(1,len(chain))]
        for event in ("restart","fresh_sync"):
            replay = dict(store_id_sha256=gate.sha(event.encode()), canonical=history, header=view(180),
                          reward_commitments=[b["commitment"] for b in batches])
            reads[event] = observed(event, replay, **common, event=event, height=180, tip=chain[-1],
                                    history_sha256=gate.sha(gate.encode(history)),
                                    batches_sha256=gate.sha(gate.encode(batches)), all_bodies_verified=True)
        e.put("reward",dict(scope_sha256=scope, funding_sha256=maintenance.FUNDING, unexercised=maintenance.EXCLUSIONS,
                            batches=batches, first_maturity=maturity, detached_body=e.put("losing",losing),
                            observations=reads))
        e.put("run",dict(scope_sha256=scope, artifact_sha256=hashes, identity=PINS, actual_proof_verification=True,
                         state_admission_verified=True, fresh_network_lifecycle_verified=True,
                         gates=dict.fromkeys(selected["lifecycle"],True), all_owned_exit0=True,
                         all_owned_reaped=True, rpc_closed=True, proofs=proofs,
                         canonical_bodies=bodies, public_rewards="reward", action_results=action_results))

    def verify(self, record=None):
        return gate.lifecycle(self.e, record or self.record, self.subject, gate.TARGETS[-1], POLICY,
                              maintenance, reward)

    def test_joined_history_and_full_contract(self):
        self.assertEqual(len(self.verify()),4)
        with self.assertRaisesRegex(ValueError, "35-gate"):
            POLICY.lifecycle_checks(self.e.read("run"))

    def test_all_checks_are_mandatory(self):
        run = self.e.read("run")
        for name in self.subject["lifecycle"]:
            with self.subTest(name=name), patch.dict(run["gates"], {name:False}), self.assertRaises(ValueError):
                self.verify()
        for k, v in (("canonical_bodies",run["canonical_bodies"][:-1]), ("gates",dict(run["gates"],treasury_payout=True)),
                     ("rpc_closed",False), ("all_owned_exit0",False), ("state_admission_verified",False),
                     ("scope_sha256","0"*64), ("proofs",{}), ("official_restore",True)):
            with self.subTest(k=k), patch.dict(run,{k:v}), self.assertRaises(ValueError):
                self.verify()
        for key in ("disposable_actor_restore","approval1","final","treasury_maturity_and_detach"):
            observations = self.record["observations"].copy()
            del observations[key]
            with self.assertRaises(ValueError):
                self.verify(dict(self.record, observations=observations))

    def test_wrong_native_observations(self):
        for name,k,v in (("approval1.build","selector",0), ("final.accept","proof_verified",False),
                         ("approval2.accept","action_sha256",gate.sha(b"unrelated")),
                         ("refund.reject","state_unchanged",False), ("final.reject","case","ordinary"),
                         ("losing","parent_hash",self.e.read("61")["block_hash"]),
                         ("losing","body_hex",self.e.read("60")["body_hex"]),
                         ("detach","detached_commitment","a"*112), ("mature","canonical_member",False),
                         ("immature","tip",self.e.read("179")["block_hash"]),
                         ("fresh_sync","history_sha256","a"*64), ("restart","event","fresh_sync")):
            with self.subTest(name=name,field=k), patch.dict(self.e.read(name), {k:v}), self.assertRaises(ValueError):
                self.verify()
        with patch.dict(self.e.read("run")["action_results"], {"approval1": self.e.read("run")["action_results"]["approval2"]}), self.assertRaises(ValueError):
            self.verify()
        with patch.dict(self.e.read("reward")["first_maturity"], {"detached_commitment":"1"*112}), self.assertRaisesRegex(ValueError, "detached body"):
            self.verify()

    def test_unrelated_capture_and_unbound_headers(self):
        for label, field, replacement in (
            ("approval1.build","command","ordinary"), ("approval2.build","stdout","candidate "+"1"*64),
            ("final.accept","result",dict(success=True,tx_hash="0x"+"f"*96,error=None)),
            ("claim.reject","result",dict(success=False,tx_hash=None,error="disabled")),
            ("refund.reject","control","refund.action"), ("claim.reject","after",{}),
            ("detach","new_tip","0x"+"f"*64), ("immature","present",["unrelated"]),
            ("mature","present",[]), ("restart","header",{}), ("fresh_sync","canonical",[]),
            ("fresh_sync","store_id_sha256",gate.sha(b"restart"))):
            key = label+".log"
            capture = gate.parse(self.e.read(key))
            capture["output"][field] = replacement
            with self.subTest(label=label, field=field), patch.dict(self.e.values, {key:gate.encode(capture)}), self.assertRaises(ValueError):
                self.verify()
        for key, bad in (("60", "losing"), ("losing", "60"), ("180","179")):
            with patch.dict(self.e.read(key), {"header_hex":self.e.read(bad)["header_hex"]}), self.assertRaises(ValueError):
                self.verify()
        with patch.dict(self.e.values, {"restart.log":b"arbitrary text"}), self.assertRaises(ValueError):
            self.verify()

    def test_bad_reward_evidence_rejected(self):
        rec = self.e.read("reward")
        for key, value in (("unexercised",[]), ("scope_sha256","f"*64), ("funding_sha256","a"*64),
                           ("batches",rec["batches"][1:]), ("fresh_tip",rec["batches"][0]["block_hash"])):
            with self.subTest(key=key), patch.dict(rec,{key:value}), self.assertRaises(ValueError):
                self.verify()
        for k,v in (("inclusion_height",179),("eligible_parent",self.e.read("178")["block_hash"]),
                    ("detached_block",self.e.read("60")["block_hash"]),("detached_excluded",False),
                    ("detached_commitment",rec["batches"][1]["commitment"])):
            with self.subTest(k=k), patch.dict(rec["first_maturity"],{k:v}), self.assertRaises(ValueError):
                self.verify()
        for k,v in (("slot",False), ("commitment","0"*112), ("block_hash","0x"+"0"*64)):
            with self.subTest(k=k), patch.dict(rec["batches"][0],{k:v}), self.assertRaises(ValueError):
                self.verify()


if __name__ == "__main__":
    unittest.main(verbosity=2)
