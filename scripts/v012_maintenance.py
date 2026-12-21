"""A bounded distribution claim for the exact v0.12.3 native source.

The full launch contract remains separate. No official keys, custody receipts,
withdrawal or test replacement of the official address belong in this claim.
"""
import hashlib
import json
import subprocess

BASE = "b15dc1ef0cabdbcfbb4b07b7380cd0b10cac3a0e"
SCHEMA = "hegemon.smzl.maintenance-evidence.v1"
RECEIPT = "hegemon.smzl.maintenance-authorization.v1"
LOCK = "config/mainnet/0.12/ci-maintenance-v0123.json"
NATIVE = "a11ebc8a948826db36a4f52b91f45d270f9f53063a0c3b6ff5a21ca36272a081"
FUNDING = "9976d32422c470f04b19ec66bf1ccc7ece0a640314ac48fd66c349d5dbcb0ce0"
# SHA-256 of sorted (path, Git mode, blob id) outside the exact change set
# at BASE. Works in shallow release checkouts too. The independent review
# subject also binds actual SHA-256 content of *all* non-decision files.
FROZEN = "5f27558dc871b47214e14142670ee10cac44b49622f59833a38d1b06adde3032"
EDITABLE = frozenset("""
.agent/V0123_MAINTENANCE_EXECPLAN.md DESIGN.md METHODS.md
config/formal-security-blueprint.json config/mainnet/0.12/release-candidate.json
config/formal-security-claims.json config/active-goal-progress.json scripts/check_formal_core.sh
scripts/maintenance/isolated/capture.rs scripts/maintenance/isolated/replay.rs
scripts/v012_isolated.py scripts/test_v012_isolated.py scripts/qualify_v012_isolated.py
scripts/record_v012_isolated.py
docs/releases/SMZL_REVIEW.md docs/releases/V0.12.md
scripts/check_release_crypto_profile.py scripts/check_v012_ntime_inventory.py
scripts/check_v012_release.py scripts/check_v012_scope.py scripts/security-audit.sh
scripts/maintenance/public_issuance.rs scripts/maintenance/test_issuance.sh
scripts/v012_authorization.py scripts/v012_maintenance.py scripts/v012_reward.py
scripts/test_v012_reward.py scripts/test_v012_maintenance.py
.github/workflows/ntime-rolling.yml scripts/test_v012_crypto_profile.py
.github/workflows/release.yml scripts/check_ci_release_gate_policy.py
scripts/test_check_ci_release_gate_policy.py scripts/check_v012_inherited.py
scripts/test_v012_inherited.py scripts/prepare_v0115_release.py
scripts/test_prepare_v0115_release.py
scripts/test_check_release_dependency_reachability.py scripts/v012_blake3.py
scripts/maintenance/digest/Cargo.toml scripts/maintenance/digest/Cargo.lock
scripts/maintenance/digest/src/main.rs
""".split()) | {LOCK}

EXCLUSIONS = ["official_treasury_restore", "official_treasury_withdrawal"]
REWARD_CHECKS = ("treasury_batch_schedule", "treasury_maturity_and_detach",
                 "treasury_restart_and_replay", "disposable_actor_restore",
                 "disposable_actor_payment")
RUN_FIELDS = {"scope_sha256", "artifact_sha256", "identity", "actual_proof_verification",
              "state_admission_verified", "fresh_network_lifecycle_verified", "canonical_bodies",
              "proofs", "action_results", "gates", "all_owned_exit0", "all_owned_reaped", "rpc_closed", "public_rewards"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def frozen_digest(rows):
    data = sorted((path, mode, oid) for path, mode, oid in rows if path not in EDITABLE)
    return hashlib.sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()


def eligible(root, records):
    raw = subprocess.check_output(["git", "-C", str(root), "ls-files", "--stage", "-z"])
    rows = []
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        mode, oid, stage = meta.split()
        require(stage == "0" and mode in ("100644", "100755"), "invalid source entry")
        if name not in records:
            rows.append((name, mode, oid))
    require(EDITABLE <= {name for name, _, _ in rows} and frozen_digest(rows) == FROZEN,
            "outside pinned v0.12.3 maintenance scope")


def subject(full):
    require(full["registry"]["identity"]["version"] == "0.12.3"
            and full["registry"]["identity"]["funding_sha256"] == FUNDING
            and full["inventory_sha256"] == NATIVE, "maintenance release identity differs")
    gates = set(full["lifecycle"])
    require(len(gates) == 35 and {"treasury_payout", "treasury_canonical_value"} <= gates,
            "unexpected full lifecycle")
    # The historical component restored the official backup. Test the same
    # wallet feature on a disposable actor, with an explicit different name.
    obligations = set(full["composite_obligations"])
    require("exact_custody_restore" in obligations and "custody_restore" in full["composite_components"],
            "unexpected full custody policy")
    obligations.remove("exact_custody_restore")
    obligations.update(REWARD_CHECKS)
    return dict(full, lifecycle=sorted(gates - {"treasury_payout"}),
                composite_obligations=sorted(obligations),
                composite_components=["disposable_actor_restore" if v == "custody_restore" else v
                                      for v in full["composite_components"]],
                maintenance=dict(schema=SCHEMA, baseline=BASE, frozen_sha256=FROZEN,
                                 g6="public-issuance-and-disposable-actors",
                                 isolated_payments="hegemon.smzl.isolated-payments.v1",
                                 unexercised=EXCLUSIONS, custody_verified=False,
                                 batch_blocks=60, maturity_blocks=120, first_eligible_height=180,
                                 initial_batch_atoms=6_000_000_000))


def lifecycle_checks(run, selected):
    require(type(run) is dict and set(run) == RUN_FIELDS, "maintenance lifecycle fields differ")
    gates = run["gates"]
    require(type(gates) is dict and set(gates) == set(selected["lifecycle"]) and len(gates) == 34
            and all(v is True for v in gates.values()), "maintenance lifecycle incomplete")
    require(all(run[k] is True for k in ("all_owned_exit0", "all_owned_reaped", "rpc_closed")),
            "maintenance runner incomplete")
    require(len(run["canonical_bodies"]) >= 180, "maintenance lacks first mature history")
    require({v["case"] for v in run["proofs"].values()} == set(selected["proof_cases"]),
            "maintenance proof cases incomplete")


def checked_observation(gate, evidence, pin, expected):
    """Join the typed receipt to an independent, structured process capture."""
    row = evidence.read(pin)
    gate.exact(row, (*expected, "log"), expected["event"])
    require(gate.encode({k: row[k] for k in expected}) == gate.encode(expected),
            "native observation differs " + expected["event"])
    log = gate.parse(evidence.read(row["log"], ".log"))
    gate.exact(log, ("scope_sha256", "product_sha256", "event", "exit", "output"), "capture")
    require(all(log[k] == expected[k] for k in ("scope_sha256", "product_sha256", "event"))
            and type(log["exit"]) is int and log["exit"] == 0 and type(log["output"]) is dict,
            "wrong observer or failed capture")
    return log["output"]


def state_view(reward, header):
    # Project fields from chain_getHeader against the retained SCALE header.
    raw = bytes.fromhex(header)
    return dict(number=hex(int.from_bytes(raw[64:72], "little")), parentHash="0x"+raw[80:112].hex(),
                stateRoot="0x"+reward.BLAKE3(b"native-state-root-view"+raw[112:160]).hex(),
                extrinsicsRoot="0x"+raw[352:384].hex(), cumulativeWork="0x"+raw[-48:].hex())


def check_actions(gate, reward, evidence, run, scope, accepted, headers):
    results = run["action_results"]
    gate.exact(results, accepted, "action execution inventory")
    modes = ("ordinary", "approval", "final", "lock", "claim", "refund")
    node = run["artifact_sha256"]["hegemon-node"]
    attempts = set()
    for name, (joined, raw, ref) in accepted.items():
        pins = results[name]
        gate.exact(pins, ("construction", "admission", "rejection"), "action execution")
        action = dict(joined, scope_sha256=scope, name=name)
        build = checked_observation(gate, evidence, pins["construction"],
                                    dict(action, event="disposable_wallet_build",
                                         selector=modes.index(joined["case"]),
                                         product_sha256=run["artifact_sha256"]["private-spend"]))
        # Keep only the CLI verb, candidate line and relevant fields of the
        # post-inclusion attempts row. No arguments or wallet secrets.
        gate.exact(build, ("command", "stdout", "attempt", "export_sha256"), "wallet capture")
        case = joined["case"]
        command = {"approval": "treasury-approve", "final": "treasury-finalize"}.get(case, case)
        attempt = build["attempt"]
        gate.exact(attempt, ("attempt_id", "tx_id", "reference_parent_height", "mined_in",
                             "inputs_consumed", "reservation_active"), "mined attempt")
        aid = attempt["attempt_id"]
        tx = raw[:48].hex()
        require(build["command"] == command and gate.hex_digest(aid) and aid not in attempts
                and build["stdout"] == "candidate " + aid and build["export_sha256"] == joined["action_sha256"]
                and gate.encode(attempt) == gate.encode(dict(attempt_id=aid, tx_id=tx,
                    reference_parent_height=ref, inputs_consumed=True, reservation_active=True,
                    mined_in=dict(height=joined["height"], block_hash=joined["block_hash"][2:]))),
                "wallet command, export or mined attempt differs")
        attempts.add(aid)
        accepted_log = checked_observation(gate, evidence, pins["admission"],
                                           dict(action, event="native_admission", product_sha256=node,
                                                proof_verified=True, state_admitted=True))
        require(gate.encode(accepted_log) == gate.encode(dict(
            result=dict(success=True, tx_hash="0x"+tx, error=None),
            pending_sha256=joined["action_sha256"], inclusion=state_view(reward, headers[joined["height"]]))),
            "admission or pending action differs")
        rejection = checked_observation(gate, evidence, pins["rejection"],
                                        dict(action, event="invalid_proof_control", product_sha256=node,
                                             invalid_proof_rejected=True, state_unchanged=True))
        gate.exact(rejection, ("control", "result", "before", "after"), "proof control")
        control = evidence.read(rejection["control"], ".bin")
        # Same public carrier and fee. Only the proof and its enclosing action ID differ.
        reward._envelope(control)
        prefix_end = -(171281 + 9)  # fixed proof followed by the fee and absent artifact
        require(len(raw) == len(control) and raw[:48] != control[:48]
                and raw[48:prefix_end] == control[48:prefix_end] and raw[-9:] == control[-9:]
                and control[prefix_end:prefix_end + 4] == b"SMZL", "unrelated negative action")
        result = rejection["result"]
        gate.exact(result, ("success", "tx_hash", "error"), "rejection result")
        require(result["success"] is False and result["tx_hash"] is None and type(result["error"]) is str
                and result["error"].startswith("native V8 pending proof/state preflight rejected: "
                                               "V8 stablecoin proof rejected: constraint system violated: smallwood ")
                and ref > 0 and rejection["before"] == rejection["after"] == state_view(reward, headers[ref]),
                "missing proof failure or canonical state changed")


def verify_execution(gate, reward, evidence, run, scope, blocks, batches, accepted, bodies, headers):
    """Cross-check producer observations against the actual artifacts and retained wires.

    The private selector is absent from the wire. Independent reviewers must
    authenticate the disposable producer's mode and the node's execution logs.
    """
    check_actions(gate, reward, evidence, run, scope, accepted, headers)
    node = run["artifact_sha256"]["hegemon-node"]
    descriptor = run["public_rewards"]
    record = evidence.read(descriptor)
    gate.exact(record, ("scope_sha256", "funding_sha256", "unexercised", "batches",
                        "first_maturity", "detached_body", "observations"), "public rewards")
    require(record["scope_sha256"] == scope and record["funding_sha256"] == FUNDING
            and record["unexercised"] == EXCLUSIONS, "wrong maintenance rewards scope")
    heights = list(range(60, len(blocks), 60))
    require(len(blocks) >= 181 and [b["height"] for b in batches] == heights
            and len({b["commitment"] for b in batches}) == len(batches)
            and len({b["action_sha256"] for b in batches}) == len(batches)
            and gate.encode(record["batches"]) == gate.encode(batches),
            "reward evidence differs from canonical history")
    maturity = record["first_maturity"]
    gate.exact(maturity, ("commitment", "immature_tip", "eligible_parent", "inclusion_height",
                          "detached_block", "detached_commitment", "detached_excluded"), "maturity")
    require(maturity["commitment"] == batches[0]["commitment"]
            and maturity["immature_tip"] == blocks[178] and maturity["eligible_parent"] == blocks[179]
            and type(maturity["inclusion_height"]) is int and maturity["inclusion_height"] == 180
            and type(maturity["detached_block"]) is str and maturity["detached_block"].startswith("0x")
            and gate.hex_digest(maturity["detached_block"][2:]) and maturity["detached_block"] not in blocks
            and maturity["detached_excluded"] is True, "wrong maturity or detached block")
    orphan = maturity["detached_commitment"]
    require(type(orphan) is str and len(orphan) == 112 and bytes.fromhex(orphan).hex() == orphan
            and orphan != "0" * 112 and all(orphan != b["commitment"] for b in batches),
            "wrong orphan commitment")
    # Retain the losing H60 body from a fork after the shared H59. A new
    # chain with a different genesis or an unrelated allocation cannot qualify.
    losing = evidence.read(record["detached_body"])
    gate.exact(losing, ("height", "scope_sha256", "block_hash", "parent_hash", "body_hex", "body_sha256", "header_hex"),
               "detached body")
    raw = bytes.fromhex(losing["body_hex"])
    require(losing["scope_sha256"] == scope and type(losing["height"]) is int and losing["height"] == 60
            and losing["parent_hash"] == blocks[59] and losing["block_hash"] == maturity["detached_block"]
            and raw.hex() == losing["body_hex"] and gate.sha(raw) == losing["body_sha256"]
            and losing["body_sha256"] != batches[0]["body_sha256"], "wrong detached branch")
    actions = gate.body_actions(raw)
    reward.check_header(60, blocks[59], losing["block_hash"], actions, losing["header_hex"])
    detached = reward.check_body(60, actions)
    require(detached["commitment"] == orphan, "detached body does not contain the claimed reward")
    observations = record["observations"]
    gate.exact(observations, ("detach", "immature", "mature", "restart", "fresh_sync"), "reward observations")
    context = dict(scope_sha256=scope, product_sha256=node, commitment=maturity["commitment"],
                   source_block=blocks[60])
    adoption = checked_observation(gate, evidence, observations["detach"],
                        dict(context, event="detach", detached_block=losing["block_hash"],
                             detached_body_sha256=losing["body_sha256"], detached_commitment=orphan,
                             detached_excluded=True, parent_hash=blocks[59]))
    # A bounded reference run loses its H60 to the heavier H61 branch.
    branch = state_view(reward, losing["header_hex"])
    winner = state_view(reward, headers[61])
    require(adoption == dict(old_tip=losing["block_hash"], old_header=branch, new_tip=blocks[61],
                             new_header=winner, canonical_at_60=blocks[60])
            and winner["cumulativeWork"] > branch["cumulativeWork"] > state_view(reward, headers[59])["cumulativeWork"],
            "missing higher-work adoption readback")
    for kind, height in (("immature", 178), ("mature", 179)):
        capture = checked_observation(gate, evidence, observations[kind],
                            dict(context, event=kind, height=height, tip=blocks[height],
                                 canonical_member=(height == 179), detached_excluded=True))
        # Project the query results for just the two commitments from the native mature set.
        require(capture == dict(header=state_view(reward, headers[height]),
                                queried=[maturity["commitment"], orphan],
                                present=[maturity["commitment"]] if height == 179 else []),
                "unexpected mature-set readback")
    stores = set()
    for kind in ("restart", "fresh_sync"):
        capture = checked_observation(gate, evidence, observations[kind],
                            dict(context, event=kind, tip=blocks[-1], height=len(bodies),
                                 history_sha256=gate.sha(gate.encode(list(zip(blocks[1:], bodies)))),
                                 batches_sha256=gate.sha(gate.encode(batches)), detached_excluded=True,
                                 all_bodies_verified=True))
        gate.exact(capture, ("store_id_sha256", "header", "canonical", "reward_commitments"),
                   "replay capture")
        store = capture["store_id_sha256"]
        require(gate.hex_digest(store) and store not in stores
                and capture["header"] == state_view(reward, headers[-1])
                and capture["canonical"] == [list(pair) for pair in zip(blocks[1:], bodies)]
                and capture["reward_commitments"] == [b["commitment"] for b in batches],
                "missing independent replay state or history")
        stores.add(store)
