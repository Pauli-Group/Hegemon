"""Source-owned SMZL decision and evidence verification. No authority from a CLI input."""
import hashlib
import json
import re
import subprocess
import sys

REGISTRY = "config/mainnet/0.12/production-registry.json"
HISTORICAL = "scripts/private_spend_launch_authorized_registry.json"
RECORDS = "release-evidence/v0.12-production/"
INDEX = RECORDS + "review.json"
CHECKER = "scripts/check_v012_release.py"
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin",
           "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")
PRODUCTS = ("hegemon-node", "wallet", "walletd", "private-spend")
PR205 = "a2386a76dadcb843c4e661327ee03c03ef357e14070c64384e6f340a9bda8952"
SOURCE_CASES = ("formal_closure", "pr205_f1_f4", "proof_and_pq", "parser_and_refinement",
                "native_identity", "ongoing_security", "ongoing_policy", "privacy",
                "dependency_audit", "runtime_delta", "historical_compatibility")
SLOT = re.compile(rb'^INDEPENDENT_APPROVAL_SHA256 = (?:None|"[0-9a-f]{64}")$', re.M)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def exact(obj, fields, label):
    require(type(obj) is dict and set(obj) == set(fields), label + " fields differ")


def parse(blob):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate decision key")
        return obj

    def reject(value):
        raise ValueError("invalid JSON number " + value)

    return json.loads(blob.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)


def hex_digest(value):
    return (type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64)


def proposal(root, pins):
    path = root / REGISTRY
    require(path.is_file() and not path.is_symlink(), "missing SMZL registry")
    data = parse(path.read_bytes())
    # The historical authorization stays independently pinned by the source contract.
    expected = dict(schema="hegemon.smzl.review-subject.v1", network_profile="mainnet",
                    predecessor_sha256=sha((root / HISTORICAL).read_bytes()), identity=pins,
                    review_path=INDEX, targets=list(TARGETS), products=list(PRODUCTS))
    require(encode(data) == encode(expected), "v0.12 registry identity or scope mismatch")
    return data


def projection(root):
    """Bind every tracked path, mode and byte outside the decision records.

    The decision includes its own content-addressed evidence closure. Only the
    one checker field holding that decision's digest is normalized here.
    """
    data = subprocess.check_output(["git", "-C", str(root), "ls-files", "--stage", "-z"])
    rows, records = {}, set()
    for entry in data.split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, _, stage = meta.split()
        name = path.decode("utf-8")
        require(mode in (b"100644", b"100755") and stage == b"0" and name not in rows,
                "non-regular or duplicate source path")
        file = root / name
        require(file.is_file() and file.resolve() == file, "linked source path")
        if name.startswith(RECORDS):
            require(mode == b"100644" and re.fullmatch(r"[a-zA-Z0-9_-]+\.(?:json|bin|log)", name[len(RECORDS):]),
                    "unexpected production evidence path")
            records.add(name)
            continue
        raw = file.read_bytes()
        if name == CHECKER:
            raw, count = SLOT.subn(b"INDEPENDENT_APPROVAL_SHA256 = None", raw)
            require(count == 1, "ambiguous trust pin")
        rows[name] = [mode.decode(), sha(raw)]
    require(CHECKER in rows and REGISTRY in rows, "incomplete checkout")
    return sha(encode(rows)), records


def material(root, source, policy, maintenance=None):
    data = proposal(root, source["pins"])
    require(sha((root / "docs/crypto/RP05_INDEPENDENT_REVIEW_RESOLUTIONS.md").read_bytes()) == PR205,
            "PR205 F1/F4 contract mismatch")
    digest, records = projection(root)
    subject = dict(registry=data, source_projection_sha256=digest,
                   contract_sha256=source["contract_sha256"],
                   cargo_lock_sha256=source["cargo_lock_sha256"],
                   inventory_sha256=source["inventory_sha256"],
                   assumptions=list(policy.ASSUMPTIONS), pr205_sha256=PR205,
                   gates=list(policy.GATES), source_cases=list(SOURCE_CASES),
                   lifecycle=sorted(policy.LIFECYCLE_GATES),
                   policy=sorted(policy.POLICY_OBLIGATIONS),
                   composite_obligations=sorted(policy.COMPOSITE_OBLIGATIONS),
                   composite_components=list(policy.COMPOSITE_COMPONENTS),
                   deferred_obligations=sorted(policy.DEFERRED_GATES),
                   external_gates=sorted(policy.EXTERNAL_GATES | {"reward_maturity_wait"}),
                   bridge_roles=sorted(policy.BRIDGE_ROLES),
                   evidence_contract_sha256=sha((root / policy.CONTRACT).read_bytes()),
                   proof_cases=list(policy.CASES), action_cases=action_cases(policy))
    if maintenance is not None:
        maintenance.eligible(root, records)
        subject = maintenance.subject(subject)
    return subject, records


class Evidence:
    """Read only data directly pinned by the source-reviewed index."""
    def __init__(self, root, records):
        self.root = root
        self.unused = records - {INDEX}
        self.seen = set()

    def read(self, pin, suffix=".json"):
        exact(pin, ("path", "sha256", "bytes"), "evidence pin")
        name = pin["path"]
        require(type(name) is str and name in self.unused and name.endswith(suffix)
                and hex_digest(pin["sha256"]) and pin["sha256"] not in self.seen
                and type(pin["bytes"]) is int and pin["bytes"] > 0, "aliased or unknown evidence")
        path = self.root / name
        require(path.is_file() and path.resolve() == path, "missing or linked evidence")
        raw = path.read_bytes()
        require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "evidence digest mismatch")
        self.unused.remove(name)
        self.seen.add(pin["sha256"])
        return parse(raw) if suffix == ".json" else raw


def product_record(manifest):
    """Manifest fields independent of the commit that includes the review."""
    return {k: manifest[k] for k in ("schema_version", "target_triple", "cargo_lock_sha256", "artifacts")}


def check_products(record, host, lock):
    exact(record, ("schema_version", "target_triple", "cargo_lock_sha256", "artifacts"), "native record")
    require(host in TARGETS and record["target_triple"] == host and record["cargo_lock_sha256"] == lock
            and type(record["schema_version"]) is int and record["schema_version"] == 1,
            "target, format version or lock differs")
    suffix = ".exe" if "windows" in host else ""
    fmt = "pe" if suffix else ("mach-o" if "apple" in host else "elf")
    directory = "target/x86_64-apple-darwin/release/" if host == TARGETS[1] else "target/release/"
    hashes = {}
    for name, item in zip(PRODUCTS, record["artifacts"], strict=True):
        exact(item, ("package", "binary", "path", "native_format", "size", "sha256"), "product")
        require(item["binary"] == name and item["package"] == ("wallet" if name == "private-spend" else name)
                and item["path"] == directory + name + suffix and item["native_format"] == fmt
                and type(item["size"]) is int and item["size"] > 0 and hex_digest(item["sha256"])
                and item["sha256"] not in hashes.values(), "wrong or aliased product " + name)
        hashes[name] = item["sha256"]
    return hashes


def check_decision(row, subject_digest, person, evidence):
    exact(row, ("reviewer", "decision", "subject_sha256", "report"), "independent decision")
    require(row["decision"] == "approved" and row["subject_sha256"] == subject_digest
            and isinstance(row["reviewer"], str) and row["reviewer"].strip()
            and row["reviewer"].strip().casefold() != person.strip().casefold(), "missing or non-independent review")
    report = evidence.read(row["report"])
    exact(report, ("reviewer", "subject_sha256", "decision", "findings", "limits", "open_blockers"),
          "independent report")
    require(all(row[k] == report[k] for k in ("reviewer", "subject_sha256", "decision"))
            and report["open_blockers"] == []
            and all(isinstance(report[k], str) and report[k].strip() for k in ("findings", "limits")),
            "review incomplete or blocked")


def observations(evidence, pins, names, scope):
    """Require one uniquely pinned result and retained raw log per observation."""
    exact(pins, names, "observations")
    for name in names:
        row = evidence.read(pins[name])
        exact(row, ("case", "scope_sha256", "passed", "exit", "log"), name)
        require(row["case"] == name and row["scope_sha256"] == scope and row["passed"] is True
                and type(row["exit"]) is int and row["exit"] == 0, "unqualified observation " + name)
        evidence.read(row["log"], ".log")


def source_gates(evidence, rows, subject, policy):
    """Retain actual endpoint readouts, CLI exits, assumptions and gate dependencies."""
    exact(rows, policy.GATES, "source gates")
    for name in policy.GATES:
        gate = evidence.read(rows[name])
        exact(gate, ("gate", "scope_sha256", "identity", "status", "qualified", "preparation_only",
                     "assumptions", "exit", "endpoint", "standard_axiom_roots", "audit",
                     "evidence", "prerequisites", "review"), "source gate")
        require(gate["gate"] == name and gate["scope_sha256"] == sha(encode(subject))
                and gate["identity"] == subject["registry"]["identity"]
                and gate["qualified"] is True and gate["preparation_only"] is False
                and gate["status"] == "QUALIFIED_CONDITIONAL" and type(gate["exit"]) is int
                and gate["exit"] == 0 and gate["assumptions"] == subject["assumptions"],
                "unqualified gate " + name)
        prior = gate["prerequisites"]
        require(isinstance(prior, dict) and all(k in policy.GATES[:policy.GATES.index(name)]
                and rows[k]["sha256"] == v for k, v in prior.items()), "gate prerequisite mismatch")
        endpoints, roots = gate["endpoint"], gate["standard_axiom_roots"]
        require(type(endpoints) is list and endpoints and len(set(endpoints)) == len(endpoints)
                and set(endpoints) <= set(roots) and all(re.fullmatch(
                    r"Hegemon(?:Crypto|Transaction)?(?:[.][A-Za-z_][A-Za-z_0-9]*)+", k)
                    for k in endpoints), "unqualified endpoints")
        policy.audit_readouts(evidence.read(gate["audit"], ".log").decode("utf-8"), roots)
        require(isinstance(gate["evidence"], list) and gate["evidence"], "gate evidence absent")
        for pin in gate["evidence"]:
            evidence.read(pin, ".log")
        core = {k: v for k, v in gate.items() if k != "review"}
        check_decision(gate["review"], sha(encode(core)), subject["producer"], evidence)


def action_cases(policy):
    # Two fee actions, two locks and two approvals each share a proof kind.
    cases = dict(policy.CURRENT_ACTION_CASES, approval1="approval", approval2="approval", final="final")
    require(len(cases) == 9 and set(cases.values()) == set(policy.CASES)
            and all({name, name + "_reorg_rollback", name + "_unchanged_resubmission"}
                    <= policy.LIFECYCLE_GATES for name in cases), "lifecycle policy differs")
    return cases


def body_actions(body):
    """Decode the canonical SCALE Vec<Vec<u8>> from the native chunk readback."""
    position = 0

    def length():
        nonlocal position
        require(position < len(body), "missing body length")
        mode = body[position] & 3
        size = (1, 2, 4, 5)[mode]
        require(position + size <= len(body) and (mode < 3 or body[position] == 3),
                "invalid body length")
        data = body[position:position + size]
        position += size
        n = int.from_bytes(data[1:], "little") if mode == 3 else int.from_bytes(data, "little") >> 2
        require(n >= (0, 64, 16384, 1 << 30)[mode], "noncanonical body length")
        return n

    count = length()
    require(count <= 10000, "action count exceeds readback bound")
    actions = []
    for _ in range(count):
        size = length()
        require(0 < size <= len(body) - position, "truncated action")
        actions.append(body[position:position + size])
        position += size
    require(position == len(body), "trailing canonical body bytes")
    return actions


def action_evidence(evidence, run, pins, scope, policy, reward=None):
    """Join all nine retained action wires to final canonical bodies and proof references."""
    cases = action_cases(policy)
    exact(run["proofs"], cases, "action proof inventory")
    blocks, seen, inclusions = ["0x" + pins["genesis_hash"]], set(), {}
    batches, accepted, bodies, headers = [], {}, [], [None]
    for height, descriptor in enumerate(run["canonical_bodies"], 1):
        # Bind the block context even when two heights have identical empty bodies.
        row = evidence.read(descriptor)
        fields = ("scope_sha256", "height", "block_hash", "parent_hash", "body_hex", "body_sha256")
        exact(row, fields + (("header_hex",) if reward is not None else ()), "canonical block")
        block = row["block_hash"]
        require(row["scope_sha256"] == scope and type(row["height"]) is int and row["height"] == height
                and re.fullmatch("0x[0-9a-f]{64}", block) and block not in seen and block != blocks[0]
                and row["parent_hash"] == blocks[-1], "canonical block linkage differs")
        body = bytes.fromhex(row["body_hex"])
        require(body.hex() == row["body_hex"] and sha(body) == row["body_sha256"], "body digest differs")
        actions = body_actions(body)
        if reward is not None:
            reward.check_header(height, blocks[-1], block, actions, row["header_hex"])
            headers.append(row["header_hex"])
            require(height == 1 or headers[-1][-96:] > headers[-2][-96:], "non-increasing cumulative work")
            bodies.append(row["body_sha256"])
            allocation = reward.check_body(height, actions)
            if allocation is not None:
                batches.append(dict(allocation, height=height, block_hash=block, body_sha256=row["body_sha256"]))
        for action in actions:
            inclusions.setdefault(sha(action), []).append(height)
        seen.add(block)
        blocks.append(block)
    for name, case in cases.items():
        item = run["proofs"][name]
        exact(item, ("case", "proof", "carrier", "action", "height", "block_hash",
                     "reference_parent_height", "reference_parent_hash", "wallet_local_proof_verify"), name)
        require(item["case"] == case and item["wallet_local_proof_verify"] is True,
                "wrong action case or missing wallet verification " + name)
        raw = evidence.read(item["proof"], ".bin")
        carrier = evidence.read(item["carrier"], ".bin")
        action = evidence.read(item["action"], ".bin")
        require(len(raw) == 171281 and raw.startswith(b"SMZL")
                and len(carrier) == 177065 and carrier[5784:] == raw
                and carrier[:24] == b"HGPSLC02" + bytes.fromhex("01000c00070001000f000800020c0100")
                and carrier[24:72] == bytes.fromhex(pins["relation_digest"])[:48]
                and carrier[72:104] == bytes.fromhex(pins["chain_id"])
                and policy.current_action_carrier(action) == carrier, "wrong SMZL proof, carrier or action")
        ref = int.from_bytes(carrier[136:144], "little")
        height = item["height"]
        require(type(height) is int and ref < height < len(blocks) and ref < 1 << 48
                and item["block_hash"] == blocks[height] and inclusions.get(sha(action)) == [height]
                and type(item["reference_parent_height"]) is int and ref == item["reference_parent_height"]
                and "0x" + carrier[104:136].hex() == item["reference_parent_hash"] == blocks[ref],
                "action inclusion or reference differs " + name)
        if reward is not None:
            joined = dict(case=case, action_sha256=sha(action), carrier_sha256=sha(carrier),
                          proof_sha256=sha(raw), height=height, block_hash=blocks[height],
                          reference_parent_hash=blocks[ref])
            accepted[name] = (joined, action, ref)
    return blocks, batches, accepted, bodies, headers



def packaged_h0(subject, platform, products, h0):
    hashes = check_products(products, platform, subject["cargo_lock_sha256"])
    scope = sha(encode([subject, products]))
    pins = subject["registry"]["identity"]
    require(h0["closed"] is True and h0["scope_sha256"] == scope
            and h0["node_sha256"] == hashes["hegemon-node"] and h0["pins"] == pins
            and h0["relation"]["relation_digest"] == pins["relation_digest"]
            and h0["relation"]["public_words"] == 86 and h0["relation"]["max_carrier_bytes"] == 177632
            and h0["relation"]["max_proof_bytes"] == 171848, "H0 source or proof profile differs")
    status = h0["status"]
    require(all(status[k] == "0x" + pins[k] for k in ("genesis_hash", "chain_id", "manifest_digest"))
            and all(type(status[k]) is int for k in ("pow_bits", "height", "peers"))
            and status["pow_bits"] == 0x1903130f and status["height"] == status["peers"] == 0
            and status["mining"] is False and status["rpc"] == "safe", "wrong H0 observation")
    return hashes, scope


def lifecycle(evidence, record, subject, platform, policy, maintenance=None, reward=None,
              isolated=None, seen=None):
    exact(record, ("products", "h0", "lifecycle", "observations", "review"), "platform review")
    hashes, scope = packaged_h0(subject, platform, record["products"], evidence.read(record["h0"]))
    pins = subject["registry"]["identity"]
    run = evidence.read(record["lifecycle"])
    if "schema" in run:
        # The outer authenticated review selects maintenance. A nested record
        # can never select it from production or recover from a failed check.
        require(maintenance is not None and isolated is not None and reward is not None
                and run["schema"] == isolated.SCHEMA and seen is not None,
                "isolated payments require the maintenance policy")
        isolated.verify(sys.modules[__name__], policy, reward, subject, scope, platform, hashes,
                        evidence, run, seen)
    else:
        packaged_payments(evidence, subject, policy, maintenance, reward, pins, hashes, scope, run)
    observations(evidence, record["observations"], set(subject["lifecycle"]) | set(subject["composite_obligations"])
                 | set(subject["external_gates"])
                 | {"actual_backend_verification", "address_migration", "legacy_isolation"}, scope)
    return hashes


def packaged_payments(evidence, subject, policy, maintenance, reward, pins, hashes, scope, run):
    require(run["scope_sha256"] == scope and run["artifact_sha256"] == hashes
            and run["identity"] == pins and run["actual_proof_verification"] is True
            and run["state_admission_verified"] is True and run["fresh_network_lifecycle_verified"] is True,
            "foreign, historical or backend-only evidence")
    require(type(run["canonical_bodies"]) is list and type(run["proofs"]) is dict,
            "missing canonical body or proof inventory")
    if maintenance is None:
        policy.lifecycle_checks(run)
        action_evidence(evidence, run, pins, scope, policy)
    else:
        require(reward is not None and reward.FUNDING_SHA256 == pins["funding_sha256"]
                and len(run["canonical_bodies"]) <= reward.MAX_HEIGHT, "wrong reward verifier or schedule")
        maintenance.lifecycle_checks(run, subject)
        blocks, batches, accepted, bodies, headers = action_evidence(evidence, run, pins, scope, policy, reward)
        maintenance.verify_execution(sys.modules[__name__], reward, evidence, run, scope,
                                     blocks, batches, accepted, bodies, headers)


def verify(root, source, policy, trust, manifest=None, manifest_sha256=None, *,
           maintenance=None, reward=None, isolated=None):
    require(hex_digest(trust), "independent launch validation requires a reviewed pin")
    path = root / INDEX
    require(path.is_file() and path.resolve() == path, "independent launch validation requires source evidence")
    blob = path.read_bytes()
    require(sha(blob) == trust, "independent launch validation digest differs")
    review = parse(blob)
    exact(review, ("schema", "subject", "producer", "gates", "source", "platforms", "g7"), "production index")
    # Choose only after authenticating the complete index. Never fall back on failure.
    if review["schema"] == "hegemon.smzl.production-evidence.v1":
        maintenance = reward = None
    else:
        require(maintenance is not None and reward is not None and review["schema"] == maintenance.SCHEMA,
                "unknown distribution policy")
    subject, records = material(root, source, policy, maintenance)
    require(INDEX in records
            and encode(review["subject"]) == encode(subject), "stale or untracked production review")
    producer = review["producer"]
    require(isinstance(producer, str) and producer.strip(), "missing producer")
    evidence = Evidence(root, records)
    subject = dict(subject, producer=producer)
    source_gates(evidence, review["gates"], subject, policy)
    observations(evidence, review["source"], subject["source_cases"], sha(encode(subject)))
    check_decision(review["g7"], sha(encode([subject, review["gates"], review["source"]])), producer, evidence)
    exact(review["platforms"], TARGETS, "native platform inventory")
    binary_hashes, isolated_seen = set(), set()
    for host, row in review["platforms"].items():
        actual = lifecycle(evidence, row, subject, host, policy, maintenance, reward, isolated, isolated_seen)
        require(binary_hashes.isdisjoint(actual.values()), "artifact reused across targets")
        binary_hashes.update(actual.values())
        digest = sha(encode([subject, review["g7"], {k:v for k,v in row.items() if k != "review"}]))
        check_decision(row["review"], digest, producer, evidence)
    require(not evidence.unused, "unreviewed data in evidence tree")
    require(projection(root) == (subject["source_projection_sha256"], records)
            and path.read_bytes() == blob, "changed review or source")
    receipt = dict(schema="hegemon.smzl.authorization.v1", review_sha256=trust,
                   source_head=source["source_head"], source_index_tree=source["source_index_tree"],
                   source_tree_sha256=source["source_tree_sha256"], identity=source["pins"],
                   source_projection_sha256=subject["source_projection_sha256"],
                   source_authorized=True, artifact_authorized=False, public_cutover_authorized=False)
    if maintenance is not None:
        receipt.update(schema=maintenance.RECEIPT, treasury_custody_verified=False)
    if manifest is not None:
        target = manifest["target_triple"]
        require(target in TARGETS and hex_digest(manifest_sha256)
                and all(receipt[k] == manifest[k] for k in ("source_head", "source_index_tree", "source_tree_sha256"))
                and encode(product_record(manifest)) == encode(review["platforms"][target]["products"]),
                "native manifest differs from independent platform review")
        receipt.update(artifact_authorized=True, artifact_manifest_sha256=manifest_sha256, target_triple=target,
                       artifact_sha256=check_products(product_record(manifest), target, source["cargo_lock_sha256"]))
    return receipt
