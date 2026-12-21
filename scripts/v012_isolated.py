"""Static evidence reader for the maintenance-only isolated payment run.

The native capture and independent replay run on the target before review.
This reader never runs a program from the evidence. A reviewer authenticates
the builders, platform provenance, process isolation and private wallet roles.
"""
import hashlib
import re
import struct
import subprocess
from pathlib import Path

SCHEMA = "hegemon.smzl.isolated-payments.v1"
ROOT = Path(__file__).resolve().parents[1]
MODULE = "node/src/native/solo_payout_rotation_lifecycle.rs"
FIXTURES = "scripts/maintenance/isolated/"
PREFIX = "native::treasury_lifecycle_tests::solo_payout_rotation::"
TESTS = {"capture": "paid_maintenance", "replay": "replay_captured_maintenance"}
CHAIN = "fc26178fcc5017912d2d13fa7763fe79d3adfef410f2d116bd835f9dac48e561"
GENESIS = "e0c21d37eb1bb1a080c7a81bbf23003142339b4cf90d6b9f40647e97c80045d4"
RULES = "a08fc9ec383eec2bff554c64085bed809160241b89cee84cf2c8f27170a7e41f"
BITS = 0x207fffff
STEPS = (("fee_fund_1", 180), ("fee_fund_2", 183), ("approval1", 186),
         ("approval2", 189), ("final", 192), ("claim_lock", 195),
         ("claim", 198), ("refund_lock", 201), ("refund", 217))
HEIGHTS = tuple(ref + 3 for _, ref in STEPS)
PROFILE = dict(network="Development", chain=CHAIN, genesis=GENESIS, bits=BITS)
SOURCE = b"hegemon.pow.header-v2"


def require(ok, why):
    if not ok:
        raise ValueError("isolated payments: " + why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def number(raw):
    return int.from_bytes(raw, "little")


def filenames():
    names = {f"canonical-{h}.bin" for h in range(221)} | {"detached-60.bin"}
    for h in HEIGHTS:
        names.add(f"detached-{h-2}.bin")
        names.update(f"{kind}-{h}.bin" for kind in ("action", "carrier", "proof", "control"))
    return sorted(names)


def unpack(raw):
    # One packed record per platform. Identical genesis bytes are expected.
    require(0 < len(raw) <= 16 * 1024 * 1024, "history size")
    records = {}
    pos = 0
    for name in filenames():
        n = number(raw[pos:pos+4])
        pos += 4
        require(0 < n <= 200000 and pos+n <= len(raw), "invalid frame " + name)
        records[name] = raw[pos:pos+n]
        pos += n
    require(pos == len(raw), "trailing frames")
    return records


def packed(folder):
    require(folder.is_dir() and not folder.is_symlink()
            and sorted(p.name for p in folder.iterdir()) == filenames(), "record inventory")
    buf = bytearray()
    for name in filenames():
        path = folder / name
        require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 200000,
                "expected regular record")
        data = path.read_bytes()
        buf += struct.pack("<I", len(data)) + data
    return bytes(buf)


def block(raw, h, reward):
    # Historical NativeBlockMeta bincode, fixed Development PoW rules only.
    require(len(raw) >= 672 and raw[:32].hex() == CHAIN and raw[32:64].hex() == RULES
            and number(raw[64:72]) == h and number(raw[444:448]) == BITS
            and raw[72:104] == raw[480:512], "profile, height or work hash")
    require(all(number(raw[p:p+8]) == 48 for p in (136, 192, 248, 336, 512)), "root lengths")
    count = number(raw[588:596])
    require(count == number(raw[584:588]) and count <= 1, "action count")
    pos = 596
    actions = []
    if count:
        n = number(raw[pos:pos+8])
        pos += 8
        require(0 < n <= 200000 and pos+n <= len(raw), "action framing")
        actions.append(raw[pos:pos+n])
        pos += n
    require(len(raw) == pos+76 and number(raw[pos:pos+8]) == 48, "DA suffix")
    if h == 0:
        require(sha(raw) == "0502474b15961219b16307cddbfc7b65bf7b716e0aebb9ef2d6f34019bf5f0bd",
                "noncanonical Development genesis")
    else:
        require(number(raw[428:436]) == h and int.from_bytes(raw[520:568], "big") == 2*h,
                "MMR or cumulative work")
        require(raw[304:336] == reward._action_root(actions), "action root")
        # Reconstruct PowHeaderV2::canonical_bytes including time. Development
        # has the fixed Bitcoin80 version, no rolling and no mainnet time rules.
        header = (SOURCE + raw[:72] + raw[436:444] + raw[104:136] + raw[144:192]
                  + raw[200:248] + raw[256:304] + bytes(48) + raw[pos+8:pos+56]
                  + raw[304:336] + bytes(144) + raw[568:588] + raw[344:436]
                  + raw[444:448] + raw[520:568])
        ms = number(raw[436:444])
        require(ms % 1000 == 0 and ms // 1000 < 2**32, "timestamp")
        work = reward._bitcoin80_hash(reward.BLAKE3(header), raw[104:136], ms//1000,
                                      raw[444:448], raw[448:480], struct.pack("<I", 0x20000000))
        require(work == raw[72:104] and int.from_bytes(work, "big") <= 0x7fffff << 232,
                "block work mismatch")
    return raw[72:104].hex(), raw[104:136].hex(), number(raw[568:584]), actions


def process(gate, which, raw, binary):
    require(0 < len(raw) <= 2**20, "log size")
    lines = raw.decode("utf-8").splitlines()
    src = (ROOT / MODULE).read_bytes() + (ROOT / FIXTURES / (which + ".rs")).read_bytes()
    test = PREFIX + TESTS[which]
    require(len(lines) > 5 and gate.hex_digest(binary) and lines[0].startswith(binary+" ")
            and lines[1].startswith(sha(src)+" "), "binary or appended module digest")
    require(lines.count("running 1 test") == 1
            and sum(s.startswith("test " + test + " ...") for s in lines) == 1
            and sum(s.startswith("test result:") for s in lines) == 1
            and sum(s.startswith("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;")
                    for s in lines) == 1, "missing exact successful " + which)
    return lines


def history(gate, policy, reward, subject, records, capture, replay):
    pins = subject["registry"]["identity"]
    require(pins["network"] == "mainnet" and pins["funding_sha256"] == reward.FUNDING_SHA256
            and pins["chain_id"] != CHAIN and pins["genesis_hash"] != GENESIS, "mainnet boundary")
    events = [gate.parse(s.split("PAID_EVENT ", 1)[1].encode()) for s in capture if "PAID_EVENT " in s]
    require(len(events) == 11, "event count")
    for marker in (
        "DISPOSABLE_THRESHOLD source_h=1 position=0 miner_atoms=400000000 distinct_approvals=2 "
        "repeated_rejected=true premature_rejected=true final_h=195 payout_atoms=200000000 all_inputs_consumed=true",
        "HTLC claim canonical payout height=201 atoms=1000000 actor=0",
        "HTLC refund canonical payout height=220 atoms=1000000 actor=1",
    ):
        require(capture.count(marker) == 1, "threshold or HTLC payout observation")
    blocks = [block(records[f"canonical-{h}.bin"], h, reward) for h in range(221)]
    hashes = {b[0] for b in blocks}
    require(len(hashes) == 221 and blocks[0][0] == GENESIS, "genesis or duplicate block")
    begin = dict(PROFILE, event="begin", first=blocks[1][0], restored=True)
    require(gate.encode(events[0]) == gate.encode(begin), "capture origin")
    commitments = set()
    for h, (_, parent, supply, actions) in enumerate(blocks):
        require(h == 0 or parent == blocks[h-1][0], "parent linkage")
        require(supply == min(h, 8)*400_000_000 + (h//60)*6_000_000_000, "gross issuance")
        require(len(actions) == int(0 < h <= 8 or h in (60, 120, 180) or h in HEIGHTS), "body inventory")
        if h:
            allocation = reward.check_body(h, actions)
            if actions and h not in HEIGHTS:
                require(actions[0][48:56] == reward._REWARD, "missing reward")
            if allocation:
                require(allocation["slot"] == 0, "unexpected reward pair")
                commitments.add(allocation["commitment"])
    old, parent, supply, actions = block(records["detached-60.bin"], 60, reward)
    allocation = reward.check_body(60, actions)
    require(old not in hashes and parent == blocks[59][0] and supply == 9_600_000_000
            and len(commitments) == 3 and allocation["slot"] == 1
            and allocation["commitment"] not in commitments, "treasury fork")
    hashes.add(old)
    relation = bytes.fromhex(pins["relation_digest"])[:48]
    fees, used = 0, set()
    for (name, ref), event in zip(STEPS, events[1:-1], strict=True):
        h = ref+3
        a, c, p, bad = (records[f"{k}-{h}.bin"] for k in ("action", "carrier", "proof", "control"))
        require(policy.current_action_carrier(a) == c and len(c) == 177065
                and c[24:72] == relation and c[72:104].hex() == CHAIN
                and c[104:136].hex() == blocks[ref][0] and number(c[136:144]) == ref
                and number(c[200:208]) == 1000 and c[5784:] == p and p.startswith(b"SMZL"),
                "carrier, fee, relation or reference mismatch")
        control = bytearray(c)
        control[len(c)-len(p)//2] ^= 1
        require(bad == control, "unrelated invalid-proof control")
        lost, parent, supply, body = block(records[f"detached-{ref+1}.bin"], ref+1, reward)
        require(lost not in hashes and parent == blocks[ref][0] and supply == blocks[h][2]
                and body == blocks[h][3] == [a] and sha(p) not in used, "payment fork or reused proof")
        hashes.add(lost)
        used.add(sha(p))
        fees += number(c[200:208])
        expected = dict(event="paid", name=name, fee=1000, reference=ref, detached=lost,
                        inclusion=h, block=blocks[h][0], action=sha(a), carrier=sha(c), proof=sha(p),
                        proof_bytes=171281, inputs_consumed=True, unchanged=True, rollback=True)
        require(gate.encode(event) == gate.encode(expected), "payment event " + name)
    end = dict(event="complete", tip=blocks[-1][0], height=220, actions=9, fees=fees,
               maturity=True, batch_fork=True, restart=True, fresh_sync=True)
    require(gate.encode(events[-1]) == gate.encode(end), "capture completion")
    expected = [f"REPLAY detached_height={h} canonical_proofs={n}"
                for n, h in enumerate([60] + [ref+1 for _, ref in STEPS])]
    digest = sha(b"".join(hashlib.sha256(records[k]).digest() for k in filenames()))
    require([s for s in replay if s.startswith("REPLAY ")] == expected
            and sum("RECONCILED paid=9 fees_atoms=9000 gross_issued_atoms=21200000000 pending_atoms=4000000000"
                    in s for s in replay) == 2
            and replay.count("REPLAY_RECORDS sha256="+digest) == 1
            and replay.count(f"CAPTURE_REPLAY height=220 tip={end['tip']} forks=10 controls=9") == 1,
            "replay observations do not match the captured history")
    return dict(first=blocks[1][0], tip=end["tip"], fees=fees, actions=9, height=220,
                public_batches=3, detached=10, records_sha256=digest)


def source_commit(revision):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(ROOT),
                                    "cat-file", "commit", revision], timeout=20)


def build_origin(gate, raw, decision):
    # An approval-only commit follows the measured source. Include its
    # predecessor's commit bytes so this works on shallow tag checkouts.
    require(type(raw) is str and 0 < len(raw) <= 131072, "build commit size")
    body = bytes.fromhex(raw)
    oid = hashlib.sha1(b"commit %d\0" % len(body) + body).hexdigest()
    header = source_commit("HEAD").split(b"\n\n", 1)[0]
    if decision:
        require(re.findall(rb"^parent ([0-9a-f]{40})$", header, re.M) == [oid.encode()],
                "not the parent of the decision")
    else:
        require(body == source_commit("HEAD"), "stale source")
    require(re.fullmatch(rb"tree [0-9a-f]{40}", body.split(b"\n", 1)[0]) and raw == body.hex(),
            "build tree")
    return oid, body[5:45].decode()


def verify(gate, policy, reward, subject, scope, target, products, evidence, run, seen, *, decision=True):
    """Check pinned byte and log consistency. Reviewers must authenticate both host builds."""
    gate.exact(run, ("schema", "scope_sha256", "platform", "artifact_sha256", "profile",
                     "capture", "replay", "records", "host", "source_commit"), "isolated payment run")
    require(subject["maintenance"]["isolated_payments"] == SCHEMA == run["schema"]
            and run["scope_sha256"] == scope and run["platform"] == target
            and run["artifact_sha256"] == products and gate.encode(run["profile"]) == gate.encode(PROFILE),
            "wrong subject, package, platform or Development profile")
    expected = {"canonical_issuance", "treasury_canonical_value", "fresh_node_all_bodies",
                "all_exact_carriers_restart_fresh_node", "persistent_restart", "claim_payout", "refund_payout"}
    for name, _ in STEPS:
        expected.update((name, name+"_reorg_rollback", name+"_unchanged_resubmission"))
    require(sorted(expected) == subject["lifecycle"] and subject["action_cases"] == gate.action_cases(policy)
            and set(subject["action_cases"]) == {name for name, _ in STEPS}, "lifecycle inventory")
    head, tree = build_origin(gate, run["source_commit"], decision)
    host = evidence.read(run["host"])
    expected_host = dict(schema="hegemon.smzl.isolated-run.v1", platform=target,
                         source_head=head, source_index_tree=tree)
    logs = {}
    binaries = set(products.values())
    for which in TESTS:
        step = run[which]
        gate.exact(step, ("binary_sha256", "log", "exit"), which)
        binary = step["binary_sha256"]
        require(type(step["exit"]) is int and step["exit"] == 0 and gate.hex_digest(binary)
                and binary not in binaries, "failed process or reused product")
        binaries.add(binary)
        raw = evidence.read(step["log"], ".log")
        expected_host[which+"_sha256"] = binary
        expected_host[which+"_log_sha256"] = sha(raw)
        expected_host[which+"_exit"] = step["exit"]
        logs[which] = process(gate, which, raw, binary)
    records = unpack(evidence.read(run["records"], ".bin"))
    result = history(gate, policy, reward, subject, records, logs["capture"], logs["replay"])
    expected_host["records_sha256"] = result["records_sha256"]
    require(gate.encode(host) == gate.encode(expected_host), "host receipt or source differs")
    identities = binaries | {result["first"], result["tip"]}
    identities.update(sha(records[f"proof-{h}.bin"]) for h in HEIGHTS)
    require(seen.isdisjoint(identities), "duplicate platform history or binary")
    seen.update(identities)
    return result
