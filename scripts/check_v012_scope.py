#!/usr/bin/env python3
"""Current SMZL source observations. External review must bind the entire snapshot."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
PRE = "config/ntime-rolling-v0115.json"
RULES = "consensus-light-client/src/pow_rules.rs"
REWARD = "consensus/src/reward.rs"
VERSION = "protocol/versioning/src/lib.rs"
DIR = "config/mainnet/0.12/"
CONTRACT = DIR + "release-candidate.json"
ARCHIVE = "scripts/tests/fixtures/expired-release-scope/Cargo.lock.txt"
LEGACY = "release-evidence/v0.11-current-proof-fixture/"
ACTIVE = "release-evidence/v0.12-smzl-8773b738/"
RELATION = "8773b7382914c59d3480369b63b9a180f9676735a23560b6b21f546c640b04d6a0386514290e5c08132fbcc28ca2dc3dfcf3ec187f2877bef83434bad95f8411"
LOCK = "8f4f4dc1ec04de2f32bf3728f037d2f784880a3b43a7a5027d728d0fb64aaf2d"
INHERITED = "4f9db68299d39056bb8d806f2e829d1a66ec68bb2bdc67098151d93ba394cd3e"
EXCLUDED = "d21093b7c89bad7bdb7c29f8ec248220f9844787cbebcb58bfe61fbeb916b211"
FIXED = {
    "node/src/native/launch_v8_verifier.rs": "50755fcf033e4bc2c3bf2f1343dbfc123aba23aab625dfcc9ee7dd818bee5de4",
    "node/src/native/launch_v8_verifier/historical_smzl.rs": "5ebb9125e2f95b6b18f11e57a8eff596bdc5364c6d8a0e571bf52a37c2067746",
    "node/src/native/network_profile.rs": "a3b6dd28180eeba9862676b81485c4c080f62fb4c52e36a92387134c594272aa",
    "scripts/check_v012_ntime_history.py": "ad74896ef1aef9e1861fde39bb045c4f7640594a5338dd3f154db8b9e8fd4233",
    "scripts/check_v012_ntime_inventory.py": "4116a87dbc0c7273ffb852c8c7c94e94b1e7932e808523f87e26e0cab0dc497e",
    "scripts/check_v012_ntime_source.py": "0ca1c7ad39cd685326caa0c43cc719ae54f8a05d87413a2a559d40730adcfe4f",
    "scripts/test_check_v012_ntime_candidate.py": "4fa76d8dc7a6f93da5ae25a995cbca996bce619f6ccb21b1424623e9f89d60c7",
    "scripts/test_check_v012_ntime_inventory.py": "862ecf8e792532bf3850a317d891b14d2c16222a6b0066843a95cf6666cdeea8",
    "scripts/test_check_v012_ntime_source.py": "257972641cfd258c5bf1784cf27e122b21856ff60204f12d99a1dadf6528b75e",
    "scripts/check_formal_core.sh": "de0cb3ad6e92f429248406b04529014efd71b5d976f3c6a29354217d9f8ed002",
    "scripts/run_exact_cargo_lib_test.sh": "402f4ba53a1c14847b534229ae5eed833f16e5815c279911914d51db1b902201",
    "scripts/check_ntime_rolling_source.py": "414fa46bd69acbfb1b977189170eab81a6be9ec1d1933ea30f2c199c72a00600",
    "scripts/test_check_ntime_rolling_candidate.py": "9e9d3e5f2b38f4ae2470d56395042a85435044d591abeb367846c723b1cb8b45",
    "scripts/test_check_ntime_rolling_source.py": "9c5bc6f68e67860d830c9a90d40178505a9a09f2470114b2166dc4a597e70d57",
    "scripts/qualify_ntime_rolling.py": "5c9940197b6a7277d04b009796c169da6d82fcd8e3a3f0ffc9991723ad62b974",
    "config/ntime-rolling-candidate-v0115.json": "c72adb6a5605f8ba219efe42ca9da5b460084ed3de2e8c53806b4389445a39f9",
    ".github/workflows/ntime-rolling.yml": "38f1fdf5826fda92ae13485422e7bd21de8714428d0ccc2d409dc4a37b77dc63",
    "scripts/check-core.sh": "d43ae4f5f11c5302e42f23d18d8c577e6f4279456f9ca2fec2be4dfe0de14abb",
    DIR + "smzl.json": "e5981d97b0e1cbde0bdf399e68f36b0fc6ea7bcf94ba069ea95d13f5a445e788",
    DIR + "smzl.pins.json": "0761df1b7ec0c59924431ddd35f5898f8d5461b75d0f6a75185435f8a0f904e8",
    ACTIVE + "manifest.json": "e13dbd92c590ef6cdf83193617afd763832fc7e5f55999087bfd02de7f60e2c2",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def helpers(root):
    path = Path(__file__).with_name("check_v012_inherited.py")
    raw = path.read_bytes()
    require(not path.is_symlink() and hashlib.sha256(raw).hexdigest() == INHERITED,
            "inherited control checker differs")
    gate = types.ModuleType("_retained")
    gate.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), gate.__dict__)
    return gate, gate.historical(root)


def network(root, m):
    read = lambda name: m.safe_file(root, name).read_bytes()
    config = m.strict_json(read(PRE))
    require(config["software_version"] == "0.11.5" and config["network"] == "pre-mainnet"
            and config["baseline_commit"] == m.BASE, "historical software/network mismatch")
    require(all(x is False for x in config["boundaries"].values()), "authority expansion")
    plan = config["planned_activation"]
    require(plan["planning_only"] is True and plan["height_governs"] is True, "planning only")
    require(m.sha(read(PRE)) == "4fe41d5a44dfd8fcb316ff505905bb7cece26f380242b562434193459fbe559b",
            "historical source configuration changed")
    require(re.findall(r'^pub const RELEASE_VERSION: &str = "([^"\n]*)";$',
                       read(VERSION).decode(), re.M) == ["0.12.0"], "product version differs")
    rules = read(RULES).decode()
    for key, field in (("COMBINED_UPGRADE", "combined_activation_height"),
                       ("TIME_ROLLING", "ntime_activation_height")):
        decl = rf"^pub const PREMAINNET_{key}_ACTIVATION_HEIGHT: Option<u64> = Some\(([0-9_]+)\);$"
        require([int(v) for v in re.findall(decl, rules, re.M)] == [config[field]], "activation differs")
        function = "native_" + key.lower() + "_activation_height"
        require(len(re.findall(rf"pub fn {function}\(chain_id: &Hash32\) -> Option<u64> \{{\s*"
                              r"if is_fresh_mainnet_launch\(chain_id\) \{\s*return Some\(1\);\s*\}"
                              rf"\s*if \*chain_id == PREMAINNET_CHAIN_ID \{{\s*return PREMAINNET_{key}_ACTIVATION_HEIGHT;", rules)) == 1,
                "block-one or historical schedule selection differs")
    skew = re.findall(r"^pub const MAX_FUTURE_SKEW_MS: u64 = ([0-9_]+);$", read(REWARD).decode(), re.M)
    require([int(v) for v in skew] == [config["max_future_skew_ms"]], "future-skew bound differs")
    pins = m.strict_json(read(DIR + "smzl.pins.json"))
    manifest = m.strict_json(read(DIR + "smzl.json"))
    for name, expected in (
        ("PREMAINNET_CHAIN_ID", config["chain_id"]),
        ("HEGEMON_LIGHT_CLIENT_RULES_HASH_BITCOIN_TIME_ROLLING", config["ntime_rules_hash"]),
        ("SMZL_CHAIN_ID", pins["chain_id"]),
        ("MAINNET_LAUNCH_RULES_HASH", manifest["rules_hash"].removeprefix("0x")),
    ):
        arrays = re.findall(rf"^pub const {name}: Hash32 = \[([^\]]*)\];$", rules, re.M)
        require(len(arrays) == 1 and bytes(int(v.strip(), 0) for v in arrays[0].split(",")
                                         if v.strip()).hex() == expected, "network constant differs " + name)
    return pins


def programs(root, m, frozen):
    src = m.safe_file(root, "circuits/transaction/src/private_spend.rs").read_text()
    labels = re.findall(r'\(\s*"([^"]+)"\s*,\s*include_bytes!\("([^"]+)"\)\s*,?\s*\)', src)
    require(len(labels) == len(set(labels)) == 41 and all(a == b for a, b in labels)
            and labels[-1][0] == "../../../Cargo.lock", "41 exact source labels required")
    statements = []
    for folder, relation, lock in ((LEGACY, m.RELATION, m.LOCK), (ACTIVE, RELATION, LOCK)):
        h = hashlib.sha512(b"Hegemon.PrivateSpend.SourceManifest.v1" + m.RELATION_ID.encode())
        rows = []
        for label, _ in labels:
            name = os.path.normpath("circuits/transaction/src/" + label).replace(os.sep, "/")
            file = ARCHIVE if name == "Cargo.lock" and folder == LEGACY else name
            data = m.safe_file(root, file).read_bytes()
            for part in [label.encode(), data]:
                h.update(len(part).to_bytes(8, "little") + part)
            rows.append(dict(path=name, bytes=len(data), sha256=m.sha(data)))
        require(h.hexdigest() == relation and rows[-1]["sha256"] == lock,
                "proof relation or Cargo.lock differs " + folder)
        fixture = m.strict_json(m.safe_file(root, folder + "manifest.json").read_bytes())
        identity = dict(relation_id=m.RELATION_ID, relation_digest=relation, cargo_lock_sha256=lock,
                        source_inputs=rows)
        require(all(fixture[k] == v for k, v in identity.items()), "fixture inputs differ")
        if folder == LEGACY:
            require(identity == frozen["proof_identity"], "historical proof snapshot differs")
        require(len(fixture["cases"]) == 5, "five proof cases required")
        for case in fixture["cases"]:
            for field in ("proof", "statement"):
                rel = case[field]["path"]
                require(rel == case["name"] + "." + field and "/" not in rel and "\\" not in rel,
                        "wrong case file")
                record = dict(m.row(root, folder + rel), path=rel)
                require(record == case[field], "changed fixture " + rel)
        statements.append([c["statement"] for c in fixture["cases"]])
    require(statements[0] == statements[1], "public statements changed")


def verify_source(root=ROOT):
    """Verify measured inputs only. This function makes no acceptance decision."""
    root = Path(root).resolve(strict=True)
    gate, m = helpers(root)
    inherited = gate.verify(root)
    # Checkout depth is diagnostic. The same 19 authority and evidence pins
    # are mandatory at every depth, so only the gate CLI reports the depth.
    inherited.pop("history")
    for name, pin in FIXED.items():
        require(m.row(root, name)["sha256"] == pin, "fixed source control changed " + name)
    old = m.load_config(root)
    require(old["status"] == "frozen" and len(old["source_inventory"]) == 7057
            and len(old["reviewed_delta"]) == 60, "wrong historical source snapshot")
    m.review_check(root, old)  # historical record only
    pins = network(root, m)
    programs(root, m, old)
    raw = m.safe_file(root, CONTRACT).read_bytes()
    contract = m.strict_json(raw)
    verifier = m.safe_file(root, "scripts/check_v012_release.py").read_text()
    require(re.findall(r'^CONTRACT_SHA256 = "([0-9a-f]{64})"$', verifier, re.M) == [m.sha(raw)],
            "contract binding differs")
    require(contract["production_authorized"] is False and contract["approval"] is None,
            "candidate contract cannot supply production authorization")
    require(contract["identity"] == contract["final_identity"] == pins
            and contract["version"] == pins["version"] == "0.12.0"
            and pins["relation_digest"] == RELATION and contract["proof_fixture"] == ACTIVE + "manifest.json",
            "contract identity differs")
    require(contract["controls"][gate.DISPATCH] == gate.CURRENT, "dispatch absent from contract")
    for name, digest in contract["controls"].items():
        require(m.row(root, name)["sha256"] == digest, "declared control differs " + name)
    return dict(scope="source-observations-only", software_version="0.12.0",
                inherited=inherited, historical_candidate_sha256=m.binding(old),
                historical_inventory_sha256=old["source_inventory_sha256"],
                proof_relation_digest=RELATION, proof_source_input_count=41, cargo_lock_sha256=LOCK,
                contract_sha256=m.sha(raw), behavior_verified=False, rules_preimage_hash_verified=False,
                release_artifacts_qualified=False, **m.BOUNDARIES)


def delta(m, baseline, current):
    m.validate_inventory(baseline)
    m.validate_inventory(current)
    before = {row["path"]: row for row in baseline}
    after = {row["path"]: row for row in current}
    require(before.keys() <= after.keys(), "historical path removed")
    return [dict(path=n, before=before.get(n), after=after[n])
            for n in sorted(after) if before.get(n) != after[n]]


def snapshot(root=ROOT, *, include_rows=False):
    """Recompute the complete comparison. A review must bind the default result exactly."""
    root = Path(root).resolve(strict=True)
    _, m = helpers(root)
    commit = m.git(root, "rev-parse", "HEAD").decode().strip()
    tree = m.git(root, "rev-parse", commit + "^{tree}").decode().strip()
    receipt = verify_source(root)
    old = m.load_config(root)
    live = m.inventory(root)
    changes = delta(m, old["source_inventory"], live)
    index = {}
    for item in m.git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if item:
            fields, path = item.split(b"\t", 1)
            mode, oid, stage = fields.decode().split()
            name = path.decode()
            require(stage == "0" and name not in index and mode in ("100644", "100755"),
                    "ambiguous index entry")
            index[name] = (mode, oid)
    by_name = {r["path"]: r for r in live}
    require(set(by_name) == {n for n in index if m.owned(n)}, "untracked or missing source")
    excluded = []
    full = hashlib.sha256()
    for name in sorted(index):
        mode, oid = index[name]
        path = m.safe_file(root, name)
        data = path.read_bytes()
        require(os.name == "nt" or bool(path.stat().st_mode & 0o111) == (mode == "100755"),
                "executable mode mismatch " + name)
        require(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == oid,
                "working copy differs " + name)
        record = dict(path=name, mode=mode, bytes=len(data), sha256=m.sha(data))
        if m.owned(name):
            require(by_name[name] == record, "source changed during inventory " + name)
        else:
            excluded.append(record)
        full.update(name.encode() + b"\0file:" + mode[-3:].encode() + b":"
                    + str(len(data)).encode() + b"\0" + data + b"\0")
    require(len(excluded) == 26 and m.sha(m.canonical(excluded)) == EXCLUDED,
            "historical records outside the candidate inventory differ")
    require(not m.git(root, "diff-index", "--cached", "--name-only", commit, "--")
            and not m.git(root, "ls-files", "--others", "--exclude-standard", "-z")
            and m.git(root, "rev-parse", "HEAD").decode().strip() == commit, "checkout differs")
    result = dict(schema="hegemon.v012.current-source-scope.v1", source_head=commit,
                  source_index_tree=tree, source_tree_sha256=full.hexdigest(),
                  source_inventory_sha256=m.sha(m.canonical(live)), source_count=len(live),
                  excluded_sha256=EXCLUDED, excluded_count=len(excluded),
                  delta_sha256=m.sha(m.canonical(changes)), delta_count=len(changes),
                  additions=sum(c["before"] is None for c in changes), removals=0, **receipt)
    if include_rows:
        result.update(source_inventory=live, delta=changes, historical_records=excluded)
    return result


def require_exact_snapshot(expected, observed):
    """The caller must obtain expected from an independently authenticated registry."""
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    require(isinstance(expected, dict) and observed.get("schema") == "hegemon.v012.current-source-scope.v1"
            and canonical(expected) == canonical(observed), "current source differs from reviewed snapshot")


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in (["--snapshot"], ["--full"]), "explicit --snapshot or --full required")
        print(json.dumps(snapshot(include_rows=sys.argv[1] == "--full"), sort_keys=True))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as exc:
        sys.exit("Current source rejected. " + str(exc))
