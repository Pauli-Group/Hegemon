#!/usr/bin/env python3
"""Additional v0.12 nTime source observations. No Git, build or runtime authority."""
import argparse
import hashlib
import json
from pathlib import Path
import posixpath
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "config/ntime-rolling-v0115.json"
RULES = "consensus-light-client/src/pow_rules.rs"
VERSION = "protocol/versioning/src/lib.rs"
REWARD = "consensus/src/reward.rs"
LIGHT = "consensus-light-client/src/lib.rs"
PROFILE = "node/src/native/network_profile.rs"
DIR = "config/mainnet/0.12/"
ARCHIVE = "scripts/tests/fixtures/expired-release-scope/Cargo.lock.txt"
OLD = "release-evidence/v0.11-current-proof-fixture/manifest.json"
NEW = "release-evidence/v0.12-smzl-8773b738/manifest.json"
PROOF = "circuits/transaction/src/"
RELATION_ID = "Hegemon.PrivateSpend.BoundedPolicy.CompFF01.Packed.v4"
BOUNDARIES = {"release_artifacts_qualified", "activation_authorized", "deployment_verified",
              "physical_asic_qualified", "mainnet_authorized"}
# Pin entire routing bodies, including the test-only combined rehearsal binding.
PINS = {
    "scripts/check_ntime_rolling_source.py": "414fa46bd69acbfb1b977189170eab81a6be9ec1d1933ea30f2c199c72a00600",
    "scripts/test_check_ntime_rolling_source.py": "9c5bc6f68e67860d830c9a90d40178505a9a09f2470114b2166dc4a597e70d57",
    "scripts/check_combined_upgrade_candidate.py": "b8d186e7b004113e5c7d47444aa02eb5e67b27926ebccb19e1d426826bb4ec7d",
    CONFIG: "4fe41d5a44dfd8fcb316ff505905bb7cece26f380242b562434193459fbe559b",
    RULES: "0205f7e54489d911dbea3620de94bc2b21a0b95dae2d96a4ee66605c9c403437",
    LIGHT: "bf89d3fb5992cc09b84c677690acab34da8ff9d2a52eccc6546ccdbd3191c264",
    PROFILE: "a3b6dd28180eeba9862676b81485c4c080f62fb4c52e36a92387134c594272aa",
    VERSION: "246984ef07b52a6993c7c1026fcedba993738902746c706f4816770035633fea",
    REWARD: "425e976ee0fea68e502f790727f1f24ac7fa71c5b44b6ef90f26b0f268f45b52",
    "consensus-light-client/Cargo.toml": "599fb02394f56456d981f890badd8fa31a26aa2ddfecc8a6442a742eb187d340",
    "node/Cargo.toml": "181134a01280c47e709244d4de84b4ff8d08f40b7e1770e43584b595bf4e5cb4",
    "protocol/versioning/Cargo.toml": "085da30edbdf72a5627a1c5b88418419d8aac7d90a0ee7fe89a34404c351e6f5",
    DIR+"smzl.json": "e5981d97b0e1cbde0bdf399e68f36b0fc6ea7bcf94ba069ea95d13f5a445e788",
    DIR+"smzl.pins.json": "0761df1b7ec0c59924431ddd35f5898f8d5461b75d0f6a75185435f8a0f904e8",
    DIR+"smzl-PROVISIONAL.json": "f64fdb4bc9a00989bbb49683508cabcf87e91a08ada3b82577acf63ea8587ab5",
    DIR+"smzl-PROVISIONAL.pins.json": "e3c55cccfc7f55d84739eb32d5b41ea7b7aa06d1de194e88a3b03c74d12a27f6",
    OLD: "50a1c137b7d8d7d03181b7b9e1d353d98cfd26e708e178c75dd7925dff271a8c",
    NEW: "e13dbd92c590ef6cdf83193617afd763832fc7e5f55999087bfd02de7f60e2c2",
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(root, name):
    path = Path(name)
    require(not path.anchor and path.as_posix() == name and
            all(v not in ("", ".", "..") for v in name.split("/")), "noncanonical path")
    current = root
    for part in path.parts:
        current /= part
        info = current.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "link rejected " + name)
    limit = 65536 if name == CONFIG else 2 * 1024**2
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "type or size differs " + name)
    with current.open("rb") as f:
        data = f.read(limit+1)
    require(len(data) == info.st_size, "size changed " + name)
    return data


def parse(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON field")
        return result
    obj = json.loads(data.decode(), object_pairs_hook=unique)
    require(type(obj) is dict, "object required")
    return obj


def array(text, name):
    arrays = re.findall(rf"^pub(?:\(super\))? const {name}: Hash32 = \[([^\]]+)\];$", text, re.M)
    require(len(arrays) == 1, "missing or duplicate " + name)
    values = [v.strip() for v in arrays[0].strip().rstrip(",").split(",")]
    require(len(values) == 32 and all(re.fullmatch(r"0x[0-9a-f]{2}|[0-9]{1,3}", v)
                                      for v in values), "invalid Hash32 " + name)
    return bytes(int(v, 0) for v in values).hex()


def historical(files):
    cfg = parse(files[CONFIG])
    require(set(cfg) == set("schema software_version baseline_commit network chain_id genesis_hash "
            "combined_activation_height ntime_activation_height ntime_rules_hash max_future_skew_ms "
            "planned_activation estimate_observation boundaries specification".split()), "config fields differ")
    require(cfg["schema"] == "hegemon.ntime-rolling.source-preparation.v1"
            and cfg["network"] == "pre-mainnet" and cfg["software_version"] == "0.11.5"
            and cfg["baseline_commit"] == "ad77c8d564944972b6ae5e7cab26fcf500972aff", "baseline differs")
    require(cfg["chain_id"] == "7b7b0899d5444ffd92c38b38188e9ce4f891913ca7cca854fdcae0aa22ca1b49"
            and cfg["genesis_hash"] == "d9a8cfc158790b0251c7493d7261da771f7d57be63bce750ba8c1af5d92a9ad3",
            "pre-mainnet chain or genesis differs")
    flags = cfg["boundaries"]
    require(type(flags) is dict and set(flags) == BOUNDARIES and all(x is False for x in flags.values()),
            "source cannot grant authority")
    plan = cfg["planned_activation"]
    require(type(plan) is dict and plan.get("planning_only") is True and plan.get("height_governs") is True,
            "historical activation remains planning-only")
    rules = files[RULES].decode()
    for field, key, value in (("combined_activation_height", "COMBINED_UPGRADE", 18660),
                              ("ntime_activation_height", "TIME_ROLLING", 28860)):
        declaration = rf"^pub const PREMAINNET_{key}_ACTIVATION_HEIGHT: Option<u64> = Some\(([0-9_]+)\);$"
        require(type(cfg[field]) is int and cfg[field] == value and
                [int(x) for x in re.findall(declaration, rules, re.M)] == [value], "activation height differs")
    require(array(rules, "PREMAINNET_CHAIN_ID") == cfg["chain_id"], "pre-mainnet chain differs")
    require(array(rules, "HEGEMON_LIGHT_CLIENT_RULES_HASH_BITCOIN_TIME_ROLLING")
            == cfg["ntime_rules_hash"] != "00"*32, "rules hash differs")
    skew = re.findall(r"^pub const MAX_FUTURE_SKEW_MS: u64 = ([0-9_]+);$", files[REWARD].decode(), re.M)
    require(type(cfg["max_future_skew_ms"]) is int and cfg["max_future_skew_ms"] == 90000
            and [int(x) for x in skew] == [90000], "future-skew bound differs")
    return {k: cfg[k] for k in ("chain_id", "genesis_hash", "combined_activation_height",
                                "ntime_activation_height", "ntime_rules_hash")}


def relations(root, files):
    # Both input lists are authenticated before resolving Rust labels to file paths.
    previous, current = parse(files[OLD]), parse(files[NEW])
    rows = current["source_inputs"]
    require(len(rows) == 41 and rows[:-1] == previous["source_inputs"][:-1]
            and rows[-1]["path"] == "Cargo.lock", "relation inventories differ")
    raw = {r["path"]: read(root, r["path"]) for r in rows}
    require(len(raw) == 41, "duplicate proof input")
    require(f'pub const RELATION_ID: &str = "{RELATION_ID}";' in raw[PROOF+"private_spend/types.rs"].decode(),
            "relation ID differs")
    labels = re.findall(r'\(\s*"([^"]+)"\s*,\s*include_bytes!\("([^"]+)"\)\s*,?\s*\)',
                        raw[PROOF+"private_spend.rs"].decode())
    require(len(labels) == 41, "exact 41 relation inputs required")
    for fixture, lock in ((previous, read(root, ARCHIVE)), (current, raw["Cargo.lock"])):
        h = hashlib.sha512(b"Hegemon.PrivateSpend.SourceManifest.v1"+RELATION_ID.encode())
        for (label, include), row in zip(labels, fixture["source_inputs"], strict=True):
            name = row["path"]
            require(label == include and posixpath.normpath(PROOF + label) == name,
                    "relation path differs")
            data = lock if name == "Cargo.lock" else raw[name]
            require(len(data) == row["bytes"] and sha(data) == row["sha256"],
                    "proof relation or Cargo.lock differs " + name)
            for part in (label.encode(), data):
                h.update(len(part).to_bytes(8, "little") + part)
        require(fixture["relation_id"] == RELATION_ID and h.hexdigest() == fixture["relation_digest"]
                and sha(lock) == fixture["cargo_lock_sha256"], "wrong proof identity")
    return previous, current


def launch_schedule(rules):
    # Check declarations in addition to the frozen bytes of the full selectors.
    result = []
    for name in ("combined_upgrade", "time_rolling"):
        prefix = (f"pub fn native_{name}_activation_height(chain_id: &Hash32) -> Option<u64> {{"
                  "\n    if is_fresh_mainnet_launch(chain_id) {\n        return Some(")
        values = re.findall(re.escape(prefix) + r"([0-9]+)\);", rules)
        require(values == ["1"], "block-one selector differs " + name)
        result.append(int(values[0]))
    require("asert_activation_height: Some(1)," in rules and
            "time_rolling_activation_height: Some(1)," in rules and
            "time_rolling_activation_height: None," in rules and
            "MAINNET_LAUNCH_CHAINS.contains(chain)" in rules, "schedule declarations differ")
    return result


def verify_source(root=ROOT):
    root = Path(root).resolve(strict=True)
    files = {name: read(root, name) for name in PINS}
    pre = historical(files)
    require(re.findall(r'^pub const RELEASE_VERSION: &str = "([^"]+)";$', files[VERSION].decode(),
                       re.M) == ["0.12.0"], "product version differs")
    combined, ntime = launch_schedule(files[RULES].decode())
    for name, digest in PINS.items():
        require(sha(files[name]) == digest, "source pin differs " + name)
    previous, current = relations(root, files)
    rules = files[RULES].decode()
    legacy = array(files[LIGHT].decode(), "HEGEMON_CHAIN_ID_V1")
    require("chain_id: HEGEMON_CHAIN_ID_V1," in files[PROFILE].decode()
            and "PowRulesSchedule::LEGACY" in rules, "Legacy fallback differs")
    for key, fixture, suffix in (("SMZL_CHAIN_ID", current, ""),
                                 ("PROVISIONAL_SMZL_CHAIN_ID", previous, "-PROVISIONAL")):
        pins = parse(files[DIR+"smzl"+suffix+".pins.json"])
        manifest = DIR+"smzl"+suffix+".json"
        require(array(rules, key) == pins["chain_id"] and pins["relation_digest"] == fixture["relation_digest"]
                and pins["manifest_sha256"] == sha(files[manifest]) and parse(files[manifest])["rules_hash"]
                == "0x"+array(rules, "MAINNET_LAUNCH_RULES_HASH"), "manifest identity differs")
    launch = parse(files[DIR+"smzl.pins.json"])
    cpu = parse(files[DIR+"smzl-PROVISIONAL.pins.json"])
    require(len({legacy, pre["chain_id"], launch["chain_id"], cpu["chain_id"]}) == 4,
            "overlapping network identity")
    return dict(schema="hegemon.v012.ntime-source.v1", scope="source-preparation-only",
                software_version="0.12.0", historical_pre_mainnet=pre, chain_id=launch["chain_id"],
                genesis_hash=launch["genesis_hash"], combined_activation_height=combined,
                ntime_activation_height=ntime,
                ntime_rules_hash=array(rules, "MAINNET_LAUNCH_RULES_HASH"),
                legacy_chain_id=legacy, legacy_ntime_activation_height=None, max_future_skew_ms=90000,
                proof_source_input_count=len(current["source_inputs"]), proof_relation_digest=current["relation_digest"],
                cargo_lock_sha256=current["cargo_lock_sha256"], historical_relation_digest=previous["relation_digest"],
                archived_lock_sha256=previous["cargo_lock_sha256"], historical_proof_source_input_count=len(previous["source_inputs"]),
                behavior_verified=False, rules_preimage_hash_verified=False, production_authorized=False,
                publishable=False, **dict.fromkeys(BOUNDARIES, False))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(verify_source(args.root), sort_keys=True, separators=(",", ":")))
        return 0
    except (ValueError, OSError, RuntimeError, TypeError, KeyError) as exc:
        print("v0.12 nTime source rejected. " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
