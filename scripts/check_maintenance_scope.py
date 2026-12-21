#!/usr/bin/env python3
"""Check the exact reviewed v0.12.3 distribution or explicitly recheck an older source."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

BASE = "86b7e5e8dd8f126a7d437acbc8e3eb60d92f8f38"
PRODUCT = "a766a1930138f369dd8515ef12b204b1543a3da5"
PRODUCT_INVENTORY = "b15dc1ef0cabdbcfbb4b07b7380cd0b10cac3a0e"
IMPLEMENTATION = "b93db4c31e2dcb6f4efa21c0ce352f5d7807e3f0"
HEAD = "da3923ead3a1496654495909ddb0b590c12aa4e3"
TREE = "8de6cd992e14538beb0e7c3011369c8d2119e8d5"
DELTA = "17f102dc859801899c5aa9bc990b0cb6ffac77a591ca393eb33dfba26f0f15ce"
SOURCE_TREE_SHA256 = "79c5b430ca36cdadf402c7b144c7a4c75f2133d8481e128b3a82813954af16d1"
NETWORK_COUNT = "145"
# Old revisions are verification-only. A version argument cannot select build inputs.
HISTORY_122 = ("fa352159eff9822ae7bb9942c8fc14da84a3fbcd",
               "7ced9e07c98e228caa5357018ca4f6871a79d7b4", BASE,
               "28127151d9a5e14010ec7ae13ad706d3f506f82e",
               "b39d5134857484803d8177a2dd0a2ac48817e96328daf8ca7ea75f96541d7464")
HISTORY_122_SHA256 = "5ea0cfd7ad562afc748b7e2fd6ab2bb16413339e432fac050ab4ba94bbde8f64"
HISTORY = ("539c6c30def0f287e53eba093bc313dddbd3da48",
           "8f26c30f48e6d7467f0a92a6c2249de0e910893b", HISTORY_122[0],
           "58f07838f17b9592ae8dee1f5a533b4aab4e6692",
           "bb27a80403c46bef9197922341526632e92db5b6e8c6567f190b59249a75c0d2")
LOCK = "8f4f4dc1ec04de2f32bf3728f037d2f784880a3b43a7a5027d728d0fb64aaf2d"
CONFIG = "config/mainnet/0.12/"
PINS = CONFIG + "smzl.pins.json"
NETWORK = CONFIG + "smzl.json"
FIXTURE = "release-evidence/v0.12-smzl-8773b738/manifest.json"
LABEL_ONLY = ("protocol/versioning/src/lib.rs", "node/src/native/mainnet_launch_tests.rs",
              PINS, CONFIG + "production-registry.json")
FIXED = (NETWORK, "Cargo.lock", FIXTURE, "node/src/native/treasury.rs", "consensus/src/treasury.rs",
         "scripts/check_private_spend_launch_authorization.py")
HISTORICAL_FIXED = (".github/workflows/release.yml", "scripts/check_ci_release_gate_policy.py",
                    "scripts/v012_authorization.py")
# The allowlists are exact. The raw Git delta binds modes and old/new object IDs.
# Separately pin support bytes, including the product's own tag workflow, the
# independent authorization verifier and the isolated test helper workspace.
SUPPORT_SHA256 = "7d74e1e645e240509040208bacc6229cd1edb9691aa7c309039f5cc6e51d7880"
SUPPORT = frozenset("""
.agent/V0123_DISABLED_SUBMIT_EXECPLAN.md
.agent/V0123_MAINTENANCE_EXECPLAN.md
.agent/V0123_SEND_EXECPLAN.md
.agent/V0123_WALLET_EXECPLAN.md
.github/workflows/formal-crypto.yml
.github/workflows/ntime-rolling.yml
.github/workflows/prepare-premainnet-release.yml
.github/workflows/release.yml
DESIGN.md
METHODS.md
config/active-goal-progress.json
config/formal-security-blueprint.json
config/formal-security-claims.json
config/mainnet/0.12/ci-maintenance-v0123.json
config/mainnet/0.12/ci-source-v0123.json
config/mainnet/0.12/production-registry.json
config/mainnet/0.12/release-candidate.json
config/mainnet/0.12/smzl-build-inputs.sha256
config/mainnet/0.12/smzl.pins.json
docs/releases/SMZL_REVIEW.md
docs/releases/V0.12.md
scripts/build_smzl_candidate.py
scripts/check_ci_release_gate_policy.py
scripts/check_formal_core.sh
scripts/check_lean_formal.sh
scripts/check_ntime_candidate_formatting.py
scripts/check_release_crypto_profile.py
scripts/check_v012_inherited.py
scripts/check_v012_ntime_inventory.py
scripts/check_v012_ntime_source.py
scripts/check_v012_release.py
scripts/check_v012_scope.py
scripts/maintenance/digest/Cargo.lock
scripts/maintenance/digest/Cargo.toml
scripts/maintenance/digest/src/main.rs
scripts/maintenance/isolated/capture.rs
scripts/maintenance/isolated/replay.rs
scripts/maintenance/public_issuance.rs
scripts/maintenance/test_issuance.sh
scripts/package_v012_candidate.py
scripts/prepare_premainnet_release.py
scripts/prepare_v0115_release.py
scripts/qualify_v012_isolated.py
scripts/record_v012_isolated.py
scripts/security-audit.sh
scripts/test_build_smzl_candidate.py
scripts/test_check_ci_release_gate_policy.py
scripts/test_check_release_dependency_reachability.py
scripts/test_check_v012_ntime_candidate.py
scripts/test_check_v012_ntime_inventory.py
scripts/test_check_v012_ntime_source.py
scripts/test_check_v012_release.py
scripts/test_package_v012_candidate.py
scripts/test_prepare_v0115_release.py
scripts/test_smzl_launcher.py
scripts/test_v012_crypto_profile.py
scripts/test_v012_inherited.py
scripts/test_v012_isolated.py
scripts/test_v012_maintenance.py
scripts/test_v012_reward.py
scripts/test_v012_scope.py
scripts/v012_authorization.py
scripts/v012_blake3.py
scripts/v012_isolated.py
scripts/v012_maintenance.py
scripts/v012_reward.py
""".split())
PRODUCT_PATHS = frozenset("""
hegemon-app/src/App.tsx
hegemon-app/src/components/NativeWallet.tsx
hegemon-app/src/components/WalletActionButton.tsx
hegemon-app/src/lib/nativeWallet.ts
hegemon-app/src/lib/walletRpc.ts
hegemon-app/src/types.ts
hegemon-app/tests/nativeWallet.test.ts
hegemon-app/tests/walletRpc.test.ts
node/src/native/mainnet_launch_tests.rs
node/src/native/mod.rs
node/src/native/node_impl.rs
node/src/native/public_admission.rs
node/src/native/rpc.rs
node/src/native/service.rs
node/src/native/service/shallow_sync_tests.rs
node/src/native/tests.rs
node/src/native/util.rs
protocol/versioning/src/lib.rs
wallet/README.md
wallet/RECUPERATION_SOLO_FR.txt
wallet/src/asset_spend_store.rs
wallet/src/async_sync.rs
wallet/src/bin/private_spend.rs
wallet/src/bin/private_spend/app.rs
wallet/src/bin/private_spend/send.rs
wallet/src/node_rpc.rs
wallet/src/node_rpc/block_sync.rs
wallet/src/node_rpc/block_sync_tests.rs
wallet/src/poseidon2_v8_launch_sync.rs
wallet/src/poseidon2_v8_sync.rs
wallet/src/private_spend.rs
wallet/src/private_spend_balance.rs
wallet/src/private_spend_build.rs
wallet/src/private_spend_expiry_tests.rs
wallet/src/private_spend_history.rs
wallet/src/private_spend_journal.rs
wallet/src/private_spend_tests.rs
wallet/src/store.rs
wallet/src/store/private_spend_birthday.rs
wallet/src/store/private_spend_recovery.rs
wallet/src/store/solo_recovery.rs
wallet/tests/node_rpc.rs
wallet/tests/private_spend_app.rs
walletd/README.md
walletd/src/main.rs
""".split())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root,
                                   env={**os.environ, "GIT_NO_LAZY_FETCH": "1",
                                        "GIT_OPTIONAL_LOCKS": "0"})


def workflow_pins():
    require(all(re.fullmatch("[0-9a-f]{40}", value) for value in (BASE, PRODUCT, PRODUCT_INVENTORY, IMPLEMENTATION, HEAD, TREE))
            and all(re.fullmatch("[0-9a-f]{64}", value) for value in (DELTA, SOURCE_TREE_SHA256))
            and re.fullmatch("[1-9][0-9]*", NETWORK_COUNT), "incomplete maintenance pins")
    return dict(source_sha=HEAD, source_tree=TREE, source_digest=SOURCE_TREE_SHA256,
                network_count=NETWORK_COUNT)


def profile(historical):
    if historical is True:
        return HISTORY
    if historical == "v0122":
        return HISTORY_122
    require(historical is False, "unknown history")
    return BASE, IMPLEMENTATION, HEAD, TREE, DELTA


def check_revision(root, historical=False):
    base, implementation, head, tree, _ = profile(historical)
    chain = [head, tree, implementation]
    if not historical:
        chain.extend((PRODUCT_INVENTORY, PRODUCT))
    chain.append(base)
    # A five-commit shallow checkout includes both inventory-only commits.
    refs = ["HEAD" + "^" * n for n in range(1, len(chain) - 1)]
    revisions = git(root, "rev-parse", "HEAD", "HEAD^{tree}", *refs)
    require(revisions.decode().splitlines() == chain, "wrong maintenance commit, tree or parent chain")
    require(not git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all"),
            "dirty candidate checkout")


def check_files(root, entries):
    # Check even tracked files hidden by index flags. Windows stores the execute bit in Git.
    # Match the product manifest's sorted relative-path, mode, size and byte framing.
    tree = hashlib.sha256()
    rows = entries.removesuffix(b"\0").split(b"\0")
    for row in sorted(rows, key=lambda r: r.split(b"\t", 1)[1]):
        header, name = row.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        path = root / name.decode()
        info = path.lstat()
        require(kind == "blob" and mode in ("100644", "100755") and stat.S_ISREG(info.st_mode)
                and path.resolve(strict=True) == path
                and (os.name == "nt" or bool(info.st_mode & stat.S_IXUSR) == (mode == "100755")),
                f"file type or mode mismatch at {path}")
        digest = hashlib.sha1(f"blob {info.st_size}\0".encode())
        tree.update(name + b"\0" + f"file:{mode[-3:]}:{info.st_size}".encode() + b"\0")
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
                tree.update(chunk)
        tree.update(b"\0")
        require(digest.hexdigest() == oid, f"tracked bytes differ at {path}")
    return tree.hexdigest()


def check_boundaries(read, previous, historical=False):
    profile(historical)
    old, new = ((b'"0.12.0"', b'"0.12.1"') if historical is True else
                (b'"0.12.1"', b'"0.12.2"') if historical else (b'"0.12.2"', b'"0.12.3"'))
    for name in LABEL_ONLY:
        before = previous(name)
        require(before.count(old) == 1 and
                read(name) == before.replace(old, new), f"non-label edit at {name}")
    for name in FIXED + (HISTORICAL_FIXED if historical else ()):
        require(read(name) == previous(name), f"protected file changed at {name}")
    pins = json.loads(read(PINS))
    fixture = json.loads(read(FIXTURE))
    rows = fixture["source_inputs"]
    require(sha(read(NETWORK)) == pins["manifest_sha256"] and sha(read("Cargo.lock")) == LOCK
            and fixture["relation_digest"] == pins["relation_digest"]
            and len(rows) == len({r["path"] for r in rows}) == 41 and rows[-1]["path"] == "Cargo.lock",
            "chain, lock or proof identity differs")
    # The input list and every expected digest are from the unchanged baseline fixture.
    for row in rows:
        require(sha(read(row["path"])) == row["sha256"], "proof input differs at " + row["path"])
    return pins


def check_support(read):
    digest = hashlib.sha256()
    for name in sorted(SUPPORT):
        digest.update(name.encode() + b"\0" + hashlib.sha256(read(name)).digest())
    require(digest.hexdigest() == SUPPORT_SHA256, "unexpected workflow or support byte change")
    checker = read("scripts/check_v012_release.py")
    contract = json.loads(read(CONFIG + "release-candidate.json"))
    require(checker.count(b"INDEPENDENT_APPROVAL_SHA256 = None") == 1
            and contract["production_authorized"] is False and contract["approval"] is None
            and contract["identity"] == contract["final_identity"] == json.loads(read(PINS)),
            "production authority or identity differs")
    for name, expected in contract["controls"].items():
        require(sha(read(name)) == expected, "candidate control differs at " + name)


def check_paths(delta):
    fields = delta.split(b"\0")
    require(fields.pop() == b"" and len(fields) == 222, "expected exactly 111 changed paths")
    paths = set()
    additions = 0
    for row, raw_name in zip(fields[::2], fields[1::2]):
        before, after, _, _, op = row.decode().split()
        name = raw_name.decode()
        require(name not in paths and name in SUPPORT | PRODUCT_PATHS,
                "outside reviewed maintenance scope: " + name)
        paths.add(name)
        require(after in ("100644", "100755") and
                ((op == "M" and before == ":" + after) or (op == "A" and before == ":000000")),
                "unsupported mode or removal at " + name)
        additions += op == "A"
    require(paths == SUPPORT | PRODUCT_PATHS and additions == 39, "changed source set differs")


def check_peer_paths(delta):
    # This is an additional restriction on the exact pinned raw delta.
    allowed = set(LABEL_ONLY) | {
        "README.md", "DESIGN.md", "METHODS.md", "docs/releases/V0.12.md", "docs/releases/SMZL_REVIEW.md",
        "start.sh", "scripts/tests/fixtures/v011-start.sh.txt", "scripts/test_premainnet_launcher.py",
        CONFIG + "ci-source-v0122.json", CONFIG + "release-candidate.json",
        CONFIG + "smzl-build-inputs.sha256", "network/src/service.rs", "network/src/peer_store.rs",
        "network/tests/p2p_integration.rs", "node/src/native/service.rs",
    }
    allowed.update("scripts/" + name + ".py" for name in (
        "build_smzl_candidate", "check_ntime_candidate_formatting", "check_v012_ntime_inventory",
        "check_v012_ntime_source", "check_v012_release", "check_v012_scope", "package_v012_candidate",
        "test_build_smzl_candidate", "test_check_v012_ntime_candidate", "test_check_v012_ntime_source",
        "test_check_v012_release", "test_package_v012_candidate", "test_smzl_launcher",
        "test_v012_crypto_profile", "test_v012_mesh", "test_v012_scope",
    ))
    fields = delta.split(b"\0")
    require(fields.pop() == b"" and len(fields) % 2 == 0, "invalid Git delta")
    for row, raw_name in zip(fields[::2], fields[1::2]):
        before, after, _, _, op = row.decode().split()
        name = raw_name.decode()
        modes = (before, after, op)
        require(modes == (":100644", "100755", "M") if name == "start.sh" else
                modes in ((":100644", "100644", "M"), (":000000", "100644", "A")),
                "unsupported mode or removal at " + name)
        require(name in allowed or re.fullmatch(r"network/src/service/[a-z0-9_]+\.rs", name),
                "outside peer maintenance scope: " + name)


def check(root, historical=False):
    base, _, head, tree, expected = profile(historical)
    require(root != ROOT and ROOT not in root.parents and root not in ROOT.parents,
            "use a separate candidate checkout")
    require(Path(git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve() == root,
            "candidate repository root required")
    check_revision(root, historical)
    # Raw NUL-delimited rows bind every status, mode, blob pair and path, including additions.
    delta = git(root, "diff-tree", "--no-commit-id", "-r", "--raw", "--no-abbrev",
                "--no-renames", "-z", base, head)
    require(sha(delta) == expected, "unreviewed maintenance delta")
    if not historical:
        check_paths(delta)
    if historical == "v0122":
        check_peer_paths(delta)
        integration = "node/src/native/service.rs"
        old = git(root, "cat-file", "blob", f"{base}:{integration}")
        line = b"    let sync_handle = service.register_protocol(NATIVE_SYNC_PROTOCOL_ID);"
        require(old.count(line) == 1 and (root / integration).read_bytes() ==
                old.replace(line, b"    service.validate_seed_context()?;\n" + line),
                "node integration must only validate the configured network before startup")
        require((root / "scripts/tests/fixtures/v011-start.sh.txt").read_bytes()
                == git(root, "cat-file", "blob", f"{base}:start.sh"), "launcher history changed")
    source_digest = check_files(root, git(root, "ls-tree", "-rz", "--full-tree", head))
    if historical is not True:
        require(source_digest == (HISTORY_122_SHA256 if historical else SOURCE_TREE_SHA256),
                "source manifest tree digest differs")
    if not historical:
        check_support(lambda name: (root / name).read_bytes())
    pins = check_boundaries(lambda name: (root / name).read_bytes(),
                            lambda name: git(root, "cat-file", "blob", f"{base}:{name}"), historical)
    check_revision(root, historical)
    label = ("historical-v0121-verification" if historical is True else
             "historical-v0122-verification" if historical else "wallet-node-distribution-only")
    return dict(scope=label, source_tree_sha256=source_digest, changed_paths=delta.count(b"\0") // 2,
                private_spend_launch_authority=False, publishable=False,
                base=base, source_head=head, source_index_tree=tree, delta_sha256=expected, cargo_lock_sha256=LOCK,
                proof_inputs=41, pins=pins, production_authorized=False, public_cutover_authorized=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--source", type=Path)
    group.add_argument("--workflow-pins", action="store_true")
    history = parser.add_mutually_exclusive_group()
    history.add_argument("--historical-v0121", dest="historical", action="store_true", default=False)
    history.add_argument("--historical-v0122", dest="historical", action="store_const", const="v0122")
    args = parser.parse_args()
    try:
        if args.workflow_pins:
            require(not args.historical, "historical pins cannot drive a workflow")
            for key, value in workflow_pins().items():
                print(f"{key}={value}")
        else:
            print(json.dumps(check(args.source.resolve(strict=True), args.historical), sort_keys=True))
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Maintenance scope rejected. {exc}")
