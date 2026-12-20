#!/usr/bin/env python3
"""Check the exact v0.12.2 peer maintenance source or recheck the archived v0.12.1 release."""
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
BASE = "fa352159eff9822ae7bb9942c8fc14da84a3fbcd"
IMPLEMENTATION = "7ced9e07c98e228caa5357018ca4f6871a79d7b4"
HEAD = "86b7e5e8dd8f126a7d437acbc8e3eb60d92f8f38"
TREE = "28127151d9a5e14010ec7ae13ad706d3f506f82e"
DELTA = "b39d5134857484803d8177a2dd0a2ac48817e96328daf8ca7ea75f96541d7464"
SOURCE_TREE_SHA256 = "5ea0cfd7ad562afc748b7e2fd6ab2bb16413339e432fac050ab4ba94bbde8f64"
NETWORK_COUNT = "145"
# Explicit historical verification only. Build and publish always select the active profile.
HISTORY = ("539c6c30def0f287e53eba093bc313dddbd3da48",
           "8f26c30f48e6d7467f0a92a6c2249de0e910893b", BASE,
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
         ".github/workflows/release.yml", "scripts/check_ci_release_gate_policy.py",
         "scripts/check_private_spend_launch_authorization.py", "scripts/v012_authorization.py")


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
    require(all(re.fullmatch("[0-9a-f]{40}", value) for value in (BASE, IMPLEMENTATION, HEAD, TREE))
            and all(re.fullmatch("[0-9a-f]{64}", value) for value in (DELTA, SOURCE_TREE_SHA256))
            and re.fullmatch("[1-9][0-9]*", NETWORK_COUNT), "incomplete maintenance pins")
    return dict(source_sha=HEAD, source_tree=TREE, source_digest=SOURCE_TREE_SHA256,
                network_count=NETWORK_COUNT)


def check_revision(root, historical=False):
    base, implementation, head, tree, _ = HISTORY if historical else (BASE, IMPLEMENTATION, HEAD, TREE, DELTA)
    # Depth three contains the frozen inventory, implementation and published baseline.
    revisions = git(root, "rev-parse", "HEAD", "HEAD^{tree}", "HEAD^", "HEAD^^")
    require(revisions.decode().splitlines() == [head, tree, implementation, base],
            "wrong maintenance commit, tree or parent chain")
    require(not git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all"),
            "dirty candidate checkout")


def check_files(root, entries):
    # Check even tracked files hidden by index flags. Windows stores the execute bit in Git.
    for row in entries.removesuffix(b"\0").split(b"\0"):
        header, name = row.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        path = root / name.decode()
        info = path.lstat()
        require(kind == "blob" and mode in ("100644", "100755") and stat.S_ISREG(info.st_mode)
                and path.resolve(strict=True) == path
                and (os.name == "nt" or bool(info.st_mode & stat.S_IXUSR) == (mode == "100755")),
                f"file type or mode mismatch at {path}")
        digest = hashlib.sha1(f"blob {info.st_size}\0".encode())
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        require(digest.hexdigest() == oid, f"tracked bytes differ at {path}")


def check_boundaries(read, previous, historical=False):
    old, new = (b'"0.12.0"', b'"0.12.1"') if historical else (b'"0.12.1"', b'"0.12.2"')
    for name in LABEL_ONLY:
        before = previous(name)
        require(before.count(old) == 1 and
                read(name) == before.replace(old, new), f"non-label edit at {name}")
    for name in FIXED:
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


def check_paths(delta):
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
    base, _, head, tree, expected = HISTORY if historical else (BASE, IMPLEMENTATION, HEAD, TREE, DELTA)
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
        integration = "node/src/native/service.rs"
        old = git(root, "cat-file", "blob", f"{base}:{integration}")
        line = b"    let sync_handle = service.register_protocol(NATIVE_SYNC_PROTOCOL_ID);"
        require(old.count(line) == 1 and (root / integration).read_bytes() ==
                old.replace(line, b"    service.validate_seed_context()?;\n" + line),
                "node integration must only validate the configured network before startup")
        require((root / "scripts/tests/fixtures/v011-start.sh.txt").read_bytes()
                == git(root, "cat-file", "blob", f"{base}:start.sh"), "launcher history changed")
    check_files(root, git(root, "ls-tree", "-rz", "--full-tree", head))
    pins = check_boundaries(lambda name: (root / name).read_bytes(),
                            lambda name: git(root, "cat-file", "blob", f"{base}:{name}"), historical)
    check_revision(root, historical)
    return dict(scope="historical-v0121-verification" if historical else "p2p-distribution-only",
                base=base, source_head=head, source_index_tree=tree, delta_sha256=expected, cargo_lock_sha256=LOCK,
                proof_inputs=41, pins=pins, production_authorized=False, public_cutover_authorized=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--source", type=Path)
    group.add_argument("--workflow-pins", action="store_true")
    parser.add_argument("--historical-v0121", action="store_true")
    args = parser.parse_args()
    try:
        if args.workflow_pins:
            require(not args.historical_v0121, "historical pins cannot drive a workflow")
            for key, value in workflow_pins().items():
                print(f"{key}={value}")
        else:
            print(json.dumps(check(args.source.resolve(strict=True), args.historical_v0121), sort_keys=True))
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Maintenance scope rejected. {exc}")
