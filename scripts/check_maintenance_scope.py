#!/usr/bin/env python3
"""Check the exact v0.12.1 wallet and peer distribution source from a separate controller."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = "539c6c30def0f287e53eba093bc313dddbd3da48"
IMPLEMENTATION = "8f26c30f48e6d7467f0a92a6c2249de0e910893b"
HEAD = "fa352159eff9822ae7bb9942c8fc14da84a3fbcd"
TREE = "58f07838f17b9592ae8dee1f5a533b4aab4e6692"
DELTA = "bb27a80403c46bef9197922341526632e92db5b6e8c6567f190b59249a75c0d2"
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


def check_revision(root):
    # Depth three contains the frozen inventory, implementation and published baseline.
    revisions = git(root, "rev-parse", "HEAD", "HEAD^{tree}", "HEAD^", "HEAD^^")
    require(revisions.decode().splitlines() == [HEAD, TREE, IMPLEMENTATION, BASE],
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


def check_boundaries(read, previous):
    for name in LABEL_ONLY:
        before = previous(name)
        require(before.count(b'"0.12.0"') == 1 and
                read(name) == before.replace(b'"0.12.0"', b'"0.12.1"'), f"non-label edit at {name}")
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


def check(root):
    require(root != ROOT and ROOT not in root.parents and root not in ROOT.parents,
            "use a separate candidate checkout")
    require(Path(git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve() == root,
            "candidate repository root required")
    check_revision(root)
    # Raw NUL-delimited rows bind every status, mode, blob pair and path, including additions.
    delta = git(root, "diff-tree", "--no-commit-id", "-r", "--raw", "--no-abbrev",
                "--no-renames", "-z", BASE, HEAD)
    require(sha(delta) == DELTA, "unreviewed maintenance delta")
    check_files(root, git(root, "ls-tree", "-rz", "--full-tree", HEAD))
    pins = check_boundaries(lambda name: (root / name).read_bytes(),
                            lambda name: git(root, "cat-file", "blob", f"{BASE}:{name}"))
    check_revision(root)
    return dict(scope="wallet-and-p2p-distribution-only", base=BASE, source_head=HEAD,
                source_index_tree=TREE, delta_sha256=DELTA, cargo_lock_sha256=LOCK,
                proof_inputs=41, pins=pins, production_authorized=False, public_cutover_authorized=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", type=Path, required=True)
    try:
        print(json.dumps(check(parser.parse_args().source.resolve(strict=True)), sort_keys=True))
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Maintenance scope rejected. {exc}")
