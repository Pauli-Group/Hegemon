#!/usr/bin/env python3
"""Check retained v0.11 control files and evidence in the v0.12 source tree."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
HELPER = "scripts/check_ntime_rolling_candidate.py"
HELPER_SHA = "5f2543fa9e2c61245f94f09c8e12eb195f167165eecbe16946cd78f3a7d12cb5"
BASE = "ad77c8d564944972b6ae5e7cab26fcf500972aff"
PINS_SHA = "931f9855e2031d391b2c08c2d27bc6a457f25d348624c5d42a30738cdc5e3667"
DISPATCH = "scripts/check_private_spend_launch_authorization.py"
ORIGINAL = "7f5265e5ddc8ec947bbc93df31df276c0fae787bfdcbc7b1e5a2547958ae60ab"
CURRENT = "8e0fdb5e6701f524f4b0a4499d57af3cb5100343b3b4463d6af5dc7b0c2a091f"
WORKFLOW = ".github/workflows/release.yml"
WORKFLOW_INSTALLER_ONLY = "5750ddaeadb9128540f2db51d7876c02095a45491b4deda8d7d3099e7d4f947f"
WORKFLOW_CURRENT = "6eed4069153bc6bee11097c6bb2ad57cbeb3a7ad0c9a9c70132d1b72ceea8b8b"
INVENTORY_STEP = (
    b"          fetch-depth: 0\n\n"
    b"      - name: Verify v0.12 source inventory and ancestry\n"
    b"        run: python3 -I -B scripts/check_v012_ntime_inventory.py\n"
)
PREPARATION = ".github/workflows/prepare-premainnet-release.yml"
# This generated companion was frozen later, in the v0.11.5 source inventory.
PREPARATION_ORIGINAL = "db92244a877156ad865023e93d99454e5ca74a925197f20961efa6d9e15cacad"
PREPARATION_RELEASE_ONLY = "e5199c1e4c7540ca2a0f916729aa240f7a34e754fefc1402c1ab2548ffc3bb32"
PREPARATION_CURRENT = "67e258c8600b1c050ff1bfd2c90b6111f4fed8b236e8584db07332d95c47d5dd"
# Frozen v0.11.5 digest and exact URL-only successor for each qualification input.
QUALIFICATION_FILES = {
    PREPARATION: (PREPARATION_ORIGINAL, PREPARATION_CURRENT),
    "scripts/prepare_premainnet_release.py": (
        "919bbbbd422f87cc22bc53dfd51979744b2a19f84e7840eed29143e8b5c85c2c",
        "989d8866ffffc168753c41ad7d0ed00360e06665eccb87363288e020d336a4d9",
    ),
    ".github/workflows/formal-crypto.yml": (
        "401e43edf1b597facd6a9362f2c5f042f2f82159143784941659b561e06eba27",
        "168933a5b074dee9c1527cd688d73c5a665ca56bf256554241e28966f065954d",
    ),
}
ELAN_ORIGINAL = b"https://elan.lean-lang.org/elan-init.sh"
ELAN_PINNED = b"https://raw.githubusercontent.com/leanprover/elan/36ddaff586712bd1b667caf5ee2a55137eb5a89a/elan-init.sh"
EVIDENCE = "release-evidence/combined-upgrade-20261108/"
# Sorted paths in BASE. Each row contains Git mode, path, size and SHA-256.
EVIDENCE_SHA = "ae8b5af91c66e7a8765590b03125d5bb858ca67de395f1fc6c781857d44f1b88"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path, directory=False):
    info = path.lstat()
    ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    require(ok and not getattr(info, "st_file_attributes", 0) & 0x400,
            f"unexpected file type or link {path}")
    return info


def historical(root):
    regular(root / "scripts", True)
    path = root / HELPER
    regular(path)
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == HELPER_SHA, "historical helper changed")
    mod = types.ModuleType("_v012_frozen_ntime")
    mod.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), mod.__dict__)
    require(mod.BASE == BASE and len(mod.IMMUTABLE) == 19
            and mod.IMMUTABLE.get(DISPATCH) == ORIGINAL
            and mod.sha(mod.canonical(mod.IMMUTABLE)) == PINS_SHA, "historical pin set differs")
    return mod


def evidence_paths(root):
    directory = root / "release-evidence"
    regular(directory, True)
    pending = [root / EVIDENCE]
    while pending:
        parent = pending.pop()
        regular(parent, True)
        for item in parent.iterdir():
            if stat.S_ISDIR(item.lstat().st_mode):
                pending.append(item)
            else:
                regular(item)
                yield item.relative_to(root).as_posix()


def installer_only_release(raw):
    """Recover the exact pre-inventory workflow used by v0.11.5 preparation."""
    previous = raw.replace(INVENTORY_STEP, b"", 1)
    require(raw.count(INVENTORY_STEP) == 1
            and hashlib.sha256(previous).hexdigest() == WORKFLOW_INSTALLER_ONLY,
            "control changed " + WORKFLOW + ": historical reconstruction differs")
    require(hashlib.sha256(raw).hexdigest() == WORKFLOW_CURRENT,
            "control changed " + WORKFLOW + ": successor digest differs")
    return previous


def verify_workflow(raw, historical_sha256, *, name=WORKFLOW):
    # Reconstruct the frozen file byte for byte, including its checksum,
    # command arguments, permissions and every other job. Never normalize YAML.
    count = 4 if name == PREPARATION else 1
    require(raw.count(ELAN_PINNED) == count and ELAN_ORIGINAL not in raw,
            "control changed " + name + ": pinned installer count differs")
    if name == WORKFLOW:
        raw = installer_only_release(raw)
    original = raw.replace(ELAN_PINNED, ELAN_ORIGINAL)
    require(hashlib.sha256(original).hexdigest() == historical_sha256
            and original.replace(ELAN_ORIGINAL, ELAN_PINNED) == raw,
            "control changed " + name + ": historical reconstruction differs")
    if name == PREPARATION:
        # Recreate the intermediate workflow with only the inherited tag step
        # updated. The other three calls come from the qualification generator.
        inherited = original.replace(ELAN_ORIGINAL, ELAN_PINNED, 1)
        require(hashlib.sha256(inherited).hexdigest() == PREPARATION_RELEASE_ONLY,
                "control changed " + name + ": inherited installer differs")
    if name != WORKFLOW:
        require(hashlib.sha256(raw).hexdigest() == QUALIFICATION_FILES[name][1],
                "control changed " + name + ": successor digest differs")


def verify_files(root, mod):
    for name, pin in mod.IMMUTABLE.items():
        if name == WORKFLOW:
            verify_workflow(mod.safe_file(root, name).read_bytes(), pin)
            continue
        expected = CURRENT if name == DISPATCH else pin
        require(mod.row(root, name)["sha256"] == expected, "control changed " + name)
    for name, (pin, _) in QUALIFICATION_FILES.items():
        verify_workflow(mod.safe_file(root, name).read_bytes(), pin, name=name)
    paths = sorted(evidence_paths(root))
    require(len(paths) == 503, "historical evidence count differs")
    rows = []
    for name in paths:
        info = regular(root / name)
        require(not info.st_mode & 0o111, "executable evidence " + name)
        rows.append(dict(mod.row(root, name), mode="100644"))
    require(mod.sha(mod.canonical(rows)) == EVIDENCE_SHA, "historical evidence digest differs")
    return paths


def verify(root=ROOT):
    root = Path(root).resolve(strict=True)
    mod = historical(root)
    paths = verify_files(root, mod)
    # Check the index mode as well as the working copy, including on Windows.
    indexed = mod.git(root, "ls-files", "--stage", "-z", "--", EVIDENCE)
    entries = [entry.split(b"\t", 1) for entry in indexed.split(b"\0") if entry]
    require(sorted(name.decode() for _, name in entries) == paths and
            all(meta.startswith(b"100644 ") and meta.endswith(b" 0") for meta, _ in entries),
            "historical evidence index differs")
    shallow = mod.git(root, "rev-parse", "--is-shallow-repository").strip()
    require(shallow in (b"true", b"false"), "unknown Git history")
    # A depth-one checkout must satisfy the same retained file pins above.
    # Check every original Git blob as well when the base is present locally.
    known = subprocess.run(["git", "-C", str(root), "cat-file", "-e", BASE + "^{commit}"],
                           env=dict(os.environ, GIT_NO_LAZY_FETCH="1"), timeout=30,
                           capture_output=True, check=False)
    if known.returncode:
        require(shallow == b"true", "missing historical base in full checkout")
        history = "shallow-pins"
    else:
        tree = mod.base_tree(root)
        if shallow == b"false":
            mod.git(root, "merge-base", "--is-ancestor", BASE, "HEAD")
        require(sorted(n for n in tree if n.startswith(EVIDENCE)) == paths,
                "historical evidence path set differs")
        for name, pin in mod.IMMUTABLE.items():
            require(name in tree and mod.sha(mod.git(root, "show", BASE + ":" + name)) == pin,
                    "original control changed " + name)
        for name in paths:
            data = mod.safe_file(root, name).read_bytes()
            oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            require(tree[name] == ("100644", oid), "original blob differs " + name)
        history = "base-blobs" if shallow == b"true" else "base-blobs-and-ancestry"
    return {"schema": "hegemon.v012.inherited-files.v1", "base": BASE, "history": history,
            "historical_controls_sha256": PINS_SHA, "fixed": 17,
            "dispatch_before": ORIGINAL, "dispatch_current": CURRENT,
            "workflow_before": mod.IMMUTABLE[WORKFLOW], "workflow_current": WORKFLOW_CURRENT,
            "preparation_before": PREPARATION_ORIGINAL, "preparation_current": PREPARATION_CURRENT,
            "evidence_files": len(paths), "evidence_sha256": EVIDENCE_SHA}


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 1, "no arguments expected")
        print(json.dumps(verify(), sort_keys=True))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"v0.12 inherited files rejected. {exc}")
