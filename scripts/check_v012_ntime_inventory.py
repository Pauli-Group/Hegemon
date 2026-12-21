#!/usr/bin/env python3
"""Measure a committed CI implementation or check its one-file inventory commit.

The lock records reproducibility only. It cannot grant review or release authority.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
LOCK = "config/mainnet/0.12/ci-maintenance-v0123.json"
NATIVE = "config/mainnet/0.12/smzl-build-inputs.sha256"
CHECKER = "scripts/check_v012_release.py"
RECORDS = "release-evidence/v0.12-production/"
INDEX = RECORDS + "review.json"
EMPTY_SLOT = b"INDEPENDENT_APPROVAL_SHA256 = None"
SLOT = re.compile(rb'^INDEPENDENT_APPROVAL_SHA256 = (None|"[0-9a-f]{64}")$', re.M)
PARENT = "b15dc1ef0cabdbcfbb4b07b7380cd0b10cac3a0e"
# The release checker pins the contract, which pins this inventory through
# check_v012_scope. Normalize just that one line to avoid a hash cycle.
CHECKER_NORMALIZED = "01c079f71e337061ca8b92f9e3e9ca61784b5457a36b9d0e6eb95819f46ee422"
AUTHORIZATION = "6bc8345215a681e81fb1a3d97ae65bcf76259a98c60497b699a948deeba25061"
MAINTENANCE = "6d015f9228a1a659d252931b76219b5a9932d998cf3e0840be796d79516ee928"
ISOLATED = "ea728d787b9fb92185a32685457519c9ce8d953813abf973358c48e6a20731e6"
REWARD = "109aacf22bf057b71357e415638fd07197067b10f81b4490774e136bc0c78f57"
FROZEN = "311214bae54f7f36323c8fcf62da077e25e4f737"
BASE = "ad77c8d564944972b6ae5e7cab26fcf500972aff"
PREVIOUS = {
    "node/src/native/launch_v8_verifier.rs": "50755fcf033e4bc2c3bf2f1343dbfc123aba23aab625dfcc9ee7dd818bee5de4",
    "node/src/native/launch_v8_verifier/historical_smzl.rs": "5ebb9125e2f95b6b18f11e57a8eff596bdc5364c6d8a0e571bf52a37c2067746",
    "node/src/native/network_profile.rs": "a3b6dd28180eeba9862676b81485c4c080f62fb4c52e36a92387134c594272aa",
    ".github/workflows/ntime-rolling.yml": "38f1fdf5826fda92ae13485422e7bd21de8714428d0ccc2d409dc4a37b77dc63",
    "scripts/check-core.sh": "d43ae4f5f11c5302e42f23d18d8c577e6f4279456f9ca2fec2be4dfe0de14abb",
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(ROOT), *args],
                                   stdin=subprocess.DEVNULL, timeout=120)


def commit(oid):
    require(re.fullmatch("[0-9a-f]{40}", oid), "full Git commit required")
    body = git("cat-file", "commit", oid)
    require(hashlib.sha1(b"commit %d\0" % len(body) + body).hexdigest() == oid, "invalid commit")
    headers = body.split(b"\n\n", 1)[0]
    return (re.match(rb"tree ([0-9a-f]{40})\n", headers)[1].decode(),
            [p.decode() for p in re.findall(rb"^parent ([0-9a-f]{40})$", headers, re.M)])


def parent_of_submission(ref):
    tree, parents = commit(ref)
    if len(parents) == 2:
        submitted, parents = commit(parents[1])
        require(submitted == tree, "merge changed the submitted tree")
    require(len(parents) == 1, "one direct submitted commit required")
    return parents[0]


def decision_files(diff):
    parts = diff.split(b"\0")
    require(parts.pop() == b"" and len(parts) % 2 == 0, "invalid decision changes")
    paths = set()
    for raw, name in zip(parts[::2], parts[1::2]):
        before, after, _, _, op = raw.decode().split()
        name = name.decode()
        require(after == "100644" and name not in paths, "decision file mode or duplicate")
        if name == CHECKER:
            require((before, op) == (":100644", "M"), "checker must be modified in place")
        else:
            require((before, op) == (":000000", "A") and name.startswith(RECORDS)
                    and re.fullmatch(r"[a-zA-Z0-9_-]+\.(?:json|bin|log)", name[len(RECORDS):]),
                    "unexpected decision change")
        paths.add(name)
    require({CHECKER, INDEX} <= paths, "incomplete decision change")
    return paths - {CHECKER}


def implementation(head, measuring):
    files = set()
    if measuring:
        first = head
    else:
        locked = head
        first = parent_of_submission(locked)
        if git("ls-tree", first, "--", LOCK):
            locked = first
            files = decision_files(git("diff-tree", "--no-commit-id", "--no-renames", "-r",
                                       "--raw", "--no-abbrev", "-z", locked, head))
            first = parent_of_submission(locked)
        change = git("diff-tree", "--no-commit-id", "--no-renames", "-r", "--name-status",
                     "-z", first, locked)
        require(change == b"A\0" + LOCK.encode() + b"\0", "only the inventory addition is allowed")
    first_tree, prior = commit(first)
    require(prior == [PARENT], "implementation must directly follow the pinned parent")
    require(not git("ls-tree", first, "--", LOCK, RECORDS.rstrip("/")),
            "implementation already contains lock or decision material")
    require(not git("diff-tree", "--no-renames", "--diff-filter=D", "-r", PARENT, first),
            "implementation removed an existing file")
    return first, first_tree, files


def scope_module(first):
    name = "scripts/check_v012_scope.py"
    path = ROOT / name
    raw = git("show", first + ":" + name)
    contract = json.loads(git("show", first + ":config/mainnet/0.12/release-candidate.json"))
    require(path.resolve() == path and raw == path.read_bytes()
            and sha(raw) == contract["controls"][name], "scope helper differs")
    mod = types.ModuleType("_ci_scope")
    mod.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), mod.__dict__)
    return mod


def tracked(ref, m):
    rows = {}
    for item in git("ls-tree", "-rz", "--full-tree", ref).split(b"\0"):
        if item:
            info, raw = item.split(b"\t", 1)
            mode, kind, oid = info.decode().split()
            name = raw.decode()
            require(kind == "blob" and mode in ("100644", "100755") and name not in rows,
                    "non-regular Git tree")
            if m.owned(name):
                rows[name] = (mode, oid)
    return rows


def direct(before, after, rows):
    require(before.keys() <= after.keys() and set(after) == {r["path"] for r in rows},
            "missing or additional historical paths")
    changes = []
    for row in rows:
        name = row["path"]
        mode, oid = before.get(name, (None, None))
        require(row["mode"] == after[name][0], "mode differs")
        if (mode, oid) != after[name]:
            changes.append(dict(path=name, before_mode=mode, after_mode=row["mode"],
                                before_sha256=sha(git("cat-file", "blob", oid)) if oid else None,
                                after_sha256=row["sha256"], bytes=row["bytes"]))
    return changes


def checked_lock(raw, observed):
    require(raw == canonical(observed), "CI inventory differs from measured implementation")


def native_inputs(previous, rows):
    """Keep every v0.12.2 native path and include all node and wallet Rust sources."""
    names = {line.split("  ", 1)[1] for line in previous.decode().splitlines()}
    current = {r["path"]: r["sha256"] for r in rows}
    names.update(name for name in current if name.startswith(("node/", "wallet/", "walletd/"))
                 and name.endswith(".rs"))
    require(names <= current.keys(), "a previous native input is missing")
    return "".join(f"{current[name]}  {name}\n" for name in sorted(names)).encode()


def check_slot(original, active, trust):
    require(SLOT.findall(original) == [b"None"] and original.count(EMPTY_SLOT) == 1
            and trust != "0" * 64 and re.fullmatch("[0-9a-f]{64}", trust)
            and active == original.replace(EMPTY_SLOT, b'INDEPENDENT_APPROVAL_SHA256 = "' +
                                           trust.encode() + b'"'), "unexpected decision slot change")


def implementation_rows(snapshot, first, files, m):
    live = snapshot["source_inventory"]
    original = git("show", first + ":" + CHECKER)
    native = git("show", PARENT + ":" + NATIVE)
    require(git("show", first + ":" + NATIVE) == native == native_inputs(native, live),
            "maintenance native source inventory differs")
    binding = b'CONTRACT_SHA256 = "' + snapshot["contract_sha256"].encode() + b'"'
    normalized, count = re.subn(rb'^CONTRACT_SHA256 = "[a-f0-9]{64}"$',
                                b'CONTRACT_SHA256 = None', original, flags=re.M)
    require(count == 1 and binding in original and sha(normalized) == CHECKER_NORMALIZED,
            "maintenance checker differs")
    for path, expected in (("scripts/v012_authorization.py", AUTHORIZATION),
                           ("scripts/v012_maintenance.py", MAINTENANCE),
                           ("scripts/v012_reward.py", REWARD),
                           ("scripts/v012_isolated.py", ISOLATED)):
        require(sha(m.safe_file(ROOT, path).read_bytes()) == expected,
                "authorization logic changed " + path)
    require(SLOT.findall(original) == [b"None"] and original.count(EMPTY_SLOT) == 1,
            "implementation must have no approval")
    require({r["path"] for r in live if r["path"].startswith(RECORDS)} == files,
            "decision paths differ")
    if not files:
        return live
    trust = sha(m.safe_file(ROOT, INDEX).read_bytes())
    check_slot(original, m.safe_file(ROOT, CHECKER).read_bytes(), trust)
    # Git proved that the lock tree and this tree differ only at the single
    # slot and the listed additions. The production gate must independently
    # reconstruct this projection and consume every record in the closure.
    frozen = {r["path"]: [r["mode"], r["sha256"]] for r in live + snapshot["historical_records"]
              if r["path"] not in files}
    frozen[CHECKER] = ["100644", sha(original)]
    projection = sha(m.canonical(frozen))
    output = subprocess.check_output([sys.executable, "-I", "-B", CHECKER, "authorize",
                                      "--require-authorized"], cwd=ROOT,
                                     stdin=subprocess.DEVNULL, timeout=300)
    actual = m.strict_json(output)
    expected = dict(schema="hegemon.smzl.authorization.v1", review_sha256=trust,
                    source_projection_sha256=projection, source_authorized=True,
                    identity=m.strict_json(m.safe_file(ROOT, "config/mainnet/0.12/smzl.pins.json").read_bytes()),
                    artifact_authorized=False, public_cutover_authorized=False,
                    **{k: snapshot[k] for k in ("source_head", "source_index_tree", "source_tree_sha256")})
    schema = m.strict_json(m.safe_file(ROOT, INDEX).read_bytes())["schema"]
    if schema == "hegemon.smzl.maintenance-evidence.v1":
        expected.update(schema="hegemon.smzl.maintenance-authorization.v1", treasury_custody_verified=False)
    else:
        require(schema == "hegemon.smzl.production-evidence.v1", "unknown policy")
    require(canonical(actual) == canonical(expected), "production source decision differs")
    return [dict(r, bytes=len(original), sha256=sha(original)) if r["path"] == CHECKER else r
            for r in live if r["path"] not in files]


def inspect(measuring):
    os.environ.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    require(Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() == ROOT,
            "wrong checkout root")
    require(git("rev-parse", "--is-shallow-repository").strip() == b"false", "full history required")
    grafts = git("rev-parse", "--path-format=absolute", "--git-path", "info/grafts").decode().strip()
    require("GIT_GRAFT_FILE" not in os.environ and not os.path.lexists(grafts), "grafted history")
    head = git("rev-parse", "HEAD").decode().strip()
    first, first_tree, files = implementation(head, measuring)
    for older, newer in ((BASE, FROZEN), (FROZEN, PARENT)):
        git("merge-base", "--is-ancestor", older, newer)
    for name, digest in PREVIOUS.items():
        require(sha(git("show", PARENT + ":" + name)) == digest, "previous CI entry differs")
    scope = scope_module(first)
    gate, m = scope.helpers(ROOT)
    require(PREVIOUS.keys() <= scope.FIXED.keys(), "missing current CI controls")
    require(m.BASE == BASE and gate.verify(ROOT)["history"] == "base-blobs-and-ancestry",
            "full original evidence and ancestry required")
    frozen = m.load_config(ROOT)
    require(git("show", FROZEN + ":" + m.CONFIG) == m.safe_file(ROOT, m.CONFIG).read_bytes(),
            "historical candidate configuration differs")
    historical = frozen["source_inventory"]
    base = tracked(BASE, m)
    old = tracked(FROZEN, m)
    current = tracked(first, m)
    require(len(base) == 7031 and len(historical) == 7057
            and direct(base, old, historical) == frozen["reviewed_delta"],
            "historical direct comparison differs")
    snapshot = scope.snapshot(ROOT, include_rows=True)
    require(snapshot["source_head"] == head and snapshot["proof_source_input_count"] == 41
            and all(snapshot[k] is False for k in (*m.BOUNDARIES, "behavior_verified",
                    "rules_preimage_hash_verified", "release_artifacts_qualified")), "scope differs")
    live = snapshot["source_inventory"]
    rows = [r for r in implementation_rows(snapshot, first, files, m) if r["path"] != LOCK]
    require(len(live) - len(rows) == int(not measuring) + len(files), "unexpected lock presence")
    delta = scope.delta(m, historical, rows)
    changes = direct(base, current, rows)
    result = dict(schema="hegemon.smzl.ci-inventory.v1", scope="source-measurement-only",
                  implementation_head=first, implementation_tree=first_tree, parent=PARENT,
                  historical_head=FROZEN, historical_count=len(historical),
                  historical_inventory_sha256=frozen["source_inventory_sha256"],
                  source_count=len(rows), source_inventory_sha256=sha(m.canonical(rows)),
                  excluded_count=snapshot["excluded_count"], excluded_sha256=snapshot["excluded_sha256"],
                  delta_count=len(delta), delta_sha256=sha(m.canonical(delta)),
                  additions=sum(c["before"] is None for c in delta), removals=0,
                  direct_base=BASE, direct_count=len(changes), direct_sha256=sha(m.canonical(changes)),
                  review_granted=False, publishable=False, release_artifacts_qualified=False,
                  behavior_verified=False, rules_preimage_hash_verified=False, **m.BOUNDARIES)
    if not measuring:
        path = m.safe_file(ROOT, LOCK)
        require(path.stat().st_size <= 8192 and git("ls-tree", head, "--", LOCK).startswith(b"100644 blob "),
                "inventory must be a small regular non-executable file")
        checked_lock(git("show", head + ":" + LOCK), result)
        checked_lock(path.read_bytes(), result)
    require(m.inventory(ROOT) == live and all(
        m.row(ROOT, r["path"]) == {k: r[k] for k in ("bytes", "path", "sha256")}
        for r in snapshot["historical_records"]), "source changed during verification")
    require(git("rev-parse", "HEAD").decode().strip() == head
            and not git("diff-index", "--cached", "--name-only", head, "--"), "source changed")
    return result


def measure():
    return inspect(True)


def verify():
    return inspect(False)


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in ([], ["--measure"]), "use no arguments or --measure")
        sys.stdout.buffer.write(canonical(measure() if sys.argv[1:] else verify()))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit("CI inventory rejected. " + str(exc))
