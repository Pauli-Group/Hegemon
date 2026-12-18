#!/usr/bin/env python3
"""Replay only the frozen v0.11.5 nTime source checks. Grants no v0.12 credit.

Requires local Git history. The caller names all three historical scripts in
order. No revisions, arbitrary commands, source overrides or output paths.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = "ad77c8d564944972b6ae5e7cab26fcf500972aff"
SUBJECT = "311214bae54f7f36323c8fcf62da077e25e4f737"
TREE = "18e557d5effcc31d3df4f52848644ec9d5c111c3"
RECEIPT_COMMIT = "9905f68ab4f50ca06e2552d8a9113f34e6d035d4"
RECEIPT = "config/v0115-release-artifacts.json"
CANDIDATE = "config/ntime-rolling-candidate-v0115.json"
RECEIPT_SHA = "71d7b672db6f1e0f6194fd45d7799266dde816ffec10313e25a71e6c65f6038c"
CANDIDATE_SHA = "c72adb6a5605f8ba219efe42ca9da5b460084ed3de2e8c53806b4389445a39f9"
INVENTORY_SHA = "09f6082664bb55a77b630ad5758d2066b4978d5a2c4c9da08aafd319b15f3ee5"
LISTING_SHA = "7686f1b17316d136b90c50ba8518807e7c92102fb5d89c196bb6903216690ede"
WORKFLOW = ".github/workflows/ntime-rolling.yml"
# Original file, line, script and exact unittest count (None for JSON).
CHECKS = (
    (WORKFLOW, 54, "scripts/test_check_ntime_rolling_source.py", 11),
    (WORKFLOW, 55, "scripts/check_ntime_rolling_source.py", None),
    ("scripts/check-core.sh", 91, "scripts/test_check_ntime_rolling_candidate.py", 19),
)
DENIED = (
    "mainnet_authorized", "activation_authorized", "physical_asic_qualified",
    "deployment_verified", "behavior_verified", "rules_preimage_hash_verified",
    "release_artifacts_qualified",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(rows):
    return sha(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode())


def parse(data):
    def unique(pairs):
        require(len(pairs) == len(dict(pairs)), "duplicate JSON key")
        return dict(pairs)

    return json.loads(data, object_pairs_hook=unique)


def offline_environment(tmp):
    git = shutil.which("git")
    require(git, "git is required")
    for name in ("home", "tmp", "empty-template"):
        (tmp / name).mkdir()
    paths = [str(Path(sys.executable).parent), str(Path(git).parent), "/usr/bin", "/bin"]
    return dict(
        HOME=str(tmp / "home"), TMPDIR=str(tmp / "tmp"), PATH=os.pathsep.join(paths),
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
        GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="", CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
        PYTHONDONTWRITEBYTECODE="1", RAYON_NUM_THREADS="1",
    )


def git(env, *args, cwd=ROOT):
    command = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args]
    return subprocess.check_output(command, env=env, cwd=cwd, timeout=100)


def verify_pins(env):
    # The record-only successor identifies the build source, not its own tree.
    heads = git(env, "rev-parse", SUBJECT + "^{tree}", RECEIPT_COMMIT + "^")
    require(heads.decode().splitlines() == [TREE, SUBJECT], "wrong tree or receipt parent")
    git(env, "merge-base", "--is-ancestor", BASE, SUBJECT)
    delta = git(env, "diff", "--name-only", SUBJECT, RECEIPT_COMMIT)
    require(delta.decode().splitlines() == [RECEIPT], "non-receipt changes in successor")
    receipt = git(env, "show", f"{RECEIPT_COMMIT}:{RECEIPT}")
    candidate = git(env, "show", f"{SUBJECT}:{CANDIDATE}")
    require(sha(receipt) == RECEIPT_SHA, "wrong historical receipt")
    require(sha(candidate) == CANDIDATE_SHA, "wrong frozen candidate")
    record, config = parse(receipt), parse(candidate)
    require(record["status"] == "accepted" and record["build_index_tree"] == TREE
            and record["release_source_head"] == record["build_source_head"]
            == record["ci_preparation"]["head_sha"] == SUBJECT, "source binding mismatch")
    require(config["status"] == "frozen" and config["baseline_commit"] == BASE,
            "wrong candidate status or baseline")
    for item in (record, config):
        require(all(v is False for v in item["boundaries"].values()), "unexpected authority")
    proof = config["proof_identity"]
    inventory = config["source_inventory"]
    require(len(inventory) == 7057 and len(config["reviewed_delta"]) == 60
            and len(proof["source_inputs"]) == 41, "wrong inventory, delta or proof count")
    require(digest(inventory) == config["source_inventory_sha256"] == INVENTORY_SHA,
            "inventory hash mismatch")
    lock = git(env, "show", f"{SUBJECT}:Cargo.lock")
    require(sha(lock) == record["cargo_lock_sha256"] == proof["cargo_lock_sha256"],
            "lockfile mismatch")
    return config


def entries(raw, expected):
    rows = {}
    for line in raw.rstrip(b"\0").split(b"\0"):
        metadata, path = line.decode().split("\t", 1)
        fields = metadata.split()
        mode, kind, oid = fields if expected == "blob" else (fields[0], fields[2], fields[1])
        require(kind == expected and mode in ("100644", "100755"), f"wrong mode/stage {path}")
        require(path not in rows and not {"", ".git", "..", "."}.intersection(path.split("/")),
                f"invalid path {path}")
        rows[path] = (mode, oid)
    require(len(rows) == 7083, "incomplete historical tree or index")
    return rows


def extract(env, source, rows):
    command = ["git", "archive", "--format=tar", SUBJECT]
    with subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=1024 * 1024) as archive:
            for member in archive:
                require(member.isdir() or (member.isfile() and member.name in rows),
                        f"unexpected archive entry {member.name}")
                archive.extract(member, path=source, filter="data")
        proc.stdout.read()
        require(proc.wait(timeout=10) == 0, "git archive failed")


def verify_archive(source, rows, config):
    observed = set()
    for path in source.rglob("*"):
        require(not path.is_symlink() and (path.is_file() or path.is_dir()), f"unsafe {path}")
        if path.is_file():
            observed.add(path.relative_to(source).as_posix())
    require(observed == rows.keys(), "unexpected or missing archived files")
    listing = []
    for name, (mode, oid) in rows.items():
        path = source / name
        data = path.read_bytes()
        require((mode == "100755") == bool(path.stat().st_mode & 0o111), f"mode drift {name}")
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(blob == oid, f"blob mismatch {name}")
        listing.append(dict(path=name, mode=mode, bytes=len(data), sha256=sha(data)))
    require(digest(listing) == LISTING_SHA, "complete archive hash mismatch")
    # Compare the historical inventory separately from the full archive above.
    scoped = {r["path"]: r for r in listing if r["path"] not in (CANDIDATE, RECEIPT)
              and not r["path"].startswith("release-evidence/ntime-rolling-v0115/")}
    require(scoped == {r["path"]: r for r in config["source_inventory"]},
            "frozen source inventory does not match archive")


def isolated_view(env, tmp, source):
    # Only the private bare directory has a detached HEAD and index. The shared
    # repository supplies objects without receiving any ref or checkout writes.
    metadata = tmp / "objects.git"
    git(env, "init", "--quiet", "--bare", "--object-format=sha1",
        f"--template={tmp / 'empty-template'}", str(metadata), cwd=tmp)
    objects = Path(git(env, "rev-parse", "--path-format=absolute", "--git-path",
                       "objects").decode().strip())
    require(objects.is_dir() and os.pathsep not in str(objects), "invalid local object path")
    view = dict(env, GIT_DIR=str(metadata), GIT_INDEX_FILE=str(tmp / "subject.index"),
                GIT_ALTERNATE_OBJECT_DIRECTORIES=str(objects))
    git(view, "update-ref", "--no-deref", "HEAD", SUBJECT, cwd=tmp)
    git(view, "read-tree", SUBJECT, cwd=tmp)
    view["GIT_WORK_TREE"] = str(source)
    return view


def verify_view(view, source, rows):
    def local(*args):
        return git(view, *args, cwd=source)

    heads = local("rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    require(heads == [SUBJECT, TREE], "historical HEAD or tree mismatch")
    local("merge-base", "--is-ancestor", BASE, "HEAD")
    require(not local("status", "--porcelain", "--untracked-files=all"), "dirty archive")
    require(entries(local("ls-files", "--stage", "-z"), "0") == rows, "index mismatch")
    require(not (source / ".git").exists(), "unexpected archive metadata")


def run_check(view, source, config, script, check):
    workflow, line, expected, count = check
    argv = ["python3", "-I", "-B", script]
    original = (source / workflow).read_text().splitlines()[line - 1].split()
    require(script == expected and argv == original, f"invocation drift {workflow}:{line}")
    print(f"Historical {SUBJECT} {workflow}:{line} {' '.join(argv)}", flush=True)
    proc = subprocess.run(argv, cwd=source, env=view, capture_output=True, timeout=105)
    sys.stdout.buffer.write(proc.stdout)
    sys.stdout.flush()
    sys.stderr.buffer.write(proc.stderr)
    sys.stderr.flush()
    proc.check_returncode()
    if count is not None:
        pattern = rf"(?m)^Ran {count} tests in [0-9.]+s\s+OK\s*\Z"
        require(re.search(pattern, proc.stderr.decode()) and b"skipped" not in proc.stderr,
                f"{script} must run and pass all {count} tests")
    else:
        report = parse(proc.stdout)
        proof = config["proof_identity"]
        require(report["scope"] == "source-preparation-only"
                and report["software_version"] == "0.11.5"
                and report["proof_source_input_count"] == 41
                and report["proof_relation_digest"] == proof["relation_digest"]
                and report["cargo_lock_sha256"] == proof["cargo_lock_sha256"]
                and all(report[key] is False for key in DENIED), "unexpected source result")
    return dict(argv=argv, workflow=workflow, line=line, tests_expected=count,
                script_sha256=sha((source / script).read_bytes()),
                workflow_sha256=sha((source / workflow).read_bytes()),
                stdout_sha256=sha(proc.stdout), stderr_sha256=sha(proc.stderr), exit=0)


def main(args):
    scripts = [check[2] for check in CHECKS]
    require(args == scripts, "expected these exact arguments in order: " + " ".join(scripts))
    require(sys.version_info >= (3, 11) and hasattr(tarfile, "data_filter"),
            "requires Python 3.11+ with tarfile data filter support")
    base = Path(tempfile.gettempdir()).resolve()
    require(not base.is_relative_to(ROOT), "system temporary directory inside checkout")
    with tempfile.TemporaryDirectory(prefix="ntime-history-", dir=base) as name:
        tmp = Path(name)
        source = tmp / "archive"
        source.mkdir()
        env = offline_environment(tmp)
        config = verify_pins(env)
        rows = entries(git(env, "ls-tree", "-rz", "--full-tree", SUBJECT), "blob")
        extract(env, source, rows)
        verify_archive(source, rows, config)
        view = isolated_view(env, tmp, source)
        verify_view(view, source, rows)
        results = []
        for script, check in zip(args, CHECKS, strict=True):
            results.append(run_check(view, source, config, script, check))
            verify_view(view, source, rows)
        verify_archive(source, rows, config)
    print(json.dumps(dict(
        scope="historical v0.11.5 pre-mainnet source only", authority=False, v012_credit=False,
        subject=SUBJECT, tree=TREE, baseline=BASE, source_receipt_commit=RECEIPT_COMMIT,
        receipt_sha256=RECEIPT_SHA, config_sha256=CANDIDATE_SHA, full_listing_sha256=LISTING_SHA,
        source_inventory_sha256=INVENTORY_SHA, source_inventory_count=7057, total_git_blobs=7083,
        reviewed_deltas=60, proof_inputs=41, archive_unchanged=True, index_matches_subject=True,
        commands=results, all_three_verified=True,
    ), sort_keys=True))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, IndexError, tarfile.TarError,
            subprocess.SubprocessError) as exc:
        raise SystemExit(f"v0.11.5 historical source verification failed: {exc}") from exc
