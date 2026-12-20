#!/usr/bin/env python3
"""Download one successful release matrix and verify the exact products it tested."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble_maintenance as assembly
import check_maintenance_scope as scope

BUILD_REPO = "Pauli-Group/Hegemon"
WORKFLOW = ".github/workflows/release-maintenance.yml"
CONTROLLER = "4ec1dc908bcf04f6cfdf8d76f7528b1d23b130a6"
LABELS = set(assembly.companion.base.PLATFORMS)
BRANCH = "codex/maintenance-release"
require = scope.require


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", "repos/" + BUILD_REPO + "/" + path],
                                               timeout=90))


def verify_run(run, jobs, artifacts, run_id):
    require(run["id"] == run_id and run["head_sha"] == CONTROLLER
            and run["head_branch"] == BRANCH and run["path"] == WORKFLOW
            and run["event"] in ("push", "workflow_dispatch") and run["run_attempt"] == 1
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == BUILD_REPO
            and run["status"] == "completed" and run["conclusion"] == "success",
            "expected one successful run at the reviewed maintenance controller")
    require(len(jobs) == len(LABELS) and {j["name"] for j in jobs} ==
            {"Build and test " + label for label in LABELS}, "incomplete native matrix")
    for job in jobs:
        require(job["run_id"] == run_id and job["head_sha"] == CONTROLLER
                and job["conclusion"] == "success", "wrong build job")
        steps = {step["name"] for step in job["steps"] if step["conclusion"] == "success"}
        if job["name"] == "Build and test linux-x86_64":
            require("Verify retirement of the pre-mainnet launcher and its historical fixture" in steps,
                    "missing launcher retirement check")
        require({"Enforce the exact maintenance scope before running candidate code",
                 "Verify native identity and package locally for isolated tests",
                 "Test the packaged launcher, isolated genesis and retained SMZL proofs",
                 "Exercise the native network tests including seed fallback and authenticated referrals",
                 "Exercise the wallet regression suites with default features",
                 "Retain only tested release products and evidence"} <= steps, "missing checks")
    expected = {"maintenance-v0122-" + label + "-1": label for label in LABELS}
    require(len(artifacts) == 4 and {a["name"] for a in artifacts} == set(expected),
            "wrong bundle inventory")
    for a in artifacts:
        require(a["workflow_run"]["id"] == run_id and a["workflow_run"]["head_sha"] == CONTROLLER
                and a["expired"] is False and 0 < a["size_in_bytes"] <= 512 << 20
                and re.fullmatch(r"sha256:[a-f0-9]{64}", a["digest"])
                and type(a["id"]) is int, "invalid archive metadata")
    return {expected[a["name"]]: a for a in artifacts}


def extract(archive, folder):
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        require(0 < len(members) <= 64 and sum(m.file_size for m in members) <= 768 << 20,
                "unexpected bundle size")
        for m in members:
            if m.is_dir():
                continue
            parts = m.filename.split("/")
            require(1 < len(parts) <= 4 and parts[0] in
                    ("distribution", "evidence", "release", "x86_64-apple-darwin", "v012-qualification")
                    and all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part) for part in parts)
                    and not stat.S_ISLNK(m.external_attr >> 16), "unexpected archive entry")
            path = folder.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with z.open(m) as src, path.open("xb") as dest:
                shutil.copyfileobj(src, dest, 1 << 20)


def collect(source, run_id, work):
    source = source.resolve(strict=True)
    scope.check(source)
    prefix = f"actions/runs/{run_id}"
    bundles = verify_run(api(prefix), api(prefix + "/jobs")["jobs"],
                         api(prefix + "/artifacts")["artifacts"], run_id)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        extracted = Path(tmp) / "bundles"
        for label, a in sorted(bundles.items()):
            cache = work / (a["digest"][7:] + ".zip")
            if not cache.exists():
                download = Path(tmp) / (label + ".zip")
                with download.open("xb") as f:
                    subprocess.run(["gh", "api", f"repos/{BUILD_REPO}/actions/artifacts/{a['id']}/zip"],
                                   check=True, stdout=f, timeout=300)
                require(scope.sha(download.read_bytes()) == a["digest"][7:], "download digest differs")
                download.rename(cache)
            require(cache.is_file() and not cache.is_symlink()
                    and cache.stat().st_size == a["size_in_bytes"]
                    and scope.sha(cache.read_bytes()) == a["digest"][7:], "archive digest differs")
            extract(cache, extracted / label)
            log = (extracted / label / "evidence/host.log").read_text()
            require(log.startswith("Driver " + CONTROLLER + ", source " + scope.HEAD + ", "),
                    "bundle came from a different controller")
            print("Verified archive", label, a["digest"], flush=True)
        result = assembly.assemble(source, extracted, work / "assets")
    require(result["driver"] == CONTROLLER and result["files"] == 44, "wrong assembly")
    result["run_id"] = run_id
    result["archives"] = {label: {k: a[k] for k in ("id", "digest", "size_in_bytes")}
                          for label, a in bundles.items()}
    (work / "assembly.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--run", required=True, type=int)
    p.add_argument("--source", required=True, type=Path)
    p.add_argument("--work", required=True, type=Path)
    args = p.parse_args()
    print(json.dumps(collect(args.source, args.run, args.work.resolve()), sort_keys=True))
