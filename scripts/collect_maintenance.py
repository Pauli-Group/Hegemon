#!/usr/bin/env python3
"""Download one successful release matrix and verify the exact products it tested."""
import argparse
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
CONTROLLER = "25e9e34af7f5de201da4316bb165bdf0c84ab7ea"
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
    expected = {"maintenance-v0123-" + label + "-1": label for label in LABELS}
    require(len(artifacts) == len({a["id"] for a in artifacts}) == len(expected)
            and {a["name"] for a in artifacts} == set(expected),
            "wrong bundle inventory")
    for a in artifacts:
        require(a["workflow_run"]["id"] == run_id and a["workflow_run"]["head_sha"] == CONTROLLER
                and a["expired"] is False and 0 < a["size_in_bytes"] <= 512 << 20
                and re.fullmatch(r"sha256:[a-f0-9]{64}", a["digest"])
                and type(a["id"]) is int and a["id"] > 0, "invalid archive metadata")
    return {expected[a["name"]]: a for a in artifacts}


def bundle_files(label):
    """Exact upload inventory, relative to the workflow's target directory."""
    require(label in LABELS, "unknown platform")
    triple = assembly.companion.base.PLATFORMS[label][0]
    release = assembly.pkg.build.release_dir(triple).relative_to("target").as_posix()
    files = {f"distribution/{n}" for n in assembly.companion.base.expected_inputs()
             if "-" + label in n}
    files.update(f"evidence/{n}.log" for n in ("host", "qualify", *assembly.SUITES))
    files.update(f"{release}/{n}.json" for n in ("hegemon-release-artifacts", "smzl-candidate"))
    files.update(f"v012-qualification/{n}.json" for n in
                 ("source", "package", "qualification", "ordinary", "launcher", "backend/receipt"))
    return files


def extract(archive, folder):
    expected = bundle_files(folder.name)
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        require(0 < len(members) <= 64 and sum(m.file_size for m in members) <= 768 << 20,
                "unexpected bundle size")
        files = [m for m in members if not m.is_dir()]
        require(len(files) == len(expected) and {m.filename for m in files} == expected,
                "bundle file set differs " + folder.name)
        require(all(stat.S_IFMT(m.external_attr >> 16) in (0, stat.S_IFREG)
                    and m.orig_filename == m.filename for m in files), "unexpected archive entry")
        for m in files:
            path = folder / m.filename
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
