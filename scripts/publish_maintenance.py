#!/usr/bin/env python3
"""Stage matching drafts locally. Publish only the recorded draft in the current repository."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_maintenance_scope as scope

require = scope.require
TAG = "v0.12.3"
TITLE = "Hegemon v0.12.3 — Wallet recovery, payments and sync"
REPOS = ("Pauli-Group/Hegemon", "HegemonProtocol/Hegemon")
CONTROLLER = "25e9e34af7f5de201da4316bb165bdf0c84ab7ea"
RUN = 50735805749
# Output of the candidate's offline four-platform payment component verifier.
# This binds behavior to source. The public native builds have separate manifests.
PAYMENTS = "bc64fa9abd9859f5479fc951306c66cc78b6281c2676555819d3828ef7525568"
NOTES = HERE.parent / "docs/releases/V0.12.3.md"
RECORD = HERE.parent / "config/maintenance/v0.12.3.json"
SUMS = ("SHA256SUMS", "SHA256SUMS-v0.12.3")


def api(repo, path, method="GET", data=None):
    require(repo in REPOS, "unexpected release repository")
    cmd = ["gh", "api", "--method", method, f"repos/{repo}/{path}"]
    payload = None
    if data is not None:
        cmd.extend(["--input", "-"])
        payload = json.dumps(data).encode()
    return json.loads(subprocess.check_output(cmd, input=payload, timeout=90))


def expected_names():
    names = {"smzl.json", "smzl.pins.json", *SUMS}
    for platform in ("linux-x86_64", "macos-x86_64", "macos-arm64", "windows-x86_64"):
        for kind in ("artifacts", "assets"):
            names.add(f"hegemon-release-{kind}-{platform}.json")
        for binary in ("hegemon-node", "private-spend", "wallet", "walletd"):
            name = f"{binary}-{platform}" + (".exe" if platform.startswith("windows") else "")
            names.update([name, name + ".sha256"])
    return names


def checksum_bytes(files):
    return "".join(f"{files[name]}  {name}\n" for name in sorted(set(files) - set(SUMS))).encode()


def require_run():
    require(RUN > 0 and re.fullmatch("[0-9a-f]{40}", CONTROLLER), "unreviewed build or run")


def check_payments(source, packet):
    source = source.resolve(strict=True)
    packet = packet.resolve(strict=True)
    scope.check(source)
    with tempfile.TemporaryDirectory() as work:
        raw = subprocess.check_output([
            sys.executable, "-I", "-B", "scripts/qualify_v012_isolated.py",
            "--input", packet / "isolated", "--scopes", packet / "scopes",
            "--output", Path(work) / "verified",
            "--producer", "OpenAI Codex, local v0.12.3 qualification",
        ], cwd=source, env={**os.environ, "CARGO_NET_OFFLINE": "true"}, timeout=900)
    require(scope.sha(raw) == PAYMENTS, "wrong isolated payment evidence")
    report = json.loads(raw)
    require(report["source_head"] == scope.HEAD and report["source_index_tree"] == scope.TREE
            and report["production_authorized"] is report["launch_authorized"] is report["publishable"] is False
            and set(report["payment_components"]) == {
                "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu",
                "x86_64-apple-darwin", "aarch64-apple-darwin"},
            "invalid isolated payment scope")
    return PAYMENTS


def validate(record):
    require_run()
    require(record["tag"] == TAG and record["source"] == scope.HEAD
            and record["isolated_payments_sha256"] == PAYMENTS
            and record["controller"] == CONTROLLER and record["run"] == RUN
            and record["notes"] == scope.sha(NOTES.read_bytes()), "unreviewed release record")
    files = record["files"]
    require(set(files) == expected_names() and
            all(re.fullmatch("[0-9a-f]{64}", x) for x in files.values()), "wrong asset inventory")
    require(all(files[name] == scope.sha(checksum_bytes(files)) for name in SUMS),
            "checksum list differs")
    require(set(record["drafts"]) == set(REPOS) and
            all(type(n) is int and n > 0 for n in record["drafts"].values()), "missing draft")


def check_release(release, files, *, draft=True, partial=False):
    require(release["tag_name"] == TAG and release["target_commitish"] == scope.HEAD
            and release["draft"] is draft and release["prerelease"] is False
            and release["name"] == TITLE
            and release["body"].replace("\r\n", "\n").strip() == NOTES.read_text().strip(),
            "release identity, notes or publication state differs")
    seen = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name not in seen and name in files and asset["state"] == "uploaded"
                and asset["size"] > 0 and asset["digest"] == "sha256:" + files[name],
                "unexpected, duplicate or changed release asset " + name)
        seen.add(name)
    require(partial or seen == set(files), "incomplete release")
    return sorted(set(files) - seen)


def check_tag(repo, published):
    refs = api(repo, "git/matching-refs/tags/" + TAG)
    found = [r["object"] for r in refs if r["ref"] == "refs/tags/" + TAG]
    if published:
        require(len(found) == 1 and found[0]["type"] == "commit" and
                found[0]["sha"] == scope.HEAD, "unexpected tag target")
    else:
        require(not found, "tag already exists")


def stage(work, source, packet):
    require_run()
    payments = check_payments(source, packet)
    manifest = json.loads((work / "assembly.json").read_bytes())
    folder = (work / "assets").resolve(strict=True)
    require(manifest["driver"] == CONTROLLER and manifest["run_id"] == RUN
            and manifest["source_head"] == scope.HEAD and manifest["files"] == 44
            and manifest["production_authorized"] is False
            and manifest["output"] == str(folder), "wrong assembly or workflow run")
    files = {}
    for file in sorted(folder.iterdir()):
        require(file.is_file() and not file.is_symlink(), "non-regular release file")
        files[file.name] = scope.sha(file.read_bytes())
    require(files[SUMS[0]] == manifest["sha256sums"], "assembly checksum differs")
    record = dict(isolated_payments_sha256=payments, tag=TAG, source=scope.HEAD, run=RUN, controller=CONTROLLER,
                  notes=scope.sha(NOTES.read_bytes()), files=files, drafts={})
    # Inspect both repositories before making the first change.
    drafts = {}
    for repo in REPOS:
        check_tag(repo, False)
        matches = [r for r in api(repo, "releases?per_page=100") if r["tag_name"] == TAG]
        require(len(matches) <= 1, "multiple existing releases for the tag")
        if matches:
            check_release(matches[0], files, partial=True)
            drafts[repo] = matches[0]
    require(set(files) == expected_names() and all(files[n] == scope.sha(checksum_bytes(files))
            for n in SUMS), "invalid checksum inventory")
    for repo in REPOS:
        item = drafts.get(repo) or api(repo, "releases", "POST", {
            "tag_name": TAG, "target_commitish": scope.HEAD, "draft": True, "prerelease": False,
            "name": TITLE, "body": NOTES.read_text()})
        need = check_release(item, files, partial=True)
        print(repo, "draft", item["id"], "pending files", len(need), flush=True)
        if need:
            subprocess.run(["gh", "release", "upload", TAG, "--repo", repo,
                            *(str(folder / n) for n in need)], check=True, timeout=900)
        check_release(api(repo, f"releases/{item['id']}"), files)
        record["drafts"][repo] = item["id"]
        print(repo, "verified all", len(files), "draft asset hashes", flush=True)
    validate(record)
    with (work / "publication.json").open("x") as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.write("\n")


def publish(repo, record, *, verify_only=False):
    validate(record)
    require(repo in REPOS, "unexpected release repository")
    path = f"releases/{record['drafts'][repo]}"
    current = api(repo, path)
    if current["draft"] and not verify_only:
        check_tag(repo, False)
        check_release(current, record["files"])
        api(repo, path, "PATCH", {"draft": False, "make_latest": "true"})
        current = api(repo, path)
    check_release(current, record["files"], draft=False)
    check_tag(repo, True)
    require(api(repo, "releases/latest")["id"] == current["id"], "unexpected latest release")
    print(current["html_url"], "verified target and all", len(record["files"]), "digests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--stage", type=Path, metavar="WORK")
    modes.add_argument("--publish", action="store_true")
    modes.add_argument("--verify", action="store_true")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--payment-packet", type=Path)
    args = parser.parse_args()
    if args.stage and not (args.source and args.payment_packet):
        parser.error("staging requires --source and --payment-packet")
    if not args.stage and (args.source or args.payment_packet):
        parser.error("payment inputs only apply to staging")
    if args.stage:
        stage(args.stage.resolve(strict=True), args.source, args.payment_packet)
    elif args.verify:
        for destination in REPOS:
            publish(destination, json.loads(RECORD.read_bytes()), verify_only=True)
    else:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("GITHUB_REF") == "refs/heads/codex/maintenance-release"
                and os.environ.get("GITHUB_EVENT_NAME") == "push", "explicit controller push required")
        publish(os.environ["GITHUB_REPOSITORY"], json.loads(RECORD.read_bytes()))
