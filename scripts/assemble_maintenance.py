#!/usr/bin/env python3
"""Verify the four native v0.12.3 bundles and stage exactly 44 maintenance assets.

Run after check_maintenance_scope.py on the same clean build source. Trusted CI
provenance is a separate prerequisite. No downloaded program is executed, and
this check grants no production, publication or deployment approval.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_maintenance_scope as scope
import prepare_v012_companion as companion

gate = companion.gate
# The controller checkout retains the previous product's source. Use an
# isolated copy of its byte-exact receipt checker with the new product pins.
# The release gate and the companion's package reader stay unchanged.
pkg = gate.load_module("package_v012_candidate")
pkg.VERSION = "0.12.3"
pkg.PINS_SHA = "2f317e1b9a0c0b0b67654868ca395ef9688ce09ab067f94ee96b222f7589c8b5"
CONTRACT_SHA256 = "5266a3cd0aa406ce8aba8bfaf04aa53ef0299a7e2c7d5a836d11ad70324df692"
read = companion.base.join.checked_bytes
require = gate.require
sha = gate.sha
parse = pkg.build.parse
SOURCE_DIGEST = scope.SOURCE_TREE_SHA256
# SHA-256 of the sorted, LF-separated passing test names for each suite.
# Match release-maintenance.yml filters, including the explicit shallow timing-test skip.
SUITES = {
    "network": (scope.NETWORK_COUNT, "2ed89d837674c52fa668196a2a2708b10fbaca3ce99c03027da23964d5e52aee"),
    "display": (3, "0418abec72c2d6f2bff9d26763a1249cbcb7d4acc622614080e7ab2d547c69e7"),
    "bootstrap": (13, "b4a00b5e7ff640f8d1db5917c9a2af558a982dcb874b2e4f432236f78b961437"),
    "send": (3, "995a0ccfa0f75100d0a7938d35b6dfd551633971657195627eaeb08c42e4c59e"),
    "expiry": (8, "68d1a09aa43e340d018671b944e02d940e3f6d908d64d443f0e653f015791e9a"),
    "recovery": (13, "ea0118d0692d1402c0f5fc9e36d0caebe06ebef0467f5f14b3cc23a00e3af176"),
    "range": (6, "3c9471b7948e3ff4a08c52562ed56b38c107aecc8eda0187810d1a6bc663d4a5"),
    "shallow": (15, "2b97140373029753306eee670bb7f839be9e9bb40f07c786e09672d2ca20739f"),
}
ACTION_RANGE_TEST = "native::rpc::action_range_tests::range_rechecks_all_hashes_and_fails_closed_during_publication"
NEGATIVES = {"changed_statement", "changed_proof", "truncated_proof", "oversize_proof",
             "truncated_statement", "oversize_statement"}


def source_inputs(root):
    scope.check_revision(root)
    require(pkg.stock.source_tree_sha256(root) == SOURCE_DIGEST, "wrong source bytes")
    network = {"smzl.json": read(root, pkg.NETWORK), "smzl.pins.json": read(root, pkg.PINS)}
    pins = parse(network["smzl.pins.json"])
    fixture = read(root, gate.FIXTURE)
    require(sha(network["smzl.pins.json"]) == pkg.PINS_SHA and pins["version"] == pkg.VERSION
            and sha(network["smzl.json"]) == pins["manifest_sha256"]
            and gate.digest(root / "Cargo.lock") == gate.LOCK
            and gate.digest(root / gate.CONTRACT) == CONTRACT_SHA256,
            "maintenance inputs differ")
    source = dict(schema="hegemon.smzl-source.v1", source_head=scope.HEAD,
                  source_index_tree=scope.TREE, source_tree_sha256=SOURCE_DIGEST,
                  cargo_lock_sha256=gate.LOCK, contract_sha256=CONTRACT_SHA256,
                  inventory_sha256=gate.digest(root / gate.INVENTORY), pins=pins,
                  relation_inputs=parse(fixture)["source_inputs"],
                  production_authorized=False, publishable=False)
    return source, network, fixture


def test_results(folder):
    for suite, (count, digest) in SUITES.items():
        count = int(count)
        log = read(folder, "evidence/" + suite + ".log", 8 << 20).decode().replace("\r\n", "\n")
        passed = sorted(re.findall(r"^test (\S+) \.\.\. ok$", log, re.M))
        if suite == "shallow":
            require(ACTION_RANGE_TEST in passed, f"{folder.name} missing action range publication check")
        summaries = [line for line in log.splitlines() if line.startswith("test result:")]
        require(len(summaries) == 1 and summaries[0].startswith(
                f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; ")
                and len(re.findall(r"^test \S+ \.\.\. ", log, re.M)) == len(passed) == count
                and sha("\n".join(passed).encode()) == digest,
                f"{folder.name} {suite} test results differ")


def check_backend(report, fixture, manifest_hash, node, triple):
    harness = report["execution_harness"]
    cases = parse(fixture)["cases"]
    require(report["status"] == "PASS_CURRENT_BINARY_BACKEND_PROOFS"
            and report["artifact_manifest_sha256"] == manifest_hash
            and report["fixture_manifest_sha256"] == sha(fixture)
            and report["node_sha256"] == node and report["target_triple"] == triple
            and report["cargo_lock_sha256"] == gate.LOCK and report["relation_digest"] == gate.RELATION
            and report["actual_proof_verification"] is True and report["processes_reaped"] is True
            and report["production_authorized"] is False and report["public_cutover_authorized"] is False
            and harness["actual_owned_runs"] == 35 and harness["all_runs_owned_and_reaped"] is True
            and report["cases_verified"] == len(cases) == len(report["cases"]) == 5,
            "backend receipt differs")
    for expected, case in zip(cases, report["cases"], strict=True):
        controls = case["negative_controls"]
        require(all(case[k] == expected[k] for k in ("name", "statement", "proof"))
                and case["verified"] is True and case["exit_code"] == 0
                and case["processes_reaped"] is True and set(controls) == NEGATIVES
                and all(c["exit_code"] == 1 and c["processes_reaped"] is True for c in controls.values()),
                "backend case differs " + expected["name"])


def check_host(folder, source, fixture, original):
    label = folder.name
    triple = companion.base.PLATFORMS[label][0]
    pins = source["pins"]
    header, rustc = read(folder, "evidence/host.log").decode().replace("\r\n", "\n").split("\n", 1)
    driver = re.fullmatch(r"Driver ([a-f0-9]{40}), source " + source["source_head"]
                          + ", tree " + source["source_index_tree"] + ", platform " + label, header)
    require(driver and f"host: {triple}" in rustc.splitlines()
            and "release: 1.91.1" in rustc.splitlines(), "wrong host evidence " + label)
    test_results(folder)
    release = pkg.build.release_dir(triple).relative_to("target").as_posix() + "/"
    require(read(folder, release + "hegemon-release-artifacts.json") == original,
            "native manifest differs " + label)
    manifest = parse(original)
    node = manifest["artifacts"][0]["sha256"]
    raw = read(folder, release + "smzl-candidate.json")
    selection = dict(schema="hegemon.smzl-selection.v1", pins=pins, isolated=True,
                     production_authorized=False)
    versions = {name: f"{name} {pkg.VERSION}" for _, name in pkg.build.PRODUCTS}
    # Candidate receipts were written in text mode on their native host.
    normalized = raw.replace(b"\r\n", b"\n") if label == "windows-x86_64" else raw
    if label == "windows-x86_64":
        require(normalized.replace(b"\n", b"\r\n") == raw, "wrong Windows receipt line endings")
    pkg.check_receipt(normalized, manifest, sha(original), rustc, pins, versions, selection)

    def report(name):
        return read(folder, "v012-qualification/" + name, 8 << 20)

    q = parse(report("qualification.json"))
    require(parse(read(folder, "evidence/qualify.log")) == q
            and q["schema"] == "hegemon.smzl-native-qualification.v1"
            and q["status"] == "PASS_LOCAL_RELEASE_CANDIDATE" and q["identity"] == pins
            and q["production_authorized"] is False and q["publishable"] is False
            and q["fresh_chain_lifecycle_verified"] is False and q["node_sha256"] == node
            and (q["backend_positive"], q["backend_negative"]) == (5, 30),
            "qualification differs " + label)

    def bound(name):
        data = report(name)
        require(q["evidence"][name] == sha(data), "unbound report " + name)
        return parse(data)

    package = bound("package.json")
    require(bound("source.json") == source and package == q["package"]
            and all(package[key] == source[key] for key in
                    ("source_head", "source_index_tree", "source_tree_sha256"))
            and package["target_triple"] == triple and package["candidate_sha256"] == sha(raw)
            and package["artifact_manifest_sha256"] == sha(original)
            and package["pins_sha256"] == pkg.PINS_SHA
            and package["manifest_sha256"] == pins["manifest_sha256"]
            and package["production_authorized"] is False and package["publishable"] is False,
            "package provenance differs " + label)
    launcher, ordinary = bound("launcher.json"), bound("ordinary.json")
    require(launcher["node_sha256"] == node and launcher["selection"] == selection
            and launcher["pins_sha256"] == pkg.PINS_SHA and launcher["production_authorized"] is False
            and launcher["manifest_sha256"] == pins["manifest_sha256"]
            and len(launcher["checks"]) == 56 and launcher["smoke"]["stopped"] is True
            and ordinary["closed"] is True and ordinary["relation"]["relation_digest"] == gate.RELATION,
            "isolated launcher or node check differs " + label)
    for status in (ordinary["status"], launcher["smoke"]):
        require(status["height"] == 0 and status["mining"] is False and status["peers"] == 0
                and all(status[key] == "0x" + pins[key] for key in
                        ("chain_id", "genesis_hash", "manifest_digest")), "wrong genesis " + label)
    check_backend(bound("backend/receipt.json"), fixture, sha(original), node, triple)
    return driver[1]


def copy_distribution(bundles, stage):
    require({p.name for p in bundles.iterdir()} == set(companion.base.PLATFORMS),
            "four platform folders required")
    for label in companion.base.PLATFORMS:
        dist = bundles / label / "distribution"
        names = {n for n in companion.base.expected_inputs() if "-" + label in n}
        require(dist.resolve(strict=True) == dist and {p.name for p in dist.iterdir()} == names,
                "distribution file set differs " + label)
        for name in sorted(names):
            path = companion.base.join.safe_file(dist, name)
            require(path.stat().st_nlink == 1, "aliased distribution input " + name)
            with path.open("rb") as src, (stage / name).open("xb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            (stage / name).chmod(0o644 if name.endswith((".sha256", ".json")) else 0o755)


def assemble(source_root, bundles, output):
    source_root = source_root.resolve(strict=True)
    bundles = bundles.resolve(strict=True)
    output = output.parent.resolve(strict=True) / output.name
    require(not os.path.lexists(output) and not output.is_relative_to(source_root)
            and not output.is_relative_to(bundles), "fresh separate output required")
    source, network, fixture = source_inputs(source_root)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".maintenance-") as tmp:
        stage = Path(tmp) / "assets"
        stage.mkdir(mode=0o700)
        copy_distribution(bundles, stage)
        digests, originals = companion.inventory(stage, source)
        drivers = set()
        for label in companion.base.PLATFORMS:
            name = f"hegemon-release-artifacts-{label}.json"
            original = originals["provenance/" + name]
            drivers.add(check_host(bundles / label, source, fixture, original))
            network[name] = original
        require(len(drivers) == 1, "mixed workflow drivers")
        for name, raw in network.items():
            (stage / name).write_bytes(raw)
            digests[name] = sha(raw)
        require(len(digests) == 42, "wrong asset count")
        sums = "".join(f"{digest}  {name}\n" for name, digest in sorted(digests.items())).encode()
        for name in ("SHA256SUMS", f"SHA256SUMS-v{pkg.VERSION}"):
            (stage / name).write_bytes(sums)
            digests[name] = sha(sums)
        require({p.name for p in stage.iterdir()} == set(digests)
                and all(companion.base.join.digest_file(stage, n) == h for n, h in digests.items()),
                "staged assets changed")
        scope.check_revision(source_root)
        output.mkdir(mode=0o700)
        stage.rename(output)
    return dict(output=str(output), source_head=source["source_head"], driver=drivers.pop(),
                files=len(digests), sha256sums=sha(sums), production_authorized=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("source", "bundles", "output"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(assemble(args.source, args.bundles, args.output), sort_keys=True))
    except (KeyError, IndexError, OSError, ValueError, TypeError, subprocess.CalledProcessError,
            pkg.stock.ManifestError) as exc:
        sys.exit(f"Maintenance assembly rejected. {exc}")
