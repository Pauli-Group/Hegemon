#!/usr/bin/env python3
"""Offline SMZL source, local product qualification and fail-closed release gates."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "config/mainnet/0.12/"
CONTRACT = CONFIG + "release-candidate.json"
INVENTORY = CONFIG + "smzl-build-inputs.sha256"
PINS = CONFIG + "smzl.pins.json"
MANIFEST = CONFIG + "smzl.json"
BUILD_MANIFEST = "target/release/hegemon-release-artifacts.json"
CONTRACT_SHA256 = "ff71f81b480fde33d7b60f50bf4105cab939c2b12898c2f20faab6593ceb75e9"
VERSION = "0.12.0"
# No caller-controlled file or success receipt can supply release authority.
INDEPENDENT_APPROVAL_SHA256 = None


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    require(path.is_file() and not path.is_symlink(), f"regular file required at {path}")
    return sha(path.read_bytes())


def load_module(name):
    # Execute checked-in source, ignoring bytecode caches.
    path = ROOT / "scripts" / (name + ".py")
    spec = importlib.util.spec_from_file_location("v012_" + name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


def contract():
    path = ROOT / CONTRACT
    require(digest(path) == CONTRACT_SHA256, "missing or changed v0.12 source contract")
    data = json.loads(path.read_bytes())
    require(data["version"] == VERSION and data["production_authorized"] is False
            and data["final_identity"] == data["identity"] and data["approval"] is None
            and data["identity"]["mode"] == "release" and data["identity"]["version"] == VERSION,
            "source contract must bind the exact unapproved release identity")
    for name, expected in data["controls"].items():
        require(digest(ROOT / name) == expected, "release control mismatch " + name)
    return data


def source():
    data = contract()
    inputs = (ROOT / INVENTORY).read_text().splitlines()
    require(len(inputs) == 569, "wrong SMZL source inventory")
    for line in inputs:
        want, name = line.split("  ", 1)
        require(digest(ROOT / name) == want, "build input mismatch " + name)
    package = load_module("package_v012_candidate")
    env = package.build.build_env()
    head, tree = package.build.clean(ROOT, env)
    package.stock.verify_launcher_policy(ROOT)
    source_digest = package.stock.source_tree_sha256(ROOT)
    require(source_digest == package.previous.committed_tree_sha256(ROOT, head),
            "Git and working source differ")
    pins = package.build.parse(package.build.read(ROOT / PINS))
    require(pins == data["identity"] and pins["manifest_sha256"] == digest(ROOT / MANIFEST)
            and pins["version"] == VERSION and pins["mode"] == "release"
            and pins["network"] == "mainnet" and pins["proof"] == "SMZL", "source pins differ")
    network = package.build.parse(package.build.read(ROOT / MANIFEST))
    canonical = json.dumps(network, separators=(",", ":")).encode()
    require(hashlib.sha512(b"hegemon.native.network-manifest.sha512.v1\0" + canonical).hexdigest()
            == pins["manifest_digest"], "canonical network digest differs")
    require(sha(network["funding_address"].encode()) == pins["funding_sha256"]
            and network["genesis_message_sha256"] == pins["genesis_message_sha256"]
            == sha("Au nom de la liberté".encode())
            and network["genesis_timestamp_ms"] == 1797606000000
            and network["pow_bits"] == 0x1903130f, "release genesis or treasury differs")
    product = (ROOT / "protocol/versioning/src/lib.rs").read_text()
    require(re.findall(r'^pub const RELEASE_VERSION: &str = "([^"]+)";$', product, re.M)
            == [VERSION], "wrong release label")
    # Reuse the pinned historical SMZL proof grammar, never its network authority.
    verifier = load_module("check_v0115_current_binary_proofs")
    historical, _, _, _ = verifier.load_modules(ROOT)
    fixture, _ = historical.validate_fixture(ROOT / data["proof_fixture"], ROOT)
    require(fixture["relation_digest"] == pins["relation_digest"], "SMZL relation mismatch")
    # Recompute the 41-input source relation, including the exact lockfile.
    # Reuse only the digest routine. Historical review scopes are ineligible.
    proof = load_module("check_ntime_rolling_candidate").proof_identity(ROOT)
    require(len(proof["source_inputs"]) == 41 and proof["relation_digest"] == pins["relation_digest"],
            "compiled SMZL source relation differs from pinned identity")
    return dict(schema="hegemon.smzl-source.v1", source_head=head, source_index_tree=tree,
                relation_inputs=proof["source_inputs"], cargo_lock_sha256=proof["cargo_lock_sha256"],
                source_tree_sha256=source_digest, contract_sha256=CONTRACT_SHA256,
                pins=pins, inventory_sha256=digest(ROOT / INVENTORY),
                production_authorized=False, publishable=False)


def bound_package(directory, expected):
    package = load_module("package_v012_candidate")
    directory = directory.absolute()
    require(directory.is_dir() and not directory.is_symlink(), "package directory required")
    archives = list(directory.glob("*.tar.gz"))
    require(len(archives) == 1, "exactly one native package required")
    archive = archives[0]
    require(set(directory.iterdir()) == {archive, archive.with_name(archive.name + ".sha256")},
            "native package directory must include just the archive and checksum")
    result = package.verify(archive)
    require(archive.name == package.archive_name(result), "noncanonical package filename")
    for key in ("source_head", "source_index_tree", "source_tree_sha256"):
        require(result[key] == expected[key], "package source mismatch " + key)
    require(result["manifest_sha256"] == expected["pins"]["manifest_sha256"]
            and result["pins_sha256"] == digest(ROOT / PINS)
            and result["production_authorized"] is False and result["publishable"] is False,
            "package status or identity mismatch")
    return result


def unpack_verified(record, destination):
    # Consume the same byte string that matched an independently reconstructed archive.
    data = Path(record["archive"]).read_bytes()
    require(sha(data) == record["sha256"], "package changed before extraction")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        for item in bundle:
            parts = Path(item.name)
            require(item.isfile() and not parts.is_absolute() and ".." not in parts.parts
                    and item.mode in (0o644, 0o755), "unexpected package member")
            target = destination / parts
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(bundle.extractfile(item).read())
            target.chmod(item.mode)


def ordinary(node, directory, scratch, suite, pins, network, out):
    # The native launch-smzl smoke and this ordinary CLI smoke use separate stores.
    rpc, peer = suite.isolated_ports()
    env = {"PATH":os.defpath, "HOME":str(scratch), "USERPROFILE":str(scratch),
           "TMPDIR":str(scratch), "TMP":str(scratch), "TEMP":str(scratch),
           "HEGEMON_MINE":"0", "HEGEMON_SEEDS":"", "HEGEMON_BOOTSTRAP_AUTHORING":"0",
           "HEGEMON_MAX_PEERS":"1"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    base = scratch / "ordinary"
    manifest = ["--network-manifest", str(directory / MANIFEST)]
    common = ["--base-path", str(base), "--listen-addr", f"127.0.0.1:{peer}",
              "--port", str(peer), "--rpc-port", str(rpc), "--rpc-methods", "safe"]
    bad = scratch / "changed.json"
    bad.write_bytes(json.dumps(dict(network, genesis_message_sha256="0"*64)).encode())
    rejected = {}
    for name, args, reason in (
            ("omitted", manifest, "legacy profile does not accept"),
            ("legacy", ["--network", "legacy"] + manifest, "legacy profile does not accept"),
            ("missing", ["--network", "mainnet"], "--network-manifest is required"),
            ("changed", ["--network", "mainnet", "--network-manifest", str(bad)], "manifest")):
        result = subprocess.run([str(node), *args, *common], cwd=scratch, env=env,
                                capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        error = result.stderr.decode(errors="replace")
        require(result.returncode == 1 and reason in error and not base.exists(),
                f"ordinary selection negative control failed {name} {error[:300]}")
        rejected[name] = error.strip()
    command = [str(node), "--network", "mainnet", *manifest, *common]
    path = out / "ordinary.log"
    with path.open("xb") as stream:
        p = subprocess.Popen(command, env=env, cwd=scratch, stdin=subprocess.DEVNULL,
                             stdout=stream, stderr=stream,
                             creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0)
        try:
            end = time.monotonic() + 60
            while time.monotonic() < end:
                require(p.poll() is None, "ordinary node exited before H0")
                if f"p2p service listening on 127.0.0.1:{peer}" in path.read_text(errors="replace"):
                    try:
                        suite.call_rpc(rpc, "system_health")
                        break
                    except ConnectionRefusedError:
                        pass
                time.sleep(.1)
            else:
                raise ValueError("ordinary H0 startup timed out")
            state = suite.check_h0(rpc, pins, network)
            params = suite.call_rpc(rpc, "hegemon_privateSpendParameters")
            require(params["relation_digest"] == pins["relation_digest"]
                    and params["production_authorized"] is False, "wrong native proof profile")
        finally:
            if p.poll() is None:
                try:
                    p.send_signal(signal.CTRL_BREAK_EVENT if os.name=="nt" else signal.SIGTERM)
                    p.wait(timeout=40)
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=10)
    require(p.returncode == 0 and (base / "native-chain.sled").is_dir()
            and not list(scratch.rglob("pq-identity.seed")), "unclean isolated release shutdown")
    for port in (rpc, peer):
        suite.check_stopped(port)
    return dict(command=command, status=state, relation=params, rejected=rejected, closed=True)


def evidence(out, name, obj):
    with (out / name).open("x") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def qualify(directory, destination):
    out = destination.absolute()
    require(not os.path.lexists(out), "new qualification directory required")
    require(ROOT not in out.resolve().parents or ROOT / "target" in out.resolve().parents,
            "use ignored target/ or a separate output directory")
    before = source()
    record = bound_package(directory, before)
    out.mkdir(mode=0o700, parents=True)
    evidence(out, "source.json", before)
    evidence(out, "package.json", record)
    package = load_module("package_v012_candidate")
    host = record["target_triple"]
    labels = package.build.products(host)
    build = package.build.parse(package.build.read(ROOT / BUILD_MANIFEST))
    node_sha = build["artifacts"][0]["sha256"]
    suite = load_module("test_smzl_launcher")
    with tempfile.TemporaryDirectory(dir=out, prefix="checked-") as tmp:
        root = Path(tmp)
        unpack_verified(record, root)
        node = root / "bin" / Path(labels[0][2]).name
        require(digest(node) == node_sha, "packaged executable mismatch")
        suite.PINS, suite.MANIFEST = root / PINS, root / MANIFEST
        report = dict(checks=[], smoke=None, production_authorized=False)
        home = root / "test"
        home.mkdir()
        suite.exercise(node, home, report, True)
        require(report["node_sha256"] == node_sha and report["selection"]["pins"] == before["pins"]
                and report["smoke"]["stopped"] and len(report["checks"]) == 56,
                "packaged launcher evidence incomplete")
        report.pop("current", None)
        evidence(out, "launcher.json", report)
        native_log = (home / "node.log").read_text(errors="replace")
        require(f'p2p service listening on 127.0.0.1:{report["smoke"]["peer_port"]}' in native_log
                and "native PQ service stopped" not in native_log, "launcher P2P bind missing")
        (out / "launcher.log").write_text(native_log)
        direct = ordinary(node, root, home, suite, before["pins"],
                          package.build.parse(package.build.read(root / MANIFEST)), out)
        require(digest(node) == node_sha, "packaged node changed")
        evidence(out, "ordinary.json", direct)
    # Exact retained public proof cases. Ownership checks and negative controls stay intact.
    command = [sys.executable, "-I", "-B", "scripts/check_v0115_current_binary_proofs.py",
               "--node-bin", str(ROOT / labels[0][2]), "--artifact-manifest", str(ROOT / BUILD_MANIFEST),
               "--output", str(out / "backend")]
    with (out / "backend.log").open("xb") as log:
        subprocess.run(command, cwd=ROOT, env=package.build.build_env(), stdout=log,
                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, check=True, timeout=300)
    proof = json.loads((out / "backend/receipt.json").read_bytes())
    require(proof["node_sha256"] == node_sha and proof["target_triple"] == host
            and proof["artifact_manifest_sha256"] == record["artifact_manifest_sha256"]
            and proof["relation_digest"] == before["pins"]["relation_digest"]
            and proof["cases_verified"] == 5 and proof["production_authorized"] is False
            and proof["execution_harness"]["actual_owned_runs"] == 35
            and proof["processes_reaped"] is True, "unbound backend result")
    require(source() == before and bound_package(directory, before) == record,
            "inputs changed during qualification")
    hashes = {p.relative_to(out).as_posix(): digest(p) for p in sorted(out.rglob("*")) if p.is_file()}
    result = dict(schema="hegemon.smzl-native-qualification.v1", status="PASS_LOCAL_RELEASE_CANDIDATE",
                  package=record, identity=before["pins"], node_sha256=node_sha, evidence=hashes,
                  backend_positive=5, backend_negative=30, fresh_chain_lifecycle_verified=False,
                  production_authorized=False, publishable=False)
    evidence(out, "qualification.json", result)
    return result


def authorize(args):
    # Only these arguments are provided by the independently enforced CI policy.
    require(args and args[0] == "--require-authorized", "explicit release authorization required")
    artifact = None
    if len(args) == 3 and args[1] == "--artifact-manifest":
        artifact = args[2]
    elif len(args) == 2 and args[1].startswith("--artifact-manifest="):
        artifact = args[1].split("=", 1)[1]
    else:
        require(len(args) == 1, "unsupported authorization arguments")
    result = source()
    phase = "source"
    if artifact is not None:
        # Check the manifest statically. Do not launch binaries supplied to an authorization gate.
        phase = "artifact"
        package = load_module("package_v012_candidate")
        path = Path(artifact).absolute()
        require(path in (ROOT / BUILD_MANIFEST, ROOT / "target/x86_64-apple-darwin/release" / path.name)
                and path.name == "hegemon-release-artifacts.json", "wrong release artifact path")
        raw = package.build.parse(package.build.read(path))
        expected = [":".join((p, b, (path.parent.relative_to(ROOT) / Path(f).name).as_posix()))
                    for p, b, f in package.build.products(raw["target_triple"])]
        verified = package.stock.verify_manifest(ROOT, path, expected)
        require(verified == raw and verified["source_head"] == result["source_head"]
                and verified["source_tree_sha256"] == result["source_tree_sha256"],
                "artifact not tied to this source")
    # Compare actual source-owned authority with the proposed tuple. Historical
    # approvals cannot be promoted even when a field or platform happens to match.
    registry = json.loads((ROOT / "scripts/private_spend_launch_authorized_registry.json").read_bytes())
    identity = registry["release"]["identity"]
    mismatch = [k for k in ("chain_id", "genesis_hash", "manifest_digest", "relation_digest")
                if not result.get("pins") or identity.get(k) != result["pins"][k]]
    if identity.get("network_profile") != "mainnet":
        mismatch.append("network_profile")
    # An exact routing record is necessary but cannot substitute for G1-G7 and
    # the actual manifest-bound platform lifecycle and independent review.
    require(INDEPENDENT_APPROVAL_SHA256 is None,
            "repinning requires independent launch validation")
    denial = (f"v0.12 SMZL {phase} authorization denied. "
              "Independent production approval absent. ")
    require(not mismatch, denial + "Source registry mismatch in " + ", ".join(mismatch))
    raise ValueError(denial + "Reviewed SMZL source and lifecycle verifier required.")


def main(argv):
    if argv[:1] == ["authorize"]:
        authorize(argv[1:])
        raise RuntimeError("production authorization unavailable")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="stage", required=True)
    commands.add_parser("source", allow_abbrev=False)
    q = commands.add_parser("qualify", allow_abbrev=False)
    q.add_argument("--package-dir", type=Path, required=True)
    q.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    result = source() if args.stage == "source" else qualify(args.package_dir, args.output_dir)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"SMZL release check failed. {exc}")
