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
CONTRACT_SHA256 = "5266a3cd0aa406ce8aba8bfaf04aa53ef0299a7e2c7d5a836d11ad70324df692"
FIXTURE = "release-evidence/v0.12-smzl-8773b738/manifest.json"
LOCK = "8f4f4dc1ec04de2f32bf3728f037d2f784880a3b43a7a5027d728d0fb64aaf2d"
RELATION = "8773b7382914c59d3480369b63b9a180f9676735a23560b6b21f546c640b04d6a0386514290e5c08132fbcc28ca2dc3dfcf3ec187f2877bef83434bad95f8411"
VERSION = "0.12.3"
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


def verify_backend_fixture(data, pins):
    """Authenticate the new proof set without extending historical authority."""
    verifier = load_module("check_v0115_current_binary_proofs")
    historical, _, _, _ = verifier.load_modules(ROOT)
    path = ROOT / data["proof_fixture"]
    require(path == ROOT / FIXTURE and digest(path) == data["controls"][FIXTURE],
            "wrong backend fixture")
    fixture, _ = historical.validate_fixture(path, ROOT)
    prior = historical.strict_json(ROOT / "release-evidence/v0.11-current-proof-fixture/manifest.json")
    require(fixture["source_inputs"][:40] == prior["source_inputs"][:40]
            and fixture["source_inputs"][40]["path"] == prior["source_inputs"][40]["path"] == "Cargo.lock"
            and fixture["relation_digest"] != prior["relation_digest"]
            and [case["statement"] for case in fixture["cases"]]
            == [case["statement"] for case in prior["cases"]],
            "unexpected relation inputs or statement corpus")
    require(all(row["proof"]["bytes"] == 171281 for row in fixture["cases"]),
            "noncanonical SMZL frame size")
    # Independently reconstruct the digest from the compiler's literal includes.
    # The v0.11.5 checker still enforces its own lock and identity on its sources.
    old = load_module("check_ntime_rolling_candidate")
    source = old.safe_file(ROOT, "circuits/transaction/src/private_spend.rs").read_text()
    types = old.safe_file(ROOT, "circuits/transaction/src/private_spend/types.rs").read_text()
    require(f'pub const RELATION_ID: &str = "{old.RELATION_ID}";' in types
            and fixture["relation_id"] == old.RELATION_ID, "relation ID differs")
    pairs = re.findall(r'\(\s*"([^"]+)"\s*,\s*include_bytes!\("([^"]+)"\)\s*,?\s*\)', source)
    require(len(pairs) == 41 and all(a == b for a, b in pairs), "exact 41 relation inputs required")
    h = hashlib.sha512(b"Hegemon.PrivateSpend.SourceManifest.v1" + old.RELATION_ID.encode())
    inputs = []
    for label, name in pairs:
        absolute = Path(os.path.abspath(ROOT / "circuits/transaction/src" / name))
        relative = absolute.relative_to(ROOT).as_posix()
        body = old.safe_file(ROOT, relative).read_bytes()
        for value in (label.encode(), body):
            h.update(len(value).to_bytes(8, "little") + value)
        inputs.append(old.row(ROOT, relative))
    require(inputs == fixture["source_inputs"]
            and h.hexdigest() == fixture["relation_digest"] == pins["relation_digest"] == RELATION
            and digest(ROOT / "Cargo.lock") == fixture["cargo_lock_sha256"] == LOCK,
            "compiled SMZL source relation or lock differs")
    return fixture


def source():
    data = contract()
    inputs = (ROOT / INVENTORY).read_text().splitlines()
    require(len(inputs) == 587, "wrong SMZL source inventory")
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
    load_module("v012_authorization").proposal(ROOT, pins)
    product = (ROOT / "protocol/versioning/src/lib.rs").read_text()
    require(re.findall(r'^pub const RELEASE_VERSION: &str = "([^"]+)";$', product, re.M)
            == [VERSION], "wrong release label")
    proof = verify_backend_fixture(data, pins)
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


def qualification_products(package, record):
    # Select only the source-verified archive's native output tree. Reject any
    # change since package verification before using the node or proof harness.
    host = record["target_triple"]
    labels = package.build.products(host)
    path = ROOT / package.build.artifact_manifest(host)
    raw = package.build.read(path)
    manifest = package.build.parse(raw)
    require(sha(raw) == record["artifact_manifest_sha256"] and manifest["target_triple"] == host
            and [(row["package"], row["binary"], row["path"]) for row in manifest["artifacts"]] == labels,
            "native qualification manifest differs from the bound package")
    return ROOT / labels[0][2], path, manifest["artifacts"][0]["sha256"]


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
    built_node, artifact_manifest, node_sha = qualification_products(package, record)
    suite = load_module("test_smzl_launcher")
    with tempfile.TemporaryDirectory(dir=out, prefix="checked-") as tmp:
        root = Path(tmp)
        unpack_verified(record, root)
        node = root / "bin" / built_node.name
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
               "--node-bin", str(built_node), "--artifact-manifest", str(artifact_manifest),
               "--fixture-manifest", str(ROOT / FIXTURE),
               "--output", str(out / "backend")]
    with (out / "backend.log").open("xb") as log:
        subprocess.run(command, cwd=ROOT, env=package.build.build_env(), stdout=log,
                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, check=True, timeout=300)
    proof = json.loads((out / "backend/receipt.json").read_bytes())
    require(proof["node_sha256"] == node_sha and proof["target_triple"] == host
            and proof["artifact_manifest_sha256"] == record["artifact_manifest_sha256"]
            and proof["fixture_manifest_sha256"] == contract()["controls"][FIXTURE]
            and proof["cargo_lock_sha256"] == before["cargo_lock_sha256"]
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


def check_release_tag(env):
    # Fail closed on a mismatched tag. A matching tag grants no authority.
    ref = env.get("GITHUB_REF", "")
    if env.get("GITHUB_REF_TYPE") == "tag" or ref.startswith("refs/tags/"):
        expected = "v" + VERSION
        require(ref == "refs/tags/" + expected and env.get("GITHUB_REF_NAME", expected) == expected,
                "release tag differs from the checked software version")


def authorize(args):
    check_release_tag(os.environ)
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
        manifest_bytes = package.build.read(path)
        original = sha(manifest_bytes)
        raw = package.build.parse(manifest_bytes)
        gate = load_module("v012_authorization")
        gate.exact(raw, ("schema_version", "artifacts", "target_triple", "cargo_lock_sha256",
                         "source_head", "source_tree_sha256", "source_index_tree"), "release manifest")
        expected = [":".join((p, b, (path.parent.relative_to(ROOT) / Path(f).name).as_posix()))
                    for p, b, f in package.build.products(raw["target_triple"])]
        verified = package.stock.verify_manifest(ROOT, path, expected)
        require(original == digest(path) and verified == raw and verified["source_head"] == result["source_head"]
                and verified["source_tree_sha256"] == result["source_tree_sha256"],
                "artifact not tied to this source")
    # Compare actual source-owned authority with the proposed tuple. Historical
    # approvals cannot be promoted even when a field or platform happens to match.
        platforms = {info[0]: key for key, info in package.previous.base.PLATFORMS.items()}
        for item in verified["artifacts"]:
            body = (ROOT / item["path"]).read_bytes()
            require(sha(body) == item["sha256"], "binary changed during architecture check")
            package.previous.base.native(body, platforms[raw["target_triple"]])
    gate = load_module("v012_authorization")
    if INDEPENDENT_APPROVAL_SHA256 is None:
        old = gate.parse((ROOT / gate.HISTORICAL).read_bytes())["release"]["identity"]
        current = result.get("pins", {})
        mismatch = [k for k in ("chain_id", "genesis_hash", "manifest_digest", "relation_digest")
                    if old.get(k) != current.get(k)]
        if old.get("network_profile") != "mainnet":
            mismatch.append("network_profile")
        detail = (" Historical authority only. Source registry mismatch in " + ", ".join(mismatch)
                  if mismatch else "")
        raise ValueError(f"v0.12 SMZL {phase} authorization denied. "
                         "Independent production approval absent." + detail)
    # A pin alone cannot approve the product. Re-run source, history and
    # lifecycle validation against the complete source-owned decision graph.
    policy = load_module("check_private_spend_launch_authorization")
    before = original if artifact is not None else None
    reward = load_module("v012_reward")
    reward.BLAKE3 = load_module("v012_blake3").digest
    receipt = gate.verify(ROOT, result, policy, INDEPENDENT_APPROVAL_SHA256,
                          verified if artifact is not None else None, before,
                          maintenance=load_module("v012_maintenance"), reward=reward,
                          isolated=load_module("v012_isolated"))
    load_module("check_v012_scope").verify_source(ROOT)
    require(result == source(), "source changed during authorization")
    if artifact is not None:
        require(verified == package.stock.verify_manifest(ROOT, path, expected)
                and before == digest(path), "native artifacts changed during authorization")
    return receipt


def checked_profile(authorization):
    if authorization.get("schema") == "hegemon.smzl.maintenance-authorization.v1":
        require(authorization.get("artifact_authorized") is True
                and authorization.get("source_authorized") is True
                and authorization.get("public_cutover_authorized") is False
                and authorization.get("treasury_custody_verified") is False,
                "incomplete maintenance authorization")
        return dict(passed=True, mode="executed-smzl-maintenance",
                    authorization_scope="v0.12.3-maintenance-public-issuance",
                    production_authority=False, private_spend_launch_authority=False,
                    maintenance_distribution_authority=True,
                    public_cutover_authorized=False, receipt=authorization)
    require(authorization.get("schema") == "hegemon.smzl.authorization.v1"
            and authorization.get("artifact_authorized") is True
            and authorization.get("source_authorized") is True,
            "reviewed production receipt verifier requires final authorization")
    return dict(passed=True, mode="executed-smzl-release",
                authorization_scope="v0.12-smzl-reviewed-source-and-native-lifecycle",
                production_authority=False, private_spend_launch_authority=True,
                public_cutover_authorized=False, receipt=authorization)


def main(argv):
    if argv[:1] == ["authorize"]:
        print(json.dumps(authorize(argv[1:]), sort_keys=True))
        return
    if argv[:1] == ["verify-profile"]:
        require(len(argv) == 2, "one native manifest required")
        gate = load_module("v012_authorization")
        content = sys.stdin.buffer.read(65537)
        require(len(content) <= 65536, "oversized profile")
        received = gate.parse(content)
        expected = checked_profile(authorize(["--require-authorized", "--artifact-manifest", argv[1]]))
        require(gate.encode(received) == gate.encode(expected), "private profile does not match evidence")
        print(json.dumps(expected, sort_keys=True))
        return
    if argv in (["review-inputs"], ["maintenance-review-inputs"]):
        info = source()
        subject, _ = load_module("v012_authorization").material(
            ROOT, info, load_module("check_private_spend_launch_authorization"),
            load_module("v012_maintenance") if argv == ["maintenance-review-inputs"] else None)
        scope = load_module("check_v012_scope").snapshot(ROOT)
        require(info == source(), "source changed during measurement")
        print(json.dumps(dict(subject=subject, scope=scope, production_authorized=False), sort_keys=True))
        return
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
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"SMZL release check failed. {exc}")
