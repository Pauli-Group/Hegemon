#!/usr/bin/env python3
"""Create or verify the unpublished native v0.12 SMZL archive against its clean build checkout."""
from __future__ import annotations

import argparse
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


def sibling(name):
    script = Path(__file__).resolve().with_name(name + ".py")
    spec = importlib.util.spec_from_file_location("_smzl_package_" + name, script)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {script}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


build = sibling("build_smzl_candidate")
stock = sibling("release_artifact_manifest")
# Reuse only the Git object inventory, platform map and native architecture check.
previous = sibling("package_v0115_release")
require, sha = build.require, build.sha
ROOT = Path(__file__).resolve().parents[1]
CONFIG = "config/mainnet/0.12/"
PINS = CONFIG + "smzl.pins.json"
NETWORK = CONFIG + "smzl.json"
NOTES = "docs/releases/V0.12.md"
PINS_SHA = "08bd652e9f6411a28744510ff5946d6df9e335a1e06b456719153bf1e4252b25"
MARKER = (b"UNPUBLISHED SMZL candidate awaiting approval. Do not distribute or deploy.\n"
          b"Use only the explicit isolated selection in docs/releases/V0.12.md.\n"
          b"Production and publication are not authorized.\n")
VERSION = "0.12.2"


def inputs(host):
    data = {name: build.read(ROOT / name) for name in (PINS, NETWORK, NOTES)}
    pins = build.parse(data[PINS])
    require(sha(data[PINS]) == PINS_SHA and pins["proof"] == "SMZL"
            and pins["version"] == VERSION == build.VERSION and pins["mode"] == "release"
            and sha(data[NETWORK]) == pins["manifest_sha256"], "wrong release network inputs")
    require(build.parse(data[NETWORK])["profile"] == pins["network"] == "mainnet",
            "unexpected network profile")
    data["provenance/hegemon-release-artifacts.json"] = build.read(ROOT / build.artifact_manifest(host))
    data["provenance/smzl-candidate.json"] = build.read(ROOT / build.receipt_path(host))
    return data


def check_receipt(raw, manifest, manifest_hash, rustc, pins, versions, selection):
    # Jobs are historical build metadata. The checker's current concurrency is unrelated.
    jobs = build.parse(raw)["cargo_build_jobs"]
    require(type(jobs) is int and 1 <= jobs <= 999, "invalid build job count")
    expected = dict(schema="hegemon.smzl-candidate.v1", mode="release", version=VERSION,
                    publishable=False, production_authorized=False, isolated=True,
                    build_command=build.build_command(manifest["target_triple"]),
                    cargo_net_offline=True, rustc=rustc,
                    cargo_build_jobs=jobs, rustup_toolchain=build.RUST, pins_sha256=PINS_SHA,
                    manifest_sha256=pins["manifest_sha256"], artifact_manifest_sha256=manifest_hash,
                    artifact_manifest=manifest, versions=versions, node_check=selection)
    # Match build.save's native text format too. Refuse extra or differently typed fields.
    encoded = (json.dumps(expected, sort_keys=True, indent=2) + "\n").replace("\n", os.linesep)
    require(encoded.encode("utf-8") == raw, "candidate receipt differs from fresh native checks")


def native_assets(tmp, manifest, manifest_hash, host, platform):
    directory = tmp / "assets"
    name = f"hegemon-release-assets-{host}.json"
    specs = build.products(host)
    expected = [":".join(spec) for spec in specs]
    assets = [f"{package}:{binary}:{Path(path).name}" for package, binary, path in specs]
    result = stock.package_artifacts(ROOT, ROOT / build.artifact_manifest(host),
                                     expected, assets, directory, name)
    checked, files = stock._load_asset_bundle(ROOT, directory / name, require_exact_directory=True)
    require(checked == result and checked["source_manifest_sha256"] == manifest_hash,
            "asset and source manifests disagree")
    for key in ("source_head", "source_index_tree", "source_tree_sha256", "cargo_lock_sha256", "target_triple"):
        require(checked[key] == manifest[key], "asset source identity mismatch")
    members = {"provenance/" + name: files[name]}
    for spec, row, original in zip(specs, checked["assets"], manifest["artifacts"], strict=True):
        filename = Path(spec[2]).name
        require(row["name"] == filename and row["sha256"] == original["sha256"] == sha(files[filename]),
                "asset differs from verified product")
        previous.base.native(files[filename], platform)
        members["bin/" + filename] = files[filename]
    return members


def encode(members):
    """Canonical gzip of sorted plain USTAR files, with fixed metadata and no helper scripts."""
    entries = dict(members)
    entries["UNPUBLISHED.txt"] = MARKER
    entries["SHA256SUMS"] = "".join(
        f"{sha(data)}  {name}\n" for name, data in sorted(entries.items())).encode("ascii")
    stream = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0, compresslevel=6) as gz:
        with tarfile.open(mode="w|", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(entries.items()):
                item = tarfile.TarInfo(name)
                item.mode = 0o755 if name.startswith("bin/") else 0o644
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
    return stream.getvalue()


def reconstruct():
    env = build.build_env()
    source = build.clean(ROOT, env)
    rustc = build.output(["rustc", "-vV"], ROOT, env).decode()
    hosts = re.findall(r"^host: ([A-Za-z0-9_.-]+)$", rustc, re.MULTILINE)
    platforms = {info[0]: label for label, info in previous.base.PLATFORMS.items()}
    require(len(hosts) == 1 and hosts[0] in platforms and "release: " + build.RUST in rustc.splitlines(),
            "unsupported native toolchain or target")
    host = hosts[0]
    data = inputs(host)
    pins = build.parse(data[PINS])
    raw = data["provenance/smzl-candidate.json"]
    manifest, digest = build.verify(ROOT, env, host, source)
    require(sha(data["provenance/hegemon-release-artifacts.json"]) == digest
            and manifest["source_tree_sha256"] == previous.committed_tree_sha256(ROOT, source[0]),
            "build manifest differs from committed Git source")
    expected_versions = {name: f"{name} {VERSION}" for _, name in build.PRODUCTS}
    expected_check = dict(schema="hegemon.smzl-selection.v1", pins=pins, isolated=True,
                          production_authorized=False)
    check_receipt(raw, manifest, digest, rustc, pins, expected_versions, expected_check)
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="smzl-pack-") as temp:
        tmp = Path(temp)
        binaries = native_assets(tmp, manifest, digest, host, platforms[host])
        check_home = tmp / "native"
        check_home.mkdir(mode=0o700)
        versions, selection = build.check_products(ROOT, host, pins, ROOT / PINS, ROOT / NETWORK, check_home)
        check_receipt(raw, manifest, digest, rustc, pins, versions, selection)
    require(build.verify(ROOT, env, host, source) == (manifest, digest), "build changed during checks")
    require(inputs(host) == data and build.clean(ROOT, env) == source, "source or inputs changed during checks")
    record = dict(target_triple=host, source_head=source[0], source_index_tree=source[1],
                  source_tree_sha256=manifest["source_tree_sha256"], artifact_manifest_sha256=digest,
                  candidate_sha256=sha(raw), pins_sha256=PINS_SHA, manifest_sha256=sha(data[NETWORK]),
                  publishable=False, production_authorized=False)
    return encode({**data, **binaries}), record


def archive_name(record):
    return f"hegemon-v{VERSION}-{record['target_triple']}.tar.gz"


def compare(archive, expected, record):
    # Compare canonical bytes without extracting, loading or executing untrusted archive members.
    archive = archive.absolute()
    info = build.regular(archive)
    require(info.st_size == len(expected), "archive size differs")
    with archive.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "archive replaced")
        for pos in range(0, len(expected), 1024 * 1024):
            chunk = expected[pos:pos + 1024 * 1024]
            require(stream.read(len(chunk)) == chunk, "archive differs from checked native package")
        require(not stream.read(1), "trailing archive data")
    digest = sha(expected)
    sidecar = archive.with_name(archive.name + ".sha256")
    if os.path.lexists(sidecar):
        require(build.read(sidecar) == f"{digest}  {archive.name}\n".encode("utf-8"),
                "archive sidecar differs")
    return dict(record, archive=str(archive), sha256=digest)


def verify(archive: Path) -> dict:
    build.regular(archive)
    return compare(archive, *reconstruct())


def create(output_dir: Path) -> dict:
    directory = output_dir.absolute()
    require(not os.path.lexists(directory), "output directory must be new")
    resolved = directory.resolve()
    if resolved == ROOT or ROOT in resolved.parents:
        require(ROOT / "target" in resolved.parents, "place output outside the checkout or beneath target/")
    raw, record = reconstruct()
    directory.mkdir(mode=0o700, parents=True)
    archive = directory / archive_name(record)
    with archive.open("xb") as out:
        out.write(raw)
    with (directory / (archive.name + ".sha256")).open("xb") as out:
        out.write(f"{sha(raw)}  {archive.name}\n".encode("ascii"))
    return compare(archive, raw, record)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create", allow_abbrev=False).add_argument("--output-dir", type=Path, required=True)
    commands.add_parser("verify", allow_abbrev=False).add_argument("--archive", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = create(args.output_dir) if args.command == "create" else verify(args.archive)
    except (OSError, ValueError, KeyError, TypeError, IndexError, stock.ManifestError,
            subprocess.SubprocessError) as error:
        parser.exit(1, f"SMZL candidate package rejected. {error}\n")
    print(build.canonical(result))


if __name__ == "__main__":
    main()
