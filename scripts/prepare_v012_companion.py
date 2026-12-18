#!/usr/bin/env python3
"""Stage or check local v0.12 network inputs beside an unchanged 36-file assembly.

No binaries are copied or executed. Hash and provenance consistency is not
independent authentication of a build, authorization or distribution approval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_v012_release as gate

pkg = gate.load_module("package_v012_candidate")
base = pkg.previous.base
need = gate.require
PROVENANCE = ("source_head", "source_index_tree", "source_tree_sha256", "cargo_lock_sha256")
INPUTS = (pkg.PINS, pkg.NETWORK, pkg.NOTES)


def binary_identity(directory, name, platform):
    """Hash and inspect architecture from the same opened regular file."""
    fd = pkg.stock._open_repository_file(directory, name, "platform product")
    try:
        before = os.fstat(fd)
        need(before.st_nlink == 1 and 0 < before.st_size <= base.join.MAX_FILE,
             "invalid binary size or alias")
        prefix = os.read(fd, 1024 * 1024 + 6)
        base.native(prefix, platform)
        digest = hashlib.sha256(prefix)
        size = len(prefix)
        while chunk := os.read(fd, 1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
            need(size <= before.st_size, "product length changed")
        need(size == before.st_size
             and pkg.stock._file_identity(before) == pkg.stock._file_identity(os.fstat(fd))
             and pkg.stock._path_matches_open_file((directory / name).lstat(), before),
             "product changed while hashing")
        return dict(size=size, sha256=digest.hexdigest())
    finally:
        os.close(fd)


def inventory(directory, source):
    # Derive every path, target, digest and field from the checked source and
    # actual product bytes. Compare entire serialized manifests, including EOL.
    expected = base.expected_inputs()
    need({p.name for p in directory.iterdir()} == expected, "exact 36 tag assets required")
    for name in expected:
        info = (directory / name).lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and not pkg.stock._is_reparse_point(info), "regular unaliased tag file required")
    fields = {k: source[k] for k in PROVENANCE}
    digests, originals = {}, {}
    for label, (triple, fmt) in sorted(base.PLATFORMS.items()):
        spec = dict(schema_version=1, **fields, target_triple=triple)
        prefix = "target/x86_64-apple-darwin/release/" if label == "macos-x86_64" else "target/release/"
        suffix = ".exe" if label == "windows-x86_64" else ""
        original, assets = [], []
        for package, binary in pkg.stock.EXPECTED_ARTIFACTS:
            name = f"{binary}-{label}{suffix}"
            meta = binary_identity(directory, name, label)
            common = dict(package=package, binary=binary, native_format=fmt, **meta)
            original.append(dict(common, path=prefix + binary + suffix))
            check = name + ".sha256"
            sidecar = f"{meta['sha256']}  {name}\n".encode("ascii")
            need(base.join.checked_bytes(directory, check, 256) == sidecar, "checksum differs " + check)
            digests[name], digests[check] = meta["sha256"], gate.sha(sidecar)
            assets.append(dict(common, name=name, checksum_name=check))
        need(len({a["sha256"] for a in assets}) == 4, "duplicate platform product")
        raw = base.encoded(dict(spec, artifacts=original))
        # create_manifest uses native text EOL. package_artifacts writes raw LF.
        if label == "windows-x86_64":
            raw = raw.replace(b"\n", b"\r\n")
        originals[f"provenance/hegemon-release-artifacts-{label}.json"] = raw
        bundle = base.encoded(dict(spec, source_manifest_sha256=gate.sha(raw), assets=assets))
        filename = f"hegemon-release-assets-{label}.json"
        need(base.join.checked_bytes(directory, filename) == bundle, "asset manifest differs " + label)
        digests[filename] = gate.sha(bundle)
    need(set(digests) == expected == {p.name for p in directory.iterdir()}, "tag inventory changed")
    return digests, originals


def companion(directory, source):
    contract = gate.contract()
    content = {name: base.join.checked_bytes(ROOT, name) for name in INPUTS}
    need(all(gate.sha(value) == contract["controls"][name] for name, value in content.items())
         and gate.sha(content[pkg.PINS]) == pkg.PINS_SHA
         and pkg.build.parse(content[pkg.PINS]) == source["pins"] == contract["identity"]
         and gate.sha(content[pkg.NETWORK]) == source["pins"]["manifest_sha256"]
         and source["publishable"] is False and source["production_authorized"] is False,
         "network, approval or source mismatch")
    digests, originals = inventory(directory, source)
    content.update(originals)
    content["UNPUBLISHED.txt"] = (
        b"Local v0.12 companion only. No distribution, deployment or production authorization.\n"
        b"Use only separately authenticated products. No binary or executable helper is bundled.\n"
        b"The corresponding hegemon-node-<platform>[.exe] includes launch-smzl.\n"
        b"Offline arguments from this directory after independent product verification\n"
        b"launch-smzl --mode release --check --network-manifest config/mainnet/0.12/smzl.json "
        b"--pins config/mainnet/0.12/smzl.pins.json\n")
    content["inventory.json"] = base.encoded(dict(
        schema="hegemon.smzl-tag-companion.v1", version=pkg.VERSION,
        **{name: source[name] for name in PROVENANCE}, identity=source["pins"],
        source_contract_sha256=source["contract_sha256"], tag_asset_sha256=digests,
        companion_sha256={name: gate.sha(data) for name, data in content.items()},
        reconstructed_source_manifests=sorted(originals), binaries_executed=False,
        production_authorized=False, publishable=False))
    content["SHA256SUMS"] = "".join(
        f"{gate.sha(data)}  {name}\n" for name, data in sorted(content.items())).encode("ascii")
    return content


def exact(directory, expected):
    # Check every directory before descending, including extra or empty directories.
    def walk(folder, prefix):
        names = {n[len(prefix):].split("/", 1)[0] for n in expected if n.startswith(prefix)}
        need({p.name for p in folder.iterdir()} == names, "companion file set differs")
        for name in names:
            key = prefix + name
            path = folder / name
            info = path.lstat()
            need(not path.is_symlink() and not pkg.stock._is_reparse_point(info), "linked entry")
            if key in expected:
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                     and (os.name == "nt" or not info.st_mode & 0o111)
                     and base.join.checked_bytes(directory, key) == expected[key], "wrong companion " + key)
            else:
                need(stat.S_ISDIR(info.st_mode), "non-directory entry")
                walk(path, key + "/")
    walk(directory, "")


def stage(directory, expected):
    directory.mkdir(mode=0o700)
    for name, value in sorted(expected.items()):
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(value)


def run(command, assets, directory):
    assets, directory = assets.absolute(), directory.absolute()
    for path in (assets, directory):
        need(not path.is_symlink() and path.resolve() == path, "canonical directories required")
        need(path != ROOT and (ROOT not in path.parents or ROOT / "target" in path.parents),
             "use a separate directory outside the checkout or below target/")
    need(assets != directory and assets not in directory.parents and directory not in assets.parents,
         "companion and tag assets must be separate")
    need(assets.is_dir() and not pkg.stock._is_reparse_point(assets.lstat()), "asset directory required")
    if command == "verify":
        need(directory.is_dir() and not pkg.stock._is_reparse_point(directory.lstat()),
             "companion directory required")
    source = gate.source()
    expected = companion(assets, source)
    if command == "create":
        stage(directory, expected)
    exact(directory, expected)
    need(gate.source() == source and companion(assets, source) == expected,
         "source or assets changed during preparation")
    return dict(directory=str(directory), source_head=source["source_head"],
                inventory_sha256=gate.sha(expected["inventory.json"]),
                publishable=False, production_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run(args.command, args.assets, args.directory)
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError,
            pkg.stock.ManifestError) as error:
        parser.exit(1, f"SMZL companion rejected. {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
