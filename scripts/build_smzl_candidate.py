#!/usr/bin/env python3
"""Build and check four native unpublished SMZL artifacts offline in a clean candidate checkout.

Use an isolated writable checkout. This program does not authorize a release,
start a node, package a launcher or select any network by default.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INTEL_MAC = "x86_64-apple-darwin"
PRODUCTS = (("hegemon-node", "hegemon-node"), ("wallet", "wallet"),
            ("walletd", "walletd"), ("wallet", "private-spend"))
VERSION = "0.12.0"
RUST = "1.91.1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate JSON key")
        result[name] = value
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def parse(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(value, dict), "expected a JSON object")
    canonical(value)  # Reject NaN and infinities.
    return value


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not path.is_symlink(), f"expected a regular file at {path}")
    return info


def read(path):
    info = regular(path)
    require(0 < info.st_size <= 1024 * 1024, f"invalid input size at {path}")
    with path.open("rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "input changed while opening")
        raw = stream.read(info.st_size + 1)
    require(len(raw) == info.st_size, "input size changed")
    return raw


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build_env():
    # Discard deployment, compiler, target, node, Python and Git overrides.
    keep = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
            "TMP", "TEMP", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "SDKROOT", "INCLUDE", "LIB")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    jobs = os.environ.get("CARGO_BUILD_JOBS", "1")
    require(re.fullmatch(r"[1-9][0-9]{0,2}", jobs), "invalid CARGO_BUILD_JOBS")
    env.update(CARGO_BUILD_JOBS=jobs, CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
               RUSTUP_TOOLCHAIN=RUST,
               PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", GIT_OPTIONAL_LOCKS="0")
    return env


def source_path_flags(root, env):
    """Construct only rustc source-path mappings. Never append caller-provided flags."""
    # Cargo separates encoded arguments with ASCII unit separators, even on Windows.
    # Each remap is one argument, including paths containing spaces.
    home = env.get("USERPROFILE" if os.name == "nt" else "HOME")
    require(home, "an absolute build home is required for source path remapping")
    paths = [(home, "/build/home"),
             (env.get("CARGO_HOME", os.path.join(home, ".cargo")), "/build/cargo"),
             (env.get("RUSTUP_HOME", os.path.join(home, ".rustup")), "/build/rustup"),
             (str(root), "/build/hegemon")]
    mappings = {}
    for source, target in paths:
        path = Path(source)
        require(path.is_absolute() and path.parent != path and ".." not in path.parts
                and "=" not in source and not any(ord(c) < 32 or ord(c) == 127 for c in source),
                "unsafe source path for Rust remapping")
        mappings[str(path)] = target
    # rustc applies the last matching prefix. More specific directories come last.
    prefixes = sorted(mappings, key=lambda value: (len(Path(value).parts), value))
    return "\x1f".join(f"--remap-path-prefix={p}={mappings[p]}" for p in prefixes)


def output(argv, cwd, env, timeout=30):
    try:
        result = subprocess.run(argv, cwd=cwd, env=env, check=True, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or b"")[-4096:].decode("utf-8", "replace").strip()
        raise ValueError(f"{exc} {detail}") from exc
    if result.stderr:
        message = result.stderr[-4096:].decode("utf-8", "replace").strip()
        raise ValueError(f"unexpected diagnostics from {argv[0]} {message}")
    return result.stdout


def clean(root, env):
    status = output(["git", "status", "--porcelain=v1", "--untracked-files=all"], root, env, 120)
    require(not status.strip(), "use a clean committed candidate checkout")
    return output(["git", "rev-parse", "HEAD", "HEAD^{tree}"], root, env).decode().splitlines()


def release_dir(host):
    # Match build-macos-intel in release.yml. Only the detected Intel Mac host
    # builds with a target argument. There is no user-supplied cross target.
    return Path("target") / INTEL_MAC / "release" if host == INTEL_MAC else Path("target/release")


def build_command(host):
    command = ["bash", "scripts/build_release_artifacts.sh"]
    if host == INTEL_MAC:
        command.extend(["--target", INTEL_MAC])
    return command


def artifact_manifest(host):
    return release_dir(host) / "hegemon-release-artifacts.json"


def receipt_path(host):
    return release_dir(host) / "smzl-candidate.json"


def products(host):
    suffix = ".exe" if "windows" in host else ""
    return [(package, name, (release_dir(host) / (name + suffix)).as_posix()) for package, name in PRODUCTS]


def verify(root, env, host, source):
    manifest = artifact_manifest(host)
    raw = read(root / manifest)
    command = [sys.executable, "-I", "-B", "scripts/release_artifact_manifest.py", "verify",
               "--manifest", manifest.as_posix()]
    for spec in products(host):
        command.extend(["--expect", ":".join(spec)])
    actual = parse(output(command, root, env, 600))
    require(canonical(parse(raw)) == canonical(actual) and read(root / manifest) == raw,
            "artifact manifest changed during verification")
    require(actual["target_triple"] == host, "artifact manifest does not match the native host")
    require([actual["source_head"], actual["source_index_tree"]] == source,
            "artifact source differs from initial checkout")
    require(actual["cargo_lock_sha256"] == sha(read(root / "Cargo.lock")), "Cargo.lock mismatch")
    require(re.fullmatch("[0-9a-f]{64}", actual["source_tree_sha256"]), "bad source digest")
    require(len(actual["artifacts"]) == 4, "incomplete native artifact inventory")
    for record, spec in zip(actual["artifacts"], products(host)):
        require((record["package"], record["binary"], record["path"]) == spec, "unexpected product")
        path = root / spec[2]
        require(regular(path).st_size == record["size"] > 0, "product size differs")
        with path.open("rb") as file:
            digest = hashlib.sha256()
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        require(digest.hexdigest() == record["sha256"], "product hash differs for " + spec[1])
    return actual, sha(raw)


def check_products(root, host, pins, pins_path, network_path, scratch):
    env = {"HOME": str(scratch), "USERPROFILE": str(scratch), "TMPDIR": str(scratch),
           "TEMP": str(scratch), "TMP": str(scratch)}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    versions = {}
    for _, binary, path in products(host):
        label = output([str(root / path), "--version"], scratch, env).decode().strip()
        require(label == binary + " " + VERSION, "wrong product label for " + binary)
        versions[binary] = label
    command = [str(root / products(host)[0][2]), "launch-smzl", "--mode", "release",
               "--pins", str(pins_path), "--network-manifest", str(network_path), "--check"]
    answer = parse(output(command, scratch, env))
    expected = dict(schema="hegemon.smzl-selection.v1", pins=pins, isolated=True,
                    production_authorized=False)
    require(canonical(answer) == canonical(expected), "native SMZL selection mismatch")
    return versions, answer


def fresh_output(root, host=None):
    directory = root
    for part in release_dir(host).parts:
        directory /= part
        if os.path.lexists(directory):
            require(not directory.is_symlink() and directory.is_dir(), "invalid build directory")
    require(not os.path.lexists(root / receipt_path(host)),
            "prior SMZL receipt exists. Preserve it and use a fresh checkout or move it first")


def save(path, value):
    # A hard link makes the complete file visible at once and never overwrites an existing receipt.
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".smzl-receipt-") as directory:
        ready = Path(directory) / "receipt.json"
        with ready.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(ready, path)


def build(root, mode, pins_path, network_path):
    require(mode == "release", "use --mode release. Provisional mode is unsupported")
    fresh_output(root)
    pins_path, network_path = pins_path.absolute(), network_path.absolute()
    pins_raw, network_raw = read(pins_path), read(network_path)
    pins, network = parse(pins_raw), parse(network_raw)
    require(pins["mode"] == mode and pins["version"] == VERSION, "wrong release pins")
    require(network["profile"] == "mainnet" and pins["manifest_sha256"] == sha(network_raw),
            "network manifest does not match the supplied pins")
    env = build_env()
    source = clean(root, env)
    rustc = output(["rustc", "-vV"], root, env).decode()
    hosts = re.findall(r"^host: ([A-Za-z0-9_.-]+)$", rustc, re.MULTILINE)
    require(len(hosts) == 1, "missing native rustc host")
    require("release: " + RUST in rustc.splitlines(), "rustc release differs from pinned toolchain")
    host = hosts[0]
    fresh_output(root, host)
    for path in [root / artifact_manifest(host)] + [root / item[2] for item in products(host)]:
        require(not os.path.lexists(path),
                f"prior output at {path}. Preserve it and use a fresh checkout or move previous results first")
    # Limit remapping to the build. Absolute paths never enter the portable JSON receipt.
    compiler_env = dict(env, CARGO_ENCODED_RUSTFLAGS=source_path_flags(root, env))
    command = build_command(host)
    subprocess.run(command, cwd=root, env=compiler_env, stdin=subprocess.DEVNULL, stdout=sys.stderr, check=True)
    fresh_output(root, host)
    manifest, digest = verify(root, env, host, source)
    require(read(pins_path) == pins_raw and read(network_path) == network_raw, "inputs changed during build")
    with tempfile.TemporaryDirectory(dir=root / release_dir(host), prefix=".smzl-check-") as tmp:
        versions, check = check_products(root, host, pins, pins_path, network_path, Path(tmp))
    require(verify(root, env, host, source) == (manifest, digest), "artifact manifest changed after checks")
    require(clean(root, env) == source, "source changed during build")
    require(read(pins_path) == pins_raw and read(network_path) == network_raw, "inputs changed during checks")
    fresh_output(root, host)
    receipt = dict(schema="hegemon.smzl-candidate.v1", mode=mode, version=VERSION,
                   publishable=False, production_authorized=False, isolated=True,
                   build_command=command, cargo_net_offline=True, rustc=rustc,
                   cargo_build_jobs=int(env["CARGO_BUILD_JOBS"]), rustup_toolchain=RUST,
                   pins_sha256=sha(pins_raw), manifest_sha256=sha(network_raw),
                   artifact_manifest_sha256=digest, artifact_manifest=manifest,
                   versions=versions, node_check=check)
    save(root / receipt_path(host), receipt)
    return receipt


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--mode", metavar="release", required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--network-manifest", type=Path, required=True)
    args = parser.parse_args(argv)
    for name in ("--mode", "--pins", "--network-manifest"):
        if sum(arg.split("=", 1)[0] == name for arg in argv) != 1:
            parser.error("specify " + name + " exactly once")
    return args


def main(argv):
    args = arguments(argv)
    try:
        result = build(ROOT, args.mode, args.pins, args.network_manifest)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("SMZL candidate build failed. No new receipt issued.", exc, file=sys.stderr)
        return 1
    print(canonical(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
