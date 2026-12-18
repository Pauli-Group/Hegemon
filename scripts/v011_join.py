#!/usr/bin/env python3
"""Launch an integrity-checked v0.11 join bundle; never create wallet material."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import sys
from urllib.parse import urlsplit

SEEDS = ("hegemon.pauli.group:30333", "devnet.hegemonprotocol.com:30333")
NETWORK_SHA256 = "386f21b8d9b474fce096c0691ec7d625f292e9aadf0cd5f06fb4088442ec6754"
MAX_FILE = 1024 * 1024 * 1024
SOFTWARE_VERSIONS = {
    "v0.11": "0.11.0", "v0.11.1": "0.11.1", "v0.11.2": "0.11.2",
    "v0.11.3": "0.11.3", "v0.11.4": "0.11.4", "v0.11.5": "0.11.5", "v0.11.6": "0.11.6",
    "v0.11.7": "0.11.7", "v0.11.8": "0.11.8",
}
PUBLIC_SUBMIT_RELEASES = ("v0.11.3", "v0.11.4", "v0.11.5", "v0.11.6", "v0.11.7", "v0.11.8")


def fail(message: str) -> None:
    raise ValueError(message)


def require_v5_address(address: str) -> None:
    """Check the fixed public payout before exec. This file ships alone as start.py."""
    # wallet/src/address.rs: v5, suite 7, index, 4 recipient and 7 auth limbs,
    # then a 1568-byte ML-KEM-1024 encapsulation key. Accept only encode() form.
    prefix = "shca1"
    payload_bytes = 7 + 11 * 8 + 1568
    if (not isinstance(address, str) or not address.startswith(prefix)
            or len(address) != len(prefix) + (payload_bytes * 8 + 4) // 5 + 6):
        fail("mining requires the full lowercase public shca1 v5 address")
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    try:
        values = [alphabet.index(char) for char in address[len(prefix):]]
    except ValueError:
        fail("invalid lowercase shca1 v5 address alphabet")
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    hrp = prefix[:-1]
    checksum = 1
    for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        high = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for bit, generator in enumerate(generators):
            if high & (1 << bit):
                checksum ^= generator
    if checksum != 0x2BC830A3:
        fail("invalid shca1 v5 Bech32m checksum")
    payload = bytearray()
    bits = accumulator = 0
    for value in values[:-6]:
        accumulator = (accumulator << 5) | value
        bits += 5
        if bits >= 8:
            bits -= 8
            payload.append(accumulator >> bits)
            accumulator &= (1 << bits) - 1
    if bits >= 5 or accumulator or len(payload) != payload_bytes or payload[:3] != b"\x05\x07\x00":
        fail("canonical v5 suite 7 mining address required")
    modulus = (1 << 64) - (1 << 32) + 1
    if (not any(payload[7:39]) or not any(payload[39:71]) or
            any(int.from_bytes(payload[i:i + 8], "little") >= modulus for i in range(7, 95, 8))):
        fail("invalid v5 recipient or authorization key")
    # crypto/src/ml_kem.rs uses ml-kem 0.3.2 EncapsulationKey::new.
    # Two little-endian 12-bit coefficients per triple, then 32 opaque seed bytes.
    for i in range(95, len(payload) - 32, 3):
        pair = int.from_bytes(payload[i:i + 3], "little")
        if (pair & 0xFFF) >= 3329 or (pair >> 12) >= 3329:
            fail("invalid v5 ML-KEM public key")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def identity(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def path_matches_open_file(path_stat, opened_stat):
    # Windows path stat reports creation ctime, while fstat can report change
    # ctime. Compare birthtime for that cross-API pair, retaining file ID,
    # device, size and mtime; same-API before/after checks still compare ctime.
    if os.name == "nt":
        path_birth = getattr(path_stat, "st_birthtime_ns", None)
        opened_birth = getattr(opened_stat, "st_birthtime_ns", None)
        if path_birth is not None or opened_birth is not None:
            return path_birth is not None and opened_birth is not None and identity(path_stat)[:4] + (path_birth,) == identity(opened_stat)[:4] + (opened_birth,)
    return identity(path_stat) == identity(opened_stat)


def safe_file(root: Path, name: str) -> Path:
    relative = PurePosixPath(name)
    if not name or relative.is_absolute() or relative.as_posix() != name or any(
        part in ("", ".", "..") or ":" in part or "\\" in part for part in relative.parts
    ):
        fail(f"invalid bundle path: {name!r}")
    current = root
    for part in (None, *relative.parts):
        if part is not None:
            current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            fail(f"symlink/reparse point is not allowed: {current}")
        if current != root / relative and not stat.S_ISDIR(info.st_mode):
            fail(f"not a directory: {current}")
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
        fail(f"not a bounded regular file: {name}")
    return current


def checked_bytes(root: Path, name: str, limit: int = 1024 * 1024) -> bytes:
    path = safe_file(root, name)
    before = path.stat()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    safe_file(root, name)
    if len(data) > limit or not path_matches_open_file(before, opened) or identity(opened) != identity(after) or not path_matches_open_file(path.stat(), after):
        fail(f"file changed or exceeded size bound: {name}")
    return data


def digest_file(root: Path, name: str) -> str:
    path = safe_file(root, name)
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    safe_file(root, name)
    if not path_matches_open_file(before, opened) or identity(opened) != identity(after) or not path_matches_open_file(path.stat(), after):
        fail(f"file changed while hashing: {name}")
    return digest.hexdigest()


def read_json(root: Path, name: str):
    return json.loads(checked_bytes(root, name).decode("utf-8"), object_pairs_hook=unique_object)


def verify_bundle(root: Path, *, check_host: bool = True):
    sums = checked_bytes(root, "SHA256SUMS").decode("ascii")
    expected = {}
    for line in sums.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match or match[2] in expected or match[2] == "SHA256SUMS":
            fail("invalid or duplicate SHA256SUMS entry")
        expected[match[2]] = match[1]
    if "bundle.json" not in expected or "start.py" not in expected:
        fail("incomplete bundle checksums")
    for name, digest in expected.items():
        if digest_file(root, name) != digest:
            fail(f"bundle checksum mismatch: {name}")
    bundle = read_json(root, "bundle.json")
    if bundle.get("schema") != "hegemon.v011.join-bundle.v1" or bundle.get("release") != "v0.11":
        fail("not a v0.11 join bundle")
    if set(bundle.get("files", {})) != set(expected) - {"bundle.json"}:
        fail("bundle file inventory disagrees with SHA256SUMS")
    for name, details in bundle["files"].items():
        if details != {"sha256": expected[name], "size": safe_file(root, name).stat().st_size}:
            fail(f"bundle inventory mismatch: {name}")
    selected = bundle.get("platform")
    hosts = {("linux", "x86_64"): "linux-x86_64", ("darwin", "x86_64"): "macos-x86_64", ("darwin", "arm64"): "macos-arm64", ("win32", "amd64"): "windows-x86_64", ("win32", "x86_64"): "windows-x86_64"}
    if check_host and hosts.get((sys.platform, platform.machine().lower())) != selected:
        fail(f"wrong archive for this operating system/architecture: {selected}")
    release = read_json(root, "config/testnet/0.11/release.json")
    manifest_name = "config/testnet/0.11/network-manifest.json"
    if release.get("schema") != "hegemon.pre-mainnet.release.v1" or release.get("release") != "v0.11" or release.get("network") != "pre-mainnet" or release.get("cutover_status") != "ready" or release.get("public_genesis_pending") is not False:
        fail("release record is not ready for public v0.11 joining")
    software_release = bundle.get("software_release", "v0.11")
    software_version = bundle.get("software_version", "0.11.0")
    if software_release not in SOFTWARE_VERSIONS or SOFTWARE_VERSIONS[software_release] != software_version or release.get("software_release", "v0.11") != software_release or release.get("software_version", "0.11.0") != software_version:
        fail("bundle and release software identities disagree")
    if release.get("network_manifest_sha256") != NETWORK_SHA256 or digest_file(root, manifest_name) != NETWORK_SHA256 or release.get("seeds") != list(SEEDS):
        fail("frozen network identity/approved seeds mismatch")
    manifest = read_json(root, manifest_name)
    if manifest.get("profile") != "pre-mainnet":
        fail("wrong network manifest profile")
    binary = "bin/hegemon-node.exe" if selected == "windows-x86_64" else "bin/hegemon-node"
    if binary not in expected:
        fail("missing bundled node")
    return root / binary


def port_number(value):
    try:
        number = int(value)
    except (ValueError, TypeError) as error:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535") from error
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535")
    return number


def browser_origin(value):
    parsed = urlsplit(value)
    if (not value or value.strip() != value or any(ord(c) <= 32 or ord(c) == 127 or c in "*," for c in value)
            or parsed.scheme not in ("http", "https", "chrome-extension", "moz-extension")
            or not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.path or parsed.query or parsed.fragment):
        fail("public-submit CORS requires one exact browser Origin without wildcard, path, credentials, query or fragment")
    # Accessing .port rejects malformed ports before printing a launch command.
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        fail("public-submit CORS origin has an invalid port")
    return value


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mine", action="store_true", help="enable mining with a public reward address or solo payout schedule")
    parser.add_argument("--miner-address", help="full lowercase public shca1 v5 address (suite 7). Never supply a key or seed")
    parser.add_argument("--solo-payout-schedule", metavar="PATH", help="public v5 schedule exported by the wallet for this chain and checked by the node")
    parser.add_argument("--wallet-rpc", action="store_true", help="enable submission RPC on loopback only for your local native wallet")
    parser.add_argument("--public-submit-rpc", action="store_true", help="opt in to bounded public PrivateSpend submission (v0.11.3 through v0.11.8 bundles); loopback unless --rpc-external is explicit")
    parser.add_argument("--rpc-external", action="store_true", help="bind public-submit RPC on all interfaces; requires --public-submit-rpc")
    parser.add_argument("--rpc-cors", help="one exact browser Origin for public-submit; omitted means closed browser access; no wildcard")
    parser.add_argument("--data-dir", help="deliberately selected v0.11 node database; never an old-chain directory")
    parser.add_argument("--rpc-port", type=port_number, default=9944, help="RPC port, 1..65535 (default: 9944)")
    parser.add_argument("--p2p-port", type=port_number, default=30333, help="peer listener port, 1..65535 (default: 30333)")
    parser.add_argument("--check-only", action="store_true", help="verify bundle and print public launch arguments without starting a node")
    return parser.parse_args(argv)


def launch_command(root: Path, args, environment):
    binary = verify_bundle(root)
    if args.wallet_rpc and args.public_submit_rpc:
        fail("--wallet-rpc and --public-submit-rpc are incompatible")
    if args.rpc_external and not args.public_submit_rpc:
        fail("--rpc-external requires --public-submit-rpc; local wallet RPC stays loopback")
    if args.rpc_cors is not None and not args.public_submit_rpc:
        fail("--rpc-cors requires --public-submit-rpc")
    if args.public_submit_rpc:
        bundle = read_json(root, "bundle.json")
        software_release = bundle.get("software_release")
        if software_release not in PUBLIC_SUBMIT_RELEASES or bundle.get("software_version") != SOFTWARE_VERSIONS[software_release]:
            fail("public-submit requires an exact v0.11.3 through v0.11.8 bundle; other binaries cannot be relabeled")
        if args.rpc_cors is not None:
            browser_origin(args.rpc_cors)
    env = dict(environment)
    seeds = ",".join(SEEDS)
    if "HEGEMON_SEEDS" in env and env["HEGEMON_SEEDS"] != seeds:
        fail("inherited HEGEMON_SEEDS differs from the approved release list")
    if "HEGEMON_NODE_BIN" in env and Path(env["HEGEMON_NODE_BIN"]).absolute() != binary.absolute():
        fail("HEGEMON_NODE_BIN must name this bundle's verified node")
    mine_value = env.get("HEGEMON_MINE", "0")
    if mine_value not in ("0", "1"):
        fail("HEGEMON_MINE must be exactly 0 or 1")
    mining = args.mine or mine_value == "1"
    recipient = env.get("HEGEMON_MINER_ADDRESS", "")
    if args.miner_address is not None:
        if not args.miner_address or (recipient and recipient != args.miner_address):
            fail("--miner-address must be nonempty and agree with HEGEMON_MINER_ADDRESS")
        recipient = args.miner_address
    schedule = args.solo_payout_schedule if args.solo_payout_schedule is not None else env.get("HEGEMON_SOLO_PAYOUT_SCHEDULE", "")
    if (args.solo_payout_schedule is not None or schedule) and not schedule.strip():
        fail("solo payout schedule path must be nonblank")
    if mining and bool(recipient) == bool(schedule):
        fail("mining requires exactly one public reward address or solo payout schedule")
    if (recipient or schedule) and not mining:
        fail("a payout recipient or schedule requires explicit --mine or HEGEMON_MINE=1")
    if recipient:
        require_v5_address(recipient)
    data_dir = Path(args.data_dir or env.get("HEGEMON_NODE_PATH") or Path.home() / ".hegemon-node-v0.11").expanduser().absolute()
    if data_dir == root or root in data_dir.parents:
        fail("keep node state outside the release bundle")
    env.update(HEGEMON_SEEDS=seeds, HEGEMON_MINE="1" if mining else "0", HEGEMON_BOOTSTRAP_AUTHORING="0")
    if recipient:
        env["HEGEMON_MINER_ADDRESS"] = recipient
    else:
        env.pop("HEGEMON_MINER_ADDRESS", None)
    command = [str(binary), "--network", "pre-mainnet", "--network-manifest", str(root / "config/testnet/0.11/network-manifest.json"), "--base-path", str(data_dir), "--rpc-port", str(args.rpc_port), "--port", str(args.p2p_port), "--rpc-methods", "public-submit" if args.public_submit_rpc else "unsafe" if args.wallet_rpc else "safe", "--name", "Hegemon-v0.11"]
    if schedule:
        # An older node must reject the request instead of silently forfeiting rewards.
        env["HEGEMON_SOLO_PAYOUT_SCHEDULE"] = schedule
        command.append(f"--solo-payout-schedule={schedule}")
    if args.rpc_external:
        command.append("--rpc-external")
    if args.rpc_cors is not None:
        command.extend(["--rpc-cors", args.rpc_cors])
    return command, env


def main(argv=None):
    args = arguments(argv)
    try:
        root = Path(__file__).absolute().parent
        command, env = launch_command(root, args, os.environ)
        if args.check_only:
            print(json.dumps({"command": command, "environment": {key: env[key] for key in ("HEGEMON_SEEDS", "HEGEMON_MINE", "HEGEMON_BOOTSTRAP_AUTHORING")}, "wallet_rpc": args.wallet_rpc, "public_submit_rpc": args.public_submit_rpc}, indent=2))
            return 0
        os.execve(command[0], command, env)
    except (ValueError, OSError, UnicodeError, KeyError, TypeError) as error:
        print(f"v0.11 launcher: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
