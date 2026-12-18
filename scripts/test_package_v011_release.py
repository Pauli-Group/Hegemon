#!/usr/bin/env python3
"""Focused archive/launcher checks; no node, wallet or proof is executed."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile
from types import SimpleNamespace

try:
    from . import package_v011_release as pack
    from . import v011_join as join
except ImportError:  # Direct script invocation.
    import package_v011_release as pack
    import v011_join as join

ADDRESS = runpy.run_path(str(Path(__file__).resolve().with_name("v5_launcher_fixtures.py")))


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.assets = self.root / "assets"
        self.source.mkdir()
        self.assets.mkdir()
        actual = Path(__file__).absolute().parent.parent
        for name in pack.SOURCE_FILES:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((actual / name).read_bytes())
        release_path = self.source / "config/testnet/0.11/release.json"
        release = json.loads(release_path.read_text(encoding="utf-8"))
        release.update(cutover_status="ready", public_genesis_pending=False, software_release="v0.11", software_version="0.11.0")
        release_path.write_bytes(pack.encoded(release))
        pins = {}
        for selected, (triple, fmt) in pack.PLATFORMS.items():
            rows = []
            for binary in pack.IDENTITIES:
                name = f"{binary}-{selected}" + (".exe" if selected.startswith("windows") else "")
                data = self.native(selected)
                (self.assets / name).write_bytes(data)
                digest = pack.sha(data)
                (self.assets / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="ascii")
                rows.append(dict(package="wallet" if binary == "private-spend" else binary, binary=binary, name=name, sha256=digest, size=len(data), native_format=fmt, checksum_name=name + ".sha256"))
            raw = pack.encoded(dict(schema_version=1, source_head=pack.BUILD_SOURCE, source_index_tree=pack.BUILD_TREE, source_tree_sha256=pack.SOURCE_TREE_SHA256, cargo_lock_sha256=pack.CARGO_LOCK_SHA256, target_triple=triple, source_manifest_sha256="a" * 64, assets=rows))
            (self.assets / f"hegemon-release-assets-{selected}.json").write_bytes(raw)
            pins[selected] = pack.sha(raw)
        # Synthetic native headers replace only the fixture's reviewed manifest hashes.
        self.patch = mock.patch.dict(pack.APPROVED_MANIFESTS, pins, clear=True)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    @staticmethod
    def native(selected):
        data = bytearray(256)
        if selected.startswith("linux"):
            data[:6] = b"\x7fELF\x02\x01"
            data[18:20] = (62).to_bytes(2, "little")
        elif selected.startswith("macos"):
            data[:4] = b"\xcf\xfa\xed\xfe"
            data[4:8] = (0x0100000C if selected.endswith("arm64") else 0x01000007).to_bytes(4, "little")
        else:
            data[:2] = b"MZ"
            data[60:64] = (128).to_bytes(4, "little")
            data[128:134] = b"PE\0\0\x64\x86"
        return bytes(data)

    def fixture_bundle(self, selected="linux-x86_64"):
        manifests = pack.validate_assets(self.assets)
        entries = pack.members(self.source, self.assets, selected, manifests[selected], "b" * 40)
        bundle = self.root / ("bundle-" + selected)
        bundle.mkdir()
        for name, (data, mode) in entries.items():
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        return bundle, entries

    def set_bundle_software(self, bundle, software_release, software_version, *, metadata_pair=None):
        """Reseal only synthetic bundle metadata, without changing any binary."""
        release_name = "config/testnet/0.11/release.json"
        release_path = bundle / release_name
        release = json.loads(release_path.read_bytes())
        release_pair = metadata_pair or (software_release, software_version)
        release.update(software_release=release_pair[0], software_version=release_pair[1])
        release_raw = pack.encoded(release)
        release_path.write_bytes(release_raw)
        record = json.loads((bundle / "bundle.json").read_bytes())
        record.update(software_release=software_release, software_version=software_version)
        record["files"][release_name] = {"size": len(release_raw), "sha256": pack.sha(release_raw)}
        record_raw = pack.encoded(record)
        (bundle / "bundle.json").write_bytes(record_raw)
        checksums = {name: details["sha256"] for name, details in record["files"].items()}
        checksums["bundle.json"] = pack.sha(record_raw)
        (bundle / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(checksums.items())), encoding="ascii")

    def test_four_platform_native_formats_and_architectures(self):
        self.assertEqual(set(pack.validate_assets(self.assets)), set(pack.PLATFORMS))
        for selected in pack.PLATFORMS:
            wrong = bytearray(self.native(selected))
            wrong[18 if selected.startswith("linux") else 4 if selected.startswith("macos") else 132] ^= 1
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                pack.native(wrong, selected)

    def test_exact_36_files_and_no_symlinks(self):
        for name in sorted(pack.expected_inputs()):
            original = self.assets / name
            saved = original.read_bytes()
            original.unlink()
            with self.subTest(missing=name), self.assertRaises((ValueError, OSError)):
                pack.validate_assets(self.assets)
            original.write_bytes(saved)
        (self.assets / "unexpected").write_bytes(b"x")
        with self.assertRaises(ValueError):
            pack.validate_assets(self.assets)
        (self.assets / "unexpected").unlink()
        binary = self.assets / "hegemon-node-linux-x86_64"
        saved = binary.read_bytes()
        binary.unlink()
        binary.symlink_to(self.source / "scripts/v011_join.py")
        with self.assertRaises(ValueError):
            pack.validate_assets(self.assets)
        binary.unlink()
        binary.write_bytes(saved)

    def test_changed_binary_sidecar_or_manifest_rejected(self):
        for name in ("wallet-linux-x86_64", "wallet-linux-x86_64.sha256", "hegemon-release-assets-linux-x86_64.json"):
            path = self.assets / name
            saved = path.read_bytes()
            path.write_bytes(saved + b"x")
            with self.subTest(name=name), self.assertRaises(ValueError):
                pack.validate_assets(self.assets)
            path.write_bytes(saved)

    def test_all_archives_deterministic_safe_modes_and_original_provenance(self):
        manifests = pack.validate_assets(self.assets)
        for selected in pack.PLATFORMS:
            with self.subTest(selected=selected):
                entries = pack.members(self.source, self.assets, selected, manifests[selected], "b" * 40)
                windows = selected.startswith("windows")
                first, second = self.root / (selected + ".one"), self.root / (selected + ".two")
                pack.write_archive(first, "bundle", entries, windows)
                pack.write_archive(second, "bundle", entries, windows)
                self.assertEqual(first.read_bytes(), second.read_bytes())
                if windows:
                    with zipfile.ZipFile(first) as archive:
                        data = {name: archive.read(name) for name in archive.namelist()}
                        self.assertTrue(all(stat.S_ISREG(info.external_attr >> 16) for info in archive.infolist()))
                else:
                    with tarfile.open(first) as archive:
                        data = {entry.name: archive.extractfile(entry).read() for entry in archive}
                        self.assertTrue(all(entry.isfile() and entry.uid == entry.gid == entry.mtime == 0 and entry.mode in (0o644, 0o755) for entry in archive.getmembers()))
                self.assertEqual(set(data), {"bundle/" + name for name in entries})
                self.assertEqual(data[f"bundle/provenance/hegemon-release-assets-{selected}.json"], manifests[selected][1])
                self.assertNotIn(b"ExecutionPolicy", b"".join(value for key, value in data.items() if key.endswith((".cmd", ".sh"))))
                mapping = json.loads(data["bundle/bundle.json"])
                self.assertEqual(mapping["binary_build_source_head"], pack.BUILD_SOURCE)
                self.assertEqual(mapping["packaging_source_commit"], "b" * 40)
                self.assertEqual(len(mapping["binaries"]), 4)
                for line in data["bundle/SHA256SUMS"].decode().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(digest, pack.sha(data["bundle/" + name]))

    def test_runtime_bundle_integrity_and_metadata(self):
        bundle, _ = self.fixture_bundle()
        self.assertEqual(join.verify_bundle(bundle, check_host=False), bundle / "bin/hegemon-node")
        (bundle / "bin/wallet").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            join.verify_bundle(bundle, check_host=False)

    def test_runtime_bundle_preserves_old_versions_and_accepts_exact_v0118(self):
        bundle, _ = self.fixture_bundle()
        for software_release, software_version in (("v0.11", "0.11.0"), ("v0.11.1", "0.11.1"),
                ("v0.11.2", "0.11.2"), ("v0.11.3", "0.11.3"), ("v0.11.4", "0.11.4"),
                ("v0.11.5", "0.11.5"), ("v0.11.6", "0.11.6"), ("v0.11.7", "0.11.7"),
                ("v0.11.8", "0.11.8")):
            with self.subTest(release=software_release):
                self.set_bundle_software(bundle, software_release, software_version)
                self.assertEqual(join.verify_bundle(bundle, check_host=False), bundle / "bin/hegemon-node")

    def test_runtime_bundle_rejects_unknown_future_and_mismatched_versions_even_when_resealed(self):
        bundle, _ = self.fixture_bundle()
        for software_release, software_version, metadata_pair in (
                ("v0.11.9", "0.11.9", None), ("v1.0", "1.0.0", None),
                ("v0.11.4", "0.11.3", None), ("v0.11.3", "0.11.4", None),
                ("v0.11.4", "0.11.4", ("v0.11.3", "0.11.3")),
                ("v0.11.5", "0.11.4", None), ("v0.11.4", "0.11.5", None),
                ("v0.11.5", "0.11.5", ("v0.11.4", "0.11.4")),
                ("v0.11.6", "0.11.6", ("v0.11.5", "0.11.5")), ("v0.11.6", "0.11.5", None),
                ("v0.11.7", "0.11.7", ("v0.11.6", "0.11.6")), ("v0.11.7", "0.11.6", None),
                ("v0.11.8", "0.11.8", ("v0.11.7", "0.11.7")), ("v0.11.8", "0.11.7", None)):
            with self.subTest(release=software_release, version=software_version, metadata=metadata_pair):
                self.set_bundle_software(bundle, software_release, software_version, metadata_pair=metadata_pair)
                with self.assertRaisesRegex(ValueError, "software identities disagree"):
                    join.verify_bundle(bundle, check_host=False)

    def test_pending_metadata_prevents_any_output(self):
        path = self.source / "config/testnet/0.11/release.json"
        value = json.loads(path.read_bytes())
        value["cutover_status"] = "pending"
        path.write_bytes(pack.encoded(value))
        output = self.root / "output"
        with self.assertRaises(ValueError):
            pack.package(self.source, self.assets, output, "b" * 40)
        self.assertFalse(output.exists())

    def test_output_never_overwrites(self):
        output = self.root / "output"
        output.mkdir()
        marker = output / "retained"
        marker.write_text("keep")
        with self.assertRaises(ValueError):
            pack.package(self.source, self.assets, output, "b" * 40)
        self.assertEqual(marker.read_text(), "keep")

    def test_sync_and_wallet_rpc_arguments_never_start_a_node(self):
        bundle, _ = self.fixture_bundle()
        binary = bundle / "bin/hegemon-node"
        with mock.patch.object(join, "verify_bundle", return_value=binary):
            command, env = join.launch_command(bundle, join.arguments([]), {"HEGEMON_BOOTSTRAP_AUTHORING": "1", "HEGEMON_MINE": "0"})
            self.assertEqual(command[command.index("--rpc-methods") + 1], "safe")
            self.assertEqual(env["HEGEMON_MINE"], "0")
            self.assertEqual(env["HEGEMON_BOOTSTRAP_AUTHORING"], "0")
            self.assertEqual(env["HEGEMON_SEEDS"], ",".join(join.SEEDS))
            self.assertNotIn("--dev", command)
            self.assertNotIn("--rpc-external", command)
            self.assertNotIn("--tmp", command)
            command, _ = join.launch_command(bundle, join.arguments(["--wallet-rpc", "--data-dir", str(self.root / "chosen-state")]), {})
            self.assertEqual(command[command.index("--rpc-methods") + 1], "unsafe")
            self.assertNotIn("--rpc-external", command)

    def test_public_rpc_requires_new_bundle_and_explicit_external_opt_in(self):
        bundle, _ = self.fixture_bundle()
        binary = bundle / "bin/hegemon-node"
        with mock.patch.object(join, "verify_bundle", return_value=binary):
            with self.assertRaisesRegex(ValueError, "exact v0.11.3"):
                join.launch_command(bundle, join.arguments(["--public-submit-rpc"]), {})
            for version in ("0.11.3", "0.11.4", "0.11.5", "0.11.6", "0.11.7", "0.11.8"):
                with self.subTest(version=version):
                    record = json.loads((bundle / "bundle.json").read_text())
                    record.update(software_release="v" + version, software_version=version)
                    (bundle / "bundle.json").write_bytes(pack.encoded(record))
                    command, _ = join.launch_command(bundle, join.arguments(["--public-submit-rpc"]), {})
                    self.assertEqual(command[command.index("--rpc-methods") + 1], "public-submit")
                    self.assertNotIn("--rpc-external", command)
                    self.assertNotIn("--rpc-cors", command)
                    command, _ = join.launch_command(bundle, join.arguments(["--public-submit-rpc", "--rpc-external", "--rpc-cors", "chrome-extension://test-wallet"]), {})
                    self.assertIn("--rpc-external", command)
                    self.assertEqual(command[command.index("--rpc-cors") + 1], "chrome-extension://test-wallet")

    def test_exact_v0115_bundle_passes_integrity_before_public_submit_launch(self):
        bundle, _ = self.fixture_bundle()
        self.set_bundle_software(bundle, "v0.11.5", "0.11.5")
        with mock.patch.object(join.sys, "platform", "linux"), mock.patch.object(join.platform, "machine", return_value="x86_64"):
            command, _ = join.launch_command(bundle, join.arguments(["--public-submit-rpc"]), {})
            self.assertEqual(command[0], str(bundle / "bin/hegemon-node"))
            self.assertEqual(command[command.index("--rpc-methods") + 1], "public-submit")
            self.assertNotIn("--rpc-external", command)
            self.set_bundle_software(bundle, "v0.11.5", "0.11.5", metadata_pair=("v0.11.4", "0.11.4"))
            with self.assertRaisesRegex(ValueError, "software identities disagree"):
                join.launch_command(bundle, join.arguments(["--public-submit-rpc"]), {})

    def test_public_rpc_rejects_old_future_and_mismatched_software_pairs(self):
        bundle, _ = self.fixture_bundle()
        with mock.patch.object(join, "verify_bundle", return_value=bundle / "bin/hegemon-node"):
            for software_release, software_version in (("v0.11", "0.11.0"), ("v0.11.1", "0.11.1"),
                    ("v0.11.2", "0.11.2"), ("v0.11.9", "0.11.9"),
                    ("v0.11.4", "0.11.3"), ("v0.11.3", "0.11.4"),
                    ("v0.11.5", "0.11.4"), ("v0.11.4", "0.11.5"),
                    ("v0.11.7", "0.11.6"), ("v0.11.6", "0.11.7"),
                    ("v0.11.8", "0.11.7"), ("v0.11.7", "0.11.8")):
                with self.subTest(release=software_release, version=software_version):
                    record = json.loads((bundle / "bundle.json").read_bytes())
                    record.update(software_release=software_release, software_version=software_version)
                    (bundle / "bundle.json").write_bytes(pack.encoded(record))
                    with self.assertRaisesRegex(ValueError, "exact v0.11.3 through v0.11.8"):
                        join.launch_command(bundle, join.arguments(["--public-submit-rpc"]), {})

    def test_public_rpc_rejects_unsafe_combinations_and_wildcard_origins(self):
        bundle, _ = self.fixture_bundle()
        rejected = (["--wallet-rpc", "--public-submit-rpc"], ["--rpc-external"],
                    ["--wallet-rpc", "--rpc-external"], ["--rpc-cors", "https://wallet.example"],
                    ["--public-submit-rpc", "--rpc-cors", "*"],
                    ["--public-submit-rpc", "--rpc-cors", "https://a.example,https://b.example"],
                    ["--public-submit-rpc", "--rpc-cors", ""],
                    ["--public-submit-rpc", "--rpc-cors", "https://wallet.example/"],
                    ["--public-submit-rpc", "--rpc-cors", "https://user@wallet.example"],
                    ["--public-submit-rpc", "--rpc-cors", "https://wallet.example?q=1"],
                    ["--public-submit-rpc", "--rpc-cors", "https://wallet.example:invalid"],
                    ["--public-submit-rpc", "--rpc-cors", "null"])
        with mock.patch.object(join, "verify_bundle", return_value=bundle / "bin/hegemon-node"):
            for version in ("0.11.3", "0.11.4", "0.11.5", "0.11.6", "0.11.7", "0.11.8"):
                record = json.loads((bundle / "bundle.json").read_bytes())
                record.update(software_release="v" + version, software_version=version)
                (bundle / "bundle.json").write_bytes(pack.encoded(record))
                for argv in rejected:
                    with self.subTest(version=version, argv=argv), self.assertRaises(ValueError):
                        join.launch_command(bundle, join.arguments(argv), {})

    def test_explicit_mining_requires_public_address_and_fixed_seeds(self):
        bundle, _ = self.fixture_bundle()
        with mock.patch.object(join, "verify_bundle", return_value=bundle / "bin/hegemon-node"):
            for argv, environment in ((["--mine"], {}), ([], {"HEGEMON_MINE": "true"}), ([], {"HEGEMON_SEEDS": "other:30333"}), ([], {"HEGEMON_NODE_BIN": "/other/node"}), ([], {"HEGEMON_MINER_ADDRESS": "shca1" + "q" * 110})):
                with self.subTest(argv=argv, environment=environment), self.assertRaises(ValueError):
                    join.launch_command(bundle, join.arguments(argv), environment)
            public = ADDRESS["V5"]
            _, env = join.launch_command(bundle, join.arguments(["--mine", "--miner-address", public]), {})
            self.assertEqual(env["HEGEMON_MINE"], "1")
            self.assertEqual(env["HEGEMON_MINER_ADDRESS"], public)

    def test_fixed_v5_public_address_boundaries(self):
        valid = ADDRESS["V5"]
        raw = ADDRESS["payload"]()
        encode = ADDRESS["encode"]
        self.assertEqual(len(valid), 2672)
        join.require_v5_address(valid)
        # A zero extension is valid when the four leading authority words are nonzero.
        join.require_v5_address(encode(raw[:71] + bytes(24) + raw[95:]))
        malformed = {
            "legacy": ADDRESS["SHORT"],
            "version": encode(b"\x04" + raw[1:]),
            "suite": encode(b"\x05\x03" + raw[2:]),
            "suite endian": encode(b"\x05\x00\x07" + raw[3:]),
            "wrong variant": encode(raw, variant=1),
            "noncanonical padding": encode(raw, pad=1),
            "truncated": encode(raw[:-1]),
            "extra byte": encode(raw + b"\0"),
            "hrp": "x" + valid[1:],
            "checksum": valid[:-1] + ("q" if valid[-1] != "q" else "p"),
            "alphabet": valid[:9] + "b" + valid[10:],
            "case": valid.upper(),
            "mixed": valid[:5] + valid[5:].upper(),
            "whitespace": valid + "\n",
            "zero recipient": encode(raw[:7] + bytes(32) + raw[39:]),
            "zero auth prefix": encode(raw[:39] + bytes(32) + raw[71:]),
        }
        for i in range(7, 95, 8):
            malformed[f"noncanonical limb at {i}"] = encode(
                raw[:i] + ADDRESS["GOLDILOCKS"].to_bytes(8, "little") + raw[i + 8:])
        for pos, coeff in ((95, 3329), (len(raw) - 35, 3329 << 12)):
            malformed[f"noncanonical KEM at {pos}"] = encode(
                raw[:pos] + coeff.to_bytes(3, "little") + raw[pos + 3:])
        for name, value in malformed.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                join.require_v5_address(value)

    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "requires a POSIX stub executable")
    def test_packaged_launcher_executes_only_synthetic_node_stub_with_fixed_address(self):
        host = {("linux", "x86_64"): "linux-x86_64", ("darwin", "arm64"): "macos-arm64",
                ("darwin", "x86_64"): "macos-x86_64"}.get((sys.platform, platform.machine().lower()))
        if not host:
            self.skipTest("no matching bundle platform")
        bundle, entries = self.fixture_bundle(host)
        self.assertIn(b"shca1 v5", entries["QUICKSTART.md"][0])
        node = "bin/hegemon-node"
        stub = (b"#!/usr/bin/env python3\nimport json, os, sys\n"
                b"print(json.dumps([sys.argv, os.environ['HEGEMON_MINER_ADDRESS'], "
                b"os.environ['HEGEMON_MINE'], os.environ['HEGEMON_SEEDS']]))\n")
        (bundle / node).write_bytes(stub)
        record = json.loads((bundle / "bundle.json").read_bytes())
        record["files"][node] = {"sha256": pack.sha(stub), "size": len(stub)}
        (bundle / "bundle.json").write_bytes(pack.encoded(record))
        self.set_bundle_software(bundle, "v0.11.8", "0.11.8")

        def run(*args, **overrides):
            return subprocess.run(
                ["sh", str(bundle / "start.sh"), *args], cwd=self.root,
                env={"PATH": os.environ["PATH"], "HOME": str(self.root),
                     "TMPDIR": str(self.root), **overrides}, text=True,
                capture_output=True, timeout=10)

        valid, legacy = ADDRESS["V5"], ADDRESS["SHORT"]
        for result in (run("--mine", "--miner-address", valid),
                       run(HEGEMON_MINE="1", HEGEMON_MINER_ADDRESS=valid)):
            self.assertEqual(result.returncode, 0, result.stderr)
            argv, address, mining, seeds = json.loads(result.stdout)
            self.assertEqual(argv[0], str(bundle / node))
            self.assertNotIn(valid, " ".join(argv))
            self.assertEqual((address, mining, seeds), (valid, "1", ",".join(join.SEEDS)))
        preview = run("--check-only", "--mine", "--miner-address", valid)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertNotIn(valid, preview.stdout)
        for result in (run("--mine", "--miner-address", legacy),
                       run("--check-only", "--mine", "--miner-address", legacy),
                       run(HEGEMON_MINE="1", HEGEMON_MINER_ADDRESS=legacy),
                       run("--mine", "--miner-address", "", HEGEMON_MINER_ADDRESS=valid),
                       run("--mine", "--miner-address", valid, HEGEMON_MINER_ADDRESS=legacy)):
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn(legacy, result.stderr)

    def test_solo_schedule_is_passed_explicitly_and_cannot_mix_with_a_fixed_recipient(self):
        bundle, _ = self.fixture_bundle()
        self.set_bundle_software(bundle, "v0.11.6", "0.11.6")
        schedule = str(self.root / "solo payouts.json")
        env_name = "HEGEMON_SOLO_PAYOUT_SCHEDULE"
        with mock.patch.object(join.sys, "platform", "linux"), mock.patch.object(join.platform, "machine", return_value="x86_64"):
            for argv, environment in (
                (["--mine", "--solo-payout-schedule", schedule], {}),
                ([], {"HEGEMON_MINE": "1", env_name: schedule}),
            ):
                command, env = join.launch_command(bundle, join.arguments(argv), environment)
                self.assertIn("--solo-payout-schedule=" + schedule, command)
                self.assertEqual(env[env_name], schedule)
                self.assertEqual(env["HEGEMON_MINE"], "1")
                self.assertNotIn("HEGEMON_MINER_ADDRESS", env)
                self.assertEqual(env["HEGEMON_SEEDS"], ",".join(join.SEEDS))
            address = ADDRESS["V5"]
            for argv, environment in (
                (["--mine", "--miner-address", address], {env_name: schedule}),
                (["--mine", "--solo-payout-schedule", schedule], {"HEGEMON_MINER_ADDRESS": address}),
                (["--mine", "--solo-payout-schedule", ""], {}),
                (["--mine"], {env_name: "   "}),
                ([], {env_name: schedule}),
            ):
                with self.subTest(argv=argv, environment=environment), self.assertRaises(ValueError):
                    join.launch_command(bundle, join.arguments(argv), environment)

    def test_port_arguments_use_native_flags_without_external_rpc(self):
        bundle, _ = self.fixture_bundle()
        with mock.patch.object(join, "verify_bundle", return_value=bundle / "bin/hegemon-node"):
            for argv, rpc, peer in (([], "9944", "30333"), (["--rpc-port", "39944", "--p2p-port", "30335"], "39944", "30335"), (["--rpc-port", "1", "--p2p-port", "65535"], "1", "65535")):
                command, _ = join.launch_command(bundle, join.arguments(argv), {})
                self.assertEqual(command[command.index("--rpc-port") + 1], rpc)
                self.assertEqual(command[command.index("--port") + 1], peer)
                self.assertNotIn("--rpc-external", command)

    def test_port_arguments_reject_out_of_range_or_non_integer(self):
        for option in ("--rpc-port", "--p2p-port"):
            for value in ("0", "65536", "-1", "1.5", "text"):
                with self.subTest(option=option, value=value), mock.patch("sys.stderr", new=io.StringIO()), self.assertRaises(SystemExit):
                    join.arguments([option, value])

    def test_checksum_path_traversal_and_symlink_rejected(self):
        bundle, _ = self.fixture_bundle()
        (bundle / "SHA256SUMS").write_text("a" * 64 + "  ../outside\n", encoding="ascii")
        with self.assertRaises(ValueError):
            join.verify_bundle(bundle, check_host=False)
        with self.assertRaises(ValueError):
            join.safe_file(bundle, "bin/../../outside")

    def test_windows_path_and_descriptor_timestamp_semantics(self):
        base = dict(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_birthtime_ns=5)
        path_stat = SimpleNamespace(**base, st_ctime_ns=5)
        opened_stat = SimpleNamespace(**base, st_ctime_ns=6)
        with mock.patch.object(join.os, "name", "nt"):
            self.assertTrue(join.path_matches_open_file(path_stat, opened_stat))
            for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns"):
                changed = dict(base)
                changed[key] += 1
                with self.subTest(field=key):
                    self.assertFalse(join.path_matches_open_file(path_stat, SimpleNamespace(**changed, st_ctime_ns=6)))


class AcceptedInputsTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("HEGEMON_V011_ACCEPTED_ASSETS"), "set HEGEMON_V011_ACCEPTED_ASSETS for the retained real 36-file set")
    def test_actual_accepted_16_binaries_and_manifests(self):
        manifests = pack.validate_assets(Path(os.environ["HEGEMON_V011_ACCEPTED_ASSETS"]))
        self.assertEqual(sum(len(value[0]["assets"]) for value in manifests.values()), 16)


if __name__ == "__main__":
    unittest.main()
