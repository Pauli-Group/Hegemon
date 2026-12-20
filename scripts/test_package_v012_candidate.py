#!/usr/bin/env python3
"""Exercise local archive packaging with fake ELF and Mach-O bytes, real stock copying and no child processes."""
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("package_v012_candidate.py")
SPEC = importlib.util.spec_from_file_location("_candidate_pack_test", SCRIPT)
pkg = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pkg)


class PackageTests(unittest.TestCase):
    host = "x86_64-unknown-linux-gnu"
    directory = "target/release"
    flags = []
    native_format = "elf"
    header = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(44)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.output = self.root / "target/bundle"
        self.release = self.root / self.directory
        self.release.mkdir(parents=True)
        for name in (pkg.NETWORK, pkg.PINS):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((pkg.ROOT / name).read_bytes())
        notes = self.root / pkg.NOTES
        notes.parent.mkdir(parents=True)
        notes.write_bytes(b"UNPUBLISHED candidate awaiting approval\n")
        self.pins = json.loads((self.root / pkg.PINS).read_bytes())
        self.rust = "rustc 1.91.1\nhost: " + self.host + "\nrelease: 1.91.1\n"
        self.source = ["a" * 40, "b" * 40]
        self.manifest = dict(schema_version=1, source_head=self.source[0], source_index_tree=self.source[1],
                             source_tree_sha256="c" * 64, cargo_lock_sha256="d" * 64,
                             target_triple=self.host, artifacts=[])
        self.versions = {}
        self.selection = dict(schema="hegemon.smzl-selection.v1", pins=self.pins, isolated=True,
                              production_authorized=False)
        for package, binary, path in pkg.build.products(self.host):
            raw = self.header + binary.encode()
            (self.root / path).write_bytes(raw)
            self.manifest["artifacts"].append(dict(package=package, binary=binary, path=path,
                                                  size=len(raw), sha256=pkg.sha(raw), native_format=self.native_format))
            self.versions[binary] = binary + " 0.12.2"
        source_raw = json.dumps(self.manifest, sort_keys=True).encode()
        (self.release / "hegemon-release-artifacts.json").write_bytes(source_raw)
        self.digest = pkg.sha(source_raw)
        self.receipt = dict(schema="hegemon.smzl-candidate.v1", mode="release",
                            version="0.12.2", publishable=False, production_authorized=False,
                            isolated=True, build_command=["bash", "scripts/build_release_artifacts.sh", *self.flags],
                            cargo_net_offline=True, rustc=self.rust, cargo_build_jobs=5,
                            rustup_toolchain="1.91.1", pins_sha256=pkg.sha((self.root / pkg.PINS).read_bytes()),
                            manifest_sha256=pkg.sha((self.root / pkg.NETWORK).read_bytes()),
                            artifact_manifest_sha256=self.digest, artifact_manifest=self.manifest,
                            versions=self.versions.copy(), node_check=self.selection.copy())
        pkg.build.save(self.release / "smzl-candidate.json", self.receipt)
        self.mock(pkg, "ROOT", new=self.root)
        self.mock(pkg.build, "clean", return_value=self.source)
        self.mock(pkg.build, "output", return_value=self.rust.encode())
        self.verified = self.mock(pkg.build, "verify", return_value=(self.manifest, self.digest))
        self.native = self.mock(pkg.build, "check_products", return_value=(self.versions, self.selection))
        self.tree = self.mock(pkg.previous, "committed_tree_sha256", return_value="c" * 64)
        self.policy = self.mock(pkg.stock, "verify_manifest", return_value=self.manifest)
        self.mock(pkg.subprocess, "Popen", side_effect=AssertionError("unexpected child"))

    def mock(self, obj, name, **kwargs):
        manager = patch.object(obj, name, **kwargs)
        value = manager.start()
        self.addCleanup(manager.stop)
        return value

    def test_reproducible_and_verifiable(self):
        result = pkg.create(self.output)
        archive = Path(result["archive"])
        self.assertTrue(archive.is_absolute())
        self.assertEqual(result["sha256"], pkg.sha(archive.read_bytes()))
        self.assertFalse(result["publishable"])
        self.assertFalse(result["production_authorized"])
        self.assertEqual(result["source_head"], self.source[0])
        self.assertEqual(result["target_triple"], self.host)
        self.assertEqual(pkg.verify(archive), result)
        self.assertEqual(self.native.call_count, 2)
        self.assertEqual(self.verified.call_count, 4)
        self.assertEqual(self.policy.call_count, 2)
        second = pkg.create(self.root / "target/other")
        self.assertEqual(Path(second["archive"]).read_bytes(), archive.read_bytes())

    def test_member_inventory(self):
        archive = pkg.create(self.output)["archive"]
        wanted = {pkg.PINS, pkg.NETWORK, pkg.NOTES, "UNPUBLISHED.txt", "SHA256SUMS",
                  "provenance/hegemon-release-artifacts.json", "provenance/smzl-candidate.json",
                  f"provenance/hegemon-release-assets-{self.host}.json"}
        wanted.update("bin/" + name for name in ("wallet", "walletd", "private-spend", "hegemon-node"))
        files = {}
        with tarfile.open(archive, "r:gz") as tar:
            self.assertEqual(tar.getnames(), sorted(wanted))
            for member in tar:
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o755 if member.name.startswith("bin/") else 0o644)
                self.assertEqual(member.mtime, 0)
                files[member.name] = tar.extractfile(member).read()
        self.assertEqual(files["UNPUBLISHED.txt"], pkg.MARKER)
        self.assertIn(b"awaiting approval", pkg.MARKER)
        self.assertEqual(pkg.PINS, "config/mainnet/0.12/smzl.pins.json")
        self.assertEqual(pkg.NETWORK, "config/mainnet/0.12/smzl.json")
        self.assertEqual(self.pins["mode"], "release")
        self.assertEqual(json.loads(files["provenance/smzl-candidate.json"]), self.receipt)
        checksums = files.pop("SHA256SUMS")
        self.assertEqual(checksums, "".join(f"{pkg.sha(b)}  {n}\n" for n, b in sorted(files.items())).encode())

    def test_existing_directory_refused(self):
        self.output.mkdir()
        with self.assertRaises(ValueError):
            pkg.create(self.output)
        self.native.assert_not_called()

    def test_bad_source(self):
        self.tree.return_value = "0" * 64
        with self.assertRaisesRegex(ValueError, "Git source"):
            pkg.create(self.output)
        self.native.assert_not_called()

    def test_modified_manifest_or_pins(self):
        for name in (pkg.PINS, pkg.NETWORK):
            p = self.root / name
            old = p.read_bytes()
            p.write_bytes(old + b" ")
            with self.assertRaises(ValueError):
                pkg.create(self.output)
            p.write_bytes(old)
        self.native.assert_not_called()

    def test_receipt_strict(self):
        for changes in ({"mode": "provisional"}, {"extra": True}, {"isolated": 1}, {"publishable": True},
                        {"production_authorized": True}, {"cargo_build_jobs": True},
                        {"cargo_build_jobs": 0}, {"versions": {}}, {"node_check": {}},
                        {"pins_sha256": "0" * 64}, {"artifact_manifest_sha256": "0" * 64}):
            p = self.release / "smzl-candidate.json"
            p.write_text(json.dumps(dict(self.receipt, **changes), indent=2, sort_keys=True) + "\n")
            with self.assertRaises(ValueError):
                pkg.create(self.output)
        self.native.assert_not_called()

    def test_wrong_native_results(self):
        for response in (({}, self.selection), (self.versions, dict(self.selection, isolated=False))):
            self.native.return_value = response
            with self.assertRaisesRegex(ValueError, "receipt differs"):
                pkg.create(self.output)
        self.assertFalse(self.output.exists())

    def test_binary_substitution(self):
        (self.release / "wallet").write_bytes((self.release / "walletd").read_bytes())
        with self.assertRaises(pkg.stock.ManifestError):
            pkg.create(self.output)
        self.native.assert_not_called()

    def test_reverify_before_output(self):
        self.verified.side_effect = [(self.manifest, self.digest), (self.manifest, "0" * 64)]
        with self.assertRaisesRegex(ValueError, "build changed"):
            pkg.create(self.output)
        self.assertFalse(self.output.exists())

    def test_archive_damage_and_unexpected_entries(self):
        archive = Path(pkg.create(self.output)["archive"])
        old = archive.read_bytes()
        with tarfile.open(fileobj=io.BytesIO(old), mode="r:gz") as tar:
            files = {m.name: tar.extractfile(m).read() for m in tar}
        for changed in (old[:-1], old + b"more", old[:-1] + bytes([old[-1] ^ 1]),
                        pkg.encode(dict(files, **{"start.py": b"unexpected"}))):
            archive.write_bytes(changed)
            with self.assertRaises(ValueError):
                pkg.verify(archive)

    def test_wrong_sidecar(self):
        archive = Path(pkg.create(self.output)["archive"])
        archive.with_name(archive.name + ".sha256").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "sidecar"):
            pkg.verify(archive)


class IntelPackageTests(PackageTests):
    host = "x86_64-apple-darwin"
    directory = "target/x86_64-apple-darwin/release"
    flags = ["--target", host]
    native_format = "mach-o"
    header = bytes.fromhex("cffaedfe07000001") + bytes(56)

    def test_rejects_host_layout_fallback(self):
        other = self.root / "target/release"
        self.release.rename(other)
        with self.assertRaises(FileNotFoundError):
            pkg.create(self.output)
        self.native.assert_not_called()

    def test_rejects_missing_explicit_target_in_receipt(self):
        data = dict(self.receipt, build_command=["bash", "scripts/build_release_artifacts.sh"])
        path = self.release / "smzl-candidate.json"
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        with self.assertRaisesRegex(ValueError, "receipt differs"):
            pkg.create(self.output)
        self.native.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
