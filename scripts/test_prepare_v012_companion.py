#!/usr/bin/env python3
"""Local format controls using disposable non-executable platform headers only."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_v012_companion as c


def put(path, raw):
    path.write_bytes(raw)
    return c.gate.sha(raw)


class Companion(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        self.output = root / "supplement"
        self.assets = root / "flat"
        self.assets.mkdir()
        # Synthetic build provenance for serialization tests only. The CLI
        # always obtains the full identity from the existing source gate.
        provenance = dict(source_head="a"*40, source_index_tree="b"*40,
                          source_tree_sha256="c"*64, cargo_lock_sha256=c.gate.LOCK)
        self.source = dict(provenance, contract_sha256=c.gate.CONTRACT_SHA256,
                           pins=c.gate.contract()["identity"],
                           production_authorized=False, publishable=False)
        self.originals = {}
        for platform, (target, fmt) in c.base.PLATFORMS.items():
            products = []
            assets = []
            prefix = "target/" + (target + "/" if platform == "macos-x86_64" else "") + "release/"
            suffix = ".exe" if fmt == "pe" else ""
            for package, binary in c.pkg.stock.EXPECTED_ARTIFACTS:
                name = f"{binary}-{platform}{suffix}"
                head = {
                    "linux-x86_64": b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\0",
                    "macos-x86_64": bytes.fromhex("cffaedfe07000001"),
                    "macos-arm64": bytes.fromhex("cffaedfe0c000001"),
                    "windows-x86_64": b"MZ" + bytes(58) + bytes.fromhex("40000000504500006486"),
                }[platform]
                raw = head + bytes(80) + name.encode()
                digest = put(self.assets/name, raw)
                check = name + ".sha256"
                put(self.assets/check, f"{digest}  {name}\n".encode())
                meta = dict(package=package, binary=binary, size=len(raw), native_format=fmt, sha256=digest)
                products.append(dict(meta, path=prefix+binary+suffix))
                assets.append(dict(meta, name=name, checksum_name=check))
            info = dict(provenance, schema_version=1, target_triple=target)
            text = json.dumps(dict(info, artifacts=products), indent=2, sort_keys=True) + "\n"
            raw = (text.replace("\n", "\r\n") if fmt == "pe" else text).encode()
            self.originals[f"provenance/hegemon-release-artifacts-{platform}.json"] = raw
            header = dict(info, assets=assets, source_manifest_sha256=c.gate.sha(raw))
            put(self.assets/f"hegemon-release-assets-{platform}.json",
                (json.dumps(header, indent=2, sort_keys=True)+"\n").encode())

    def prepare(self):
        return c.companion(self.assets, self.source)

    def test_deterministic(self):
        contents = self.prepare()
        self.assertEqual(contents, self.prepare())
        self.assertEqual(len(contents), 10)
        for name, data in self.originals.items():
            self.assertEqual(contents[name], data)
        for name in c.INPUTS:
            self.assertEqual(contents[name], (c.ROOT/name).read_bytes())
        info = json.loads(contents["inventory.json"])
        self.assertIs(info["production_authorized"], False)
        self.assertIs(info["publishable"], False)
        self.assertEqual(set(info["tag_asset_sha256"]), {p.name for p in self.assets.iterdir()})
        c.stage(self.output, contents)
        c.exact(self.output, contents)
        with self.assertRaises(FileExistsError):
            c.stage(self.output, contents)

    def test_manifest_rebinding(self):
        path = self.assets/"hegemon-release-assets-windows-x86_64.json"
        raw = path.read_bytes()
        for key, value in (("target_triple", "x86_64-pc-windows-gnu"),
                           ("source_head", "e"*40), ("source_manifest_sha256", "f"*64),
                           ("schema_version", True), ("approval", True)):
            with self.subTest(field=key):
                put(path, c.base.encoded(dict(json.loads(raw), **{key:value})))
                with self.assertRaisesRegex(ValueError, "asset manifest differs"):
                    self.prepare()
        put(path, raw.replace(b'{', b'{"schema_version":1,', 1))
        with self.assertRaisesRegex(ValueError, "asset manifest differs"):
            self.prepare()

    def test_tamper(self):
        path = self.assets/"hegemon-node-macos-arm64"
        original = path.read_bytes()
        put(path, original + b"x")
        with self.assertRaisesRegex(ValueError, "checksum differs"):
            self.prepare()
        digest = put(path, (self.assets/"hegemon-node-macos-x86_64").read_bytes())
        put(path.with_suffix(".sha256"), f"{digest}  {path.name}\n".encode())
        with self.assertRaisesRegex(ValueError, "architecture mismatch"):
            self.prepare()

    def test_inventory(self):
        path = self.assets/"hegemon-node-linux-x86_64"
        path.rename(self.assets/"other")
        with self.assertRaisesRegex(ValueError, "exact 36"):
            self.prepare()

    def test_nonregular_product(self):
        path = self.assets/"hegemon-node-linux-x86_64"
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "regular unaliased"):
            self.prepare()

    def test_duplicate_product(self):
        path = self.assets/"wallet-linux-x86_64"
        digest = put(path, (self.assets/"walletd-linux-x86_64").read_bytes())
        put(path.with_suffix(".sha256"), f"{digest}  {path.name}\n".encode())
        with self.assertRaisesRegex(ValueError, "duplicate platform product"):
            self.prepare()

    def test_wrong_identity(self):
        self.source["pins"]["network"] = "legacy"
        with self.assertRaisesRegex(ValueError, "network, approval"):
            self.prepare()

    def test_companion_tamper(self):
        contents = self.prepare()
        c.stage(self.output, contents)
        put(self.output/c.pkg.PINS, b'{}')
        with self.assertRaisesRegex(ValueError, "wrong companion"):
            c.exact(self.output, contents)
        put(self.output/c.pkg.PINS, contents[c.pkg.PINS])
        put(self.output/"start.py", b"")
        with self.assertRaisesRegex(ValueError, "file set differs"):
            c.exact(self.output, contents)

    def test_destination_isolation(self):
        with self.assertRaisesRegex(ValueError, "must be separate"):
            c.run("create", self.assets, self.assets/"companion")
        self.assertEqual(len(list(self.assets.iterdir())), 36)


if __name__ == "__main__":
    unittest.main()
