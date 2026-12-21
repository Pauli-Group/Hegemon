#!/usr/bin/env python3
"""Exercise retained-file rejection against disposable copies of public files."""
from pathlib import Path
import hashlib
import os
import runpy
import shutil
import tempfile
import types
import unittest

gate = types.SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("check_v012_inherited.py"))))
ROOT = Path.cwd().resolve()


class RetainedFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.mod = gate.historical(ROOT)
        for name in [gate.HELPER, *gate.QUALIFICATION_FILES, *cls.mod.IMMUTABLE]:
            (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.mod.safe_file(ROOT, name), cls.root / name)
        cls.paths = sorted(gate.evidence_paths(ROOT))
        for name in cls.paths:
            (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.mod.safe_file(ROOT, name), cls.root / name)

    def test_current_source(self):
        self.assertEqual(gate.verify(ROOT)["evidence_files"], 503)
        self.assertEqual(gate.verify_files(self.root, self.mod), self.paths)

    def test_only_inventory_and_installer_change_the_frozen_workflow(self):
        current = (self.root / gate.WORKFLOW).read_bytes()
        installer = current.replace(gate.INVENTORY_STEP, b"", 1)
        self.assertEqual(current.count(gate.INVENTORY_STEP), 1)
        self.assertEqual(hashlib.sha256(installer).hexdigest(), gate.WORKFLOW_INSTALLER_ONLY)
        previous = installer.replace(gate.ELAN_PINNED, gate.ELAN_ORIGINAL)
        pin = self.mod.IMMUTABLE[gate.WORKFLOW]
        checksum = b"a620ff1641616222c8d37c54845492004bb84d6877cdbc944dd65c1aa685bf53"
        self.assertEqual(current.count(checksum), 1)
        self.assertIn(gate.ELAN_PINNED, (ROOT / ".github/workflows/ci.yml").read_bytes())
        self.assertEqual(previous.count(gate.ELAN_ORIGINAL), 1)
        self.assertEqual(hashlib.sha256(previous).hexdigest(), pin)
        gate.verify_workflow(current, pin)
        for changed in (previous, current + gate.ELAN_PINNED, current + gate.ELAN_ORIGINAL,
                        current.replace(gate.ELAN_PINNED, b"https://example.invalid/elan-init.sh")):
            with self.assertRaisesRegex(ValueError, "pinned installer count"):
                gate.verify_workflow(changed, pin)
        for changed in (current.replace(checksum, b"0" * 64),
                        current.replace(b"sha256sum -c -", b"true"),
                        current.replace(b"persist-credentials: false", b"persist-credentials: true", 1),
                        current.replace(b"\n", b"\r\n")):
            with self.assertRaisesRegex(ValueError, "historical reconstruction"):
                gate.verify_workflow(changed, pin)
        for changed in (installer, current + gate.INVENTORY_STEP,
                        current.replace(b"fetch-depth: 0", b"fetch-depth: 1", 1),
                        current.replace(b"check_v012_ntime_inventory.py",
                                        b"check_v012_ntime_inventory.py --measure")):
            with self.assertRaisesRegex(ValueError, "historical reconstruction"):
                gate.verify_workflow(changed, pin)
        # Moving the step still recovers the frozen bytes but must fail the current pin.
        with self.assertRaisesRegex(ValueError, "successor digest"):
            gate.verify_workflow(installer + gate.INVENTORY_STEP, pin)
        with self.assertRaisesRegex(ValueError, "historical reconstruction"):
            gate.verify_workflow(current + b" ", hashlib.sha256(previous + b" ").hexdigest())

    def test_qualification_inputs_reverse_to_frozen_bytes_and_reject_partial_pins(self):
        frozen = {r["path"]: r["sha256"] for r in self.mod.load_config(ROOT)["source_inventory"]}
        for name, (before, after) in gate.QUALIFICATION_FILES.items():
            path = self.root / name
            current = path.read_bytes()
            original = current.replace(gate.ELAN_PINNED, gate.ELAN_ORIGINAL)
            count = 4 if name == gate.PREPARATION else 1
            self.assertEqual(before, frozen[name])
            self.assertEqual(hashlib.sha256(original).hexdigest(), before)
            self.assertEqual(hashlib.sha256(current).hexdigest(), after)
            self.assertEqual(original.count(gate.ELAN_ORIGINAL), count)
            self.assertEqual(original.replace(gate.ELAN_ORIGINAL, gate.ELAN_PINNED), current)
            partial = [original.replace(gate.ELAN_ORIGINAL, gate.ELAN_PINNED, n) for n in range(count)]
            try:
                for changed in [*partial, current + b" ", current + gate.ELAN_PINNED]:
                    path.write_bytes(changed)
                    with self.subTest(path=name), self.assertRaisesRegex(ValueError, "control changed"):
                        gate.verify_files(self.root, self.mod)
            finally:
                path.write_bytes(current)

    def test_helper_before_execution(self):
        path = self.root / gate.HELPER
        data = path.read_bytes()
        self.addCleanup(path.write_bytes, data)
        path.write_bytes(b"raise AssertionError('untrusted import')")
        with self.assertRaisesRegex(ValueError, "historical helper changed"):
            gate.historical(self.root)

    def test_every_control_including_dispatch(self):
        for name in self.mod.IMMUTABLE:
            with self.subTest(name=name):
                path = self.root / name
                data = path.read_bytes()
                try:
                    path.write_bytes(data + b" ")
                    with self.assertRaisesRegex(ValueError, "control changed"):
                        gate.verify_files(self.root, self.mod)
                finally:
                    path.write_bytes(data)

    def test_same_length_corruption(self):
        path = self.root / self.paths[-1]
        data = path.read_bytes()
        self.addCleanup(path.write_bytes, data)
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaisesRegex(ValueError, "evidence digest"):
            gate.verify_files(self.root, self.mod)

    def test_evidence_namespace(self):
        path = self.root / self.paths[0]
        renamed = path.with_name("renamed-unexpected.txt")
        path.rename(renamed)
        self.addCleanup(renamed.rename, path)
        with self.assertRaisesRegex(ValueError, "evidence digest"):
            gate.verify_files(self.root, self.mod)
        path.write_bytes(b"extra")
        self.addCleanup(path.unlink)
        with self.assertRaisesRegex(ValueError, "evidence count"):
            gate.verify_files(self.root, self.mod)

    @unittest.skipIf(os.name == "nt", "POSIX mode and symlink controls")
    def test_evidence_type(self):
        path = self.root / self.paths[0]
        data = path.read_bytes()
        self.addCleanup(path.write_bytes, data)
        path.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "executable evidence"):
            gate.verify_files(self.root, self.mod)
        path.unlink()
        path.symlink_to(self.root / self.paths[1])
        self.addCleanup(path.unlink)
        with self.assertRaisesRegex(ValueError, "type or link"):
            gate.verify_files(self.root, self.mod)


if __name__ == "__main__":
    unittest.main()
