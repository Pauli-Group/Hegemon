#!/usr/bin/env python3
"""Exercise retained-file rejection against disposable copies of public files."""
from pathlib import Path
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
        for name in [gate.HELPER, *cls.mod.IMMUTABLE]:
            (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.mod.safe_file(ROOT, name), cls.root / name)
        cls.paths = sorted(gate.evidence_paths(ROOT))
        for name in cls.paths:
            (cls.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.mod.safe_file(ROOT, name), cls.root / name)

    def test_current_source(self):
        self.assertEqual(gate.verify(ROOT)["evidence_files"], 503)
        self.assertEqual(gate.verify_files(self.root, self.mod), self.paths)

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
