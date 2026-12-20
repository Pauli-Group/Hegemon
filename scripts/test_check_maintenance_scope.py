#!/usr/bin/env python3
"""Offline tests for the two-commit maintenance exception, including sparse controllers."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("scope", Path(__file__).with_name("check_maintenance_scope.py"))
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd().resolve()
        self.chain = [scope.HEAD, scope.TREE, scope.IMPLEMENTATION, scope.BASE]
        self.dirty = b""
        self.old = {name: b"fixed" for name in scope.FIXED}
        self.old.update({name: b'"0.12.1"' for name in scope.LABEL_ONLY})
        self.old[scope.PINS] = json.dumps(dict(version="0.12.1", relation_digest="same",
                                              manifest_sha256=scope.sha(b"fixed"))).encode()
        self.paths = [f"proof/{i}" for i in range(40)] + ["Cargo.lock"]
        self.old.update({name: b"fixed" for name in self.paths})
        rows = [dict(path=name, sha256=scope.sha(b"fixed")) for name in self.paths]
        self.old[scope.FIXTURE] = json.dumps(dict(source_inputs=rows, relation_digest="same")).encode()
        self.live = self.old.copy()
        for name in scope.LABEL_ONLY:
            self.live[name] = self.old[name].replace(b"0.12.1", b"0.12.2")

    def git(self, root, *args):
        if args[0] == "status":
            return self.dirty
        if args[0] == "diff-tree":
            return b"unexpected file or mode"
        if args[-1] == "--show-toplevel":
            return str(root).encode()
        self.assertEqual(args, ("rev-parse", "HEAD", "HEAD^{tree}", "HEAD^", "HEAD^^"))
        return "\n".join(self.chain).encode()

    def check(self):
        with patch.object(scope, "LOCK", scope.sha(b"fixed")):
            return scope.check_boundaries(self.live.__getitem__, self.old.__getitem__)

    def test_exact_chain_and_dirty_checkout(self):
        with patch.object(scope, "git", side_effect=self.git):
            scope.check_revision(self.root)
            for index in range(4):
                original = self.chain[index]
                self.chain[index] = "f" * 40
                with self.assertRaisesRegex(ValueError, "parent chain"):
                    scope.check_revision(self.root)
                self.chain[index] = original
            self.dirty = b"?? unexpected.rs\0"
            with self.assertRaisesRegex(ValueError, "dirty"):
                scope.check_revision(self.root)

    def test_reject_controller_as_source(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            scope.check(scope.ROOT)

    def test_unreviewed_delta(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(scope, "git", side_effect=self.git):
            with self.assertRaisesRegex(ValueError, "unreviewed maintenance delta"):
                scope.check(Path(tmp).resolve())

    def test_label_and_protected_paths(self):
        self.assertEqual(self.check()["version"], "0.12.2")
        for name in scope.FIXED + scope.LABEL_ONLY:
            with self.subTest(name=name), patch.dict(self.live, {name: self.live[name] + b" "}):
                with self.assertRaises(ValueError):
                    self.check()

    def test_archive_cannot_be_used_as_new_release(self):
        old, implementation, head, tree, _ = scope.HISTORY
        self.chain = [head, tree, implementation, old]
        with patch.object(scope, "git", side_effect=self.git):
            scope.check_revision(self.root, historical=True)
            with self.assertRaises(ValueError):
                scope.check_revision(self.root)

    def test_workflow_pins_require_exact_identifiers(self):
        with patch.multiple(scope, HEAD="a"*40, TREE="b"*40, IMPLEMENTATION="c"*40,
                            DELTA="d"*64, SOURCE_TREE_SHA256="e"*64, NETWORK_COUNT="150"):
            self.assertEqual(scope.workflow_pins()["source_sha"], "a"*40)
            for name in ("HEAD", "TREE", "IMPLEMENTATION", "SOURCE_TREE_SHA256", "DELTA", "NETWORK_COUNT"):
                with patch.object(scope, name, "bad\nextra=x"), self.assertRaises(ValueError):
                    scope.workflow_pins()

    def test_only_peer_and_launcher_runtime_edits(self):
        def row(name, mode="100644"):
            return f":100644 {mode} a b M\0{name}\0".encode()
        scope.check_paths(row("network/src/service.rs") + row("network/src/service/candidates.rs")
                          + row("network/src/peer_store.rs") + row("start.sh", "100755"))
        for name in ("wallet/src/store.rs", "walletd/src/main.rs", "network/Cargo.toml",
                     "network/src/crypto.rs", "node/src/native/mod.rs", "Cargo.lock",
                     ".github/workflows/release.yml", "network/src/service/a.rs/../../x.rs"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                scope.check_paths(row(name))
        with self.assertRaises(ValueError):
            scope.check_paths(row("network/src/service.rs", "100755"))

    def test_all_proof_inputs(self):
        for name in self.paths:
            with self.subTest(name=name), patch.dict(self.live, {name: b"changed"}):
                with self.assertRaises(ValueError):
                    self.check()

    def test_disk_bytes_and_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "x"
            path.write_bytes(b"x")
            oid = hashlib.sha1(b"blob 1\0x").hexdigest()
            entry = f"100644 blob {oid}\tx\0".encode()
            scope.check_files(root, entry)
            with self.assertRaisesRegex(ValueError, "mode"):
                scope.check_files(root, entry.replace(b"100644", b"120000"))
            path.write_bytes(b"y")
            with self.assertRaisesRegex(ValueError, "tracked bytes"):
                scope.check_files(root, entry)


if __name__ == "__main__":
    unittest.main()
