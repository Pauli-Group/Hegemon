#!/usr/bin/env python3
"""CI inventory rejection controls. No commits, checkout edits or authority."""
from pathlib import Path
import types
import unittest
from unittest.mock import patch

path = Path(__file__).with_name("check_v012_ntime_inventory.py")
gate = types.ModuleType("_inventory")
gate.__file__ = str(path)
exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), gate.__dict__)


class InventoryControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = gate.verify()

    def test_live_lock(self):
        observed = self.current
        self.assertEqual(observed["parent"], gate.PARENT)
        self.assertEqual(observed["historical_head"], gate.FROZEN)
        self.assertEqual(observed["historical_count"], 7057)
        self.assertEqual(observed["source_count"], 7057 + observed["additions"])
        self.assertEqual(observed["removals"], 0)
        self.assertEqual(observed["direct_base"], gate.BASE)
        self.assertGreater(observed["direct_count"], 0)
        self.assertEqual((gate.ROOT / gate.LOCK).read_bytes(), gate.canonical(observed))
        for k in ("review_granted", "publishable", "production_authorized", "mainnet_authorized",
                  "activation_authorized", "public_cutover_authorized", "deployment_verified",
                  "physical_asic_qualified", "release_artifacts_qualified", "behavior_verified",
                  "rules_preimage_hash_verified"):
            self.assertIs(observed[k], False)
        with self.assertRaises(ValueError):
            gate.measure()

    def test_native_inventory_keeps_parent_and_new_modules(self):
        previous = b"a  Cargo.lock\nb  node/src/lib.rs\n"
        paths = ["Cargo.lock", "node/src/lib.rs", "node/src/native/rpc/range.rs",
                 "wallet/src/bin/private_spend/app.rs", "walletd/src/status.rs"]
        rows = [dict(path=name, sha256=str(i)) for i, name in enumerate(paths + ["DESIGN.md"])]
        self.assertEqual(gate.native_inputs(previous, reversed(rows)),
                         "".join(f"{i}  {name}\n" for i, name in enumerate(paths)).encode())
        with self.assertRaisesRegex(ValueError, "previous native input"):
            gate.native_inputs(previous, rows[1:])

    def test_every_field_and_serialization_bound(self):
        current = self.current
        raw = gate.canonical(current)
        for k, value in current.items():
            changed = [True, 0, "false"] if value is False else [None]
            for wrong in changed:
                with self.subTest(k=k, wrong=wrong), self.assertRaises(ValueError):
                    gate.checked_lock(gate.canonical({**current, k: wrong}), current)
            with self.subTest(missing=k), self.assertRaises(ValueError):
                gate.checked_lock(gate.canonical({n: v for n, v in current.items() if n != k}), current)
        for malformed in (raw[:-1], raw + b" ", b'{"parent":null,' + raw[1:],
                          gate.canonical(dict(current, approved=True))):
            with self.assertRaises(ValueError):
                gate.checked_lock(malformed, current)

    def test_history_and_merge_constraints(self):
        addition = b"A\0" + gate.LOCK.encode() + b"\0"

        def check(change=addition, parent=gate.PARENT, submitted="tree", lock=False, removed=False):
            history = {"merge": ("tree", ["target", "lock"]), "lock": (submitted, ["first"]),
                       "first": ("implementation", [parent])}

            def query(*args):
                if args[0] == "ls-tree":
                    return b"present" if lock else b""
                if "--diff-filter=D" in args:
                    return b"removed" if removed else b""
                return change

            with patch.object(gate, "commit", side_effect=history.__getitem__), \
                    patch.object(gate, "git", side_effect=query):
                return gate.implementation("merge", False)

        self.assertEqual(check(), ("first", "implementation", set()))
        for kwargs in (dict(parent=gate.FROZEN), dict(submitted="different"), dict(lock=True),
                       dict(removed=True), dict(change=b""), dict(change=addition + b"M\0other\0"),
                       dict(change=addition.replace(b"A\0", b"M\0"))):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                check(**kwargs)

    def test_decision_delta_rejects_unrelated_changes(self):
        checker = b":100644 100644 old new M\0" + gate.CHECKER.encode() + b"\0"
        add = b":000000 100644 old new A\0"
        index = add + gate.INDEX.encode() + b"\0"
        base = checker + index
        for invalid in (checker, index, base + index, base + checker, base + add + b"Cargo.lock\0",
                        base.replace(b"100644", b"100755"), base.replace(b"100644", b"120000"),
                        base.replace(b" M\0", b" D\0"), base.replace(b" A\0", b" M\0"),
                        base.replace(b"review.json", b"other.json"),
                        base + add + gate.RECORDS.encode() + b"nested/file.json\0",
                        base + add + gate.RECORDS.encode() + b"script.py\0"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                gate.decision_files(invalid)

    def test_decision_slot_rejects_nonexact_edits(self):
        old = gate.EMPTY_SLOT + b"\n"
        for before, after, digest in ((old, old, "1" * 64), (old, old, "0" * 64),
                                      (old + old, old, "1" * 64), (old, b"changed", "x" * 64),
                                      (old, old + b"extra", "1" * 64)):
            with self.subTest(after=after), self.assertRaises(ValueError):
                gate.check_slot(before, after, digest)

    def test_path_and_mode_drift(self):
        row = dict(path="one", mode="100644", bytes=7, sha256="0" * 64)
        tree = {"one": ("100644", "a" * 40)}
        for after, rows in (({}, []), (tree, []), (tree, [dict(row, mode="100755")])):
            with self.assertRaises(ValueError):
                gate.direct(tree, after, rows)


if __name__ == "__main__":
    unittest.main()
