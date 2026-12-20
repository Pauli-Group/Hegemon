#!/usr/bin/env python3
"""Exercise current SMZL scope with real public source and proof inputs."""
from contextlib import contextmanager
import copy
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import types
import unittest

scope = types.SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("check_v012_scope.py"))))
ROOT = Path.cwd().resolve()


class CurrentScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt = scope.snapshot(ROOT)
        cls.gate, cls.m = scope.helpers(ROOT)
        cls.frozen = cls.m.load_config(ROOT)
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        names = {scope.PRE, scope.RULES, scope.REWARD, scope.VERSION, scope.ARCHIVE,
                 scope.DIR + "smzl.json", scope.DIR + "smzl.pins.json"}
        names.update(r["path"] for r in cls.frozen["proof_identity"]["source_inputs"])
        for folder in (scope.ACTIVE, scope.LEGACY):
            names.add(folder + "manifest.json")
            fixture = cls.m.strict_json((ROOT / folder / "manifest.json").read_bytes())
            for case in fixture["cases"]:
                for field in ("proof", "statement"):
                    names.add(folder + case[field]["path"])
        if sum(cls.m.safe_file(ROOT, n).stat().st_size for n in names) > 16 * 1024**2:
            raise ValueError("scope control fixtures exceed 16 MiB")
        for name in names:
            path = cls.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.m.safe_file(ROOT, name), path)
        scope.network(cls.root, cls.m)
        scope.programs(cls.root, cls.m, cls.frozen)

    @contextmanager
    def change(self, name, mutate):
        p = self.root / name
        raw = p.read_bytes()
        changed = mutate(raw)
        self.assertNotEqual(raw, changed)
        try:
            p.write_bytes(changed)
            yield
        finally:
            p.write_bytes(raw)

    def test_clean_source_has_no_authority(self):
        r = self.receipt
        self.assertEqual(r["proof_source_input_count"], 41)
        self.assertEqual(r["software_version"], "0.12.2")
        self.assertEqual(r["source_count"], 7057 + r["additions"])
        self.assertEqual(r["removals"], 0)
        self.assertNotIn("history", r["inherited"])
        self.assertEqual(r["excluded_count"], 26)
        self.assertEqual(r["proof_relation_digest"], scope.RELATION)
        self.assertNotEqual(r["proof_relation_digest"], self.m.RELATION)
        for field in (*self.m.BOUNDARIES, "behavior_verified", "rules_preimage_hash_verified",
                      "release_artifacts_qualified"):
            self.assertIs(r[field], False)

    def test_historical_config_mutations(self):
        changes = [
            ("combined_activation_height", 18720), ("ntime_activation_height", 28920),
            ("software_version", "0.12.2"), ("network", "mainnet"),
            ("chain_id", "00" * 32), ("genesis_hash", "00" * 32),
            ("ntime_rules_hash", "01" * 32), ("max_future_skew_ms", 91000),
        ]
        original = json.loads((self.root / scope.PRE).read_bytes())
        for name, value in changes:
            with self.subTest(name=name), self.change(scope.PRE, lambda _: json.dumps(
                    {**original, name: value}).encode()), self.assertRaises(ValueError):
                scope.network(self.root, self.m)
        for key, values in (("boundaries", [True, 0, None, "false"]),
                            ("planned_activation", [False])):
            names = original[key] if key == "boundaries" else ["planning_only", "height_governs"]
            for name in names:
                for value in values:
                    data = copy.deepcopy(original)
                    data[key][name] = value
                    with self.subTest(name=name, value=value), self.change(
                            scope.PRE, lambda _: json.dumps(data).encode()), self.assertRaises(ValueError):
                        scope.network(self.root, self.m)

    def test_source_rules_and_version(self):
        for name, old, new in (
            (scope.VERSION, b'"0.12.2"', b'"0.11.5"'),
            (scope.RULES, b"Some(28_860)", b"Some(28_920)"),
            (scope.RULES, b"Some(18_660)", b"Some(18_720)"),
            (scope.RULES, b"return Some(1);", b"return Some(2);"),
            (scope.RULES, b"0xd5, 0xf9", b"0xd4, 0xf9"),
            (scope.RULES, b"0x7b, 0x7b", b"0x7b, 0x7c"),
            (scope.RULES, b"111, 243, 213", b"110, 243, 213"),
            (scope.REWARD, b"90_000;", b"91_000;"),
        ):
            with self.subTest(path=name, old=old), self.change(name, lambda b: b.replace(old, new)), \
                    self.assertRaises(ValueError):
                scope.network(self.root, self.m)

    def test_program_lock_archived_lock_and_all_current_inputs(self):
        files = [scope.ARCHIVE] + [r["path"] for r in self.frozen["proof_identity"]["source_inputs"]]
        for name in files:
            with self.subTest(path=name), self.change(name, lambda b: b + b"\n"), \
                    self.assertRaisesRegex(ValueError, "proof relation or Cargo.lock differs"):
                scope.programs(self.root, self.m, self.frozen)

    def test_proof_and_statement_corruption(self):
        for folder in (scope.LEGACY, scope.ACTIVE):
            for field in ("proof", "statement"):
                name = folder + "ordinary." + field
                with self.subTest(path=name), self.change(
                        name, lambda b: bytes([b[0] ^ 1]) + b[1:]), \
                        self.assertRaisesRegex(ValueError, "changed fixture"):
                    scope.programs(self.root, self.m, self.frozen)

    def test_no_scope_substitution(self):
        # Equality checks exercise the comparison only. No review is provided.
        actual = self.receipt
        for name, current in actual.items():
            wrong = copy.deepcopy(actual)
            wrong[name] = 0 if current is False else None
            with self.subTest(field=name), self.assertRaises(ValueError):
                scope.require_exact_snapshot(wrong, actual)
        for key in ("dispatch_current", "historical_controls_sha256", "evidence_sha256"):
            changed = copy.deepcopy(actual)
            changed["inherited"][key] = "0" * 64
            with self.subTest(field=key), self.assertRaises(ValueError):
                scope.require_exact_snapshot(changed, actual)
        for expected in [None, {}, dict(actual, new_approval=True)]:
            with self.assertRaises(ValueError):
                scope.require_exact_snapshot(expected, actual)

    def test_delta_binds_paths_modes_and_bytes(self):
        rows = self.frozen["source_inventory"]
        self.assertEqual(scope.delta(self.m, rows, rows), [])
        with self.assertRaisesRegex(ValueError, "path removed"):
            scope.delta(self.m, rows, rows[:-1])
        for key, value in (("mode", "100755" if rows[0]["mode"] == "100644" else "100644"),
                           ("sha256", "1" * 64), ("bytes", rows[0]["bytes"] + 1)):
            changed = dict(rows[0], **{key: value})
            d = scope.delta(self.m, rows, [changed, *rows[1:]])
            self.assertEqual(d, [dict(path=rows[0]["path"], before=rows[0], after=changed)])
        for wrong in ([rows[0], *rows], list(reversed(rows))):
            with self.assertRaises(self.m.CandidateError):
                scope.delta(self.m, rows, wrong)


if __name__ == "__main__":
    unittest.main()
