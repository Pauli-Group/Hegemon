#!/usr/bin/env python3
"""v0.12 nTime source controls on bounded copies of actual data."""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('v012_ntime_source_tests',
        Path(__file__).with_name('check_v012_ntime_source.py'))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class SourcePreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Real, bounded proof inputs make mutation checks exercise the actual
        # relation digest instead of mocking the qualification boundary.
        cls.receipt = gate.verify_source(ROOT)
        cls.identity = gate.parse(gate.read(ROOT, gate.NEW))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        names = {row['path'] for row in self.identity['source_inputs']}
        names.update(gate.PINS)
        names.add(gate.ARCHIVE)
        total = sum((ROOT / name).stat().st_size for name in names)
        self.assertLess(total, 16 * 1024 * 1024)
        for name in names:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)

    def config(self, mutate):
        path = self.root / gate.CONFIG
        value = json.loads(path.read_text())
        mutate(value)
        path.write_text(json.dumps(value))

    def replace(self, name, old, new):
        path = self.root / name
        original = path.read_text()
        self.assertIn(old, original)
        path.write_text(original.replace(old, new))

    def test_real_source_passes_with_explicitly_limited_single_line_receipt(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(gate.main(['--root', str(self.root)]), 0)
        self.assertEqual(len(stdout.getvalue().splitlines()), 1)
        receipt = json.loads(stdout.getvalue())
        self.assertEqual(receipt, self.receipt)
        self.assertEqual(receipt['software_version'], '0.12.0')
        self.assertEqual(receipt['historical_proof_source_input_count'], 41)
        self.assertEqual(receipt['historical_pre_mainnet']['ntime_activation_height'], 28860)
        self.assertEqual(receipt['historical_pre_mainnet']['combined_activation_height'], 18660)
        self.assertEqual(receipt['ntime_activation_height'], 1)
        self.assertEqual(receipt['combined_activation_height'], 1)
        self.assertIsNone(receipt['legacy_ntime_activation_height'])
        self.assertNotEqual(receipt['archived_lock_sha256'], receipt['cargo_lock_sha256'])
        self.assertNotEqual(receipt['historical_relation_digest'], receipt['proof_relation_digest'])
        self.assertEqual(receipt['scope'], 'source-preparation-only')
        self.assertEqual(receipt['proof_source_input_count'], 41)
        for name in (*gate.BOUNDARIES, 'behavior_verified', 'rules_preimage_hash_verified',
                     'production_authorized', 'publishable'):
            self.assertIs(receipt[name], False)

    def test_config_activation_drift_rejects(self):
        self.config(lambda c: c.update(ntime_activation_height=28_920))
        with self.assertRaisesRegex(ValueError, 'activation height differs'):
            gate.verify_source(self.root)

    def test_source_activation_drift_rejects(self):
        self.replace('consensus-light-client/src/pow_rules.rs', 'Some(28_860)', 'Some(28_920)')
        with self.assertRaisesRegex(ValueError, 'activation height differs'):
            gate.verify_source(self.root)

    def test_product_label_mismatch_rejects(self):
        self.replace('protocol/versioning/src/lib.rs', '"0.12.0"', '"0.11.4"')
        with self.assertRaisesRegex(ValueError, 'product version'):
            gate.verify_source(self.root)

    def test_config_profile_hash_drift_rejects(self):
        self.config(lambda c: c.update(ntime_rules_hash='01' * 32))
        with self.assertRaisesRegex(ValueError, 'rules hash differs'):
            gate.verify_source(self.root)

    def test_proof_input_mutation_rejects(self):
        name = next(row['path'] for row in self.identity['source_inputs'] if row['path'] != 'Cargo.lock')
        with (self.root / name).open('ab') as output:
            output.write(b'\n// source preparation mutation control\n')
        with self.assertRaises(ValueError):
            gate.verify_source(self.root)

    def test_lock_mutation_rejects(self):
        with (self.root / 'Cargo.lock').open('ab') as output:
            output.write(b'\n# changed proof input\n')
        with self.assertRaisesRegex(ValueError, 'proof relation or Cargo.lock differs'):
            gate.verify_source(self.root)

    def test_any_authority_true_rejects(self):
        path = self.root / gate.CONFIG
        original = path.read_bytes()
        for name in gate.BOUNDARIES:
            path.write_bytes(original)
            self.config(lambda c, name=name: c['boundaries'].update({name: True}))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'cannot grant'):
                gate.verify_source(self.root)

    def test_chain_and_genesis_drift_reject(self):
        path = self.root / gate.CONFIG
        original = path.read_bytes()
        for name in ('chain_id', 'genesis_hash'):
            path.write_bytes(original)
            self.config(lambda c, name=name: c.update({name: '00' * 32}))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'chain or genesis'):
                gate.verify_source(self.root)

    def test_future_bound_drift_rejects(self):
        self.replace('consensus/src/reward.rs', '90_000;', '91_000;')
        with self.assertRaisesRegex(ValueError, 'future-skew bound differs'):
            gate.verify_source(self.root)

    def test_activation_date_cannot_become_authority(self):
        self.config(lambda c: c['planned_activation'].update(planning_only=False))
        with self.assertRaisesRegex(ValueError, 'planning-only'):
            gate.verify_source(self.root)


    def test_each_network_branch_and_rehearsal_boundary_is_bound(self):
        for name, old, new in (
            (gate.RULES, "Some(18_660)", "Some(18_720)"),
            (gate.RULES, "return Some(1);", "return Some(2);"),
            (gate.RULES, "height >= activation", "height > activation"),
            (gate.RULES, "PowRulesSchedule::LEGACY", "PowRulesSchedule::asert_at(1).unwrap()"),
            (gate.RULES, "asert_at(20)", "asert_at(21)"),
            (gate.RULES, "TIME_ROLLING_REHEARSAL_ACTIVATION_HEIGHT: u64 = 180",
                         "TIME_ROLLING_REHEARSAL_ACTIVATION_HEIGHT: u64 = 181"),
            (gate.RULES, "MAINNET_LAUNCH_CHAINS.contains(chain)", "true"),
            (gate.RULES, '#[cfg(feature = "smzl-cpu-test-support")]', ""),
            (gate.RULES, "111, 243, 213", "111, 243, 212"),
            (gate.RULES, "0xd5, 0xf9", "0xd4, 0xf9"),
            (gate.RULES, "0x7b, 0x7b", "0x7a, 0x7b"),
            (gate.LIGHT, "0xa3, 0x8e", "0xa3, 0x8f"),
            (gate.PROFILE, "chain_id: HEGEMON_CHAIN_ID_V1,", "chain_id: SMZL_CHAIN_ID,"),
            ("node/Cargo.toml", "[dev-dependencies]", "[dependencies]"),
        ):
            path = self.root / name
            original = path.read_bytes()
            with self.subTest(path=name, old=old):
                try:
                    self.replace(name, old, new)
                    with self.assertRaises(ValueError):
                        gate.verify_source(self.root)
                finally:
                    path.write_bytes(original)

    def test_stale_pins_and_relabelled_fixtures(self):
        for name in (gate.ARCHIVE, gate.OLD, gate.NEW, gate.DIR+"smzl.pins.json",
                     gate.DIR+"smzl.json", gate.DIR+"smzl-PROVISIONAL.pins.json",
                     "scripts/check_ntime_rolling_source.py", "scripts/test_check_ntime_rolling_source.py"):
            path = self.root / name
            original = path.read_bytes()
            with self.subTest(path=name):
                try:
                    path.write_bytes(original + b"\n")
                    with self.assertRaises(ValueError):
                        gate.verify_source(self.root)
                finally:
                    path.write_bytes(original)

    def test_additional_historical_config_failures(self):
        path = self.root / gate.CONFIG
        original = path.read_bytes()
        for mutate in (lambda c: c.update(mainnet_authorized=True),
                       lambda c: c.update(software_version="0.12.0"),
                       lambda c: c.update(max_future_skew_ms=90000.0),
                       lambda c: c.update(combined_activation_height=18661),
                       lambda c: c["boundaries"].update(mainnet_authorized=0),
                       lambda c: c["planned_activation"].update(height_governs=False)):
            path.write_bytes(original)
            self.config(mutate)
            with self.assertRaises(ValueError):
                gate.verify_source(self.root)
        path.write_bytes(b'{"schema":null,' + original.lstrip()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            gate.verify_source(self.root)
        path.write_bytes(b" " * 65537)
        with self.assertRaisesRegex(ValueError, "size differs"):
            gate.verify_source(self.root)

    def test_cli_rejects_changed_lock_without_success_receipt(self):
        (self.root / "Cargo.lock").write_bytes(b"changed")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(gate.main(["--root", str(self.root)]), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("Cargo.lock differs", stderr.getvalue())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=ROOT)
    options, rest = parser.parse_known_args()
    ROOT = options.root.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *rest])
