#!/usr/bin/env python3
"""Check pinned rustfmt with predecessor debt and exact reviewed migrations.

The RPC exception requires precisely two reviewed product-version replacements.
Three independently reviewed node deltas retain only pre-existing formatting debt
under exact predecessor/postimage hashes. New debt and any other change reject;
this formatting check grants no proof, release or deployment authority.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASELINE = 'config/qualified-formatting-baseline.json'
BASELINE_SHA256 = '376d8c11e254f023225c3ebdd97058204a3d225203c607a9512d1f37e8677531'
RUSTFMT_VERSION = 'rustfmt 1.8.0-stable (ed61e7d7e2 2025-11-07)'
# Exact product-version labels only; no proof or protocol source waiver.
VERSION_DISPLAY_MIGRATION = {'path': 'node/src/native/rpc.rs', 'qualified_sha256': '0250f8b5548f9e718d1f2b3fb60c39dc0c171fe31615442628c1af274cb8cd8c', 'postimage_sha256': '74a599d7234621925bddbc9709ecdab37927b9d7e428eaa38590c428b7a435b0', 'old': 'env!("CARGO_PKG_VERSION")', 'new': 'protocol_versioning::RELEASE_VERSION', 'replacement_count': 2}
# Exact reviewed postimages; predecessor debt hashes below are never replaced.
# The v0.11.1 node_impl successor retains the same 29 formatting-debt hunks;
# only its reviewed hotfix postimage changes, with no additional exempt path.
# The PrivateSpend wire-identity change retains the one identical predecessor
# rustfmt hunk under Rust 1.91.1. Its exact postimage is pinned here.
REVIEWED_SOURCE_MIGRATIONS = [{'path': 'node/src/native/asset_state.rs',
  'qualified_sha256': 'ac98af4f5f6c13a65a4d2d90a7183121fc5f99d018d9e1a57d24c080f9fd59c9',
  'postimage_sha256': 'aae89923687a2bd8e296f0bc2aaf4014e98895f2cfea0d9cf61eb34c8db9db56',
  'scope': 'reviewed-node-ci-regression-delta-only'},
 {'path': 'node/src/native/node_impl.rs',
  'qualified_sha256': '05f84c22738c43c937201470a27649a3d73e4b8ce9dfbc87c7d6e95abd462e3c',
  'postimage_sha256': '5aa59dd107444416232f4889b5441801bd55a1a00a8dccfebc05d430b6016b8d',
  'scope': 'reviewed-node-ci-regression-delta-only'},
 {'path': 'node/src/native/poseidon2_v8_state.rs',
  'qualified_sha256': 'ae74b57b66c3fb1a0968767197eda87f4ebb23fbfcd3e3a1a74552e0ed85f838',
  'postimage_sha256': 'eb65fc931e8623dc48751c54df47f096589aa65906889a59b4f4ec4bcdbc942c',
  'scope': 'reviewed-node-ci-regression-delta-only'},
 {'path': 'circuits/transaction/src/private_spend.rs',
  'qualified_sha256': 'dc23fb178a9bda8327a140b1bb0ea0a2c68f886189da855fd8f68f7c29500e1d',
  'postimage_sha256': 'a96bc4d7c32a9c17681e77de6a61632c7ac7b45bb87ead96611848f7e848e3df',
  'scope': 'private-spend-wire-identity'}]
MANIFESTS = {'workspace': None, 'htlc': 'experimental/htlc-prototype/Cargo.toml',
             'proof-backend': 'experimental/htlc-prototype/proof-backend/Cargo.toml'}

class Rejected(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Rejected(message)

def duplicate_free(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate baseline key')
        value[key] = item
    return value

def load_baseline(path, expected_hash=BASELINE_SHA256):
    require(path.is_file() and not path.is_symlink(), 'missing or linked formatting baseline')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_hash, 'formatting baseline source pin differs')
    data = json.loads(raw, object_pairs_hook=duplicate_free)
    require(set(data) == {'schema', 'toolchain', 'rustfmt_version', 'scope', 'files', 'version_display_migrations', 'reviewed_source_migrations'}, 'baseline schema keys differ')
    require(data['schema'] == 'hegemon.qualified-formatting-debt.v1' and data['toolchain'] == '1.91.1'
            and data['rustfmt_version'] == RUSTFMT_VERSION, 'baseline identity differs')
    require(data['scope'] == 'qualified-predecessor-and-exact-reviewed-migrations', 'baseline scope differs')
    require(isinstance(data['files'], list) and 0 < len(data['files']) <= 1000, 'invalid baseline file set')
    require(data['version_display_migrations'] == [VERSION_DISPLAY_MIGRATION], 'version-display migration tuple differs')
    require(data['reviewed_source_migrations'] == REVIEWED_SOURCE_MIGRATIONS, 'reviewed source migration tuples differ')
    result = {}
    for row in data['files']:
        require(isinstance(row, dict) and set(row) == {'path', 'qualified_sha256', 'current_sha256'}, 'baseline row differs')
        name = row['path']
        require(isinstance(name, str), 'baseline path must be text')
        p = PurePosixPath(name)
        require(p.as_posix() == name and not p.is_absolute()
                and '..' not in p.parts and '\\' not in name and name.endswith('.rs'), 'noncanonical Rust path')
        value = row['qualified_sha256']
        require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)
                and row['current_sha256'] == value, 'baseline must preserve identical predecessor bytes')
        require(name not in result, 'duplicate baseline file')
        result[name] = value
    require(list(result) == sorted(result), 'baseline paths must be sorted')
    for migration in REVIEWED_SOURCE_MIGRATIONS:
        require(result.get(migration['path']) == migration['qualified_sha256'],
                'reviewed migration must retain an existing debt predecessor')
    return result

def parse_failure(root, returncode, stdout, stderr):
    require(not stderr, 'rustfmt diagnostics are not formatting debt: ' + stderr[:1500])
    if returncode == 0:
        require(not stdout, 'unexpected rustfmt success output')
        return set()
    require(returncode == 1, 'rustfmt failed outside its formatting-check result')
    require(len(stdout) <= 16 * 1024**2, 'rustfmt output exceeds cap')
    found = set(); active = False
    for line in stdout.splitlines():
        match = re.fullmatch(r'Diff in (.+):([1-9][0-9]*):', line)
        if match:
            file = Path(match[1])
            require(file.is_absolute(), 'rustfmt path must be absolute')
            try:
                relative = file.relative_to(root).as_posix()
            except ValueError as error:
                raise Rejected('rustfmt path escapes checkout') from error
            require(file.resolve() == file and file.is_file() and not file.is_symlink(), 'rustfmt path must be a canonical regular file')
            require(relative.endswith('.rs'), 'unexpected non-Rust formatting failure')
            found.add(relative); active = True
        else:
            require(active and (not line or line[0] in ' +-'), 'unrecognized rustfmt output: ' + line[:200])
    require(found, 'rustfmt failure lacks file-specific differences')
    return found

def verify_failures(root, failures, baseline):
    for name in sorted(failures):
        require(name in baseline, 'new formatting debt is not allowed: ' + name)
        file = root / name
        require(file.is_file() and not file.is_symlink(), 'formatting source missing or linked: ' + name)
        current = file.read_bytes()
        if hashlib.sha256(current).hexdigest() == baseline[name]:
            continue
        reviewed = next((row for row in REVIEWED_SOURCE_MIGRATIONS if row['path'] == name), None)
        if reviewed is not None:
            require(baseline[name] == reviewed['qualified_sha256']
                    and hashlib.sha256(current).hexdigest() == reviewed['postimage_sha256'],
                    'reviewed source migration changed unrelated bytes: ' + name)
            continue
        migration = VERSION_DISPLAY_MIGRATION
        require(name == migration['path'] and baseline[name] == migration['qualified_sha256']
                and hashlib.sha256(current).hexdigest() == migration['postimage_sha256'],
                'changed file must pass formatting: ' + name)
        before, after = migration['old'].encode(), migration['new'].encode()
        require(current.count(after) == migration['replacement_count'] and before not in current,
                'version-display replacement count differs')
        reconstructed = current.replace(after, before)
        require(hashlib.sha256(reconstructed).hexdigest() == migration['qualified_sha256'],
                'version-display migration changed unrelated source')

def run(root, manifest):
    baseline = load_baseline(root / BASELINE)
    version = subprocess.run(['cargo', '+1.91.1', 'fmt', '--version'], cwd=root,
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    require(version.returncode == 0 and not version.stderr and version.stdout.strip() == RUSTFMT_VERSION,
            'pinned rustfmt implementation differs')
    command = ['cargo', '+1.91.1', 'fmt']
    if MANIFESTS[manifest]:
        command += ['--manifest-path', MANIFESTS[manifest]]
    command += ['--all', '--', '--check', '--color', 'never']
    process = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=180)
    failures = parse_failure(root, process.returncode, process.stdout, process.stderr)
    verify_failures(root, failures, baseline)
    migrated = sum(hashlib.sha256((root/name).read_bytes()).hexdigest() != baseline[name] for name in failures)
    print(f'Formatting {manifest}: PASS; debt retained for {len(failures)-migrated} byte-unchanged predecessor files and {migrated} exact reviewed migrations')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', choices=MANIFESTS, default='workspace')
    args = parser.parse_args()
    try:
        run(ROOT, args.manifest)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print('Formatting rejected: ' + str(error), file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
