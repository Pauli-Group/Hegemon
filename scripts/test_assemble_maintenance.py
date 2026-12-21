#!/usr/bin/env python3
"""Offline assembly checks with temporary non-executable headers and synthetic receipts."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble_maintenance as a
import test_prepare_v012_companion as fake


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not isinstance(data, bytes):
        data = a.companion.base.encoded(data)
    return fake.put(path, data)


class Maintenance(unittest.TestCase):
    def setUp(self):
        fixture = fake.Companion("test_deterministic")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.assets.parent
        self.source = fixture.source
        self.source["pins"]["version"] = "0.12.3"
        self.output = self.root / "result"
        self.bundles = self.root / "bundles"
        self.network = {"smzl.json": b"manifest", "smzl.pins.json": b"pins"}
        self.cases = [dict(name=str(i), statement={"bytes": i}, proof={"bytes": 100 + i})
                      for i in range(5)]
        self.fixture = a.companion.base.encoded(dict(cases=self.cases))
        suites = {}
        for label, (triple, _) in a.companion.base.PLATFORMS.items():
            folder = self.bundles / label
            for asset in fixture.assets.iterdir():
                if "-" + label in asset.name:
                    write(folder / "distribution" / asset.name, asset.read_bytes())
            manifest = fixture.originals[f"provenance/hegemon-release-artifacts-{label}.json"]
            self.reports(folder, triple, manifest)
            for name, (count, _) in a.SUITES.items():
                count = 12 if name == "network" else count
                tests = [f"{name}::test_{i:03}" for i in range(count)]
                if name == "shallow":
                    tests[-1] = a.ACTION_RANGE_TEST
                suites[name] = (count, a.sha("\n".join(sorted(tests)).encode()))
                lines = "".join(f"test {t} ... ok\n" for t in reversed(tests))
                lines += f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1s\n"
                write(folder / "evidence" / (name + ".log"), lines.encode())
        for mock in (patch.object(a, "SUITES", suites), patch.object(a.scope, "check_revision"),
                     patch.object(a, "source_inputs", side_effect=lambda root:
                                  (self.source, self.network.copy(), self.fixture))):
            mock.start()
            self.addCleanup(mock.stop)

    def reports(self, folder, triple, raw):
        source = self.source
        label = folder.name
        release = folder / a.pkg.build.release_dir(triple).relative_to("target")
        digest = write(release / "hegemon-release-artifacts.json", raw)
        manifest = json.loads(raw)
        node = manifest["artifacts"][0]["sha256"]
        rustc = f"host: {triple}\nrelease: 1.91.1\n"
        host = (f"Driver {'e'*40}, source {source['source_head']}, tree {source['source_index_tree']}, "
                f"platform {label}\n{rustc}")
        write(folder / "evidence/host.log", host.encode())
        pins = source["pins"]
        selection = dict(schema="hegemon.smzl-selection.v1", pins=pins, isolated=True,
                         production_authorized=False)
        bound = dict(artifact_manifest_sha256=digest, pins_sha256=a.pkg.PINS_SHA,
                     manifest_sha256=pins["manifest_sha256"], production_authorized=False,
                     publishable=False)
        candidate = dict(**bound, schema="hegemon.smzl-candidate.v1", mode="release", version="0.12.3",
                         isolated=True, rustc=rustc, rustup_toolchain="1.91.1", cargo_build_jobs=2,
                         build_command=a.pkg.build.build_command(triple), cargo_net_offline=True,
                         artifact_manifest=manifest, node_check=selection,
                         versions={n: n + " 0.12.3" for _, n in a.pkg.build.PRODUCTS})
        content = a.companion.base.encoded(candidate)
        if label.startswith("windows-"):
            content = content.replace(b"\n", b"\r\n")
        receipt = write(release / "smzl-candidate.json", content)
        package = dict(**bound, candidate_sha256=receipt, target_triple=triple,
                       **{k: source[k] for k in ("source_head", "source_index_tree", "source_tree_sha256")})
        status = dict(height=0, mining=False, peers=0,
                      **{k: "0x" + pins[k] for k in ("chain_id", "genesis_hash", "manifest_digest")})
        launcher = dict(node_sha256=node, selection=selection, pins_sha256=a.pkg.PINS_SHA,
                        manifest_sha256=pins["manifest_sha256"], production_authorized=False,
                        checks=list(range(56)), smoke=dict(status, stopped=True))
        ordinary = dict(status=status, closed=True, relation={"relation_digest": a.gate.RELATION})
        controls = {k: dict(exit_code=1, processes_reaped=True) for k in a.NEGATIVES}
        backend = dict(status="PASS_CURRENT_BINARY_BACKEND_PROOFS", node_sha256=node,
                       artifact_manifest_sha256=digest, target_triple=triple, cargo_lock_sha256=a.gate.LOCK,
                       fixture_manifest_sha256=a.sha(self.fixture), relation_digest=a.gate.RELATION,
                       actual_proof_verification=True, processes_reaped=True, production_authorized=False,
                       public_cutover_authorized=False, cases_verified=5,
                       execution_harness=dict(actual_owned_runs=35, all_runs_owned_and_reaped=True),
                       cases=[dict(case, verified=True, exit_code=0, processes_reaped=True,
                                   negative_controls=controls) for case in self.cases])
        path = folder / "v012-qualification"
        reports = {"package.json": package, "ordinary.json": ordinary, "launcher.json": launcher,
                   "backend/receipt.json": backend, "source.json": source}
        q = dict(schema="hegemon.smzl-native-qualification.v1", status="PASS_LOCAL_RELEASE_CANDIDATE",
                 identity=pins, node_sha256=node, fresh_chain_lifecycle_verified=False,
                 production_authorized=False, publishable=False, backend_positive=5, backend_negative=30,
                 package=package, evidence={n: write(path / n, v) for n, v in reports.items()})
        write(path / "qualification.json", q)
        write(folder / "evidence/qualify.log", q)

    def assemble(self):
        return a.assemble(self.root / "flat", self.bundles, self.output)

    def test_flat_output_and_checksums(self):
        result = self.assemble()
        self.assertEqual(result["files"], 44)
        expected = set(a.companion.base.expected_inputs()) | set(self.network)
        for label in a.companion.base.PLATFORMS:
            name = f"hegemon-release-artifacts-{label}.json"
            expected.add(name)
            original = next((self.bundles / label).rglob("hegemon-release-artifacts.json"))
            self.assertEqual((self.output / name).read_bytes(), original.read_bytes())
        self.assertEqual(len(expected), 42)
        checks = {"SHA256SUMS", "SHA256SUMS-v0.12.3"}
        self.assertEqual({p.name for p in self.output.iterdir()}, expected | checks)
        lines = "".join(f"{a.sha((self.output / n).read_bytes())}  {n}\n" for n in sorted(expected))
        for name in checks:
            self.assertEqual((self.output / name).read_bytes(), lines.encode())
        with self.assertRaisesRegex(ValueError, "fresh separate"):
            self.assemble()

    def test_previous_version_cannot_supply_current_receipt(self):
        path = self.bundles / "linux-x86_64/release/smzl-candidate.json"
        path.write_bytes(path.read_bytes().replace(b"0.12.3", b"0.12.2"))
        with self.assertRaisesRegex(ValueError, "candidate receipt differs"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_tampered_file_rejected_before_staging(self):
        folder = self.bundles / "windows-x86_64"
        for name in ("distribution/wallet-windows-x86_64.exe",
                     "distribution/private-spend-windows-x86_64.exe.sha256",
                     "distribution/hegemon-release-assets-windows-x86_64.json",
                     "release/hegemon-release-artifacts.json", "release/smzl-candidate.json",
                     "v012-qualification/source.json", "v012-qualification/ordinary.json",
                     "v012-qualification/launcher.json", "v012-qualification/backend/receipt.json"):
            with self.subTest(name=name):
                path = folder / name
                raw = path.read_bytes()
                path.write_bytes(raw + b" ")
                with self.assertRaises(ValueError):
                    self.assemble()
                self.assertFalse(self.output.exists())
                path.write_bytes(raw)

    def test_wrong_driver_and_missing_test(self):
        path = self.bundles / "macos-x86_64" / "evidence"
        host = path / "host.log"
        raw = host.read_bytes()
        host.write_bytes(raw.replace(b"e"*40, b"d"*40))
        with self.assertRaisesRegex(ValueError, "mixed workflow"):
            self.assemble()
        host.write_bytes(raw)
        tests = path / "network.log"
        tests.write_bytes(tests.read_bytes().replace(b"test_003", b"test_007"))
        with self.assertRaisesRegex(ValueError, "network test results"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_wallet_and_sync_suites_require_exact_results(self):
        folder = self.bundles / "windows-x86_64"
        for name in ("bootstrap", "send", "expiry", "recovery", "range", "shallow"):
            path = folder / "evidence" / (name + ".log")
            raw = path.read_bytes().replace(b"\n", b"\r\n")
            path.write_bytes(raw)
            a.test_results(folder)
            for bad in (raw.replace(b"test_000", b"wrong_case"), raw + raw,
                        raw.replace(b"0 failed", b"1 failed"), raw + b"test extra ... ignored\n"):
                with self.subTest(name=name, result=bad[-35:]):
                    path.write_bytes(bad)
                    with self.assertRaisesRegex(ValueError, name + " test results differ"):
                        a.test_results(folder)
            path.write_bytes(raw)

    def test_shallow_requires_publication_check(self):
        folder = self.bundles / "linux-x86_64"
        path = folder / "evidence/shallow.log"
        path.write_bytes(path.read_bytes().replace(a.ACTION_RANGE_TEST.encode(), b"other::test"))
        with self.assertRaisesRegex(ValueError, "missing action range publication"):
            a.test_results(folder)

    def test_missing_control_even_with_updated_evidence(self):
        path = self.bundles / "linux-x86_64"
        directory = path / "v012-qualification"
        receipt = directory / "backend/receipt.json"
        backend = json.loads(receipt.read_bytes())
        del backend["cases"][0]["negative_controls"]["changed_proof"]
        q = json.loads((directory / "qualification.json").read_bytes())
        q["evidence"]["backend/receipt.json"] = write(receipt, backend)
        write(directory / "qualification.json", q)
        write(path / "evidence/qualify.log", q)
        with self.assertRaisesRegex(ValueError, "backend case"):
            self.assemble()
        self.assertFalse(self.output.exists())

    def test_extra_or_linked_assets_rejected(self):
        directory = self.bundles / "macos-arm64/distribution"
        extra = directory / "unknown"
        extra.write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "distribution file set"):
            self.assemble()
        extra.unlink()
        asset = directory / "wallet-macos-arm64"
        asset.unlink()
        asset.symlink_to(self.root / "flat" / asset.name)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.assemble()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
