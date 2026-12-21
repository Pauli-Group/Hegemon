#!/usr/bin/env python3
"""Exercise collection offline using fabricated jobs, archives and receipts."""
import json
from pathlib import Path
import stat
import sys
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_maintenance as c
import test_assemble_maintenance as fixtures


class Collection(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.Maintenance("test_flat_output_and_checksums")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.work = fixture.root / "work"
        self.work.mkdir()
        self.source = fixture.root / "flat"
        self.run_id = 42
        for mock in (patch.object(c, "CONTROLLER", "e"*40),
                     patch.object(c.scope, "HEAD", fixture.source["source_head"]),
                     patch.object(c.scope, "check"), patch.object(c, "api", side_effect=self.api),
                     patch.object(c.subprocess, "run", side_effect=AssertionError("offline only"))):
            mock.start()
            self.addCleanup(mock.stop)
        repo = dict(full_name=c.BUILD_REPO)
        self.run = dict(id=self.run_id, head_sha=c.CONTROLLER, head_branch=c.BRANCH, path=c.WORKFLOW,
                        event="push", run_attempt=1, repository=repo, head_repository=repo,
                        status="completed", conclusion="success")
        self.jobs, self.artifacts = [], []
        for i, label in enumerate(sorted(c.LABELS), 1):
            steps = [
                "Enforce the exact maintenance scope before running candidate code",
                "Verify native identity and package locally for isolated tests",
                "Test the packaged launcher, isolated genesis and retained SMZL proofs",
                "Exercise the native network tests including seed fallback and authenticated referrals",
                "Exercise the wallet regression suites with default features",
                "Retain only tested release products and evidence",
            ]
            if label == "linux-x86_64":
                steps.append("Verify retirement of the pre-mainnet launcher and its historical fixture")
            self.jobs.append(dict(name="Build and test " + label, run_id=self.run_id,
                                  head_sha=c.CONTROLLER, conclusion="success",
                                  steps=[dict(name=n, conclusion="success") for n in steps]))
            folder = fixture.bundles / label
            archive = self.work / (label + ".zip")
            with zipfile.ZipFile(archive, "w") as z:
                for file in folder.rglob("*"):
                    if file.is_file():
                        z.write(file, file.relative_to(folder))
                self.assertEqual(len(z.namelist()), 27)
                self.assertEqual(set(z.namelist()), c.bundle_files(label))
            digest = c.scope.sha(archive.read_bytes())
            size = archive.stat().st_size
            archive.rename(self.work / (digest + ".zip"))
            self.artifacts.append(dict(name=f"maintenance-v0123-{label}-1", workflow_run=self.run,
                                       id=i, expired=False, size_in_bytes=size, digest="sha256:" + digest))

    def api(self, path):
        prefix = f"actions/runs/{self.run_id}"
        return {prefix: self.run, prefix + "/jobs": dict(jobs=self.jobs),
                prefix + "/artifacts": dict(artifacts=self.artifacts)}[path]

    def test_cached_collection_binds_four_bundles(self):
        result = c.collect(self.source, self.run_id, self.work)
        self.assertEqual(result, json.loads((self.work / "assembly.json").read_bytes()))
        self.assertEqual(set(result["archives"]), c.LABELS)
        self.assertEqual(result["run_id"], self.run_id)
        self.assertIs(result["production_authorized"], False)
        self.assertEqual(result["files"], 44)
        self.assertTrue((self.work / "assets/SHA256SUMS-v0.12.3").is_file())

    def test_wrong_run_or_artifact(self):
        for record, changes in (
                (self.run, dict(run_attempt=2)), (self.run, dict(head_branch="other")),
                (self.jobs[0], dict(run_id=77)), (self.jobs[0]["steps"][4], dict(conclusion="skipped")),
                (self.artifacts[0], dict(id=self.artifacts[1]["id"])),
                (self.artifacts[0], dict(workflow_run=dict(self.run, id=77))),
                (self.artifacts[0], dict(name="maintenance-v0122-linux-x86_64-1")),
                (self.artifacts[0], dict(expired=True))):
            with self.subTest(changes=changes), patch.dict(record, changes), self.assertRaises(ValueError):
                c.collect(self.source, self.run_id, self.work)
        self.assertFalse((self.work / "assets").exists())

    def test_corrupt_cache(self):
        archive = self.work / (self.artifacts[0]["digest"][7:] + ".zip")
        archive.write_bytes(b"x" * archive.stat().st_size)
        with self.assertRaisesRegex(ValueError, "archive digest"):
            c.collect(self.source, self.run_id, self.work)
        self.assertFalse((self.work / "assets").exists())

    def test_malformed_bundle_rejected(self):
        label = "macos-x86_64"
        archive = self.work / "changed.zip"
        folder = self.work / label
        for change in ("missing", "extra", "symlink", "wrong release directory"):
            with self.subTest(change=change):
                with zipfile.ZipFile(archive, "w") as z:
                    for name in c.bundle_files(label):
                        if change == "missing" and name == "evidence/shallow.log":
                            continue
                        if change == "wrong release directory":
                            name = name.removeprefix("x86_64-apple-darwin/")
                        info = zipfile.ZipInfo(name)
                        if change == "symlink" and name == "evidence/range.log":
                            info.external_attr = (stat.S_IFLNK | 0o777) << 16
                        z.writestr(info, b"fixture")
                    if change == "extra":
                        z.writestr("evidence/stale.log", b"extra")
                with self.assertRaises(ValueError):
                    c.extract(archive, folder)
                self.assertFalse(folder.exists())


if __name__ == "__main__":
    unittest.main()
