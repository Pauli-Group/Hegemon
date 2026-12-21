"""Offline publication checks. All release writes go to the mocked API."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_maintenance as collect
import publish_maintenance as release


class Publication(unittest.TestCase):
    def setUp(self):
        self.assertEqual(release.TAG, "v0.12.3")
        self.assertEqual(release.CONTROLLER, collect.CONTROLLER)
        self.assertEqual(release.SUMS, ("SHA256SUMS", "SHA256SUMS-v0.12.3"))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        notes = Path(temp.name) / "V0.12.3.md"
        notes.write_text("Synthetic maintenance notes")
        for mock in (patch.object(release, "NOTES", notes), patch.object(release, "RUN", 123),
                     patch.object(release, "CONTROLLER", "f" * 40),
                     patch.object(collect, "CONTROLLER", "f" * 40)):
            mock.start()
            self.addCleanup(mock.stop)
        self.repo = release.REPOS[0]
        self.files = {name: release.scope.sha(name.encode()) for name in release.expected_names()}
        for name in release.SUMS:
            self.files[name] = release.scope.sha(release.checksum_bytes(self.files))
        self.record = dict(isolated_payments_sha256=release.PAYMENTS,
                           tag=release.TAG, source=release.scope.HEAD, controller=release.CONTROLLER,
                           run=release.RUN, files=self.files, drafts=dict(zip(release.REPOS, (12, 13))),
                           notes=release.scope.sha(release.NOTES.read_bytes()))
        self.draft = dict(id=12, name=release.TITLE, tag_name=release.TAG, target_commitish=release.scope.HEAD,
                          body=release.NOTES.read_text(), draft=True, prerelease=False,
                          html_url="https://example.invalid", assets=[
                              dict(name=n, state="uploaded", digest="sha256:" + v, size=1)
                              for n, v in self.files.items()])
        self.writes = []
        self.tag = []
        mock = patch.object(release, "api", side_effect=self.api)
        mock.start()
        self.addCleanup(mock.stop)

    def api(self, repo, path, method="GET", data=None):
        self.assertEqual(repo, self.repo)
        if path.startswith("git/matching-refs/"):
            return self.tag
        if path == "releases/latest":
            return self.draft
        self.assertEqual(path, "releases/12")
        if method != "GET":
            self.assertEqual(method, "PATCH")
            self.assertEqual(data, dict(draft=False, make_latest="true"))
            self.writes.append(path)
            self.draft["draft"] = False
            self.tag = [dict(ref="refs/tags/" + release.TAG,
                             object=dict(type="commit", sha=release.scope.HEAD))]
        return deepcopy(self.draft)

    def blocked(self):
        with self.assertRaises(ValueError):
            release.publish(self.repo, self.record)
        self.assertFalse(self.writes)

    def test_only_promote_matching_draft_once(self):
        self.assertEqual(len(self.files), 44)
        release.publish(self.repo, self.record)
        release.publish(self.repo, self.record)
        release.publish(self.repo, self.record, verify_only=True)
        self.assertEqual(self.writes, ["releases/12"])

    def test_wrong_source_tag_notes_or_release(self):
        for key, bad in (("target_commitish", "main"), ("tag_name", "v0.12.2"),
                         ("body", "other"), ("prerelease", True), ("name", "other")):
            with self.subTest(key=key), patch.dict(self.draft, {key: bad}):
                self.blocked()

    def test_existing_tag_is_never_overwritten(self):
        self.tag = [dict(ref="refs/tags/" + release.TAG, object=dict(type="commit", sha="a" * 40))]
        self.blocked()

    def test_missing_and_duplicate_files(self):
        assets = self.draft["assets"]
        self.draft["assets"] = assets[:-1]
        self.assertEqual(release.check_release(self.draft, self.files, partial=True), [assets[-1]["name"]])
        self.blocked()
        self.draft["assets"].append(assets[0])
        self.blocked()

    def test_wrong_asset_digest_or_upload_state(self):
        for key, bad in (("digest", "sha256:" + "a" * 64), ("size", 0),
                         ("state", "starter"), ("name", "unreviewed")):
            with self.subTest(key=key), patch.dict(self.draft["assets"][0], {key: bad}):
                self.blocked()

    def test_record_requires_complete_evidence(self):
        for key, bad in (("isolated_payments_sha256", "0"*64), ("source", "b" * 40), ("tag", "v0.12.2"), ("run", 1), ("controller", "c" * 40),
                         ("notes", ""), ("files", {}), ("drafts", {})):
            with self.subTest(key=key), patch.dict(self.record, {key: bad}):
                self.blocked()
        self.files["wallet-macos-arm64"] = "a" * 64
        self.blocked()

    def test_staging_requires_pinned_isolated_history_before_api_access(self):
        with tempfile.TemporaryDirectory() as root, patch.object(release.scope, "check") as check, \
                patch.object(release.subprocess, "check_output", return_value=b"{}"), \
                patch.object(release, "api") as api:
            with self.assertRaisesRegex(ValueError, "payment evidence"):
                release.stage(Path(root), Path(root), Path(root))
            api.assert_not_called()
            check.assert_called_once_with(Path(root).resolve())

    def test_read_only_does_not_publish(self):
        with self.assertRaises(ValueError):
            release.publish(self.repo, self.record, verify_only=True)
        self.assertFalse(self.writes)

    def test_collect_rejects_incomplete_or_other_runs(self):
        run = dict(id=release.RUN, head_sha=release.CONTROLLER, head_branch=collect.BRANCH,
                   path=collect.WORKFLOW, event="push", run_attempt=1,
                   repository=dict(full_name=self.repo), head_repository=dict(full_name=self.repo),
                   status="completed", conclusion="success")
        for value in (run, dict(run, conclusion="failure"), dict(run, head_sha="d" * 40)):
            with self.assertRaises(ValueError):
                collect.verify_run(value, [], [], release.RUN)

    def test_previous_bundles_and_unpinned_publication_rejected(self):
        run = dict(id=release.RUN, head_sha=release.CONTROLLER, head_branch=collect.BRANCH,
                   path=collect.WORKFLOW, event="push", run_attempt=1,
                   repository=dict(full_name=self.repo), head_repository=dict(full_name=self.repo),
                   status="completed", conclusion="success")
        steps = [dict(name=name, conclusion="success") for name in (
            "Enforce the exact maintenance scope before running candidate code",
            "Verify native identity and package locally for isolated tests",
            "Test the packaged launcher, isolated genesis and retained SMZL proofs",
            "Exercise the native network tests including seed fallback and authenticated referrals",
            "Exercise the wallet regression suites with default features",
            "Retain only tested release products and evidence")]
        jobs = [dict(name="Build and test " + label, run_id=release.RUN, head_sha=release.CONTROLLER,
                     conclusion="success", steps=steps) for label in collect.LABELS]
        artifacts = [dict(name=f"maintenance-v0123-{label}-1", id=i, expired=False,
                          size_in_bytes=100, digest="sha256:" + "b" * 64, workflow_run=run)
                     for i, label in enumerate(collect.LABELS, 1)]
        with self.assertRaisesRegex(ValueError, "launcher retirement"):
            collect.verify_run(run, jobs, artifacts, release.RUN)
        linux = next(job for job in jobs if job["name"] == "Build and test linux-x86_64")
        linux["steps"] = steps + [dict(
            name="Verify retirement of the pre-mainnet launcher and its historical fixture",
            conclusion="success")]
        self.assertEqual(set(collect.verify_run(run, jobs, artifacts, release.RUN)), collect.LABELS)
        artifacts[0]["name"] = artifacts[0]["name"].replace("v0123", "v0122")
        with self.assertRaisesRegex(ValueError, "bundle inventory"):
            collect.verify_run(run, jobs, artifacts, release.RUN)
        with patch.object(release, "RUN", 0), patch.dict(self.record, run=0):
            self.blocked()

    def test_reject_unexpected_archive_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            for n in ("distribution/../outside", "evidence/../../outside", "other/file"):
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr(n, "data")
                with self.assertRaises(ValueError):
                    collect.extract(path, Path(tmp) / "output")


if __name__ == "__main__":
    unittest.main()
