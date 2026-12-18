#!/usr/bin/env python3
"""Exercise the offline SMZL wrapper using temporary mock outputs and no real child processes."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("candidate", Path(__file__).with_name("build_smzl_candidate.py"))
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / "checkout with spaces"
        self.release = self.root / "target/release"
        self.release.mkdir(parents=True)
        (self.root / "Cargo.lock").write_bytes(b"locked")
        self.receipt = self.release / "smzl-candidate.json"
        self.artifact = self.release / "hegemon-release-artifacts.json"
        self.network = self.root / "smzl.json"
        self.network.write_bytes(b'{"profile":"mainnet"}\n')
        self.pins = self.root / "smzl.pins.json"
        self.data = dict(mode="release", version="0.12.0",
                         manifest_sha256=candidate.sha(self.network.read_bytes()), extra_pin="abc")
        self.pins.write_text(json.dumps(self.data))
        self.answer = dict(schema="hegemon.smzl-selection.v1", isolated=True,
                           production_authorized=False, pins=self.data)
        self.source = ["a" * 40, "b" * 40]
        self.host = "x86_64-unknown-linux-gnu"
        self.calls = []
        self.checks = 0
        self.hook = lambda _: None
        self.before_return = lambda cmd, result: result
        self.argv = ["--mode", "release", "--pins", str(self.pins),
                     "--network-manifest", str(self.network)]
        for manager in (patch.object(candidate, "ROOT", self.root),
                        patch.object(subprocess, "run", side_effect=self.fake_run)):
            manager.start()
            self.addCleanup(manager.stop)

    def invoke(self, ok=False):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as stdout:
            status = candidate.main(self.argv)
        self.assertEqual(status, 0 if ok else 1)
        if ok:
            self.assertEqual(json.loads(stdout.getvalue()), json.loads(self.receipt.read_bytes()))
        else:
            self.assertEqual(stdout.getvalue(), "")
            self.assertFalse(self.receipt.exists())

    def clear_mock_outputs(self):
        for name in ("hegemon-node", "wallet", "private-spend", "walletd", self.artifact.name):
            (self.release / name).unlink(missing_ok=True)

    def write_artifacts(self):
        manifest = dict(schema_version=1, source_head=self.source[0], source_index_tree=self.source[1],
                        source_tree_sha256="1" * 64, cargo_lock_sha256=candidate.sha(b"locked"),
                        target_triple=self.host, artifacts=[])
        for pkg, binary in (("hegemon-node", "hegemon-node"), ("wallet", "wallet"),
                            ("walletd", "walletd"), ("wallet", "private-spend")):
            path = "target/release/" + binary + (".exe" if "windows" in self.host else "")
            raw = binary.encode()
            (self.root / path).write_bytes(raw)
            manifest["artifacts"].append(dict(package=pkg, binary=binary, path=path, size=len(raw),
                                              sha256=candidate.sha(raw)))
        self.artifact.write_text(json.dumps(manifest))

    def fake_run(self, cmd, **kw):
        self.calls.append(cmd)
        self.assertFalse(kw.get("shell"))
        self.assertTrue(kw["check"])
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.hook(cmd)
        env = kw["env"]
        if cmd[:2] == ["git", "status"]:
            raw = b""
        elif cmd[:2] == ["git", "rev-parse"]:
            raw = ("\n".join(self.source) + "\n").encode()
        elif cmd == ["rustc", "-vV"]:
            raw = ("rustc test\nrelease: 1.91.1\nhost: " + self.host + "\n").encode()
        elif cmd == ["bash", "scripts/build_release_artifacts.sh"]:
            self.assertEqual(kw["cwd"], self.root)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTUP_AUTO_INSTALL"], "0")
            self.assertEqual(env["RUSTUP_TOOLCHAIN"], "1.91.1")
            flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            self.assertIn(f"--remap-path-prefix={self.root}=/build/hegemon", flags)
            self.assertTrue(all(arg.startswith("--remap-path-prefix=") for arg in flags))
            for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "RUSTFLAGS", "RUSTC",
                        "HEGEMON_SEEDS", "HEGEMON_MINE", "RUSTC_WRAPPER", "BASH_ENV"):
                self.assertNotIn(key, env)
            self.write_artifacts()
            raw = b""
        elif "scripts/release_artifact_manifest.py" in cmd:
            self.assertEqual(cmd[1:7], ["-I", "-B", "scripts/release_artifact_manifest.py",
                                        "verify", "--manifest", "target/release/hegemon-release-artifacts.json"])
            self.assertEqual(cmd.count("--expect"), 4)
            self.checks += 1
            raw = self.artifact.read_bytes()
        else:
            self.assertEqual(Path(cmd[0]).parent, self.release)
            self.assertEqual(Path(env["HOME"]), kw["cwd"])
            self.assertNotIn("HEGEMON_SEEDS", env)
            if cmd[1:] == ["--version"]:
                raw = (Path(cmd[0]).stem + " 0.12.0\n").encode()
            else:
                self.assertEqual(Path(cmd[0]).stem, "hegemon-node")
                self.assertEqual(cmd[1:], ["launch-smzl"] + self.argv + ["--check"])
                raw = json.dumps(self.answer).encode()
        return subprocess.CompletedProcess(cmd, 0, self.before_return(cmd, raw), b"")

    def test_native_offline_and_receipt(self):
        with patch.dict(os.environ, HEGEMON_MINE="1", HEGEMON_SEEDS="unused", CARGO_TARGET_DIR="unused",
                        RUSTFLAGS="unused", RUSTC_WRAPPER="unused", CARGO_BUILD_TARGET="wrong-host",
                        CARGO_ENCODED_RUSTFLAGS="--cfg\x1funtrusted",
                        RUSTC="unused", BASH_ENV="unused", CARGO_BUILD_JOBS="5"):
            self.invoke(ok=True)
        self.assertEqual(self.checks, 2)
        result = json.loads(self.receipt.read_bytes())
        self.assertEqual(result["mode"], "release")
        self.assertEqual(result["version"], "0.12.0")
        self.assertFalse(result["publishable"])
        self.assertFalse(result["production_authorized"])
        self.assertEqual(result["node_check"], self.answer)
        self.assertEqual(result["cargo_build_jobs"], 5)
        self.assertEqual(result["artifact_manifest_sha256"], candidate.sha(self.artifact.read_bytes()))
        self.assertEqual(result["pins_sha256"], candidate.sha(self.pins.read_bytes()))
        self.assertEqual(result["manifest_sha256"], candidate.sha(self.network.read_bytes()))
        self.assertEqual(result["artifact_manifest"], json.loads(self.artifact.read_bytes()))
        self.assertEqual(set(result["versions"]), {"wallet", "walletd", "private-spend", "hegemon-node"})

    def test_remap_paths_only(self):
        home = self.root / "mock home"
        root = home / "build checkout"
        env = {"HOME": str(home), "USERPROFILE": str(home), "RUSTFLAGS": "--cfg injected",
               "CARGO_ENCODED_RUSTFLAGS": "--cfg\x1funtrusted"}
        flags = candidate.source_path_flags(root, env)
        expected = [f"--remap-path-prefix={home}=/build/home",
                    f"--remap-path-prefix={home / '.cargo'}=/build/cargo",
                    f"--remap-path-prefix={home / '.rustup'}=/build/rustup",
                    f"--remap-path-prefix={root}=/build/hegemon"]
        self.assertEqual(flags.split("\x1f"), expected)
        self.assertEqual(flags, candidate.source_path_flags(root, env))

    def test_bad_remap_paths(self):
        home = str(self.root)
        env = {"HOME": home, "USERPROFILE": home}
        for value in ("relative", "", str(self.root.anchor), str(self.root / ".." / "other"),
                      home + "\x1f--cfg=injected", home + "\x1f--help", home + "=alias", home + "\n"):
            for key in ("CARGO_HOME", "RUSTUP_HOME"):
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "unsafe source"):
                    candidate.source_path_flags(self.root, dict(env, **{key: value}))

    def test_windows_suffix_projection(self):
        self.host = "x86_64-pc-windows-msvc"
        self.invoke(ok=True)
        self.assertEqual(sum(cmd[0].endswith(".exe") for cmd in self.calls), 5)

    def test_no_default_or_overrides(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for args in [[], self.argv[2:], self.argv[:-2], self.argv[:2] + self.argv[4:],
                         self.argv + ["--mode=release"], self.argv + ["--target", "other"],
                         self.argv + ["--node-bin", "x"], self.argv + ["--pins", "other"]]:
                with self.assertRaises(SystemExit):
                    candidate.main(args)
        self.assertFalse(self.calls)

    def test_provisional_refused(self):
        self.argv[1] = "provisional"
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            self.assertEqual(candidate.main(self.argv), 1)
        self.assertIn("Provisional mode is unsupported", diagnostics.getvalue())
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.calls)

    def test_preserve_existing_receipt(self):
        self.receipt.write_bytes(b"old receipt")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(candidate.main(self.argv), 1)
        self.assertEqual(self.receipt.read_bytes(), b"old receipt")
        self.assertFalse(self.calls)

    def test_bad_pins(self):
        cases = [dict(self.data, mode="provisional"), dict(self.data, version="0.11.8"),
                 dict(self.data, manifest_sha256="f" * 64)]
        for item in cases:
            self.pins.write_text(json.dumps(item))
            self.invoke()
        self.pins.write_bytes(b'{"mode":"release","mode":"provisional"}')
        self.invoke()
        self.assertFalse(self.calls)

    def test_network_input_drift(self):
        self.network.write_bytes(self.network.read_bytes() + b" ")
        self.invoke()
        self.assertFalse(self.calls)

    def test_dirty_checkout(self):
        self.before_return = lambda cmd, raw: b" M file" if cmd[1] == "status" else raw
        self.invoke()
        self.assertEqual(len(self.calls), 1)

    def test_subprocess_failure(self):
        for point in ("bash", "verify", "launch-smzl"):
            def fail(cmd):
                if point in cmd:
                    raise subprocess.CalledProcessError(1, cmd)
            self.hook = fail
            self.invoke()
            self.clear_mock_outputs()

    def test_wrong_product(self):
        self.before_return = lambda cmd, raw: b"wallet 0.11.8" if cmd[1] == "--version" else raw
        self.invoke()
        self.assertFalse(any("launch-smzl" in cmd for cmd in self.calls))

    def test_bad_selection(self):
        expected = self.answer
        for delta in (dict(isolated=1), dict(production_authorized=True), dict(unknown=True),
                      dict(pins=dict(self.data, extra_pin="different")), dict(schema="other")):
            self.answer = dict(expected, **delta)
            self.invoke()
            self.assertIn("launch-smzl", self.calls[-1])
            self.clear_mock_outputs()

    def test_manifest_inventory(self):
        for delta in (dict(target_triple="wrong"), dict(artifacts=[]),
                      dict(source_head="d" * 40), dict(cargo_lock_sha256="e" * 64)):
            def change(cmd):
                if "verify" in cmd:
                    obj = json.loads(self.artifact.read_bytes())
                    self.artifact.write_text(json.dumps(dict(obj, **delta)))
            self.hook = change
            self.invoke()
            self.assertIn("verify", self.calls[-1])
            self.clear_mock_outputs()

    def test_postcheck_mutation(self):
        for path in (self.pins, self.network, self.artifact, self.release / "wallet"):
            def change(cmd):
                if "launch-smzl" in cmd:
                    path.write_bytes(path.read_bytes() + b" ")
            self.hook = change
            self.invoke()
            path.write_bytes(path.read_bytes()[:-1])
            self.clear_mock_outputs()

    def test_stale_outputs_refused(self):
        for output in [self.artifact, self.release / "wallet", self.release / "hegemon-node"]:
            output.write_bytes(b"preexisting")
            self.invoke()
            self.assertEqual(output.read_bytes(), b"preexisting")
            self.assertFalse(any("bash" in c for c in self.calls))
            output.unlink()

    def test_failed_check_preserves_diagnostics(self):
        def refuse(cmd):
            if "launch-smzl" in cmd:
                raise subprocess.CalledProcessError(1, cmd, stderr=b"manifest digest mismatch")
        self.hook = refuse
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            self.assertEqual(candidate.main(self.argv), 1)
        self.assertIn("manifest digest mismatch", diagnostics.getvalue())
        self.assertFalse(self.receipt.exists())

    def test_wrong_toolchain(self):
        self.before_return = lambda cmd, raw: raw.replace(b"1.91.1", b"1.89.0")
        self.invoke()
        self.assertFalse(any("bash" in c for c in self.calls))

    def test_receipt_race(self):
        with patch("os.link", side_effect=FileExistsError("conflict")):
            self.invoke()
        self.assertFalse(any(p.name.startswith(".smzl-") for p in self.release.iterdir()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
