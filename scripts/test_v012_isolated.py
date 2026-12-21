"""Isolated admission boundaries. Positive native histories run on each host."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import v012_authorization as gate
import v012_isolated as test
import v012_maintenance as maintenance
import v012_reward as reward
import record_v012_isolated as recorder
import test_v012_maintenance as fixture


class Controls(unittest.TestCase):
    def test_namespace_and_schema(self):
        selected = maintenance.subject(fixture.base_subject())
        self.assertEqual(selected["maintenance"]["isolated_payments"], test.SCHEMA)
        self.assertNotIn("maintenance", fixture.base_subject())
        self.assertEqual(len(test.filenames()), 267)
        self.assertNotEqual(test.CHAIN, fixture.PINS["chain_id"])
        self.assertNotEqual(test.GENESIS, fixture.PINS["genesis_hash"])
        self.assertEqual(len(test.STEPS), 9)
        self.assertEqual({n for n, _ in test.STEPS}, set(gate.action_cases(fixture.POLICY)))

    def test_frame_boundaries(self):
        framed = (struct.pack("<I", 1)+b"x")*267
        self.assertEqual(sorted(test.unpack(framed)), test.filenames())
        for data in (b"", framed+b"x", framed[:-1], framed[5:], bytes(4)+framed,
                     struct.pack("<I", 200001)+framed):
            with self.assertRaises(ValueError):
                test.unpack(data)

    def test_missing_record(self):
        with tempfile.TemporaryDirectory() as base:
            path = Path(base)
            with self.assertRaises(ValueError):
                test.packed(path)
            for name in test.filenames():
                (path/name).write_bytes(b"a")
            self.assertEqual(len(test.unpack(test.packed(path))), 267)
            (path/"extra").write_bytes(b"a")
            with self.assertRaises(ValueError):
                test.packed(path)

    def test_wrong_network_and_truncated_body(self):
        for chain in (fixture.PINS["chain_id"], test.CHAIN):
            raw = bytes.fromhex(chain+test.RULES) + bytes(608)
            with self.assertRaises(ValueError):
                test.block(raw, 0, reward)

    def test_process_inputs(self):
        binary = "a"*64
        digest = gate.sha((test.ROOT/test.MODULE).read_bytes() +
                          (test.ROOT/test.FIXTURES/"capture.rs").read_bytes())
        name = test.PREFIX+test.TESTS["capture"]
        lines = [binary+"  bin", digest+"  src", "", "running 1 test", "test "+name+" ... ok",
                 "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out"]
        def check(messages):
            test.process(gate, "capture", "\n".join(messages).encode(), binary)
        check(lines)
        for wrong in (lines[:-1], lines+lines, lines[1:], [lines[0], lines[0]]+lines[2:],
                      lines[:-1]+[lines[-1].replace("1 passed", "0 passed")],
                      lines[:-2]+["test wrong ... ok", lines[-1]]):
            with self.assertRaises(ValueError):
                check(wrong)

    def test_host_recorder_requires_real_file_digests_and_zero_statuses(self):
        # Inert byte fixtures exercise the recorder only. Never execute them.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            programs = {}
            (root/"records").mkdir()
            for name in test.filenames():
                (root/"records"/name).write_bytes(b"x")
            digest = gate.sha(bytes.fromhex(gate.sha(b"x"))*267)
            for which, name in test.TESTS.items():
                exe = root/(which+".bin")
                exe.write_bytes(which.encode())
                programs[which] = exe
                origin = (test.ROOT/test.MODULE).read_bytes() + (test.ROOT/test.FIXTURES/(which+".rs")).read_bytes()
                rows = [gate.sha(exe.read_bytes())+"  bin", gate.sha(origin)+"  src", "running 1 test",
                        "test "+test.PREFIX+name+" ... ok", "REPLAY_RECORDS sha256="+digest,
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out"]
                (root/(which+".log")).write_bytes("\r\n".join(rows).encode())
                (root/(which+".status")).write_bytes(b"0\n")
            def run():
                return recorder.record(root, gate.TARGETS[0], dict(source_head="1"*40, source_index_tree="2"*40), programs)
            self.assertEqual(run()["records_sha256"], digest)
            (root/"replay.status").write_bytes(b"1\n")
            with self.assertRaisesRegex(ValueError, "unsuccessful"):
                run()
            (root/"replay.status").write_bytes(b"0\r\n")
            programs["capture"].write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest"):
                run()

    def test_maintenance_workflow(self):
        workflow = (test.ROOT/".github/workflows/ntime-rolling.yml").read_text().splitlines()
        self.assertEqual(workflow.count("          python3 -I -B scripts/test_v012_isolated.py"), 1)

    def test_commit_binding(self):
        raw = b"tree "+b"a"*40+b"\n\nfixture"
        with patch.object(test, "source_commit", return_value=raw):
            oid, tree = test.build_origin(gate, raw.hex(), False)
            self.assertEqual(tree, "a"*40)
            with self.assertRaises(ValueError):
                test.build_origin(gate, raw.hex(), True)
        with patch.object(test, "source_commit", return_value=b"parent "+oid.encode()+b"\n\nreview"):
            self.assertEqual(test.build_origin(gate, raw.hex(), True), (oid, tree))
            with self.assertRaises(ValueError):
                test.build_origin(gate, (raw+b"x").hex(), True)

    def test_profile_and_observation_separation(self):
        selected = maintenance.subject(fixture.base_subject())
        memory = fixture.Memory()
        memory.put("run", {"schema":test.SCHEMA})
        memory.put("h0", {})
        row = dict(products={}, h0="h0", lifecycle="run", observations={}, review=None)
        def check(scope, module):
            return gate.lifecycle(memory, row, scope, gate.TARGETS[0], fixture.POLICY,
                                  module, reward, test, set())
        with self.assertRaises(ValueError):
            check(selected, maintenance)
        with patch.object(gate, "packaged_h0", return_value=({}, "scope")):
            with self.assertRaisesRegex(ValueError, "maintenance policy"):
                check(fixture.base_subject(), None)
            with self.assertRaisesRegex(ValueError, "fields differ"):
                check(selected, maintenance)
            with patch.object(test, "verify", return_value={}):
                with self.assertRaisesRegex(ValueError, "observations"):
                    check(selected, maintenance)
            memory.put("run", {"schema":"unknown"})
            with self.assertRaisesRegex(ValueError, "maintenance policy"):
                check(selected, maintenance)


if __name__ == "__main__":
    unittest.main()
