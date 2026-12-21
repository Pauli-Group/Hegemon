#!/usr/bin/env python3
"""Record a completed pair of local tests. No binaries are executed here."""
import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_v012_release as release
import qualify_v012_isolated as intake
import v012_authorization as gate
import v012_isolated as payments


def record(directory, target, source, programs):
    gate.require(target in gate.TARGETS, "unknown target")
    frames = payments.unpack(payments.packed(directory / "records"))
    digest = gate.sha(b"".join(hashlib.sha256(x).digest() for x in frames.values()))
    result = dict(schema="hegemon.smzl.isolated-run.v1", platform=target,
                  source_head=source["source_head"], source_index_tree=source["source_index_tree"],
                  records_sha256=digest)
    for which in payments.TESTS:
        status = intake.read(directory / (which + ".status"), 8)
        gate.require(status in (b"0", b"0\n", b"0\r\n"), "unsuccessful " + which)
        binary = release.digest(programs[which])
        raw = intake.read(directory / (which + ".log"))
        lines = payments.process(gate, which, raw, binary)
        if which == "replay":
            gate.require(lines.count("REPLAY_RECORDS sha256=" + digest) == 1, "wrong replay inputs")
        result[which+"_sha256"] = binary
        result[which+"_exit"] = 0
        result[which+"_log_sha256"] = gate.sha(raw)
    gate.require(result["capture_sha256"] != result["replay_sha256"], "same binary supplied twice")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--target", choices=gate.TARGETS, required=True)
    for which in payments.TESTS:
        parser.add_argument("--"+which+"-binary", type=Path, required=True)
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    result = record(root, args.target, release.source(),
                    dict(capture=args.capture_binary, replay=args.replay_binary))
    with (root/"isolated.json").open("xb") as output:
        output.write(gate.encode(result)+b"\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError) as exc:
        sys.exit("Cannot record isolated payment tests. " + str(exc))
