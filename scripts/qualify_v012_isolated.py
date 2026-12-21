#!/usr/bin/env python3
"""Assemble and check the four payment components. Never issues an approval."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_v012_release as release
import v012_authorization as gate
import v012_isolated as isolated
import v012_maintenance as maintenance
import v012_reward as reward
import v012_blake3

LABELS = dict(zip(gate.TARGETS, ("macos-arm64", "macos-x86_64", "windows-x86_64", "linux-x86_64"), strict=True))


def read(path, cap=2**20):
    gate.require(path.is_file() and path.resolve() == path and 0 < path.stat().st_size <= cap,
                 "expected bounded regular file " + str(path))
    return path.read_bytes()


def descriptor(folder, name, data):
    with (folder/name).open("xb") as f:
        f.write(data)
    return dict(path=gate.RECORDS+name, bytes=len(data), sha256=gate.sha(data))


def prepare(folder, out, label, scope, target, hashes):
    gate.require(folder.is_dir() and folder.resolve() == folder, "expected native payment directory")
    raw = read(folder/"isolated.json")
    host = gate.parse(raw)
    run = dict(schema=isolated.SCHEMA, profile=isolated.PROFILE, scope_sha256=scope,
               platform=target, artifact_sha256=hashes, source_commit=isolated.source_commit("HEAD").hex(),
               host=descriptor(out, label+"-host.json", raw),
               records=descriptor(out, label+"-history.bin", isolated.packed(folder/"records")))
    for key in isolated.TESTS:
        log = descriptor(out, label+"-"+key+".log", read(folder/(key+".log")))
        run[key] = dict(binary_sha256=host[key+"_sha256"], log=log, exit=host[key+"_exit"])
    return descriptor(out, label+"-lifecycle.json", gate.encode(run))


def qualify(root, scopes, out, producer):
    info = release.source()
    policy = release.load_module("check_private_spend_launch_authorization")
    subject, decisions = gate.material(release.ROOT, info, policy, maintenance)
    gate.require(not decisions and producer.strip(), "require pre-decision source and named producer")
    subject["producer"] = producer
    reward.BLAKE3 = v012_blake3.digest
    destination = out/gate.RECORDS
    out.mkdir(mode=0o700)
    destination.mkdir(parents=True, mode=0o700)
    descriptors, bindings = {}, {}
    for target, label in LABELS.items():
        products = gate.parse(read(scopes/(label+"-products.json")))
        h0 = gate.parse(read(scopes/("maintenance-"+label+"-h0.json")))
        hashes, scope = gate.packaged_h0(subject, target, products, h0)
        descriptors[target] = prepare(root/label, destination, label, scope, target, hashes)
        bindings[target] = (hashes, scope)
    records = {gate.RECORDS+p.name for p in destination.iterdir()}
    evidence = gate.Evidence(out, records)
    results, seen = {}, set()
    for target, pin in descriptors.items():
        hashes, scope = bindings[target]
        results[target] = isolated.verify(gate, policy, reward, subject, scope, target, hashes, evidence,
                                          evidence.read(pin), seen, decision=False)
    gate.require(not evidence.unused and info == release.source(), "unconsumed evidence or changed source")
    return dict(source_head=info["source_head"], source_index_tree=info["source_index_tree"],
                payment_components=results, descriptors=descriptors, production_authorized=False,
                launch_authorized=False, publishable=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "scopes", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--producer", required=True)
    args = parser.parse_args()
    try:
        report = qualify(args.input.resolve(strict=True), args.scopes.resolve(strict=True),
                         args.output.resolve(), args.producer)
        sys.stdout.buffer.write(gate.encode(report) + b"\n")
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError) as exc:
        sys.exit("Payment evidence rejected. " + str(exc))
