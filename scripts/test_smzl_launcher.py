#!/usr/bin/env python3
"""Check the native release selector. Only --smoke starts a disposable node."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


CONFIG = Path(__file__).resolve().parents[1] / "config/mainnet/0.12"
MANIFEST = CONFIG / "smzl.json"
PINS = CONFIG / "smzl.pins.json"
LOOPBACK = "127.0.0.1"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def call_rpc(port, method, params=()):
    # No proxy, redirects, inherited authentication or external destination.
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=3)
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))
    try:
        conn.request("POST", "/", body, {"Content-Type": "application/json"})
        reply = conn.getresponse()
        require(reply.status == 200, method + " HTTP failure")
        msg = json.loads(reply.read(65536))
        require(msg.get("id") == 1 and "error" not in msg and "result" in msg,
                method + " RPC failure")
        return msg["result"]
    finally:
        conn.close()


def isolated_ports():
    with socket.socket() as rpc, socket.socket() as peer:
        rpc.bind((LOOPBACK, 0))
        peer.bind((LOOPBACK, 0))
        return rpc.getsockname()[1], peer.getsockname()[1]


def check_stopped(port):
    # A closed server may still have accepted connections in TIME_WAIT.
    with socket.socket() as probe:
        if os.name != "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((LOOPBACK, port))


def check_h0(port, pins, manifest):
    cfg = call_rpc(port, "hegemon_nodeConfig")
    chain, genesis = "0x" + pins["chain_id"], "0x" + pins["genesis_hash"]
    require(cfg["networkProfile"] == "mainnet" and cfg["chainId"] == chain,
            "wrong selected network")
    require(cfg["networkManifest"] == manifest
            and cfg["networkManifestDigest"] == "0x" + pins["manifest_digest"],
            "wrong selected manifest")
    require(cfg["redacted"] is True and cfg["rpcMethods"] == "safe", "unsafe RPC mode")
    methods = call_rpc(port, "rpc_methods")["methods"]
    forbidden = {"hegemon_startMining", "hegemon_stopMining", "hegemon_poolWork",
                 "hegemon_submitAction", "hegemon_submitPoolShare",
                 "hegemon_submitCompactSolution", "da_submitProofs", "da_submitCiphertexts"}
    require(not forbidden.intersection(methods), "write or mining RPC advertised")
    require(call_rpc(port, "chain_getBlockHash", [0]) == genesis, "wrong H0 hash")
    header = call_rpc(port, "chain_getHeader", [genesis])
    require(header["chainId"] == chain and int(header["number"], 16) == 0
            and header["powBits"] == manifest["pow_bits"], "wrong H0 header")
    health = call_rpc(port, "system_health")
    require(health["peers"] == 0 and health["shouldHavePeers"] is False
            and health["isSyncing"] is False, "unexpected peers or sync")
    mining = call_rpc(port, "hegemon_miningStatus")
    require(mining["is_mining"] is False and mining["threads"] == 0
            and mining["blocks_found"] == mining["hashes_total"] == 0,
            "mining was not idle")
    status = call_rpc(port, "hegemon_consensusStatus")
    require(status["height"] == status["peers"] == 0 and status["best_hash"] == genesis,
            "unexpected tip")
    return dict(chain_id=chain, genesis_hash=genesis, pow_bits=header["powBits"],
                manifest_digest=cfg["networkManifestDigest"], height=status["height"],
                peers=health["peers"], mining=mining["is_mining"], rpc=cfg["rpcMethods"])


def smoke(command, env, home, data, pins, manifest):
    base = data / ("smzl-v012-" + pins["chain_id"])
    require(not any(data.iterdir()), "smoke needs fresh storage")
    rpc, peer = isolated_ports()
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with (home / "node.log").open("xb") as log:
        proc = subprocess.Popen(command + ["--data-root", str(data), "--rpc-port", str(rpc),
                                           "--port", str(peer)], cwd=home, env=env,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                creationflags=flags)
        try:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                require(proc.poll() is None, "node exited before readiness")
                if (base / "native-chain.sled").is_dir():
                    try:
                        call_rpc(rpc, "system_health")
                        break
                    except ConnectionRefusedError:
                        pass
                time.sleep(0.1)
            else:
                raise TimeoutError("no isolated H0 store and RPC within 45 seconds")
            receipt = check_h0(rpc, pins, manifest)
            require(not list(home.rglob("pq-identity.seed")), "persistent identity created")
            require(proc.poll() is None, "node exited during readback")
        finally:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
                    proc.wait(timeout=30)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
    require(proc.returncode == 0, "unclean shutdown")
    for port in (rpc, peer):
        check_stopped(port)
    require(list(data.iterdir()) == [base] and not base.is_symlink(), "wrong data namespace")
    require(not list(home.rglob("pq-identity.seed")), "persistent identity after shutdown")
    return dict(receipt, pid=proc.pid, rpc_port=rpc, peer_port=peer, stopped=True,
                persistent_identity=False, data_namespace=base.name)


def exercise(node, home, report, with_smoke):
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home),
           "USERPROFILE": str(home), "TMPDIR": str(home), "TMP": str(home), "TEMP": str(home)}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        env["LOCALAPPDATA"] = env["APPDATA"] = str(home)
    pins = json.loads(PINS.read_bytes())
    raw = MANIFEST.read_bytes()
    manifest = json.loads(raw)
    require(pins["mode"] == "release" and pins["version"] == "0.12.0" and pins["proof"] == "SMZL"
            and pins["manifest_sha256"] == sha256(raw)
            and pins["funding_sha256"] == sha256(manifest["funding_address"].encode())
            and pins["genesis_message_sha256"] == manifest["genesis_message_sha256"]
            and manifest["pow_bits"] == 0x1903130f, "wrong SMZL release inputs")
    report.update(node_sha256=sha256(node.read_bytes()), pins_sha256=sha256(PINS.read_bytes()),
                  manifest_sha256=sha256(raw))
    prefix = [str(node), "launch-smzl"]
    mode = ["--mode", "release"]
    pin_args = ["--pins", str(PINS)]
    net_args = ["--network-manifest", str(MANIFEST)]
    selection = mode + pin_args + net_args

    def run(name, args, *, positive=False, overrides=None, before=(), reason=None):
        report["current"] = name
        command = [str(node), *before, "launch-smzl", *args]
        result = subprocess.run(command, cwd=home, env=dict(env, **(overrides or {})),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        check = dict(name=name, exit=result.returncode)
        report["checks"].append(check)
        if result.stderr:
            diagnostic = result.stderr.decode("utf-8", "replace").strip().replace(str(home), "<tmp>")
            for value in (overrides or {}).values():
                diagnostic = diagnostic.replace(value, "<redacted>")
            check["diagnostic"] = " ".join(diagnostic.split())[:300]
        if positive:
            require(result.returncode == 0, "valid selection rejected")
            msg = json.loads(result.stdout)
            require(msg["schema"] == "hegemon.smzl-selection.v1" and msg["pins"] == pins
                    and msg["isolated"] is True and msg["production_authorized"] is False,
                    "selection receipt mismatch")
            report["selection"] = msg
        else:
            require(result.returncode in (1, 2) and result.stderr.strip(),
                    "expected explicit rejection before startup")
            if reason:
                require(reason in check["diagnostic"], "unexpected rejection reason")

    run("pinned-selection", selection + ["--check"], positive=True)
    run("provisional-disabled", ["--mode", "provisional"] + pin_args + net_args + ["--check"],
        reason="CPU rehearsal identity is not enabled")
    run("global-network-before-command", selection + ["--check"], before=["--network", "mainnet"])
    run("global-rpc-before-command", selection + ["--check"], before=["--rpc-methods", "safe"])
    for name, args in [
        ("missing-mode", pin_args + net_args),
        ("missing-pins", mode + net_args),
        ("missing-manifest", mode + pin_args),
        ("absent-pins", mode + ["--pins", str(home / "absent")] + net_args),
        ("absent-manifest", mode + pin_args + ["--network-manifest", str(home / "absent")]),
        ("mixed-network", selection + ["--network", "mainnet"]),
        ("mixed-rpc", selection + ["--rpc-methods", "unsafe"]),
        ("mixed-data", selection + ["--base-path", str(home / "unused")]),
        ("mixed-listener", selection + ["--listen-addr", "127.0.0.1:0"]),
    ]:
        run(name, args + ["--check"])
    altered = home / "pins.json"
    other = home / "manifest.json"
    args = mode + ["--pins", str(altered)] + net_args + ["--check"]
    for key, value in pins.items():
        wrong = ("1" if value.startswith("0") else "0") + value[1:]
        wrong = {"mode": "provisional", "network": "pre-mainnet", "proof": "SWK5"}.get(key, wrong)
        altered.write_text(json.dumps(dict(pins, **{key: wrong})), encoding="utf-8")
        run("wrong-" + key, args)
        altered.write_text(json.dumps({k: v for k, v in pins.items() if k != key}),
                           encoding="utf-8")
        run("missing-field-" + key, args)
    altered.write_text('{"mode":"release",' + json.dumps(pins)[1:], encoding="utf-8")
    run("duplicate-pin", args)
    altered.write_text(json.dumps(dict(pins, extra=True)), encoding="utf-8")
    run("unknown-pin", args)
    changed = dict(manifest, genesis_message_sha256="0" * 64)
    for name, content in [
        ("changed-marker", json.dumps(changed).encode()),
        ("duplicate-manifest", b'{"profile":"mainnet",' + raw.lstrip()[1:]),
        ("different-bytes", raw + b"\n"),
    ]:
        other.write_bytes(content)
        net = ["--network-manifest", str(other), "--check"]
        run(name, mode + pin_args + net)
        altered.write_text(json.dumps(dict(pins, manifest_sha256=sha256(content))),
                           encoding="utf-8")
        run(name + "-paired-sha", mode + ["--pins", str(altered)] + net)
    require(not list(home.rglob("native-chain.sled")) and not list(home.rglob("pq-identity.seed")),
            "offline check created node storage")
    if not with_smoke:
        return

    data = home / "fresh data"
    data.mkdir()
    rpc, peer = isolated_ports()
    ports = ["--rpc-port", str(rpc), "--port", str(peer)]
    root = ["--data-root", str(data)]
    run("missing-data-root", selection + ports)
    run("missing-ports", selection + root)
    run("check-with-startup", selection + ["--check"] + root + ports)
    for name, a, b in [("same-ports", rpc, rpc), ("zero-rpc", 0, peer), ("zero-p2p", rpc, 0)]:
        run(name, selection + root + ["--rpc-port", str(a), "--port", str(b)],
            reason="distinct nonzero")
    altered.write_text(json.dumps(dict(pins, chain_id="0" * 64)), encoding="utf-8")
    run("wrong-startup-pin", mode + ["--pins", str(altered)] + net_args + root + ports,
        reason="chain_id mismatch")
    require(not any(data.iterdir()), "invalid startup created a store")
    for key, value in [("HEGEMON_SEEDS", "127.0.0.1:0"), ("HEGEMON_MINE", "1"),
                       ("HEGEMON_BOOTSTRAP_AUTHORING", "1")]:
        run("inherited-" + key, selection + root + ports, overrides={key: value},
            reason=key + " conflicts")
        require(not any(data.iterdir()), "rejected startup modified the data root")
    legacy = home / "synthetic legacy"
    store = legacy / "native-chain.sled"
    store.mkdir(parents=True)
    sentinel = store / "sentinel"
    sentinel.write_bytes(b"preserve")
    run("foreign-storage", selection + ["--data-root", str(legacy)] + ports,
        reason="refusing existing state")
    require(list(legacy.iterdir()) == [store] and list(store.iterdir()) == [sentinel]
            and sentinel.read_bytes() == b"preserve", "foreign storage modified")
    report["current"] = "isolated-h0"
    report["smoke"] = smoke(prefix + selection, env, home, data, pins, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true", help="run isolated loopback H0 checks")
    args = parser.parse_args()
    report = dict(schema="hegemon.smzl-launcher-test.v1", checks=[], smoke=None,
                  production_authorized=False, current="inputs")
    try:
        require(args.node.is_absolute() and args.node.is_file() and not args.node.is_symlink(),
                "--node must be an absolute regular executable path")
        with tempfile.TemporaryDirectory(prefix="smzl-check-") as temp:
            exercise(args.node, Path(temp).resolve(), report, args.smoke)
        report.pop("current")
        report["status"] = "PASS"
    except Exception as exc:
        report.update(status="FAIL", error=type(exc).__name__, detail=str(exc)[:500])
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
