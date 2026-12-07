#!/usr/bin/env python3
"""Verify two isolated ASERT nodes and both wallet transports with the release binaries."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "target/release/hegemon-node"
WALLET = ROOT / "target/release/hegemon-nipopow"
MANIFEST = ROOT / "config/devnet/flyclient-asert.json"


def available_ports(count):
    with ExitStack() as stack:
        result = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            result.append(sock.getsockname()[1])
        return result


def launch(stack, directory, peer_port, rpc_port, seed=None):
    log = stack.enter_context((directory.parent / (directory.name + ".log")).open("w"))
    args = [NODE, "--dev", "--base-path", directory, "--network", "development",
            "--network-manifest", MANIFEST, "--rpc-port", str(rpc_port),
            "--listen-addr", f"127.0.0.1:{peer_port}", "--rpc-methods", "safe"]
    env = dict(os.environ, HEGEMON_SEEDS=seed or "", HEGEMON_MINE="0" if seed else "1",
               HEGEMON_MINE_THREADS="1", HEGEMON_BOOTSTRAP_AUTHORING="1" if not seed else "0")
    process = subprocess.Popen(args, env=env, stdout=log, stderr=log)

    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    stack.callback(stop)
    return process, log.name


def rpc(port, method, *params):
    payload = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    req = Request(f"http://127.0.0.1:{port}", payload, {"Content-Type": "application/json"})
    with urlopen(req, timeout=4) as reply:
        result = json.load(reply)
    if "error" in result:
        raise RuntimeError(result["error"])
    return result["result"]


def wait_for_hash(port, height, processes, timeout=70):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for process, path in processes:
            if process.poll() is not None:
                raise RuntimeError(f"node exited: {Path(path).read_text()[-2400:]}")
        try:
            value = rpc(port, "chain_getBlockHash", height)
            if value:
                return value
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"height {height} unavailable: " + "\n".join(
        Path(path).read_text()[-1900:] for _, path in processes))


def run():
    peer1, rpc1, peer2, rpc2 = available_ports(4)
    with tempfile.TemporaryDirectory(prefix="flyclient-rehearsal-") as tmp, ExitStack() as stack:
        directory = Path(tmp)
        miner = launch(stack, directory / "miner", peer1, rpc1)
        wait_for_hash(rpc1, 0, [miner])
        follower = launch(stack, directory / "follower", peer2, rpc2, f"127.0.0.1:{peer1}")
        nodes = [miner, follower]
        height, buried = 16, 3
        tip = wait_for_hash(rpc2, height, nodes)
        subject = wait_for_hash(rpc2, buried, nodes)
        if tip != rpc(rpc1, "chain_getBlockHash", height):
            raise RuntimeError("the independently validating nodes disagree on the tip")
        proofs = []
        for name, source in [("rpc", ["--rpc", f"http://127.0.0.1:{rpc1}"]),
                             ("peer", ["--peer", f"127.0.0.1:{peer1}"])]:
            path = directory / (name + ".proof")
            subprocess.run([WALLET, "fetch", *source, "--subject-height", str(buried),
                            "--tip", tip, path], check=True, timeout=30)
            verify = [WALLET, "verify", "--subject-height", str(buried), "--subject", subject,
                      "--depth", str(height-buried), "--trusted-tip"]
            subprocess.run([*verify, tip, path], check=True, timeout=15)
            wrong = subprocess.run([*verify, subject, path], capture_output=True, timeout=15)
            if wrong.returncode == 0:
                raise RuntimeError("offline verifier accepted an unrelated trusted tip")
            proofs.append(path.read_bytes())
        if proofs[0] != proofs[1]:
            raise RuntimeError("RPC and peer transports returned different proofs")
        print(f"Two validating nodes agreed at height {height}. Both transports returned "
              f"{len(proofs[0])} identical bytes for height {buried}.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
