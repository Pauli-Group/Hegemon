#!/usr/bin/env python3
"""Exercise native --dev mining and sync across two hub outages and a restart.

Run with --node target/release/hegemon-node --out /tmp/mesh-run. Use --smoke
for five processes before the full 102-process run. The public address filter
intentionally rejects loopback referrals. All edges here are configured, so
this test measures survival of an established mesh, not cold-start discovery.
No wallet, remote host, shared network, or pre-existing database is used.
Allow up to eight cores for short simultaneous block imports. Limit sampled
aggregate CPU to four cores on average over the trailing minute.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time

HOST = "127.0.0.1"
HUBS = (0, 1)
GIB = 1024**3


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024**2), b""):
            sha.update(chunk)
    return sha.hexdigest()


def topology(count):
    # Each edge has one dialer, always the later node. Closed ring + chords
    # give four neighbors per worker at scale, in addition to the two hubs.
    targets = {i: set() for i in range(count + 2)}
    for worker in range(count):
        i = worker + 2
        targets[i].update(HUBS)
        for stride in ((1, 10) if count == 100 else (1,)):
            j = 2 + (worker + stride) % count
            targets[max(i, j)].add(min(i, j))
    return targets


def reserve():
    sock = socket.socket()
    sock.bind((HOST, 0))
    return sock


class Mesh:
    def __init__(self, args):
        self.started = time.monotonic()
        self.node = args.node.resolve(strict=True)
        self.out = args.out.resolve()
        self.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.targets = topology(3 if args.smoke else 100)
        self.offline = (4,) if args.smoke else (35, 68, 101)
        self.procs = {}
        self.http = {}
        self.ids = {}
        self.reservations = {}
        self.last_sample = 0
        self.cpu_samples = []
        self.report = {
            "scope": "native --dev, preconfigured loopback links, no public discovery",
            "node_sha256": digest(self.node),
            "script_sha256": digest(Path(__file__)),
            "smoke": args.smoke,
            "hubs": HUBS,
            "restart": self.offline,
            "targets": {i: sorted(links) for i, links in self.targets.items()},
            "peak_sampled": {"rss_bytes": 0, "cpu_pct": 0, "cpu_60s_pct": 0, "disk_bytes": 0},
            "checkpoints": [],
            "stops": [],
            "passed": False,
        }

    def elapsed(self):
        return round(time.monotonic() - self.started, 3)

    def sample(self, force=False):
        now = self.elapsed()
        if not force and self.cpu_samples and now - self.last_sample < 0.75:
            return
        for i, proc in self.procs.items():
            require(proc.poll() is None, f"node {i} exited with {proc.returncode}")
        pids = [os.getpid(), *(p.pid for p in self.procs.values())]
        lines = subprocess.check_output(
            ["ps", "-p", ",".join(map(str, pids)), "-o", "pid=,rss=,%cpu="], text=True
        ).splitlines()
        require(len(lines) == len(pids), "incomplete process sample")
        rss = sum(int(line.split()[1]) * 1024 for line in lines)
        cpu = round(sum(float(line.split()[2]) for line in lines), 1)
        # Time-weight ps samples across the trailing minute, or elapsed
        # runtime during startup. Keep the partial interval at the cutoff.
        self.cpu_samples.append((self.last_sample, now, cpu))
        self.last_sample = now
        cutoff = max(now - 60, 0)
        self.cpu_samples = [row for row in self.cpu_samples if row[1] > cutoff]
        weighted = sum((end - max(start, cutoff)) * pct for start, end, pct in self.cpu_samples)
        average = round(weighted / max(now - cutoff, 0.001), 1)
        disk = 0
        for root, _, files in os.walk(self.out):
            for name in files:
                try:
                    disk += os.stat(os.path.join(root, name)).st_blocks * 512
                except FileNotFoundError:
                    # A transient sled file can disappear during the walk.
                    continue
        peak = self.report["peak_sampled"]
        for key, value in (("rss_bytes", rss), ("cpu_pct", cpu),
                           ("cpu_60s_pct", average), ("disk_bytes", disk)):
            peak[key] = max(peak[key], value)
        require(rss < 5.75 * GIB and disk < 2.75 * GIB, f"resource limit near {peak}")
        require(cpu <= 800 and average <= 400, f"process CPU limit reached {peak}")
        require(self.elapsed() < 1500, "exceeded overall test deadline")

    def rpc(self, i, method, params=None):
        conn = self.http[i]
        body = json.dumps({"id": i, "jsonrpc": "2.0", "method": method, "params": params or []})
        conn.request("POST", "/", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.loads(response.read())
        require(response.status == 200 and result.get("id") == i and "result" in result,
                f"node {i} {method} failed {result}")
        return result["result"]

    def start(self, i):
        base = self.data / str(i)
        seeds = [self.p2p[j] for j in sorted(self.targets[i])]
        env = {
            "HOME": str(self.data), "TMPDIR": str(self.data),
            "RUST_LOG": "error,hegemon_node::native::mining=warn",
            "RAYON_NUM_THREADS": "1", "TOKIO_WORKER_THREADS": "1",
            "HEGEMON_MINE": "0", "HEGEMON_MINE_THREADS": "1",
            "HEGEMON_MAX_PEERS": str(len(self.targets) if i in HUBS else 8),
            "HEGEMON_SEEDS": ",".join(seeds),
        }
        cmd = [self.node, "--dev", "--base-path", base, "--name", f"mesh-{i}",
               "--listen-addr", self.p2p[i], "--rpc-port", str(self.rpc_ports[i]),
               "--rpc-methods", "unsafe"]
        for sock in self.reservations.pop(i, []):
            sock.close()
        with (self.out / f"node-{i}.log").open("ab") as log:
            self.procs[i] = subprocess.Popen(cmd, cwd=self.data, env=env, stdin=subprocess.DEVNULL,
                                             stdout=log, stderr=subprocess.STDOUT)
        self.http[i] = http.client.HTTPConnection(HOST, self.rpc_ports[i], timeout=5)
        deadline = time.monotonic() + 45
        while True:
            self.sample()
            try:
                config = self.rpc(i, "hegemon_nodeConfig")
                break
            except (ConnectionRefusedError, ConnectionResetError, http.client.RemoteDisconnected):
                self.http[i].close()
                require(self.procs[i].poll() is None and time.monotonic() < deadline,
                        f"node {i} did not start")
                time.sleep(0.1)
        require(config["networkProfile"] == "legacy" and config["chainType"] == "dev"
                and config["basePath"] == str(base) and config["p2pListenAddr"] == self.p2p[i]
                and config["rpcListenAddr"] == f"{HOST}:{self.rpc_ports[i]}"
                and not config["rpcExternal"] and config["bootstrapNodes"] == seeds,
                f"unexpected node {i} configuration")
        identity = self.rpc(i, "hegemon_peerGraph")["local_peer_id"]
        require(identity and self.ids.setdefault(i, identity) == identity
                and len(set(self.ids.values())) == len(self.ids), f"unexpected identity for node {i}")
        if len(self.procs) % 10 == 0:
            print(f"{self.elapsed()}s {len(self.procs)} live nodes {self.report['peak_sampled']}",
                  flush=True)

    def stop(self, nodes):
        for i in nodes:
            if i in self.http:
                self.http[i].close()
            self.procs[i].terminate()
        deadline = time.monotonic() + 12
        codes = {}
        for i in nodes:
            proc = self.procs[i]
            try:
                codes[i] = proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                codes[i] = proc.wait(timeout=5)
            del self.procs[i]
        self.report["stops"].append({"elapsed_s": self.elapsed(), "exit_codes": codes})
        require(all(code == 0 for code in codes.values()), f"unclean node exit {codes}")

    def graph(self, stage):
        # Match both endpoints of every edge using authenticated peer IDs.
        expected = {i: set() for i in self.procs}
        for i in expected:
            for j in self.targets[i] & self.procs.keys():
                expected[i].add(self.ids[j])
                expected[j].add(self.ids[i])
        deadline = time.monotonic() + 90
        while True:
            self.sample()
            missing = []
            for i in expected:
                graph = self.rpc(i, "hegemon_peerGraph")
                require(graph["local_peer_id"] == self.ids[i], f"node {i} identity changed")
                actual = set()
                for row in graph["peers"]:
                    require(row["addr"].startswith(HOST + ":") and row["connected"]
                            and row["peer_id"] in self.ids.values(), f"foreign peer on node {i}")
                    actual.add(row["peer_id"])
                if actual != expected[i]:
                    missing.append(i)
            if not missing:
                break
            require(time.monotonic() < deadline, f"{stage} edge mismatch at {missing}")
            time.sleep(0.5)
        return sum(map(len, expected.values())) // 2

    def checkpoint(self, stage, tip):
        start = self.elapsed()
        deadline = time.monotonic() + 150
        while True:
            self.sample()
            pending = {}
            for i in self.procs:
                latest = self.rpc(i, "hegemon_latestBlock")
                if latest != tip:
                    pending[i] = [latest["height"], latest["hash"]]
            if not pending:
                break
            require(time.monotonic() < deadline, f"{stage} divergent tips {pending}")
            time.sleep(0.5)
        row = {"stage": stage, "tip": tip, "nodes": len(self.procs),
               "sync_wait_s": round(self.elapsed() - start, 3),
               "bilateral_edges": self.graph(stage), "elapsed_s": self.elapsed()}
        self.report["checkpoints"].append(row)
        self.sample(force=True)
        print(f"{self.elapsed()}s {stage} {row['nodes']} nodes {row['bilateral_edges']} links "
              f"height {tip['height']} {tip['hash']}", flush=True)

    def mine(self, stage, i, count):
        before = self.rpc(i, "hegemon_miningStatus")
        require(not before["is_mining"], f"unexpected active miner {i}")
        start = self.elapsed()
        status = self.rpc(i, "hegemon_startMining", {"threads": 1})["status"]
        while status["blocks_found"] < before["blocks_found"] + count:
            self.sample()
            require(self.elapsed() - start < 240, f"node {i} failed to mine {status}")
            time.sleep(0.1)
            status = self.rpc(i, "hegemon_miningStatus")
        stopped = self.rpc(i, "hegemon_stopMining")["status"]
        require(not stopped["is_mining"] and status["threads"] == 1
                and status["hashes_total"] > before["hashes_total"]
                and status["mining_sync_gate_open"] and not status["syncing"],
                f"invalid mining telemetry for node {i} {status}")
        tip = self.rpc(i, "hegemon_latestBlock")
        require(tip["height"] >= before["block_height"] + count, "mined height did not advance")
        self.report.setdefault("miners", []).append({
            "stage": stage, "id": i, "start_height": before["block_height"],
            "elapsed_s": round(self.elapsed() - start, 3), "status": status,
        })
        self.checkpoint(stage, tip)
        return tip

    def verify_history(self, tip):
        # Check the entire canonical index after recovery, including blocks
        # mined while the returning nodes were absent.
        heights = range(tip["height"] + 1)
        hashes = [self.rpc(2, "chain_getBlockHash", [h]) for h in heights]
        require(all(hashes) and hashes[-1] == tip["hash"], "incomplete history")
        for row in self.report["checkpoints"]:
            block = row["tip"]
            require(hashes[block["height"]] == block["hash"], "checkpoint chain changed")
        deadline = time.monotonic() + 30
        for i in self.procs:
            self.sample()
            require([self.rpc(i, "chain_getBlockHash", [h]) for h in heights] == hashes,
                    f"node {i} canonical index mismatch")
            while True:
                status = self.rpc(i, "hegemon_miningStatus")
                require(not status["is_mining"] and status["block_height"] == tip["height"],
                        f"node {i} tip changed {status}")
                if status["mining_sync_gate_open"] and not status["syncing"]:
                    break
                self.sample()
                require(time.monotonic() < deadline, f"node {i} unsynchronized {status}")
                time.sleep(0.25)
            require(self.rpc(i, "author_pendingExtrinsics") == [], f"node {i} pending data")
        self.report["canonical_hashes"] = hashes
        self.report["verified_histories"] = len(self.procs)
        self.report["open_mining_gates"] = len(self.procs)
        self.report["pending_extrinsics"] = 0

    def exercise(self):
        self.reservations = {i: (reserve(), reserve()) for i in self.targets}
        self.p2p = {i: f"{HOST}:{p.getsockname()[1]}" for i, (p, _) in self.reservations.items()}
        self.rpc_ports = {i: r.getsockname()[1] for i, (_, r) in self.reservations.items()}
        for i in self.targets:
            self.start(i)
        genesis = self.rpc(0, "hegemon_latestBlock")
        require(genesis["height"] == 0, "nonempty initial store")
        self.checkpoint("genesis", genesis)
        self.mine("hubs_online", 0, 1)
        self.stop(HUBS)
        self.graph("hubs_offline")
        self.mine("hubs_offline", 2, 1)
        self.stop(self.offline)
        self.graph("workers_offline")
        target = self.mine("workers_offline", 3, 2)
        for i in self.offline:
            self.start(i)
        self.checkpoint("recovered", target)
        self.verify_history(self.mine("recovered_miner", self.offline[0], 1))
        require(digest(self.node) == self.report["node_sha256"], "node binary changed during run")

    def run(self):
        try:
            require(shutil.disk_usage(self.out).free >= 3 * GIB, "less than 3 GiB free")
            with tempfile.TemporaryDirectory(dir=self.out) as data:
                self.data = Path(data)
                try:
                    self.exercise()
                finally:
                    for pair in self.reservations.values():
                        for sock in pair:
                            sock.close()
                    self.stop(list(self.procs))
            self.report["passed"] = True
        except BaseException as error:
            self.report["error"] = repr(error)
            raise
        finally:
            self.report.update(elapsed_s=self.elapsed(), peer_ids=self.ids,
                               children_left=len(self.procs),
                               stores_removed=not hasattr(self, "data") or not self.data.exists())
            receipt = self.out / "report.json"
            receipt.write_text(json.dumps(self.report, indent=2) + "\n")
            print(f"Report {receipt} {self.report['peak_sampled']}", flush=True)


def interrupted(signum, frame):
    raise InterruptedError(f"received signal {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--smoke", action="store_true", help="three workers plus two hubs")
    signal.signal(signal.SIGTERM, interrupted)
    Mesh(parser.parse_args()).run()
