#!/usr/bin/env python3
"""Multi-node devnet under emulated WAN links (block, transaction and sync timing).

Starts N `mozagad` devnet nodes on loopback, each dialing only its fixed peers
(`--max-outbound 0`) through `linkemu.py`, two of them mining. For every
profile it resets all connections, records empty-block propagation, sends a
burst of shielded transfers, and syncs a fresh node from scratch. Everything
is logged under the output directory; `analyze.py` turns it into tables.

Usage: scripts/wan-testbed/testbed.py --bin target/release --out /tmp/wan
"""

import argparse
import collections
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

PROFILES = [
    {"name": "lan", "delay_ms": [0, 0], "jitter_ms": 0, "rate_mbit": 0, "loss": 0.0},
    {"name": "regional", "delay_ms": [10, 40], "jitter_ms": 3, "rate_mbit": 100, "loss": 0.0},
    {"name": "global", "delay_ms": [40, 150], "jitter_ms": 10, "rate_mbit": 50, "loss": 0.005},
    {"name": "constrained", "delay_ms": [150, 150], "jitter_ms": 20, "rate_mbit": 10, "loss": 0.01},
]


def topology(n, chords, seed):
    """Ring plus random chords: every node dials its successor, some dial one more."""
    rng = random.Random(seed)
    edges = {(i, (i + 1) % n) for i in range(n)}
    nodes = list(range(n))
    rng.shuffle(nodes)
    for i in nodes[:chords]:
        while True:
            j = rng.randrange(n)
            if j != i and (i, j) not in edges and (j, i) not in edges:
                edges.add((i, j))
                break
    return sorted(edges)


def hops(n, edges, src):
    adj = collections.defaultdict(set)
    for a, b in edges:
        adj[a].add(b)
        adj[b].add(a)
    dist = {src: 0}
    q = collections.deque([src])
    while q:
        u = q.popleft()
        for v in adj[u]:
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    return dist


class Bed:
    def __init__(self, a):
        self.a = a
        self.bin = os.path.abspath(a.bin)
        self.out = os.path.abspath(a.out)
        os.makedirs(self.out, exist_ok=True)
        self.procs = {}
        self.log = open(os.path.join(self.out, "testbed.log"), "a", buffering=1)
        self.marks = open(os.path.join(self.out, "marks.csv"), "a", buffering=1)
        self.n = a.nodes
        self.p2p = lambda i: 42000 + i
        self.rpc = lambda i: 43000 + i
        self.edges = topology(self.n, a.chords, a.seed)
        self.sync_id = self.n
        sync_edges = [(self.sync_id, 0), (self.sync_id, self.n // 2)]
        self.links = []
        for k, (i, j) in enumerate(self.edges + sync_edges):
            self.links.append({"name": f"{i}>{j}", "src": i, "dst": j,
                               "listen": 44000 + k, "target": self.p2p(j)})
        self.key = None
        self.heights = []
        self.stop_poll = threading.Event()

    def say(self, *msg):
        line = f"{time.time():.3f} " + " ".join(str(m) for m in msg)
        print(line, flush=True)
        self.log.write(line + "\n")

    def mark(self, *fields):
        self.marks.write(",".join([f"{time.time():.6f}"] + [str(f) for f in fields]) + "\n")

    def run(self, *cmd, env=None, check=True):
        e = dict(os.environ, MOZAGA_WALLET_PASSWORD="wan-testbed-password")
        if env:
            e.update(env)
        r = subprocess.run(cmd, capture_output=True, text=True, env=e)
        if check and r.returncode != 0:
            raise RuntimeError(f"{cmd[0]} failed: {r.stderr.strip()[-500:]}")
        return r

    def call(self, i, method, params=None):
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.rpc(i)}/", data=body, headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.key}"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)["result"]

    def setup(self):
        kg = os.path.join(self.bin, "mozaga-keygen")
        for who in ("miner", "payee"):
            d = os.path.join(self.out, who)
            if not os.path.exists(d):
                self.run(kg, "wallet", "--out-dir", d)
        keyfile = os.path.join(self.out, "rpc.key")
        if not os.path.exists(keyfile):
            self.run(kg, "api-key", "--out", keyfile)
        self.key = open(keyfile).read().strip()
        cfg = {"links": self.links, "profile_file": os.path.join(self.out, "profile.json"),
               "log_dir": self.out, "seed": self.a.seed}
        with open(os.path.join(self.out, "links.json"), "w") as f:
            json.dump(cfg, f, indent=1)
        with open(os.path.join(self.out, "topology.json"), "w") as f:
            json.dump({"nodes": self.n, "edges": self.edges, "miners": self.miners(),
                       "hops": {m: hops(self.n, self.edges, m) for m in self.miners()}}, f, indent=1)
        self.set_profile(PROFILES[0], epoch=1, reset=False)
        self.procs["emu"] = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "linkemu.py"), os.path.join(self.out, "links.json")],
            stdout=open(os.path.join(self.out, "emu.out"), "a"), stderr=subprocess.STDOUT)
        time.sleep(1)

    def miners(self):
        return [0, self.n // 2]

    def set_profile(self, p, epoch, reset=True):
        tmp = os.path.join(self.out, "profile.json.tmp")
        with open(tmp, "w") as f:
            json.dump(dict(p, epoch=epoch, reset=reset), f)
        os.replace(tmp, os.path.join(self.out, "profile.json"))

    def start_node(self, i, peers, mine=False):
        d = os.path.join(self.out, f"node{i}")
        cmd = [os.path.join(self.bin, "mozagad"), "--network", "devnet", "--data-dir", d,
               "--listen", f"127.0.0.1:{self.p2p(i)}", "--max-outbound", "0",
               "--rpc-bind", f"127.0.0.1:{self.rpc(i)}",
               "--rpc-api-key-file", os.path.join(self.out, "rpc.key"),
               "--log", "warn,mozaga_node=info,mozaga_p2p=info,mozaga_p2p::network::peer=debug"]
        for l in self.links:
            if l["src"] == i and l["dst"] in peers:
                cmd += ["--peer", f"127.0.0.1:{l['listen']}"]
        if mine:
            cmd += ["--mine", "--mine-card-file", os.path.join(self.out, "miner", "key-card.bin"),
                    "--mine-threads", "1", "--mine-min-peers", "1"]
        self.procs[i] = subprocess.Popen(cmd, stdout=open(os.path.join(self.out, f"node{i}.log"), "a"),
                                         stderr=subprocess.STDOUT, env=dict(os.environ, NO_COLOR="1"))
        self.mark("start_node", i)

    def stop_node(self, i):
        p = self.procs.pop(i, None)
        if p:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()

    def poller(self):
        with open(os.path.join(self.out, "poll.csv"), "a", buffering=1) as f:
            while not self.stop_poll.is_set():
                for i in list(range(self.n)) + [self.sync_id]:
                    if i not in self.procs:
                        continue
                    try:
                        c = self.call(i, "chain_info")
                        f.write(f"{time.time():.3f},{i},{c['height']},{c['tip'][:16]},"
                                f"{c['mempool_txs']},{c['peers']}\n")
                    except Exception:
                        pass
                time.sleep(0.25)

    def height(self, i):
        return self.call(i, "chain_info")["height"]

    def wait(self, what, limit, fn):
        t = time.time()
        while time.time() - t < limit:
            try:
                if fn():
                    return True
            except Exception:
                pass
            time.sleep(1)
        self.say("timed out:", what)
        return False

    def wallet(self, who, *args, node=0, check=True):
        return self.run(os.path.join(self.bin, "mozaga-wallet"), "--dir", os.path.join(self.out, f"w-{who}"),
                        "--node", f"127.0.0.1:{self.rpc(node)}",
                        "--node-api-key-file", os.path.join(self.out, "rpc.key"),
                        "--min-confirmations", "1", "--sweep-threshold", "0", *args, check=check)

    def settled(self):
        """Devnet starts at difficulty 4; wait until difficulty has caught up with the
        miners, i.e. the last few blocks took `settle_secs` each on average."""
        h = self.height(0)
        self.heights.append((time.time(), h))
        window = 4 * self.a.settle_secs
        while self.heights and self.heights[0][0] < time.time() - window:
            self.heights.pop(0)
        old_t, old_h = self.heights[0]
        return (h >= self.a.warmup and time.time() - old_t >= window * 0.9
                and h - old_h <= 4)

    def connected(self):
        deg = collections.Counter()
        for a, b in self.edges:
            deg[a] += 1
            deg[b] += 1
        return all(self.call(i, "chain_info")["peers"] >= deg[i] for i in range(self.n))

    def send_burst(self, count, tag):
        self.wallet("miner", "sync")
        for k in range(count):
            node = (k * 3 + 1) % self.n
            t0 = time.time()
            r = self.wallet("miner", "send", "--card", os.path.join(self.out, "payee", "key-card.bin"),
                            "--amount", "0.25", node=node, check=False)
            t1 = time.time()
            txid = r.stdout.strip().split("txid ")[-1] if r.returncode == 0 else ""
            self.mark("tx_sent", tag, k, node, txid, f"{t0:.3f}", f"{t1 - t0:.3f}", r.returncode)
            self.say("send", k, "via node", node, "rc", r.returncode, f"{t1 - t0:.1f}s", r.stderr.strip()[-200:])

    def sync_fresh(self, tag):
        d = os.path.join(self.out, f"node{self.sync_id}")
        if os.path.exists(d):
            subprocess.run(["rm", "-rf", d])
        target = self.height(0)
        self.mark("sync_start", tag, target)
        t0 = time.time()
        self.start_node(self.sync_id, {0, self.n // 2})
        ok = self.wait("fresh node sync", 900, lambda: self.height(self.sync_id) >= target)
        self.mark("sync_done", tag, target, f"{time.time() - t0:.3f}", int(ok))
        self.say("sync", tag, "height", target, f"{time.time() - t0:.1f}s", "ok" if ok else "FAILED")
        self.stop_node(self.sync_id)

    def peers_of(self, i):
        return {b for a, b in self.edges if a == i}

    def restart_mining(self, i):
        self.stop_node(i)
        self.start_node(i, self.peers_of(i), mine=True)
        self.wait("links up after restarting miner", 120, self.connected)

    def main(self):
        self.setup()
        self.say("topology", self.edges, "miners", self.miners())
        # Devnet starts at difficulty 4 and keeps only 32 blocks with proofs, which is
        # also its deepest reorg. Two miners racing before every node is connected fork
        # the network beyond that depth for good, so the miners start one at a time.
        for i in range(self.n):
            self.start_node(i, self.peers_of(i))
        threading.Thread(target=self.poller, daemon=True).start()
        self.wait("all links up", 120, self.connected)
        first, second = self.miners()
        self.restart_mining(first)
        self.wallet("miner", "restore", "--network", "devnet", "--backup-file",
                    os.path.join(self.out, "miner", "seed-backup.txt"), check=False)
        self.say("warming up with one miner until height", self.a.warmup, "and blocks slower than",
                 self.a.settle_secs, "s")
        self.wait("warmup", 3600, self.settled)
        self.restart_mining(second)
        self.say("second miner started")
        self.heights = []
        self.wait("warmup with two miners", 3600, self.settled)
        for e, p in enumerate(PROFILES[: self.a.profiles], start=2):
            self.say("profile", p["name"])
            self.mark("profile", p["name"])
            self.set_profile(p, epoch=e, reset=True)
            time.sleep(2)
            self.wait("reconnect", 180, self.connected)
            self.mark("phase", p["name"], "empty")
            time.sleep(self.a.empty_secs)
            self.mark("phase", p["name"], "load")
            self.send_burst(self.a.txs, p["name"])
            time.sleep(self.a.load_secs)
            self.mark("phase", p["name"], "sync")
            self.sync_fresh(p["name"])
        self.mark("done")
        self.stop_poll.set()
        for k in list(self.procs):
            if k != "emu":
                self.stop_node(k)
        self.procs.pop("emu").terminate()
        self.say("done")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--nodes", type=int, default=12)
    ap.add_argument("--chords", type=int, default=4)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--warmup", type=int, default=40)
    ap.add_argument("--settle-secs", type=int, default=30)
    ap.add_argument("--profiles", type=int, default=len(PROFILES))
    ap.add_argument("--empty-secs", type=int, default=480)
    ap.add_argument("--load-secs", type=int, default=360)
    ap.add_argument("--txs", type=int, default=6)
    bed = Bed(ap.parse_args())
    try:
        bed.main()
    finally:
        for k, p in list(bed.procs.items()):
            p.kill()
