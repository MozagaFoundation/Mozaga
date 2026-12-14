#!/usr/bin/env python3
"""Turns a testbed.py run into propagation, transaction, handshake and sync tables.

Usage: scripts/wan-testbed/analyze.py <run dir> [--pow-ms 47.1]

`--pow-ms` is the production Zaga light-hash time per header; devnet uses the
small test parameters, so the corrected columns add it once per hop.
Writes summary.json, summary.md and block_delays.csv into the run directory.
"""

import argparse
import collections
import csv
import datetime
import glob
import json
import math
import os
import re
import statistics

ANSI = re.compile(r"\x1b\[[0-9;]*m")
LINE = re.compile(r"^(\d{4}-\d\d-\d\dT[\d:.]+)Z\s+(\w+)\s+([\w:]+): (.*)$")
FIELD = re.compile(r"(\w+)=(\S+)")


def ts(s):
    return datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc).timestamp()


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def r(x, nd=0):
    return None if x is None else round(x, nd)


def parse_logs(run):
    mined, tips, connects, stale = [], collections.defaultdict(dict), [], []
    for path in glob.glob(os.path.join(run, "node*.log")):
        node = int(re.search(r"node(\d+)\.log", path).group(1))
        for raw in open(path, errors="replace"):
            m = LINE.match(ANSI.sub("", raw.strip()))
            if not m:
                continue
            t, msg = ts(m.group(1)), m.group(4)
            f = dict(FIELD.findall(msg))
            if msg.startswith("mined block was not accepted"):
                stale.append(t)
            elif msg.startswith("mined block"):
                mined.append({"node": node, "t": t, "height": int(f["height"]), "hash": f["hash"],
                              "txs": int(f["txs"])})
            elif msg.startswith("new tip"):
                tips[node].setdefault(f["hash"], t)
            elif msg.startswith("peer connected") and f.get("inbound") == "false":
                connects.append({"node": node, "t": t, "addr": f.get("addr", "")})
    return mined, tips, connects, stale


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return list(csv.reader(f))


def windows(marks, end):
    prof = [(float(m[0]), m[2]) for m in marks if m[1] == "profile"]
    out = []
    for k, (t, name) in enumerate(prof):
        out.append((name, t, prof[k + 1][0] if k + 1 < len(prof) else end))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--pow-ms", type=float, default=47.1)
    a = ap.parse_args()
    run = a.run
    topo = json.load(open(os.path.join(run, "topology.json")))
    n = topo["nodes"]
    hops = {int(k): {int(x): d for x, d in v.items()} for k, v in topo["hops"].items()}
    marks = read_csv(os.path.join(run, "marks.csv"))
    end = max([float(m[0]) for m in marks] + [0])
    mined, tips, connects, stale = parse_logs(run)
    wins = windows(marks, end)
    links = {l["listen"]: l for l in json.load(open(os.path.join(run, "links.json")))["links"]}
    events = read_csv(os.path.join(run, "events.csv"))

    heights = collections.Counter(b["height"] for b in mined)
    summary = {"nodes": n, "edges": len(topo["edges"]), "miners": topo["miners"],
               "pow_ms_per_hop": a.pow_ms, "profiles": {}}
    delay_rows = []
    for name, t0, t1 in wins:
        blocks = [b for b in mined if t0 + 5 <= b["t"] < t1 and b["node"] in hops]
        per = {"empty": [], "txs": []}
        hop_delay = collections.defaultdict(list)
        for b in blocks:
            arr = []
            for i in range(n):
                if i == b["node"]:
                    continue
                t = tips.get(i, {}).get(b["hash"])
                if t is None:
                    continue
                d = (t - b["t"]) * 1000
                h = hops[b["node"]].get(i, 0)
                arr.append(d)
                hop_delay[h].append(d)
                delay_rows.append([name, b["height"], b["hash"], b["node"], i, h, b["txs"], round(d, 1),
                                   round(d + h * a.pow_ms, 1)])
            if len(arr) < (n - 1) * 0.9:
                continue
            arr.sort()
            others = n - 1
            maxh = max(hops[b["node"]].values())
            rec = {"t50": arr[min(len(arr), math.ceil(others * 0.5)) - 1],
                   "t90": arr[min(len(arr), math.ceil(others * 0.9)) - 1],
                   "t100": arr[-1] if len(arr) == others else None, "txs": b["txs"], "maxhop": maxh}
            per["txs" if b["txs"] else "empty"].append(rec)
        prof = {"window_s": round(t1 - t0), "blocks_mined": len(blocks),
                "competing_heights": sum(1 for b in blocks if heights[b["height"]] > 1),
                "stale_mined": sum(1 for t in stale if t0 + 5 <= t < t1)}
        for kind, recs in per.items():
            if not recs:
                continue
            t100 = [x["t100"] for x in recs if x["t100"] is not None]
            prof[kind] = {
                "blocks": len(recs),
                "mean_txs": r(statistics.mean(x["txs"] for x in recs), 1),
                "t50_ms_median": r(pct([x["t50"] for x in recs], 50)),
                "t90_ms_median": r(pct([x["t90"] for x in recs], 50)),
                "t100_ms_median": r(pct(t100, 50)),
                "t100_ms_p90": r(pct(t100, 90)),
                "t100_ms_max": r(max(t100) if t100 else None),
                "t100_ms_median_with_prod_pow": r(pct(t100, 50) + a.pow_ms * statistics.mean(
                    x["maxhop"] for x in recs) if t100 else None),
            }
        prof["per_hop_ms_median"] = {h: r(pct(v, 50)) for h, v in sorted(hop_delay.items())}

        # Handshakes: emulator connection open -> dialer's "peer connected".
        hs = []
        opens = [(float(e[0]), e[2]) for e in events if len(e) > 2 and e[1] == "open" and t0 <= float(e[0]) < t1]
        for c in connects:
            if not t0 <= c["t"] < t1:
                continue
            port = int(c["addr"].rsplit(":", 1)[-1]) if ":" in c["addr"] else None
            link = links.get(port)
            if not link:
                continue
            cand = [t for t, l in opens if l == link["name"] and t <= c["t"]]
            if cand:
                hs.append((c["t"] - max(cand)) * 1000)
        if hs:
            prof["handshake_ms"] = {"n": len(hs), "median": r(pct(hs, 50)), "p90": r(pct(hs, 90)),
                                    "max": r(max(hs))}

        # Transactions: submit -> first appearance in each node's pool (poll counts).
        sent = sorted(float(m[6]) + float(m[7]) for m in marks
                      if m[1] == "tx_sent" and m[2] == name and m[8] == "0")
        prof["txs_sent"] = len(sent)
        polls = [p for p in read_csv(os.path.join(run, "poll.csv")) if t0 <= float(p[0]) < t1]
        arrivals = collections.defaultdict(list)
        last = {}
        for p in polls:
            t, i, cnt = float(p[0]), int(p[1]), int(p[4])
            if i >= n:
                continue
            if i in last and cnt > last[i]:
                arrivals[i] += [t] * (cnt - last[i])
            last[i] = cnt
        tx_delays, spread = [], []
        for k, ts_sent in enumerate(sent):
            got = []
            for i in range(n):
                xs = [t for t in arrivals[i] if t >= ts_sent]
                if len(xs) > 0:
                    got.append(xs[0] - ts_sent)
                    arrivals[i].remove(xs[0])
            if len(got) >= n * 0.9:
                got.sort()
                tx_delays.append(got[len(got) // 2])
                spread.append(got[-1] - got[0])
        if tx_delays:
            prof["tx_pool_s"] = {"n": len(tx_delays), "median_to_half_of_pools": r(pct(tx_delays, 50), 1),
                                 "max": r(max(tx_delays), 1), "first_to_last_pool_median": r(pct(spread, 50), 2)}
        incl = []
        for ts_sent in sent:
            later = [b["t"] for b in mined if b["t"] > ts_sent and b["txs"] > 0]
            if later:
                incl.append(min(later) - ts_sent)
        if incl:
            prof["submit_to_block_s"] = {"median": r(pct(incl, 50), 1), "max": r(max(incl), 1)}
        send_secs = [float(m[7]) for m in marks if m[1] == "tx_sent" and m[2] == name and m[8] == "0"]
        if send_secs:
            prof["wallet_send_s_median"] = r(pct(send_secs, 50), 1)

        # Fresh-node sync.
        for m in marks:
            if m[1] == "sync_done" and m[2] == name:
                prof["sync"] = {"height": int(m[3]), "seconds": float(m[4]), "ok": m[5] == "1"}

        # Bandwidth: bytes per second per node over the whole window.
        rows = [b for b in read_csv(os.path.join(run, "bytes.csv"))]
        first, lastb = {}, {}
        for b in rows:
            t = float(b[0])
            key = (b[1], b[2])
            if t0 <= t < t1:
                first.setdefault(key, int(b[3]))
                lastb[key] = int(b[3])
        total = sum(lastb[k] - first[k] for k in lastb)
        prof["upload_kib_s_per_node"] = r(total / max(1, t1 - t0) / n / 1024, 1)
        summary["profiles"][name] = prof

    with open(os.path.join(run, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    with open(os.path.join(run, "block_delays.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["profile", "height", "hash", "miner", "node", "hops", "txs", "delay_ms", "delay_ms_prod_pow"])
        w.writerows(delay_rows)
    with open(os.path.join(run, "profiles.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["profile", "kind", "blocks", "t50", "t90", "t100", "t100_p90", "t100_prod_pow"])
        for name, p in summary["profiles"].items():
            for kind in ("empty", "txs"):
                if kind in p:
                    q = p[kind]
                    w.writerow([name, kind, q["blocks"], q["t50_ms_median"], q["t90_ms_median"],
                                q["t100_ms_median"], q["t100_ms_p90"], q["t100_ms_median_with_prod_pow"]])
    with open(os.path.join(run, "per_hop.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["profile", "hops", "median_ms"])
        for name, p in summary["profiles"].items():
            for h, v in p["per_hop_ms_median"].items():
                w.writerow([name, h, v])
    md = ["| Profile | Blocks | t50 (ms) | t90 (ms) | t100 median (ms) | t100 p90 (ms) | with production PoW (ms) |",
          "|---|---|---|---|---|---|---|"]
    for name, p in summary["profiles"].items():
        for kind in ("empty", "txs"):
            if kind in p:
                q = p[kind]
                md.append(f"| {name} ({kind}) | {q['blocks']} | {q['t50_ms_median']} | {q['t90_ms_median']} | "
                          f"{q['t100_ms_median']} | {q['t100_ms_p90']} | {q['t100_ms_median_with_prod_pow']} |")
    with open(os.path.join(run, "summary.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
