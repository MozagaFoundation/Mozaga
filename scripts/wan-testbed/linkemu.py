#!/usr/bin/env python3
"""User-space WAN link emulator for the Mozaga testbed.

Every directed peer link `i>j` is a TCP listener that forwards to node j's P2P
port. Bytes are delayed and rate-limited on the way:

- one-way delay: a per-link base drawn once from the profile's range, plus
  uniform jitter per chunk; order within a connection is preserved;
- bandwidth: one uplink per sending node, shared by all its links, so a node
  uploading a block to four peers serializes the copies;
- loss: approximated as head-of-line blocking. A chunk that would lose one of
  its 1448-byte segments arrives one extra round trip late (fast retransmit).
  Congestion-window effects are not modelled.

The profile file is re-read every 0.5 s. A new `epoch` with `reset: true`
closes every connection, so the nodes reconnect (and handshake) under the new
profile. Events go to `events.csv`, byte counters to `bytes.csv`.
"""

import asyncio
import json
import math
import random
import sys
import time

SEGMENT = 1448


class Profile:
    def __init__(self, d):
        self.name = d.get("name", "?")
        self.epoch = d.get("epoch", 0)
        self.reset = d.get("reset", False)
        lo, hi = d.get("delay_ms", [0, 0])
        self.delay = (lo / 1000.0, hi / 1000.0)
        self.jitter = d.get("jitter_ms", 0) / 1000.0
        self.rate = d.get("rate_mbit", 0) * 1e6
        self.loss = d.get("loss", 0.0)


class Emu:
    def __init__(self, cfg):
        self.cfg = cfg
        self.profile = Profile({})
        self.base = {}
        self.uplink_free = {}
        self.conns = set()
        self.bytes = {}
        self.next_conn = 0
        self.events = open(cfg["log_dir"] + "/events.csv", "a", buffering=1)
        self.rng = random.Random(cfg.get("seed", 1))

    def event(self, *fields):
        self.events.write(",".join(str(f) for f in (f"{time.time():.6f}",) + fields) + "\n")

    def link_delay(self, link):
        key = (self.profile.epoch, link)
        if key not in self.base:
            lo, hi = self.profile.delay
            self.base[key] = self.rng.uniform(lo, hi)
        return self.base[key]

    async def watch_profile(self):
        path = self.cfg["profile_file"]
        while True:
            try:
                with open(path) as f:
                    p = Profile(json.load(f))
                if p.epoch != self.profile.epoch:
                    self.profile = p
                    self.event("profile", p.name, p.epoch, "")
                    if p.reset:
                        for w in list(self.conns):
                            w.close()
            except (OSError, ValueError):
                pass
            await asyncio.sleep(0.5)

    async def dump_bytes(self):
        with open(self.cfg["log_dir"] + "/bytes.csv", "a", buffering=1) as f:
            while True:
                now = f"{time.time():.3f}"
                for (link, sender), n in sorted(self.bytes.items()):
                    f.write(f"{now},{link},{sender},{n}\n")
                await asyncio.sleep(1.0)

    async def pump(self, reader, writer, link, sender, conn):
        loop = asyncio.get_running_loop()
        queue = asyncio.Queue()
        last = [0.0]

        async def rx():
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    now = loop.time()
                    p = self.profile
                    self.bytes[(link, sender)] = self.bytes.get((link, sender), 0) + len(data)
                    start = now
                    if p.rate:
                        start = max(now, self.uplink_free.get(sender, 0.0))
                        self.uplink_free[sender] = start + len(data) * 8 / p.rate
                        start = self.uplink_free[sender]
                    d = self.link_delay(link)
                    if p.jitter:
                        d = max(0.0, d + self.rng.uniform(-p.jitter, p.jitter))
                    if p.loss:
                        segs = math.ceil(len(data) / SEGMENT)
                        if self.rng.random() < 1 - (1 - p.loss) ** segs:
                            d += 2 * self.link_delay(link) + 0.002
                    release = max(last[0], start + d)
                    last[0] = release
                    await queue.put((release, data))
            except (ConnectionError, OSError):
                pass
            await queue.put(None)

        async def tx():
            try:
                while True:
                    item = await queue.get()
                    if item is None:
                        break
                    release, data = item
                    wait = release - loop.time()
                    if wait > 0:
                        await asyncio.sleep(wait)
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()

        await asyncio.gather(rx(), tx())

    async def handle(self, link, src, dst, target, reader, writer):
        conn = self.next_conn
        self.next_conn += 1
        try:
            up_r, up_w = await asyncio.open_connection("127.0.0.1", target)
        except OSError:
            writer.close()
            self.event("refused", link, conn, "")
            return
        self.event("open", link, conn, self.profile.name)
        self.conns.update((writer, up_w))
        await asyncio.gather(
            self.pump(reader, up_w, link, src, conn),
            self.pump(up_r, writer, link, dst, conn),
        )
        self.conns.difference_update((writer, up_w))
        self.event("close", link, conn, "")

    async def run(self):
        for l in self.cfg["links"]:
            name, src, dst, target = l["name"], l["src"], l["dst"], l["target"]

            def cb(r, w, name=name, src=src, dst=dst, target=target):
                return self.handle(name, src, dst, target, r, w)

            await asyncio.start_server(cb, "127.0.0.1", l["listen"])
        self.event("ready", len(self.cfg["links"]), "", "")
        await asyncio.gather(self.watch_profile(), self.dump_bytes())


if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        asyncio.run(Emu(json.load(f)).run())
