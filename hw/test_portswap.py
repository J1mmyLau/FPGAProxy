#!/usr/bin/env python3
# PortSwap (ethdma.py): frames between two stand-in MAC cores and two DMA sides, straight and
# swapped, both directions at once, with back-pressure.
#   cd hw && ../env/run.sh python3 test_portswap.py

import random
from migen import *
from litex.gen import LiteXModule
from litex.soc.interconnect import stream
from liteeth.common import eth_phy_description

from ethdma import PortSwap


class Side:                             # What PortSwap uses of an EthDMA.
    def __init__(self):
        self.core = Side.Core()
        self.mac_rx = stream.Endpoint(eth_phy_description(32))
        self.mac_tx = stream.Endpoint(eth_phy_description(32))

    class Core:
        def __init__(self):
            self.source = stream.Endpoint(eth_phy_description(32))   # PHY -> DMA
            self.sink = stream.Endpoint(eth_phy_description(32))     # DMA -> PHY


class DUT(LiteXModule):
    def __init__(self):
        self.sides = [Side(), Side()]
        self.sw = PortSwap(self.sides)


def send(ep, words):
    for _ in range(4):                  # (After the swap setting is in.)
        yield
    for i, w in enumerate(words):
        yield ep.valid.eq(1); yield ep.data.eq(w); yield ep.last.eq(i == len(words) - 1)
        yield
        while not (yield ep.ready):
            yield
    yield ep.valid.eq(0)


def recv(ep, n, out):
    for _ in range(400):
        if len(out) >= n:
            break
        r = random.random() < 0.7
        yield ep.ready.eq(r)
        yield
        if r and (yield ep.valid):
            out.append(((yield ep.data), (yield ep.last)))
    yield ep.ready.eq(0)


def run(swap):
    dut = DUT()
    s = dut.sides
    frames = {k: [random.getrandbits(32) for _ in range(random.randint(3, 12))] for k in range(4)}
    got = {k: [] for k in range(4)}
    # 0, 1: from PHY 0 / 1 (core.source); 2, 3: from DMA 0 / 1 (mac_tx).
    phy_to_dma = [1 - p if swap else p for p in range(2)]
    def setup():
        yield dut.sw._swap.storage.eq(swap)
        yield
        yield
    gens = [setup()]
    gens += [send(s[p].core.source, frames[p]) for p in range(2)]
    gens += [send(s[d].mac_tx, frames[2 + d]) for d in range(2)]
    gens += [recv(s[phy_to_dma[p]].mac_rx, len(frames[p]), got[p]) for p in range(2)]
    gens += [recv(s[phy_to_dma[d]].core.sink, len(frames[2 + d]), got[2 + d]) for d in range(2)]
    run_simulation(dut, gens)
    ok = True
    for k in range(4):
        want = [(w, int(i == len(frames[k]) - 1)) for i, w in enumerate(frames[k])]
        if got[k] != want:
            ok = False
            print(f"  stream {k}: got {got[k][:4]}..., want {want[:4]}...")
    return ok


if __name__ == "__main__":
    random.seed(1)
    fails = 0
    for swap in (0, 1, 0, 1):
        r = run(swap)
        print(("PASS" if r else "FAIL") + f" port swap {swap}: PHY 0/1 -> DMA {'1/0' if swap else '0/1'}, DMA 0/1 -> PHY {'1/0' if swap else '0/1'}")
        fails += not r
    print("ALL PASS" if not fails else f"{fails} FAILED")
    raise SystemExit(1 if fails else 0)
