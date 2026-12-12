#
# AXI4 burst masters for the DMA engines (Ethernet, crypto) on the CPU's coherent DMA port.
#
# Bursts are INCR, 4-byte beats, at most 16 beats and never crossing a 64-byte line (one L2 line;
# hence never a 4 KB boundary either). Callers split their transfers at line boundaries.
#
# AXI IDs: consecutive bursts alternate the master's ID bits. VexiiRiscv's DMA bridge
# (Axi4WriteOnlyOnePerId / Axi4ReadOnlyOnePerId) lets only one burst per ID be in flight. With one
# ID, every 64-byte burst waited for the previous one's response (through the L2, to the SDRAM
# and back, ~40 cycles), so about 64 bytes per 56 cycles: ~125 MB/s at 110 MHz, just gigabit line
# rate. RX then fell behind line-rate bursts whenever crypto / copies used the port too, and
# overflowed with hundreds of free buffers. The bridge returns read data in request order even
# across IDs; write completion is only signalled once every response is back (idle).

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream

# AXI burst masters --------------------------------------------------------------------------------

BURST = 16

class AXIBurstWriter(LiteXModule):
    """cmd: word address + beats (1..16, within a 64-byte line); data: the beats, in order (with
    their byte strobes if with_strb, else full words).
    The command is registered before AW (AW comes from flops: no combinational path from the
    caller's address arithmetic into the AXI interconnect, nor back from AWREADY)."""
    def __init__(self, axi, with_strb=False):
        self.cmd  = cmd  = stream.Endpoint([("addr", 30), ("n", 5)])
        self.data = data = stream.Endpoint([("data", 32)] + ([("strb", 4)] if with_strb else []))
        self.idle = Signal()                       # No burst in flight (all responses received).

        # # #

        wq = stream.SyncFIFO([("n", 5)], 4)        # Beats of the bursts whose AW was sent.
        self.wq = wq
        aw_pend = Signal()
        aw_addr = Signal(30)
        aw_n    = Signal(5)
        pending = Signal(8)
        wcnt    = Signal(5)
        aw_hs   = Signal()
        b_hs    = Signal()
        aw_id   = Signal(len(axi.aw.id))           # (Alternates: see the top.)
        self.comb += [
            cmd.ready.eq(~aw_pend),
            axi.aw.valid.eq(aw_pend & wq.sink.ready),
            axi.aw.addr.eq(Cat(C(0, 2), aw_addr)),
            axi.aw.len.eq(aw_n - 1),
            axi.aw.size.eq(2),
            axi.aw.burst.eq(1),                    # INCR.
            axi.aw.id.eq(aw_id),
            aw_hs.eq(axi.aw.valid & axi.aw.ready),
            wq.sink.valid.eq(aw_hs),
            wq.sink.n.eq(aw_n),

            axi.w.valid.eq(wq.source.valid & data.valid),
            axi.w.data.eq(data.data),
            axi.w.strb.eq(data.strb if with_strb else 0xf),
            axi.w.last.eq(wcnt == wq.source.n - 1),
            data.ready.eq(axi.w.ready & wq.source.valid),
            wq.source.ready.eq(axi.w.valid & axi.w.ready & axi.w.last),

            axi.b.ready.eq(1),
            b_hs.eq(axi.b.valid & axi.b.ready),
            self.idle.eq((pending == 0) & ~wq.source.valid & ~aw_pend),
        ]
        self.sync += [
            If(cmd.valid & cmd.ready,
                aw_pend.eq(1), aw_addr.eq(cmd.addr), aw_n.eq(cmd.n),
            ).Elif(aw_hs,
                aw_pend.eq(0),
            ),
            If(aw_hs, aw_id.eq(aw_id + 1)),
            If(axi.w.valid & axi.w.ready,
                If(axi.w.last, wcnt.eq(0)).Else(wcnt.eq(wcnt + 1))
            ),
            pending.eq(pending + aw_hs - b_hs),
        ]

class AXIBurstReader(LiteXModule):
    """cmd: word address + beats (1..16, within a 64-byte line); source: the words, in order.
    Bursts are only requested when the FIFO has room for a full one (BURST beats; the beats are
    reserved when the command is registered; AR comes from flops). Checking a full burst instead of
    cmd.n keeps the command's length computation out of cmd.ready (timing)."""
    def __init__(self, axi, fifo_depth=32):
        self.cmd    = cmd    = stream.Endpoint([("addr", 30), ("n", 5)])
        self.source = source = stream.Endpoint([("data", 32)])

        # # #

        fifo = stream.SyncFIFO([("data", 32)], fifo_depth)
        self.fifo = fifo
        reserved = Signal(max=fifo_depth + 1)      # Beats requested and not yet consumed.
        ar_pend  = Signal()
        ar_addr  = Signal(30)
        ar_n     = Signal(5)
        take     = Signal()
        ar_hs    = Signal()
        ar_id    = Signal(len(axi.ar.id))          # (Alternates: see the top.)
        self.comb += [
            cmd.ready.eq(~ar_pend & (reserved <= fifo_depth - BURST)),
            take.eq(cmd.valid & cmd.ready),
            axi.ar.valid.eq(ar_pend),
            axi.ar.addr.eq(Cat(C(0, 2), ar_addr)),
            axi.ar.len.eq(ar_n - 1),
            axi.ar.size.eq(2),
            axi.ar.burst.eq(1),
            axi.ar.id.eq(ar_id),
            ar_hs.eq(axi.ar.valid & axi.ar.ready),
            fifo.sink.valid.eq(axi.r.valid),
            fifo.sink.data.eq(axi.r.data),
            axi.r.ready.eq(fifo.sink.ready),
            fifo.source.connect(source),
        ]
        self.sync += [
            If(take,
                ar_pend.eq(1), ar_addr.eq(cmd.addr), ar_n.eq(cmd.n),
            ).Elif(ar_hs,
                ar_pend.eq(0),
            ),
            If(ar_hs, ar_id.eq(ar_id + 1)),
            reserved.eq(reserved + Mux(take, cmd.n, 0) - (source.valid & source.ready)),
        ]
