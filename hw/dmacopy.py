#
# DMA copy engine: memcpy(dst, src, length) through the CPU's coherent DMA port, any byte alignment
# of src, dst and length.
#
# Reads are 64-byte-line bursts covering the source words; the bytes are re-packed to the
# destination alignment (8-byte shift accumulator with per-byte valid flags) and written in
# line bursts, with byte strobes on the first and last words only. The command completes
# (busy = 0) once every write is acknowledged: the data is then visible to the CPU (coherent).
# The payload never goes through the CPU caches: copies between DMA-fed buffers (network RX/TX,
# crypto) stay out of L1.

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.axi import AXIInterface
from litex.soc.interconnect.csr import CSRStorage, CSRStatus, CSRField

from axidma import BURST, AXIBurstWriter, AXIBurstReader

def byte_mask(n):
    return Mux(n >= 4, 0xffffffff, Mux(n == 3, 0x00ffffff, Mux(n == 2, 0x0000ffff, Mux(n == 1, 0x000000ff, 0))))

def valid_mask(n):
    return Mux(n >= 4, 0b1111, Mux(n == 3, 0b0111, Mux(n == 2, 0b0011, Mux(n == 1, 0b0001, 0))))

class DMACopyCore(LiteXModule):
    def __init__(self, rd_axi, wr_axi):
        self.src    = Signal(32)
        self.dst    = Signal(32)
        self.length = Signal(16)
        self.start  = Signal()
        self.busy   = Signal()

        # # #

        reader = AXIBurstReader(rd_axi, fifo_depth=2*BURST)
        writer = AXIBurstWriter(wr_axi, with_strb=True)
        wfifo  = stream.SyncFIFO([("data", 32), ("strb", 4)], 2*BURST)
        self.reader, self.writer, self.wfifo = reader, writer, wfifo
        self.comb += wfifo.source.connect(writer.data)

        soff   = Signal(2)
        doff   = Signal(2)
        src_w  = Signal(30)
        dst_w  = Signal(30)
        nread  = Signal(15)                        # Source words to read.
        nwrite = Signal(15)                        # Destination words to write.

        # Reads: line bursts.
        rd_issued = Signal(15)
        reading   = Signal()
        rd_addr   = Signal(30)
        rd_line   = Signal(5)
        rd_left   = Signal(15)
        self.comb += [
            rd_addr.eq(src_w + rd_issued),
            rd_line.eq(BURST - rd_addr[0:4]),
            rd_left.eq(nread - rd_issued),
            reader.cmd.valid.eq(reading & (rd_issued < nread)),
            reader.cmd.addr.eq(rd_addr),
            reader.cmd.n.eq(Mux(rd_left < rd_line, rd_left, rd_line)),
        ]
        self.sync += If(reader.cmd.valid & reader.cmd.ready, rd_issued.eq(rd_issued + reader.cmd.n))

        # Writes: a whole line once queued, the rest at the end.
        w_pushed = Signal(15)
        w_issued = Signal(15)
        wr_addr  = Signal(30)
        wr_line  = Signal(5)
        wr_avail = Signal(15)
        self.comb += [
            wr_addr.eq(dst_w + w_issued),
            wr_line.eq(BURST - wr_addr[0:4]),
            wr_avail.eq(w_pushed - w_issued),
            writer.cmd.valid.eq((wr_avail >= wr_line) | ((w_pushed == nwrite) & (wr_avail != 0))),
            writer.cmd.addr.eq(wr_addr),
            writer.cmd.n.eq(Mux(wr_avail < wr_line, wr_avail, wr_line)),
        ]
        self.sync += If(writer.cmd.valid & writer.cmd.ready, w_issued.eq(w_issued + writer.cmd.n))

        # Unpacker: bytes of each source word that belong to the copy.
        first = Signal()
        left  = Signal(16)                         # Source bytes not yet unpacked.
        start = Signal(2)
        avail = Signal(3)
        nbyt  = Signal(3)
        din   = Signal(32)
        self.comb += [
            start.eq(Mux(first, soff, 0)),
            avail.eq(4 - start),
            nbyt.eq(Mux(left < avail, left, avail)),
            Case(start, {i: din.eq(reader.source.data[8*i:]) for i in range(4)}),
        ]

        # Packer: destination-aligned words (cnt starts at doff: the first doff lanes are not
        # written), with a valid flag per byte for the strobes.
        acc    = Signal(64)
        vacc   = Signal(8)
        cnt    = Signal(4)
        fire   = Signal()
        flush  = Signal()
        out_ok = Signal()
        acc_sh = Signal(64)
        v_sh   = Signal(8)
        cnt_sh = Signal(4)
        ins    = Signal(64)
        vins   = Signal(8)
        din_m  = Signal(32)
        vin    = Signal(4)
        self.comb += [
            fire.eq((cnt >= 4) | (flush & (cnt != 0))),
            out_ok.eq(~fire | wfifo.sink.ready),
            acc_sh.eq(Mux(fire, acc[32:], acc)),
            v_sh.eq(Mux(fire, vacc[4:], vacc)),
            cnt_sh.eq(Mux(fire, Mux(cnt >= 4, cnt - 4, 0), cnt)),
            din_m.eq(din & byte_mask(nbyt)),
            vin.eq(valid_mask(nbyt)),
            Case(cnt_sh[0:2], {i: [ins.eq(din_m << (8*i)), vins.eq(vin << i)] for i in range(4)}),
            wfifo.sink.data.eq(acc[:32]),
            wfifo.sink.strb.eq(vacc[:4]),
        ]

        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += self.busy.eq(~fsm.ongoing("IDLE"))
        fsm.act("IDLE",
            If(self.start,
                NextValue(soff, self.src[0:2]),
                NextValue(doff, self.dst[0:2]),
                NextValue(src_w, self.src[2:]),
                NextValue(dst_w, self.dst[2:]),
                NextValue(nread,  (self.src[0:2] + self.length + 3) >> 2),
                NextValue(nwrite, (self.dst[0:2] + self.length + 3) >> 2),
                NextValue(rd_issued, 0),
                NextValue(w_pushed, 0),
                NextValue(w_issued, 0),
                NextValue(left, self.length),
                NextValue(first, 1),
                NextValue(acc, 0),
                NextValue(vacc, 0),
                NextValue(cnt, self.dst[0:2]),
                NextValue(flush, 0),
                If(self.length != 0,
                    NextValue(reading, 1),
                    NextState("RUN"),
                )
            )
        )
        fsm.act("RUN",
            If(fire & wfifo.sink.ready,
                wfifo.sink.valid.eq(1),
                NextValue(w_pushed, w_pushed + 1),
            ),
            If(out_ok,
                If(reader.source.valid & (left != 0),
                    reader.source.ready.eq(1),
                    NextValue(acc, acc_sh | ins),
                    NextValue(vacc, v_sh | vins),
                    NextValue(cnt, cnt_sh + nbyt),
                    NextValue(left, left - nbyt),
                    NextValue(first, 0),
                ).Else(
                    NextValue(acc, acc_sh),
                    NextValue(vacc, v_sh),
                    NextValue(cnt, cnt_sh),
                ),
                If(left == 0,
                    NextValue(reading, 0),
                    NextValue(flush, 1),
                    If(cnt_sh == 0, NextState("DRAIN")),
                )
            )
        )
        fsm.act("DRAIN",
            If((w_issued == w_pushed) & (w_pushed == nwrite) & writer.idle & ~wfifo.source.valid,
                NextState("IDLE"),
            )
        )

class DMACopy(LiteXModule):
    """CSR-controlled copy engine; rd_bus/wr_bus go on the coherent DMA bus."""
    def __init__(self):
        self.rd_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="r")
        self.wr_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="w")
        self.core = core = DMACopyCore(self.rd_bus, self.wr_bus)

        self._src    = CSRStorage(32, description="Source byte address (any alignment).")
        self._dst    = CSRStorage(32, description="Destination byte address (any alignment).")
        self._length = CSRStorage(16, description="Write: copy this many bytes (starts the copy).")
        self._status = CSRStatus(fields=[CSRField("busy", size=1, offset=0)])
        self.comb += [
            core.src.eq(self._src.storage),
            core.dst.eq(self._dst.storage),
            core.length.eq(self._length.storage),
            core.start.eq(self._length.re),
            self._status.fields.busy.eq(core.busy),
        ]
