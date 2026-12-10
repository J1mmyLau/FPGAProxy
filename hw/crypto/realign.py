#
# Byte-level DMA for the crypto engines: commands at any byte address, sources in pieces.
#
# SGReader      reads the byte stream of a command and gives it as 32-bit words: `length` bytes at
#               `src` (any alignment), or (sg) the concatenation of the descriptors (address,
#               length: any alignment, lengths adding up to `length`) queued in `desc` beforehand,
#               e.g. the pbufs of a received TCP stream (no gathering copy by the CPU). Bursts
#               within 64-byte lines, prefetched across descriptors; the bytes of each word read
#               that belong to its descriptor are packed (8-byte shift buffer, one word per cycle).
#               The bytes after `length` in the last word are zero.
# WriteAligner  words of a byte stream (strb: valid bytes, contiguous from byte 0, only the last
#               word partial; last) -> memory words from floor(addr / 4) with byte strobes: the
#               first and last ones partial, the bytes around the destination untouched.
# WriteAligner passes words through unchanged when addr % 4 == 0, both run at one word per cycle.

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream

from axidma import BURST


def words_for(offset, length):
    """Memory words covering `length` bytes from byte `offset` (0..3) of a word."""
    return Mux(length == 0, 0, (offset + length + 3) >> 2)


class SGReader(LiteXModule):
    def __init__(self, reader, ndesc=16):
        self.desc   = desc = stream.SyncFIFO([("addr", 32), ("len", 16)], ndesc)
        self.source = stream.Endpoint([("data", 32)])
        self.start  = Signal()             # New command: latches sg / src / length.
        self.sg     = Signal()
        self.src    = Signal(32)
        self.length = Signal(16)
        self.enable = Signal()             # Read (the engine wants the data now).

        # # #

        sg       = Signal()
        src      = Signal(32)
        length   = Signal(16)
        single   = Signal()                # Non-SG command: its one piece not taken yet.
        taken    = Signal(17)              # Bytes of the pieces taken by the address generator.

        # Address generator: one piece at a time, bursts up to the end of each 64-byte line.
        meta     = stream.SyncFIFO([("skip", 2), ("len", 16)], 4)
        self.meta = meta
        a_valid  = Signal()
        a_addr   = Signal(30)
        a_left   = Signal(15)
        nd_valid = Signal()
        nd_addr  = Signal(32)
        nd_len   = Signal(16)
        take     = Signal()
        line     = Signal(5)
        self.comb += [
            If(sg,
                nd_valid.eq(desc.source.valid & (taken < length)),
                nd_addr.eq(desc.source.addr),
                nd_len.eq(desc.source.len),
            ).Else(
                nd_valid.eq(single),
                nd_addr.eq(src),
                nd_len.eq(length),
            ),
            take.eq(self.enable & ~a_valid & nd_valid & meta.sink.ready),
            desc.source.ready.eq(take & sg),
            meta.sink.valid.eq(take & (nd_len != 0)),
            meta.sink.skip.eq(nd_addr[0:2]),
            meta.sink.len.eq(nd_len),
            line.eq(BURST - a_addr[0:4]),
            reader.cmd.valid.eq(self.enable & a_valid),
            reader.cmd.addr.eq(a_addr),
            reader.cmd.n.eq(Mux(a_left < line, a_left, line)),
        ]
        self.sync += [
            If(take,
                single.eq(0),
                taken.eq(taken + nd_len),
                a_valid.eq(nd_len != 0),
                a_addr.eq(nd_addr[2:]),
                a_left.eq(words_for(nd_addr[0:2], nd_len)),
            ).Elif(reader.cmd.valid & reader.cmd.ready,
                a_addr.eq(a_addr + reader.cmd.n),
                a_left.eq(a_left - reader.cmd.n),
                If(a_left == reader.cmd.n, a_valid.eq(0)),
            ),
        ]

        # Packer: the bytes of each word that belong to its piece, appended to an 8-byte buffer.
        m      = meta.source
        first  = Signal()                  # Next word is the first of its piece.
        rem    = Signal(16)                # Bytes of the piece after the words consumed.
        cur    = Signal(16)
        skip   = Signal(2)
        k      = Signal(3)                 # Bytes the word brings (1..4).
        v      = Signal(32)
        vm     = Signal(32)
        tin    = Signal(17)                # Bytes packed.
        buf    = Signal(64)
        cnt    = Signal(4)                 # Bytes in buf (0..8).
        flush  = Signal()
        out    = stream.SyncFIFO([("data", 32)], 2)
        self.out = out
        o_fire = Signal()
        i_fire = Signal()
        cnt_a  = Signal(4)
        buf_a  = Signal(64)
        win    = reader.source
        self.comb += [
            cur.eq(Mux(first, m.len, rem)),
            skip.eq(Mux(first, m.skip, 0)),
            k.eq(Mux(cur < 4 - skip, cur, 4 - skip)),
            Case(skip, {0: v.eq(win.data), 1: v.eq(win.data[8:]), 2: v.eq(win.data[16:]), 3: v.eq(win.data[24:])}),
            Case(k, {1: vm.eq(v[0:8]), 2: vm.eq(v[0:16]), 3: vm.eq(v[0:24]), "default": vm.eq(v)}),
            flush.eq(tin == length),
            out.sink.valid.eq((cnt >= 4) | (flush & (cnt != 0))),
            out.sink.data.eq(buf[0:32]),
            o_fire.eq(out.sink.valid & out.sink.ready),
            cnt_a.eq(Mux(o_fire, Mux(cnt >= 4, cnt - 4, 0), cnt)),
            buf_a.eq(Mux(o_fire, buf[32:], buf)),
            i_fire.eq(win.valid & m.valid & (cnt_a <= 4)),
            win.ready.eq(i_fire),
            m.ready.eq(i_fire & (cur == k)),
            out.source.connect(self.source),
        ]
        sh = Signal(64)
        self.comb += Case(cnt_a, {i: sh.eq(vm << (8*i)) for i in range(5)})
        self.sync += [
            buf.eq(Mux(i_fire, buf_a | sh, buf_a)),
            cnt.eq(cnt_a + Mux(i_fire, k, 0)),
            If(i_fire,
                tin.eq(tin + k),
                first.eq(cur == k),
                rem.eq(cur - k),
            ),
            If(self.start,
                sg.eq(self.sg), src.eq(self.src), length.eq(self.length),
                single.eq(~self.sg), taken.eq(0), a_valid.eq(0),
                first.eq(1), tin.eq(0), buf.eq(0), cnt.eq(0),
            ),
        ]


class WriteAligner(LiteXModule):
    def __init__(self):
        self.sink   = stream.Endpoint([("data", 32), ("strb", 4)])
        self.source = stream.Endpoint([("data", 32), ("strb", 4)])
        self.start  = Signal()             # New command (latches shift).
        self.shift  = Signal(2)            # addr % 4.
        self.busy   = Signal()             # The last bytes of the command are still to be output.

        # # #

        sh    = Signal(2)
        cdata = Signal(32)                 # Bytes carried to the next memory word (low bytes).
        cstrb = Signal(4)
        fl    = Signal()
        od, os_ = Signal(32), Signal(4)
        nd, ns  = Signal(32), Signal(4)
        d, s = self.sink.data, self.sink.strb
        self.comb += [
            Case(sh, {
                0: [od.eq(d), os_.eq(s), nd.eq(0), ns.eq(0)],
                1: [od.eq(Cat(cdata[0:8],  d[0:24])), os_.eq(Cat(cstrb[0:1], s[0:3])), nd.eq(d[24:32]), ns.eq(s[3:4])],
                2: [od.eq(Cat(cdata[0:16], d[0:16])), os_.eq(Cat(cstrb[0:2], s[0:2])), nd.eq(d[16:32]), ns.eq(s[2:4])],
                3: [od.eq(Cat(cdata[0:24], d[0:8])),  os_.eq(Cat(cstrb[0:3], s[0:1])), nd.eq(d[8:32]),  ns.eq(s[1:4])],
            }),
            self.busy.eq(fl),
            If(fl,
                self.source.valid.eq(1),
                self.source.data.eq(cdata),
                self.source.strb.eq(cstrb),
            ).Else(
                self.source.valid.eq(self.sink.valid),
                self.source.data.eq(od),
                self.source.strb.eq(os_),
                self.sink.ready.eq(self.source.ready),
            ),
        ]
        self.sync += [
            If(~fl & self.sink.valid & self.sink.ready,
                cdata.eq(nd), cstrb.eq(ns),
                If(self.sink.last & (ns != 0), fl.eq(1)),
            ),
            If(fl & self.source.ready, fl.eq(0), cstrb.eq(0)),
            If(self.start, sh.eq(self.shift), cstrb.eq(0), fl.eq(0)),
        ]
