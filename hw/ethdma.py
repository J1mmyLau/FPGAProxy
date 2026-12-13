#
# Ethernet MAC with DMA and TCP/UDP checksum offload.
#
# Replaces the CPU copies between LiteEth's SRAM slots and memory (the top of the router's
# profile) with DMA engines on the CPU's coherent DMA bus:
#
# RX  The CPU gives the engine free buffers (indexes of BUF_SIZE-byte buffers at RX_BASE) through
#     the free FIFO. Each received frame is written to the next free buffer at offset 2 (the 2 bytes
#     before the frame are zero: lwIP's ETH_PAD_SIZE, 4-byte aligned IP header), then its length
#     and checksum are pushed in the done FIFO. Buffers are used in the order they were given, so
#     the CPU knows which buffer each done entry is for. Frames with a CRC error, or arriving when
#     the frame FIFO is full (no free buffer for too long), are dropped whole.
#     The checksum is the 16-bit one's complement sum (not complemented, folded) of the frame from
#     byte 14 (IPv4 header + payload), little-endian halfwords: lwIP's LWIP_CHKSUM convention.
#     For an IPv4 frame without padding it is the TCP/UDP payload sum (a valid IP header sums to
#     zero), to which software adds the pseudo-header.
#
# TX  Scatter-gather: a frame is one or more descriptors (byte address, byte length, last) at any
#     alignment. The engine packs the bytes into a 2-slot frame buffer (store-and-forward), then the
#     frame is streamed to the MAC at line rate. Optional checksum insertion: the 16-bit field at
#     CSUM_OFF (frame offset, even) gets ~sum(frame[CSUM_START:]); software seeds the field with the
#     pseudo-header sum. TX_DONE counts frames whose data has been read: their memory can be reused.
#     TSO: the frames of one large TCP segment all start with a descriptor pointing at the segment's
#     own header (the template, IPv4 without options); see EthTxDMA for the fields rewritten.
#
# Bus: AXI4 bursts of up to 16 words (one 64-byte L2 line, never crossing a 64-byte boundary)
# straight onto the CPU's coherent DMA port (32-bit AXI): about one word per cycle, so RX keeps up
# with back-to-back gigabit frames. All writes are full 32-bit words.

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.axi import AXIInterface

from axidma import BURST, AXIBurstWriter, AXIBurstReader
from litex.soc.interconnect.csr import CSRStorage, CSRStatus, CSRField

from liteeth.common import eth_phy_description
from liteeth.fifo import PacketDropFIFO

BUF_SIZE = 2048

def nbytes_from_be(be):
    """LiteEth be: contiguous valid-byte mask from lane 0 on every beat ((1 << n) - 1)."""
    return Mux(be[3], 4, Mux(be[2], 3, Mux(be[1], 2, 1)))

def fold16(s):
    """Folded one's complement sum of a 32-bit accumulator (two end-around carries)."""
    s1 = Signal(17)
    s2 = Signal(16)
    return s1, s2, [s1.eq(s[:16] + s[16:]), s2.eq(s1[:16] + s1[16])]

# RX -----------------------------------------------------------------------------------------------

class EthRxDMA(LiteXModule):
    """split: the whole frames leave the receive FIFO on frames_out and come back on frames_in
    (NAT fast path, natfast.py)."""
    def __init__(self, axi, nbufs=128, fifo_words=2048, split=False):
        self.sink    = sink = stream.Endpoint(eth_phy_description(32))
        self.base    = Signal(32)                 # RX buffer area (byte address, BUF_SIZE aligned).
        # Index FIFOs: LUT RAM up to 128 entries; deeper ones with a registered output (block RAM:
        # in LUT RAM, the WAN's 512 entries pushed the CPU's critical path past 100 MHz).
        big = nbufs > 128
        self.free    = free = stream.SyncFIFO([("idx", log2_int(nbufs))], nbufs, buffered=big)
        self.done    = done = stream.SyncFIFO([("len", 12), ("err", 1), ("csum", 16)], nbufs, buffered=big)
        self.drops   = Signal(32)                 # Frames dropped (errors included).
        self.errors  = Signal(32)                 # Frames with an error (CRC...).
        self.frames  = Signal(32)

        # # #

        buf_words = BUF_SIZE // 4

        # Whole-frame FIFO (36-bit words with the 2-bit byte count: 2 BRAM36 per 8 KB), dropping
        # frames with a CRC error or that do not fit. Frames: one per 16 words (minimum-size frames,
        # ACKs) up to 256.
        fifo = PacketDropFIFO([("data", 32), ("nb", 2)], payload_depth=fifo_words,
            param_depth=min(256, fifo_words // 16))
        self.fifo = fifo
        self.comb += [
            sink.connect(fifo.sink, omit={"error", "be"}),
            fifo.sink.nb.eq(nbytes_from_be(sink.be) - 1),
            fifo.discard.eq(sink.valid & sink.last & (sink.error != 0)),
        ]
        self.sync += [
            If(fifo.drop, self.drops.eq(self.drops + 1)),
            If(fifo.discard, self.errors.eq(self.errors + 1)),
        ]
        src = fifo.source
        if split:
            self.frames_out = fifo.source
            self.frames_in  = src = stream.Endpoint([("data", 32), ("nb", 2)])

        # Realigned words wait here for their burst.
        stage  = stream.SyncFIFO([("data", 32)], 2*BURST)
        writer = AXIBurstWriter(axi)
        self.stage, self.writer = stage, writer
        self.comb += stage.source.connect(writer.data)

        bufaddr = Signal(30)                       # Word address of the buffer.
        pushed  = Signal(10)                       # Words of this frame pushed to the stage FIFO.
        issued  = Signal(10)                       # Words of this frame covered by a burst.
        in_done = Signal()                         # Whole frame pushed.
        running = Signal()
        avail   = Signal(10)
        self.comb += [
            avail.eq(pushed - issued),
            writer.cmd.valid.eq(running & ((avail >= BURST) | (in_done & (avail != 0)))),
            writer.cmd.addr.eq(bufaddr + issued),
            writer.cmd.n.eq(Mux(avail >= BURST, BURST, avail)),
        ]
        self.sync += If(writer.cmd.valid & writer.cmd.ready, issued.eq(issued + writer.cmd.n))

        wcount = Signal(10)                        # Output words produced (incl. truncated ones).
        icount = Signal(10)                        # Input words received.
        prev   = Signal(16)                        # Upper half of the previous input word.
        length = Signal(12)
        trunc  = Signal()
        acc    = Signal(32)

        # Checksum of the input word (frame byte offsets 4*icount..+3), from byte 14 on.
        nb = Signal(3)
        lo = Signal(16)
        hi = Signal(16)
        self.comb += [
            nb.eq(src.nb + 1),
            lo.eq(Mux(icount >= 4, src.data[0:16] & Mux(nb >= 2, 0xffff, 0x00ff), 0)),
            hi.eq(Mux(icount >= 3, Mux(nb == 4, src.data[16:32], Mux(nb == 3, src.data[16:24], 0)), 0)),
        ]
        s1, s2, fold = fold16(acc)
        self.comb += fold
        # The word's sum is registered before it is accumulated (the input can come straight from
        # the NAT fast path's header mux: timing); acc is complete 2 cycles after the last word,
        # before DRAIN reads it (TAIL/PAD come first).
        part   = Signal(17)
        accept = Signal()
        self.sync += part.eq(Mux(accept, lo + hi, 0))

        def push(data):
            return [
                If(wcount < buf_words,
                    stage.sink.valid.eq(1),
                    stage.sink.data.eq(data),
                    NextValue(pushed, pushed + 1),
                ).Else(
                    NextValue(trunc, 1),
                ),
                NextValue(wcount, wcount + 1),
            ]

        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += running.eq(~fsm.ongoing("IDLE"))
        fsm.act("IDLE",
            If(src.valid & free.source.valid & done.sink.ready,
                free.source.ready.eq(1),
                NextValue(bufaddr, self.base[2:] + (free.source.idx << log2_int(buf_words))),
                NextValue(wcount, 0),
                NextValue(icount, 0),
                NextValue(pushed, 0),
                NextValue(issued, 0),
                NextValue(in_done, 0),
                NextValue(prev, 0),
                NextValue(acc, 0),
                NextValue(trunc, 0),
                NextState("RUN"),
            )
        )
        # One input word -> one output word Cat(prev upper half, input lower half): 2-byte pad.
        fsm.act("RUN",
            NextValue(acc, acc + part),
            If(src.valid & stage.sink.ready,
                accept.eq(1),
                src.ready.eq(1),
                *push(Cat(prev, src.data[0:16])),
                NextValue(prev, src.data[16:32]),
                NextValue(icount, icount + 1),
                If(src.last,
                    NextValue(length, (icount << 2) + nb),
                    If(nb > 2, NextState("TAIL")).Else(NextState("PAD")),
                )
            )
        )
        fsm.act("TAIL",
            NextValue(acc, acc + part),
            If(stage.sink.ready,
                *push(Cat(prev, C(0, 16))),
                NextState("PAD"),
            )
        )
        # Fill up to the end of the 64-byte line: every burst is a whole L2 line (no partial line
        # write, no line fill before the write).
        fsm.act("PAD",
            NextValue(acc, acc + part),
            If(pushed[0:4] == 0,
                NextValue(in_done, 1),
                NextState("DRAIN"),
            ).Elif(stage.sink.ready,
                stage.sink.valid.eq(1),
                stage.sink.data.eq(0),
                NextValue(pushed, pushed + 1),
            )
        )
        # Done once every word is covered by a burst and every burst is acknowledged.
        fsm.act("DRAIN",
            If((issued == pushed) & writer.idle & ~stage.source.valid,
                done.sink.valid.eq(1),
                done.sink.len.eq(length),
                done.sink.err.eq(trunc),
                done.sink.csum.eq(s2),
                NextValue(self.frames, self.frames + 1),
                NextState("IDLE"),
            )
        )

# TX -----------------------------------------------------------------------------------------------

def byte_mask(n):
    """32-bit mask of the n (0..4) low bytes."""
    return Mux(n >= 4, 0xffffffff, Mux(n == 3, 0x00ffffff, Mux(n == 2, 0x0000ffff, Mux(n == 1, 0x000000ff, 0))))

class EthTxDMA(LiteXModule):
    """Descriptors must have len >= 1.

    TSO (TCP segmentation offload): the first descriptor of each frame of a large TCP segment has
    tso set and points at the segment's header (Ethernet + IPv4 without options + TCP: the template,
    the same for every frame, tso_n payload bytes follow in more descriptors), with the TCP checksum
    insertion (start 34, field 50). The engine rewrites, at their fixed frame offsets: the IP total
    length (header descriptor length - 14 + tso_n), IP ID and TCP sequence number (the segment's first
    frame, tso_first, keeps the template's, then + 1 and + tso_n per frame), the TCP flags (FIN and
    PSH cleared but in tso_last), the IP header checksum (computed), and adds the TCP length to the
    checksum: the template's checksum field holds the pseudo-header sum without it."""
    def __init__(self, axi, desc_depth=32):
        self.source = source = stream.Endpoint(eth_phy_description(32))
        self.desc   = desc = stream.SyncFIFO([
            ("addr", 32), ("len", 11), ("eof", 1),
            ("csum_start", 8), ("csum_off", 8), ("csum_en", 1),
            ("tso", 1), ("tso_first", 1), ("tso_last", 1), ("tso_n", 11)], desc_depth)
        self.frames = Signal(32)                   # Frames read (their memory can be reused).

        # # #

        slot_words = BUF_SIZE // 4
        sb = log2_int(slot_words)                  # Word index bits within a slot.

        # 2-slot frame buffer (store-and-forward, checksum patch).
        mem = Memory(32, 2*slot_words)
        wport = mem.get_port(write_capable=True, we_granularity=8)
        rport = mem.get_port(has_re=True)
        self.specials += mem, wport, rport
        self.wport, self.rport = wport, rport

        slot_full = Signal(2)
        slot_len  = Array([Signal(12) for _ in range(2)])
        wslot     = Signal()
        rslot     = Signal()
        slot_set  = Signal()
        slot_clr  = Signal()
        self.sync += slot_full.eq((slot_full | Mux(slot_set, 1 << wslot, 0)) & ~Mux(slot_clr, 1 << rslot, 0))

        # Reader: bursts covering each descriptor; per-descriptor info for the unpacker.
        reader = AXIBurstReader(axi, fifo_depth=2*BURST)
        self.reader = reader
        meta = stream.SyncFIFO([("off", 2), ("len", 11), ("eof", 1),
            ("csum_start", 8), ("csum_off", 8), ("csum_en", 1),
            ("tso", 1), ("tso_first", 1), ("tso_last", 1), ("tso_n", 11)], 4)
        self.meta = meta
        rd_addr = Signal(30)
        rd_left = Signal(10)
        rd_busy = Signal()
        take    = Signal()
        to_line = Signal(5)
        self.comb += [
            to_line.eq(BURST - rd_addr[0:4]),
            reader.cmd.valid.eq(rd_busy),
            reader.cmd.addr.eq(rd_addr),
            reader.cmd.n.eq(Mux(rd_left < to_line, rd_left, to_line)),
            take.eq(~rd_busy & desc.source.valid & meta.sink.ready),
            desc.source.ready.eq(take),
            meta.sink.valid.eq(take),
            meta.sink.off.eq(desc.source.addr[0:2]),
            meta.sink.len.eq(desc.source.len),
            meta.sink.eof.eq(desc.source.eof),
            meta.sink.csum_start.eq(desc.source.csum_start),
            meta.sink.csum_off.eq(desc.source.csum_off),
            meta.sink.csum_en.eq(desc.source.csum_en),
            meta.sink.tso.eq(desc.source.tso),
            meta.sink.tso_first.eq(desc.source.tso_first),
            meta.sink.tso_last.eq(desc.source.tso_last),
            meta.sink.tso_n.eq(desc.source.tso_n),
        ]
        self.sync += [
            If(rd_busy,
                If(reader.cmd.ready,
                    rd_addr.eq(rd_addr + reader.cmd.n),
                    rd_left.eq(rd_left - reader.cmd.n),
                    If(rd_left == reader.cmd.n, rd_busy.eq(0)),
                )
            ).Elif(take,
                rd_addr.eq(desc.source.addr[2:]),
                rd_left.eq((desc.source.addr[0:2] + desc.source.len + 3) >> 2),
                rd_busy.eq(1),
            )
        ]

        # Unpacker: the bytes of each read word that belong to the descriptor.
        m     = meta.source
        first = Signal(reset=1)                    # Next word is the descriptor's first one.
        left  = Signal(11)                         # Descriptor bytes not yet unpacked.
        start = Signal(2)
        avail = Signal(3)
        rem   = Signal(11)
        nbyt  = Signal(3)
        din   = Signal(32)
        self.comb += [
            start.eq(Mux(first, m.off, 0)),
            avail.eq(4 - start),
            rem.eq(Mux(first, m.len, left)),
            nbyt.eq(Mux(rem < avail, rem, avail)),
            Case(start, {i: din.eq(reader.source.data[8*i:]) for i in range(4)}),
        ]

        # Packer: 8-byte accumulator -> 32-bit words in the frame buffer.
        acc    = Signal(64)
        cnt    = Signal(4)                         # Bytes in acc (0..7).
        widx   = Signal(10)
        flen   = Signal(12)
        cs_start = Signal(8)
        cs_off   = Signal(8)
        cs_en    = Signal()
        cs_acc   = Signal(32)
        fire   = Signal()
        acc_sh = Signal(64)
        cnt_sh = Signal(4)
        din_m  = Signal(32)
        ins    = Signal(64)
        self.comb += [
            fire.eq(cnt >= 4),
            acc_sh.eq(Mux(fire, acc[32:], acc)),
            cnt_sh.eq(Mux(fire, cnt - 4, cnt)),
            din_m.eq(din & byte_mask(nbyt)),
            Case(cnt_sh[0:2], {i: ins.eq(din_m << (8*i)) for i in range(4)}),
        ]

        # TSO: the word written (frame bytes 4*widx..+3, little-endian lanes) with the frame's fields.
        tso       = Signal()
        tso_first = Signal()
        tso_last  = Signal()
        tso_n     = Signal(11)
        tso_tot   = Signal(16)                     # IP total length.
        tso_id    = Signal(16)                     # IP ID of the frame (not the first).
        tso_seq   = Signal(32)                     # TCP sequence number of the frame (not the first).
        tso_adv   = Signal()
        ip_acc    = Signal(20)                     # IP header sum without its checksum field.
        wword     = Signal()
        w  = acc[:32]
        wd = Signal(32)
        self.comb += [
            wd.eq(w),
            If(tso,
                If(widx == 4,                       # Bytes 16-19: total length, ID.
                    wd.eq(Cat(tso_tot[8:16], tso_tot[0:8],
                              Mux(tso_first, w[16:24], tso_id[8:16]), Mux(tso_first, w[24:32], tso_id[0:8])))
                ).Elif(widx == 9,                   # Bytes 38-39: sequence number (high half).
                    wd.eq(Cat(w[0:16], Mux(tso_first, w[16:24], tso_seq[24:32]),
                                       Mux(tso_first, w[24:32], tso_seq[16:24])))
                ).Elif(widx == 10,                  # Bytes 40-41: sequence number (low half).
                    wd.eq(Cat(Mux(tso_first, w[0:8], tso_seq[8:16]), Mux(tso_first, w[8:16], tso_seq[0:8]),
                              w[16:32]))
                ).Elif(widx == 11,                  # Byte 47: flags.
                    wd.eq(Cat(w[0:24], Mux(tso_last, w[24:32], w[24:32] & 0xf6)))
                )
            )
        ]
        self.sync += [
            If(wword & tso & tso_first,             # The segment's first frame: the template's values.
                If(widx == 4,  tso_id.eq(Cat(w[24:32], w[16:24]))),
                If(widx == 9,  tso_seq[16:32].eq(Cat(w[24:32], w[16:24]))),
                If(widx == 10, tso_seq[0:16].eq(Cat(w[8:16], w[0:8]))),
            ),
            If(tso_adv,
                tso_id.eq(tso_id + 1),
                tso_seq.eq(tso_seq + tso_n),
            ),
        ]
        # IP header (bytes 14-33) halfwords but the checksum field (bytes 24-25).
        ip_lo = Signal(16)
        ip_hi = Signal(16)
        self.comb += [
            ip_lo.eq(Mux((widx == 4) | (widx == 5) | (widx == 7) | (widx == 8), wd[0:16], 0)),
            ip_hi.eq(Mux((widx >= 3) & (widx <= 7), wd[16:32], 0)),
        ]
        i1, i2, ifold = fold16(ip_acc)
        self.comb += ifold
        tcp_len = Signal(16)
        self.comb += tcp_len.eq(tso_tot - 20)

        # Checksum of the word being written (frame bytes 4*widx..+3) from cs_start on.
        w_lo = Signal(16)
        w_hi = Signal(16)
        boff = Signal(12)
        self.comb += [
            boff.eq(widx << 2),
            w_lo.eq(Mux(boff >= cs_start, wd[0:16], 0)),
            w_hi.eq(Mux(boff + 2 >= cs_start, wd[16:32], 0)),
        ]
        s1, s2, fold = fold16(cs_acc)
        self.comb += fold
        csum = Signal(16)
        self.comb += csum.eq(Mux(s2 == 0xffff, 0xffff, ~s2))
        patch_idx = Signal(sb)
        self.comb += patch_idx.eq(cs_off[2:])

        def write_word():
            return [
                wport.adr.eq(Cat(widx[:sb], wslot)),
                wport.dat_w.eq(wd),
                wport.we.eq(0xf),
                wword.eq(1),
                NextValue(widx, widx + 1),
                NextValue(cs_acc, cs_acc + w_lo + w_hi),
                NextValue(ip_acc, ip_acc + ip_lo + ip_hi),
            ]

        def frame_done():
            return [
                slot_set.eq(1),
                NextValue(slot_len[wslot], flen),
                NextValue(wslot, ~wslot),
                NextValue(self.frames, self.frames + 1),
                NextState("WAIT_SLOT"),
            ]

        fsm = FSM(reset_state="WAIT_SLOT")
        self.fsm = fsm
        fsm.act("WAIT_SLOT",
            If(~(slot_full >> wslot)[0],
                NextValue(widx, 0), NextValue(flen, 0), NextValue(cs_acc, 0), NextValue(ip_acc, 0),
                NextValue(acc, 0), NextValue(cnt, 0),
                NextState("FILL"),
            )
        )
        fsm.act("FILL",
            If(fire, *write_word()),
            If(reader.source.valid & m.valid,
                reader.source.ready.eq(1),
                If(first & (flen == 0),
                    NextValue(cs_start, m.csum_start),
                    NextValue(cs_off,   m.csum_off),
                    NextValue(cs_en,    m.csum_en),
                    NextValue(tso,       m.tso),
                    NextValue(tso_first, m.tso_first),
                    NextValue(tso_last,  m.tso_last),
                    NextValue(tso_n,     m.tso_n),
                    NextValue(tso_tot,   m.len + m.tso_n - 14),
                ),
                NextValue(acc, acc_sh | ins),
                NextValue(cnt, cnt_sh + nbyt),
                NextValue(flen, flen + nbyt),
                If(rem == nbyt,
                    m.ready.eq(1),
                    NextValue(first, 1),
                    If(m.eof, NextState("FLUSH")),
                ).Else(
                    NextValue(first, 0),
                    NextValue(left, rem - nbyt),
                )
            ).Else(
                NextValue(acc, acc_sh),
                NextValue(cnt, cnt_sh),
            )
        )
        fsm.act("FLUSH",
            If(cnt != 0,
                *write_word(),
                NextValue(acc, acc[32:]),
                NextValue(cnt, Mux(cnt >= 4, cnt - 4, 0)),
            ).Elif(tso,
                NextState("TSO_SUM"),
            ).Else(
                NextState("PATCH"),
            )
        )
        fsm.act("TSO_SUM",                          # TCP length (memory order) into the checksum.
            NextValue(cs_acc, cs_acc + Cat(tcp_len[8:16], tcp_len[0:8])),
            NextState("PATCH"),
        )
        fsm.act("PATCH",
            If(cs_en,
                wport.adr.eq(Cat(patch_idx, wslot)),
                wport.dat_w.eq(Cat(csum, csum)),
                wport.we.eq(Mux(cs_off[1], 0b1100, 0b0011)),
            ),
            If(tso,
                NextState("PATCH_IP"),
            ).Else(
                *frame_done()
            )
        )
        fsm.act("PATCH_IP",                         # IP header checksum (bytes 24-25: word 6, lanes 0-1).
            wport.adr.eq(Cat(Constant(6, sb), wslot)),
            wport.dat_w.eq(Cat(~i2, ~i2)),
            wport.we.eq(0b0011),
            tso_adv.eq(1),
            *frame_done()
        )

        # Sender: frame buffer -> MAC, one word per cycle.
        ridx      = Signal(10)
        out_valid = Signal()
        out_last  = Signal()
        out_be    = Signal(4)
        rlen      = Signal(12)
        rwords    = Signal(10)
        sending   = Signal()
        re        = Signal()
        last_be   = Signal(4)
        self.comb += [
            rlen.eq(slot_len[rslot]),
            rwords.eq((rlen + 3) >> 2),
            sending.eq((slot_full >> rslot)[0]),
            re.eq(~out_valid | source.ready),
            rport.re.eq(re),
            rport.adr.eq(Cat(ridx[:sb], rslot)),
            source.valid.eq(out_valid),
            source.data.eq(rport.dat_r),
            source.last.eq(out_last),
            source.be.eq(Mux(out_last, out_be, 0b1111)),
            Case(rlen[0:2], {0: last_be.eq(0b1111), 1: last_be.eq(0b0001),
                             2: last_be.eq(0b0011), 3: last_be.eq(0b0111)}),
            slot_clr.eq(source.valid & source.ready & source.last),
        ]
        self.sync += [
            If(slot_clr,
                ridx.eq(0),
                out_valid.eq(0),
                rslot.eq(~rslot),
            ).Elif(re,
                If(sending & (ridx < rwords),
                    ridx.eq(ridx + 1),
                    out_valid.eq(1),
                    out_last.eq(ridx + 1 == rwords),
                    out_be.eq(last_be),
                ).Else(
                    out_valid.eq(0),
                )
            ),
        ]

# MAC + DMA ----------------------------------------------------------------------------------------

class EthDMA(LiteXModule):
    """LiteEth MAC core + RX/TX DMA. rx_bus/tx_bus go on the coherent DMA bus. The caller renames
    the eth_tx/eth_rx clock domains to the PHY's. fastpath: received frames go through
    rx.frames_out / rx.frames_in, and fast_tx frames are transmitted between the TX DMA's frames
    (NAT fast path, natfast.py). xbar: the MAC core (core.source / core.sink) and the DMA side
    (mac_rx / mac_tx) are left unconnected, for PortSwap."""
    def __init__(self, phy, nbufs=128, fastpath=False, rx_fifo_words=2048, xbar=False):
        from liteeth.mac.core import LiteEthMACCore
        self.rx_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="w")
        self.tx_bus = AXIInterface(data_width=32, address_width=32, id_width=1, mode="r")
        self.nbufs  = nbufs

        self.core = core = LiteEthMACCore(phy, dw=32, with_preamble_crc=True, with_padding=True,
            with_store_and_forward=False)
        self.rx = rx = EthRxDMA(self.rx_bus, nbufs=nbufs, fifo_words=rx_fifo_words, split=fastpath)
        self.tx = tx = EthTxDMA(self.tx_bus)
        self.mac_rx = stream.Endpoint(eth_phy_description(32))     # Frames for the RX side.
        self.mac_tx = stream.Endpoint(eth_phy_description(32))     # Frames from the TX side.
        self.comb += self.mac_rx.connect(rx.sink)
        if fastpath:
            from litex.soc.interconnect.packet import Arbiter
            self.fast_tx = stream.Endpoint(eth_phy_description(32))
            self.tx_arbiter = Arbiter([tx.source, self.fast_tx], self.mac_tx)
        else:
            self.comb += tx.source.connect(self.mac_tx)
        if not xbar:
            self.comb += [core.source.connect(self.mac_rx), self.mac_tx.connect(core.sink)]

        # CSRs.
        self._rx_base  = CSRStorage(32, description="RX buffer area (byte address, 2 KB aligned).")
        self._rx_free  = CSRStorage(16, description="Write: give buffer index to the engine.")
        self._rx_done  = CSRStatus(fields=[
            CSRField("len",   size=12, offset=0,  description="Frame length (bytes, no pad/CRC)."),
            CSRField("err",   size=1,  offset=12, description="Frame truncated."),
            CSRField("valid", size=1,  offset=15, description="An entry is available."),
            CSRField("csum",  size=16, offset=16, description="One's complement sum from byte 14."),
        ], description="Oldest received frame (buffers are used in the order given).")
        self._rx_pop   = CSRStorage(1, description="Write: release the rx_done entry.")
        self._rx_drops = CSRStatus(32, description="Frames dropped (error or no room).")
        self._rx_errors = CSRStatus(32, description="Frames with an error (CRC...), dropped.")
        self._tx_addr  = CSRStorage(32, description="TX descriptor byte address.")
        self._tx_csum  = CSRStorage(fields=[
            CSRField("start", size=8, offset=0,  description="Checksum from this frame offset (even)."),
            CSRField("off",   size=8, offset=8,  description="Checksum field frame offset (even)."),
            CSRField("en",    size=1, offset=16, description="Insert the checksum."),
            CSRField("tso",   size=1, offset=17, description="TSO frame (header: the segment's template)."),
            CSRField("first", size=1, offset=18, description="TSO: the segment's first frame."),
            CSRField("last",  size=1, offset=19, description="TSO: the segment's last frame (FIN, PSH kept)."),
            CSRField("n",     size=11, offset=20, description="TSO: TCP payload bytes of the frame."),
        ], description="Checksum / TSO control of the next frame's descriptors.")
        self._tx_len   = CSRStorage(fields=[
            CSRField("len",  size=11, offset=0),
            CSRField("last", size=1,  offset=15, description="Last descriptor of the frame."),
        ], description="Write: queue the descriptor (tx_addr, len, tx_csum).")
        self._tx_space = CSRStatus(8,  description="Free descriptor entries.")
        self._tx_done  = CSRStatus(32, description="Frames read from memory (wrapping count).")

        level = Signal(8)
        self.comb += [
            rx.base.eq(self._rx_base.storage),
            rx.free.sink.valid.eq(self._rx_free.re),
            rx.free.sink.idx.eq(self._rx_free.storage),
            self._rx_done.fields.len.eq(rx.done.source.len),
            self._rx_done.fields.err.eq(rx.done.source.err),
            self._rx_done.fields.valid.eq(rx.done.source.valid),
            self._rx_done.fields.csum.eq(rx.done.source.csum),
            rx.done.source.ready.eq(self._rx_pop.re),
            self._rx_drops.status.eq(rx.drops),
            self._rx_errors.status.eq(rx.errors),
            tx.desc.sink.valid.eq(self._tx_len.re),
            tx.desc.sink.addr.eq(self._tx_addr.storage),
            tx.desc.sink.len.eq(self._tx_len.fields.len),
            tx.desc.sink.eof.eq(self._tx_len.fields.last),
            tx.desc.sink.csum_start.eq(self._tx_csum.fields.start),
            tx.desc.sink.csum_off.eq(self._tx_csum.fields.off),
            tx.desc.sink.csum_en.eq(self._tx_csum.fields.en),
            tx.desc.sink.tso.eq(self._tx_csum.fields.tso),
            tx.desc.sink.tso_first.eq(self._tx_csum.fields.first),
            tx.desc.sink.tso_last.eq(self._tx_csum.fields.last),
            tx.desc.sink.tso_n.eq(self._tx_csum.fields.n),
            self._tx_space.status.eq(32 - tx.desc.level),
            self._tx_done.status.eq(tx.frames),
        ]


class PortSwap(LiteXModule):
    """Crossbar between the two PHYs' MAC cores and the two MACs' DMA sides (sys domain, after the
    cores' clock domain crossings), CSR "ethswap": with swap set, PHY 0's frames go to ethdma1 and
    ethdma1's to PHY 0, PHY 1 <-> ethdma0. The router's roles (ethdma0 LAN, ethdma1 WAN: their buffer
    counts, FIFO sizes and the NAT fast path's directions differ) then follow the cables; the
    firmware finds where the upstream is and sets it. Changed only when the ports are re-assigned
    (a frame in flight at that moment is lost)."""
    def __init__(self, dmas):
        self._swap = CSRStorage(1, description="PHY 0 <-> ethdma1, PHY 1 <-> ethdma0.")
        sw = Signal()
        self.sync += sw.eq(self._swap.storage)
        core = [d.core for d in dmas]

        def fwd(dst, a, b):     # dst (an endpoint's sink side) <- a, or b when swapped (not ready).
            return [dst.valid.eq(Mux(sw, b.valid, a.valid)), dst.first.eq(Mux(sw, b.first, a.first)),
                    dst.last.eq(Mux(sw, b.last, a.last)),
                    dst.payload.raw_bits().eq(Mux(sw, b.payload.raw_bits(), a.payload.raw_bits()))]
        for i in range(2):
            self.comb += fwd(dmas[i].mac_rx, core[i].source, core[1 - i].source)     # PHY -> DMA
            self.comb += core[i].source.ready.eq(Mux(sw, dmas[1 - i].mac_rx.ready, dmas[i].mac_rx.ready))
            self.comb += fwd(core[i].sink, dmas[i].mac_tx, dmas[1 - i].mac_tx)       # DMA -> PHY
            self.comb += dmas[i].mac_tx.ready.eq(Mux(sw, core[1 - i].sink.ready, core[i].sink.ready))
