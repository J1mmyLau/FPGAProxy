#
# ChaCha20-Poly1305 AEAD engine with DMA (RFC 8439): the engine reads its input from and writes its
# output to main memory through the CPU's coherent DMA port, so the CPU only programs addresses.
#
#   INIT    key/nonce (CSRs) -> one-time Poly1305 key, block counter := CTR.
#   AAD     authenticate LENGTH bytes at SRC (zero padded to 16 bytes).
#   UPDATE  read LENGTH bytes at SRC, XOR the keystream, write them at DST (in place allowed),
#           authenticate the ciphertext. Any length; segments are multiples of 64 bytes except the
#           last one.
#   FINAL   authenticate the lengths block, TAG := tag.
#
# SRC/DST are byte addresses, any alignment (realign.py); bytes outside [DST, DST + LENGTH) are not
# written (byte enables). Pipelining: reads are prefetched (up to 32 in flight), results are
# queued for the writer, the next keystream block is computed while the current one is used.
# The command completes (busy = 0) only once all its writes have been acknowledged.

from migen import *
from migen.genlib.fifo import SyncFIFO

from litex.gen import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.axi import AXIInterface
from litex.soc.interconnect.csr import CSRStorage, CSRStatus, CSRField

from axidma import BURST, AXIBurstWriter, AXIBurstReader

from crypto.chacha20poly1305 import ChaCha20Block, Poly1305, OP_INIT, OP_AAD, OP_UPDATE, OP_FINAL
from crypto.realign import SGReader, WriteAligner, words_for

class ChaCha20Poly1305DMACore(LiteXModule):
    def __init__(self, rd_bus, wr_bus, stats=False):
        aw = 30                            # Word addresses.

        # Command interface.
        self.key     = [Signal(32) for _ in range(8)]
        self.nonce   = [Signal(32) for _ in range(3)]
        self.ctr     = Signal(32)
        self.src     = Signal(32)          # Byte address.
        self.dst     = Signal(32)
        self.length  = Signal(16)          # Bytes.
        self.op      = Signal(3)
        self.decrypt = Signal()
        self.auto    = Signal()            # UPDATE: INIT before, FINAL after (whole AEAD, no AAD).
        self.sg      = Signal()            # UPDATE: the source is the descriptors queued in sgr.desc.
        self.start   = Signal()
        self.busy    = Signal()
        self.tag     = Signal(128)

        # # #

        self.reader = reader = AXIBurstReader(rd_bus, fifo_depth=4*BURST)   # (4 bursts in flight.)
        self.writer = writer = AXIBurstWriter(wr_bus, with_strb=True)
        wfifo = stream.SyncFIFO([("data", 32), ("strb", 4)], 2*BURST)
        self.wfifo = wfifo
        self.comb += wfifo.source.connect(writer.data)
        # Byte alignment: the core sees the byte streams at SRC / DST as words.
        self.sgr = sgr = SGReader(reader)
        self.wal = wal = WriteAligner()
        self.comb += wal.source.connect(wfifo.sink)
        rsrc = sgr.source

        self.chacha = chacha = ChaCha20Block()
        self.poly   = poly   = Poly1305()
        self.comb += [
            [chacha.key[i].eq(self.key[i])     for i in range(8)],
            [chacha.nonce[i].eq(self.nonce[i]) for i in range(3)],
            self.tag.eq(poly.tag),
        ]

        blk_ctr   = Signal(32)
        aad_total = Signal(32)
        msg_total = Signal(32)
        cmd_len   = Signal(16)
        cmd_src   = Signal(aw)             # Word addresses.
        cmd_dst   = Signal(aw)
        nwords    = Signal(15)             # Words of the byte stream.
        nmem      = Signal(15)             # Memory words written (DST alignment).
        widx      = Signal(15)             # Words processed.
        kidx      = Signal(4)
        ks_cur    = [Signal(32) for _ in range(16)]
        ks_valid  = Signal()               # ks_cur holds the keystream of the current block.
        ks_held   = Signal()               # chacha's output holds the next block (not taken yet).
        ks_words  = Signal(16)             # Words of the segment covered by the blocks started.
        blk       = [Signal(32) for _ in range(4)]
        bidx      = Signal(2)
        is_update = Signal()
        is_dec    = Signal()
        use_ctr0  = Signal()
        reading   = Signal()               # Read prefetch enabled.
        auto_mode = Signal()
        w_pushed  = Signal(15)             # Output words queued for the writer.
        w_issued  = Signal(15)             # Output words covered by a write burst.

        self.comb += chacha.counter.eq(Mux(use_ctr0, 0, blk_ctr))

        # Reads: prefetched by the SG reader (bursts within 64-byte lines) while `reading`.
        self.comb += sgr.enable.eq(reading)

        # Write bursts: a whole line once queued, the rest of the command at its end.
        wr_addr = Signal(aw)
        wr_line = Signal(5)
        wr_avail = Signal(15)
        self.comb += [
            wr_addr.eq(cmd_dst + w_issued),
            wr_line.eq(BURST - wr_addr[0:4]),
            wr_avail.eq(w_pushed - w_issued),
            writer.cmd.valid.eq((wr_avail >= wr_line) | ((w_pushed == nmem) & is_update & (wr_avail != 0))),
            writer.cmd.addr.eq(wr_addr),
            writer.cmd.n.eq(Mux(wr_avail < wr_line, wr_avail, wr_line)),
        ]
        self.sync += If(writer.cmd.valid & writer.cmd.ready, w_issued.eq(w_issued + writer.cmd.n))


        self.sync += If(wfifo.sink.valid & wfifo.sink.ready, w_pushed.eq(w_pushed + 1))

        # Valid-byte mask of the current word.
        rem   = Signal(17)
        bmask = Signal(32)
        be    = Signal(4)
        self.comb += [
            rem.eq(cmd_len - (widx << 2)),
            If(rem >= 4, bmask.eq(0xffffffff), be.eq(0xf)
            ).Elif(rem == 3, bmask.eq(0x00ffffff), be.eq(0x7)
            ).Elif(rem == 2, bmask.eq(0x0000ffff), be.eq(0x3)
            ).Else(bmask.eq(0x000000ff), be.eq(0x1)),
        ]
        din      = Signal(32)
        dout     = Signal(32)
        mac_word = Signal(32)
        self.comb += [
            din.eq(rsrc.data),
            dout.eq(din ^ Array(ks_cur)[kidx]),
            mac_word.eq(Mux(is_update & ~is_dec, dout, din) & bmask),
            wal.sink.data.eq(dout),
            wal.sink.strb.eq(be),
            wal.sink.last.eq(widx + 1 == nwords),
        ]

        word_go = Signal()                 # WORD: a word is taken this cycle.
        self.comb += word_go.eq(rsrc.valid & (~is_update | (ks_valid & wal.sink.ready)))

        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += self.busy.eq(~fsm.ongoing("IDLE"))
        cmd_start = Signal()
        self.comb += [
            cmd_start.eq(fsm.ongoing("IDLE") & self.start),
            sgr.start.eq(cmd_start), sgr.sg.eq(self.sg & (self.op == OP_UPDATE)),
            sgr.src.eq(self.src), sgr.length.eq(self.length),
            wal.start.eq(cmd_start), wal.shift.eq(self.dst[0:2]),
        ]
        fsm.act("IDLE",
            If(self.start,
                NextValue(cmd_len, self.length),
                NextValue(nmem, words_for(self.dst[0:2], self.length)),
                NextValue(cmd_src, self.src[2:]),
                NextValue(cmd_dst, self.dst[2:]),
                NextValue(nwords, (self.length + 3) >> 2),
                NextValue(widx, 0),
                NextValue(bidx, 0),
                NextValue(kidx, 0),
                NextValue(is_dec, self.decrypt),
                NextValue(is_update, self.op == OP_UPDATE),
                NextValue(w_pushed, 0),
                NextValue(w_issued, 0),
                NextValue(auto_mode, self.auto & (self.op == OP_UPDATE)),
                [NextValue(blk[i], 0) for i in range(4)],
                Case(self.op, {
                    OP_INIT:   [NextValue(use_ctr0, 1), NextState("INIT_KS")],
                    OP_AAD:    [NextValue(aad_total, aad_total + self.length),
                                If(self.length != 0, NextValue(reading, 1), NextState("WORD"))],
                    OP_UPDATE: If(self.auto,
                                   NextValue(use_ctr0, 1), NextState("INIT_KS")
                               ).Else(
                                   NextValue(msg_total, msg_total + self.length),
                                   If(self.length != 0, NextValue(reading, 1), NextState("UPD_KS"))
                               ),
                    OP_FINAL:  NextState("FIN_LEN"),
                    "default": NextState("IDLE"),
                })
            )
        )
        # INIT: block 0 -> Poly1305 key; keystream state reset.
        fsm.act("INIT_KS", chacha.start.eq(1), NextState("INIT_WAIT"))
        fsm.act("INIT_WAIT",
            If(chacha.done,
                poly.key.eq(Cat(*chacha.ks[0:8])),
                poly.load.eq(1),
                NextValue(use_ctr0, 0),
                NextValue(blk_ctr, self.ctr),
                NextValue(ks_valid, 0),
                NextValue(aad_total, 0),
                If(auto_mode,
                    # Whole AEAD: the message follows directly.
                    NextValue(msg_total, cmd_len),
                    If(cmd_len != 0, NextValue(reading, 1), NextState("UPD_KS")).Else(NextState("FIN_LEN")),
                ).Else(
                    NextValue(msg_total, 0),
                    NextState("IDLE"),
                ),
            )
        )
        # UPDATE: start the first keystream block of this segment.
        fsm.act("UPD_KS",
            If(~chacha.busy,
                chacha.start.eq(1),
                NextValue(blk_ctr, blk_ctr + 1),
                NextValue(ks_words, 16),
                NextValue(ks_held, 0),
                NextValue(ks_valid, 0),
                NextValue(kidx, 0),
                NextState("WORD"),
            )
        )
        # One word per cycle when the input word, keystream and writer FIFO are available.
        fsm.act("WORD",
            If(word_go,
                rsrc.ready.eq(1),
                If(is_update, wal.sink.valid.eq(1)),
                Case(bidx, {i: NextValue(blk[i], mac_word) for i in range(4)}),
                NextValue(bidx, bidx + 1),
                NextValue(widx, widx + 1),
                NextValue(kidx, kidx + 1),
                If((bidx == 3) | (widx + 1 == nwords), NextState("MAC")),
            )
        )
        fsm.act("MAC",
            If(poly.ready,
                poly.blk.eq(Cat(*blk)),
                poly.blk_valid.eq(1),
                NextValue(bidx, 0),
                [NextValue(blk[i], 0) for i in range(4)],
                If(widx == nwords, NextValue(reading, 0), NextState("DRAIN")).Else(NextState("WORD")),
            )
        )
        # Wait for Poly1305 and for all writes to be acknowledged (coherent memory up to date).
        fsm.act("DRAIN",
            If(poly.ready & (w_issued == w_pushed) & writer.idle & ~wfifo.source.valid & ~wal.busy & ~chacha.busy,
                If(auto_mode, NextState("FIN_LEN")).Else(NextState("IDLE")))
        )
        fsm.act("FIN_LEN",
            If(poly.ready,
                poly.blk.eq(Cat(aad_total, C(0, 32), msg_total, C(0, 32))),
                poly.blk_valid.eq(1),
                NextState("FIN_TAG"),
            )
        )
        fsm.act("FIN_TAG", If(poly.ready, poly.finish.eq(1), NextState("FIN_WAIT")))
        fsm.act("FIN_WAIT", If(poly.ready, NextValue(auto_mode, 0), NextState("IDLE")))

        # Keystream, double-buffered: ks_cur is the block in use; the ChaCha20 core computes the
        # next one meanwhile (41 cycles, the word loop takes >= 16 + the Poly1305 waits) and holds
        # it in its output (ks_held) until the last word of the current block is taken. Blocks are
        # started only for words of this segment (blk_ctr: the next block to start).
        fresh   = Signal()
        last_w  = Signal()
        ks_take = Signal()
        ks_go   = Signal()
        self.comb += [
            fresh.eq(chacha.done & ~use_ctr0),
            last_w.eq(fsm.ongoing("WORD") & word_go & is_update & (kidx == 15)),
            ks_take.eq((fresh & (~ks_valid | last_w)) | (last_w & ks_held)),
            ks_go.eq(ks_take & (ks_words < nwords)),
            If(ks_go, chacha.start.eq(1)),
        ]
        self.sync += [
            If(ks_take,
                [ks_cur[i].eq(chacha.ks[i]) for i in range(16)],
                ks_valid.eq(1),
                ks_held.eq(0),
            ).Elif(fresh,
                ks_held.eq(1),
            ).Elif(last_w,
                ks_valid.eq(0),
            ),
            If(ks_go, blk_ctr.eq(blk_ctr + 1), ks_words.eq(ks_words + 16)),
        ]

        # Statistics (simulation builds): busy cycles, and where the word loop waits.
        if stats:
            self.st_busy, self.st_in, self.st_ks, self.st_out, self.st_mac, self.st_drain = \
                st = [Signal(32) for _ in range(6)]
            word = fsm.ongoing("WORD")
            self.sync += [
                If(self.busy, st[0].eq(st[0] + 1)),
                If(word & ~rsrc.valid, st[1].eq(st[1] + 1)),
                If(word & rsrc.valid & is_update & ~ks_valid, st[2].eq(st[2] + 1)),
                If(word & rsrc.valid & is_update & ks_valid & ~wal.sink.ready, st[3].eq(st[3] + 1)),
                If(fsm.ongoing("MAC") & ~poly.ready, st[4].eq(st[4] + 1)),
                If(fsm.ongoing("DRAIN"), st[5].eq(st[5] + 1)),
            ]

class ChaCha20Poly1305DMA(LiteXModule):
    """CSR-controlled engine; rd_bus/wr_bus must be added as masters of the (coherent) DMA bus."""
    def __init__(self, address_width=32, stats=False):
        self.rd_bus = AXIInterface(data_width=32, address_width=address_width, id_width=1, mode="r")
        self.wr_bus = AXIInterface(data_width=32, address_width=address_width, id_width=1, mode="w")
        self.core = core = ChaCha20Poly1305DMACore(self.rd_bus, self.wr_bus, stats=stats)
        if stats:   # Cycles: busy; word loop waiting for input / keystream / output room; Poly1305; drain.
            for n in ("busy", "in", "ks", "out", "mac", "drain"):
                c = CSRStatus(32, name=f"st_{n}")
                setattr(self, f"_st_{n}", c)
                self.comb += c.status.eq(getattr(core, f"st_{n}"))

        key_csrs   = [CSRStorage(32, name=f"key{i}",   description=f"Key word {i} (LE).") for i in range(8)]
        nonce_csrs = [CSRStorage(32, name=f"nonce{i}", description=f"Nonce word {i} (LE).") for i in range(3)]
        self._ctr     = CSRStorage(32, reset=1, description="Initial block counter for UPDATE (AEAD: 1).")
        self._src     = CSRStorage(32, description="Source byte address (any alignment).")
        self._dst     = CSRStorage(32, description="Destination byte address (any alignment).")
        self._length  = CSRStorage(16, description="Length in bytes (UPDATE: multiple of 64 except last).")
        self._control = CSRStorage(fields=[
            CSRField("op",      size=3, offset=0, description="1:INIT 2:AAD 3:UPDATE 4:FINAL"),
            CSRField("decrypt", size=1, offset=4, description="UPDATE authenticates the input."),
            CSRField("auto",    size=1, offset=5, description="UPDATE: INIT before and FINAL after."),
            CSRField("sg",      size=1, offset=7, description="UPDATE: source = the queued descriptors."),
        ], description="Writing starts the command.")
        self._status  = CSRStatus(fields=[CSRField("busy", size=1, offset=0)])
        tag_csrs      = [CSRStatus(32, name=f"tag{i}", description=f"Tag word {i} (LE).") for i in range(4)]
        for i, csr in enumerate(key_csrs):   setattr(self, f"_key{i}",   csr)
        for i, csr in enumerate(nonce_csrs): setattr(self, f"_nonce{i}", csr)
        for i, csr in enumerate(tag_csrs):   setattr(self, f"_tag{i}",   csr)
        self._sg_addr = CSRStorage(32, description="Source descriptor: byte address (any alignment).")
        self._sg_len  = CSRStorage(16, description="Write: queue the descriptor (sg_addr, this length).")
        self._sg_space = CSRStatus(8, description="Free descriptor entries.")

        self.comb += [
            [core.key[i].eq(key_csrs[i].storage)     for i in range(8)],
            [core.nonce[i].eq(nonce_csrs[i].storage) for i in range(3)],
            core.ctr.eq(self._ctr.storage),
            core.src.eq(self._src.storage),
            core.dst.eq(self._dst.storage),
            core.length.eq(self._length.storage),
            core.op.eq(self._control.fields.op),
            core.decrypt.eq(self._control.fields.decrypt),
            core.auto.eq(self._control.fields.auto),
            core.sg.eq(self._control.fields.sg),
            core.sgr.desc.sink.valid.eq(self._sg_len.re),
            core.sgr.desc.sink.addr.eq(self._sg_addr.storage),
            core.sgr.desc.sink.len.eq(self._sg_len.storage),
            self._sg_space.status.eq(16 - core.sgr.desc.level),
            core.start.eq(self._control.re),
            self._status.fields.busy.eq(core.busy),
            [tag_csrs[i].status.eq(core.tag[32*i:32*(i+1)]) for i in range(4)],
        ]
