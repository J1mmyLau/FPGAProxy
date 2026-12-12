#
# AES-GCM AEAD engine with DMA (SP 800-38D, 96-bit nonces, AES-128/256), same command model as the
# ChaCha20-Poly1305 engine (chacha20poly1305_dma.py):
#
#   INIT    key/nonce (CSRs): H := E(0), E(J0) kept for the tag, counter := 2, GHASH := 0.
#   AAD     authenticate LENGTH bytes at SRC (zero padded to 16 bytes).
#   UPDATE  read LENGTH bytes at SRC, XOR the CTR keystream, write them at DST (in place allowed),
#           authenticate the ciphertext. Any length; segments are multiples of 16 bytes except the
#           last one.
#   FINAL   authenticate the lengths block, TAG := GHASH ^ E(J0).
#   UPDATE with `auto`: INIT before and FINAL after (a whole AEAD without AAD, one command).
#
# SRC/DST: byte addresses, any alignment (realign.py). The next keystream block is computed while the
# current one is used, GHASH of a block runs while the next one streams in (AES 11/15 cycles,
# GHASH 16 cycles per 16-byte block).

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.axi import AXIInterface
from litex.soc.interconnect.csr import CSRStorage, CSRStatus, CSRField

from axidma import BURST, AXIBurstWriter, AXIBurstReader

from crypto.aesgcm import AESCore, GHASH8
from crypto.chacha20poly1305 import OP_INIT, OP_AAD, OP_UPDATE, OP_FINAL
from crypto.realign import SGReader, WriteAligner, words_for

def _bswap32(s):
    return Cat(s[24:32], s[16:24], s[8:16], s[0:8])

class AESGCMDMACore(LiteXModule):
    def __init__(self, rd_bus, wr_bus):
        aw = 30

        self.key     = [Signal(32) for _ in range(8)]
        self.key256  = Signal()
        self.nonce   = [Signal(32) for _ in range(3)]
        self.src     = Signal(32)
        self.dst     = Signal(32)
        self.length  = Signal(16)
        self.op      = Signal(3)
        self.decrypt = Signal()
        self.auto    = Signal()
        self.sg      = Signal()            # UPDATE: the source is the descriptors queued in sgr.desc.
        self.start   = Signal()
        self.busy    = Signal()
        self.tag     = Signal(128)

        # # #

        self.reader = reader = AXIBurstReader(rd_bus, fifo_depth=4*BURST)   # (4 bursts in flight.)
        self.writer = writer = AXIBurstWriter(wr_bus, with_strb=True)
        self.wfifo  = wfifo  = stream.SyncFIFO([("data", 32), ("strb", 4)], 2*BURST)
        self.comb += wfifo.source.connect(writer.data)
        # Byte alignment: the core sees the byte streams at SRC / DST as words.
        self.sgr = sgr = SGReader(reader)
        self.wal = wal = WriteAligner()
        self.comb += wal.source.connect(wfifo.sink)
        rsrc = sgr.source

        self.aes   = aes   = AESCore()
        self.ghash = ghash = GHASH8()

        h         = Signal(128)
        ej0       = Signal(128)
        ctr       = Signal(32)
        aad_total = Signal(32)
        msg_total = Signal(32)
        cmd_len   = Signal(16)
        cmd_src   = Signal(aw)
        cmd_dst   = Signal(aw)
        nwords    = Signal(15)
        nmem      = Signal(15)             # Memory words written (DST alignment).
        widx      = Signal(15)
        kidx      = Signal(2)
        ks_cur    = Signal(128)
        ks_valid  = Signal()
        blk       = [Signal(32) for _ in range(4)]
        bidx      = Signal(2)
        is_update = Signal()
        is_dec    = Signal()
        reading   = Signal()
        auto_mode = Signal()
        aes_ks    = Signal()               # The AES result is keystream (not H / E(J0)).
        w_pushed  = Signal(15)
        w_issued  = Signal(15)

        nonce96 = Cat(*self.nonce)
        self.comb += [
            aes.key.eq(Cat(*self.key)),
            aes.key256.eq(self.key256),
            ghash.h.eq(h),
            self.tag.eq(ghash.y ^ ej0),
        ]

        # Reads: the SG reader (as in the ChaCha20-Poly1305 engine); write bursts.
        self.comb += sgr.enable.eq(reading)
        wr_addr, wr_line, wr_avail = Signal(aw), Signal(5), Signal(15)
        self.comb += [
            wr_addr.eq(cmd_dst + w_issued),
            wr_line.eq(BURST - wr_addr[0:4]),
            wr_avail.eq(w_pushed - w_issued),
            writer.cmd.valid.eq((wr_avail >= wr_line) | ((w_pushed == nmem) & is_update & (wr_avail != 0))),
            writer.cmd.addr.eq(wr_addr),
            writer.cmd.n.eq(Mux(wr_avail < wr_line, wr_avail, wr_line)),
        ]
        self.sync += If(writer.cmd.valid & writer.cmd.ready, w_issued.eq(w_issued + writer.cmd.n))

        # Keystream: counter blocks nonce | ctr (big endian); the next one starts when a block is used.
        # (Requested by the FSM, started the next cycle: timing, AES is never the bottleneck.)
        ks_start = Signal()
        ks_go    = Signal()
        self.sync += ks_go.eq(ks_start)
        self.comb += If(ks_go, aes.start.eq(1), aes.din.eq(Cat(nonce96, _bswap32(ctr))))
        self.sync += [
            If(ks_go, ctr.eq(ctr + 1), aes_ks.eq(1)),
            If(aes.done & aes_ks, ks_cur.eq(aes.dout), ks_valid.eq(1), aes_ks.eq(0)),
        ]

        self.sync += If(wfifo.sink.valid & wfifo.sink.ready, w_pushed.eq(w_pushed + 1))

        rem, bmask, be = Signal(17), Signal(32), Signal(4)
        self.comb += [
            rem.eq(cmd_len - (widx << 2)),
            If(rem >= 4, bmask.eq(0xffffffff), be.eq(0xf)
            ).Elif(rem == 3, bmask.eq(0x00ffffff), be.eq(0x7)
            ).Elif(rem == 2, bmask.eq(0x0000ffff), be.eq(0x3)
            ).Else(bmask.eq(0x000000ff), be.eq(0x1)),
        ]
        din, dout, mac_word = Signal(32), Signal(32), Signal(32)
        self.comb += [
            din.eq(rsrc.data),
            dout.eq(din ^ Array([ks_cur[32*i:32*i+32] for i in range(4)])[kidx]),
            mac_word.eq(Mux(is_update & ~is_dec, dout, din) & bmask),
            wal.sink.data.eq(dout),
            wal.sink.strb.eq(be),
            wal.sink.last.eq(widx + 1 == nwords),
        ]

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
                    OP_INIT:   NextState("INIT_H"),
                    OP_AAD:    [NextValue(aad_total, aad_total + self.length),
                                If(self.length != 0, NextValue(reading, 1), NextState("WORD"))],
                    OP_UPDATE: If(self.auto,
                                   NextState("INIT_H")
                               ).Else(
                                   NextValue(msg_total, msg_total + self.length),
                                   If(self.length != 0, NextValue(reading, 1), NextState("UPD_KS"))
                               ),
                    OP_FINAL:  NextState("FIN_LEN"),
                    "default": NextState("IDLE"),
                })
            )
        )
        # INIT: H = E(0), then E(J0), J0 = nonce | 1.
        fsm.act("INIT_H",
            If(~aes.busy & ~aes_ks & ~ks_go,
                aes.start.eq(1), aes.din.eq(0),
                ghash.clear.eq(1),
                NextValue(ks_valid, 0),
                NextState("INIT_H_WAIT"),
            )
        )
        fsm.act("INIT_H_WAIT",
            If(aes.done,
                NextValue(h, aes.dout),
                NextState("INIT_J0"),
            )
        )
        fsm.act("INIT_J0",
            aes.start.eq(1), aes.din.eq(Cat(nonce96, C(0x01000000, 32))),
            NextState("INIT_J0_WAIT"),
        )
        fsm.act("INIT_J0_WAIT",
            If(aes.done,
                NextValue(ej0, aes.dout),
                NextValue(ctr, 2),
                NextValue(aad_total, 0),
                If(auto_mode,
                    NextValue(msg_total, cmd_len),
                    If(cmd_len != 0, NextValue(reading, 1), NextState("UPD_KS")).Else(NextState("FIN_LEN")),
                ).Else(
                    NextValue(msg_total, 0),
                    NextState("IDLE"),
                ),
            )
        )
        fsm.act("UPD_KS",
            If(~aes.busy & ~aes_ks & ~ks_go,
                ks_start.eq(1),
                NextValue(ks_valid, 0),
                NextValue(kidx, 0),
                NextState("WORD"),
            )
        )
        fsm.act("WORD",
            If(rsrc.valid & (~is_update | (ks_valid & wal.sink.ready)),
                rsrc.ready.eq(1),
                If(is_update, wal.sink.valid.eq(1)),
                Case(bidx, {i: NextValue(blk[i], mac_word) for i in range(4)}),
                NextValue(bidx, bidx + 1),
                NextValue(widx, widx + 1),
                NextValue(kidx, kidx + 1),
                If(is_update & (kidx == 3),
                    NextValue(ks_valid, 0),
                    If(widx + 1 < nwords, ks_start.eq(1)),       # AES is idle: started at the last block.
                ),
                If((bidx == 3) | (widx + 1 == nwords), NextState("MAC")),
            )
        )
        fsm.act("MAC",
            If(ghash.ready,
                ghash.blk.eq(Cat(*blk)),
                ghash.blk_valid.eq(1),
                NextValue(bidx, 0),
                [NextValue(blk[i], 0) for i in range(4)],
                If(widx == nwords, NextValue(reading, 0), NextState("DRAIN")).Else(NextState("WORD")),
            )
        )
        fsm.act("DRAIN",
            If(ghash.ready & (w_issued == w_pushed) & writer.idle & ~wfifo.source.valid & ~wal.busy & ~aes.busy & ~aes_ks & ~ks_go,
                If(auto_mode, NextState("FIN_LEN")).Else(NextState("IDLE")))
        )
        # Lengths block: bits of AAD and message, 64-bit big endian each.
        fsm.act("FIN_LEN",
            If(ghash.ready,
                ghash.blk.eq(Cat(C(0, 32), _bswap32(aad_total << 3), C(0, 32), _bswap32(msg_total << 3))),
                ghash.blk_valid.eq(1),
                NextState("FIN_WAIT"),
            )
        )
        fsm.act("FIN_WAIT", If(ghash.ready, NextValue(auto_mode, 0), NextState("IDLE")))

class AESGCMDMA(LiteXModule):
    """CSR-controlled engine; rd_bus/wr_bus must be added as masters of the (coherent) DMA bus."""
    def __init__(self, address_width=32):
        self.rd_bus = AXIInterface(data_width=32, address_width=address_width, id_width=1, mode="r")
        self.wr_bus = AXIInterface(data_width=32, address_width=address_width, id_width=1, mode="w")
        self.core = core = AESGCMDMACore(self.rd_bus, self.wr_bus)

        key_csrs   = [CSRStorage(32, name=f"key{i}",   description=f"Key word {i} (LE; AES-128: 0-3).") for i in range(8)]
        nonce_csrs = [CSRStorage(32, name=f"nonce{i}", description=f"Nonce word {i} (LE).") for i in range(3)]
        self._src     = CSRStorage(32, description="Source byte address (any alignment).")
        self._dst     = CSRStorage(32, description="Destination byte address (any alignment).")
        self._length  = CSRStorage(16, description="Length in bytes (UPDATE: multiple of 16 except last).")
        self._control = CSRStorage(fields=[
            CSRField("op",      size=3, offset=0, description="1:INIT 2:AAD 3:UPDATE 4:FINAL"),
            CSRField("decrypt", size=1, offset=4, description="UPDATE authenticates the input."),
            CSRField("auto",    size=1, offset=5, description="UPDATE: INIT before and FINAL after."),
            CSRField("key256",  size=1, offset=6, description="AES-256 (else AES-128)."),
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
            core.key256.eq(self._control.fields.key256),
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
