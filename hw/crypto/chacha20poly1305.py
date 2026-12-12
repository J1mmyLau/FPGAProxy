#
# ChaCha20-Poly1305 AEAD engine (RFC 8439) for LiteX.
#
# The CPU writes data into the engine buffer (memory mapped, uncached; results are read back at
# the same addresses) and drives the engine
# with 4 commands; messages of any length are processed in segments (multiple of 64 bytes, except
# the last one), which covers Shadowsocks AEAD chunks (<= 16 KB), VMess AEAD and TLS 1.3 records:
#
#   INIT    key/nonce -> one-time Poly1305 key (block 0), block counter := CTR (1 for AEAD).
#   AAD     authenticate LENGTH bytes at OFFSET (zero padded to 16 bytes).
#   UPDATE  encrypt/decrypt LENGTH bytes at OFFSET in place, authenticate the ciphertext.
#   FINAL   authenticate the lengths block, TAG := Poly1305 tag.
#
# Throughput (sequential datapath): ChaCha20 block in 41 cycles (half quarter-round per cycle on
# 4 quarter-rounds), 2 cycles/word through the buffer, Poly1305 block in 14 cycles with 5 parallel
# multipliers (radix 2^26) -> ~2 cycles/byte, i.e. ~50 MB/s at 100 MHz.

from migen import *

from litex.gen import *
from litex.soc.interconnect import wishbone
from litex.soc.interconnect.csr import CSRStorage, CSRStatus, CSRField

OP_INIT   = 1
OP_AAD    = 2
OP_UPDATE = 3
OP_FINAL  = 4

M26 = (1 << 26) - 1

def _rotl(v, n):
    return Cat(v[32-n:32], v[0:32-n])

# Vivado: implement the (registered) adder driving the signal in DSP48 slices instead of LUT carry
# chains (DSPs are mostly unused, LUTs are not).
DSP = {("use_dsp", "yes")}

# ChaCha20 block function ---------------------------------------------------------------------------

class ChaCha20Block(LiteXModule):
    """Keystream block for (key, counter, nonce): start -> 41 cycles -> done (1-cycle pulse)."""
    def __init__(self):
        self.key     = [Signal(32) for _ in range(8)]
        self.nonce   = [Signal(32) for _ in range(3)]
        self.counter = Signal(32)
        self.start   = Signal()
        self.busy    = Signal()
        self.done    = Signal()
        self.ks      = [Signal(32, attr=DSP) for _ in range(16)]   # Final additions in DSPs.

        # # #

        consts = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
        init   = [Constant(c, 32) for c in consts] + self.key + [self.counter] + self.nonce

        x   = [Signal(32) for _ in range(16)]
        inp = [Signal(32) for _ in range(16)]
        step = Signal(6)     # 0..39: half quarter-rounds; bit0 = half, bit1 = diagonal round.
        fin  = Signal()

        COL  = [(0, 4,  8, 12), (1, 5,  9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
        DIAG = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7,  8, 13), (3, 4,  9, 14)]

        def half_qr(a, b, c, d, r1, r2):
            a2, b2, c2, d2 = Signal(32), Signal(32), Signal(32), Signal(32)
            self.comb += [
                a2.eq(a + b),
                d2.eq(_rotl(d ^ a2, r1)),
                c2.eq(c + d2),
                b2.eq(_rotl(b ^ c2, r2)),
            ]
            return a2, b2, c2, d2

        nxt = {}
        for diag in (0, 1):
            for half in (0, 1):
                n = [None]*16
                r1, r2 = (16, 12) if half == 0 else (8, 7)
                for (ia, ib, ic, id_) in (DIAG if diag else COL):
                    n[ia], n[ib], n[ic], n[id_] = half_qr(x[ia], x[ib], x[ic], x[id_], r1, r2)
                nxt[(diag, half)] = n

        self.sync += [
            self.done.eq(0),
            If(self.start & ~self.busy,
                [x[i].eq(init[i]) for i in range(16)],
                [inp[i].eq(init[i]) for i in range(16)],
                step.eq(0),
                self.busy.eq(1),
            ).Elif(fin,
                [self.ks[i].eq(x[i] + inp[i]) for i in range(16)],
                fin.eq(0),
                self.busy.eq(0),
                self.done.eq(1),
            ).Elif(self.busy,
                [x[i].eq(Mux(step[1],
                    Mux(step[0], nxt[(1, 1)][i], nxt[(1, 0)][i]),
                    Mux(step[0], nxt[(0, 1)][i], nxt[(0, 0)][i]))) for i in range(16)],
                step.eq(step + 1),
                If(step == 39, fin.eq(1)),
            )
        ]

# Poly1305 ----------------------------------------------------------------------------------------

class Poly1305(LiteXModule):
    """Poly1305 accumulator over full 16-byte blocks (hibit set), radix 2^26."""
    def __init__(self):
        self.key       = Signal(256)  # r || s (little-endian, as from the ChaCha20 block 0).
        self.load      = Signal()     # Clamp/load r, s and clear h.
        self.blk       = Signal(128)
        self.blk_valid = Signal()     # Absorb blk (when ready).
        self.finish    = Signal()     # Compute tag (when ready).
        self.ready     = Signal()
        self.tag       = Signal(128, attr=DSP)

        # # #

        r  = [Signal(26) for _ in range(5)]
        s5 = [Signal(29) for _ in range(5)]   # 5*r (index 0 unused).
        sk = Signal(128)
        h  = [Signal(27) for _ in range(5)]
        t  = [Signal(28, attr=DSP) for _ in range(5)]   # h (< 2^26 + 2^14) + a 26-bit limb.
        d  = [Signal(60) for _ in range(5)]
        k  = Signal(3)

        rc = Signal(128)
        self.comb += rc.eq(self.key[0:128] & 0x0ffffffc0ffffffc0ffffffc0fffffff)

        # Multipliers: d_k = sum_i t_i * coef(i, k); coef = r[k-i] if i <= k else 5*r[k-i+5].
        prods = [Signal(58) for _ in range(5)]
        coef  = [Signal(29) for _ in range(5)]
        for i in range(5):
            cases = {}
            for kk in range(5):
                cases[kk] = coef[i].eq(r[kk - i] if i <= kk else s5[kk - i + 5])
            cases["default"] = coef[i].eq(0)
            self.comb += Case(k, cases)
        prod_k   = Signal(3)
        prod_vld = Signal()
        # Coefficients registered before the multipliers (absorbed by the DSPs' input registers:
        # timing above 100 MHz), products registered the cycle after.
        coef_r = [Signal(29) for _ in range(5)]
        self.sync += [coef_r[i].eq(coef[i]) for i in range(5)]
        self.sync += [prods[i].eq(t[i] * coef_r[i]) for i in range(5)]
        # Sum of the 5 products in two pipeline stages (partial sums registered: timing at 100 MHz
        # with the products coming out of the DSPs).
        sum_a  = Signal(59, attr=DSP)
        sum_b  = Signal(59, attr=DSP)
        sum_e  = Signal(58)
        sum_k  = Signal(3)
        sum_vld = Signal()
        self.sync += [
            sum_a.eq(prods[0] + prods[1]),
            sum_b.eq(prods[2] + prods[3]),
            sum_e.eq(prods[4]),
        ]
        dsum = Signal(60)
        self.comb += dsum.eq(sum_a + sum_b + sum_e)

        # Final reduction.
        hfull = Signal(132)
        g     = Signal(132, attr=DSP)

        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += self.ready.eq(fsm.ongoing("IDLE"))
        fsm.act("IDLE",
            If(self.load,
                NextValue(r[0], rc[0:26]),   NextValue(r[1], rc[26:52]),
                NextValue(r[2], rc[52:78]),  NextValue(r[3], rc[78:104]),
                NextValue(r[4], rc[104:128]),
                NextValue(s5[1], rc[26:52]   * 5), NextValue(s5[2], rc[52:78]   * 5),
                NextValue(s5[3], rc[78:104]  * 5), NextValue(s5[4], rc[104:128] * 5),
                NextValue(sk, self.key[128:256]),
                [NextValue(h[i], 0) for i in range(5)],
            ).Elif(self.blk_valid,
                NextValue(t[0], h[0] + self.blk[0:26]),
                NextValue(t[1], h[1] + self.blk[26:52]),
                NextValue(t[2], h[2] + self.blk[52:78]),
                NextValue(t[3], h[3] + self.blk[78:104]),
                NextValue(t[4], h[4] + Cat(self.blk[104:128], C(1, 1))),  # + 2^128 (hibit).
                NextValue(k, 0),
                NextState("MUL"),
            ).Elif(self.finish,
                NextState("FIN_CARRY0"),
            )
        )
        # k = 0..4 select coefficients (registered next cycle), products the cycle after, partial
        # sums the cycle after, d[k] captured one cycle later (k + 3).
        mul  = Signal()
        k1   = Signal(3)
        vld1 = Signal()
        self.sync += [
            k1.eq(k), vld1.eq(mul),
            prod_k.eq(k1), prod_vld.eq(vld1),
            sum_k.eq(prod_k), sum_vld.eq(prod_vld),
        ]
        capture = lambda: If(sum_vld, *[If(sum_k == j, NextValue(d[j], dsum)) for j in range(5)])
        fsm.act("MUL",
            mul.eq(1),
            NextValue(k, k + 1),
            capture(),
            If(k == 4, NextState("MUL_DRAIN0")),
        )
        fsm.act("MUL_DRAIN0", capture(), NextState("MUL_DRAIN1"))
        fsm.act("MUL_DRAIN1", capture(), NextState("MUL_DRAIN2"))
        fsm.act("MUL_DRAIN2", capture(), NextState("CARRY_A"))
        # Carries: two passes over all limbs at once (limb j keeps its low 26 bits and takes the
        # carry of limb j - 1; limb 0 takes 5 x that of limb 4, 2^130 = 5 mod p) instead of a
        # chain of 7 cycles. d_j < 2^60 -> pass A: < 2^37 -> pass B: h_j < 2^26 + 2^14 (< 2^27,
        # as the final reduction expects).
        def carry_pass(dst, src):
            return [NextValue(dst[0], src[0][0:26] + src[4][26:60] * 5)] + \
                   [NextValue(dst[j], src[j][0:26] + src[j - 1][26:60]) for j in range(1, 5)]
        fsm.act("CARRY_A", *carry_pass(d, d), NextState("CARRY_B"))
        fsm.act("CARRY_B", *carry_pass(h, d), NextState("IDLE"))

        # Finish: full carry, h mod p, + s.
        fsm.act("FIN_CARRY0", NextValue(h[1], h[1][0:26]), NextValue(h[2], h[2] + h[1][26:27]), NextState("FIN_CARRY1"))
        fsm.act("FIN_CARRY1", NextValue(h[2], h[2][0:26]), NextValue(h[3], h[3] + h[2][26:27]), NextState("FIN_CARRY2"))
        fsm.act("FIN_CARRY2", NextValue(h[3], h[3][0:26]), NextValue(h[4], h[4] + h[3][26:27]), NextState("FIN_CARRY3"))
        fsm.act("FIN_CARRY3", NextValue(h[4], h[4][0:26]), NextValue(h[0], h[0] + h[4][26:27] * 5), NextState("FIN_CARRY4"))
        fsm.act("FIN_CARRY4", NextValue(h[0], h[0][0:26]), NextValue(h[1], h[1] + h[0][26:27]), NextState("FIN_FULL"))
        fsm.act("FIN_FULL",
            NextValue(hfull, Cat(h[0][0:26], h[1][0:26], h[2][0:26], h[3][0:26], h[4][0:26]) + (h[1][26] << 52)),
            NextState("FIN_SUB"),
        )
        fsm.act("FIN_SUB", NextValue(g, hfull + 5), NextState("FIN_SEL"))
        fsm.act("FIN_SEL",
            If(g[130] | g[131], NextValue(hfull, g[0:130])),
            NextState("FIN_TAG"),
        )
        fsm.act("FIN_TAG", NextValue(self.tag, (hfull + sk)[0:128]), NextState("IDLE"))

# ChaCha20-Poly1305 core --------------------------------------------------------------------------

class ChaCha20Poly1305Core(LiteXModule):
    # The buffers are exposed through the Wishbone port of the wrapper, not as CSR memories.
    autocsr_exclude = {"mem_in", "mem_out"}

    def __init__(self, buf_words=2048):
        # Two simple dual-port memories (one write port each, as Vivado's BRAM templates want):
        # the CPU writes mem_in and reads mem_out at the same addresses; the engine reads mem_in
        # and writes mem_out (results replace the input from the CPU's point of view).
        self.mem_in  = Memory(32, buf_words)
        self.mem_out = Memory(32, buf_words)
        aw = log2_int(buf_words)

        # Command interface.
        self.key     = [Signal(32) for _ in range(8)]
        self.nonce   = [Signal(32) for _ in range(3)]
        self.ctr     = Signal(32)
        self.offset  = Signal(aw)       # In words.
        self.length  = Signal(16)       # In bytes.
        self.op      = Signal(3)
        self.decrypt = Signal()
        self.start   = Signal()
        self.busy    = Signal()
        self.tag     = Signal(128)

        # # #

        self.specials += self.mem_in, self.mem_out
        rport = self.mem_in.get_port()
        wport = self.mem_out.get_port(write_capable=True)
        self.specials += rport, wport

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
        widx      = Signal(16)          # Word index inside the current command.
        kidx      = Signal(4)           # Keystream word index.
        nwords    = Signal(16)
        blk       = [Signal(32) for _ in range(4)]
        bidx      = Signal(2)
        din       = Signal(32)
        dout      = Signal(32)
        mac_word  = Signal(32)
        is_update = Signal()
        is_dec    = Signal()
        cmd_len   = Signal(16)
        cmd_off   = Signal(aw)
        use_ctr0  = Signal()

        self.comb += chacha.counter.eq(Mux(use_ctr0, 0, blk_ctr))

        # Valid-byte mask of the current word.
        rem   = Signal(17)
        bmask = Signal(32)
        self.comb += [
            rem.eq(cmd_len - (widx << 2)),
            If(rem >= 4, bmask.eq(0xffffffff)
            ).Elif(rem == 3, bmask.eq(0x00ffffff)
            ).Elif(rem == 2, bmask.eq(0x0000ffff)
            ).Else(bmask.eq(0x000000ff)),
        ]

        ks_word = Signal(32)
        self.comb += ks_word.eq(Array(chacha.ks)[kidx])
        self.comb += [
            rport.adr.eq(cmd_off + widx),
            wport.adr.eq(cmd_off + widx),
            dout.eq(rport.dat_r ^ ks_word),
            wport.dat_w.eq(dout),
            mac_word.eq(Mux(is_update & ~is_dec, dout, rport.dat_r) & bmask),
        ]

        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += self.busy.eq(~fsm.ongoing("IDLE"))
        fsm.act("IDLE",
            If(self.start,
                NextValue(cmd_len, self.length),
                NextValue(cmd_off, self.offset),
                NextValue(nwords, (self.length + 3) >> 2),
                NextValue(widx, 0),
                NextValue(bidx, 0),
                NextValue(kidx, 0),
                NextValue(is_dec, self.decrypt),
                NextValue(is_update, self.op == OP_UPDATE),
                [NextValue(blk[i], 0) for i in range(4)],
                Case(self.op, {
                    OP_INIT:   [NextValue(use_ctr0, 1), NextState("INIT_KS")],
                    OP_AAD:    [NextValue(aad_total, aad_total + self.length),
                                If(self.length == 0, NextState("IDLE")).Else(NextState("RD"))],
                    OP_UPDATE: [NextValue(msg_total, msg_total + self.length),
                                If(self.length == 0, NextState("IDLE")).Else(NextState("UPD_KS"))],
                    OP_FINAL:  NextState("FIN_LEN"),
                    "default": NextState("IDLE"),
                })
            )
        )
        # INIT: block 0 -> Poly1305 key.
        fsm.act("INIT_KS", chacha.start.eq(1), NextState("INIT_WAIT"))
        fsm.act("INIT_WAIT",
            If(chacha.done,
                poly.key.eq(Cat(*chacha.ks[0:8])),
                poly.load.eq(1),
                NextValue(use_ctr0, 0),
                NextValue(blk_ctr, self.ctr),
                NextValue(aad_total, 0),
                NextValue(msg_total, 0),
                NextState("IDLE"),
            )
        )
        # UPDATE: one keystream block every 16 words.
        fsm.act("UPD_KS", chacha.start.eq(1), NextState("UPD_WAIT"))
        fsm.act("UPD_WAIT",
            If(chacha.done,
                NextValue(blk_ctr, blk_ctr + 1),
                NextValue(kidx, 0),
                NextState("RD"),
            )
        )
        # Read a word (address valid now, data next cycle).
        fsm.act("RD", NextState("DATA"))
        fsm.act("DATA",
            If(is_update, wport.we.eq(1)),    # Input XOR keystream -> output buffer.
            Case(bidx, {i: NextValue(blk[i], mac_word) for i in range(4)}),
            NextValue(bidx, bidx + 1),
            NextValue(widx, widx + 1),
            NextValue(kidx, kidx + 1),
            If((bidx == 3) | (widx + 1 == nwords),
                NextState("MAC")
            ).Else(
                NextState("RD")
            )
        )
        # Absorb the 16-byte block (zero padded) once Poly1305 is ready.
        fsm.act("MAC",
            If(poly.ready,
                poly.blk.eq(Cat(*blk)),
                poly.blk_valid.eq(1),
                NextValue(bidx, 0),
                [NextValue(blk[i], 0) for i in range(4)],
                If(widx == nwords,
                    NextState("DONE")
                ).Elif(is_update & (kidx == 0),
                    NextState("UPD_KS")
                ).Else(
                    NextState("RD")
                )
            )
        )
        fsm.act("DONE", If(poly.ready, NextState("IDLE")))
        # FINAL: le64(aad_total) || le64(msg_total), then tag.
        fsm.act("FIN_LEN",
            If(poly.ready,
                poly.blk.eq(Cat(aad_total, C(0, 32), msg_total, C(0, 32))),
                poly.blk_valid.eq(1),
                NextState("FIN_TAG"),
            )
        )
        fsm.act("FIN_TAG", If(poly.ready, poly.finish.eq(1), NextState("FIN_WAIT")))
        fsm.act("FIN_WAIT", If(poly.ready, NextState("IDLE")))

# LiteX peripheral --------------------------------------------------------------------------------

class ChaCha20Poly1305(LiteXModule):
    """CSR control + Wishbone buffer (map the buffer in an uncached/IO region)."""
    def __init__(self, buf_size=8192):
        buf_words = buf_size // 4
        self.core = core = ChaCha20Poly1305Core(buf_words=buf_words)
        self.bus  = bus  = wishbone.Interface(data_width=32, address_width=32, addressing="word")

        key_csrs   = [CSRStorage(32, name=f"key{i}",   description=f"Key word {i} (LE).") for i in range(8)]
        nonce_csrs = [CSRStorage(32, name=f"nonce{i}", description=f"Nonce word {i} (LE).") for i in range(3)]
        self._ctr     = CSRStorage(32, reset=1, description="Initial block counter for UPDATE (AEAD: 1).")
        self._offset  = CSRStorage(16, description="Buffer offset in bytes (32-bit aligned).")
        self._length  = CSRStorage(16, description="Length in bytes (UPDATE: multiple of 64 except last).")
        self._control = CSRStorage(fields=[
            CSRField("op",      size=3, offset=0, pulse=False, description="1:INIT 2:AAD 3:UPDATE 4:FINAL"),
            CSRField("decrypt", size=1, offset=4, description="UPDATE authenticates the input."),
        ], description="Writing starts the command.")
        self._status  = CSRStatus(fields=[CSRField("busy", size=1, offset=0)])
        tag_csrs   = [CSRStatus(32, name=f"tag{i}", description=f"Tag word {i} (LE).") for i in range(4)]
        # Individual attributes (lists are not collected by AutoCSR).
        for i, csr in enumerate(key_csrs):   setattr(self, f"_key{i}",   csr)
        for i, csr in enumerate(nonce_csrs): setattr(self, f"_nonce{i}", csr)
        for i, csr in enumerate(tag_csrs):   setattr(self, f"_tag{i}",   csr)

        self.comb += [
            [core.key[i].eq(key_csrs[i].storage)     for i in range(8)],
            [core.nonce[i].eq(nonce_csrs[i].storage) for i in range(3)],
            core.ctr.eq(self._ctr.storage),
            core.offset.eq(self._offset.storage[2:]),
            core.length.eq(self._length.storage),
            core.op.eq(self._control.fields.op),
            core.decrypt.eq(self._control.fields.decrypt),
            core.start.eq(self._control.re),
            self._status.fields.busy.eq(core.busy),
            [tag_csrs[i].status.eq(core.tag[32*i:32*(i+1)]) for i in range(4)],
        ]

        # CPU side: writes go to the input buffer (byte enables), reads come from the output one.
        wport = core.mem_in.get_port(write_capable=True, we_granularity=8)
        rport = core.mem_out.get_port()
        self.specials += wport, rport
        self.comb += [
            wport.adr.eq(bus.adr[:log2_int(buf_words)]),
            rport.adr.eq(bus.adr[:log2_int(buf_words)]),
            wport.dat_w.eq(bus.dat_w),
            bus.dat_r.eq(rport.dat_r),
            [wport.we[i].eq(bus.cyc & bus.stb & bus.we & ~bus.ack & bus.sel[i]) for i in range(4)],
        ]
        self.sync += [
            bus.ack.eq(0),
            If(bus.cyc & bus.stb & ~bus.ack, bus.ack.eq(1)),
        ]
