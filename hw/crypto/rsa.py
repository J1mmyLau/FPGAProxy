#
# RSA public-key engine for LiteX: Montgomery modular multiplication and exponentiation on a
# systolic array of DSP48 processing elements (TLS certificate chains and CertificateVerify).
#
# Numbers are s limbs of 17 bits (the DSP48's unsigned operand width), s a multiple of the number
# of processing elements P (32), at most 256: operands up to 4352 bits.
#
# Montgomery multiplication, R = 2^(17 s): MUL r = a * b / R mod n~ (CIOS, no final subtraction),
# with the modulus scaled to n~ = n' n, n' = -n^-1 mod 2^17 (Orup): n~ = -1 mod 2^17, so the
# quotient digit of each iteration is the low limb of t + a_i b itself (no multiplication), and
# n | n~ keeps every result right modulo n. With a, b < 2 n~ and R > 4 n~ the result is < 2 n~
# (so for n up to 4096 bits, n~ < 2^4113: s = 256; 2048 bits: s = 128).
#
# The array: element k runs iteration i = p P + k (a_i in a register) of pass p over the stream of
# limbs j = 0 .. s-1 of t (the partial result), b and n~, one limb per cycle:
#     x = a_i b_j + t_j       (DSP 1)        m = x_0 mod 2^17 (j = 0)
#     y = m n~_j + x          (DSP 2)        u = y + (u_prev >> 17),  t'_(j-1) = u mod 2^17
# and passes t' (one limb lower: the division by 2^17) with b and n~ to the next element, 8 cycles
# later. The last element's output goes to a FIFO, back into element 0 for the next pass (a pass
# every max(s + 1, 8 P + 3) cycles), or after the last pass to the destination slot. While a pass
# streams, a_(i+P) is loaded into each element for the next one.
#   2048-bit modulus (s = 128): ~1200 cycles per multiplication; 4096 bits (s = 256): ~2400.
#
# EXP r = a^e (Montgomery form; e: 32-bit register, e >= 1): left-to-right square and multiply,
# the accumulator alternating between slots 4 and 5 (result slot in status.res). An RSA public
# operation sig^e mod n (software, rsa_hw.c): slot 0 = 2^(17 s + 1) mod n (2 in Montgomery form),
# EXP(0, 17 s) = R^2 mod n~ (a value = R^2 mod n); MUL(x R = sig * R^2); EXP(x R, e); MUL(. , 1);
# then mod n in software.
#
# CPU interface (CSRs):
#   adr     address for wdata / rdata: slot * 256 + limb; slot 7 = n~ (write only).
#   wdata   write a limb at adr; adr += 1.
#   rdata   limb at adr (slots 0..6).
#   nlimbs  s.
#   cmd     op (0 MUL, 1 EXP) | d << 1 | a << 4 | b << 7 (slots; MUL: d != a, b).
#   exp     the exponent of EXP (a in slot a: not 4 or 5).
#   start   run cmd; busy until done.
#   status  busy | res << 1 (EXP: the result slot).
#   cycles  busy cycles (statistics).   npe: P.

from math import log2

from migen import *

from litex.gen import *
from litex.soc.interconnect.csr import CSR, CSRStorage, CSRStatus

LW    = 17                     # Limb width.
SMAX  = 256                    # Limbs per slot.
NSLOT = 8
D     = 8                      # Cycles from one element to the next.

MUL, EXP = 0, 1


class _PE(Module):
    """One CIOS iteration over the limb stream (see the header). Stream in at local cycle 0,
    out (the next element's input) at cycle D."""
    def __init__(self, k, abus_we, abus_k, abus_dat):
        self.t_i = Signal(LW)
        self.b_i = Signal(LW)
        self.n_i = Signal(LW)
        self.f_i = Signal()            # j == 0.
        self.v_i = Signal()            # A limb of the pass (else zeros between passes).

        # # #

        a_next = Signal(LW)            # a of the next pass (loaded during this one).
        a_cur  = Signal(LW)
        self.sync += If(abus_we & (abus_k == k), a_next.eq(abus_dat))

        b = [self.b_i] + [Signal(LW, name_override=f"pe{k}_b{i}") for i in range(1, D + 1)]
        n = [self.n_i] + [Signal(LW, name_override=f"pe{k}_n{i}") for i in range(1, D + 1)]
        f = [self.f_i] + [Signal(name_override=f"pe{k}_f{i}") for i in range(1, D + 1)]
        v = [self.v_i] + [Signal(name_override=f"pe{k}_v{i}") for i in range(1, D + 1)]
        for i in range(D):
            self.sync += [b[i + 1].eq(b[i]), n[i + 1].eq(n[i]), f[i + 1].eq(f[i]), v[i + 1].eq(v[i])]

        t1, t2 = Signal(LW), Signal(LW)
        mul1   = Signal(2 * LW)
        x3, x4, x5 = Signal(2 * LW), Signal(2 * LW), Signal(2 * LW)
        m      = Signal(LW)
        mul2   = Signal(2 * LW)
        y6     = Signal(2 * LW + 1)
        u7     = Signal(2 * LW + 2)
        self.sync += [
            If(self.f_i, a_cur.eq(a_next)),
            t1.eq(self.t_i), t2.eq(t1),
            mul1.eq(a_cur * b[1]),                     # cycle 2
            x3.eq(mul1 + t2),                          # cycle 3: a_i b_j + t_j (< 2^34)
            If(f[3], m.eq(x3[:LW])),                   # cycle 4..: the quotient digit
            x4.eq(x3), x5.eq(x4),
            mul2.eq(m * n[4]),                         # cycle 5
            y6.eq(mul2 + x5),                          # cycle 6 (< 2^35)
            u7.eq(y6 + Mux(f[6], 0, u7[LW:])),         # cycle 7: u_j; limb j - 1 at cycle 8 + j - 1
        ]
        self.t_o = u7[:LW]
        self.b_o = b[D]
        self.n_o = n[D]
        self.f_o = f[D]
        self.v_o = v[D]


class RSACore(Module):
    def __init__(self, npe=32):
        P = npe
        assert P >= 1 and P & (P - 1) == 0 and SMAX % P == 0
        self.npe = P
        # Control.
        self.start   = Signal()
        self.cmd     = Signal(10)
        self.exp     = Signal(32)
        self.nlimbs  = Signal(9)
        self.busy    = Signal()
        self.res     = Signal(3)
        self.cycles  = Signal(32)
        # Operand access (when idle).
        self.adr     = Signal(11)
        self.dat_w   = Signal(LW)
        self.we      = Signal()
        self.dat_r   = Signal(LW)

        # # #

        mem  = Memory(LW, NSLOT * SMAX)                # Slots 0..6 (one RAMB36).
        pa   = mem.get_port()                          # b stream.
        pb   = mem.get_port(write_capable=True)        # a loads, results, CPU.
        nmem = Memory(LW, SMAX)                        # n~ (distributed RAM).
        nw   = nmem.get_port(write_capable=True)
        nr   = nmem.get_port(async_read=True)
        fifo = Memory(LW, SMAX)                        # t between passes (distributed RAM).
        fw   = fifo.get_port(write_capable=True)
        fr   = fifo.get_port(async_read=True)
        self.specials += mem, pa, pb, nmem, nw, nr, fifo, fw, fr

        s      = self.nlimbs
        npass  = Signal(9)
        sa, sb, sd = Signal(3), Signal(3), Signal(3)
        op_init = Signal()                             # Strobe: set up one multiplication.
        running = Signal()

        # Broadcast of a limbs to the elements.
        abus_we, abus_k, abus_dat = Signal(), Signal(max=max(P, 2)), Signal(LW)
        pes = [_PE(k, abus_we, abus_k, abus_dat) for k in range(P)]
        self.submodules += pes
        for k in range(1, P):
            self.comb += [
                pes[k].t_i.eq(pes[k - 1].t_o), pes[k].b_i.eq(pes[k - 1].b_o),
                pes[k].n_i.eq(pes[k - 1].n_o), pes[k].f_i.eq(pes[k - 1].f_o),
                pes[k].v_i.eq(pes[k - 1].v_o),
            ]

        # Element 0's stream: issue (addresses) at cycle c, limbs at its input at c + 1.
        go_pass  = Signal()
        gen_on   = Signal()
        gen_j    = Signal(9)
        gen_pass = Signal(9)
        fifo_w, fifo_r = Signal(9), Signal(9)
        v_d, f_d, tuse_d = Signal(), Signal(), Signal()
        n_q, t_q = Signal(LW), Signal(LW)
        self.comb += [
            go_pass.eq(running & ~gen_on & (gen_pass < npass) &
                       ((gen_pass == 0) | (fifo_w != fifo_r))),
            pa.adr.eq(Cat(gen_j[:8], sb)),
            nr.adr.eq(gen_j[:8]),
            fr.adr.eq(fifo_r[:8]),
            pes[0].b_i.eq(Mux(v_d, pa.dat_r, 0)),
            pes[0].n_i.eq(Mux(v_d, n_q, 0)),
            pes[0].t_i.eq(Mux(v_d & tuse_d, t_q, 0)),
            pes[0].f_i.eq(f_d),
            pes[0].v_i.eq(v_d),
        ]
        self.sync += [
            v_d.eq(gen_on), f_d.eq(gen_on & (gen_j == 0)), tuse_d.eq(gen_pass != 0),
            n_q.eq(nr.dat_r), t_q.eq(fr.dat_r),
            If(op_init,
                gen_on.eq(0), gen_pass.eq(0), fifo_r.eq(0),
            ).Elif(go_pass,
                gen_on.eq(1), gen_j.eq(0),
            ).Elif(gen_on,
                If(gen_pass != 0, fifo_r.eq(fifo_r + 1)),
                gen_j.eq(gen_j + 1),
                If(gen_j == s - 1, gen_on.eq(0), gen_pass.eq(gen_pass + 1)),
            ),
        ]

        # a loads: before pass 0 every cycle (from op_init), during pass p the limbs of pass p + 1,
        # element k's after it took its a of pass p (every D cycles from the pass's first issue).
        ld_on, ld_fast, ld_issue = Signal(), Signal(), Signal()
        ld_k   = Signal(max=P + 1)
        ld_t   = Signal(max=D)
        ld_idx = Signal(9)
        ld_issue_d = Signal()
        ld_k_d = Signal(max=max(P, 2))
        self.comb += ld_issue.eq(ld_on & (ld_fast | (ld_t == 0)))
        self.sync += [
            If(op_init,
                ld_on.eq(1), ld_fast.eq(1), ld_idx.eq(0), ld_k.eq(0), ld_t.eq(0),
            ).Elif(go_pass & (gen_pass + 1 < npass),
                ld_on.eq(1), ld_fast.eq(0), ld_idx.eq((gen_pass + 1) * P), ld_k.eq(0), ld_t.eq(0),
            ).Elif(ld_issue,
                ld_idx.eq(ld_idx + 1), ld_k.eq(ld_k + 1), ld_t.eq(D - 1),
                If(ld_k == P - 1, ld_on.eq(0)),
            ).Elif(ld_on,
                ld_t.eq(ld_t - 1),
            ),
            ld_issue_d.eq(ld_issue), ld_k_d.eq(ld_k),
            abus_we.eq(ld_issue_d), abus_k.eq(ld_k_d), abus_dat.eq(pb.dat_r),
        ]

        # Output of the last element: to the FIFO, or after the last pass to slot d.
        last = pes[-1]
        out_j, out_pass = Signal(9), Signal(9)
        res_pass, res_we, op_done = Signal(), Signal(), Signal()
        self.comb += [
            res_pass.eq(out_pass == npass - 1),
            res_we.eq(running & last.v_o & res_pass),
            op_done.eq(res_we & (out_j == s - 1)),
            fw.adr.eq(fifo_w[:8]), fw.dat_w.eq(last.t_o), fw.we.eq(running & last.v_o & ~res_pass),
        ]
        self.sync += [
            If(op_init,
                fifo_w.eq(0), out_j.eq(0), out_pass.eq(0),
            ).Elif(running & last.v_o,
                If(~res_pass, fifo_w.eq(fifo_w + 1)),
                If(out_j == s - 1, out_j.eq(0), out_pass.eq(out_pass + 1)).Else(out_j.eq(out_j + 1)),
            ),
        ]

        # Port B: results, a loads, else the CPU (when idle).
        self.comb += [
            If(res_we,
                pb.adr.eq(Cat(out_j[:8], sd)), pb.dat_w.eq(last.t_o), pb.we.eq(1),
            ).Elif(ld_issue,
                pb.adr.eq(Cat(ld_idx[:8], sa)),
            ).Else(
                pb.adr.eq(self.adr), pb.dat_w.eq(self.dat_w),
                pb.we.eq(self.we & ~self.busy & (self.adr[8:11] != 7)),
            ),
            nw.adr.eq(self.adr[:8]), nw.dat_w.eq(self.dat_w),
            nw.we.eq(self.we & ~self.busy & (self.adr[8:11] == 7)),
            self.dat_r.eq(pb.dat_r),
        ]

        # Sequencer --------------------------------------------------------------------------------
        mode_exp = Signal()
        base, acc = Signal(3), Signal(3)
        ereg  = Signal(32)
        cnt   = Signal(6)
        nbits = Signal(6)
        phase = Signal()
        wait  = Signal(2)
        def other(x):
            return Mux(x == 4, 5, 4)

        fsm = FSM(reset_state="IDLE")
        self.submodules.fsm = fsm
        self.comb += [
            self.busy.eq(~fsm.ongoing("IDLE")),
            running.eq(fsm.ongoing("RUN")),
            op_init.eq(fsm.ongoing("INIT")),
        ]
        self.sync += If(self.busy, self.cycles.eq(self.cycles + 1))
        fsm.act("IDLE",
            If(self.start,
                NextValue(mode_exp, self.cmd[0]),
                NextValue(sd, self.cmd[1:4]), NextValue(sa, self.cmd[4:7]), NextValue(sb, self.cmd[7:10]),
                NextValue(npass, s >> int(log2(P))),
                NextValue(ereg, self.exp), NextValue(cnt, 32),
                NextValue(base, self.cmd[4:7]), NextValue(acc, self.cmd[4:7]),
                If(self.cmd[0] == EXP, NextState("NORM")).Else(NextState("INIT")),
            )
        )
        fsm.act("NORM",                                 # Drop e's leading zeros and its top bit.
            If(ereg == 0,
                NextValue(self.res, acc), NextState("IDLE"),
            ).Elif(ereg[31],
                NextValue(ereg, ereg << 1), NextValue(nbits, cnt - 1), NextState("STEP"),
            ).Else(
                NextValue(ereg, ereg << 1), NextValue(cnt, cnt - 1),
            )
        )
        fsm.act("STEP",                                 # acc = acc^2 (then * base if the bit is 1).
            If(nbits == 0,
                NextValue(self.res, acc), NextState("IDLE"),
            ).Else(
                NextValue(phase, 0), NextValue(sa, acc), NextValue(sb, acc), NextValue(sd, other(acc)),
                NextState("INIT"),
            )
        )
        fsm.act("INIT",                                 # (op_init)
            NextValue(wait, 0),
            NextState("LOADA"),
        )
        fsm.act("LOADA",                                # a limbs of pass 0 into the elements.
            If(~ld_on,
                NextValue(wait, wait + 1),
                If(wait == 3, NextState("RUN")),
            )
        )
        fsm.act("RUN",
            If(op_done, NextState("OPDONE")),
        )
        fsm.act("OPDONE",
            If(~mode_exp,
                NextState("IDLE"),
            ).Elif((phase == 0) & ereg[31],
                NextValue(acc, sd), NextValue(phase, 1),
                NextValue(sa, sd), NextValue(sb, base), NextValue(sd, other(sd)),
                NextState("INIT"),
            ).Else(
                NextValue(acc, sd), NextValue(ereg, ereg << 1), NextValue(nbits, nbits - 1),
                NextState("STEP"),
            )
        )


class RSA(LiteXModule):
    def __init__(self, npe=32):
        self.core = core = RSACore(npe)
        self._adr    = CSRStorage(11, description="Address: slot * 256 + limb (slot 7: the modulus).")
        self._wdata  = CSRStorage(LW, description="Write a limb at adr (adr += 1).")
        self._rdata  = CSRStatus(LW,  description="Limb at adr.")
        self._nlimbs = CSRStorage(9,  description="Limbs per number (multiple of npe, <= 256).")
        self._cmd    = CSRStorage(10, description="op (0 MUL, 1 EXP) | d << 1 | a << 4 | b << 7.")
        self._exp    = CSRStorage(32, description="Exponent of EXP.")
        self._start  = CSR()
        self._status = CSRStatus(4,   description="busy | res << 1 (EXP result slot).")
        self._cycles = CSRStatus(32,  description="Busy cycles.")
        self._npe    = CSRStatus(8,   reset=npe, description="Processing elements.")

        # # #

        adr = Signal(11)
        self.sync += If(self._adr.re, adr.eq(self._adr.storage)).Elif(self._wdata.re, adr.eq(adr + 1))
        self.comb += [
            core.adr.eq(adr),
            core.dat_w.eq(self._wdata.storage),
            core.we.eq(self._wdata.re),
            self._rdata.status.eq(core.dat_r),
            core.nlimbs.eq(self._nlimbs.storage),
            core.cmd.eq(self._cmd.storage),
            core.exp.eq(self._exp.storage),
            core.start.eq(self._start.re),
            self._status.status.eq(Cat(core.busy, core.res)),
            self._cycles.status.eq(core.cycles),
        ]
