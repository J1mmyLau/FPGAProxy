#
# X25519 (RFC 7748) scalar multiplication engine for LiteX, on the DSP48 slices.
#
# Field arithmetic mod p = 2^255 - 19 on 15 limbs of 17 bits (255 = 15 x 17: a limb is exactly the
# DSP48's unsigned 17-bit B operand). One operation at a time, in constant time:
#
#   MUL  r = a * b    15 DSP48s in a systolic chain (limb a_m in slice m, the limbs of b streamed
#                     through, column sums down the P cascade) -> carry propagation -> fold of the
#                     upper 15 limbs (2^255 = 19 mod p) -> carry -> fold of the last carry. 69 cycles.
#   ADD  r = a + b    \  -> the same carry / fold stages. 36 cycles.
#   SUB  r = a + 4p - b
#
# Results are normalized (17-bit limbs, < 2^255) but not canonical (software: - p if >= p).
# Operands live in a 512 x 17 register file (one RAMB18: 32 slots of 16 limbs).
#
# A sequencer runs the Montgomery ladder (255 steps of 18 operations, RFC 7748 section 5; x2/z2
# and x3/z3 swap by slot mapping on the scalar bit, never by data or timing) and the inversion
# z^(p-2) (254 squarings, 11 multiplications): 4856 operations, ~2.8 ms at 100 MHz (the software
# ladder takes ~70 ms on the CPU).
#
# CPU interface (CSRs):
#   adr     register file address for wdata / rdata (slot * 16 + limb).
#   wdata   write a limb at adr; adr += 1.
#   rdata   limb at adr.
#   start   run the scalar multiplication; busy until done.
#   cmd     run one operation: op (0 add, 1 sub, 2 mul) | dst << 2 | a << 7 | b << 12 (slots).
#   busy
# Before start: slot 0 = u (bit 255 cleared), slot 1 = 1, slot 2 = 0, slot 3 = u, slot 4 = 1,
# slot 15 = 121665 (a24), slot 16 = the clamped scalar. Result: slot 0. Slots 5..14: scratch.

from migen import *

from litex.gen import *
from litex.soc.interconnect.csr import CSR, CSRStorage, CSRStatus, CSRField

NL   = 15                      # Limbs.
LW   = 17                      # Limb width.
P_LIMBS = [(1 << LW) - 19] + [(1 << LW) - 1] * (NL - 1)

ADD, SUB, MUL, END = 0, 1, 2, 3

# Slots.
S_X1, S_A, S_AA, S_B, S_BB, S_E, S_C, S_D, S_DA, S_CB, S_T, S_A24 = 0, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
S_K   = 16                     # Scalar.
S_OUT = 0
# Ladder registers, mapped on the scalar bit k: x2, z2 in slots 1, 2 (k = 0) or 3, 4 (k = 1).
X2, Z2, X3, Z3 = 16, 17, 18, 19

# (op, dst, a, b, repeat): repeat > 0 repeats a squaring in place (dst = dst * dst).
LADDER = [
    (ADD, S_A, X2, Z2, 0), (MUL, S_AA, S_A, S_A, 0), (SUB, S_B, X2, Z2, 0), (MUL, S_BB, S_B, S_B, 0),
    (SUB, S_E, S_AA, S_BB, 0), (ADD, S_C, X3, Z3, 0), (SUB, S_D, X3, Z3, 0), (MUL, S_DA, S_D, S_A, 0),
    (MUL, S_CB, S_C, S_B, 0), (ADD, S_T, S_DA, S_CB, 0), (MUL, X3, S_T, S_T, 0), (SUB, S_T, S_DA, S_CB, 0),
    (MUL, S_T, S_T, S_T, 0), (MUL, Z3, S_X1, S_T, 0), (MUL, X2, S_AA, S_BB, 0), (MUL, S_T, S_A24, S_E, 0),
    (ADD, S_T, S_AA, S_T, 0), (MUL, Z2, S_E, S_T, 0),
]
# z^(p-2) = z^(2^255 - 21) (the usual chain), then x2 * 1/z2.
INVERT = [
    (MUL, 5, Z2, Z2, 0), (MUL, 6, 5, 5, 0), (MUL, 6, 6, 6, 0), (MUL, 7, 6, Z2, 0), (MUL, 8, 7, 5, 0),
    (MUL, 6, 8, 8, 0), (MUL, 9, 6, 7, 0), (MUL, 6, 9, 9, 4), (MUL, 10, 6, 9, 0), (MUL, 6, 10, 10, 9),
    (MUL, 11, 6, 10, 0), (MUL, 6, 11, 11, 19), (MUL, 6, 6, 11, 0), (MUL, 6, 6, 6, 9), (MUL, 12, 6, 10, 0),
    (MUL, 6, 12, 12, 49), (MUL, 13, 6, 12, 0), (MUL, 6, 13, 13, 99), (MUL, 6, 6, 13, 0), (MUL, 6, 6, 6, 49),
    (MUL, 6, 6, 12, 0), (MUL, 6, 6, 6, 4), (MUL, 6, 6, 8, 0), (MUL, S_OUT, X2, 6, 0), (END, 0, 0, 0, 0),
]
PROGRAM = LADDER + INVERT

DSP = {("use_dsp", "yes")}

def _encode(op, d, a, b, rep):
    return op | (d << 2) | (a << 7) | (b << 12) | (rep << 17)


class X25519Core(LiteXModule):
    def __init__(self):
        # Control.
        self.start   = Signal()           # Run the program.
        self.cmd     = Signal(17)         # One operation (op | d << 2 | a << 7 | b << 12)...
        self.cmd_go  = Signal()           # ... started by this strobe.
        self.busy    = Signal()
        # Register file access (when idle).
        self.adr     = Signal(9)
        self.dat_w   = Signal(LW)
        self.we      = Signal()
        self.dat_r   = Signal(LW)
        self.ops     = Signal(32)         # Operations run (statistics).

        # # #

        mem = Memory(LW, 32 * 16)
        pa  = mem.get_port(write_capable=True)
        pb  = mem.get_port()
        self.specials += mem, pa, pb

        # Sequencer state.
        pc      = Signal(max=len(PROGRAM))
        t       = Signal(8)                # Ladder step: scalar bit 254 .. 0.
        k_limb  = Signal(4)                # t // 17
        k_bit   = Signal(5)                # t % 17
        k       = Signal()                 # Scalar bit of the step (slot mapping).
        single  = Signal()                 # One operation from cmd.
        rep     = Signal(7)
        rep_n   = Signal(7)
        op      = Signal(2)
        sd      = Signal(5)
        sa      = Signal(5)
        sb      = Signal(5)
        cyc     = Signal(7)                # Cycle in the operation.
        rel     = Signal((8, True))        # Cycle relative to the first carry stage input.
        is_mul  = Signal()

        rom = Array([Constant(_encode(*i), 24) for i in PROGRAM])
        ins = Signal(24)
        self.comb += ins.eq(Mux(single, self.cmd, rom[pc]))

        def mapped(dst, l):
            return [
                dst.eq(l),
                If(l == X2, dst.eq(Mux(k, 3, 1))),
                If(l == Z2, dst.eq(Mux(k, 4, 2))),
                If(l == X3, dst.eq(Mux(k, 1, 3))),
                If(l == Z3, dst.eq(Mux(k, 2, 4))),
            ]
        m_d, m_a, m_b = Signal(5), Signal(5), Signal(5)
        self.comb += mapped(m_d, ins[2:7]) + mapped(m_a, ins[7:12]) + mapped(m_b, ins[12:17])

        # Datapath -----------------------------------------------------------------------------
        # Operand reads: limb cyc (0..14) of a on port A, of b on port B; data the cycle after.
        reading = Signal()
        rdat_ok = Signal()                 # pa/pb.dat_r hold limb cyc - 1.
        run     = Signal()
        self.comb += [
            reading.eq(run & (cyc < NL)),
            rdat_ok.eq(run & (cyc >= 1) & (cyc <= NL)),
        ]

        # Systolic multiplier: c_k = sum a_m b_(k-m). Slice m holds a_m and sees b delayed by 2m;
        # column k leaves slice 14 at cycle k + 18.
        a_reg = [Signal(LW) for _ in range(NL)]
        b_in  = Signal(LW)
        bd    = [b_in]
        for m in range(1, NL):
            d1, d2 = Signal(LW), Signal(LW)
            self.sync += [d1.eq(bd[-1]), d2.eq(d1)]
            bd.append(d2)
        mreg = [Signal(2 * LW) for _ in range(NL)]
        preg = [Signal(2 * LW + 4) for _ in range(NL)]
        self.sync += [
            b_in.eq(Mux(rdat_ok & is_mul, pb.dat_r, 0)),
            [If(rdat_ok & is_mul & (cyc == m + 1), a_reg[m].eq(pa.dat_r)) for m in range(NL)],
            [mreg[m].eq(a_reg[m] * bd[m]) for m in range(NL)],
            [preg[m].eq(mreg[m] + (preg[m - 1] if m else 0)) for m in range(NL)],
        ]

        op_start = Signal()
        self.comb += op_start.eq(run & (cyc == 0))

        # R1: carry propagation of the columns: r_k = R1[0:17] at cycle k + 19 (k = 0..29).
        R1 = Signal(2 * LW + 5, attr=DSP)
        r  = Signal(LW)
        self.sync += If(op_start, R1.eq(0)).Else(R1.eq(preg[-1] + (R1 >> LW)))
        self.comb += r.eq(R1[0:LW])
        # R2: d_k = r_k + 19 r_(k+15) at cycle k + 35 (r_k delayed by 15).
        dl15 = [Signal(LW) for _ in range(15)]
        self.sync += [dl15[0].eq(r)] + [dl15[i].eq(dl15[i - 1]) for i in range(1, 15)]
        R2 = Signal(LW + 5, attr=DSP)
        self.sync += R2.eq(dl15[-1] + 19 * r)

        # Add / subtract: s_k at cycle k + 2.
        S = Signal(LW + 3)
        p4 = Signal(LW + 2)
        self.comb += p4.eq(Mux(cyc == 1, 4 * P_LIMBS[0], 4 * P_LIMBS[1]))
        self.sync += S.eq(Mux(rdat_ok & ~is_mul,
            Mux(op == SUB, pa.dat_r + p4 - pb.dat_r, pa.dat_r + pb.dat_r), 0))

        # R3: carry propagation of d (k = 0..14, d_k at rel = k): e_k at rel k + 1, e_15 at rel 16.
        d_ok = Signal()
        d_in = Signal(LW + 5)
        self.comb += [
            d_ok.eq(run & (rel >= 0) & (rel < NL)),
            d_in.eq(Mux(d_ok, Mux(is_mul, R2, S), 0)),
        ]
        R3  = Signal(LW + 6, attr=DSP)
        e19 = Signal(11)                   # 19 e_15 (e_15 < 2^6).
        self.sync += [
            If(op_start, R3.eq(0)).Else(R3.eq(d_in + (R3 >> LW))),
            If(rel == 16, e19.eq(19 * R3[0:6])),
        ]
        # R4: fold e_15 into e_0 and carry again: f_k at rel k + 18, f_15 (0 or 1) at rel 33.
        edl = [Signal(LW) for _ in range(16)]
        self.sync += [edl[0].eq(R3[0:LW])] + [edl[i].eq(edl[i - 1]) for i in range(1, 16)]
        f_ok = Signal()
        f_in = Signal(LW + 1)
        self.comb += [
            f_ok.eq(run & (rel >= 17) & (rel < 17 + NL)),
            f_in.eq(Mux(f_ok, edl[-1] + Mux(rel == 17, e19, 0), 0)),
        ]
        R4 = Signal(LW + 2, attr=DSP)
        f0 = Signal(LW)
        self.sync += [
            If(op_start, R4.eq(0)).Else(R4.eq(f_in + (R4 >> LW))),
            If(rel == 18, f0.eq(R4[0:LW])),
        ]
        # Writes: f_k at rel k + 18; f_15 = 1 means the value was 2^255 + f (f < 589): f_0 += 19.
        wr_k   = Signal(4)
        wr     = Signal()
        fixup  = Signal()
        last   = Signal()
        self.comb += [
            wr_k.eq(rel - 18),
            wr.eq(run & (rel >= 18) & (rel < 18 + NL)),
            fixup.eq(run & (rel == 33) & R4[0]),
            last.eq(run & (rel == 33)),
        ]

        # Register file ports.
        self.comb += [
            If(reading,
                pa.adr.eq(Cat(cyc[0:4], sa)),
                pb.adr.eq(Cat(cyc[0:4], sb)),
            ).Elif(wr,
                pa.adr.eq(Cat(wr_k, sd)), pa.dat_w.eq(R4[0:LW]), pa.we.eq(1),
            ).Elif(fixup,
                pa.adr.eq(Cat(C(0, 4), sd)), pa.dat_w.eq(f0 + 19), pa.we.eq(1),
            ).Else(
                pa.adr.eq(self.adr), pa.dat_w.eq(self.dat_w), pa.we.eq(self.we & ~self.busy),
                pb.adr.eq(Mux(self.busy, Cat(k_limb, C(S_K, 5)), self.adr)),
            ),
            self.dat_r.eq(pb.dat_r),
        ]

        # Sequencer ----------------------------------------------------------------------------
        fsm = FSM(reset_state="IDLE")
        self.fsm = fsm
        self.comb += [self.busy.eq(~fsm.ongoing("IDLE")), run.eq(fsm.ongoing("RUN"))]
        fsm.act("IDLE",
            If(self.start,
                NextValue(single, 0),
                NextValue(pc, 0),
                NextValue(t, 254),
                NextValue(k_limb, 254 // LW),
                NextValue(k_bit, 254 % LW),
                NextState("BIT"),
            ).Elif(self.cmd_go,
                NextValue(single, 1),
                NextValue(k, 0),
                NextState("LOAD"),
            )
        )
        fsm.act("BIT",                     # pb.adr = scalar limb (k_limb).
            NextState("BIT2"),
        )
        fsm.act("BIT2",
            NextValue(k, (pb.dat_r >> k_bit)[0]),
            NextState("LOAD"),
        )
        fsm.act("LOAD",
            If(ins[0:2] == END,
                NextState("IDLE"),
            ).Else(
                NextValue(op, ins[0:2]),
                NextValue(is_mul, ins[0:2] == MUL),
                NextValue(sd, m_d), NextValue(sa, m_a), NextValue(sb, m_b),
                NextValue(rep_n, Mux(single, 0, ins[17:24])),
                NextValue(rep, 0),
                NextValue(cyc, 0),
                NextValue(rel, Mux(ins[0:2] == MUL, -35, -2)),
                NextState("RUN"),
            )
        )
        fsm.act("RUN",
            NextValue(cyc, cyc + 1),
            NextValue(rel, rel + 1),
            If(last,
                NextValue(self.ops, self.ops + 1),
                If(rep != rep_n,                       # Repeated squaring: dst = dst^2.
                    NextValue(rep, rep + 1),
                    NextValue(sa, sd), NextValue(sb, sd),
                    NextValue(cyc, 0),
                    NextValue(rel, -35),
                ).Elif(single,
                    NextState("IDLE"),
                ).Elif((pc == len(LADDER) - 1) & (t != 0),
                    NextValue(pc, 0),
                    NextValue(t, t - 1),
                    If(k_bit == 0,
                        NextValue(k_bit, LW - 1),
                        NextValue(k_limb, k_limb - 1),
                    ).Else(
                        NextValue(k_bit, k_bit - 1),
                    ),
                    NextState("BIT"),
                ).Else(
                    NextValue(pc, pc + 1),
                    NextState("LOAD"),
                )
            )
        )


class X25519(LiteXModule):
    def __init__(self):
        self.core = core = X25519Core()
        self._adr   = CSRStorage(9,  description="Register file address (slot * 16 + limb).")
        self._wdata = CSRStorage(LW, description="Write a limb at adr (adr += 1).")
        self._rdata = CSRStatus(LW,  description="Limb at adr.")
        self._start = CSR()
        self._cmd   = CSRStorage(17, description="One operation: op | dst << 2 | a << 7 | b << 12.")
        self._busy  = CSRStatus()
        self._ops   = CSRStatus(32,  description="Operations run.")

        # # #

        adr = Signal(9)
        self.sync += [
            If(self._adr.re, adr.eq(self._adr.storage)).Elif(self._wdata.re, adr.eq(adr + 1)),
        ]
        self.comb += [
            core.adr.eq(adr),
            core.dat_w.eq(self._wdata.storage),
            core.we.eq(self._wdata.re),
            self._rdata.status.eq(core.dat_r),
            core.start.eq(self._start.re),
            core.cmd.eq(self._cmd.storage),
            core.cmd_go.eq(self._cmd.re),
            self._busy.status.eq(core.busy),
            self._ops.status.eq(core.ops),
        ]
