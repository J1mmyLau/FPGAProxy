#
# SHA-256 compression engine for LiteX (FIPS 180-4): one round per cycle, 64 cycles per block.
#
# The CPU keeps the hash state: per 64-byte block it shifts the 8 state words and the 16 message
# words in, starts the engine and reads the 8 working variables a..h after the 64 rounds, then adds
# them to its state (h[i] += out[i]: the final addition stays in software, sparing 256 flip-flops
# and 8 adders). The hot spot it takes over: the TLS 1.3 key schedule / transcript of VLESS-REALITY
# handshakes (~100 compressions, ~5000 CPU cycles each in software), VMess header KDFs, HKDF-SHA256.
#
# Small on purpose (the SoC is at ~84% LUTs):
#   - the state a..h and the message schedule window w[0..15] are loaded by shifting (one 2:1 mux at
#     the entry of each chain, not a write decode per word);
#   - h + K[t] + W[t] of the next round is added one cycle ahead (hkw), so a round is
#     T1 = hkw + S1(e) + Ch(e,f,g), a = T1 + S0(a) + Maj(a,b,c), e = d + T1.
#
# CPU interface (CSRs):
#   state   write: a <- b <- ... <- h <- value (write H0 first: after 8 writes a = H0, h = H7).
#   msg     write: w0 <- w1 <- ... <- w15 <- value (write W0 = the block's first big-endian word first).
#   start   run the 64 rounds; busy until done (the message window is consumed).
#   busy
#   out0..7 a..h after the rounds (state + out = the new state).

from migen import *

from litex.gen import *
from litex.soc.interconnect.csr import CSR, CSRStorage, CSRStatus

K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def _rotr(x, n):
    return Cat(x[n:], x[:n])


def _shr(x, n):
    return Cat(x[n:], C(0, n))


class SHA256Core(LiteXModule):
    def __init__(self):
        self.state_we  = Signal()
        self.msg_we    = Signal()
        self.dat_w     = Signal(32)
        self.start     = Signal()
        self.busy      = Signal()
        self.blocks    = Signal(32)
        v = [Signal(32, name=n) for n in "abcdefgh"]
        self.out = v

        # # #

        a, b, c, d, e, f, g, h = v
        w   = [Signal(32, name=f"w{i}") for i in range(16)]
        hkw = Signal(32)
        t   = Signal(6)
        kn  = Signal(32)                                    # K[t + 1] (K[0] at the start).
        krom = Array(C(k, 32) for k in K256)
        tn  = Signal(6)
        self.comb += [
            tn.eq(Mux(self.busy, t + 1, 0)),
            kn.eq(krom[tn]),
        ]

        s1  = Signal(32); ch = Signal(32); s0 = Signal(32); maj = Signal(32)
        t1  = Signal(32); t2 = Signal(32)
        ss0 = Signal(32); ss1 = Signal(32); wn = Signal(32)
        self.comb += [
            s1.eq(_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)),
            ch.eq((e & f) ^ (~e & g)),
            s0.eq(_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)),
            maj.eq((a & b) ^ (a & c) ^ (b & c)),
            t1.eq(hkw + s1 + ch),
            t2.eq(s0 + maj),
            ss0.eq(_rotr(w[1], 7) ^ _rotr(w[1], 18) ^ _shr(w[1], 3)),
            ss1.eq(_rotr(w[14], 17) ^ _rotr(w[14], 19) ^ _shr(w[14], 10)),
            wn.eq(ss1 + w[9] + ss0 + w[0]),                 # W[t + 16].
        ]

        self.sync += [
            If(self.busy,
                a.eq(t1 + t2), b.eq(a), c.eq(b), d.eq(c),
                e.eq(d + t1),  f.eq(e), g.eq(f), h.eq(g),
                hkw.eq(g + kn + w[1]),                      # Next round: h = g, W = w1.
                [w[i].eq(w[i + 1]) for i in range(15)], w[15].eq(wn),
                t.eq(t + 1),
                If(t == 63, self.busy.eq(0), self.blocks.eq(self.blocks + 1)),
            ).Elif(self.start,
                hkw.eq(h + kn + w[0]),
                t.eq(0),
                self.busy.eq(1),
            ).Else(
                If(self.state_we,
                    a.eq(b), b.eq(c), c.eq(d), d.eq(e), e.eq(f), f.eq(g), g.eq(h), h.eq(self.dat_w),
                ),
                If(self.msg_we,
                    [w[i].eq(w[i + 1]) for i in range(15)], w[15].eq(self.dat_w),
                ),
            ),
        ]


class SHA256(LiteXModule):
    def __init__(self):
        self.core = core = SHA256Core()
        self._state  = CSRStorage(32, description="Shift a state word in (H0 first).")
        self._msg    = CSRStorage(32, description="Shift a message word in (W0 first).")
        self._start  = CSR()
        self._busy   = CSRStatus()
        self._blocks = CSRStatus(32, description="Blocks compressed.")
        outs = []
        for i in range(8):
            o = CSRStatus(32, name=f"out{i}", description=f"Working variable {'abcdefgh'[i]} after the rounds.")
            setattr(self, f"_out{i}", o)
            outs.append(o)

        # # #

        self.comb += [
            core.state_we.eq(self._state.re),
            core.msg_we.eq(self._msg.re),
            core.dat_w.eq(Mux(self._state.re, self._state.storage, self._msg.storage)),
            core.start.eq(self._start.re),
            self._busy.status.eq(core.busy),
            self._blocks.status.eq(core.blocks),
            [o.status.eq(core.out[i]) for i, o in enumerate(outs)],
        ]
