#
# AES-GCM building blocks (encryption only: GCM needs nothing else).
#
#   AESCore : iterative AES-128/256, one round per cycle, round keys expanded on the fly (the next
#             round key is computed while the current round runs): 11 / 15 cycles per block.
#   GHASH8  : Y := (Y ^ X) * H in GF(2^128), 8 bits of X per cycle: 16 cycles per block.
#
# Blocks are 128-bit signals with byte i at bits [8i, 8i+8) (memory order of little-endian 32-bit
# words: word c = AES state column c).

from migen import *
from litex.gen import *

from crypto.ref_aes import SBOX

def _bytes(sig, n):
    return [sig[8*i:8*i+8] for i in range(n)]

def _xtime(a):
    return Cat(C(0, 1), a[0:7]) ^ Mux(a[7], C(0x1b, 8), C(0, 8))

class _SBox(Module):
    def __init__(self, x):
        self.y = Signal(8)
        self.comb += self.y.eq(Array(C(v, 8) for v in SBOX)[x])

class AESCore(LiteXModule):
    def __init__(self):
        self.key    = Signal(256)          # Bytes 0..15 (AES-128) or 0..31 (AES-256).
        self.key256 = Signal()
        self.din    = Signal(128)
        self.start  = Signal()             # Accepted when not busy.
        self.busy   = Signal()
        self.done   = Signal()             # One cycle, dout valid from then on.
        self.dout   = Signal(128)

        # # #

        st    = Signal(128)
        ka    = Signal(128)                # Round key r-1 (AES-256 expansion base).
        kb    = Signal(128)                # Round key r.
        rk    = Signal(128)                # Round key of the round being computed.
        rcon  = Signal(8)
        rot   = Signal()                   # AES-256: the next round key uses RotWord + Rcon.
        k256  = Signal()
        rnd   = Signal(4)
        last  = Signal()
        self.comb += [self.dout.eq(st), last.eq(rnd == Mux(k256, 14, 10))]

        # Key expansion: next round key from (base, kb), t from kb's last word.
        def expand(base, src, use_rot, rc):
            w3 = src[96:128]
            r = Mux(use_rot, Cat(w3[8:32], w3[0:8]), w3)
            sb = [_SBox(r[8*i:8*i+8]) for i in range(4)]
            self.submodules += sb
            t = Signal(32)
            self.comb += t.eq(Cat(*[s.y for s in sb]) ^ Mux(use_rot, rc, 0))
            w = []
            prev = t
            for j in range(4):
                n = Signal(32)
                self.comb += n.eq(base[32*j:32*j+32] ^ prev)
                w.append(n); prev = n
            out = Signal(128)
            self.comb += out.eq(Cat(*w))
            return out

        # First round key at start (from the cipher key), then one per round (from registers).
        k0, k1 = self.key[0:128], self.key[128:256]
        rk1_128 = expand(k0, k0, 1, C(0x01, 8))
        nxt = expand(Mux(k256, ka, kb), kb, Mux(k256, rot, 1), rcon)

        # Round function.
        sb = [_SBox(b) for b in _bytes(st, 16)]
        self.submodules += sb
        shifted = [sb[(i % 4) + 4 * (((i // 4) + (i % 4)) % 4)].y for i in range(16)]
        mixed = []
        for c in range(4):
            a = shifted[4*c:4*c+4]
            x = [_xtime(v) for v in a]
            mixed += [x[0] ^ x[1] ^ a[1] ^ a[2] ^ a[3],
                      a[0] ^ x[1] ^ x[2] ^ a[2] ^ a[3],
                      a[0] ^ a[1] ^ x[2] ^ x[3] ^ a[3],
                      x[0] ^ a[0] ^ a[1] ^ a[2] ^ x[3]]
        rnd_out = Signal(128)
        self.comb += rnd_out.eq(Mux(last, Cat(*shifted), Cat(*mixed)) ^ rk)

        self.sync += [
            self.done.eq(0),
            If(~self.busy,
                If(self.start,
                    st.eq(self.din ^ k0),
                    k256.eq(self.key256),
                    rnd.eq(1),
                    self.busy.eq(1),
                    If(self.key256,
                        rk.eq(k1), ka.eq(k0), kb.eq(k1), rcon.eq(0x01), rot.eq(1),
                    ).Else(
                        rk.eq(rk1_128), kb.eq(rk1_128), rcon.eq(0x02),
                    ),
                )
            ).Else(
                st.eq(rnd_out),
                rk.eq(nxt), ka.eq(kb), kb.eq(nxt),
                If(~k256 | rot, rcon.eq(_xtime(rcon))),
                rot.eq(~rot),
                rnd.eq(rnd + 1),
                If(last, self.busy.eq(0), self.done.eq(1)),
            )
        ]

def _gperm(i):
    """GCM bit index <-> packed bit position (an involution)."""
    return 8 * (i // 8) + 7 - (i % 8)

class GHASH8(LiteXModule):
    def __init__(self):
        self.h         = Signal(128)
        self.blk       = Signal(128)
        self.blk_valid = Signal()          # Y := (Y ^ blk) * H (when ready).
        self.clear     = Signal()          # Y := 0.
        self.ready     = Signal()
        self.y         = Signal(128)

        # # #

        z   = Signal(128)                  # GCM bit order: index 0 = x^0 = MSB of byte 0.
        v   = Signal(128)
        x   = Signal(128)
        cnt = Signal(5)
        self.comb += [
            self.ready.eq(cnt == 0),
            self.y.eq(Cat(*[z[_gperm(i)] for i in range(128)])),
        ]
        g = lambda s: Cat(*[s[_gperm(i)] for i in range(128)])

        # 8 steps of the bit-serial multiplier.
        zs, vs = z, [v[i] for i in range(128)]
        for j in range(8):
            vsig = Cat(*vs)
            zs = zs ^ (Replicate(x[j], 128) & vsig)
            top = vs[127]
            nv = [top] + vs[0:127]
            nv[1] = nv[1] ^ top; nv[2] = nv[2] ^ top; nv[7] = nv[7] ^ top
            vs = nv
        z_next, v_next = Signal(128), Signal(128)
        self.comb += [z_next.eq(zs), v_next.eq(Cat(*vs))]

        self.sync += [
            If(self.clear,
                z.eq(0), cnt.eq(0),
            ).Elif(cnt == 0,
                If(self.blk_valid,
                    x.eq(g(self.blk) ^ z), v.eq(g(self.h)), z.eq(0), cnt.eq(16),
                )
            ).Else(
                z.eq(z_next), v.eq(v_next), x.eq(x[8:]), cnt.eq(cnt - 1),
            )
        ]
