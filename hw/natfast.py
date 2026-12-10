#
# NAT fast path: established DIRECT TCP flows (sw/baremetal/router/tcp_nat.c) forwarded from one MAC
# to the other in hardware, without the CPU.
#
# Sits between each MAC's receive FIFO (whole frames that passed the CRC check, ethdma.py) and its
# RX DMA. For each frame the first 13 words (Ethernet + IPv4 without options + TCP up to its
# checksum) are held, the flow table is looked up, then the frame goes either
#   - unchanged to the RX DMA (the CPU: lwIP, the proxy, the software NAT), or
#   - rewritten to the other MAC's transmitter (packet arbiter shared with its TX DMA):
#     MACs, TTL - 1, the address and port of the mapping, IPv4 and TCP checksums adjusted by deltas
#     the CPU computed (RFC 1624: an invalid checksum stays invalid).
# Only frames sent to the port's MAC, IPv4 TCP without IP options or fragmentation, with TTL > 1 and
# none of SYN / FIN / RST, can take the fast path: connection setup and teardown stay with the CPU, which installs a flow's two
# entries once established and removes them when it closes.
#
# Table: 512 entries (3 BRAM36), the CPU writes whole entries (7 CSR words + address + strobe).
# All fields are in memory order (little-endian packing of the bytes as they are in the frame, as
# the CPU sees them in an IPv4 header at a 4-byte boundary):
#   a(32) b(32) pa(16) pb(16) np(16) mac(48) dip(16) dtcp(16) dir(1) valid(1)
#   dir 0 (received on port 0, LAN): matches src a, dst b, src port pa, dst port pb; the source
#       becomes (wan_ip, np), the frame goes to port 1 with destination MAC mac.
#   dir 1 (received on port 1, WAN): matches src a, src port pa, dst port pb and dst = wan_ip; the
#       destination becomes (b, np), the frame goes to port 0 with destination MAC mac.
#   dip / dtcp: one's complement deltas of the IPv4 / TCP checksums (TTL included in dip).
# Index: x = a ^ b ^ (pa | pb << 16) (dir 0) or a ^ (pa | pb << 16) (dir 1),
#        h = (x ^ x >> 9 ^ x >> 18 ^ x >> 27) & 511.
# Per entry, a byte counter (TCP payload bytes of the forwarded frames): activity / statistics.

from migen import *

from litex.gen import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.csr import CSR, CSRStorage, CSRStatus

from liteeth.common import eth_phy_description

FRAME     = [("data", 32), ("nb", 2)]     # Receive FIFO words; nb: valid bytes - 1 (last word).
NENTRIES  = 512
HDR_WORDS = 13
FIELDS = {"a": (0, 32), "b": (32, 32), "pa": (64, 16), "pb": (80, 16), "np": (96, 16),
          "mac": (112, 48), "dip": (160, 16), "dtcp": (176, 16), "dir": (192, 1), "valid": (193, 1)}
E_BITS = 194

def fld(v, name):
    o, n = FIELDS[name]
    return v[o:o + n]

def nat_hash(x):
    return x[0:9] ^ x[9:18] ^ x[18:27] ^ x[27:32]


class NATFastpath(LiteXModule):
    def __init__(self):
        # Port i: frames received (sink), to its RX DMA (to_cpu), to its transmitter (to_tx: frames
        # received on the other port).
        self.sink   = [stream.Endpoint(FRAME) for i in range(2)]
        self.to_cpu = [stream.Endpoint(FRAME) for i in range(2)]
        self.to_tx  = [stream.Endpoint(eth_phy_description(32)) for i in range(2)]

        self._ctrl     = CSRStorage(1, description="1: forward the flows of the table.")
        self._wan_ip   = CSRStorage(32, description="WAN address (memory order).")
        self._mac0_lo  = CSRStorage(32, description="Port 0 MAC, bytes 0..3 (byte 0 in bits 0..7).")
        self._mac0_hi  = CSRStorage(16, description="Port 0 MAC, bytes 4..5.")
        self._mac1_lo  = CSRStorage(32, description="Port 1 MAC, bytes 0..3.")
        self._mac1_hi  = CSRStorage(16, description="Port 1 MAC, bytes 4..5.")
        self._tbl_data = []                         # (Attributes: AutoCSR does not look into lists.)
        for k in range(7):
            c = CSRStorage(32, name=f"tbl_data{k}", description=f"Entry bits {32*k}..{32*k+31}.")
            setattr(self, f"_tbl_data{k}", c)
            self._tbl_data.append(c)
        self._tbl_addr = CSRStorage(9, description="Entry index.")
        self._tbl_we   = CSR()                     # Write: store the entry (tbl_data*) at tbl_addr.
        self._cnt_sel  = CSRStorage(10, description="Byte counter to read: port (bit 9), entry.")
        self._cnt      = CSRStatus(32, description="Byte counter (TCP payload bytes, wrapping).")
        self._fwd0     = CSRStatus(32, description="Frames forwarded from port 0.")
        self._fwd1     = CSRStatus(32, description="Frames forwarded from port 1.")

        # # #

        mac = [Cat(self._mac0_lo.storage, self._mac0_hi.storage),
               Cat(self._mac1_lo.storage, self._mac1_hi.storage)]
        wan_ip = self._wan_ip.storage
        enable = self._ctrl.storage[0]

        # Flow table: port A = port 0 lookups + CPU writes, port B = port 1 lookups. A lookup is not
        # issued in a cycle with a CPU write (no read/write collision).
        table = Memory(E_BITS, NENTRIES)
        pa = table.get_port(write_capable=True)
        pb = table.get_port()
        self.specials += table, pa, pb
        cpu_we = self._tbl_we.re
        tbl_ports = [pa, pb]
        lookup_adr = [Signal(9), Signal(9)]
        self.comb += [
            pa.adr.eq(Mux(cpu_we, self._tbl_addr.storage, lookup_adr[0])),
            pa.we.eq(cpu_we),
            pa.dat_w.eq(Cat(*[d.storage for d in self._tbl_data])[:E_BITS]),
            pb.adr.eq(lookup_adr[1]),
        ]

        # Byte counters: one memory per receiving port (pipeline read-modify-write + CPU read).
        cnt_rd = []
        cnt_rw = []
        for i in range(2):
            m = Memory(32, NENTRIES, init=[0]*NENTRIES)
            rw = m.get_port(write_capable=True)
            rd = m.get_port()
            self.specials += m, rw, rd
            self.comb += rd.adr.eq(self._cnt_sel.storage[0:9])
            cnt_rd.append(rd)
            cnt_rw.append(rw)
        self.comb += self._cnt.status.eq(Mux(self._cnt_sel.storage[9], cnt_rd[1].dat_r, cnt_rd[0].dat_r))

        fwd = [self._fwd0.status, self._fwd1.status]
        for i in range(2):
            self._ingress(i, self.sink[i], self.to_cpu[i], self.to_tx[1 - i], tbl_ports[i], lookup_adr[i],
                          cnt_rw[i], mac[i], mac[1 - i], wan_ip, enable, cpu_we, fwd[i])

    def _ingress(self, i, sink, to_cpu, to_tx, tport, lookup_adr, cport, own_mac, egress_mac, wan_ip,
                 enable, cpu_we, fwd):
        w   = [Signal(32, name=f"nf{i}_hdr{k}") for k in range(HDR_WORDS)]
        hdr = Array(w)
        n     = Signal(4)                  # Header words held.
        ended = Signal()                   # The frame ended within them.
        lnb   = Signal(2)                  # nb of its last word.
        idx   = Signal(4)
        hit   = Signal()
        ent   = Signal(E_BITS)
        h     = Signal(9)

        # Parse (registers, stable from HASH on).
        sip   = Cat(w[6][16:32], w[7][0:16])
        dip   = Cat(w[7][16:32], w[8][0:16])
        sport = w[8][16:32]
        dport = w[9][0:16]
        ports = Cat(sport, dport)
        iplen  = Cat(w[4][8:16], w[4][0:8])
        doff   = w[11][20:24]
        paylen = Signal(16)
        self.comb += paylen.eq(iplen - 20 - (doff << 2))
        hdr_ok = Signal()
        self.comb += hdr_ok.eq((doff >= 5) & (iplen >= 20 + (doff << 2)))
        eligible = Signal()
        self.comb += eligible.eq(enable & (n == HDR_WORDS) & ~ended &
            (Cat(w[0], w[1][0:16]) == own_mac) &                   # Sent to this port.
            (w[3][0:16] == 0x0008) & (w[3][16:24] == 0x45) &       # IPv4, no options.
            ((w[5][0:8] & 0x3f) == 0) & (w[5][8:16] == 0) &          # Not a fragment.
            (w[5][16:24] > 1) & (w[5][24:32] == 6) &                 # TTL > 1, TCP.
            ((w[11][24:32] & 0x07) == 0) & hdr_ok &                  # No FIN / SYN / RST.
            ((dip == wan_ip) if i == 1 else 1))
        x = Signal(32)
        self.comb += [
            x.eq((sip ^ dip ^ ports) if i == 0 else (sip ^ ports)),
            h.eq(nat_hash(x)),
            lookup_adr.eq(h),
        ]
        e = tport.dat_r
        match = Signal()
        self.comb += match.eq(fld(e, "valid") & (fld(e, "dir") == i) & (fld(e, "a") == sip) &
            (fld(e, "pa") == sport) & (fld(e, "pb") == dport) & ((fld(e, "b") == dip) if i == 0 else 1))

        # Patched header words (from the held words and the entry).
        def csum_adjust(old, delta):
            s = Signal(17)
            r = Signal(16)
            self.comb += [s.eq((~old & 0xffff) + delta), r.eq(~(s[:16] + s[16]))]
            return r
        new_ipsum  = csum_adjust(w[6][0:16], fld(ent, "dip"))
        new_tcpsum = csum_adjust(w[12][16:32], fld(ent, "dtcp"))
        emac = fld(ent, "mac")
        ttl  = Signal(8)
        self.comb += ttl.eq(w[5][16:24] - 1)
        patch = [
            NextValue(w[0], emac[0:32]),
            NextValue(w[1], Cat(emac[32:48], egress_mac[0:16])),
            NextValue(w[2], egress_mac[16:48]),
            NextValue(w[5], Cat(w[5][0:16], ttl, w[5][24:32])),
            NextValue(w[12], Cat(w[12][0:16], new_tcpsum)),
        ]
        if i == 0:   # Source -> (wan_ip, np).
            patch += [
                NextValue(w[6], Cat(new_ipsum, wan_ip[0:16])),
                NextValue(w[7], Cat(wan_ip[16:32], w[7][16:32])),
                NextValue(w[8], Cat(w[8][0:16], fld(ent, "np"))),
            ]
        else:        # Destination -> (b, np).
            b = fld(ent, "b")
            patch += [
                NextValue(w[6], Cat(new_ipsum, w[6][16:32])),
                NextValue(w[7], Cat(w[7][0:16], b[0:16])),
                NextValue(w[8], Cat(b[16:32], w[8][16:32])),
                NextValue(w[9], Cat(fld(ent, "np"), w[9][16:32])),
            ]

        # Byte counter: read at the lookup address, + TCP payload length on a hit.
        cidx  = Signal(9)
        self.comb += [cport.adr.eq(cidx), cport.dat_w.eq(cport.dat_r + paylen)]

        # Output: the RX DMA or the other port's transmitter.
        out_valid = Signal()
        out_ready = Signal()
        out_data  = Signal(32)
        out_nb    = Signal(2)
        out_last  = Signal()
        be = Signal(4)
        self.comb += [
            be.eq(Mux(out_nb == 3, 0b1111, Mux(out_nb == 2, 0b0111, Mux(out_nb == 1, 0b0011, 0b0001)))),
            to_cpu.valid.eq(out_valid & ~hit), to_cpu.data.eq(out_data), to_cpu.nb.eq(out_nb),
            to_cpu.last.eq(out_last),
            to_tx.valid.eq(out_valid & hit), to_tx.data.eq(out_data), to_tx.be.eq(be),
            to_tx.last.eq(out_last), to_tx.error.eq(0),
            out_ready.eq(Mux(hit, to_tx.ready, to_cpu.ready)),
        ]

        restart = [NextValue(n, 0), NextValue(ended, 0), NextValue(hit, 0), NextState("CAPTURE")]

        fsm = FSM(reset_state="CAPTURE")
        setattr(self, f"fsm{i}", fsm)
        fsm.act("CAPTURE",
            sink.ready.eq(1),
            If(sink.valid,
                *[If(n == k, NextValue(w[k], sink.data)) for k in range(HDR_WORDS)],
                NextValue(n, n + 1),
                If(sink.last,
                    NextValue(ended, 1),
                    NextValue(lnb, sink.nb),
                    NextState("HASH"),
                ).Elif(n == HDR_WORDS - 1,
                    NextState("HASH"),
                )
            )
        )
        fsm.act("HASH",                        # Table read at h (unless the CPU writes now).
            NextValue(cidx, h),
            NextValue(idx, 0),
            If(~eligible,
                NextState("EMIT"),
            ).Elif(~cpu_we,
                NextState("LOOKUP"),
            )
        )
        fsm.act("LOOKUP",
            NextValue(hit, match),
            NextValue(ent, e),
            NextState("PATCH"),
        )
        fsm.act("PATCH",
            If(hit,
                *patch,
                cport.we.eq(1),
                NextValue(fwd, fwd + 1),
            ),
            NextState("EMIT"),
        )
        fsm.act("EMIT",                        # The held words.
            out_valid.eq(1),
            out_data.eq(hdr[idx]),
            out_last.eq(ended & (idx == n - 1)),
            out_nb.eq(Mux(ended & (idx == n - 1), lnb, 3)),
            If(out_ready,
                NextValue(idx, idx + 1),
                If(idx == n - 1,
                    If(ended, *restart).Else(NextState("PASS")),
                )
            )
        )
        fsm.act("PASS",                        # The rest of the frame.
            out_valid.eq(sink.valid),
            out_data.eq(sink.data),
            out_last.eq(sink.last),
            out_nb.eq(Mux(sink.last, sink.nb, 3)),
            sink.ready.eq(out_ready),
            If(sink.valid & out_ready & sink.last, *restart),
        )
