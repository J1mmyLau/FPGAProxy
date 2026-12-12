#!/usr/bin/env python3
"""tcpcap.py <interface> <out-file>: the TCP headers seen on an interface (the test container has no
tcpdump), one line per packet:

  <seconds> <in|out> <src>:<port> > <dst>:<port> <flags> seq <n> ack <n> len <n> win <n> [sack l-r ...]

"in" = from the simulated router (written into the TAP), "out" = to it. AF_PACKET sees a packet
before tc's ingress hook: the loss tests' dropped segments are listed too. A debug aid of the loss
tests (E2E_CAP=1 scripts/sim-e2e.sh); the capture files end up in build/e2e-out/."""
import socket, struct, sys, time

ifc, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((ifc, 0))
f = open(out, "w", buffering=1)
t0 = time.monotonic()
while True:
    pkt, addr = s.recvfrom(70000)
    if len(pkt) < 54 or pkt[12:14] != b"\x08\x00":
        continue
    ip = pkt[14:]
    ihl = (ip[0] & 15) * 4
    if ip[9] != 6:
        continue
    tot = struct.unpack("!H", ip[2:4])[0] or len(ip)   # (0 in a GSO packet: its real length.)
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:]
    sp, dp, seq, ack, off, fl, win = struct.unpack("!HHIIBBH", tcp[:16])
    thl = (off >> 4) * 4
    plen = max(0, min(tot, len(ip)) - ihl - thl)
    opts, sack, i = tcp[20:thl], [], 0
    while i < len(opts):
        k = opts[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        n = opts[i + 1] if i + 1 < len(opts) else 0
        if n < 2:
            break
        if k == 5:
            sack += [struct.unpack("!II", opts[j:j + 8]) for j in range(i + 2, i + n - 7, 8)]
        i += n
    flags = "".join(c for c, b in zip("FSRPAU", range(6)) if fl & (1 << b))
    way = "out" if addr[2] == socket.PACKET_OUTGOING else "in"
    f.write("%.6f %s %s:%d > %s:%d %s seq %d ack %d len %d win %d%s\n" % (
        time.monotonic() - t0, way, src, sp, dst, dp, flags or ".", seq, ack, plen, win,
        "".join(" sack %d-%d" % b for b in sack)))
