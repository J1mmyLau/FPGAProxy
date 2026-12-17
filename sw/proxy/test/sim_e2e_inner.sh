#!/bin/bash
# Inside the test container (root, NET_ADMIN): run the simulated router and test it.
MB="${1:-1}"
CONNS="${2:-1000}"
ONLY="${3:-}"          # "conc" / "nat" / "perf" / "thermal" / "loss" / "chain" / "vless" / "trojan" / "swap" / "keys" / "wdog": boot, then only those tests.
ulimit -n 65536        # Servers and clients of the concurrency test (thousands of sockets).
GW=/w/build/sim-e2e-${E2E_CPU:-vexriscv}${E2E_TAG:-}/gateware
W=/tmp/e2e; mkdir -p $W/www; cd $W
: > $W/console.log
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }
console() { tr -d '\000' < $W/console.log; }
wait_for() { for i in $(seq 1 "$2"); do console | grep -aq "$1" && return 0; sleep 2; done; return 1; }

# Run from a local copy (executing the simulator from NFS can end in SIGBUS).
mkdir -p $W/gw && cp -a $GW/. $W/gw/
if [ -n "${E2E_GDB:-}" ]; then   # Debug: backtrace of a simulator crash in $W/gdb.log.
    ( cd $W/gw && tail -f /dev/null | gdb -q -batch -ex "set logging file $W/gdb.log" \
        -ex "set logging redirect on" -ex "set logging enabled on" -ex "handle SIGPIPE nostop noprint" \
        -ex run -ex bt -ex "info registers rip" --args ./obj_dir/Vsim > $W/console.log 2>&1 ) &
else
    # No ASLR (as under gdb): the simulator's host-side code crashed (SIGBUS) with some layouts.
    ( cd $W/gw && tail -f /dev/null | setarch "$(uname -m)" -R stdbuf -oL -eL ./obj_dir/Vsim > $W/console.log 2>&1 ) &
fi
# WAN side in its own namespace (so LAN traffic has to go through the simulated router), set up as
# soon as the simulator has created tap1: the firmware's first NTP query then gets an answer.
for i in $(seq 1 300); do ip link show tap1 > /dev/null 2>&1 && break; sleep 1; done
ip netns add wan
ip link set tap1 netns wan
ip netns exec wan ip addr add 10.0.0.1/24 dev tap1
ip netns exec wan ip addr add 10.0.0.3/24 dev tap1     # *.nat.test (DIRECT TCP by NAT)
ip netns exec wan ip link set tap1 up
ip netns exec wan ip link set lo up
# E2E_WAN_DHCP=1 (firmware configured without wan-ip): a DHCP server on the WAN side, 10.0.0.2/24.
if [ "${E2E_WAN_DHCP:-}" = 1 ]; then
    ip netns exec wan python3 - > $W/dhcps.log 2>&1 <<'PY' &
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"tap1"); s.bind(("0.0.0.0", 67))
ip = socket.inet_aton
while True:
    m, a = s.recvfrom(1500)
    if len(m) < 240 or m[0] != 1: continue
    o, t, i = m[240:], None, 0
    while i + 1 < len(o) and o[i] != 255:
        if o[i] == 0: i += 1; continue
        if o[i] == 53: t = o[i + 2]
        i += 2 + o[i + 1]
    if t not in (1, 3): continue
    r = bytearray(300); r[0:4] = b"\x02\x01\x06\x00"; r[4:8] = m[4:8]; r[10:12] = m[10:12]
    r[16:20] = ip("10.0.0.2"); r[20:24] = ip("10.0.0.1"); r[28:44] = m[28:44]; r[236:240] = b"\x63\x82\x53\x63"
    opts = bytes([53, 1, 2 if t == 1 else 5, 54, 4]) + ip("10.0.0.1") + bytes([51, 4]) + struct.pack(">I", 3600) \
        + bytes([1, 4]) + ip("255.255.255.0") + bytes([3, 4]) + ip("10.0.0.1") + bytes([6, 4]) + ip("10.0.0.1") + b"\xff"
    r[240:240 + len(opts)] = opts
    s.sendto(bytes(r), ("255.255.255.255", 68))
    print("dhcp", "offer" if t == 1 else "ack", m[28:34].hex(), flush=True)
PY
fi
echo hello > www/hello.txt
head -c $((MB * 1048576)) /dev/urandom > www/blob
W_() { ip netns exec wan "$@"; }
# HTTP server: GET files, POST returns the md5 of the (fully read) body.
W_ python3 - > /dev/null 2>&1 <<'PY' &
import hashlib, http.server, os
os.chdir("/tmp/e2e/www")
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        n, h = int(self.headers["Content-Length"]), hashlib.md5()
        while n:
            b = self.rfile.read(min(n, 65536)); h.update(b); n -= len(b)
        r = h.hexdigest().encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()     # 10.0.0.1 and .3
PY
# Long relay timeout / keepalive: the simulated router answers ~1000x slower than real time.
W_ ssserver -U -s 10.0.0.1:8388 -m chacha20-ietf-poly1305 -k i9-test-password --timeout 7200 --tcp-keep-alive 7200 > $W/ss.log 2>&1 &
W_ ssserver -U -s 10.0.0.1:8390 -m aes-256-gcm -k i9-test-password > $W/ssaes.log 2>&1 &
W_ ssserver -U -s 10.0.0.1:8389 -m 2022-blake3-chacha20-poly1305 -k AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= > $W/ss22.log 2>&1 &
# simple-obfs http server (as obfs-server does it): request header stripped (GET + Upgrade:
# websocket required), "101 Switching Protocols" back, then the stream to ssserver.
W_ ssserver -s 10.0.0.1:8392 -m aes-128-gcm -k i9-test-password --timeout 7200 > $W/ssobfs.log 2>&1 &
# Chained proxy's server (reached only through ss1: "dialer-proxy").
W_ ssserver -s 10.0.0.1:8393 -m aes-128-gcm -k i9-home-password --timeout 7200 > $W/sshome.log 2>&1 &
W_ python3 - > $W/obfs.log 2>&1 <<'PY' &
import socket, threading
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
def serve(c):
    h = b""
    while b"\r\n\r\n" not in h:
        d = c.recv(4096)
        if not d or len(h) > 8192: c.close(); return
        h += d
    head, body = h.split(b"\r\n\r\n", 1)
    if not head.startswith(b"GET ") or b"\r\nUpgrade: websocket\r\n" not in head + b"\r\n":
        print("error: bad obfs request", head[:100], flush=True); c.close(); return
    s = socket.create_connection(("10.0.0.1", 8392))
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.13.4\r\nUpgrade: websocket\r\n"
              b"Connection: Upgrade\r\nSec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    if body: s.sendall(body)
    threading.Thread(target=pipe, args=(s, c), daemon=True).start()
    pipe(c, s)
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("10.0.0.1", 8391)); l.listen(64)
while True:
    c, _ = l.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
# REALITY camouflage sites (threaded TLS 1.3 servers, one cipher suite each).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=www.example.test \
    -keyout $W/site.key -out $W/site.crt > /dev/null 2>&1
for s in "9443 TLS_AES_128_GCM_SHA256" "9444 TLS_CHACHA20_POLY1305_SHA256"; do
    set -- $s
    printf 'openssl_conf = c\n[c]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nCiphersuites = %s\n' $2 > $W/site$1.cnf
    OPENSSL_CONF=$W/site$1.cnf W_ python3 - $1 $W/site.crt $W/site.key > $W/site$1.log 2>&1 <<'PY' &
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.0.0.1", int(sys.argv[1]))); s.listen(64)
def h(c):
    try:
        c.settimeout(600); t = ctx.wrap_socket(c, server_side=True); t.recv(4096)
        t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsite"); t.close()
    except Exception: c.close()
while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
PY
done
# HTTPS (TLS 1.3) on 0.0.0.0:443, also at 203.0.113.33 / .35: the inner connection of the VLESS
# Vision tests (a TLS client without SNI: the proxy's target stays that address).
W_ ip addr add 203.0.113.33/32 dev lo; W_ ip addr add 203.0.113.35/32 dev lo
W_ python3 - $W/site.crt $W/site.key > /dev/null 2>&1 <<'PY' &
import hashlib, http.server, os, ssl, sys
os.chdir("/tmp/e2e/www")
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        n, h = int(self.headers["Content-Length"]), hashlib.md5()
        while n:
            b = self.rfile.read(min(n, 65536)); h.update(b); n -= len(b)
        r = h.hexdigest().encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
# Trojan server certificate: chain test root (RSA-4096) <- intermediate <- leaf (RSA-2048).
sh /w/sw/proxy/test/mkx509.sh $W/x509 > /dev/null || echo "FAIL mkx509.sh"
TJFP=$(openssl x509 -in $W/x509/leaf.pem -outform DER | sha256sum | cut -c1-64)
W_ ip addr add 203.0.113.36/32 dev lo
# A Trojan server without a handshake deadline on 10.0.0.1:8447 (Python / OpenSSL): sing-box gives
# up a TLS handshake after 15 s, while the router's RSA check of the server's signature takes
# seconds of real time in simulation (~437x slower).
W_ python3 - $W/x509/chain.pem $W/x509/leaf.key i9-trojan-pw > $W/tjpy.log 2>&1 <<'PY' &
import hashlib, select, socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
want = hashlib.sha224(sys.argv[3].encode()).hexdigest().encode()
def need(t, b, n):
    while len(b) < n:
        d = t.recv(65536)
        if not d: raise EOFError
        b += d
    return b
def h(c):
    try:
        c.settimeout(1800); t = ctx.wrap_socket(c, server_side=True)
        b = need(t, b"", 60)
        if b[:56] != want or b[56:58] != b"\r\n" or b[58] != 1: print("refused", b[:58], flush=True); t.close(); return
        a = b[59]
        if a == 1: b = need(t, b, 60 + 4 + 4); host, p = socket.inet_ntoa(b[60:64]), 64
        elif a == 3: b = need(t, b, 61 + b[60] + 4); host, p = b[61:61 + b[60]].decode(), 61 + b[60]
        else: t.close(); return
        port = int.from_bytes(b[p:p + 2], "big"); rest = b[p + 4:]
        u = socket.create_connection((host, port), timeout=1800); u.sendall(rest)
        print("relay", host, port, flush=True)
        while True:
            r = [t] if t.pending() else select.select([t, u], [], [], 1800)[0]
            if not r: break
            if t in r:
                d = t.recv(65536)
                if not d: u.shutdown(socket.SHUT_WR); break
                u.sendall(d)
            if u in r:
                d = u.recv(65536)
                if not d: break
                t.sendall(d)
        while True:                              # (Upstream closed: drain the rest of its reply.)
            d = u.recv(65536)
            if not d: break
            t.sendall(d)
        t.close(); u.close()
    except Exception as e: print("error", repr(e), flush=True); c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.0.0.1", 8447)); s.listen(64)
while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
PY
cat > $W/sb.json <<'JSON'
{"log": {"level": "warn"},
 "inbounds": [
  {"type": "vmess", "listen": "10.0.0.1", "listen_port": 10086, "users": [{"name": "t", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0}]},
  {"type": "socks", "listen": "10.0.0.1", "listen_port": 1080, "users": [{"username": "u1", "password": "pw2"}]},
  {"type": "http", "listen": "10.0.0.1", "listen_port": 3128},
  {"type": "vless", "listen": "10.0.0.1", "listen_port": 8443, "users": [{"name": "t", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": ""}],
   "tls": {"enabled": true, "server_name": "www.example.test", "reality": {"enabled": true, "handshake": {"server": "10.0.0.1", "server_port": 9443},
     "private_key": "YLSLhLgiR0Ner98BQdZ4gYWTxCSDhfGvfWHdwvaEKEo", "short_id": ["0123456789abcdef"]}}},
  {"type": "vless", "listen": "10.0.0.1", "listen_port": 8444, "users": [{"name": "t", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": ""}],
   "tls": {"enabled": true, "server_name": "www.example.test", "reality": {"enabled": true, "handshake": {"server": "10.0.0.1", "server_port": 9444},
     "private_key": "YLSLhLgiR0Ner98BQdZ4gYWTxCSDhfGvfWHdwvaEKEo", "short_id": ["0123456789abcdef"]}}},
  {"type": "vless", "listen": "10.0.0.1", "listen_port": 8445, "users": [{"name": "t", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision"}],
   "tls": {"enabled": true, "server_name": "www.example.test", "reality": {"enabled": true, "handshake": {"server": "10.0.0.1", "server_port": 9443},
     "private_key": "YLSLhLgiR0Ner98BQdZ4gYWTxCSDhfGvfWHdwvaEKEo", "short_id": ["0123456789abcdef"]}}},
  {"type": "trojan", "listen": "10.0.0.1", "listen_port": 8446, "users": [{"name": "t", "password": "i9-trojan-pw"}],
   "tls": {"enabled": true, "certificate_path": "/tmp/e2e/x509/chain.pem", "key_path": "/tmp/e2e/x509/leaf.key"}}],
 "outbounds": [{"type": "direct"}]}
JSON
W_ sing-box run -c $W/sb.json > $W/sb.log 2>&1 &
# DNS (*.nat.test -> 10.0.0.3, every other name -> 10.0.0.1), NTP, UDP echo, and the "hold"
# server of the concurrency test.
W_ python3 - > /dev/null 2>&1 <<'PY' &
import socket, struct, threading, time
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.0.0.1", 53))
    while True:
        q, a = s.recvfrom(512)
        i = 12
        while q[i]: i += q[i] + 1
        qend = i + 5
        r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:qend]
        nat = q[12:qend - 4].lower().endswith(b"\x03nat\x04test\x00")
        r += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton("10.0.0.3" if nat else "10.0.0.1")
        s.sendto(r, a)
def ntp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.0.0.1", 123))
    while True:
        q, a = s.recvfrom(512)
        if len(q) < 48: continue
        t = time.time() + 2208988800
        ts = struct.pack("!II", int(t), int((t % 1) * 2**32))
        s.sendto(bytes([0x24, 1, 0, 0xec]) + bytes(8) + b"LOCL" + ts + q[40:48] + ts + ts, a)
def echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.0.0.1", 5353))
    while True:
        d, a = s.recvfrom(65535); s.sendto(d, a)
for f in (dns, ntp, echo): threading.Thread(target=f, daemon=True).start()
while True: time.sleep(3600)
PY
W_ python3 - "$CONNS" > $W/hold.log 2>&1 <<'PY' &
import asyncio, sys
import time
N = int(sys.argv[1]); st = {"cur": 0, "peak": 0, "arrived": 0, "t": time.time()}
ev = asyncio.Event()
send_sem = asyncio.Semaphore(4)
async def watchdog():           # Answer everyone once all arrived, or after 15 min without arrivals.
    while not ev.is_set():
        await asyncio.sleep(5)
        if st["arrived"] and time.time() - st["t"] > 900: ev.set()
async def h(r, w):
    st["cur"] += 1; st["peak"] = max(st["peak"], st["cur"])
    try:
        await r.readuntil(b"\r\n\r\n")
        st["arrived"] += 1; st["t"] = time.time()
        if st["arrived"] >= N: ev.set()
        await ev.wait()
        async with send_sem:                 # Responses a few at a time (a burst of N would
            await asyncio.sleep(0.3)         # overflow the simulated router's MAC).
            body = str(st["peak"]).encode()
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)); await w.drain()
    except Exception as e: print("hold:", e, flush=True)
    finally: st["cur"] -= 1; w.close()
async def main():
    srv = await asyncio.start_server(h, "10.0.0.1", 9000, backlog=4096)
    asyncio.get_running_loop().create_task(watchdog())
    async with srv: await srv.serve_forever()
asyncio.run(main())
PY
ip route add default via 192.168.10.1 dev tap0 2>/dev/null || ip route replace default via 192.168.10.1 dev tap0

wait_for "ROUTER READY" 600 || { echo "FAIL router did not boot"; console | tail -30; exit 1; }
ok "router firmware booted"
console | grep -a -E "crypto:|outbound|wan:|lan:" | sed 's/^/    /'
wait_for "time: synchronised" 300 && ok "clock set by SNTP" || bad "no NTP time"

C="curl -s --connect-timeout 120 -m 1800"
# UDP: datagrams to 10.0.0.1:5353 (echo) after resolving a name through the router's DNS relay
# (the rules route UDP by that name); checks data and the reply's source.
udp() {
    python3 - "$@" <<'PY'
import os, random, socket, struct, sys
name, n = sys.argv[1], int(sys.argv[2])
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.settimeout(120)
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00\x00\x01\x00\x01"
d.sendto(q, ("192.168.10.1", 53)); ip = socket.inet_ntoa(d.recvfrom(512)[0][-4:])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(120)
ok = 0
for i in range(n):
    m = os.urandom(random.randint(1, 1200))  # SS2022 replies add ~80 B; servers set DF (EMSGSIZE above the MTU).
    s.sendto(m, (ip, 5353))
    try:
        r, a = s.recvfrom(4096)
        ok += r == m and a == (ip, 5353)
    except socket.timeout: pass
print(ok)
PY
}
nat_tests() {
    # DIRECT by NAT: the name is resolved through the router (it learns address -> name), its rule
    # is DIRECT: the connection is forwarded at the IP level, not terminated by the proxy.
    ip=$(python3 -c "import socket; d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.settimeout(120); \
d.sendto(b'\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02dl\x03nat\x04test\x00\x00\x01\x00\x01', ('192.168.10.1', 53)); \
print(socket.inet_ntoa(d.recvfrom(512)[0][-4:]))" 2>&1)
    case "$ip" in 10.0.0.3) ;; *) bad "dl.nat.test resolved to '$ip'"; return;; esac
    $C -o $W/blob.nat http://$ip/blob -H "Host: dl.nat.test"; cmp -s www/blob $W/blob.nat && ok "${MB} MB download DIRECT by NAT ($ip) intact" || bad "nat download ($ip)"
    r=$($C -X POST --data-binary @www/blob http://$ip/upload -H "Host: dl.nat.test")
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload DIRECT by NAT (md5 verified)" || bad "nat upload: '$r'"
    wait_for "perf: dl.nat.test DIRECT-NAT" 60 && ok "DIRECT by NAT: not through the proxy (perf: DIRECT-NAT)" || bad "no DIRECT-NAT flow"
    srcmac_test
}
# A device DIRECT by its MAC (SRC-MAC rule, first): its TCP to an address the proxy would take
# (10.0.0.1, no name) goes by NAT from the SYN on; the MAC from the router's ARP table.
srcmac_test() {
    local API="http://192.168.10.1:9090" AUTH="Authorization: Bearer i9-api-secret" r n0 mac i
    A() { curl -s --connect-timeout 120 -m 600 -H "$AUTH" "$@"; }
    mac=$(cat /sys/class/net/tap0/address)
    r=$(A $API/dhcp); case "$r" in '{"leases":['*']}') ok "API: GET /dhcp ($r)";; *) bad "GET /dhcp: '$r'";; esac
    A $API/configs/raw > $W/cfg-mac0.yaml
    python3 - $W/cfg-mac0.yaml "$mac" > $W/cfg-mac.yaml <<'PY'
import re, sys
s, n = re.subn(r"(?m)^rules:\n", lambda m: m.group(0) + f"  - SRC-MAC,{sys.argv[2]},DIRECT\n", open(sys.argv[1]).read(), 1)
assert n == 1
sys.stdout.write(s)
PY
    r=$(A -X PUT --data-binary @$W/cfg-mac.yaml "$API/configs?save=false")
    case "$r" in *'"skipped":0'*'"saved":false'*) ;; *) bad "SRC-MAC config: '$r'"; return;; esac
    n0=$(console | grep -ac "DIRECT-NAT up")
    $C -o $W/blob.mac http://10.0.0.1/blob; cmp -s www/blob $W/blob.mac && ok "${MB} MB download with SRC-MAC,$mac,DIRECT intact" || bad "SRC-MAC download"
    # (The flow's "perf:" line comes as the router sees it end: a while later here.)
    for i in $(seq 1 60); do [ "$(console | grep -ac "DIRECT-NAT up")" -gt "$n0" ] && break; sleep 2; done
    [ "$(console | grep -ac "DIRECT-NAT up")" -gt "$n0" ] && ok "SRC-MAC (the client's, first): by NAT from the SYN, not through the proxy" || bad "SRC-MAC: no DIRECT-NAT flow"
    A -X PUT --data-binary @$W/cfg-mac0.yaml "$API/configs?save=false" > /dev/null     # (The rules before.)
}
if [ "$ONLY" = nat ]; then nat_tests; fi
# Port roles (portdet.c, hw PortSwap): with E2E_SWAP=1 the simulator has PHY 0 on the WAN side; the
# router finds the upstream (the static WAN's gateway answers its ARP probe on the LAN side) and
# swaps the PHYs; its DHCP server answers once the roles are known.
swap_tests() {
    local want=false r pr
    [ "${E2E_SWAP:-}" = 1 ] && want=true
    # (The roles take a few probe rounds: up to minutes of real time here.)
    for i in $(seq 1 60); do
        pr=$(curl -s -m 120 -H "Authorization: Bearer i9-api-secret" http://192.168.10.1:9090/version | grep -o '"ports":{[^}]*}')
        echo "$pr" | grep -q '"known":true' && break
        sleep 5
    done
    # VMess first: its timestamps are checked against the server's clock, and the simulated clock falls behind.
    r=$($C http://203.0.113.20/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via vm1 (ports swapped $want)" || bad "vm1: '$r'"
    echo "$pr" | grep -q "\"known\":true,\"swapped\":$want" \
        && ok "ports: roles found, swapped $want ($(console | tr -d '\r' | grep -a "^ports: " | paste -sd'|'))" \
        || bad "ports: $pr, want swapped $want ($(console | tr -d '\r' | grep -a "^ports: " | paste -sd'|'))"
    r=$(python3 - <<'PY'
import os, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"tap0"); s.bind(("0.0.0.0", 68)); s.settimeout(60)
mac, xid = b"\x02\x00\x5e" + os.urandom(3), os.urandom(4)
m = bytes([1, 1, 6, 0]) + xid + bytes(20) + mac + bytes(10 + 192) + b"\x63\x82\x53\x63\x35\x01\x01\xff"
for _ in range(10):                     # (a client resends its DISCOVER too)
    s.sendto(m, ("255.255.255.255", 67))
    try:
        while True:
            r, a = s.recvfrom(1500)
            if r[4:8] == xid and r[0] == 2: break
        print(socket.inet_ntoa(r[16:20]), a[0]); break
    except socket.timeout: pass
PY
)
    case "$r" in "192.168.10.1"[0-9][0-9]" 192.168.10.1") ok "LAN DHCP server answers on the LAN side (offer $r)";; *) bad "dhcp on the LAN side: '$r'";; esac
    r=$($C http://10.0.0.1/hello.txt); [ "$r" = hello ] && ok "TCP DIRECT through the router (ports swapped $want)" || bad "direct: '$r'"
    [ "$(udp a.udp-ss.test 5)" = 5 ] && ok "UDP via ss1 (ports swapped $want)" || bad "udp via ss1"
    [ "${E2E_WAN_DHCP:-}" = 1 ] && echo "    WAN DHCP server: $(paste -sd' ' $W/dhcps.log)"
    nat_tests
}
if [ "$ONLY" = swap ]; then swap_tests; fi
keys_tests() {
    # Carrier keys (keys.c), pressed through the simulation register (PUT /keys). Run with
    # E2E_CFLAGS=-DKEY_LONG_MS=300: a long press is then ~2 min of real time here. A short press:
    # held until the firmware's debounced state shows it, then released.
    local A="Authorization: Bearer i9-api-secret" U=http://192.168.10.1:9090
    kget() { curl -s -m 120 -H "$A" $U/keys; }
    kput() { curl -s -m 120 -X PUT -H "$A" -d "{\"pressed\":$1}" $U/keys; }
    kev() { kget | grep -o '"events":[0-9]*' | cut -d: -f2; }
    press() {   # <mask> short|long: 0 when the firmware did an action for it
        local e0 i; e0=$(kev); kput $1
        if [ "$2" = short ]; then
            for i in $(seq 1 60); do kget | grep -q "\"pressed\":$1," && break; sleep 2; done
            kput 0
        fi
        for i in $(seq 1 120); do [ "$(kev)" != "$e0" ] && break; sleep 3; done
        kput 0
        [ "$(kev)" != "$e0" ]
    }
    mode() { curl -s -m 120 -H "$A" $U/configs | grep -o '"mode":"[a-z]*"' | cut -d'"' -f4; }
    sel() { curl -s -m 120 -H "$A" $U/proxies/SEL | grep -o '"now":"[^"]*"' | cut -d'"' -f4; }
    local m0 m1 m2 s0 s1 s2
    m0=$(mode); press 1 short; m1=$(mode); press 1 short; m2=$(mode)
    [ "$m0/$m1/$m2" = rule/direct/rule ] && ok "key SW0: mode rule -> direct -> rule ($(kget | grep -o '"last":"[^"]*"'))" \
        || bad "key SW0: mode $m0 -> $m1 -> $m2"
    s0=$(sel); press 2 short; s1=$(sel); press 2 long; s2=$(sel)
    [ "$s0/$s1/$s2" = ss1/REJECT/ss1 ] && ok "key SW1: group SEL ss1 -> next (REJECT) -> first (ss1) by a long press" \
        || bad "key SW1: SEL $s0 -> $s1 -> $s2"
    local i k=no
    if press 4 short; then
        for i in $(seq 1 60); do curl -s -m 120 -H "$A" $U/version | grep -q '"known":true,"swapped":false' && { k=yes; break; }; sleep 5; done
    fi
    [ $k = yes ] && ok "key SW2: the ports' roles found again ($(console | tr -d '\r' | grep -a "^ports: " | tail -2 | paste -sd'|'))" \
        || bad "key SW2: $(kget)"
    r=$($C http://10.0.0.1/hello.txt); [ "$r" = hello ] && ok "TCP DIRECT after the keys" || bad "direct after keys: '$r'"
}
if [ "$ONLY" = keys ]; then keys_tests; fi
wdog_tests() {
    # Watchdog (main.c): a trap, a stopped main loop and a failed lwIP assertion reset the SoC, which
    # comes back (BIOS; here the firmware is still in RAM) with what happened in /version (an assertion:
    # its message and file:line); a loop with interrupts off is left to the hardware watchdog (no
    # record written: the boot finds the one it armed); POST /restart resets without a record.
    # Run with E2E_CFLAGS="-DWDOG_TICK_HZ=20 -DWDOG_LIMIT_TICKS=4 -DWDOG_HW_S=1" (200 ms and 1 s
    # limits: minutes here).
    local API="http://192.168.10.1:9090" AUTH="Authorization: Bearer i9-api-secret" r n t p i co
    # (/version: "cpuOnlyResets" after "resets": soc_rst that reset the CPU only, main.c soc_reset; the
    # simulator's --soc-rst-miss makes some. Taken out here, shown with each result.)
    wver() { r=$(curl -s -m 600 -H "$AUTH" $API/version); co=$(echo "$r" | grep -o '"cpuOnlyResets":[0-9]*' | cut -d: -f2)
             r=$(echo "$r" | sed 's/,"cpuOnlyResets":[0-9]*//'); }
    wver
    echo "$r" | grep -q '"watchdog":{"hardware":true,"resets":0}' && ok "watchdog on (timer interrupt + hardware), no resets yet" \
        || bad "watchdog at boot: $r"
    for t in trap hang assert hwhang restart; do
        n=$(console | grep -ac "ROUTER READY")
        p=/debug/$t; [ $t = restart ] && p=/restart
        r=$(curl -s -m 600 -H "$AUTH" -X POST -o /dev/null -w '%{http_code}' $API$p); [ "$r" = 204 ] || bad "POST $p: $r"
        for i in $(seq 1 900); do [ "$(console | grep -ac 'ROUTER READY')" -gt "$n" ] && break; sleep 2; done
        [ "$(console | grep -ac 'ROUTER READY')" -gt "$n" ] || { bad "no reboot after POST $p"; console | tail -20; return; }
        wver
        case $t in
        trap) echo "$r" | grep -q '"resets":1,"last":{"kind":"trap","mcause":"0x00000002"' \
                && ok "trap -> reset, recorded: $(echo "$r" | grep -o '"last":{[^}]*}')" || bad "after the trap: $r";;
        hang) echo "$r" | grep -q '"resets":2,"last":{"kind":"hang"' \
                && ok "main loop stopped -> watchdog reset, recorded: $(echo "$r" | grep -o '"last":{[^}]*}')" || bad "after the hang: $r";;
        assert) echo "$r" | grep -q '"resets":3,"last":{"kind":"assert","assert":"test (POST /debug/assert)","where":"main.c:[0-9]*"' \
                && ok "lwIP assertion -> reset, recorded: $(echo "$r" | grep -o '"last":{[^}]*}')" || bad "after the assertion: $r";;
        hwhang) echo "$r" | grep -q '"resets":4,"last":{"kind":"hardware","uptimeS":[0-9]*}' \
                && ok "interrupts off -> hardware watchdog reset, counted: $(echo "$r" | grep -o '"last":{[^}]*}')" || bad "after the hardware watchdog: $r";;
        restart) echo "$r" | grep -q '"resets":4}' && ok "POST /restart: back, no record, count kept" || bad "after the restart: $r";;
        esac
        r=$($C http://10.0.0.1/hello.txt); [ "$r" = hello ] && ok "TCP DIRECT after the reset ($t; CPU-only resets so far: ${co:-?})" \
            || bad "direct after $t: '$r'"
    done
    console | grep -a "WATCHDOG\|TRAP\|watchdog:\|control:\|lwIP assert" | sed 's/^/    /'
}
if [ "$ONLY" = wdog ]; then wdog_tests; fi
chain_tests() {
    # Chained outbounds: home (dialer-proxy: ss1) and home2 (through the group SEL -> ss1): the
    # router's connection to the chained proxy goes through the loopback and is relayed by ss1.
    r=$($C http://203.0.113.27/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via chained proxy (home, dialer-proxy ss1)" || bad "chain: '$r'"
    r=$($C http://203.0.113.28/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via chained proxy (home2, dialer-proxy group SEL -> ss1)" || bad "chain via group: '$r'"
    $C -o $W/blob.chain http://203.0.113.27/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.chain && ok "${MB} MB download through the chain intact" || bad "chain download"
    r=$($C -X POST --data-binary @www/blob http://203.0.113.27/upload -H "Host: 10.0.0.1")
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through the chain (md5 verified)" || bad "chain upload: '$r'"
    sleep 3
    console | grep -aq "perf: 10.0.0.1 ss1 " && console | grep -aq "perf: 10.0.0.1 home " \
        && ok "chain: two connections (home -> loopback, hop -> ss1)" || bad "chain: no home / ss1 hop perf lines"
}
if [ "$ONLY" = chain ]; then chain_tests; fi
vless_tests() {
    # VLESS + REALITY: TLS 1.3 client, X25519 on the engine, records on the AES-GCM / ChaCha engines.
    r=$($C http://203.0.113.33/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via VLESS + REALITY (TLS_AES_128_GCM_SHA256) -> sing-box" || bad "vless: '$r'"
    $C -o $W/blob.vl http://203.0.113.33/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.vl && ok "${MB} MB download through VLESS + REALITY (AES-GCM engine) intact" || bad "vless download"
    r=$($C -X POST --data-binary @www/blob http://203.0.113.34/upload -H "Host: 10.0.0.1")
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through VLESS + REALITY (TLS_CHACHA20_POLY1305_SHA256, ChaCha engine; md5 verified)" || bad "vless chacha upload: '$r'"
    # XTLS Vision: HTTPS (TLS 1.3) inside, raw after the inner handshake; the same through vl.
    local t
    r=$(W_ curl -sk -m 60 https://203.0.113.35/hello.txt)
    [ "$r" = hello ] && ok "inner HTTPS server answers on the WAN side" || bad "inner HTTPS server: '$r'"
    for v in "35 vlv" "33 vl"; do
        set -- $v
        t=$($C -k -w '%{time_total}' -o $W/blob.s$2 https://203.0.113.$1/blob; echo " rc $?")
        cmp -s www/blob $W/blob.s$2 && ok "${MB} MB HTTPS download (TLS 1.3 inside) through $2 intact (${t% rc*} s real time)" \
            || { bad "$2 https download (${t})"; grep -i "error\|fail" $W/sb.log | tail -3; }
        sleep 3
    done
    r=$($C -k -X POST --data-binary @www/blob https://203.0.113.35/upload)
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB HTTPS upload through VLESS Vision (md5 verified)" || bad "vision upload: '$r'"
    r=$($C http://203.0.113.35/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "plain HTTP through VLESS Vision (padding, then end)" || bad "vision http: '$r'"
    sleep 3
    # (The console's statistics come every 2 s of simulated time, ~15 min here: the API has them now.)
    r=$(curl -s -m 600 -H "Authorization: Bearer i9-api-secret" http://192.168.10.1:9090/version | grep -o '"visionDirect":{[^}]*}')
    echo "$r" | grep -q '"up":[1-9][0-9]*,"down":[1-9]' \
        && ok "vision: connections went raw after the inner TLS 1.3 handshake: $r" || bad "vision: no direct switch ($r)"
}
if [ "$ONLY" = vless ]; then
    vless_tests
    for i in $(seq 1 30); do     # (Checked by the rounds of group VLG.)
        r=$(curl -s -m 600 -H "Authorization: Bearer i9-api-secret" http://192.168.10.1:9090/proxies/vl/delay)
        echo "$r" | grep -q '"delay":[1-9]' && break; sleep 10
    done
    echo "$r" | grep -q '"delay":[1-9]' && ok "API: /proxies/vl/delay $r (health check through VLESS + REALITY)" || bad "vless delay api: $r"
    sleep 3; console | grep -a "perf: .* vl\|x25519\|sha256\|vless" | tail -8
fi
# Trojan: TLS 1.3 to sing-box with an RSA certificate chain (RSA-PSS CertificateVerify checked
# on the CPU, records on the AES-GCM engine). The outbounds go in at run time, pinned to the
# fingerprint of this run's certificate: PUT /configs?save=false (flash untouched).
# trojan_config: put them in (203.0.113.36 tj, .37 tjsk, .38 tjbad, .39 tjpin); 1 if that failed.
trojan_config() {
    local API="http://192.168.10.1:9090" AUTH="Authorization: Bearer i9-api-secret" r
    A() { curl -s --connect-timeout 120 -m 600 -H "$AUTH" "$@"; }
    A $API/configs/raw > $W/cfg-tj0.yaml
    python3 - $W/cfg-tj0.yaml "$TJFP" > $W/cfg-tj.yaml <<'PY'
import re, sys
s, fp = open(sys.argv[1]).read(), sys.argv[2]
tj, sb = "type: trojan, server: 10.0.0.1, port: 8447", "type: trojan, server: 10.0.0.1, port: 8446"
px = (f"  - {{name: tj, {tj}, password: i9-trojan-pw, sni: trojan.test, fingerprint: {fp}, udp: false}}\n"
      f"  - {{name: tjsk, {sb}, password: i9-trojan-pw, skip-cert-verify: true}}\n"
      f"  - {{name: tjbad, {tj}, password: wrong, fingerprint: {fp}}}\n"
      f"  - {{name: tjpin, {tj}, password: i9-trojan-pw, fingerprint: {'00' * 32}}}\n")
rl = "".join(f"  - IP-CIDR,203.0.113.{36 + i}/32,{n}\n" for i, n in enumerate(["tj", "tjsk", "tjbad", "tjpin"]))
s, a = re.subn(r"(?m)^proxies:\n", lambda m: m.group(0) + px, s, 1)
s, b = re.subn(r"(?m)^rules:\n", lambda m: m.group(0) + rl, s, 1)
assert a == b == 1
sys.stdout.write(s)
PY
    r=$(A -X PUT --data-binary @$W/cfg-tj.yaml "$API/configs?save=false")
    echo "$r" | grep -q '"saved":false' && ok "trojan outbounds added at run time (PUT /configs?save=false)" || { bad "trojan config: $r"; return 1; }
}
trojan_tests() {
    local API="http://192.168.10.1:9090" AUTH="Authorization: Bearer i9-api-secret" r t
    A() { curl -s --connect-timeout 120 -m 600 -H "$AUTH" "$@"; }
    trojan_config || return
    t=$($C -w ' %{time_total}' http://203.0.113.36/hello.txt -H "Host: 10.0.0.1" | tr -d '\n')
    [ "${t% *}" = hello ] && ok "TCP via Trojan (TLS 1.3, RSA-2048 PSS CertificateVerify, fingerprint pin) -> Python / OpenSSL server (${t#* } s real time)" || bad "trojan: '$t'"
    $C -o $W/blob.tj http://203.0.113.36/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.tj && ok "${MB} MB download through Trojan intact" || bad "trojan download"
    r=$($C -X POST --data-binary @www/blob http://203.0.113.37/upload -H "Host: 10.0.0.1")
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through Trojan (skip-cert-verify) -> sing-box (md5 verified)" || bad "trojan upload: '$r'"
    r=$($C -k https://203.0.113.36/hello.txt); [ "$r" = hello ] && ok "HTTPS (TLS 1.3 inside) through Trojan" || bad "trojan https: '$r'"
    for p in "38 wrong password (the server closes)" "39 wrong fingerprint"; do
        r=$($C -m 600 http://203.0.113.${p%% *}/hello.txt -H "Host: 10.0.0.1"); [ -z "$r" ] && ok "trojan ${p#* }: refused" || bad "trojan ${p%% *}: '$r'"
    done
    r=$(A $API/version | grep -o '"trojan":{[^}]*}')
    echo "$r" | grep -q '"handshakes":[4-9]' && ok "API: trojan counters $r" || bad "trojan counters: '$r'"
    grep -a "refused\|error" $W/tjpy.log | head -3 | sed 's/^/    server: /'
    sleep 3; console | grep -a "trojan\|perf: .* tj" | tail -6 | sed 's/^/    /'
}
if [ "$ONLY" = trojan ]; then trojan_tests; fi
# Thermal protection: the die temperature (XADC; in simulation a stand-in register the firmware
# sets through PUT /thermal) and the throttling states with their hysteresis (limit 80 C).
thermal_tests() {
    local API="http://192.168.10.1:9090" AUTH="Authorization: Bearer i9-api-secret" r t slept
    A() { curl -s --connect-timeout 120 -m 600 -H "$AUTH" "$@"; }
    st() { A $API/thermal | sed -n 's/.*"state":"\([a-z]*\)".*/\1/p'; }
    T() { A -X PUT -d "{\"temperature\":$1}" -o /dev/null -w '%{http_code}' $API/thermal; }
    r=$(A $API/thermal)
    echo "$r" | grep -q '"temperature":45\.' && echo "$r" | grep -q '"state":"normal"' \
        && ok "thermal: die temperature and VCCINT reported (GET /thermal: $r)" || bad "thermal: $r"
    r=$(T 77); [ "$r" = 204 ] && [ "$(st)" = warm ] && ok "thermal: 77 C -> warm (logged, no throttling)" || bad "thermal 77: $r $(st)"
    T 83 > /dev/null; [ "$(st)" = throttled ] && ok "thermal: 83 C -> throttled" || bad "thermal 83: $(st)"
    t=$($C -w '%{time_total}' -o $W/blob.hot http://10.0.0.1/blob)
    cmp -s www/blob $W/blob.hot && ok "thermal: ${MB} MB download while throttled intact (${t} s real time)" || bad "thermal: throttled download"
    slept=$(A $API/thermal | sed -n 's/.*"sleptMs":\([0-9]*\).*/\1/p')
    [ "${slept:-0}" -gt 0 ] && ok "thermal: the CPU slept ${slept} ms (WFI) while throttled" || bad "thermal: no sleep (${slept})"
    T 88 > /dev/null; [ "$(st)" = critical ] && ok "thermal: 88 C -> critical" || bad "thermal 88: $(st)"
    T 82 > /dev/null; [ "$(st)" = critical ] && ok "thermal: 82 C stays critical (hysteresis: below 80 C to leave)" || bad "thermal 82: $(st)"
    T 78 > /dev/null; [ "$(st)" = throttled ] && ok "thermal: 78 C -> throttled" || bad "thermal 78: $(st)"
    T 72 > /dev/null; [ "$(st)" = warm ] && ok "thermal: 72 C -> warm" || bad "thermal 72: $(st)"
    T 45 > /dev/null; [ "$(st)" = normal ] && ok "thermal: 45 C -> normal" || bad "thermal 45: $(st)"
    console | grep -aq "thermal: 83.0 C: warm -> throttled" && ok "thermal: state changes logged" || bad "thermal: no log line"
}
if [ "$ONLY" = thermal ]; then thermal_tests; fi
# Losses: 2% of the router's full-size TCP segments dropped on their way to the peer (tc on the
# ingress of the LAN host and of the WAN side): the router's TCP is the sender that recovers, from
# the peers' SACKs (fast recovery, lwip-patches/0008). Only data segments of 1024..2047 bytes: a
# lost SYN-ACK or tail would wait for a retransmission time-out, minutes of real time here.
loss_tests() {
    local t r m
    m=$(md5sum < www/blob | cut -d' ' -f1)
    # lossy <dev> <ingress|egress> <sport|dport> <port>: every 50th such segment (1 KB or more) is
    # dropped (deterministic: runs of different firmware compare).
    lossy() {
        $NS tc filter add dev $1 $2 protocol ip prio 1 u32 match ip protocol 6 0xff \
            match ip $3 $4 0xffff match u16 0x0400 0xfc00 at 2 action gact pass random determ drop 50
    }
    loss_round() {  # loss_round <whose segments>: the four transfers.
        local caps=""
        if [ -n "${E2E_CAP:-}" ]; then   # TCP headers on both TAPs: /out/cap-<round>-{lan,wan}.txt
            python3 /w/sw/proxy/test/tcpcap.py tap0 /out/cap-$2-lan.txt & caps="$!"
            W_ python3 /w/sw/proxy/test/tcpcap.py tap1 /out/cap-$2-wan.txt & caps="$caps $!"
            sleep 1
        fi
        t=$($C -w '%{time_total}' -o $W/blob.l1 http://10.0.0.1/blob)
        cmp -s www/blob $W/blob.l1 && ok "loss 2% of $1: ${MB} MB download DIRECT intact (${t} s real time)" || bad "loss ($1): DIRECT download"
        t=$($C -w '%{time_total}' -o $W/blob.l2 http://203.0.113.10/blob -H "Host: 10.0.0.1")
        cmp -s www/blob $W/blob.l2 && ok "loss 2% of $1: ${MB} MB download through ss1 intact (${t} s real time)" || bad "loss ($1): ss1 download"
        r=$($C -w ' %{time_total}' -X POST --data-binary @www/blob http://10.0.0.1/upload)
        [ "${r% *}" = "$m" ] && ok "loss 2% of $1: ${MB} MB upload DIRECT (md5 verified, ${r#* } s real time)" || bad "loss ($1): DIRECT upload: '$r'"
        r=$($C -w ' %{time_total}' -X POST --data-binary @www/blob http://203.0.113.10/upload -H "Host: 10.0.0.1")
        [ "${r% *}" = "$m" ] && ok "loss 2% of $1: ${MB} MB upload through ss1 (md5 verified, ${r#* } s real time)" || bad "loss ($1): ss1 upload: '$r'"
        [ -n "$caps" ] && kill $caps
        echo "    segments dropped: LAN $(tc -s filter show dev tap0 $2 | grep -o 'dropped [0-9]*' | head -1), WAN $(W_ tc -s filter show dev tap1 $2 | grep -o 'dropped [0-9]*' | tr '\n' ' ')"
    }
    tc qdisc add dev tap0 clsact; W_ tc qdisc add dev tap1 clsact
    # What the router sends (to the client in downloads, to the server in uploads): its
    # retransmissions (SACK recovery).
    NS= lossy tap0 ingress sport 80; NS=W_ lossy tap1 ingress dport 80; NS=W_ lossy tap1 ingress dport 8388
    loss_round "what the router sends" ingress
    tc filter del dev tap0 ingress; W_ tc filter del dev tap1 ingress
    # Tail loss (tail loss probe, lwip-patches/0013): 6 responses of one data frame each (700 B: IP
    # length 512..1023, which nothing else here has) on one kept-alive connection (HTTP/1.1 server on
    # 8080), every second of those frames lost on the way from the router. Nothing comes after such
    # a frame (the next request waits for it), so no duplicate ACK; without the probe each waits for
    # the retransmission time-out. (Closing connections do not show it: the FIN behind the lost frame
    # brings a SACK, and 0012's early retransmit repairs it.) The server writes each response (status
    # line, headers and body) at once: one segment. curl without TCP keepalive: its probe (after 60 s
    # of real time, about the probe timeout's 90 ms of simulated time) is a duplicate ACK, and early
    # retransmit (one frame in flight) repaired the loss with it whenever it came first: 4 or all 5
    # of the losses, and with all 5 no probe went and the test failed.
    head -c 700 www/blob > www/small; head -c 65536 www/blob > www/b64k
    W_ python3 - > /dev/null 2>&1 <<'PY' &
import http.server
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        with open("/tmp/e2e/www" + self.path, "rb") as f:
            b = f.read()
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
PY
    for i in $(seq 1 50); do W_ curl -s -o /dev/null -m 2 http://127.0.0.1:8080/small && break; sleep 0.2; done
    local n=0 t0 t1 c0 c1 d
    tlc() {     # The loss counters, from the perf line of a 64 KB transfer (printed from 64 KB on).
        $C -o $W/b64k http://10.0.0.1/b64k; sleep 3
        console | grep -a "perf: 10.0.0.1 DIRECT" | tail -1 | grep -o "rto [0-9]* tlp [0-9]*"
    }
    c0=$(tlc)
    local caps=""
    if [ -n "${E2E_CAP:-}" ]; then
        python3 /w/sw/proxy/test/tcpcap.py tap0 /out/cap-tail-lan.txt & caps="$!"
        W_ python3 /w/sw/proxy/test/tcpcap.py tap1 /out/cap-tail-wan.txt & caps="$caps $!"
        sleep 1
    fi
    tc filter add dev tap0 ingress protocol ip prio 1 u32 match ip protocol 6 0xff match ip sport 8080 0xffff \
        match u16 0x0200 0xfe00 at 2 action gact pass random determ drop 2
    t0=$(date +%s.%N)
    local conns=$($C --no-keepalive -w '%{num_connects}\n' $(for i in $(seq 1 6); do echo "-o $W/small.$i http://10.0.0.1:8080/small"; done) | awk '{ s += $1 } END { print s }')
    t1=$(date +%s.%N)
    for i in $(seq 1 6); do cmp -s www/small $W/small.$i && n=$((n + 1)); done
    d=$(tc -s filter show dev tap0 ingress | grep -o 'dropped [0-9]*' | head -1)
    tc filter del dev tap0 ingress
    [ -n "$caps" ] && kill $caps
    c1=$(tlc)
    set -- $c0; local r0=$2 p0=$4; set -- $c1
    echo "    response frames $d; connections $conns; time-outs +$(($2 - r0)), probes +$(($4 - p0))"
    [ $n = 6 ] && [ "$conns" = 1 ] && [ $(($4 - p0)) -ge 1 ] && [ $(($2 - r0)) = 0 ] \
        && ok "tail loss: 6 short responses on one connection intact in $(awk "BEGIN { printf \"%.1f\", $t1 - $t0 }") s real time, lost tails resent by the probe (+$(($4 - p0))), no time-out" \
        || bad "tail loss: $n/6 intact, '$c0' -> '$c1'"
    # What the router receives (from the server in downloads, from the client in uploads): its
    # out-of-order queue and SACKs. (One segment per packet: tc sees the TAPs' egress before GSO
    # splits the senders' 64 KB packets.)
    ip link set tap0 gso_max_segs 1; W_ ip link set tap1 gso_max_segs 1
    NS= lossy tap0 egress dport 80; NS=W_ lossy tap1 egress sport 80; NS=W_ lossy tap1 egress sport 8388
    loss_round "what the router receives" egress
    ip link set tap0 gso_max_segs 65535; W_ ip link set tap1 gso_max_segs 65535
    tc qdisc del dev tap0 clsact; W_ tc qdisc del dev tap1 clsact
}
if [ "$ONLY" = loss ]; then loss_tests; fi
# Throughput only (E2E_ONLY=perf): the transfers one after the other; with a profiling build, each
# waits for the profile dump of the previous one (printed after its "perf:" line).
PH=0    # "phase:" lines seen (profiling builds: one per transfer, the end of its dump)
settle() {
    # Profiling builds dump the transfer's profile after it, in the main loop: minutes of real time
    # here (the next transfer's SYNs went unanswered past curl's connect timeout: wait for it).
    local t0=$(date +%s) i=0 n=$PH
    if [ -n "${E2E_PROFILE:-}" ]; then
        for i in $(seq 1 450); do n=$(console | grep -ac "phase:"); [ "$n" -gt "$PH" ] && break; sleep 2; done
        PH=$n
    else sleep 5; fi
    echo "    (settle: $(( $(date +%s) - t0 )) s$([ "$i" = 450 ] && echo ", gave up waiting for the dump"))"
}
if [ "$ONLY" = perf ]; then
    for t in "20 vm1" "25 vmaes" "10 ss1" "24 ssaes" "33 vl" "34 vlcc"; do
        set -- $t
        t=$($C -w '%{time_total}' -o $W/blob.$2 http://203.0.113.$1/blob -H "Host: 10.0.0.1")
        cmp -s www/blob $W/blob.$2 && ok "${MB} MB download through $2 intact (${t} s real time)" || bad "$2 download"
        settle
    done
    r=$($C -X POST --data-binary @www/blob http://203.0.113.10/upload -H "Host: 10.0.0.1"); rc=$?
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through ss1 (md5 verified)" || bad "ss1 upload: '$r' (curl exit $rc)"
    settle
    r=$($C -X POST --data-binary @www/blob http://203.0.113.24/upload -H "Host: 10.0.0.1"); rc=$?
    [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through ssaes (md5 verified)" || bad "ssaes upload: '$r' (curl exit $rc)"
    settle
    $C -o $W/blob.direct http://10.0.0.1/blob; cmp -s www/blob $W/blob.direct && ok "${MB} MB download DIRECT intact" || bad "direct download"
    settle
    # Trojan (TLS 1.3, AES-GCM records) to sing-box: Go's TLS cuts the records as real servers do.
    if trojan_config; then
        t=$($C -w '%{time_total}' -o $W/blob.tjsk http://203.0.113.37/blob -H "Host: 10.0.0.1")
        cmp -s www/blob $W/blob.tjsk && ok "${MB} MB download through tjsk intact (${t} s real time)" || bad "tjsk download"
        settle
        r=$($C -X POST --data-binary @www/blob http://203.0.113.37/upload -H "Host: 10.0.0.1"); rc=$?
        [ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through tjsk (md5 verified)" || bad "tjsk upload: '$r' (curl exit $rc)"
        settle
    fi
    nat_tests
    settle
fi
if [ "$ONLY" != conc ] && [ "$ONLY" != nat ] && [ "$ONLY" != perf ] && [ "$ONLY" != thermal ] && [ "$ONLY" != loss ] && [ "$ONLY" != chain ] && [ "$ONLY" != vless ] && [ "$ONLY" != trojan ] && [ "$ONLY" != swap ] && [ "$ONLY" != keys ] && [ "$ONLY" != wdog ]; then
# Clock-dependent protocols first (the simulated clock runs far slower than the servers' clocks).
r=$($C http://203.0.113.20/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via VMess (AEAD, chacha20-poly1305) -> sing-box" || bad "vmess: '$r'"
r=$($C http://203.0.113.21/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via Shadowsocks 2022 (blake3-chacha20) -> ssserver" || bad "ss2022: '$r'"
r=$($C http://203.0.113.26/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via Shadowsocks + simple-obfs http (aes-128-gcm) -> obfs server -> ssserver" || bad "ss obfs: '$r'"
r=$(udp a.udp-vm.test 10); [ "$r" = 10 ] && ok "UDP via VMess (over its TCP stream): 10/10 echoed" || bad "udp vmess: $r/10"
r=$(udp a.udp-ss22.test 10); [ "$r" = 10 ] && ok "UDP via Shadowsocks 2022: 10/10 echoed" || bad "udp ss2022: $r/10"
# (AES first: without the ChaCha engine (--no-chacha) the chacha20 download runs in software for
# long enough here that a VMess connection opened after it fell out of the server's time window.)
$C -o $W/blob.vmaes http://203.0.113.25/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.vmaes && ok "${MB} MB download through VMess aes-128-gcm (AES-GCM engine) intact" || bad "vmess aes download"
$C -o $W/blob.vm http://203.0.113.20/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.vm && ok "${MB} MB download through VMess intact" || bad "vmess download"
# (Not clock-dependent: after the VMess / SS 2022 tests, whose timestamps the slow simulated
# clock would otherwise push out of the servers' windows.)
$C -o $W/blob.obfs http://203.0.113.26/blob -H "Host: 10.0.0.1"
cmp -s www/blob $W/blob.obfs && ok "ss + obfs: ${MB} MB download intact" || bad "ss obfs: download"
r=$($C -X POST --data-binary @www/blob http://203.0.113.26/upload -H "Host: 10.0.0.1")
[ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "ss + obfs: ${MB} MB upload (md5 verified)" || bad "ss obfs: upload '$r'"
$C -o $W/blob.ssaes http://203.0.113.24/blob -H "Host: 10.0.0.1"; cmp -s www/blob $W/blob.ssaes && ok "${MB} MB download through Shadowsocks aes-256-gcm (AES-GCM engine) intact" || bad "ss aes download"
r=$($C -X POST --data-binary @www/blob http://203.0.113.24/upload -H "Host: 10.0.0.1")
[ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through Shadowsocks aes-256-gcm (md5 verified)" || bad "ss aes upload: '$r'"
vless_tests
r=$($C http://203.0.113.22/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via SOCKS5 (user/password) -> sing-box" || bad "socks5: '$r'"
r=$($C http://203.0.113.23/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP via HTTP CONNECT -> sing-box" || bad "http: '$r'"
r=$(udp a.udp-ss.test 10); [ "$r" = 10 ] && ok "UDP via Shadowsocks (AEAD): 10/10 echoed" || bad "udp ss: $r/10"
r=$(udp direct.test 10); [ "$r" = 10 ] && ok "UDP DIRECT (NAT): 10/10 echoed" || bad "udp direct: $r/10"

ping -c 1 -W 60 192.168.10.1 > /dev/null && ok "ping router LAN address" || bad "ping router"
ping -c 2 -W 60 10.0.0.1 > /dev/null && ok "ping a WAN host through the router (ICMP echo NAT)" || bad "ping through NAT"
# Another IP protocol (253, experimental) through the generic NAT: the WAN host answers the
# source it sees (the router's WAN address), the reply must reach the LAN host.
W_ python3 -c "
import socket; s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 253); s.settimeout(300)
d, a = s.recvfrom(2048); s.sendto(b'pong:' + a[0].encode(), (a[0], 0))" > /dev/null 2>&1 &
sleep 1
r=$(python3 -c "
import socket; s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 253); s.settimeout(300)
s.sendto(b'ping', ('10.0.0.1', 0)); d, a = s.recvfrom(2048); print(a[0], d[(d[0] & 15) * 4:].decode())" 2>&1)
[ "$r" = "10.0.0.1 pong:10.0.0.2" ] && ok "other IP protocol (253) through the NAT (VPN passthrough)" || bad "IP proto NAT: '$r'"
r=$($C http://203.0.113.10/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "TCP intercepted -> sniffed Host -> Shadowsocks -> ssserver (any dst IP)" || bad "proxied HTTP: '$r'"
r=$($C http://10.0.0.1/hello.txt -H "Host: x"); [ "$r" = hello ] && ok "IP-CIDR rule -> DIRECT" || bad "direct: '$r'"
$C http://198.51.100.7/hello.txt -H "Host: ads.blocked.test" > /dev/null && bad "REJECT not applied" || ok "DOMAIN-SUFFIX rule -> REJECT"
r=$(python3 -c "
import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(120)
s.sendto(bytes.fromhex('abcd01000001000000000000076578616d706c6503636f6d0000010001'), ('8.8.8.8', 53))
d, a = s.recvfrom(512); print(a[0], d[:2].hex(), socket.inet_ntoa(d[-4:]))" 2>&1)
[ "$r" = "8.8.8.8 abcd 10.0.0.1" ] && ok "DNS to 8.8.8.8 hijacked + relayed (answer from 8.8.8.8, id kept)" || bad "dns: $r"
$C -o $W/blob.out http://203.0.113.10/blob -H "Host: 10.0.0.1"
cmp -s www/blob $W/blob.out && ok "${MB} MB download through Shadowsocks intact" || bad "download corrupted ($(stat -c %s $W/blob.out 2>/dev/null))"
r=$($C -X POST --data-binary @www/blob http://203.0.113.10/upload -H "Host: 10.0.0.1")
[ "$r" = "$(md5sum < www/blob | cut -d' ' -f1)" ] && ok "${MB} MB upload through Shadowsocks (md5 verified by the server)" || bad "upload: '$r'"
$C -o $W/blob.direct http://10.0.0.1/blob; cmp -s www/blob $W/blob.direct && ok "${MB} MB download DIRECT intact" || bad "direct download"
nat_tests
chain_tests
pids=""; for i in 1 2 3 4 5 6; do $C http://203.0.113.$i/hello.txt -H "Host: 10.0.0.1" > $W/par$i & pids="$pids $!"; done
wait $pids
n=$(cat $W/par* | grep -c hello); [ "$n" = 6 ] && ok "6 parallel proxied connections" || bad "parallel $n/6"

# Rule database in SPI flash, control API, run-time changes.
API="http://192.168.10.1:9090"; AUTH="Authorization: Bearer i9-api-secret"
A() { curl -s --connect-timeout 120 -m 600 -H "$AUTH" "$@"; }
r=$(curl -s -m 600 -o /dev/null -w '%{http_code}' $API/version); [ "$r" = 401 ] && ok "control API refuses requests without the secret" || bad "api auth: $r"
r=$(A $API/proxies); echo "$r" | grep -q '"SEL":{"name":"SEL","type":"Selector","now":"ss1"' && ok "API: proxies + select group (now ss1)" || bad "api proxies: $r"
r=$(A $API/ruledb); echo "$r" | grep -q '"geoip:test"' && ok "API: rule database sections from SPI flash" || bad "api ruledb: $r"
$C http://203.0.113.40/hello.txt -H "Host: x.rs-blocked.test" > /dev/null && bad "RULE-SET not applied" || ok "RULE-SET (domain set in the flash rule database) -> REJECT"
$C http://198.51.100.20/hello.txt -H "Host: 10.0.0.1" > /dev/null && bad "GEOIP not applied" || ok "GEOIP (IP ranges in the flash rule database) -> REJECT"
r=$($C http://203.0.113.30/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "select group -> ss1" || bad "group ss1: '$r'"
r=$(A -X PUT -d '{"name":"REJECT"}' -o /dev/null -w '%{http_code}' $API/proxies/SEL)
$C http://203.0.113.30/hello.txt -H "Host: 10.0.0.1" > /dev/null && bad "group switch not applied" || ok "group switched to REJECT at run time (PUT /proxies/SEL: $r)"
A -X PUT -d '{"name":"ss1"}' $API/proxies/SEL
# url-test / fallback: the router checks their members through the proxies (ssdead: nothing listens).
for i in $(seq 1 60); do
    r=$(A $API/proxies)
    echo "$r" | grep -q '"ssdead":{[^}]*"alive":false' && echo "$r" | grep -q '"ss1":{[^}]*"alive":true' && break
    sleep 10
done
echo "$r" | grep -q '"ssdead":{[^}]*"alive":false' && ok "health checks: outbound without a server marked dead" || bad "probe dead: $r"
now=$(echo "$r" | python3 -c 'import json,sys; d=json.load(sys.stdin)["proxies"]; h=lambda n: (d[n].get("history") or [{}])[-1].get("delay"); print(d["AUTO"]["type"], d["AUTO"]["now"], d["FB"]["type"], d["FB"]["now"], "ss1", h("ss1"), "ssobfs", h("ssobfs"), "ssaes", h("ssaes"), "ms")')
echo "    $now"
case "$now" in "URLTest ss1 Fallback ssaes "*|"URLTest ssobfs Fallback ssaes "*) ok "url-test -> member alive with the lowest delay, fallback -> first alive (ssaes)";; *) bad "auto groups: $now";; esac
r=$($C http://203.0.113.31/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "url-test group routes through its pick" || bad "url-test route: '$r'"
r=$($C http://203.0.113.32/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "fallback group routes through ssaes" || bad "fallback route: '$r'"
r=$(A -o /dev/null -w '%{http_code}' $API/proxies/ssdead/delay); [ "$r" = 408 ] && ok "API: /proxies/ssdead/delay -> 408 Timeout" || bad "delay api dead: $r"
r=$(A $API/proxies/AUTO/delay); echo "$r" | grep -q '"delay":[1-9]' && ok "API: /proxies/AUTO/delay $r" || bad "delay api: $r"
r=$(A $API/proxies/vl/delay); echo "$r" | grep -q '"delay":[1-9]' && ok "API: /proxies/vl/delay $r (health check through VLESS + REALITY, group VLG)" || bad "vless delay api: $r"
r=$($C http://203.0.113.42/hello.txt -H "Host: 10.0.0.1"); [ "$r" = hello ] && ok "before reload: 203.0.113.42 -> MATCH ss1" || bad "pre-reload: '$r'"
A $API/configs/raw > $W/cfg.yaml
G=$(A $API/configs | sed -n 's/.*"generation":\([0-9]*\).*/\1/p')   # (Earlier tests may have replaced it already.)
sed 's/^rules:$/rules:\n  - IP-CIDR,203.0.113.42\/32,REJECT/' $W/cfg.yaml > $W/cfg2.yaml
r=$(A -X PUT --data-binary @$W/cfg2.yaml $API/configs); echo "    PUT /configs -> $r"
echo "$r" | grep -q '"saved":true' && ok "configuration replaced through the API and written to SPI flash (erase + program + verify)" || bad "reload: $r"
$C http://203.0.113.42/hello.txt -H "Host: 10.0.0.1" > /dev/null && bad "new rule not applied" || ok "new rule applies to new connections right away"
r=$(A $API/configs); echo "$r" | grep -q "\"generation\":$((G + 1))," && ok "API: configuration generation $G -> $((G + 1))" || bad "configs (generation $G before): $r"
r=$(A -X PUT --data-binary @$W/cfg.yaml "$API/configs?save=false"); echo "    PUT /configs?save=false -> $r"
echo "$r" | grep -q "\"generation\":$((G + 2)),.*\"saved\":false" && $C http://203.0.113.42/hello.txt -H "Host: 10.0.0.1" | grep -q hello \
    && ok "configuration tried without saving (?save=false): installed, flash untouched" || bad "save=false: $r"
r=$(A -o /dev/null -w '%{http_code}' -X DELETE $API/connections); [ "$r" = 204 ] && ok "API: close all connections" || bad "delete connections: $r"
trojan_tests
thermal_tests
loss_tests
fi

# Concurrency: CONNS connections through Shadowsocks, all open at once (the server answers only
# when every one of them has arrived). Simulation only: the hosts' TCP timers run in real time
# against a SoC ~1000x slower, so their retransmissions would flood its MACs: open 2 at a time,
# retry SYNs longer, and keep the minimum RTO at 2 s on both sides.
if [ "$CONNS" -gt 0 ]; then
    sysctl -qw net.ipv4.tcp_syn_retries=12 2>/dev/null
    ip route replace default via 192.168.10.1 dev tap0 rto_min 2s
    W_ ip route replace 10.0.0.0/24 dev tap1 rto_min 2s
    r=$(python3 - "$CONNS" <<'PY'
import asyncio, resource, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
N = int(sys.argv[1])
sem = asyncio.Semaphore(2)      # Handshakes in progress (the simulated router is ~1000x slower).
async def one(i):
    async with sem:
        r, w = await asyncio.wait_for(asyncio.open_connection("203.0.113.50", 9000), 1800)
        w.write(b"GET /hold HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"); await w.drain()
    d = await asyncio.wait_for(r.read(), 7200)
    w.close()
    return int(d.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in d else 0
async def main():
    res = await asyncio.gather(*[one(i) for i in range(N)], return_exceptions=True)
    ok = [x for x in res if isinstance(x, int) and x > 0]
    bad = {}
    for x in res:
        if not (isinstance(x, int) and x > 0):
            k = type(x).__name__ if isinstance(x, BaseException) else "answer %r" % x
            bad[k] = bad.get(k, 0) + 1
    if bad: print("    concurrency: not answered:", bad, file=sys.stderr)
    print(len(ok), max(ok) if ok else 0)
asyncio.run(main())
PY
)
    set -- $r
    [ "${1:-0}" = "$CONNS" ] && [ "${2:-0}" = "$CONNS" ] && ok "$CONNS concurrent proxied connections (all open at the same time at the server)" \
        || { bad "concurrency: ${1:-0}/$CONNS answered, server peak ${2:-0}"
             grep -a "hold:" $W/hold.log | sed 's/^/    /' | sort | uniq -c | head -5; }
fi
sleep 5
echo "---- firmware perf (cycles -> 100 MHz SoC)"
console | grep -a "perf:" | tr -d '\r' | while read -r _ host ob _ up _ _ down _ _ kc _ rest; do
    awk -v h="$host" -v o="$ob" -v u="$up" -v d="$down" -v k="$kc" -v r="$rest" 'BEGIN {
        b = (u > d ? u : d); s = k * 1000 / 100e6;
        printf "    %-10s %-7s %8d B in %7.1f ms @100MHz -> %6.1f Mbit/s %s\n", h, o, b, s * 1000, b * 8 / s / 1e6, r }'
done
console | grep -a "stat:\|proxy:\|proxy ends:\|tcp losses:\|udp:\|memguard" | tail -6 | sed 's/^/    /'
echo "---- connection errors"; console | grep -a "failed\|error\|unresolved\|TRAP" | sort | uniq -c | head
grep -ih "error\|failed" $W/ss.log $W/ss22.log $W/ssaes.log $W/ssobfs.log $W/obfs.log $W/sb.log $W/hold.log | head -5
[ -f $W/gdb.log ] && { echo "---- gdb"; grep -a -A25 "signal\|SIG" $W/gdb.log | head -40; }
cp $W/console.log /out/console.log 2>/dev/null
cp $W/sb.log /out/sb.log 2>/dev/null
[ $fail = 0 ] && echo "RESULT: ALL PASS" || { echo "RESULT: FAIL"; console | tail -20; }
exit $fail
