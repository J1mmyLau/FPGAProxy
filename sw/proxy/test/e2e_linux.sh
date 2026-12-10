#!/bin/bash
# End-to-end test of proxyd (x86 build of proxy-core) against third-party servers, in an isolated
# network namespace (env/test image, --cap-add NET_ADMIN):
#   curl (uid 1000) --nft redirect--> proxyd --> ssserver (shadowsocks-rust: AEAD + 2022 ciphers)
#                                            --> sing-box (vmess, socks5, http inbounds) --> HTTP
# The outbound is chosen by the original destination IP (IP-CIDR rules), the target sent to the
# proxy is the sniffed Host (127.0.0.2, where the HTTP server listens).
set -u
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W=$(mktemp -d)
chmod 777 "$W"   # curl runs as uid 1000.
fail=0
ok()  { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }

mkdir -p "$W/gen"
printf '#define PC_AEAD_REG_KEY0 0\n#define PC_AEAD_REG_NONCE0 8\n#define PC_AEAD_REG_CTR 11\n#define PC_AEAD_REG_OFFSET 12\n#define PC_AEAD_REG_LENGTH 13\n#define PC_AEAD_REG_CONTROL 14\n#define PC_AEAD_REG_STATUS 15\n#define PC_AEAD_REG_TAG0 16\n' > "$W/gen/pc_hw_regs.h"
gcc -O2 -Wall -Wextra -Wno-unused-parameter -I"$SRC/core" -I"$W/gen" -o "$W/proxyd" \
    "$SRC/linux/proxyd.c" "$SRC"/core/*.c || { echo "FAIL build"; exit 1; }
gcc -O2 -Wall -Wextra -Wno-unused-parameter -I"$SRC/core" -I"$W/gen" -o "$W/udp_check" \
    "$SRC/test/udp_check.c" "$SRC"/core/*.c || { echo "FAIL build udp_check"; exit 1; }
ok "proxyd builds (x86, -Wall -Wextra)"

ip link set lo up
mkdir -p "$W/www"; head -c 4194304 /dev/urandom > "$W/www/blob"; echo hello > "$W/www/hello.txt"
chmod -R a+rX "$W/www"
# HTTP server: GET files, POST returns the md5 of the (fully read) body.
python3 - "$W/www" >/dev/null 2>&1 <<'PY' &
import hashlib, http.server, os, sys
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        n, h = int(self.headers["Content-Length"]), hashlib.md5()
        while n:
            b = self.rfile.read(min(n, 65536)); h.update(b); n -= len(b)
        r = h.hexdigest().encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
PY
# Server-first application protocol (banner before any client byte), then echo.
python3 - >/dev/null 2>&1 <<'PY' &
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 2121)); s.listen(16)
def h(c):
    c.sendall(b"220 banner\r\n")
    while (d := c.recv(4096)): c.sendall(d)
    c.close()
while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
PY
K16=AAECAwQFBgcICQoLDA0ODw==
K32=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
UUID=b831381d-6324-4d53-ad4f-8cda48b30811
ss() { ssserver -U -s 127.0.0.3:$1 -m "$2" -k "$3" >"$W/ss$1.log" 2>&1 & }
ss 8388 chacha20-ietf-poly1305 e2e-password
ss 8389 aes-256-gcm e2e-password
ss 8390 aes-128-gcm e2e-password
ss 8391 2022-blake3-aes-128-gcm $K16
ss 8392 2022-blake3-chacha20-poly1305 $K32
ss 8393 2022-blake3-aes-256-gcm $K32
cat > "$W/sb.json" <<JSON
{"log": {"level": "warn"},
 "inbounds": [
  {"type": "vmess", "listen": "127.0.0.3", "listen_port": 10086, "users": [{"name": "t", "uuid": "$UUID", "alterId": 0}]},
  {"type": "socks", "listen": "127.0.0.3", "listen_port": 1080, "users": [{"username": "u1", "password": "pw2"}]},
  {"type": "http", "listen": "127.0.0.3", "listen_port": 3128, "users": [{"username": "user", "password": "pa"}]}],
 "outbounds": [{"type": "direct"}]}
JSON
sing-box run -c "$W/sb.json" >"$W/sb.log" 2>&1 &
cat > "$W/proxy.yaml" <<YAML
redir-port: 7892
proxies:
  - {name: ss-chacha, type: ss, server: 127.0.0.3, port: 8388, cipher: chacha20-ietf-poly1305, password: "e2e-password"}
  - {name: ss-aes256, type: ss, server: 127.0.0.3, port: 8389, cipher: aes-256-gcm, password: "e2e-password"}
  - {name: ss-aes128, type: ss, server: 127.0.0.3, port: 8390, cipher: aes-128-gcm, password: "e2e-password"}
  - {name: ss22-aes128, type: ss, server: 127.0.0.3, port: 8391, cipher: 2022-blake3-aes-128-gcm, password: "$K16"}
  - {name: ss22-chacha, type: ss, server: 127.0.0.3, port: 8392, cipher: 2022-blake3-chacha20-poly1305, password: "$K32"}
  - {name: ss22-aes256, type: ss, server: 127.0.0.3, port: 8393, cipher: 2022-blake3-aes-256-gcm, password: "$K32"}
  - {name: vm-auto, type: vmess, server: 127.0.0.3, port: 10086, uuid: $UUID, alterId: 0, cipher: auto}
  - {name: vm-aes, type: vmess, server: 127.0.0.3, port: 10086, uuid: $UUID, alterId: 0, cipher: aes-128-gcm}
  - {name: vm-none, type: vmess, server: 127.0.0.3, port: 10086, uuid: $UUID, alterId: 0, cipher: none}
  - {name: vm-zero, type: vmess, server: 127.0.0.3, port: 10086, uuid: $UUID, alterId: 0, cipher: zero}
  - {name: s5, type: socks5, server: 127.0.0.3, port: 1080, username: u1, password: pw2}
  - {name: hp, type: http, server: 127.0.0.3, port: 3128, username: user, password: pa}
  - name: s5-badauth
    type: socks5
    server: 127.0.0.3
    port: 1080
    username: u1
    password: wrong
rules:
  - DOMAIN-SUFFIX,blocked.test,REJECT
  - IP-CIDR,127.0.0.4/32,DIRECT
  - IP-CIDR,127.0.0.10/32,ss-chacha
  - IP-CIDR,127.0.0.11/32,ss-aes256
  - IP-CIDR,127.0.0.12/32,ss-aes128
  - IP-CIDR,127.0.0.13/32,ss22-aes128
  - IP-CIDR,127.0.0.14/32,ss22-chacha
  - IP-CIDR,127.0.0.15/32,ss22-aes256
  - IP-CIDR,127.0.0.16/32,vm-auto
  - IP-CIDR,127.0.0.17/32,vm-aes
  - IP-CIDR,127.0.0.18/32,vm-none
  - IP-CIDR,127.0.0.19/32,vm-zero
  - IP-CIDR,127.0.0.20/32,s5
  - IP-CIDR,127.0.0.21/32,hp
  - IP-CIDR,127.0.0.22/32,s5-badauth
  - MATCH,ss-chacha
YAML
"$W/proxyd" -c "$W/proxy.yaml" -s -v >"$W/proxyd.log" 2>&1 &
PROXYD=$!
sleep 1.5
# Transparent redirect of uid 1000's TCP (proxyd and the servers run as root: no loop).
nft -f - <<NFT
table ip t {
  chain out { type nat hook output priority -100; meta skuid 1000 tcp dport { 80, 2121 } redirect to :7892; }
}
NFT
useradd -u 1000 -M tester 2>/dev/null
as() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
C="as curl -s -m 30"

MD5=$(md5sum < "$W/www/blob" | cut -d' ' -f1)
for p in 10:ss-chacha 11:ss-aes256 12:ss-aes128 13:ss22-aes128 14:ss22-chacha 15:ss22-aes256 \
         16:vmess-auto 17:vmess-aes-128-gcm 18:vmess-none 19:vmess-zero 20:socks5 21:http; do
    ip=127.0.0.${p%%:*}; name=${p#*:}
    r=$($C http://$ip/hello.txt -H "Host: 127.0.0.2")
    rm -f "$W/blob.out"; $C -o "$W/blob.out" http://$ip/blob -H "Host: 127.0.0.2"
    u=$($C -X POST --data-binary @"$W/www/blob" http://$ip/upload -H "Host: 127.0.0.2")
    [ "$r" = hello ] && cmp -s "$W/www/blob" "$W/blob.out" && [ "$u" = "$MD5" ] \
        && ok "$name: GET + 4 MB download intact + 4 MB upload (md5 checked by the server)" || bad "$name: get '$r', download $(stat -c %s "$W/blob.out" 2>/dev/null), upload '$u'"
done
r=$($C http://127.0.0.22/hello.txt -H "Host: 127.0.0.2"); [ -z "$r" ] && ok "socks5 wrong password: connection refused" || bad "socks5 bad auth: '$r'"
r=$($C http://127.0.0.4/hello.txt -H "Host: x"); [ "$r" = hello ] && ok "IP-CIDR DIRECT" || bad "DIRECT: '$r'"
as curl -s -m 5 http://127.0.0.2/hello.txt -H "Host: a.blocked.test" >/dev/null && bad "REJECT not applied" || ok "DOMAIN-SUFFIX REJECT"
for ip in 127.0.0.10 127.0.0.14 127.0.0.16 127.0.0.20; do
    r=$(as python3 -c "
import socket; s=socket.create_connection(('$ip', 2121), timeout=10)
b=s.recv(100); s.sendall(b'ping'); print(b.decode().strip(), s.recv(100).decode())" 2>&1)
    [ "$r" = "220 banner ping" ] && ok "server-first protocol via $ip (request header flushed without client data)" || bad "server-first via $ip: '$r'"
done
pids=""
# UDP codecs (echo server on 127.0.0.2:5353, through the relays).
python3 - >/dev/null 2>&1 <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.2", 5353))
while True:
    d, a = s.recvfrom(65535); s.sendto(d, a)
PY
sleep 0.3
U="$W/udp_check"
$U ss chacha20-ietf-poly1305 e2e-password 127.0.0.3 8388 127.0.0.2 5353 && \
$U ss aes-256-gcm e2e-password 127.0.0.3 8389 127.0.0.2 5353 && \
$U ss 2022-blake3-aes-128-gcm $K16 127.0.0.3 8391 127.0.0.2 5353 && \
$U ss 2022-blake3-chacha20-poly1305 $K32 127.0.0.3 8392 127.0.0.2 5353 && \
$U ss 2022-blake3-aes-256-gcm $K32 127.0.0.3 8393 127.0.0.2 5353 && \
$U vmess $UUID auto 127.0.0.3 10086 127.0.0.2 5353 && \
$U vmess $UUID aes-128-gcm 127.0.0.3 10086 127.0.0.2 5353 && \
$U vmess $UUID none 127.0.0.3 10086 127.0.0.2 5353 || fail=1
pids=""
for i in $(seq 1 40); do as timeout 60 curl -s -m 30 http://127.0.0.$((10 + i % 12))/hello.txt -H "Host: 127.0.0.2" > "$W/p$i" & pids="$pids $!"; done
wait $pids
n=$(cat "$W"/p* | grep -c hello); [ "$n" = 40 ] && ok "40 parallel connections over 12 outbounds" || bad "parallel: $n/40"
kill -USR1 $PROXYD; sleep 0.5
tail -n 1 "$W/proxyd.log"
grep -ih "error\|fail\|invalid\|panic" "$W"/ss*.log "$W/sb.log" | sort | uniq -c | head -8
kill $PROXYD 2>/dev/null
[ $fail = 0 ] && echo "RESULT: ALL PASS" || { echo "RESULT: FAIL"; grep -v " -> " "$W/proxyd.log" | tail -20; }
exit $fail
