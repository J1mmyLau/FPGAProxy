#!/bin/bash
# End-to-end test of proxyd (x86 build of proxy-core) against third-party servers, in an isolated
# network namespace (env/test image, --cap-add NET_ADMIN):
#   curl (uid 1000) --nft redirect--> proxyd --> ssserver (shadowsocks-rust: AEAD + 2022 ciphers)
#                                            --> sing-box (vmess, socks5, http inbounds) --> HTTP
#                                            --> sing-box (vless + REALITY, camouflage: openssl s_server)
#                                                (flow xtls-rprx-vision: plain HTTP and HTTPS / TLS 1.3 inside)
#                                            --> sing-box (trojan, TLS: RSA chain from test/mkx509.sh)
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
# The same over HTTPS (TLS 1.3; the inner connection of the VLESS Vision tests), port 443.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=inner.test \
    -keyout "$W/inner.key" -out "$W/inner.crt" >/dev/null 2>&1
python3 - "$W/www" "$W/inner.crt" "$W/inner.key" >/dev/null 2>&1 <<'PY' &
import hashlib, http.server, os, ssl, sys
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        n, h = int(self.headers["Content-Length"]), hashlib.md5()
        while n:
            b = self.rfile.read(min(n, 65536)); h.update(b); n -= len(b)
        r = h.hexdigest().encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(r))); self.end_headers(); self.wfile.write(r)
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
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
# REALITY camouflage sites (TLS 1.3, self-signed): the server relays unauthenticated clients to
# them and mirrors their cipher suite.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=www.example.test \
    -keyout "$W/site.key" -out "$W/site.crt" >/dev/null 2>&1
site() {     # port [TLS 1.3 suite]: threaded (relayed probes must not hold up the next handshake)
    printf 'openssl_conf = c\n[c]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\n%s\n' "${2:+Ciphersuites = $2}" > "$W/site$1.cnf"
    OPENSSL_CONF="$W/site$1.cnf" python3 - "$1" "$W/site.crt" "$W/site.key" >"$W/site$1.log" 2>&1 <<'PY' &
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.5", int(sys.argv[1]))); s.listen(64)
def h(c):
    try:
        c.settimeout(10); t = ctx.wrap_socket(c, server_side=True); t.recv(4096)
        t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nsite"); t.close()
    except Exception: c.close()
while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
PY
}
site 8443 TLS_AES_128_GCM_SHA256
site 8444 TLS_AES_256_GCM_SHA384
site 8445 TLS_CHACHA20_POLY1305_SHA256
# Trojan: chain test root (RSA-4096) <- intermediate <- leaf trojan.test (RSA-2048) on 8447, a
# self-signed certificate for trojan.test on 8448; proxyd trusts the test root (PC_EXTRA_ROOT).
X="$W/x509"; sh "$SRC/test/mkx509.sh" "$X" > /dev/null || { echo "FAIL mkx509.sh"; exit 1; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$X/self.key" -out "$X/self.pem" -days 2 -subj /CN=trojan.test \
    -addext subjectAltName=DNS:trojan.test 2>/dev/null
chmod -R a+rX "$X"
FP=$(openssl x509 -in "$X/leaf.pem" -outform DER | sha256sum | cut -c1-64)
TJ="\"users\": [{\"name\": \"t\", \"password\": \"tj-e2e-pw\"}]"
KP=$(sing-box generate reality-keypair)
RPRIV=$(echo "$KP" | sed -n 's/^PrivateKey: *//p'); RPUB=$(echo "$KP" | sed -n 's/^PublicKey: *//p')
RPUB2=$(sing-box generate reality-keypair | sed -n 's/^PublicKey: *//p')
reality() { echo "{\"type\": \"vless\", \"listen\": \"127.0.0.3\", \"listen_port\": $1, \"users\": [{\"name\": \"t\", \"uuid\": \"$UUID\", \"flow\": \"${3:-}\"}],
  \"tls\": {\"enabled\": true, \"server_name\": \"www.example.test\", \"reality\": {\"enabled\": true,
   \"handshake\": {\"server\": \"127.0.0.5\", \"server_port\": ${2:-$1}}, \"private_key\": \"$RPRIV\", \"short_id\": [\"0123456789abcdef\"]}}},"; }
cat > "$W/sb.json" <<JSON
{"log": {"level": "warn"},
 "inbounds": [
  {"type": "vmess", "listen": "127.0.0.3", "listen_port": 10086, "users": [{"name": "t", "uuid": "$UUID", "alterId": 0}]},
  $(reality 8443) $(reality 8444) $(reality 8445) $(reality 8446 8443 xtls-rprx-vision)
  {"type": "trojan", "listen": "127.0.0.3", "listen_port": 8447, $TJ, "tls": {"enabled": true, "certificate_path": "$X/chain.pem", "key_path": "$X/leaf.key"}},
  {"type": "trojan", "listen": "127.0.0.3", "listen_port": 8448, $TJ, "tls": {"enabled": true, "certificate_path": "$X/self.pem", "key_path": "$X/self.key"}},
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
  - {name: vl-aes128, type: vless, server: 127.0.0.3, port: 8443, uuid: $UUID, tls: true, flow: "", servername: www.example.test, client-fingerprint: chrome, reality-opts: {public-key: $RPUB, short-id: 0123456789abcdef}}
  - {name: vl-aes256, type: vless, server: 127.0.0.3, port: 8444, uuid: $UUID, tls: true, servername: www.example.test, reality-opts: {public-key: $RPUB, short-id: 0123456789abcdef}}
  - name: vl-chacha
    type: vless
    server: 127.0.0.3
    port: 8445
    uuid: $UUID
    network: tcp
    tls: true
    udp: false
    servername: www.example.test
    reality-opts:
      public-key: $RPUB
      short-id: 0123456789abcdef
  - {name: vl-vision, type: vless, server: 127.0.0.3, port: 8446, uuid: $UUID, tls: true, flow: xtls-rprx-vision, servername: www.example.test, reality-opts: {public-key: $RPUB, short-id: 0123456789abcdef}}
  - {name: vl-badkey, type: vless, server: 127.0.0.3, port: 8443, uuid: $UUID, tls: true, servername: www.example.test, reality-opts: {public-key: $RPUB2, short-id: 0123456789abcdef}}
  - {name: vl-badsid, type: vless, server: 127.0.0.3, port: 8443, uuid: $UUID, tls: true, servername: www.example.test, reality-opts: {public-key: $RPUB, short-id: 01234567}}
  - {name: tj-pin, type: trojan, server: 127.0.0.3, port: 8447, password: tj-e2e-pw, sni: other.test, fingerprint: "$FP", udp: false}
  - {name: tj-ca, type: trojan, server: 127.0.0.3, port: 8447, password: tj-e2e-pw, sni: trojan.test}
  - {name: tj-skip, type: trojan, server: 127.0.0.3, port: 8448, password: tj-e2e-pw, skip-cert-verify: true}
  - {name: tj-badpw, type: trojan, server: 127.0.0.3, port: 8447, password: wrong, sni: trojan.test}
  - {name: tj-badname, type: trojan, server: 127.0.0.3, port: 8447, password: tj-e2e-pw, sni: b.trojan.test}
  - {name: tj-untrusted, type: trojan, server: 127.0.0.3, port: 8448, password: tj-e2e-pw, sni: trojan.test}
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
  - IP-CIDR,127.0.0.23/32,vl-aes128
  - IP-CIDR,127.0.0.24/32,vl-aes256
  - IP-CIDR,127.0.0.25/32,vl-chacha
  - IP-CIDR,127.0.0.26/32,vl-badkey
  - IP-CIDR,127.0.0.27/32,vl-badsid
  - IP-CIDR,127.0.0.28/32,vl-vision
  - IP-CIDR,127.0.0.29/32,tj-pin
  - IP-CIDR,127.0.0.30/32,tj-ca
  - IP-CIDR,127.0.0.31/32,tj-skip
  - IP-CIDR,127.0.0.32/32,tj-badpw
  - IP-CIDR,127.0.0.33/32,tj-badname
  - IP-CIDR,127.0.0.34/32,tj-untrusted
  - MATCH,ss-chacha
YAML
PC_EXTRA_ROOT="$X/root.der" "$W/proxyd" -c "$W/proxy.yaml" -s -v >"$W/proxyd.log" 2>&1 &
PROXYD=$!
sleep 1.5
# Transparent redirect of uid 1000's TCP (proxyd and the servers run as root: no loop).
nft -f - <<NFT
table ip t {
  chain out { type nat hook output priority -100; meta skuid 1000 tcp dport { 80, 443, 2121 } redirect to :7892; }
}
NFT
useradd -u 1000 -M tester 2>/dev/null
as() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
C="as curl -s -m 30"

MD5=$(md5sum < "$W/www/blob" | cut -d' ' -f1)
for p in 10:ss-chacha 11:ss-aes256 12:ss-aes128 13:ss22-aes128 14:ss22-chacha 15:ss22-aes256 \
         16:vmess-auto 17:vmess-aes-128-gcm 18:vmess-none 19:vmess-zero 20:socks5 21:http \
         23:vless-reality-aes-128-gcm 24:vless-reality-aes-256-gcm-sha384 25:vless-reality-chacha20 \
         28:vless-reality-vision-plain-http 29:trojan-fingerprint 30:trojan-ca-chain 31:trojan-skip-cert-verify; do
    ip=127.0.0.${p%%:*}; name=${p#*:}
    r=$($C http://$ip/hello.txt -H "Host: 127.0.0.2")
    rm -f "$W/blob.out"; $C -o "$W/blob.out" http://$ip/blob -H "Host: 127.0.0.2"
    u=$($C -X POST --data-binary @"$W/www/blob" http://$ip/upload -H "Host: 127.0.0.2")
    [ "$r" = hello ] && cmp -s "$W/www/blob" "$W/blob.out" && [ "$u" = "$MD5" ] \
        && ok "$name: GET + 4 MB download intact + 4 MB upload (md5 checked by the server)" || bad "$name: get '$r', download $(stat -c %s "$W/blob.out" 2>/dev/null), upload '$u'"
done
r=$($C http://127.0.0.22/hello.txt -H "Host: 127.0.0.2"); [ -z "$r" ] && ok "socks5 wrong password: connection refused" || bad "socks5 bad auth: '$r'"
# VLESS Vision with TLS 1.3 inside: padded handshake, then both directions raw (direct).
kill -USR1 $PROXYD; sleep 0.3; d0=$(grep -o "vision direct up [0-9]* down [0-9]*" "$W/proxyd.log" | tail -1)
for ip in 127.0.0.28 127.0.0.23; do
    r=$($C -k https://$ip/hello.txt)
    rm -f "$W/blob.out"; $C -k -o "$W/blob.out" https://$ip/blob
    u=$($C -k -X POST --data-binary @"$W/www/blob" https://$ip/upload)
    [ "$r" = hello ] && cmp -s "$W/www/blob" "$W/blob.out" && [ "$u" = "$MD5" ] \
        && ok "HTTPS (TLS 1.3 inside) via $ip: GET + 4 MB download + 4 MB upload intact" || bad "https via $ip: get '$r', download $(stat -c %s "$W/blob.out" 2>/dev/null), upload '$u'"
done
kill -USR1 $PROXYD; sleep 0.3; d1=$(grep -o "vision direct up [0-9]* down [0-9]*" "$W/proxyd.log" | tail -1)
set -- $d0; u0=$4 w0=$6; set -- $d1
[ $(($4 - u0)) -ge 1 ] && [ $(($6 - w0)) -ge 3 ] && ok "vision: those went direct (raw) after the TLS 1.3 handshake: up +$(($4 - u0)), down +$(($6 - w0))" \
    || bad "vision direct counters: '$d0' -> '$d1'"
for p in 26:"wrong public key (relayed to the real site: its certificate fails the check)" 27:"unknown short id (relayed to the real site)"; do
    r=$($C http://127.0.0.${p%%:*}/hello.txt -H "Host: 127.0.0.2"); [ -z "$r" ] && ok "vless reality ${p#*:}: refused" || bad "vless ${p%%:*}: '$r'"
done
for p in 32:"wrong password (no reply)" 33:"certificate not for the server name" 34:"chain not ending at a trusted root"; do
    r=$($C http://127.0.0.${p%%:*}/hello.txt -H "Host: 127.0.0.2"); [ -z "$r" ] && ok "trojan ${p#*:}: refused" || bad "trojan ${p%%:*}: '$r'"
done
grep -q "not for this server name" "$W/proxyd.log" && grep -q "does not end at a trusted root" "$W/proxyd.log" \
    && ok "trojan: refusals logged with their reason" || bad "trojan: refusal reasons not logged"
r=$($C -k https://127.0.0.29/hello.txt); [ "$r" = hello ] && ok "HTTPS (TLS 1.3 inside) via trojan" || bad "https via trojan: '$r'"
r=$($C http://127.0.0.4/hello.txt -H "Host: x"); [ "$r" = hello ] && ok "IP-CIDR DIRECT" || bad "DIRECT: '$r'"
as curl -s -m 5 http://127.0.0.2/hello.txt -H "Host: a.blocked.test" >/dev/null && bad "REJECT not applied" || ok "DOMAIN-SUFFIX REJECT"
for ip in 127.0.0.10 127.0.0.14 127.0.0.16 127.0.0.20 127.0.0.23 127.0.0.28 127.0.0.29 127.0.0.30; do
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
for i in $(seq 1 40); do as timeout 60 curl -s -m 30 http://127.0.0.$((10 + i % 12))/hello.txt -H "Host: 127.0.0.2" > "$W/par$i" & pids="$pids $!"; done
wait $pids
n=$(cat "$W"/par* | grep -c hello); [ "$n" = 40 ] && ok "40 parallel connections over 12 outbounds" || bad "parallel: $n/40"
pids=""
for i in $(seq 1 30); do as timeout 60 curl -s -m 30 http://127.0.0.$((23 + i % 3))/hello.txt -H "Host: 127.0.0.2" > "$W/vpar$i" & pids="$pids $!"; done
wait $pids
n=$(cat "$W"/vpar* | grep -c hello); [ "$n" = 30 ] && ok "30 parallel VLESS-REALITY handshakes" || bad "parallel vless: $n/30"
pids=""
for i in $(seq 1 30); do as timeout 60 curl -s -m 30 http://127.0.0.$((29 + i % 3))/hello.txt -H "Host: 127.0.0.2" > "$W/tpar$i" & pids="$pids $!"; done
wait $pids
n=$(cat "$W"/tpar* | grep -c hello); [ "$n" = 30 ] && ok "30 parallel Trojan handshakes (fingerprint / CA chain / skip)" || bad "parallel trojan: $n/30"
kill -USR1 $PROXYD; sleep 0.3; t=$(grep -o "trojan handshakes [0-9]* chains [0-9]* cached [0-9]*" "$W/proxyd.log" | tail -1)
set -- $t
[ "${5:-0}" = 1 ] && [ "${7:-0}" -ge 10 ] && ok "trojan: the chain verified once, then from the cache ($t)" || bad "trojan counters: '$t'"
kill -USR1 $PROXYD; sleep 0.5
tail -n 1 "$W/proxyd.log"
grep -ih "error\|fail\|invalid\|panic" "$W"/ss*.log "$W/sb.log" | sort | uniq -c | head -8
kill $PROXYD 2>/dev/null
[ $fail = 0 ] && echo "RESULT: ALL PASS" || { echo "RESULT: FAIL"; grep -v " -> " "$W/proxyd.log" | tail -20; }
exit $fail
