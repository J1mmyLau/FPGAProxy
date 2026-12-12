#!/usr/bin/env python3
#
# Board throughput test from the Mac: the board's LAN is cabled to a USB NIC of the Mac (e.g. en8),
# its WAN to the home network, on which the Mac is too (Wi-Fi). The board runs a firmware built
# with sw/baremetal/router/config-board-bench.yaml (its ss server: this Mac's Wi-Fi address).
#
#   scripts/board_bench.py serve                  HTTP source / sink on ports 8080..8083 and
#                                                 ssserver (shadowsocks-rust) on 8388 / 8389
#   scripts/board_bench.py run --server IP        curl through the LAN NIC to IP (the Mac's
#                                                 Wi-Fi address): every path, down and up
#
# Paths (see the config): 8080 DIRECT by NAT (hardware fast path once established); ss
# chacha20-ietf-poly1305 / aes-256-gcm: to 198.51.100.81 / .82 (TEST-NET-2, matched by IP-CIDR so
# no real traffic is proxied to the test server, which would loop through the board), the HTTP
# Host naming the server (the ss target: the sniffed name); 8083 DIRECT relayed by the proxy core
# (intercepted and sniffed: the path the simulation's "DIRECT" measures).
# The Wi-Fi leg is part of every path: the NAT result is the ceiling of the others.

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORTS = {8080: "DIRECT (NAT)", 8081: "ss chacha20", 8082: "ss aes-256-gcm", 8083: "DIRECT (proxy core)"}
SS_DST = {8081: "198.51.100.81", 8082: "198.51.100.82"}     # (config-board-bench.yaml)
SS = [(8388, "chacha20-ietf-poly1305"), (8389, "aes-256-gcm")]
SS_PASSWORD = "i9-bench-password"
BLOCK = os.urandom(1 << 20)


class Handler(BaseHTTPRequestHandler):
    # GET /N: N MiB; PUT / POST: read and drop the body.
    def do_GET(self):
        try:
            n = int(self.path.strip("/") or "100")
        except ValueError:
            n = 100
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(n << 20))
        self.end_headers()
        try:
            for _ in range(n):
                self.wfile.write(BLOCK)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_PUT(self):
        left, got = int(self.headers.get("Content-Length", "0")), 0
        while left > 0:
            d = self.rfile.read(min(left, 1 << 20))
            if not d:
                break
            left -= len(d)
            got += len(d)
        body = f"received {got}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_PUT

    def log_message(self, fmt, *args):
        pass


class Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6          # (Dual stack: "localhost" may resolve to ::1.)
    daemon_threads = True

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def serve(args):
    ss = shutil.which("ssserver")
    if not ss:
        sys.exit("ssserver not found (brew install shadowsocks-rust)")
    for port in PORTS:
        srv = Server(("::", port), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = {"servers": [{"server": "::", "server_port": p, "password": SS_PASSWORD, "method": m}
                       for p, m in SS], "mode": "tcp_only"}
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, tmp)
    tmp.close()
    print(f"HTTP on {', '.join(map(str, PORTS))}; ssserver on {', '.join(str(p) for p, _ in SS)}", flush=True)
    try:
        subprocess.run([ss, "-c", tmp.name])
    finally:
        os.unlink(tmp.name)


def curl(args, port, up):
    url = f"http://{SS_DST.get(port, args.server)}:{port}/{args.mib}"
    cmd = ["curl", "-sS", "-o", "/dev/null", "--interface", args.iface, "--max-time", str(args.max_time),
           "-w", "%{http_code} %{size_download} %{size_upload} %{time_total}"]
    if port == 8083:
        cmd += ["-H", "Host: direct.test"]
    elif port in SS_DST:
        cmd += ["-H", f"Host: {args.server}:{port}"]
    if up:
        cmd += ["-T", args.upfile, "-H", "Expect:"]       # (No 100-continue wait: HTTP/1.0 server.)
    r = subprocess.run(cmd + [url], capture_output=True, text=True)
    try:
        code, dn, upn, t = r.stdout.split()
        n = float(upn if up else dn)
        if code != "200" or n < (args.mib << 20):
            return f"failed (HTTP {code}, {int(n)} bytes in {float(t):.1f} s) {r.stderr.strip()}"
        return f"{n * 8 / float(t) / 1e6:7.1f} Mbit/s ({int(n) >> 20} MiB in {float(t):.2f} s)"
    except ValueError:
        return f"failed: {r.stderr.strip() or r.stdout}"


def run(args):
    if args.up:
        args.upfile = os.path.join(tempfile.gettempdir(), f"i9bench-{args.mib}m.bin")
        if not os.path.exists(args.upfile) or os.path.getsize(args.upfile) != args.mib << 20:
            with open(args.upfile, "wb") as f:
                for _ in range(args.mib):
                    f.write(BLOCK)
    ports = [int(p) for p in args.ports.split(",")] if args.ports else list(PORTS)
    for rnd in range(args.rounds):
        for port in ports:
            for up in ([False, True] if args.up else [False]):
                print(f"{PORTS.get(port, port):20s} {'up  ' if up else 'down'}  {curl(args, port, up)}", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    r = sub.add_parser("run")
    r.add_argument("--server", required=True, help="The Mac's address on the board's WAN side.")
    r.add_argument("--iface", default="en8", help="NIC cabled to the board's LAN.")
    r.add_argument("--mib", type=int, default=100)
    r.add_argument("--rounds", type=int, default=1)
    r.add_argument("--ports", help="Comma separated (default: all).")
    r.add_argument("--up", action="store_true", help="Uploads too.")
    r.add_argument("--max-time", type=int, default=60)
    a = p.parse_args()
    serve(a) if a.cmd == "serve" else run(a)


if __name__ == "__main__":
    main()
