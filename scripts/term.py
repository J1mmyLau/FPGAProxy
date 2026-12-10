#!/usr/bin/env python3
# Run a command (litex_term) under a pseudo-terminal, log its output, send input when a pattern
# appears (--on 'REGEX=>TEXT', \r for Enter), stop after --secs or when --until matches.
import os, pty, sys, time, select, re, signal, argparse
ap = argparse.ArgumentParser()
ap.add_argument("--log", required=True)
ap.add_argument("--secs", type=float, default=60)
ap.add_argument("--until")
ap.add_argument("--on", action="append", default=[])
ap.add_argument("cmd", nargs=argparse.REMAINDER)
a = ap.parse_args()
if a.cmd and a.cmd[0] == "--": a.cmd = a.cmd[1:]
pending = [(re.compile(p), t.encode().decode("unicode_escape").encode()) for p, t in (x.split("=>", 1) for x in a.on)]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(a.cmd[0], a.cmd)
buf, t0, done = "", time.time(), False
with open(a.log, "ab") as log:
    while time.time() - t0 < a.secs and not done:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try: d = os.read(fd, 4096)
            except OSError: break
            if not d: break
            log.write(d); log.flush()
            buf = re.sub(r"\x1b\[[0-9;]*m", "", buf + d.decode("utf-8", "replace"))[-20000:]
        for i, (p, t) in enumerate(pending):
            if p.search(buf):
                os.write(fd, t); pending.pop(i); buf = ""; break
        if a.until and re.search(a.until, buf): done = True
try: os.killpg(os.getpgid(pid), signal.SIGTERM)
except Exception: pass
try: os.kill(pid, signal.SIGTERM)
except Exception: pass
import subprocess                       # litex_term's OpenOCD runs in its own session: stop it too.
subprocess.run(["pkill", "-f", "openocd -f .*openocd_ft2232.cfg"])
time.sleep(1)
subprocess.run(["pkill", "-9", "-f", "openocd -f .*openocd_ft2232.cfg"])
