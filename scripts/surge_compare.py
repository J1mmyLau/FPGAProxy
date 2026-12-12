#!/usr/bin/env python3
"""Check a configuration made by surge_router.py against Surge itself: names from every rule list of
the profile (some per list: names, subdomains of suffixes, keyword hits) and common sites are routed
by Surge (`surge-cli rule match`) and by the router's rule code (sw/proxy/test/route_check.c), and
the policies compared (Surge's through policy-map.json).

  surge_compare.py <profile.conf> <out-dir of surge_router.py> <route_check binary> [per-list]

Every name is resolved (223.5.5.5) and given to the router with its address (the router sees the
connection's destination); names that do not resolve are left out (Surge sends them to FINAL:
"dns-failed"; a client would not connect anywhere)."""
import hashlib, json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import surge_router as sr

SURGE_CLI = "/Applications/Surge.app/Contents/Applications/surge-cli"
COMMON = ["claude.ai", "api.anthropic.com", "chatgpt.com", "api.openai.com", "gemini.google.com",
          "www.google.com", "www.youtube.com", "i.ytimg.com", "github.com", "api.github.com",
          "www.apple.com", "icloud.com", "www.microsoft.com", "login.microsoftonline.com",
          "www.bilibili.com", "www.baidu.com", "www.taobao.com", "www.qq.com", "www.netflix.com",
          "www.disneyplus.com", "open.spotify.com", "store.steampowered.com", "steamcommunity.com",
          "www.speedtest.net", "twitter.com", "x.com", "www.reddit.com", "en.wikipedia.org",
          "telegram.org", "www.facebook.com", "www.instagram.com", "discord.com", "www.tiktok.com",
          "www.amazon.com", "www.zhihu.com", "www.jd.com", "www.163.com", "www.douyin.com",
          "example.com", "www.nytimes.com", "stackoverflow.com", "pypi.org", "registry.npmjs.org"]


def surge(name):
    r = subprocess.run([SURGE_CLI, "--raw", "rule", "match", name], capture_output=True, text=True)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return None, None
    rule = d.get("rule", "")
    f = [x.strip().strip('"') for x in re.split(r',(?=(?:[^"]*"[^"]*")*[^"]*$)', rule)]
    pol = f[1] if f[0] in ("FINAL", "MATCH") else f[2] if len(f) > 2 else None
    return rule, pol


def resolve(name):
    r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@223.5.5.5", name, "A"],
                       capture_output=True, text=True)
    ips = [l for l in r.stdout.split() if re.match(r"^\d+\.\d+\.\d+\.\d+$", l)]
    return ips[0] if ips else "-"


def main(profile, out, checker, per_list="12"):
    per = int(per_list)
    pm = json.load(open(os.path.join(out, "policy-map.json")))
    names = list(COMMON)
    for raw in sr.sections(profile).get("Rule", []):
        p = [x.strip() for x in raw.split(",")]
        if p[0] in ("DOMAIN", "DOMAIN-SUFFIX") and len(p) > 2: names.append(p[1])
        if p[0] == "DOMAIN-SUFFIX" and len(p) > 2: names.append("x7." + p[1])
        if p[0] != "RULE-SET" or not p[1].startswith("http"): continue
        f = os.path.join(sr.SURGE_CACHE, hashlib.md5(p[1].encode()).hexdigest())
        k = 0
        for e in open(f, encoding="utf-8", errors="replace"):
            e = e.split("#", 1)[0].strip()
            t, _, rest = e.partition(",")
            v = rest.split(",")[0].strip()
            if t in ("DOMAIN", "DOMAIN-SUFFIX") and v:
                names.append(v)
                if t == "DOMAIN-SUFFIX": names.append("x7." + v)
            elif t == "DOMAIN-KEYWORD" and v: names.append(f"zz{v.lower()}zz.com")
            else: continue
            k += 1
            if k >= per: break
    names = list(dict.fromkeys(n.lower() for n in names))
    with ThreadPoolExecutor(16) as ex: addr = dict(zip(names, ex.map(resolve, names)))
    unresolved = [n for n in names if addr[n] == "-"]
    names = [n for n in names if addr[n] != "-"]
    with ThreadPoolExecutor(8) as ex: res = dict(zip(names, ex.map(surge, names)))
    lines = [f"{n} {addr[n]}" for n in names]
    r = subprocess.run([checker, os.path.join(out, "config-surge.yaml"), os.path.join(out, "ruledb-surge.bin")],
                       input="\n".join(lines) + "\n", capture_output=True, text=True)
    routed = {}
    for l in r.stdout.splitlines():
        n, ip, tgt, ob = l.split(" ")
        routed[n] = (ip, tgt, ob)
    same, diff = 0, []
    for n in names:
        rule, pol = res[n]
        exp = pm.get(pol, "?" + str(pol))
        ip, tgt, ob = routed.get(n, ("-", "?", "?"))
        if tgt == "(none)": tgt = "DIRECT"
        if exp == tgt: same += 1
        else: diff.append((n, ip, rule, exp, tgt))
    print(f"{len(names)} names ({len(unresolved)} more did not resolve): {same} same policy as Surge, {len(diff)} different")
    for n, ip, rule, exp, tgt in diff[:60]:
        print(f"  {n} ({ip}): Surge {rule} -> {exp}; router -> {tgt}")


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5): sys.exit(__doc__)
    main(*sys.argv[1:])
