#!/usr/bin/env python3
"""Router outbounds from Surge proxy lines: ss (AEAD / 2022, simple-obfs http) and trojan lines
converted to the router's mihomo-style outbounds, and the 1x nodes of a few regions of a subscription (Surge's
managed profile) picked and renamed to short ASCII names. Used by surge_router.py."""
import re, sys

# Airport nodes: regions (the code ending a node name) and how many 1x nodes of each; US cities
# by preference (the west coast is nearest).
AIRPORT_REGIONS = [("HK", 7), ("JP", 3), ("SG", 3), ("TW", 3), ("US", 8)]
US_CITIES = [("洛杉矶", "LA"), ("旧金山", "SF"), ("西雅图", "SEA"), ("拉斯维加斯", "LAS"), ("凤凰城", "PHX"),
             ("盐湖城", "SLC"), ("斯波坎", "GEG"), ("达拉斯", "DAL"), ("休斯顿", "HOU"), ("芝加哥", "CHI"),
             ("纽约", "NY"), ("阿什本", "IAD"), ("费城", "PHL"), ("夏洛特", "CLT"), ("迈阿密", "MIA")]

def ss_line(name, f, kv):
    """Router outbound for a Surge ss line (fields after the type, key=value options)."""
    pw = kv["password"].strip('"')
    if '"' in pw or "\\" in pw: sys.exit(f"{name}: password needs escaping")
    line = (f'{{name: {name}, type: ss, server: {f[1]}, port: {int(f[2])}, '
            f'cipher: {kv["encrypt-method"]}, password: "{pw}", udp: {str(kv.get("udp-relay") == "true").lower()}')
    if kv.get("obfs"):
        if kv["obfs"] != "http": sys.exit(f"{name}: obfs {kv['obfs']}: only http is supported")
        line += f', plugin: obfs, plugin-opts: {{mode: http, host: {kv.get("obfs-host", "www.bing.com")}}}'
    return line + "}"

def trojan_line(name, f, kv):
    """Router outbound for a Surge trojan line: TLS 1.3, the server's RSA certificate checked against
    the router's roots (or its fingerprint, or skip-cert-verify); TCP only (no UDP, no ws)."""
    pw = kv["password"].strip('"')
    if '"' in pw or "\\" in pw: sys.exit(f"{name}: password needs escaping")
    if kv.get("ws") == "true" or kv.get("shadow-tls-password"): sys.exit(f"{name}: trojan over ws / shadow-tls: not supported")
    line = f'{{name: {name}, type: trojan, server: {f[1]}, port: {int(f[2])}, password: "{pw}"'
    sni = kv.get("sni", "").strip('"')
    if sni == "off": sys.exit(f"{name}: sni=off: not supported")
    if sni: line += f", sni: {sni}"
    if kv.get("skip-cert-verify") in ("true", "1"): line += ", skip-cert-verify: true"
    fp = kv.get("server-cert-fingerprint-sha256", "").strip('"')
    if fp: line += f", fingerprint: {fp}"
    return line + ", udp: false}"

def airport_nodes(path, names=None):
    """{region: [(name, line)]}: the 1x ss nodes of AIRPORT_REGIONS, renamed to short ASCII names
    (HK-1, HK-H1 for home broadband, US-LA1...): the router keeps 31 bytes of a name. names (a dict):
    filled with Surge name -> short name of the nodes picked."""
    nodes, sect = {}, None
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line.startswith("["): sect = line; continue
        if sect != "[Proxy]" or "=" not in line or line.startswith(("#", ";")): continue
        name, _, v = line.partition("=")
        name = name.strip()
        f = [x.strip() for x in v.split(",")]
        m = re.search(r"丨([0-9.]+)x ([A-Z]{2})$", name)
        if f[0] != "ss" or not m or m.group(1) != "1": continue
        kv = dict(x.split("=", 1) for x in f[3:] if "=" in x)
        if any(k.startswith(("plugin", "underlying-proxy")) for k in kv) or kv.get("obfs", "http") != "http": continue
        cc, core = m.group(2), name.split("丨")[0].split(" ", 1)[-1]
        num = re.search(r"(\d+)$", core)
        tag = ""
        if cc == "US":
            tag = next((t for city, t in US_CITIES if city in core), None)
            if tag is None: continue
        elif "家宽" in core: tag = "H"
        short = f"{cc}-{tag}{int(num.group(1)) if num else ''}".rstrip("-")
        if short == cc: short = f"{cc}-1"
        nodes.setdefault(cc, []).append((short, ss_line(short, f, kv), name))
    out = {}
    for cc, n in AIRPORT_REGIONS:
        lst = nodes.get(cc, [])
        if cc == "US":
            order = {t: i for i, (_, t) in enumerate(US_CITIES)}
            lst = sorted(lst, key=lambda x: order[re.sub(r"^US-([A-Z]+)\d*$", r"\1", x[0])])
        seen, pick = set(), []
        for short, line, full in lst:
            if short in seen: continue
            seen.add(short); pick.append((short, line))
            if names is not None: names[full] = short
            if len(pick) == n: break
        if pick: out[cc] = pick
    return out
