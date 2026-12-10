#!/usr/bin/env python3
"""Build the router's rule database (layout: sw/proxy/core/pc_ruledb.h), written to SPI flash with
`scripts/board.sh ruledb <file>` and read in place by the firmware (no RAM used).

  mkruledb.py -o ruledb.bin --geoip cn=cn_cidr.txt --geosite cn=china_domains.txt \
              --set ads=reject-list.txt --set lan=lan.yaml

  --geoip NAME=FILE    IPv4 CIDRs, one per line            -> section geoip:NAME (rule GEOIP,NAME,...)
  --geosite NAME=FILE  domains ("x" / "domain:x" = x and its subdomains, "full:x" = x only;
                       keyword:/regexp: entries are skipped) -> geosite:NAME   (GEOSITE,NAME,...)
  --set NAME=FILE      rule-provider file: plain domains, "+.x", "DOMAIN-SUFFIX,x", "DOMAIN,x",
                       CIDRs or "IP-CIDR,x" (also YAML "payload:" lists)
                                                           -> set:NAME + ip:NAME (RULE-SET,NAME,...)
"""
import argparse, ipaddress, struct, sys

MAGIC, VERSION = 0x44523949, 1
T_IPV4, T_DOMAINS = 1, 2

def fnv1a(b):
    h = 0x811c9dc5
    for c in b:
        h = ((h ^ c) * 0x01000193) & 0xffffffff
    return h

def ip_ranges(nets):
    r = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
    out = []
    for s, e in r:
        if out and s <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out

def lines(path):
    for l in open(path, encoding="utf-8", errors="replace"):
        l = l.split("#", 1)[0].strip()
        if l.startswith("- "):                     # YAML list ("payload:")
            l = l[2:].strip().strip("'\"")
        if l and not l.endswith(":"):
            yield l

def parse_domains(path, classical=False):
    doms, nets, skipped = {}, [], 0
    for l in lines(path):
        kind, name = "S", l
        if "," in l:                               # Classical: TYPE,payload[,...]
            t, v = [x.strip() for x in l.split(",")[:2]]
            if t == "DOMAIN-SUFFIX": kind, name = "S", v
            elif t == "DOMAIN": kind, name = "F", v
            elif t in ("IP-CIDR", "IP-CIDR6"):
                try:
                    n = ipaddress.ip_network(v, strict=False)
                    if n.version == 4: nets.append(n)
                except ValueError: skipped += 1
                continue
            else: skipped += 1; continue
        elif l.startswith("full:"): kind, name = "F", l[5:]
        elif l.startswith("domain:"): name = l[7:]
        elif l.startswith(("keyword:", "regexp:")): skipped += 1; continue
        elif l.startswith("+."): name = l[2:]
        elif l.startswith("."): name = l[1:]
        else:
            try:                                    # Plain CIDR in a set file.
                n = ipaddress.ip_network(l, strict=False)
                if n.version == 4: nets.append(n)
                continue
            except ValueError:
                pass
        name = name.split(":@")[0].strip().lower().rstrip(".")   # v2ray attributes (":@cn").
        if not name: continue
        if doms.get(name) != "S": doms[name] = kind               # S covers F.
    return doms, nets, skipped

def domain_section(doms):
    n = len(doms)
    slots = 16
    while slots < 2 * n: slots *= 2
    table = [(0, 0)] * slots
    strs = bytearray()
    for name, kind in sorted(doms.items()):
        b = name.encode()
        off = len(strs)
        strs += kind.encode() + b + b"\0"
        h = fnv1a(b)
        i = h & (slots - 1)
        while table[i][1]: i = (i + 1) & (slots - 1)
        table[i] = (h, off + 1)
    while len(strs) % 4: strs += b"\0"
    return b"".join(struct.pack("<II", h, o) for h, o in table) + bytes(strs), slots

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--geoip", action="append", default=[])
    ap.add_argument("--geosite", action="append", default=[])
    ap.add_argument("--set", action="append", default=[])
    ap.add_argument("--max-size", type=lambda v: int(v, 0), default=0x700000)
    a = ap.parse_args()
    secs = []                                       # (name, type, payload, count, slots)
    for spec in a.geoip:
        name, path = spec.split("=", 1)
        nets = []
        for l in lines(path):
            try:
                n = ipaddress.ip_network(l, strict=False)
                if n.version == 4: nets.append(n)
            except ValueError:
                pass
        r = ip_ranges(nets)
        secs.append(("geoip:" + name.lower(), T_IPV4, b"".join(struct.pack("<II", s, e) for s, e in r), len(r), 0))
    for spec in a.geosite:
        name, path = spec.split("=", 1)
        doms, _, skipped = parse_domains(path)
        payload, slots = domain_section(doms)
        secs.append(("geosite:" + name.lower(), T_DOMAINS, payload, len(doms), slots))
        if skipped: print(f"geosite:{name}: {skipped} keyword/regexp entries skipped", file=sys.stderr)
    for spec in a.set:
        name, path = spec.split("=", 1)
        doms, nets, skipped = parse_domains(path)
        if doms:
            payload, slots = domain_section(doms)
            secs.append(("set:" + name.lower(), T_DOMAINS, payload, len(doms), slots))
        if nets:
            r = ip_ranges(nets)
            secs.append(("ip:" + name.lower(), T_IPV4, b"".join(struct.pack("<II", s, e) for s, e in r), len(r), 0))
        if skipped: print(f"set:{name}: {skipped} unsupported entries skipped", file=sys.stderr)
    off = 16 + 48 * len(secs)
    table, body = bytearray(), bytearray()
    for name, typ, payload, count, slots in secs:
        assert len(name) < 32, name
        table += struct.pack("<32sIIII", name.encode(), typ, off + len(body), count, slots)
        body += payload
    total = off + len(body)
    blob = struct.pack("<IIII", MAGIC, VERSION, len(secs), total) + bytes(table) + bytes(body)
    if total > a.max_size:
        sys.exit(f"rule database {total} bytes > {a.max_size}")
    open(a.output, "wb").write(blob)
    for name, typ, payload, count, slots in secs:
        print(f"  {name:28s} {'ipv4 ranges' if typ == T_IPV4 else 'domains':12s} {count:8d}  {len(payload):9d} B")
    print(f"{a.output}: {len(secs)} sections, {total} bytes")

if __name__ == "__main__":
    main()
