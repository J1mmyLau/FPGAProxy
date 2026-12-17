#!/usr/bin/env python3
"""Router configuration that follows the user's Surge profile as Surge runs it now:

  surge_router.py <profile.conf> <groups.json> <out-dir> [keep.json]
      profile.conf: the active Surge profile (e.g. Profiles/<name>.conf); its #!include files
                    (local .dconf next to it; a URL include = the subscription's managed copy in
                    Profiles/.managed/)
      groups.json : `surge-cli --raw policy-group list` (the groups' members and current choices)
      out-dir     : config-surge.yaml (its flash image config-surge.flash.bin @0xF00000) +
                    ruledb-surge.bin (flash @0x800000),
                    which go together (rule sets s01..), and policy-map.json (surge_compare.py)
      keep.json   : Surge select groups kept as router groups (switchable through the control
                    API), {"groups": {"<Surge group>": ["<router name>", [<more members>] | null]},
                     "proxy_as_group": {"<proxy>": "<router group>"},
                     "extra_proxies": {"<name>": {"line": "{name: <name>, type: vless, ...}",
                                                  "groups": ["<router group>", ...]}},
                     "process": {"<app, e.g. ChatGPT.app>": ["DOMAIN-SUFFIX,<domain>", ...]},
                     "rules_first": ["DOMAIN-SUFFIX,<domain>,<router policy>", ...]}:
                    rules whose policy is that proxy itself use the router group instead (its
                    default choice being the proxy); extra_proxies are outbounds Surge cannot
                    express (e.g. VLESS + REALITY), added to the router select groups named;
                    rules_first: the router's own rules, before the profile's (exceptions to
                    its broad lists, e.g. a site taken out of a DIRECT game list)

Rules: the profile's [Rule] section in order. Consecutive RULE-SETs with the same (resolved)
policy become one rule set of the database (their DOMAIN-KEYWORD entries become rules just before
it); inline DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR rules stay where they are; the
built-in LAN set becomes the private IP ranges; a PROCESS-NAME rule of an app named in keep.json
"process" becomes that app's domains (the router sees no processes: for every device, at the place
of the rule, with its policy); other PROCESS-NAME rules and rule types the router cannot see are
dropped (reported). The lists are the ones Surge uses: its External Resource cache.

Policies: a Surge select group becomes its current choice (recursively), except the groups kept as
router groups (keep.json; the Surge choice is their default, then the members given, else the region
groups and DIRECT); url-test / fallback groups become router groups of the same kind over the nodes
the router has. Airport nodes: the 1x ss nodes of a few regions (surge_nodes.airport_nodes); a
policy naming a node the router does not have becomes its region's url-test group. Proxies with
underlying-proxy become chained outbounds (dialer-proxy).

The output contains passwords and the control API secret (<out-dir>/secret, kept across runs):
keep it private.
"""
import glob, hashlib, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import surge_nodes as hr

SURGE_CACHE = os.path.expanduser("~/Library/Caches/com.nssurge.surge-mac/External Resource")
CHECK_URL = "http://www.gstatic.com/generate_204"
# Router names of Surge groups and proxy -> group substitutions (keep.json); url-test / fallback
# groups not named there get "G-<hash>".
ROUTER_GROUPS, PROXY_AS_GROUP = {}, {}
PROCESS_DOMAINS = {}        # app -> its domain rules (keep.json "process")
FIRST_RULES = []            # the router's own rules, first (keep.json "rules_first")
PRIVATE = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"]


def sections(path):
    out, sect = {}, None
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        m = re.match(r"^\[(.+)\]\s*$", line)
        if m:
            sect = m.group(1); out.setdefault(sect, []); continue
        if sect: out[sect].append(line)
    return out


def includes(lines, base):
    """Files of the #!include lines of a section."""
    files = []
    for l in lines:
        if not l.startswith("#!include"): continue
        for item in l[len("#!include"):].split(","):
            item = item.strip()
            if item.startswith("http"):
                files += sorted(glob.glob(os.path.join(base, ".managed", "*.conf")))
            elif item:
                files.append(os.path.join(base, item))
    return list(dict.fromkeys(files))


def proxy_lines(profile):
    """{name: (fields, options)} of every [Proxy] line of the profile and its includes."""
    base = os.path.dirname(profile)
    sec = sections(profile)
    out = {}
    for f in [profile] + includes(sec.get("Proxy", []) + sec.get("Proxy Group", []), base):
        for l in sections(f).get("Proxy", []):
            if "=" not in l or l.lstrip().startswith(("#", ";")): continue
            name, _, v = l.partition("=")
            fields = [x.strip() for x in v.split(",")]
            opts = dict(x.split("=", 1) for x in fields[3:] if "=" in x)
            out.setdefault(name.strip(), (fields, {k.strip(): v.strip() for k, v in opts.items()}))
    return out


def main(profile, groups_json, out, keep=None):
    os.makedirs(out, exist_ok=True)
    extra_proxies = {}
    if keep:
        k = json.load(open(keep))
        ROUTER_GROUPS.update({g: (v[0], v[1]) for g, v in k.get("groups", {}).items()})
        PROXY_AS_GROUP.update(k.get("proxy_as_group", {}))
        extra_proxies = k.get("extra_proxies", {})
        PROCESS_DOMAINS.update(k.get("process", {}))
        FIRST_RULES[:] = k.get("rules_first", [])
    groups = {g["name"]: g for g in json.load(open(groups_json))["groups"]}
    proxies = proxy_lines(profile)
    managed = sorted(glob.glob(os.path.join(os.path.dirname(profile), ".managed", "*.conf")))
    # Surge node name -> router node (short name); a node's region (its name ends "丨Nx CC").
    node_of, region_of = {}, {}
    regions = hr.airport_nodes(managed[0], node_of) if managed else {}
    for name in proxies:
        m = re.search(r"丨([0-9.]+)x ([A-Z]{2})$", name)
        if m: region_of[name] = m.group(2)

    # Outbounds of the router: the proxies named by policies (chained ones too), airport nodes.
    outbounds, chained = {}, {}
    router_name = {}          # Surge proxy -> router name, if not the same (spaces: trojan nodes)
    def add_proxy(name):
        if name in outbounds: return True
        if name not in proxies: return False
        fields, opts = proxies[name]
        if any(k.startswith("plugin") for k in opts): return False
        if fields[0] == "ss": line = hr.ss_line(name, fields, opts)
        elif fields[0] == "trojan":
            router_name[name] = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")[:31]
            line = hr.trojan_line(router_name[name], fields, opts)
        else: return False
        if opts.get("underlying-proxy"):
            chained[name] = opts["underlying-proxy"].strip('"')
        outbounds[name] = line
        return True

    router_groups = {}        # router name -> dict(kind, members, selected, ...)
    memo = {}
    def target(policy, depth=0):
        """Router target for a Surge policy."""
        if policy in memo: return memo[policy]
        if depth > 12: sys.exit(f"policy loop at {policy}")
        if policy in ("DIRECT", "REJECT"): t = policy
        elif policy.startswith("REJECT"): t = "REJECT"
        elif policy in node_of: t = node_of[policy]
        elif policy in region_of:
            if region_of[policy] not in regions: sys.exit(f"{policy}: no node of its region in the router")
            t = region_of[policy]
        elif policy in proxies:
            if not add_proxy(policy): sys.exit(f"{policy}: proxy the router cannot use")
            t = router_name.get(policy, policy)
        elif policy in groups:
            g = groups[policy]
            kind = g["type"]
            if policy in ROUTER_GROUPS or not kind.startswith("Manual"):
                rname = ROUTER_GROUPS.get(policy, (None,))[0] or "G-" + hashlib.md5(policy.encode()).hexdigest()[:6]
                memo[policy] = rname                    # (Before its members: loops.)
                opts = [o["name"] for o in g.get("options", []) if o.get("enabled", True)]
                if kind.startswith("Manual"):
                    sel = target(g["selected"], depth + 1)
                    extra = ROUTER_GROUPS[policy][1]
                    if extra is None:                       # The choice, the regions, DIRECT.
                        extra = list(regions) + ["DIRECT"]
                    members = [sel] + [m for m in extra if m != sel]
                    for m in members:
                        if m in proxies: add_proxy(m)
                    members += [n for n, e in extra_proxies.items() if rname in e.get("groups", []) and n not in members]
                    router_groups[rname] = {"type": "select", "members": members}
                else:                                       # url-test / fallback: router nodes only.
                    members = []
                    for o in opts:
                        if o in node_of: m = node_of[o]
                        elif o in proxies and o not in region_of and add_proxy(o): m = router_name.get(o, o)
                        elif o in groups: m = target(o, depth + 1)
                        else: continue
                        if m not in members: members.append(m)
                    rk = "url-test" if "Testing" in kind or "url" in kind.lower() else "fallback"
                    router_groups[rname] = {"type": rk, "members": members,
                                            "surge_selected": g.get("selected")}
                t = rname
            else:
                t = target(g["selected"], depth + 1)
        else:
            sys.exit(f"unknown policy {policy!r}")
        memo[policy] = t
        return t

    for g in ROUTER_GROUPS:                     # (Created first: PROXY_AS_GROUP refers to them.)
        if g in groups: target(g)
    def rule_target(policy):
        t = target(policy.strip().strip('"'))
        return PROXY_AS_GROUP[t] if PROXY_AS_GROUP.get(t) in router_groups else t

    # Rules.
    rules, sets, dropped, seen_urls = list(FIRST_RULES), [], {}, set()
    cn = []
    last_set = None                 # (index in rules) of the current run's RULE-SET line
    for raw in sections(profile).get("Rule", []):
        l = raw.split("//", 1)[0].strip() if not raw.strip().startswith("RULE-SET,http") else raw.strip()
        if not l or l.startswith(("#", ";")): continue
        parts = [p.strip() for p in re.split(r',(?=(?:[^"]*"[^"]*")*[^"]*$)', l)]
        typ = parts[0]
        if typ in ("FINAL", "MATCH"):
            rules.append(f"MATCH,{rule_target(parts[1])}"); last_set = None; continue
        if typ == "GEOIP":
            rules.append(f"GEOIP,{parts[1]},{rule_target(parts[2])}"); last_set = None; continue
        if typ == "RULE-SET" and parts[1] == "LAN":
            t = rule_target(parts[2])
            rules += [f"IP-CIDR,{c},{t}" for c in PRIVATE]; last_set = None; continue
        if typ in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR"):
            rules.append(f"{typ},{parts[1]},{rule_target(parts[2])}"); last_set = None; continue
        app = next((a for a in PROCESS_DOMAINS if a in parts[1]), None) if typ == "PROCESS-NAME" else None
        if app:
            t = rule_target(parts[2])
            rules += [f"{d},{t}" for d in PROCESS_DOMAINS[app]]; last_set = None
            print(f"  process {app} -> {t}: {len(PROCESS_DOMAINS[app])} domain rules")
            continue
        if typ == "RULE-SET":
            url, t = parts[1], rule_target(parts[2])
            if url in seen_urls:                    # (Shadowed by its first use: no effect.)
                dropped["repeated list " + url.rsplit("/", 1)[1]] = 1; continue
            seen_urls.add(url)
            f = os.path.join(SURGE_CACHE, hashlib.md5(url.encode()).hexdigest())
            if not os.path.exists(f): sys.exit(f"{url}: not in Surge's cache ({f})")
            entries, kws = [], []
            for e in open(f, encoding="utf-8", errors="replace"):
                e = e.split("#", 1)[0].strip()
                if not e: continue
                et, _, rest = e.partition(",")
                v = rest.split(",")[0].strip()
                if et in ("DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR") and v: entries.append(f"{et},{v}")
                elif et == "DOMAIN-KEYWORD" and v: kws.append(v.lower())
                else: dropped[et] = dropped.get(et, 0) + 1
            if url.endswith("/ChinaIPsTest.list"):
                cn += [x.split(",")[1] for x in entries if x.startswith("IP-CIDR,")]
            if last_set is not None and sets[-1]["target"] == t:
                sets[-1]["entries"] += entries; sets[-1]["lists"].append(url.rsplit("/", 1)[1])
                for k in kws:
                    if k not in sets[-1]["kw"]:
                        sets[-1]["kw"].append(k); rules.insert(last_set, f"DOMAIN-KEYWORD,{k},{t}"); last_set += 1
            else:
                name = "s%02d" % (len(sets) + 1)
                uniq = list(dict.fromkeys(kws))
                sets.append({"name": name, "target": t, "entries": entries, "kw": uniq, "lists": [url.rsplit("/", 1)[1]]})
                rules += [f"DOMAIN-KEYWORD,{k},{t}" for k in uniq]
                rules.append(f"RULE-SET,{name},{t}")
                last_set = len(rules) - 1
            continue
        dropped["rule " + typ] = dropped.get("rule " + typ, 0) + 1
        last_set = None

    # Rule database.
    open(os.path.join(out, "cn.txt"), "w").write("\n".join(cn) + "\n")
    args = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "mkruledb.py"),
            "-o", os.path.join(out, "ruledb-surge.bin"), "--geoip", "cn=" + os.path.join(out, "cn.txt")]
    for s in sets:
        p = os.path.join(out, s["name"] + ".list")
        open(p, "w").write("\n".join(sorted(set(s["entries"]))) + "\n")
        args += ["--set", f"{s['name']}={p}"]
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)

    # Configuration.
    sf = os.path.join(out, "secret")
    if not os.path.exists(sf):
        import secrets
        fd = os.open(sf, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f: f.write(secrets.token_hex(16) + "\n")
    secret = open(sf).read().strip()
    lines = ["#i9cfg  home: generated by scripts/surge_router.py from the Surge profile (keep private: password, secret)",
             "mode: rule", "fast-direct: true", "ntp-server: ntp.aliyun.com", f"secret: {secret}", "proxies:"]
    for name, line in outbounds.items():
        if name in chained:
            via = target(chained[name])
            line = line[:-1] + f", dialer-proxy: {via}}}"
        lines.append("  - " + line)
    for cc, nodes in regions.items():
        lines += ["  - " + line for _, line in nodes]
    lines += ["  - " + e["line"] for e in extra_proxies.values()]
    lines.append("proxy-groups:")
    for cc, nodes in regions.items():
        lines.append(f"  - {{name: {cc}, type: url-test, url: '{CHECK_URL}', interval: 300, tolerance: 50, "
                     f"proxies: [{', '.join(n for n, _ in nodes)}]}}")
    for rname, g in router_groups.items():
        if g["type"] == "select":
            lines.append(f"  - {{name: {rname}, type: select, proxies: [{', '.join(g['members'])}]}}")
        else:
            tol = ", tolerance: 100" if g["type"] == "url-test" else ""
            lines.append(f"  - {{name: {rname}, type: {g['type']}, url: '{CHECK_URL}', interval: 300{tol}, "
                         f"proxies: [{', '.join(g['members'])}]}}")
    lines.append("rule-providers:")
    lines += [f"  {s['name']}: {{type: file, behavior: classical, path: ruledb}}" for s in sets]
    lines.append("rules:")
    lines += ["  - " + r for r in rules]
    p = os.path.join(out, "config-surge.yaml")
    text = ("\n".join(lines) + "\n").encode()
    # The flash image (@0xF00000) is the YAML and a NUL (sw/baremetal/router/flash.c).
    for name, data in (("config-surge.yaml", text), ("config-surge.flash.bin", text + b"\0")):
        fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(data)

    # Summary (no secrets).
    print(f"{p}: {len(rules)} rules, {len(sets)} rule sets, {len(outbounds)} proxies + "
          f"{sum(len(v) for v in regions.values())} airport nodes")
    for s in sets:
        print(f"  {s['name']} -> {s['target']:10s} {len(set(s['entries'])):6d} entries {len(s['kw']):3d} keywords  "
              + " ".join(s["lists"]))
    for rname, g in router_groups.items():
        print(f"  group {rname:10s} {g['type']:8s} [{', '.join(g['members'])}]"
              + (f"  (Surge now: {g['surge_selected']})" if g.get("surge_selected") else ""))
    for name, via in chained.items():
        print(f"  {name}: dialer-proxy {target(via)} (Surge underlying-proxy {via})")
    if dropped: print("  dropped:", ", ".join(f"{k} {v}" for k, v in sorted(dropped.items())))
    # Surge policy -> router target, for checks (scripts/surge_compare.py): rule targets as used.
    pm = {k: PROXY_AS_GROUP.get(v, v) if PROXY_AS_GROUP.get(v) in router_groups else v for k, v in memo.items()}
    pm.update({"DIRECT": "DIRECT", "REJECT": "REJECT"})
    json.dump(pm, open(os.path.join(out, "policy-map.json"), "w"), ensure_ascii=False, indent=0)


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5): sys.exit(__doc__)
    main(*sys.argv[1:])
