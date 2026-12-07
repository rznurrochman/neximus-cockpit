#!/usr/bin/env python3
"""Copy PowerDNS zones into Cloudflare (dns-to-cloudflare phase). Read-only on PowerDNS.

usage: cfdns.py --token-file FILE [--account ID] [--dry-run] ZONE...

For every zone: `pdnsutil list-zone ZONE` (bind backend) → creates the zone in Cloudflare when missing and every
record that is not there yet (SOA and apex NS are Cloudflare's own). Prints the Cloudflare nameservers to set at the
registrar. Records stay DNS-only (grey cloud); turn the proxy on per record in Cockpit afterwards.
"""
import json
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
SUPPORTED = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}


def args():
    a = {"token_file": None, "account": None, "dry": False, "zones": []}
    it = iter(sys.argv[1:])
    for x in it:
        if x == "--token-file":
            a["token_file"] = next(it)
        elif x == "--account":
            a["account"] = next(it)
        elif x == "--dry-run":
            a["dry"] = True
        else:
            a["zones"].append(x.rstrip("."))
    if not a["token_file"] or not a["zones"]:
        sys.exit(__doc__)
    return a


A = args()
TOKEN = open(A["token_file"]).read().strip()


def cf(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Authorization", "Bearer " + TOKEN)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            v = json.load(r)
    except urllib.error.HTTPError as e:
        v = json.load(e)
    if not v.get("success"):
        raise RuntimeError("; ".join("%s (%s)" % (e.get("message"), e.get("code")) for e in v.get("errors", [])) or "Cloudflare error")
    return v["result"]


def records(zone):
    out = subprocess.run(["pdnsutil", "list-zone", zone], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if out.returncode != 0:
        raise RuntimeError("pdnsutil list-zone %s: %s" % (zone, out.stderr.decode().strip()))
    recs = []
    for line in out.stdout.decode().splitlines():
        f = line.split(None, 4)
        if len(f) < 5 or f[0].startswith("$"):
            continue
        name, ttl, _cls, rtype, content = f
        name = name.rstrip(".")
        if rtype not in SUPPORTED or rtype == "SOA":
            continue
        if rtype == "NS" and name == zone:
            continue
        recs.append({"name": name, "ttl": int(ttl) if ttl.isdigit() else 1, "type": rtype, "content": content})
    return recs


def body_of(r):
    b = {"type": r["type"], "name": r["name"], "ttl": r["ttl"] if r["ttl"] >= 60 else 1, "proxied": False, "comment": "imported from PowerDNS"}
    c = r["content"]
    if r["type"] == "MX":
        prio, host = c.split(None, 1)
        b.update(priority=int(prio), content=host.rstrip("."))
    elif r["type"] == "SRV":
        prio, weight, port, target = c.split()
        b["data"] = {"priority": int(prio), "weight": int(weight), "port": int(port), "target": target.rstrip(".")}
    elif r["type"] == "CAA":
        flags, tag, value = c.split(None, 2)
        b["data"] = {"flags": int(flags), "tag": tag, "value": value.strip('"')}
    elif r["type"] == "TXT":
        b["content"] = c if c.startswith('"') else '"%s"' % c
    else:
        b["content"] = c.rstrip(".")
    return b


failed = False
for zone in A["zones"]:
    print("== %s" % zone)
    try:
        recs = records(zone)
        found = cf("GET", "/zones?name=%s" % zone)
        if found:
            z = found[0]
            print("  zone exists in Cloudflare (%s)" % z["status"])
        elif A["dry"]:
            print("  would create the zone")
            z = None
        else:
            body = {"name": zone, "type": "full"}
            if A["account"]:
                body["account"] = {"id": A["account"]}
            z = cf("POST", "/zones", body)
            print("  zone created")
        existing = set()
        if z:
            page = 1
            while True:
                got = cf("GET", "/zones/%s/dns_records?per_page=500&page=%d" % (z["id"], page))
                for e in got:
                    existing.add((e["type"], e["name"], str(e.get("content", "")).rstrip(".")))
                if len(got) < 500:
                    break
                page += 1
        for r in recs:
            b = body_of(r)
            key = (b["type"], b["name"], str(b.get("content", "")))
            if key in existing:
                print("  = %s %s" % (b["type"], b["name"]))
                continue
            if A["dry"] or not z:
                print("  + %s %s %s (dry run)" % (b["type"], b["name"], b.get("content", b.get("data"))))
                continue
            cf("POST", "/zones/%s/dns_records" % z["id"], b)
            print("  + %s %s" % (b["type"], b["name"]))
        if z:
            print("  Set these nameservers at the registrar of %s: %s" % (zone, ", ".join(z.get("name_servers", []))))
    except Exception as e:
        failed = True
        print("  ERROR: %s" % e)
sys.exit(1 if failed else 0)
