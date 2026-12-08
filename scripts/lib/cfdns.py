#!/usr/bin/env python3
"""Copy DNS zones into Cloudflare (dns-to-cloudflare phase). Read-only on the source.

usage: cfdns.py --token-file FILE [--account ID] [--dry-run] [--replace-ip OLD=NEW]... [--drop-host LABEL]... [--drop-dkim]
                [--zone-file ZONE=PATH]... [ZONE...]

Records come from `pdnsutil list-zone ZONE` (aaPanel's PowerDNS) for every bare ZONE, or from a BIND master file
(cPanel dnszones/<domain>.db, a zone written by the Plesk inventory) for every --zone-file. Creates the zone in
Cloudflare when missing and every record that is not there yet (SOA and apex NS are Cloudflare's own).
--replace-ip moves A/AAAA records from the old server to this one; --drop-host skips panel service names
(cpanel, whm, webdisk...). Prints the Cloudflare nameservers to set at the registrar. Records stay DNS-only (grey
cloud); turn the proxy on per record in Cockpit afterwards.
"""
import json
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
SUPPORTED = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}


def args():
    a = {"token_file": None, "account": None, "dry": False, "zones": [], "files": {}, "replace": {}, "drop": set(), "source": "PowerDNS", "drop_dkim": False}
    it = iter(sys.argv[1:])
    for x in it:
        if x == "--token-file":
            a["token_file"] = next(it)
        elif x == "--account":
            a["account"] = next(it)
        elif x == "--dry-run":
            a["dry"] = True
        elif x == "--zone-file":
            z, _, path = next(it).partition("=")
            a["files"][z.rstrip(".").lower()] = path
            a["zones"].append(z.rstrip(".").lower())
        elif x == "--replace-ip":
            old, _, new = next(it).partition("=")
            a["replace"][old] = new
        elif x == "--drop-host":
            a["drop"].add(next(it).lower())
        elif x == "--drop-dkim":
            a["drop_dkim"] = True
        elif x == "--source":
            a["source"] = next(it)
        else:
            a["zones"].append(x.rstrip("."))
    if not a["token_file"] or not a["zones"]:
        sys.exit(__doc__)
    return a


def tokens(text):
    """BIND master file → logical lines of tokens (comments removed, ( ) joined, quotes kept)."""
    lines, cur, depth, first_blank = [], [], 0, False
    for raw in text.splitlines():
        i, tok, starts_blank = 0, "", raw[:1] in (" ", "\t")
        if depth == 0:
            first_blank = starts_blank
        quoted = False
        while i < len(raw):
            c = raw[i]
            if quoted:
                tok += c
                if c == "\\" and i + 1 < len(raw):
                    tok += raw[i + 1]
                    i += 1
                elif c == '"':
                    quoted = False
            elif c == '"':
                quoted, tok = True, tok + c
            elif c == ";":
                break
            elif c in "()":
                if tok:
                    cur.append(tok)
                    tok = ""
                depth += 1 if c == "(" else -1
            elif c in " \t":
                if tok:
                    cur.append(tok)
                    tok = ""
            else:
                tok += c
            i += 1
        if tok:
            cur.append(tok)
        if depth <= 0 and cur:
            lines.append((first_blank, cur))
            cur, depth = [], 0
    return lines


def parse_zone(text, zone):
    """Records of a BIND zone file as dicts {name, ttl, type, content} with absolute names (no trailing dot)."""
    origin, ttl_default, last, out = zone, 3600, zone, []
    def absname(n):
        if n == "@":
            return origin
        if n.endswith("."):
            return n[:-1]
        return "%s.%s" % (n, origin) if origin else n
    for blank, t in tokens(text):
        if t[0].upper() == "$ORIGIN":
            origin = t[1].rstrip(".")
            continue
        if t[0].upper() == "$TTL":
            ttl_default = int(t[1]) if t[1].isdigit() else ttl_default
            continue
        if t[0].startswith("$"):
            continue
        if not blank:
            last = absname(t[0])
            t = t[1:]
        ttl = ttl_default
        while t and (t[0].isdigit() or t[0].upper() in ("IN", "CH", "HS")):
            if t[0].isdigit():
                ttl = int(t[0])
            t = t[1:]
        if len(t) < 2:
            continue
        rtype, content = t[0].upper(), " ".join(t[1:])
        if rtype in ("CNAME", "MX", "NS", "SRV") and not content.endswith(".") and rtype != "SRV":
            parts = content.split()
            parts[-1] = absname(parts[-1])
            content = " ".join(parts)
        out.append({"name": last, "ttl": ttl, "type": rtype, "content": content})
    return out


def wanted(r, zone):
    if r["type"] not in SUPPORTED or r["type"] == "SOA":
        return False
    if r["type"] == "NS" and r["name"] == zone:
        return False
    label = r["name"][: -len(zone) - 1] if r["name"].endswith("." + zone) else ""
    if A.get("drop_dkim") and "._domainkey" in "." + label:
        return False
    return label.split(".")[0] not in A["drop"] if label else True


def from_file(zone):
    recs = []
    for r in parse_zone(open(A["files"][zone], encoding="utf-8", errors="replace").read(), zone):
        if not wanted(r, zone):
            continue
        if r["type"] in ("A", "AAAA") and r["content"] in A["replace"]:
            r["content"] = A["replace"][r["content"]]
        if r["type"] == "TXT" and r["content"].startswith('"'):
            # several "..." strings form one value
            r["content"] = '"%s"' % "".join(p for p in r["content"].split('"')[1::2])
        if r["type"] == "TXT" and "v=spf1" in r["content"]:
            # the SPF record must allow the new server to send for the domain
            for old, new in A["replace"].items():
                r["content"] = r["content"].replace("ip4:%s" % old, "ip4:%s" % new).replace("ip6:%s" % old, "ip6:%s" % new)
        recs.append(r)
    return recs


if __name__ != "__main__":
    A = {"drop": set(), "replace": {}}
else:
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
    if zone in A["files"]:
        return from_file(zone)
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
    b = {"type": r["type"], "name": r["name"], "ttl": r["ttl"] if r["ttl"] >= 60 else 1, "proxied": False, "comment": "imported from %s" % A["source"]}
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


def main():
    failed = False
    for zone in A["zones"]:
        failed |= copy_zone(zone)
    sys.exit(1 if failed else 0)


def copy_zone(zone):
    failed = False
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
    return failed


if __name__ == "__main__":
    main()
