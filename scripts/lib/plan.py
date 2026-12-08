#!/usr/bin/env python3
"""Human-readable migration plan from inventory.json (no secrets in it).

usage: plan.py INVENTORY OWNER [--domains]   (--domains: print "domain<TAB>https|http" lines for health checks)
"""
import json
import sys
import time

inv = json.load(open(sys.argv[1]))
owner = sys.argv[2]
now = int(time.time())

if "--domains" in sys.argv:
    for s in inv["sites"]:
        for d in s["domains"]:
            if not d.startswith("*."):
                print("%s\t%s" % (d, "https" if s.get("cert") else "http"))
    sys.exit(0)


def table(rows, head):
    rows = [[str(c) if c is not None else "-" for c in r] for r in rows]
    w = [max(len(head[i]), *(len(r[i]) for r in rows)) if rows else len(head[i]) for i in range(len(head))]
    line = "  ".join(h.ljust(w[i]) for i, h in enumerate(head))
    print(line)
    print("  ".join("-" * x for x in w))
    for r in rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)))
    print()


src = inv.get("source", {})
PANEL = src.get("panel") or "aapanel"
PANEL_NAME = {"aapanel": "aaPanel", "1panel": "1Panel", "cpanel": "cPanel", "plesk": "Plesk"}.get(PANEL, PANEL)
SCRIPT = "migrate-%s.sh" % PANEL
print("Source: %s, %s %s, %s" % (src.get("hostname"), {"1panel": "1Panel", "cpanel": "cPanel", "plesk": "Plesk"}.get(src.get("panel") or "", "aaPanel"), src.get("panel_version") or src.get("aapanel_version") or "", (src.get("os") or {}).get("name")))
print("Everything is imported for the panel user: %s (Linux user cp-%s, files in /var/www/users/%s/)\n" % (owner, owner, owner))

certs = {c["name"]: c for c in inv.get("certs", [])}
rows = []
for s in inv["sites"]:
    if s["kind"] == "proxy":
        p = s.get("proxy") or {}
        target = "-> %s:%s" % (p.get("host"), p.get("port"))
    elif s["kind"] == "php":
        target = "PHP %s, %s MB" % (s.get("php_version"), (s.get("files") or {}).get("size_mb"))
    else:
        target = "static, %s MB" % (s.get("files") or {}).get("size_mb")
    c = certs.get(s.get("cert") or "")
    if not s.get("cert"):
        tls = "none"
    elif not c:
        tls = "missing!"
    elif c.get("expired"):
        tls = "EXPIRED"
    else:
        tls = "%sd" % c.get("expires_in_days")
    rows.append([s.get("slug") or s["name"], s["kind"], " ".join(s["domains"])[:60], target, tls, len(s.get("warnings", []))])
print("== Websites and reverse proxies (%d)" % len(rows))
table(rows, ["name", "kind", "domains", "target", "cert", "warn"])

warn_rows = [(s.get("slug") or s["name"], w) for s in inv["sites"] for w in s.get("warnings", [])]
if warn_rows:
    print("== Warnings per site")
    for n, w in warn_rows:
        print("  - %s: %s" % (n, w))
    print()

print("== Certificates (%d): imported as-is, then re-issued with Let's Encrypt by `%s certs`" % (len(certs), SCRIPT))
table([[c["name"], ",".join(c.get("domains") or [])[:70], "EXPIRED" if c.get("expired") else "%sd" % c.get("expires_in_days")]
       for c in sorted(certs.values(), key=lambda c: c.get("not_after") or 0)], ["name", "covers", "left"])

dbs = inv.get("databases", [])
print("== Databases (%d): dumped from %s, restored into this server's MariaDB with their users" % (len(dbs), PANEL_NAME))
table([[d["name"], d["engine"], d.get("username"), d.get("size_mb"), d.get("note")] for d in dbs], ["name", "engine", "user", "MB", "note"])

ftp = inv.get("ftp", [])
print("== FTP accounts (%d): %s" % (len(ftp), "passwords kept (Pure-FTPd hashes)" if PANEL == "aapanel" else "passwords kept where the old panel stored them readable or as a crypt hash"))
if ftp:
    table([[f["login"], f.get("path"), "on" if f.get("enabled") else "off"] for f in ftp], ["login", "path", "state"])

print("== Cron jobs")
for c in inv.get("cron", []):
    print("  - %s [%s] %s" % (c["name"], c.get("schedule"), "skipped (%s's own job)" % PANEL_NAME if c.get("aapanel_internal") else "imported"))
print()

if PANEL != "aapanel":
    # the rest describes aaPanel's in-place cutover; the other scripts print their own sections after this
    sys.exit(0)

stacks = inv.get("stacks", [])
print("== Docker compose projects (%d): adopted in place, containers are NOT restarted" % len(stacks))
table([[s["name"], s.get("status"), s.get("compose_file")] for s in stacks], ["name", "status", "compose file"])

mail = inv.get("mail", {})
if mail.get("installed"):
    print("== Mail (postfix + dovecot + rspamd on %s): keeps running untouched; Cockpit's Mail menu manages it" % mail.get("db"))
    for d in mail.get("domains", []):
        print("  - %s: %d mailboxes, %d aliases" % (d["domain"], d["mailboxes"], d["aliases"]))
    print("  DKIM keys stay in /www/server/dkim (rspamd reads them there): never removed.\n")

dns = inv.get("dns", {})
print("== PowerDNS: %s, %d zone(s)%s" % ("running" if dns.get("running") else "stopped", len(dns.get("zones", [])),
                                         ": " + ", ".join(z["name"] for z in dns.get("zones", [])) if dns.get("zones") else " (nothing to move: it can be disabled)"))
print()

need = {80: "nginx", 443: "nginx", 21: "pure-ftpd", 3306: "mariadb"}
owners = {}
for l in inv.get("listening", []):
    owners.setdefault(l["port"], set()).add(l["process"])
print("== Ports Cockpit takes over at cutover")
for p, what in need.items():
    print("  - %d (%s): now held by %s" % (p, what, ", ".join(sorted(owners.get(p, []))) or "nobody"))
print()
print("Expected downtime at cutover: about 2-5 minutes for websites (nginx/PHP/MariaDB switch).")
print("Docker apps keep running; reverse proxies to them are down only while nginx switches. Mail is not interrupted.")

# ---- after the cutover (phase 2 decisions)
print()
print("== After the cutover")
expired = [c["name"] for c in certs.values() if c.get("expired")]
wild = sorted({d for s in inv["sites"] for d in s["domains"] if d.startswith("*.")})
uncovered = [s.get("slug") or s["name"] for s in inv["sites"] if not s.get("cert")]
print("  certs: re-issued with Let's Encrypt, expired first%s" % (": " + ", ".join(expired) if expired else ""))
if uncovered:
    print("  certs: hosts with no certificate today get one: %s" % ", ".join(uncovered))
if wild:
    print("  certs: wildcard %s needs DNS-01 -> pass --cf-token-file (Cloudflare token, Zone:Read + DNS:Edit)" % ", ".join(wild))
listening = {l["port"] for l in inv.get("listening", [])}
print("  firewall: closes 2222/tcp, 21114:21119/tcp, 21116/udp (RustDesk), 888 + 25707 (aaPanel), 5432 tcp/udp, 20/tcp")
print("            and the UDP twins of the mail ports; keeps SSH, 80, 443, 21, 39000:40000, mail TCP; opens 7843 (panel)")
if 2222 in listening:
    print("  WARNING: something listens on 2222 now; the firewall phase keeps 2222 open only if it is sshd")
print("  schedule: `migrate-aapanel.sh schedule-cutover --at 01:00 --api-token-file F --cf-token-file F` runs")
print("            cutover -> certs -> firewall unattended at 01:00 WIB with Telegram reports (set Telegram up first)")
print("  purge:    `remove-aapanel --purge` also deletes /www/server/data and /www/server/panel once nothing uses them;")
print("            /www/server/dkim (rspamd DKIM keys), /www/vmail, /www/wwwroot, /www/dk_master always stay")
