#!/usr/bin/env python3
"""aaPanel inventory for the Neximus Cockpit migration.

Runs ON the aaPanel server as root (locally, or piped over SSH: `ssh root@host python3 - < inventory.py`),
Python 3.6+ standard library only. Reads aaPanel's panel database AND every nginx vhost file (the vhosts are the
source of truth: aaPanel's `sites` table can miss sites that were added by hand), certificates, databases, FTP,
cron, docker compose projects, mail and PowerDNS.

Prints ONE JSON document on stdout: {"inventory": {...}, "secrets": {...}}. The caller stores the two parts in
separate 0600 files; "inventory" never holds a password or a password hash.

Read-only: it never writes, starts or stops anything.
"""
import datetime
import glob
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import sys

PANEL = os.environ.get("AAPANEL_ROOT", "/www/server/panel")
SERVER = os.path.dirname(PANEL)  # /www/server
VHOST_NGINX = os.path.join(PANEL, "vhost", "nginx")
VHOST_REWRITE = os.path.join(PANEL, "vhost", "rewrite")
CERT_DIR = os.path.join(PANEL, "vhost", "cert")
DEFAULT_DB = os.path.join(PANEL, "data", "default.db")
PUREFTPD_PASSWD = os.path.join(SERVER, "pure-ftpd", "etc", "pureftpd.passwd")
MYSQL_BIN = os.path.join(SERVER, "mysql", "bin", "mysql")
VMAIL_DB = os.environ.get("AAPANEL_VMAIL_DB", "/www/vmail/postfixadmin.db")

# aaPanel boilerplate directives that need no warning (the Cockpit templates cover them)
KNOWN = {
    "listen", "server_name", "index", "root", "include", "ssl_certificate", "ssl_certificate_key", "ssl_protocols",
    "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_session_tickets", "ssl_session_cache", "ssl_session_timeout",
    "add_header", "quic_retry", "quic_gso", "ssl_early_data", "error_page", "access_log", "error_log", "http2",
    "http3", "location", "if", "proxy_http_version", "proxy_set_header", "expires", "set",
}
# inside the proxied "location /": what Cockpit's proxy template already does
PROXY_KNOWN = {
    "proxy_pass", "proxy_set_header", "proxy_http_version", "proxy_connect_timeout", "proxy_send_timeout",
    "proxy_read_timeout", "add_header", "proxy_buffering", "proxy_request_buffering", "client_max_body_size",
    "proxy_cache", "proxy_cache_key", "proxy_cache_valid", "proxy_ignore_headers", "proxy_hide_header",
    "expires", "if", "set", "proxy_redirect",
}


def slugify(s):
    """Same as the API's util::slugify: "example.com" -> "example-com" (50 chars max)."""
    out = ""
    for c in s.lower():
        if c.isascii() and c.isalnum():
            out += c
        elif out and not out.endswith("-"):
            out += "-"
    return out.strip("-")[:50].strip("-")


def log(msg):
    sys.stderr.write("inventory: %s\n" % msg)


def run(cmd, env=None, timeout=60):
    """Command output (stdout), "" on any failure."""
    try:
        e = dict(os.environ)
        if env:
            e.update(env)
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=e, timeout=timeout)
        return out.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def read(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except Exception:
        return ""


# ---------------------------------------------------------------- nginx parsing

def tokenize(text):
    toks = []
    i, n = 0, len(text)
    cur = []

    def flush():
        if cur:
            toks.append("".join(cur))
            del cur[:]

    while i < n:
        c = text[i]
        if c == "#" and not cur:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in " \t\r\n":
            flush()
        elif c in "{};":
            flush()
            toks.append(c)
        elif c in "\"'" and not cur:
            q = c
            i += 1
            s = []
            while i < n and text[i] != q:
                if text[i] == "\\" and i + 1 < n:
                    s.append(text[i:i + 2])
                    i += 2
                    continue
                s.append(text[i])
                i += 1
            toks.append("".join(s))
        else:
            cur.append(c)
        i += 1
    flush()
    return toks


def parse(toks, pos=0):
    """[(name, args, children|None)], next position"""
    out = []
    while pos < len(toks):
        t = toks[pos]
        if t == "}":
            return out, pos + 1
        if t in "{;":
            pos += 1
            continue
        name = t
        args = []
        pos += 1
        while pos < len(toks) and toks[pos] not in "{};":
            args.append(toks[pos])
            pos += 1
        if pos < len(toks) and toks[pos] == "{":
            children, pos = parse(toks, pos + 1)
            out.append((name, args, children))
        else:
            out.append((name, args, None))
            pos += 1
    return out, pos


def find(nodes, name):
    return [n for n in nodes if n[0] == name]


def first_arg(nodes, name, default=None):
    for n in nodes:
        if n[0] == name and n[1]:
            return n[1][0]
    return default


PROXY_RE = re.compile(r"^(https?)://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::(\d+))?(/.*)?$")


def size_mb(v):
    m = re.match(r"^(\d+)([kKmMgG]?)$", v or "")
    if not m:
        return None
    n = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "g":
        return n * 1024
    if unit == "k":
        return max(1, n // 1024)
    if unit == "":
        return max(1, n // (1024 * 1024))
    return n


def vhost(path):
    """One aaPanel vhost file → site dict (or None when it holds no server block)."""
    text = read(path)
    nodes, _ = parse(tokenize(text))
    servers = [n for n in nodes if n[0] == "server" and n[2] is not None]
    if not servers:
        return None
    warnings = []
    unsupported = []
    domains, ports, ssl_ports = [], set(), set()
    root = None
    php = None
    rewrite_file = None
    cert = None
    hsts = False
    http2 = False
    force_https = False
    proxy = None
    body_mb = None
    for _, _, body in servers:
        for n in find(body, "server_name"):
            for d in n[1]:
                d = d.strip().lower().rstrip(".")
                if d and d != "_" and d not in domains:
                    domains.append(d)
        for n in find(body, "listen"):
            a = n[1]
            port = re.sub(r"^.*:", "", a[0]) if a else "80"
            if port.isdigit():
                ports.add(int(port))
                if "ssl" in a or "quic" in a:
                    ssl_ports.add(int(port))
            if "http2" in a:
                http2 = True
        if first_arg(body, "http2") == "on":
            http2 = True
        root = root or first_arg(body, "root")
        c = first_arg(body, "ssl_certificate")
        if c:
            cert = os.path.basename(os.path.dirname(c)) if c.startswith(CERT_DIR) else c
        for n in find(body, "include"):
            inc = n[1][0] if n[1] else ""
            m = re.match(r"^enable-php-(\d)(\d+)(-wpfastcgi)?\.conf$", inc)
            if m:
                if m.group(1) + m.group(2) != "00":
                    php = "%s.%s" % (m.group(1), m.group(2))
                if m.group(3):
                    warnings.append("uses the WordPress fastcgi cache include (%s): not carried over" % inc)
            elif inc.startswith(VHOST_REWRITE):
                rewrite_file = inc
        for n in find(body, "add_header"):
            if n[1] and n[1][0].lower() == "strict-transport-security":
                hsts = True
        cmb = first_arg(body, "client_max_body_size")
        if cmb:
            body_mb = size_mb(cmb)
        for name, args, children in body:
            if name == "if" and children is not None:
                joined = " ".join(args)
                inner = " ".join(" ".join([c[0]] + c[1]) for c in children)
                if "$server_port" in joined and "https://" in inner:
                    force_https = True
                elif "$scheme" in joined and "http" in joined and "https://" in inner:
                    force_https = True
            if name == "return" and args and args[0] in ("301", "302") and len(args) > 1 and args[1].startswith("https://"):
                force_https = True
            if name == "location" and children is not None:
                target = args[-1] if args else ""
                pp = first_arg(children, "proxy_pass")
                if pp and target == "/":
                    m = PROXY_RE.match(pp)
                    if not m:
                        warnings.append("proxy_pass %s cannot be expressed as host:port" % pp)
                        continue
                    host = m.group(2).strip("[]")
                    port = int(m.group(3) or (443 if m.group(1) == "https" else 80))
                    ws = any(c[0] == "proxy_set_header" and c[1] and c[1][0].lower() == "upgrade" for c in children)
                    proxy = {"scheme": m.group(1), "host": host, "port": port, "websocket": ws, "path": m.group(4) or ""}
                    if m.group(4) and m.group(4) != "/":
                        warnings.append("proxy_pass keeps a path (%s): check the app after migration" % m.group(4))
                    loc_body = first_arg(children, "client_max_body_size")
                    if loc_body:
                        body_mb = size_mb(loc_body)
                    for c in children:
                        if c[0] not in PROXY_KNOWN:
                            unsupported.append("location / { %s }" % c[0])
                        if c[0] == "proxy_cache" and c[1] and c[1][0] != "off":
                            warnings.append("proxy cache is on in aaPanel; Cockpit proxies do not cache")
                        # carried over by Cockpit's proxy options (streaming, read_timeout)
                        if c[0] in ("proxy_buffering", "proxy_request_buffering") and c[1] == ["off"]:
                            proxy["streaming"] = True
                        if c[0] == "proxy_read_timeout" and c[1]:
                            secs = re.match(r"^(\d+)(s|m)?$", c[1][0])
                            if secs:
                                n = int(secs.group(1)) * (60 if secs.group(2) == "m" else 1)
                                if 1 <= n <= 86400:
                                    proxy["read_timeout"] = n
                elif pp:
                    unsupported.append("location %s proxied to %s" % (" ".join(args), pp))
                elif target not in ("/",) and not is_boilerplate_location(args, children):
                    unsupported.append("location %s" % " ".join(args))
            elif name not in KNOWN and name not in ("return", "if", "proxy_cache_path"):
                unsupported.append(name)
    if not domains:
        return None
    if rewrite_file:
        rw = "\n".join(l for l in read(rewrite_file).splitlines() if l.strip() and not l.strip().startswith("#"))
    else:
        rw = ""
    kind = "proxy" if proxy else ("php" if php else "static")
    return {
        "name": os.path.basename(path)[:-5],
        "slug": slugify(os.path.basename(path)[:-5]),
        "vhost_file": path,
        "domains": domains,
        "ports": sorted(ports),
        "kind": kind,
        "root": root,
        "php_version": php,
        "proxy": proxy,
        "cert": cert,
        "ssl": bool(ssl_ports),
        "force_https": force_https,
        "hsts": hsts,
        "http2": http2,
        "client_max_body_mb": body_mb,
        "rewrite": rw,
        "rewrite_file": rewrite_file,
        "unsupported": sorted(set(unsupported)),
        "warnings": warnings,
    }


def is_boilerplate_location(args, children):
    """aaPanel's own locations (forbidden files, .well-known, static cache headers)."""
    joined = " ".join(args)
    return any(k in joined for k in ("well-known", ".user.ini", ".htaccess", "gif|jpg", "js|css"))


# ---------------------------------------------------------------- panel database

def panel_db():
    if not os.path.exists(DEFAULT_DB):
        return None
    try:
        c = sqlite3.connect("file:%s?mode=ro" % DEFAULT_DB, uri=True)
        c.row_factory = sqlite3.Row
        return c
    except Exception as e:
        log("cannot open %s: %s" % (DEFAULT_DB, e))
        return None


def rows(db, sql, args=()):
    try:
        return [dict(r) for r in db.execute(sql, args)]
    except Exception:
        return []


def site_markers(path):
    out = []
    if path and os.path.isdir(path):
        for m in ("wp-config.php", "artisan", "index.php", "index.html", "composer.json", ".user.ini", ".htaccess",
                  "config/config.inc.php", "configuration.php", "core/lib/Drupal.php", "system/core/CodeIgniter.php"):
            if os.path.exists(os.path.join(path, m)):
                out.append(m)
    return out


def du_mb(path):
    out = run(["du", "-sm", path], timeout=300)
    try:
        return int(out.split()[0])
    except Exception:
        return None


# ---------------------------------------------------------------- certificates

def parse_date(s):
    s = " ".join(s.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            d = datetime.datetime.strptime(s, fmt)
            return int((d - datetime.datetime(1970, 1, 1)).total_seconds())
        except ValueError:
            pass
    return None


def cert_info(pem):
    out = run(["openssl", "x509", "-in", pem, "-noout", "-enddate", "-issuer", "-ext", "subjectAltName"])
    info = {"not_after": None, "issuer": None, "domains": []}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("notAfter="):
            info["not_after"] = parse_date(line[len("notAfter="):])
        elif line.startswith("issuer="):
            m = re.search(r"O\s*=\s*([^,]+)", line)
            info["issuer"] = (m.group(1).strip() if m else line[7:].strip())
        elif "DNS:" in line:
            info["domains"] = [d.strip()[4:].lower() for d in line.split(",") if d.strip().startswith("DNS:")]
    return info


def certs(now):
    out = []
    for d in sorted(glob.glob(os.path.join(CERT_DIR, "*"))):
        full = os.path.join(d, "fullchain.pem")
        key = os.path.join(d, "privkey.pem")
        if not (os.path.isfile(full) and os.path.isfile(key)):
            continue
        info = cert_info(full)
        out.append({
            "name": os.path.basename(d),
            "slug": slugify(os.path.basename(d)),
            "dir": d,
            "domains": info["domains"],
            "not_after": info["not_after"],
            "issuer": info["issuer"],
            "expired": bool(info["not_after"] and info["not_after"] < now),
            "expires_in_days": (info["not_after"] - now) // 86400 if info["not_after"] else None,
        })
    return out


def covers(cert_domains, domain):
    for c in cert_domains:
        if c == domain:
            return True
        if c.startswith("*.") and domain.count(".") == c.count(".") and domain.endswith(c[1:]):
            return True
    return False


# ---------------------------------------------------------------- databases

SYSTEM_DBS = {"information_schema", "mysql", "performance_schema", "sys"}


def mysql_query(root_pw, sql):
    if not os.path.exists(MYSQL_BIN):
        return None
    out = run([MYSQL_BIN, "-uroot", "-N", "-B", "-e", sql], env={"MYSQL_PWD": root_pw or ""})
    return [l.split("\t") for l in out.splitlines() if l.strip()]


def databases(db, root_pw, secrets):
    out = []
    sizes = {}
    users_of = {}
    live = mysql_query(root_pw, "SELECT table_schema, ROUND(SUM(data_length+index_length)/1048576,1) FROM information_schema.tables GROUP BY table_schema")
    if live is not None:
        for r in live:
            if len(r) >= 2:
                try:
                    sizes[r[0]] = float(r[1])
                except ValueError:
                    sizes[r[0]] = None
        schemas = mysql_query(root_pw, "SELECT schema_name FROM information_schema.schemata") or []
        for r in schemas:
            sizes.setdefault(r[0], 0.0)
        grants = mysql_query(root_pw, "SELECT DISTINCT User, Host, Db FROM mysql.db") or []
        for r in grants:
            if len(r) >= 3:
                users_of.setdefault(r[2].replace("\\_", "_"), []).append({"user": r[0], "host": r[1]})
    seen = set()
    for r in rows(db, "SELECT id, pid, name, username, password, type, db_type, sid, ps FROM databases") if db else []:
        engine = "postgres" if str(r.get("type") or "").lower().startswith("pg") else "mariadb"
        remote = int(r.get("sid") or 0) != 0 or int(r.get("db_type") or 0) != 0
        name = r["name"]
        seen.add(name)
        out.append({
            "name": name,
            "engine": engine,
            "username": r.get("username") or name,
            "site_id": r.get("pid"),
            "note": r.get("ps") or "",
            "size_mb": sizes.get(name),
            "in_panel": True,
            "remote": remote,
            "exists": name in sizes if live is not None else None,
            "grants": users_of.get(name, []),
            "has_password": bool(r.get("password")),
        })
        if r.get("password"):
            secrets["databases"][name] = {"username": r.get("username") or name, "password": r["password"]}
    for name, size in sorted(sizes.items()):
        if name in SYSTEM_DBS or name in seen:
            continue
        out.append({
            "name": name, "engine": "mariadb", "username": None, "site_id": None, "note": "not in aaPanel's list",
            "size_mb": size, "in_panel": False, "remote": False, "exists": True, "grants": users_of.get(name, []),
            "has_password": False,
        })
    return out


# ---------------------------------------------------------------- FTP

def ftp(db, secrets):
    hashes = {}
    for line in read(PUREFTPD_PASSWD).splitlines():
        f = line.split(":")
        if len(f) > 5 and f[0]:
            hashes[f[0]] = {"hash": f[1], "home": f[5].replace("/./", "/").rstrip("/")}
    out = []
    names = set()
    for r in rows(db, "SELECT name, password, path, status, ps FROM ftps") if db else []:
        name = r["name"]
        names.add(name)
        h = hashes.get(name, {})
        out.append({"login": name, "path": r.get("path") or h.get("home"), "enabled": str(r.get("status")) == "1",
                    "note": r.get("ps") or "", "has_hash": bool(h.get("hash"))})
        secrets["ftp"][name] = {"hash": h.get("hash"), "password": r.get("password")}
    for name, h in hashes.items():
        if name not in names:
            out.append({"login": name, "path": h["home"], "enabled": True, "note": "only in pureftpd.passwd", "has_hash": True})
            secrets["ftp"][name] = {"hash": h["hash"], "password": None}
    return out


# ---------------------------------------------------------------- cron

def cron_schedule(r):
    t = r.get("type") or ""
    w1 = str(r.get("where1") or "").strip()
    h = r.get("where_hour") or 0
    m = r.get("where_minute") or 0
    if t == "day":
        return "%s %s * * *" % (m, h)
    if t == "day-n" and w1:
        return "%s %s */%s * *" % (m, h, w1)
    if t == "hour":
        return "%s * * * *" % m
    if t == "hour-n" and w1:
        return "%s */%s * * *" % (m, w1)
    if t == "minute-n" and w1:
        return "*/%s * * * *" % w1
    if t == "week" and w1:
        return "%s %s * * %s" % (m, h, w1)
    if t == "month" and w1:
        return "%s %s %s * *" % (m, h, w1)
    return None


def cron(db):
    out = []
    for r in rows(db, "SELECT * FROM crontab") if db else []:
        name = r.get("name") or ""
        stype = r.get("sType") or ""
        body = r.get("sBody") or ""
        internal = stype != "toShell" or "acme" in body.lower() or "ssl" in name.lower() and "renew" in name.lower()
        out.append({
            "id": r.get("id"),
            "name": name,
            "schedule": cron_schedule(r),
            "type": stype,
            "command": body if stype == "toShell" else "",
            "enabled": str(r.get("status")) == "1",
            "aapanel_internal": bool(internal),
            "target": r.get("sName") or "",
        })
    return out


# ---------------------------------------------------------------- docker, mail, dns, services

def compose_projects():
    raw = run(["docker", "compose", "ls", "--all", "--format", "json"])
    try:
        items = json.loads(raw) if raw.strip() else []
    except ValueError:
        items = []
    out = []
    for it in items:
        files = [f for f in (it.get("ConfigFiles") or "").split(",") if f]
        existing = [f for f in files if os.path.isfile(f)]
        pick = max(existing, key=lambda f: os.path.getmtime(f)) if existing else (files[0] if files else "")
        out.append({
            "name": it.get("Name"),
            "status": it.get("Status"),
            "compose_file": pick,
            "dir": os.path.dirname(pick),
            "all_files": files,
        })
    return out


def mail():
    info = {"installed": os.path.exists(VMAIL_DB), "db": VMAIL_DB, "domains": [], "dkim": []}
    if not info["installed"]:
        return info
    try:
        c = sqlite3.connect("file:%s?mode=ro" % VMAIL_DB, uri=True)
        for d, active in c.execute("SELECT domain, active FROM domain"):
            mb = c.execute("SELECT COUNT(*) FROM mailbox WHERE domain = ?", (d,)).fetchone()[0]
            al = c.execute("SELECT COUNT(*) FROM alias WHERE domain = ?", (d,)).fetchone()[0]
            info["domains"].append({"domain": d, "active": bool(active), "mailboxes": mb, "aliases": al})
    except Exception as e:
        info["error"] = str(e)
    info["dkim"] = sorted(os.path.basename(p) for p in glob.glob(os.path.join(SERVER, "dkim", "*")))
    return info


def pdns():
    info = {"installed": bool(run(["sh", "-c", "command -v pdns_server"]).strip()), "running": False, "zones": []}
    info["running"] = run(["systemctl", "is-active", "pdns"]).strip() == "active"
    names = set()
    for line in run(["pdnsutil", "list-all-zones"]).splitlines():
        line = line.strip().rstrip(".")
        if line and " " not in line and "." in line:
            names.add(line)
    for conf in glob.glob("/etc/powerdns/pdns.conf") + glob.glob("/etc/powerdns/pdns.d/*.conf"):
        for line in read(conf).splitlines():
            m = re.match(r"^\s*bind-config\s*=\s*(\S+)", line)
            if m:
                for z in re.finditer(r'zone\s+"([^"]+)"[^{]*\{[^}]*?file\s+"([^"]+)"', read(m.group(1)), re.S):
                    zname, zfile = z.group(1).rstrip("."), z.group(2)
                    if not zname or zname == "localhost" or zname.endswith(".arpa"):
                        continue
                    cands = [zfile] if zfile.startswith("/") else [os.path.join(d, zfile) for d in ("/var/named/chroot/var/named", "/var/named", "/etc/powerdns", "/var/lib/powerdns")]
                    if any(os.path.isfile(c) for c in cands):
                        names.add(zname)
    info["zones"] = [{"name": n} for n in sorted(names)]
    return info


def listening():
    out = []
    for line in run(["ss", "-ltnpH"]).splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        addr = f[3]
        port = addr.rsplit(":", 1)[-1]
        proc = re.search(r'\(\("([^"]+)"', line)
        out.append({"addr": addr, "port": int(port) if port.isdigit() else port, "process": proc.group(1) if proc else ""})
    return out


def aapanel_version():
    m = re.search(r"g\.version\s*=\s*'([^']+)'", read(os.path.join(PANEL, "class", "common.py")))
    return m.group(1) if m else None


def os_release():
    d = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip('"')
    return {"id": d.get("ID"), "version": d.get("VERSION_ID"), "name": d.get("PRETTY_NAME"), "codename": d.get("VERSION_CODENAME")}


# ---------------------------------------------------------------- main

def main():
    now = int(time.time())
    secrets = {"databases": {}, "ftp": {}}
    db = panel_db()
    root_pw = None
    if db:
        r = rows(db, "SELECT mysql_root FROM config LIMIT 1")
        root_pw = r[0]["mysql_root"] if r else None
    secrets["mysql_root"] = root_pw

    panel_sites = {}
    for r in rows(db, "SELECT id, name, path, status, project_type, ps FROM sites") if db else []:
        panel_sites[r["name"]] = r
    domain_rows = {}
    for r in rows(db, "SELECT pid, name, port FROM domain") if db else []:
        domain_rows.setdefault(r["pid"], []).append(r["name"])

    cert_list = certs(now)
    cert_by_name = {c["name"]: c for c in cert_list}

    sites = []
    skip = re.compile(r"^(0\.|phpfpm_status|waf2monitor)")
    for path in sorted(glob.glob(os.path.join(VHOST_NGINX, "*.conf"))):
        base = os.path.basename(path)
        if skip.match(base):
            continue
        s = vhost(path)
        if not s:
            continue
        p = panel_sites.get(s["name"])
        s["in_panel"] = p is not None
        s["panel_id"] = p["id"] if p else None
        s["panel_type"] = p.get("project_type") if p else None
        s["panel_path"] = p.get("path") if p else None
        s["enabled"] = (str(p.get("status")) != "0") if p else True
        s["note"] = (p.get("ps") or "") if p else ""
        if not p:
            s["warnings"].append("not in aaPanel's site list (added by hand); migrated from its vhost file")
        # the folder holding the site: aaPanel's path, or the root
        base_dir = s["panel_path"] or s["root"]
        if s["root"] and base_dir and s["root"].startswith(base_dir.rstrip("/") + "/"):
            s["web_root"] = s["root"][len(base_dir.rstrip("/")) + 1:]
        else:
            base_dir = s["root"]
            s["web_root"] = ""
        s["base_dir"] = base_dir
        if s["kind"] != "proxy" and base_dir:
            s["files"] = {"size_mb": du_mb(base_dir), "markers": site_markers(s["root"] or base_dir) + [
                "parent:" + m for m in site_markers(base_dir) if s["web_root"]]}
        else:
            s["files"] = {"size_mb": None, "markers": []}
        if s["cert"]:
            c = cert_by_name.get(s["cert"])
            if not c:
                s["warnings"].append("its certificate %s is not in %s" % (s["cert"], CERT_DIR))
            else:
                missing = [d for d in s["domains"] if not covers(c["domains"], d)]
                if missing:
                    s["warnings"].append("certificate %s does not cover %s: re-issue it" % (s["cert"], ", ".join(missing)))
                if c["expired"]:
                    s["warnings"].append("certificate %s expired" % s["cert"])
        if s["unsupported"]:
            s["warnings"].append("directives Cockpit will not carry over: %s" % ", ".join(s["unsupported"]))
        if any(d.startswith("*.") for d in s["domains"]):
            s["warnings"].append("wildcard domain: its certificate needs the Cloudflare DNS challenge")
        sites.append(s)

    vhost_names = {s["name"] for s in sites}
    orphans = [n for n in panel_sites if n not in vhost_names]

    inventory = {
        "version": 1,
        "generated_at": now,
        "source": {
            "hostname": socket.gethostname(),
            "aapanel_version": aapanel_version(),
            "os": os_release(),
            "panel_root": PANEL,
        },
        "sites": sites,
        "panel_sites_without_vhost": orphans,
        "certs": cert_list,
        "databases": databases(db, root_pw, secrets),
        "ftp": ftp(db, secrets),
        "cron": cron(db),
        "stacks": compose_projects(),
        "mail": mail(),
        "dns": pdns(),
        "listening": listening(),
    }
    json.dump({"inventory": inventory, "secrets": secrets}, sys.stdout, indent=1, sort_keys=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
