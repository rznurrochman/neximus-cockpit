#!/usr/bin/env python3
"""cPanel account archives -> Cockpit migration inventory (runs on the NEW server; reads local files only).

usage:
  inventory_cpanel.py inventory [options] ACCOUNT_DIR...
      ACCOUNT_DIR: an extracted cpmove/backup archive (the folder holding cp/, userdata/, mysql/, homedir/...).
      In live mode homedir/ is a skeleton pulled from the old server (.htaccess, marker files, etc/<domain>/passwd).
      options: --mode live|archive   --owner NAME   --hostname H   --panel-version V   --os-id ID   --os-name NAME
               --source-ip IP (repeatable)   --php-default ea-php81   --dns-dir DIR (zone files are copied there)
               --suspended USER (repeatable)
      prints {"inventory": ..., "secrets": ...} on stdout, notes on stderr
  inventory_cpanel.py check-archive FILE
      validates every member of an (untrusted) tar archive before it is extracted: no absolute names, no "..", no
      devices, no member below a symlink of the archive, hard links only to members; prints JSON
      {"top": top-level folder or "", "user": guessed cPanel user or "", "members": N}; exit 2 when refused
  inventory_cpanel.py convert-dump [--no-sandbox] --db NAME [--definer USER] [--create FILE]
                                   [--foreign-file FILE] [--allow DB]... DUMP.sql
      streams a dump (cPanel mysql/<db>.sql, or a Plesk/1Panel mysqldump: every migration tool uses this) to stdout
      ready for `mariadb` (sandbox line, a "checked" marker, CREATE DATABASE/USE, DROP TABLE before each CREATE
      TABLE, DEFINER rewritten to the database's user); exit 3 and nothing useful on stdout when the dump holds
      statements that reach outside the database (users, grants, other databases, files, plugins, client commands,
      CALL). --foreign-file: databases of this server (one per line, SHOW DATABASES); a db.table qualifier naming one
      of them (other than --db and the --allow ones, the other databases of this migration) is refused, as are the
      mysql, sys and performance_schema schemas
  inventory_cpanel.py drop-unsafe-links DIR
      removes symbolic links below DIR (an extracted archive) whose target is absolute or has a ".." part; prints
      the removed ones on stderr
"""
import glob
import json
import os
import re
import subprocess
import sys
import tarfile
import time

try:
    import yaml  # python3-yaml on the new server; optional
except Exception:  # pragma: no cover
    yaml = None

WARN_PREFIX = "inventory: "



def php_eol_warning(ver, family=None):
    """The end-of-life warning of an old PHP version for this server's family (COCKPIT_FAMILY, passed by
    migrate-cpanel.sh): Debian keeps the text of before the RHEL/Arch port."""
    family = os.environ.get("COCKPIT_FAMILY", "") if family is None else family
    if family == "debian":
        return "PHP %s is end-of-life: it installs from the sury/ondrej packages, plan an upgrade" % ver
    if family == "rhel":
        return "PHP %s is end-of-life: it installs from the Remi packages, plan an upgrade" % ver
    if family == "arch":
        return "PHP %s is end-of-life: Arch has only php (current) and php-legacy, choose one and plan an upgrade" % ver
    return "PHP %s is end-of-life: plan an upgrade" % ver

def log(msg):
    sys.stderr.write(WARN_PREFIX + msg + "\n")


def slugify(s):
    """Same as the API's util::slugify: "example.com" -> "example-com" (50 chars max)."""
    out = ""
    for c in s.lower():
        if c.isascii() and c.isalnum():
            out += c
        elif out and not out.endswith("-"):
            out += "-"
    return out.strip("-")[:50].strip("-")


def read(path, limit=8 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except (OSError, IOError):
        return None


DOMAIN_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")


def valid_domain(d):
    return bool(d) and len(d) <= 253 and bool(DOMAIN_RE.match(d))


# ---------------------------------------------------------------- YAML (python3-yaml, or the flat subset cPanel writes)

def _unq(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v


def mini_yaml(text):
    """The YAML subset of userdata files: top-level keys with scalars, `- item` lists, one level of maps."""
    out, key = {}, None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s == "---":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and not s.startswith("- "):
            k, _, v = s.partition(":")
            key, v = _unq(k), v.strip()
            out[key] = [] if v == "[]" else {} if v == "{}" else (None if v in ("", "~") else _unq(v))
        elif key is not None:
            if s.startswith("- ") or s == "-":
                item = s[1:].strip()
                if not isinstance(out[key], list):
                    out[key] = []
                if ":" in item and item[:1] not in "'\"":
                    k2, _, v2 = item.partition(":")
                    out[key].append({_unq(k2): _unq(v2)})
                else:
                    out[key].append(_unq(item))
            elif ":" in s:
                k2, _, v2 = s.partition(":")
                cur = out[key]
                if isinstance(cur, list) and cur and isinstance(cur[-1], dict):
                    cur[-1][_unq(k2)] = _unq(v2)
                else:
                    if not isinstance(cur, dict):
                        out[key] = cur = {}
                    cur[_unq(k2)] = _unq(v2)
    return out


def load_yaml(path):
    t = read(path)
    if t is None:
        return None
    if yaml is not None:
        try:
            d = yaml.safe_load(t)
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    try:
        return mini_yaml(t)
    except Exception:
        return None


def load_json(path):
    t = read(path)
    if t is None:
        return None
    try:
        return json.loads(t)
    except ValueError:
        return None


# ---------------------------------------------------------------- archives (untrusted input)

class Refused(Exception):
    pass


def check_archive(path):
    """Validate every member of a tar archive; return (top folder, user guess, member count)."""
    tops, n, links, dirs_seen = set(), 0, set(), set()
    user = ""
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError) as e:
        raise Refused("not a tar archive: %s" % e)
    with tf:
        for m in tf:
            n += 1
            name = m.name
            while name.startswith("./"):
                name = name[2:]
            if name in ("", "."):
                continue
            if name.startswith("/") or "\\" in name.split("/")[0] or re.match(r"^[A-Za-z]:", name):
                raise Refused("absolute member name: %r" % m.name)
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if ".." in parts:
                raise Refused("member name with ..: %r" % m.name)
            if "\0" in name:
                raise Refused("member name with NUL")
            if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
                raise Refused("special file (device/fifo): %r" % m.name)
            # nothing may be written through a symlink the archive itself created
            for i in range(1, len(parts)):
                if "/".join(parts[:i]) in links:
                    raise Refused("member %r lies below the symlink %r" % (m.name, "/".join(parts[:i])))
            if m.islnk():
                t = m.linkname
                while t.startswith("./"):
                    t = t[2:]
                if t.startswith("/") or ".." in t.split("/"):
                    raise Refused("hard link outside the archive: %r -> %r" % (m.name, m.linkname))
            if m.issym():
                links.add("/".join(parts))
            if m.isdir():
                dirs_seen.add("/".join(parts))
            tops.add(parts[0])
            if len(parts) >= 3 and parts[1] == "cp" and m.isfile():
                user = parts[2]
            elif len(parts) == 2 and parts[0] == "cp" and m.isfile():
                user = parts[1]
    if len(tops) == 1:
        top = next(iter(tops))
        if top in ("cp", "userdata", "homedir", "mysql"):  # an archive without a top folder
            top = ""
    else:
        top = ""
    if not user:
        mm = re.match(r"^(?:cpmove-)?([a-z][a-z0-9_]{0,31})$", top) or re.match(r"^backup-[0-9._-]+_([a-z][a-z0-9_]{0,31})$", top)
        user = mm.group(1) if mm else ""
    if user and not re.match(r"^[a-z][a-z0-9_.-]{0,31}$", user):
        raise Refused("strange cPanel user name %r" % user)
    return top, user, n


def unsafe_link_target(target):
    """A symlink target that may leave the archive's tree: absolute, or with a ".." part."""
    return target.startswith("/") or ".." in target.split("/")


def drop_unsafe_links(root):
    """Remove the symlinks below an extracted archive that point outside it (absolute or "..": `public_html -> /`
    would make the site copy read this server's /). Relative links inside the tree stay. -> removed paths."""
    removed = []
    for dirpath, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(dirpath, n)
            if os.path.islink(p) and unsafe_link_target(os.readlink(p)):
                os.unlink(p)
                removed.append(os.path.relpath(p, root))
    return removed


# ---------------------------------------------------------------- PHP

PHP_RE = re.compile(r"(?:ea-php|alt-php|ea_php|php)(\d)(\d)\b")


def php_from_name(v):
    """ea-php81 / alt-php74 / php80 -> "8.1"; inherit, '' -> None."""
    if not v:
        return None
    m = PHP_RE.search(str(v))
    return "%s.%s" % (m.group(1), m.group(2)) if m else None


HANDLER_RE = re.compile(r"application/x-httpd-(?:ea-php|alt-php)(\d)(\d)\b", re.I)


# ---------------------------------------------------------------- .htaccess

WP_LINES = {
    "rewriteengine on",
    "rewritebase {base}",
    r"rewriterule ^index\.php$ - [l]",
    "rewritecond %{request_filename} !-f",
    "rewritecond %{request_filename} !-d",
    "rewriterule . {base}index.php [l]",
}
WP_OPTIONAL = {"rewriterule .* - [e=http_authorization:%{http:authorization}]", "<ifmodule mod_rewrite.c>", "</ifmodule>"}

HANDLER_BLOCK = re.compile(r"#\s*php -- BEGIN cPanel-generated handler.*?#\s*php -- END cPanel-generated handler[^\n]*\n?", re.S | re.I)
WP_BLOCK = re.compile(r"#\s*BEGIN WordPress\s*\n(.*?)#\s*END WordPress[^\n]*\n?", re.S | re.I)


def directives(text):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def wp_base(block):
    """RewriteBase of a WordPress block when the block is exactly the standard one, else None."""
    lines = [" ".join(s.lower().split()) for s in directives(block)]
    base = None
    for s in lines:
        if s.startswith("rewritebase "):
            base = s.split(" ", 1)[1]
    if base is None or not re.match(r"^/(?:[a-z0-9._-]+/)*$", base):
        return None
    want = {w.replace("{base}", base) for w in WP_LINES}
    have = set(lines) - WP_OPTIONAL
    return base if have == want else None


FORCE_HTTPS = re.compile(r"RewriteCond\s+%\{HTTPS\}\s+(?:off|!on|!=on)\b.*?RewriteRule\s+\S+\s+https://%\{HTTP_HOST\}", re.S | re.I)
DENY_LINE = re.compile(r"^(?:deny\s+from\s+all|require\s+all\s+denied|order\s+(?:deny\s*,\s*allow|allow\s*,\s*deny))$", re.I)


def analyse_htaccess(text, rel_dir):
    """-> dict(handler=php version|None, wp_base=str|None, force_https, deny_all, rewrites, deny, php_values, auth, other)"""
    r = {"handler": None, "wp_base": None, "force_https": False, "deny_all": False, "rewrites": False, "deny": False,
         "php_values": [], "auth": False, "other": []}
    m = HANDLER_BLOCK.search(text)
    if m:
        h = HANDLER_RE.search(m.group(0))
        r["handler"] = "%s.%s" % (h.group(1), h.group(2)) if h else None
        text = text[:m.start()] + text[m.end():]
    else:
        h = HANDLER_RE.search(text)
        if h:
            r["handler"] = "%s.%s" % (h.group(1), h.group(2))
    m = WP_BLOCK.search(text)
    if m:
        b = wp_base(m.group(1))
        if b is not None:
            r["wp_base"] = b
            text = text[:m.start()] + text[m.end():]
    if FORCE_HTTPS.search(text):
        r["force_https"] = True
    rest = directives(text)
    if rest and all(DENY_LINE.match(" ".join(s.split())) or s.lower().startswith(("<ifmodule", "</ifmodule", "<limit", "</limit")) for s in rest) \
            and any(DENY_LINE.match(" ".join(s.split())) and not s.lower().startswith("order") for s in rest):
        r["deny_all"] = True
    for s in rest:
        low = s.lower()
        word = low.split()[0]
        if word in ("rewriteengine", "rewritebase", "rewritecond", "rewriterule", "redirect", "redirectmatch", "redirectpermanent", "rewriteoptions"):
            r["rewrites"] = True
        elif word in ("deny", "require", "order", "allow", "satisfy") or word.startswith(("<files", "</files", "<filesmatch", "</filesmatch", "<limit", "</limit", "<requireall", "</requireall", "<requireany", "</requireany")):
            if word in ("deny", "require") and "granted" not in low:
                r["deny"] = True
        elif word in ("php_value", "php_flag", "php_admin_value", "php_admin_flag"):
            r["php_values"].append(" ".join(s.split()[1:3]))
        elif word in ("authtype", "authuserfile", "authname", "authgroupfile"):
            r["auth"] = True
        elif word.startswith(("<ifmodule", "</ifmodule")):
            continue
        else:
            if word not in r["other"]:
                r["other"].append(word)
    return r


# ---------------------------------------------------------------- DNS zone files (light parser: names, MX)

ZONE_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "SRV", "CAA", "PTR", "SPF", "DS", "DNSKEY", "TLSA", "NAPTR", "HINFO", "ALIAS"}


def parse_zone(text, zone):
    origin = zone.rstrip(".") + "."
    out, last = [], origin
    lines, cur, depth = [], "", 0
    for raw in text.splitlines():
        s, q = "", False
        for c in raw:
            if c == '"':
                q = not q
            if c == ";" and not q:
                break
            s += c
        depth += s.count("(") - s.count(")")
        cur = (cur + " " + s) if cur else s
        if depth <= 0:
            lines.append(cur.replace("(", " ").replace(")", " "))
            cur, depth = "", 0
    for ln in lines:
        if not ln.strip():
            continue
        toks = ln.split()
        if toks[0].upper() == "$ORIGIN" and len(toks) > 1:
            origin = toks[1] if toks[1].endswith(".") else toks[1] + "." + origin
            continue
        if toks[0].startswith("$"):
            continue
        if ln[0] in " \t":
            name = last
        else:
            name, toks = toks[0], toks[1:]
            name = origin if name == "@" else name if name.endswith(".") else name + "." + origin
            last = name
        i = 0
        while i < len(toks) and toks[i].upper() not in ZONE_TYPES:
            i += 1
        if i >= len(toks):
            continue
        out.append((name.rstrip(".").lower(), toks[i].upper(), toks[i + 1:]))
    return out


# ---------------------------------------------------------------- certificates

PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s.*?-----END \1-----", re.S)
KEY_TYPES = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")


def pem_blocks(text):
    return [(m.group(1), m.group(0).strip() + "\n") for m in PEM_RE.finditer(text or "")]


def openssl(args, data):
    try:
        p = subprocess.run(["openssl"] + args, input=data.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def cert_pubkey(pem):
    return openssl(["x509", "-noout", "-pubkey"], pem)


def key_pubkey(pem):
    return openssl(["pkey", "-pubout"], pem)


MONTHS = {m: i + 1 for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def parse_date(s):
    m = re.match(r"(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\d{4})", " ".join(s.split()))
    if not m or m.group(1) not in MONTHS:
        return None
    import calendar
    return calendar.timegm((int(m.group(6)), MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))))


def cert_info(pem):
    info = {"not_after": None, "domains": [], "issuer": None}
    t = openssl(["x509", "-noout", "-enddate", "-subject", "-issuer"], pem) or ""
    for line in t.splitlines():
        if line.startswith("notAfter="):
            info["not_after"] = parse_date(line[9:])
        elif line.startswith("subject=") and not info["domains"]:
            m = re.search(r"CN\s*=\s*([^,/\s]+)", line)
            if m:
                info["cn"] = m.group(1).lower()
        elif line.startswith("issuer="):
            m = re.search(r"O\s*=\s*([^,/]+)", line)
            info["issuer"] = m.group(1).strip() if m else line[7:].strip()
    txt = openssl(["x509", "-noout", "-text"], pem) or ""
    m = re.search(r"Subject Alternative Name:[^\n]*\n\s*([^\n]+)", txt)
    if m:
        info["domains"] = [d.strip()[4:].lower() for d in m.group(1).split(",") if d.strip().startswith("DNS:")]
    if not info["domains"] and info.get("cn"):
        info["domains"] = [info["cn"]]
    return info


def split_pem_bundle(text):
    """Combined PEM (cPanel apache_tls): -> (key PEM, [cert PEMs leaf first]) or (None, certs) / problems."""
    blocks = pem_blocks(text)
    keys = [b for t, b in blocks if t in KEY_TYPES]
    certs = [b for t, b in blocks if t == "CERTIFICATE"]
    if any(t == "ENCRYPTED PRIVATE KEY" for t, _ in blocks):
        return None, certs, "encrypted private key"
    if not keys:
        return None, certs, "no private key"
    if not certs:
        return keys[0], [], "no certificate"
    key = keys[0]
    kp = key_pubkey(key)
    leaf = None
    if kp:
        for c in certs:
            if cert_pubkey(c) == kp:
                leaf = c
                break
        if leaf is None:
            return key, certs, "the private key matches none of the certificates"
    else:
        leaf = certs[0]
    chain = [leaf] + [c for c in certs if c != leaf]
    return key, chain, None


def covers(cert_domains, d):
    for c in cert_domains:
        if c == d or (c.startswith("*.") and d.count(".") == c.count(".") and d.endswith(c[1:])):
            return True
    return False


# ---------------------------------------------------------------- MySQL grants (mysql.sql) -> users.sql

Q = r"(?:'((?:[^'\\]|\\.)*)'|`((?:[^`]|``)*)`|\"((?:[^\"\\]|\\.)*)\")"
USER_AT = Q + r"\s*@\s*" + Q
GRANT_RE = re.compile(r"^GRANT\s+(.+?)\s+ON\s+(\*\.\*|`(?:[^`]|``)+`\.(?:\*|`(?:[^`]|``)+`)|\S+)\s+TO\s+" + USER_AT +
                      r"(?:\s+IDENTIFIED\s+BY\s+PASSWORD\s+'([^']*)')?(?:\s+IDENTIFIED\s+(?:WITH|VIA)\s+'?([\w]+)'?\s+(?:AS|USING|BY)\s+'([^']*)')?"
                      r"(\s+WITH\s+GRANT\s+OPTION)?\s*;?\s*$", re.I)
USER_RE = re.compile(r"^(?:CREATE|ALTER)\s+USER\s+(?:IF\s+NOT\s+EXISTS\s+)?" + USER_AT +
                     r"\s+IDENTIFIED\s+(?:BY\s+PASSWORD\s+'([^']*)'|(?:WITH|VIA)\s+'?(\w+)'?\s+(?:AS|USING|BY)\s+'([^']*)')", re.I)
SAFE_PRIVS = {"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "REFERENCES", "INDEX", "ALTER", "CREATE TEMPORARY TABLES",
              "LOCK TABLES", "EXECUTE", "CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "EVENT", "TRIGGER",
              "ALL", "ALL PRIVILEGES", "DELETE HISTORY", "USAGE"}
NATIVE_HASH = re.compile(r"^\*[0-9A-Fa-f]{40}$")
SQL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
SQL_HOST = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
MAIL_LOCAL = re.compile(r"^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*$")


def _qv(groups):
    for g in groups:
        if g is not None:
            return g.replace("\\'", "'").replace("``", "`").replace('\\"', '"')
    return None


def unescape_db(pat):
    """`andi\\_wp` -> "andi_wp" (cPanel escapes _ and % in grants)."""
    return re.sub(r"\\(.)", r"\1", pat)


def like_match(pat, name):
    """MySQL LIKE with \\ escapes."""
    rx, i = "", 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            rx += re.escape(pat[i + 1])
            i += 2
            continue
        rx += ".*" if c == "%" else "." if c == "_" else re.escape(c)
        i += 1
    return re.match("^" + rx + "$", name) is not None


def parse_grants(text, main_user, dbs):
    """mysql.sql -> (users {(u,h): {"hash","plugin","grants":[(privs, db, table)]}}, warnings)."""
    users, warns = {}, []
    dbset = set(dbs)
    for raw in (text or "").splitlines():
        s = raw.strip()
        if not s or s.startswith(("--", "#", "/*")):
            continue
        m = USER_RE.match(s)
        if m:
            g = m.groups()
            u, h = _qv(g[0:3]), _qv(g[3:6])
            e = users.setdefault((u, h), {"hash": None, "plugin": None, "grants": []})
            if g[6] is not None:
                e["hash"], e["plugin"] = g[6], "mysql_native_password"
            else:
                e["plugin"], e["hash"] = (g[7] or "").lower(), g[8]
            continue
        m = GRANT_RE.match(s)
        if not m:
            if s.upper().startswith(("GRANT", "CREATE USER", "ALTER USER")):
                warns.append("mysql.sql: line not understood, skipped: %s" % s[:100])
            continue
        g = m.groups()
        privs, target = " ".join(g[0].upper().split()), g[1]
        u, h = _qv(g[2:5]), _qv(g[5:8])
        e = users.setdefault((u, h), {"hash": None, "plugin": None, "grants": []})
        if g[8] is not None:
            e["hash"], e["plugin"] = g[8], "mysql_native_password"
        elif g[9] is not None:
            e["plugin"], e["hash"] = g[9].lower(), g[10]
        if g[11]:
            warns.append("database user %s@%s: WITH GRANT OPTION dropped" % (u, h))
        if target == "*.*":
            if privs != "USAGE":
                warns.append("database user %s@%s: server-wide privileges (%s) not carried" % (u, h, privs))
            continue
        tm = re.match(r"^`((?:[^`]|``)+)`\.(\*|`((?:[^`]|``)+)`)$", target)
        if not tm:
            warns.append("database user %s@%s: grant on %s not understood, skipped" % (u, h, target))
            continue
        dbpat = tm.group(1).replace("``", "`")
        table = tm.group(3).replace("``", "`") if tm.group(3) else None
        bad = [p for p in (x.strip() for x in privs.split(",")) if p not in SAFE_PRIVS]
        if bad:
            warns.append("database user %s@%s: privileges %s on %s not carried" % (u, h, ", ".join(bad), dbpat))
        good = [p for p in (x.strip() for x in privs.split(",")) if p in SAFE_PRIVS and p != "USAGE"]
        if not good:
            continue
        name = unescape_db(dbpat)
        if "%" in dbpat.replace("\\%", "") or re.search(r"(?<!\\)_", dbpat):
            targets = [d for d in dbs if like_match(dbpat, d)]
        else:
            targets = [name] if name in dbset else []
            if not targets:
                warns.append("database user %s@%s: grant on %s (not a database of this account) skipped" % (u, h, name))
        for d in targets:
            e["grants"].append((", ".join(good), d, table))
    return users, warns


def users_sql(users, main_user):
    """-> (sql text, {user: [dbs]}, warnings). Only native hashes; local hosts; the main cPanel user is skipped."""
    lines, owner_of, warns = [], {}, []
    by_user = {}
    for (u, h), e in users.items():
        by_user.setdefault(u, {})[h] = e
    for u in sorted(by_user):
        hosts = by_user[u]
        if u == main_user or u.startswith("cpses_") or u in ("root", "mysql.sys", "mysql.session", "debian-sys-maint") or u == "":
            continue
        if not SQL_NAME.match(u):
            warns.append("database user %r: name not supported, skipped" % u)
            continue
        local = {h: e for h, e in hosts.items() if h in LOCAL_HOSTS}
        remote = sorted(h for h in hosts if h not in LOCAL_HOSTS)
        pct_local = False
        if not local and "%" in hosts:
            local, pct_local = {"localhost": hosts["%"]}, True
            warns.append("database user %s: only %s@'%%' existed; recreated as %s@localhost" % (u, u, u))
        dropped = [h for h in remote if not (pct_local and h == "%")]
        if dropped:
            warns.append("database user %s: remote access from %s not carried (add it in Cockpit if needed)" % (u, ", ".join(dropped)))
        # the hash: from any host entry (cPanel keeps them identical)
        hashes = [e for e in hosts.values() if e["hash"]]
        e0 = hashes[0] if hashes else None
        if e0 is None:
            warns.append("database user %s: no password hash in mysql.sql, skipped (create it in Cockpit)" % u)
            continue
        if (e0["plugin"] or "mysql_native_password") != "mysql_native_password" or not NATIVE_HASH.match(e0["hash"]):
            what = "caching_sha2_password" if "caching_sha2" in (e0["plugin"] or "") or e0["hash"].startswith("$A$") else (e0["plugin"] or "unknown hash")
            warns.append("database user %s: password stored as %s, which MariaDB cannot use: skipped, set a new password in Cockpit" % (u, what))
            continue
        hsh = e0["hash"].upper()
        for h in sorted(local):
            if not SQL_HOST.match(h):
                continue
            lines.append("CREATE USER '%s'@'%s' IDENTIFIED BY PASSWORD '%s';" % (u, h, hsh))
            lines.append("ALTER USER '%s'@'%s' IDENTIFIED BY PASSWORD '%s';" % (u, h, hsh))
            grants = []
            for g in local[h]["grants"]:
                if g not in grants:
                    grants.append(g)
            for privs, db, table in grants:
                obj = "`%s`.%s" % (db.replace("_", "\\_") if table is None else db, "*" if table is None else "`%s`" % table.replace("`", "``"))
                lines.append("GRANT %s ON %s TO '%s'@'%s';" % (privs, obj, u, h))
                owner_of.setdefault(db, [])
                if u not in owner_of[db]:
                    owner_of[db].append(u)
    return "\n".join(lines) + ("\n" if lines else ""), owner_of, warns


# ---------------------------------------------------------------- dumps (untrusted SQL)

SANDBOX = b"/*M!999999\\- enable the sandbox mode */\n"
# statement starts that reach outside the database, change the server, or are mysql client commands
STMT_BAD = re.compile(rb"^(?:/\*!\d*\s*)?(GRANT|REVOKE|CREATE\s+USER|ALTER\s+USER|DROP\s+USER|RENAME\s+USER|SET\s+PASSWORD|SET\s+GLOBAL|"
                      rb"SET\s+@@GLOBAL|SET\s+ROLE|SET\s+DEFAULT\s+ROLE|CREATE\s+ROLE|DROP\s+ROLE|CREATE\s+SERVER|ALTER\s+SERVER|"
                      rb"INSTALL|UNINSTALL|SHUTDOWN|KILL|LOAD|FLUSH|RESET|PURGE|CHANGE\s+MASTER|START\s+SLAVE|STOP\s+SLAVE|"
                      rb"PREPARE|EXECUTE|DEALLOCATE|HANDLER|BINLOG|CALL|"
                      rb"CREATE\s+(?:OR\s+REPLACE\s+)?(?:AGGREGATE\s+)?FUNCTION\s+(?:IF\s+NOT\s+EXISTS\s+)?\S+\s+RETURNS\s+\S+\s+SONAME|"
                      rb"SYSTEM|SOURCE|CONNECT|TEE|NOTEE|PAGER|NOPAGER|EDIT|CHARSET|PROMPT|REHASH|EGO|QUIT|EXIT)\b", re.I)
STMT_DB = re.compile(rb"^(?:/\*!\d*\s*)?(USE|CREATE\s+DATABASE|CREATE\s+SCHEMA|DROP\s+DATABASE|DROP\s+SCHEMA|ALTER\s+DATABASE|ALTER\s+SCHEMA)\s+"
                     rb"(?:/\*!\d+\s*)?(?:IF\s+(?:NOT\s+)?EXISTS\s*)?(?:\*/\s*)?`?([^`;\s*/]+)`?", re.I)
ANY_BAD = re.compile(rb"\bINTO\s+(?:OUT|DUMP)FILE\b|\bLOAD_FILE\s*\(|\bLOAD\s+DATA\b|`mysql`\s*\.|`performance_schema`|`information_schema`\s*\.\s*`?(?:user|plugins)|"
                     rb"\bmysql\s*\.\s*`?(?:user|db|global_priv|proc|tables_priv|columns_priv|procs_priv|roles_mapping|plugin|servers|func)\b|"
                     rb"\bsys_exec\b|\bsys_eval\b|\b(?:DATA|INDEX)\s+DIRECTORY\b|\bENGINE\s*=?\s*`?(?:FEDERATED|CONNECT|SPIDER)\b|"
                     rb"\bCONNECTION\s*=", re.I)
DEFINER = re.compile(rb"DEFINER\s*=\s*(?:`(?:[^`]|``)*`|'(?:[^'\\]|\\.)*'|[A-Za-z0-9_.%-]+)\s*@\s*(?:`(?:[^`]|``)*`|'(?:[^'\\]|\\.)*'|[A-Za-z0-9_.%-]+)|DEFINER\s*=\s*CURRENT_USER(?:\(\))?", re.I)
CREATE_TABLE = re.compile(rb"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(`(?:[^`]|``)+`)", re.I)
CREATE_VIEW = re.compile(rb"^(\s*(?:/\*!\d+\s*)?)CREATE\s+(?!OR\s+REPLACE\b)(?=ALGORITHM\s*=|VIEW\s|DEFINER\s*=.*\bVIEW\b|SQL\s+SECURITY\s+\w+\s+VIEW\b)", re.I)
GTID = re.compile(rb"^\s*SET\s+@@GLOBAL\.GTID_PURGED\s*=[^;]*;\s*$", re.I)
SQ_END = re.compile(rb"(?:[^'\\]|\\.)*'", re.S)
DQ_END = re.compile(rb'(?:[^"\\]|\\.)*"', re.S)
BQ_END = re.compile(rb"[^`]*`")
CM_END = re.compile(rb".*?\*/", re.S)
NEXT = re.compile(rb"['\"`#]|--(?=\s)|/\*(?!!)")
DELIM = re.compile(rb"^\s*delimiter\s+(\S+)", re.I)
# db.table (or db.routine) qualifiers outside strings: refused when db is another database of this server
QUALIFIED = re.compile(rb"(`(?:[^`]|``)+`|(?<![A-Za-z0-9_$.`@])[A-Za-z0-9_$]+)\s*\.\s*(`(?:[^`]|``)+`|[A-Za-z_$][A-Za-z0-9_$]*)")
SYSTEM_SCHEMAS = {"mysql", "sys", "performance_schema"}
# information_schema: only the variable/status views (Percona's mysqldump reads them); not PROCESSLIST (other
# sessions' queries) or the tables of other databases
INFO_SCHEMA_OK = {"session_variables", "global_variables", "session_status", "global_status"}
CHECKED = b"-- neximus: checked dump\n"
DUMP_CHARSET = re.compile(rb"CREATE\s+(?:DATABASE|SCHEMA)\b.*?\bDEFAULT\s+CHARACTER\s+SET\s+(\w+)(?:\s+COLLATE\s+(\w+))?", re.I)


def _ident(b):
    b = b.strip()
    if b.startswith(b"`"):
        b = b[1:-1].replace(b"``", b"`")
    return b.decode("utf-8", "replace").lower()


class SqlScan(object):
    """What the mysql client sees, line by line: string contents blanked, comments dropped, statements split at the
    current DELIMITER. State (open quote, block comment, delimiter, statement start) carries across lines."""

    def __init__(self, db, foreign=()):
        self.db, self.q, self.comment, self.delim, self.start = db, None, False, b";", True
        self.last_text = b""
        self.foreign = {f.lower() for f in foreign} - {db.lower()}

    def qualifiers(self, text):
        """db.table names that leave the database (another database of this server, or a system schema)."""
        out = []
        for m in QUALIFIED.finditer(text):
            q, name = _ident(m.group(1)), _ident(m.group(2))
            if q == self.db.lower():
                continue
            if q in SYSTEM_SCHEMAS or q in self.foreign or (q == "information_schema" and name not in INFO_SCHEMA_OK):
                out.append("touches another database: %s" % m.group(0).decode("utf-8", "replace")[:80])
        return out

    def toplevel(self, line):
        out, i, n = [], 0, len(line)
        while i < n:
            if self.comment:
                m = CM_END.match(line, i)
                if not m:
                    break
                self.comment, i = False, m.end()
                out.append(b" ")
                continue
            if self.q is not None:
                m = {b"'": SQ_END, b'"': DQ_END, b"`": BQ_END}[self.q].match(line, i)
                if not m:
                    if self.q == b"`":
                        out.append(line[i:])
                    break
                out.append(line[i:m.end()] if self.q == b"`" else self.q)
                self.q, i = None, m.end()
                continue
            m = NEXT.search(line, i)
            if not m:
                out.append(line[i:])
                break
            out.append(line[i:m.start()])
            tok = m.group(0)
            if tok in (b"'", b'"', b"`"):
                out.append(tok)
                self.q, i = tok, m.end()
            elif tok == b"/*":
                self.comment, i = True, m.end()
            else:
                break  # -- or # comment: the rest of the line
        return b"".join(out)

    def statement(self, s):
        if STMT_BAD.match(s):
            return s.strip()[:80].decode("utf-8", "replace")
        m = STMT_DB.match(s)
        if m and m.group(2).decode("utf-8", "replace") != self.db:
            return "touches another database: " + s.strip()[:80].decode("utf-8", "replace")
        return None

    def check(self, line):
        """problems of one line (empty list = fine)."""
        was_start = self.start and self.q is None and not self.comment
        text = self.last_text = self.toplevel(line)
        problems = []
        if was_start:
            dm = DELIM.match(text)
            if dm:
                self.delim = dm.group(1)
                return problems
        if b"\\" in text:
            problems.append("mysql client command (backslash outside a string)")
        if ANY_BAD.search(text):
            problems.append("file or system-table access: " + text.strip()[:80].decode("utf-8", "replace"))
        problems += self.qualifiers(text)
        pos = 0
        while True:
            j = text.find(self.delim, pos)
            seg = text[pos:] if j < 0 else text[pos:j]
            if self.start:
                s = re.sub(rb"^(?:\s|\*/)+", b"", seg)
                if s:
                    why = self.statement(s)
                    if why:
                        problems.append(why)
                    self.start = False
            if j < 0:
                break
            pos, self.start = j + len(self.delim), True
        return problems


def convert_dump(path, db, definer, create_file, out, warn=log, sandbox=True, foreign=()):
    """-> list of problems (empty = written to out). Reads the dump twice: check first, then write. `foreign`: the
    other databases of this server (a qualifier naming one of them is refused)."""
    if not re.match(r"^[A-Za-z0-9_$-]{1,64}$", db):
        return ["database name %r not supported" % db]
    if definer is not None and not SQL_NAME.match(definer):
        definer = None
    problems, has_definer, dump_charset = [], False, None
    scan = SqlScan(db, foreign)
    with open(path, "rb") as f:
        for no, line in enumerate(f, 1):
            at_start = scan.start and scan.q is None and not scan.comment
            if at_start and (GTID.match(line) or line.rstrip(b"\r\n") == SANDBOX.rstrip(b"\n")):
                continue
            if at_start and dump_charset is None and STMT_DB.match(line.lstrip()):
                cm = DUMP_CHARSET.search(line)
                if cm:
                    dump_charset = cm
            for why in scan.check(line):
                problems.append("line %d: %s" % (no, why))
            if not has_definer and b"DEFINER" in line.upper() and DEFINER.search(line):
                has_definer = True
            if len(problems) >= 5:
                break
    if scan.q is not None and not problems:
        problems.append("the dump ends inside a quoted string")
    if problems:
        return problems
    charset = b"CHARACTER SET utf8mb4"
    if dump_charset is not None and not create_file:
        charset = b"CHARACTER SET " + dump_charset.group(1) + (b" COLLATE " + dump_charset.group(2) if dump_charset.group(2) else b"")
    if create_file:
        t = read(create_file, 64 * 1024) or ""
        m = re.search(r"DEFAULT\s+CHARACTER\s+SET\s+(\w+)(?:\s+COLLATE\s+(\w+))?", t, re.I)
        if m:
            charset = ("CHARACTER SET %s%s" % (m.group(1), " COLLATE %s" % m.group(2) if m.group(2) else "")).encode()
    if has_definer and not definer:
        warn("%s: views/triggers/routines get the definer cockpit_nodefiner@localhost (no database user known): "
             "set their definer by hand" % db)
    who = b"DEFINER=`" + (definer or "cockpit_nodefiner").encode() + b"`@`localhost`"
    qdb = db.encode()
    if sandbox:
        out.write(SANDBOX)
    out.write(CHECKED)
    out.write(b"CREATE DATABASE IF NOT EXISTS `" + qdb + b"` " + charset + b";\nUSE `" + qdb + b"`;\n")
    scan = SqlScan(db, foreign)
    with open(path, "rb") as f:
        for line in f:
            at_start = scan.start and scan.q is None and not scan.comment
            if at_start and GTID.match(line):
                out.write(b"-- (GTID_PURGED line of the MySQL dump left out)\n")
                continue
            if at_start and line.rstrip(b"\r\n") == SANDBOX.rstrip(b"\n"):
                continue  # the dump's own sandbox line: ours is first (or the client is too old for it)
            scan.check(line)
            if at_start:
                m = CREATE_TABLE.match(line)
                if m:
                    out.write(b"DROP TABLE IF EXISTS " + m.group(1) + b";\n")
                line = CREATE_VIEW.sub(rb"\1CREATE OR REPLACE ", line)  # a second restore (final-sync) finds the view
            if DEFINER.search(scan.last_text):
                line = DEFINER.sub(who, line)
            out.write(line)
    out.flush()
    return []


# ---------------------------------------------------------------- one account

MARKERS = ("wp-config.php", "artisan", "index.php", "index.html", "composer.json", ".user.ini", ".htaccess",
           "config/config.inc.php", "configuration.php", "core/lib/Drupal.php", "system/core/CodeIgniter.php")
TYPE_ORDER = {"main": 0, "addon": 1, "sub": 2, "parked": 3}


def site_markers(path):
    out = []
    if path and os.path.isdir(path):
        for m in MARKERS:
            if os.path.exists(os.path.join(path, m)):
                out.append(m)
    return out


def has_php_files(path):
    try:
        return any(n.endswith(".php") for n in os.listdir(path))
    except OSError:
        return False


def walk_size_mb(path):
    total = 0
    for root, dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return int(round(total / 1048576.0))


class Account(object):
    def __init__(self, path, mode, suspended):
        self.path = os.path.abspath(path).rstrip("/")
        self.mode = mode
        self.warnings = []
        self.user = self.find_user()
        self.cp = self.read_cp()
        self.home = self.find_home()
        self.homedir = os.path.join(self.path, "homedir")
        self.suspended = self.user in suspended or self.cp.get("SUSPENDED") == "1"

    def p(self, *parts):
        return os.path.join(self.path, *parts)

    def find_user(self):
        cps = [os.path.basename(x) for x in glob.glob(self.p("cp", "*")) if os.path.isfile(x)]
        if len(cps) == 1:
            return cps[0]
        um = load_yaml(self.p("userdata", "main")) or {}
        for k in ("user",):
            if um.get(k):
                return um[k]
        cache = load_json(self.p("userdata", "cache.json")) or {}
        for v in cache.values() if isinstance(cache, dict) else []:
            if isinstance(v, list) and v:
                return v[0]
        b = os.path.basename(self.path)
        m = re.match(r"^(?:cpmove-)?([a-z][a-z0-9_]*)$", b) or re.match(r"^backup-[0-9._-]+_([a-z][a-z0-9_]*)$", b)
        if m:
            return m.group(1)
        raise SystemExit("cannot tell the cPanel user of %s" % self.path)

    def read_cp(self):
        out = {}
        for line in (read(self.p("cp", self.user)) or "").splitlines():
            k, sep, v = line.partition("=")
            if sep:
                out[k.strip()] = v.strip()
        return out

    def find_home(self):
        t = (read(self.p("homedir_paths")) or "").strip().splitlines()
        for line in t:
            line = line.strip()
            if line.startswith("/") and line.rstrip("/").endswith("/" + self.user):
                return line.rstrip("/")
        um = load_yaml(self.p("userdata", "main")) or {}
        main = um.get("main_domain")
        if main:
            d = load_yaml(self.p("userdata", main)) or {}
            if d.get("homedir"):
                return str(d["homedir"]).rstrip("/")
        cache = load_json(self.p("userdata", "cache.json")) or {}
        for v in cache.values() if isinstance(cache, dict) else []:
            if isinstance(v, list) and len(v) > 4:
                m = re.match(r"^(/home\d*/%s)(?:/|$)" % re.escape(self.user), str(v[4]))
                if m:
                    return m.group(1)
        return "/home/" + self.user

    def local(self, old_path):
        """old server path -> path inside the extracted homedir (or None when outside the home). The paths come from
        the account's own files: "." / ".." parts (/home/u/../../etc passes a prefix test) are refused, and the local
        folder must be inside the extracted home without any symbolic link on the way (public_html -> /)."""
        if not isinstance(old_path, str) or any(p in (".", "..") for p in old_path.split("/")):
            return None
        if old_path == self.home:
            return self.homedir
        if old_path.startswith(self.home + "/"):
            rel = old_path[len(self.home) + 1:].strip("/")
            p = os.path.join(self.homedir, rel)
            cur = self.homedir
            for part in [x for x in rel.split("/") if x]:
                cur = os.path.join(cur, part)
                if os.path.islink(cur):
                    return None
            real_home = os.path.realpath(self.homedir)
            if os.path.exists(p) and not os.path.realpath(p).startswith(real_home + os.sep):
                return None
            return p
        return None

    # ---- domains
    def domains(self):
        doms, backing, main = {}, set(), None
        cache = load_json(self.p("userdata", "cache.json"))
        if isinstance(cache, dict):
            for d, v in cache.items():
                if not isinstance(v, list) or len(v) < 5:
                    continue
                typ = str(v[2])
                if typ not in TYPE_ORDER:
                    continue
                doms[d.lower()] = {"type": typ, "docroot": str(v[4]).rstrip("/") or None, "parent": str(v[3]).lower(),
                                   "php": v[9] if len(v) > 9 else None, "ip": str(v[5]).rsplit(":", 1)[0].strip("[]") if len(v) > 5 and v[5] else None}
                if typ == "main":
                    main = d.lower()
        um = load_yaml(self.p("userdata", "main"))
        if isinstance(um, dict):
            main = main or (str(um.get("main_domain") or "").lower() or None)
            if main and main not in doms:
                doms[main] = {"type": "main", "docroot": None, "parent": main, "php": None, "ip": None}
            for a, sub in (um.get("addon_domains") or {}).items():
                a, sub = str(a).lower(), str(sub).lower()
                backing.add(sub)
                doms.setdefault(a, {"type": "addon", "docroot": None, "parent": sub, "php": None, "ip": None})
                doms[a]["sub"] = sub
            for p in um.get("parked_domains") or []:
                doms.setdefault(str(p).lower(), {"type": "parked", "docroot": None, "parent": main, "php": None, "ip": None})
            for s in um.get("sub_domains") or []:
                doms.setdefault(str(s).lower(), {"type": "sub", "docroot": None, "parent": main, "php": None, "ip": None})
        # legacy flat files
        for line in (read(self.p("addons")) or "").splitlines():
            a, sep, sub = line.strip().partition("=")
            if sep and a:
                sub = sub.strip().replace("_", ".", 1).lower()
                backing.add(sub)
                doms.setdefault(a.strip().lower(), {"type": "addon", "docroot": None, "parent": sub, "php": None, "ip": None})
                doms[a.strip().lower()].setdefault("sub", sub)
        for line in (read(self.p("pds")) or "").splitlines():
            w = line.split()
            if w and not w[0].startswith("*"):
                doms.setdefault(w[0].lower(), {"type": "parked", "docroot": None, "parent": main, "php": None, "ip": None})
        sds2 = {}
        for line in (read(self.p("sds2")) or "").splitlines():
            k, sep, v = line.strip().partition("=")
            if sep:
                sds2[k] = v
        for line in (read(self.p("sds")) or "").splitlines():
            s = line.strip()
            if not s:
                continue
            dom = s.replace("_", ".", 1).lower()
            e = doms.setdefault(dom, {"type": "sub", "docroot": None, "parent": main, "php": None, "ip": None})
            if not e["docroot"] and s in sds2:
                e["docroot"] = self.home + "/" + sds2[s].strip("/")
        if not main:
            main = (self.cp.get("DNS") or "").lower() or None
            if main:
                doms.setdefault(main, {"type": "main", "docroot": None, "parent": main, "php": None, "ip": None})
        # addons whose cache.json parent is their backing subdomain
        for d, e in doms.items():
            if e["type"] == "addon":
                if e.get("sub"):
                    backing.add(e["sub"])
                elif e["parent"] and e["parent"] != main and e["parent"].endswith("." + (main or "")):
                    backing.add(e["parent"])
                    e["sub"] = e["parent"]
        # per-domain userdata files: docroot, PHP, IP, Force-HTTPS
        for d, e in doms.items():
            ud = load_yaml(self.p("userdata", e.get("sub") or d)) if e["type"] != "parked" else None
            if isinstance(ud, dict):
                if not e["docroot"] and ud.get("documentroot"):
                    e["docroot"] = str(ud["documentroot"]).rstrip("/")
                if not e["php"] and ud.get("phpversion"):
                    e["php"] = ud["phpversion"]
                if not e["ip"] and ud.get("ip"):
                    e["ip"] = str(ud["ip"])
                if str(ud.get("ssl_redirect") or "") in ("1", "True", "true"):
                    e["ssl_redirect"] = True
        for d, e in doms.items():
            if e["type"] == "addon" and not e["docroot"] and e.get("sub") in doms:
                e["docroot"] = doms[e["sub"]]["docroot"]
        if main and not doms.get(main, {}).get("docroot"):
            doms[main]["docroot"] = self.home + "/public_html"
        for d, e in doms.items():
            if e["type"] == "parked" and not e["docroot"] and main:
                e["docroot"] = doms[main]["docroot"]
        for b in backing:
            if b in doms and doms[b]["type"] == "sub":
                doms[b]["backing"] = True
        return main, doms

    # ---- .htaccess files under a folder (nested site folders left out)
    def htaccess_files(self, local_root, skip):
        out = []
        if not local_root or not os.path.isdir(local_root):
            return out
        for root, dirs, files in os.walk(local_root):
            dirs[:] = sorted(d for d in dirs if os.path.join(root, d) not in skip and not os.path.islink(os.path.join(root, d)))
            if ".htaccess" in files:
                out.append(os.path.join(root, ".htaccess"))
            if len(out) > 500:
                break
        return out


# ---------------------------------------------------------------- inventory

def build(acct_dirs, opts):
    now = int(time.time())
    accounts = [Account(p, opts["mode"], set(opts["suspended"])) for p in acct_dirs]
    seen_users = set()
    for a in accounts:
        if a.user in seen_users:
            raise SystemExit("cPanel account %s given twice" % a.user)
        seen_users.add(a.user)
    warnings = []
    sites, certs, databases, ftp, cron, ips = [], [], [], [], [], []
    mail_domains, mailboxes, aliases = {}, [], []
    secrets = {"databases": {}, "ftp": {}, "certs": {}, "mysql_users_sql": ""}
    zone_files, zones = {}, []
    used_slugs, used_certs, used_ftp, used_db = set(), set(), set(), set()
    php_default = php_from_name(opts.get("php_default"))
    owner = opts["owner"]
    users_sql_parts = []

    for ip in opts["source_ips"]:
        if ip and ip not in ips:
            ips.append(ip)

    for a in accounts:
        tag = a.user
        if a.suspended:
            warnings.append("%s: the cPanel account is suspended: its sites are imported disabled" % tag)
        if a.cp.get("IP") and a.cp["IP"] not in ips:
            ips.append(a.cp["IP"])
        main, doms = a.domains()
        if not main:
            warnings.append("%s: no main domain found (userdata missing?): account skipped" % tag)
            continue

        # zone files: names (for www.) and MX
        zone_names, zone_mx = {}, {}
        for zf in sorted(glob.glob(a.p("dnszones", "*.db"))):
            z = os.path.basename(zf)[:-3].lower()
            if not valid_domain(z):
                warnings.append("%s: zone file %s skipped (strange name)" % (tag, os.path.basename(zf)))
                continue
            text = read(zf) or ""
            recs = parse_zone(text, z)
            zone_names[z] = {n for n, t, _ in recs if t in ("A", "AAAA", "CNAME", "ALIAS")}
            zone_mx[z] = [r[1].rstrip(".").lower() for n, t, r in recs if t == "MX" and n == z and len(r) >= 2]
            if opts.get("dns_dir"):
                dst = os.path.join(opts["dns_dir"], z + ".db")
                with open(dst, "w") as f:
                    f.write(text)
                zone_files[z] = os.path.abspath(dst)
            else:
                zone_files[z] = os.path.abspath(zf)
            zones.append({"name": z, "records": len(recs), "account": tag})

        def zone_of(d):
            best = None
            for z in zone_names:
                if (d == z or d.endswith("." + z)) and (best is None or len(z) > len(best)):
                    best = z
            return best

        def has_name(d):
            z = zone_of(d)
            if z is None:
                return None
            names = zone_names[z]
            return d in names or ("*." + d.split(".", 1)[1]) in names

        for d, e in doms.items():
            if e.get("ip") and e["ip"] not in ips and re.match(r"^[0-9a-fA-F:.]+$", e["ip"]):
                ips.append(e["ip"])

        # ---- sites: one per docroot
        groups = {}
        for d, e in doms.items():
            if e.get("backing"):
                continue
            if not valid_domain(d):
                warnings.append("%s: domain %r skipped (not a valid name)" % (tag, d))
                continue
            if not e["docroot"]:
                warnings.append("%s: no document root known for %s: skipped" % (tag, d))
                continue
            groups.setdefault(e["docroot"], []).append(d)
        main_php = php_from_name(doms.get(main, {}).get("php"))
        docroots = sorted(groups)
        acct_sites = []
        for root in docroots:
            names = sorted(groups[root], key=lambda x: (TYPE_ORDER[doms[x]["type"]], x.count("."), x))
            primary = names[0]
            warns = []
            # domains: the names + www. when DNS has it (or, without a zone, for non-subdomains)
            site_domains = []
            for d in names:
                site_domains.append(d)
                if d.startswith("*."):
                    continue
                w = "www." + d
                hn = has_name(w)
                if hn or (hn is None and doms[d]["type"] != "sub"):
                    site_domains.append(w)
            for d in names:
                sub = doms[d].get("sub")
                if sub:
                    warns.append("cPanel's internal addon alias %s is not carried over" % sub)
            # folders
            local_root = a.local(root)
            if local_root is None:
                warns.append("document root %s is outside the home %s (or a symbolic link): its files are NOT copied" % (root, a.home))
            base_dir, web_root = root, ""
            leaf = os.path.basename(root)
            parent = os.path.dirname(root)
            if leaf in ("public", "web", "webroot") and parent != a.home and parent.startswith(a.home + "/") \
                    and a.local(parent) and any(os.path.exists(os.path.join(a.local(parent), m)) for m in ("artisan", "composer.json", "symfony.lock")):
                base_dir, web_root = parent, leaf
            local_base = a.local(base_dir)
            exists = bool(local_base and os.path.isdir(local_base))
            if a.mode == "archive" and not exists:
                warns.append("its folder %s is not in the archive" % root)
            markers = site_markers(local_root) + (["parent:" + m for m in site_markers(local_base)] if web_root else [])
            # .htaccess
            nested = [r for r in docroots if r not in (root, base_dir) and r.startswith(base_dir + "/")]
            skip = {a.local(r) for r in nested if a.local(r)}
            handler, rewrite_parts, force_https = None, [], False
            denied, rewrites, php_values, auth, other = [], [], [], [], []
            for hf in a.htaccess_files(local_root, skip):
                rel = os.path.relpath(os.path.dirname(hf), local_root)
                rel = "" if rel == "." else rel
                info = analyse_htaccess(read(hf, 512 * 1024) or "", rel)
                if rel == "" and info["handler"]:
                    handler = info["handler"]
                if info["wp_base"] is not None:
                    base = info["wp_base"]
                    want = "/" + (rel + "/" if rel else "")
                    if base != want:
                        rewrites.append((rel or ".") + " (WordPress block with RewriteBase %s)" % base)
                    elif rel == "" and ("wp-config.php" in markers or "parent:wp-config.php" in markers):
                        pass  # Cockpit's WordPress preset serves exactly this
                    else:
                        loc = want
                        rewrite_parts.append("location %s {\n    try_files $uri $uri/ %sindex.php?$args;\n}" % (loc, loc))
                if rel == "" and info["force_https"]:
                    force_https = True
                if info["deny_all"] and rel:
                    if re.match(r"^[A-Za-z0-9._/-]+$", rel):
                        rewrite_parts.append("location ^~ /%s/ {\n    deny all;\n}" % rel)
                        denied.append(rel + " (deny rule added)")
                    else:
                        denied.append(rel + " (NOT protected: add a deny rule by hand)")
                elif info["deny"]:
                    denied.append((rel or ".") + " (partial deny: check by hand)")
                if info["rewrites"] and not (rel == "" and info["force_https"] and not info["other"]):
                    rewrites.append(rel or ".")
                if info["php_values"]:
                    php_values.append("%s: %s" % (rel or ".", ", ".join(info["php_values"][:6])))
                if info["auth"]:
                    auth.append(rel or ".")
                if info["other"]:
                    other.append("%s: %s" % (rel or ".", " ".join(info["other"][:6])))
            if rewrites:
                warns.append(".htaccess rewrite/redirect rules nginx ignores in: %s (port them to the site's rewrite box, "
                             "or switch the site's engine to Apache in Cockpit)" % ", ".join(rewrites[:12]))
            if denied:
                warns.append(".htaccess access denials in: %s" % ", ".join(denied[:12]))
            if auth:
                warns.append("password-protected folders (cPanel Directory Privacy) are NOT protected by nginx: %s" % ", ".join(auth[:12]))
            if php_values:
                warns.append("php_value/php_flag in .htaccess are ignored by PHP-FPM (move them to .user.ini): %s" % "; ".join(php_values[:8]))
            if other:
                warns.append("other .htaccess directives nginx ignores: %s" % "; ".join(other[:8]))
            # PHP: userdata (ea-phpXY) > .htaccess handler > parent .htaccess > server default > main domain
            raw = None
            for d in names:
                raw = raw or doms[d].get("php")
            ver = php_from_name(raw)
            explicit = ver is not None
            php_like = bool(local_root) and (has_php_files(local_root) or any(m in markers for m in ("wp-config.php", "index.php", "artisan", "parent:artisan")))
            src = "userdata"
            if not ver:
                ver, src = handler, ".htaccess handler"
            if not ver and local_root:
                # an ancestor .htaccess handler (Apache applies it to sub folders)
                cur = os.path.dirname(local_root)
                while ver is None and cur.startswith(a.homedir):
                    ver = analyse_htaccess(read(os.path.join(cur, ".htaccess"), 512 * 1024) or "", "")["handler"]
                    if cur == a.homedir:
                        break
                    cur = os.path.dirname(cur)
                src = "parent .htaccess handler"
            if not ver and php_default:
                ver, src = php_default, "server default"
            if not ver and main_php:
                ver, src = main_php, "main domain"
            if not explicit and not php_like and not (a.mode == "live" and not exists):
                kind, ver = "static", None  # no PHP file in it: served as static files
            elif ver:
                kind = "php"
                if not explicit:
                    warns.append("PHP version %r resolved to %s (%s)" % (str(raw or "none"), ver, src))
            else:
                kind, ver = "php", "8.3"
                warns.append("PHP version unknown: set to 8.3, check it")
            if ver and tuple(int(x) for x in ver.split(".")) < (8, 2):
                warns.append(php_eol_warning(ver))
            # size
            size = None
            if a.mode == "archive" and exists:
                size = walk_size_mb(local_base)
            else:
                size = du_lookup(a, base_dir)
            if any(d.startswith("*.") for d in site_domains):
                warns.append("wildcard domain: its certificate needs the Cloudflare DNS challenge")
            slug = slugify(primary)
            if slug in used_slugs:
                slug = slugify(a.user + "-" + primary)
            n = 2
            while slug in used_slugs or not slug:
                slug = slugify("%s-%s-%d" % (a.user, primary, n))[:50].strip("-")
                n += 1
            used_slugs.add(slug)
            site = {
                "name": primary, "slug": slug, "account": a.user, "domains": site_domains, "kind": kind,
                "root": root, "base_dir": base_dir, "web_root": web_root, "php_version": ver if kind == "php" else None,
                "proxy": None, "cert": None, "ssl": False, "force_https": False, "hsts": False, "http2": True,
                "client_max_body_mb": None, "rewrite": "\n".join(rewrite_parts), "enabled": not a.suspended,
                "files": {"size_mb": size, "markers": markers}, "warnings": warns,
                # only a folder inside the home is copied (an old-server path outside it, or with "..", is not read)
                # (and in an archive only a folder that is there: a removed outside-pointing link leaves none)
                "copy_src": (local_base if a.mode == "archive" else base_dir) if local_base and (exists or a.mode != "archive") else None,
                "copy_exclude": [],
                "_force_https": force_https or any(doms[d].get("ssl_redirect") for d in names),
            }
            acct_sites.append(site)

        # ---- certificates
        cands = []
        tls = a.p("apache_tls")
        for f in sorted(glob.glob(os.path.join(tls, "*"))):
            if os.path.isdir(f):
                text = "".join(read(x) or "" for x in sorted(glob.glob(os.path.join(f, "*"))) if os.path.isfile(x))
            else:
                text = read(f) or ""
            key, chain, problem = split_pem_bundle(text)
            if problem:
                warnings.append("%s: certificate apache_tls/%s not usable: %s" % (tag, os.path.basename(f), problem))
                continue
            cands.append((os.path.basename(f).lower(), key, chain))
        loose_keys, loose_certs = [], []
        for d in (a.p("sslkeys"), os.path.join(a.homedir, "ssl", "keys")):
            for f in sorted(glob.glob(os.path.join(d, "*.key"))):
                loose_keys += [b for t, b in pem_blocks(read(f)) if t in KEY_TYPES]
        for d in (a.p("sslcerts"), os.path.join(a.homedir, "ssl", "certs")):
            for f in sorted(glob.glob(os.path.join(d, "*.crt"))):
                blocks = [b for t, b in pem_blocks(read(f)) if t == "CERTIFICATE"]
                if blocks:
                    bundle = re.sub(r"\.crt$", ".cabundle", f)
                    chain = [b for t, b in pem_blocks(read(bundle)) if t == "CERTIFICATE"] if os.path.exists(bundle) else []
                    loose_certs.append((os.path.basename(f)[:-4].lower(), blocks[0], blocks[1:] + chain))
        if loose_certs and loose_keys:
            kp = {key_pubkey(k): k for k in loose_keys}
            kp.pop(None, None)
            for name, leaf, rest in loose_certs:
                k = kp.get(cert_pubkey(leaf))
                if k:
                    cands.append((name, k, [leaf] + rest))
        seen_leaf, infos = set(), []
        for name, key, chain in cands:
            if chain[0] in seen_leaf:
                continue
            seen_leaf.add(chain[0])
            info = cert_info(chain[0])
            infos.append((name, key, chain, info))
        used_here = {}
        for s in acct_sites:
            best = None
            for name, key, chain, info in infos:
                if not covers(info["domains"], s["name"]):
                    continue
                score = (not (info["not_after"] and info["not_after"] < now), sum(covers(info["domains"], d) for d in s["domains"]), info["not_after"] or 0)
                if best is None or score > best[0]:
                    best = (score, name, key, chain, info)
            if best is None:
                if infos or os.path.isdir(tls):
                    s["warnings"].append("no certificate for %s on the old server: Let's Encrypt is issued after the DNS switch" % s["name"])
                continue
            _, name, key, chain, info = best
            leaf = chain[0]
            if leaf not in used_here:
                cname = re.sub(r"[^a-z0-9._-]", "-", (info["domains"][0] if info["domains"] else name).replace("*.", "wildcard."))
                if cname in used_certs:
                    cname = "%s-%s" % (a.user, cname)
                i = 2
                while cname in used_certs:
                    cname = "%s-%s-%d" % (a.user, name, i)
                    i += 1
                used_certs.add(cname)
                used_here[leaf] = cname
                expired = bool(info["not_after"] and info["not_after"] < now)
                certs.append({"name": cname, "slug": slugify(cname), "domains": info["domains"], "not_after": info["not_after"],
                              "expired": expired, "issuer": info.get("issuer"), "account": a.user,
                              "expires_in_days": (info["not_after"] - now) // 86400 if info["not_after"] else None})
                secrets["certs"][cname] = {"fullchain": "".join(chain), "privkey": key}
            cname = used_here[leaf]
            s["cert"], s["ssl"] = cname, True
            missing = [d for d in s["domains"] if not covers(info["domains"], d)]
            if missing:
                s["warnings"].append("certificate %s does not cover %s: re-issue it" % (cname, ", ".join(missing)))
            if info["not_after"] and info["not_after"] < now:
                s["warnings"].append("certificate %s expired" % cname)
        for s in acct_sites:
            s["force_https"] = bool(s.pop("_force_https") and s["cert"])
            # folders of other sites inside this one are copied to their own site, not twice
            s["copy_exclude"] = sorted(o["base_dir"][len(s["base_dir"]) + 1:] for o in acct_sites
                                       if o is not s and o["base_dir"].startswith(s["base_dir"] + "/"))
        sites += acct_sites

        # ---- databases
        dumps = {}
        for f in sorted(glob.glob(a.p("mysql", "*.sql"))):
            dumps[os.path.basename(f)[:-4]] = f
        grants_text = read(a.p("mysql.sql")) or ""
        users, gw = parse_grants(grants_text, a.user, sorted(dumps))
        sql, owner_of, uw = users_sql(users, a.user)
        warnings += ["%s: %s" % (tag, w) for w in gw + uw]
        if sql:
            users_sql_parts.append("-- cPanel account %s\n%s" % (a.user, sql))
        for db, f in sorted(dumps.items()):
            if db in used_db:
                warnings.append("%s: database %s exists in two accounts: the second one is skipped" % (tag, db))
                continue
            used_db.add(db)
            us = owner_of.get(db, [])
            user = sorted(us, key=lambda u: (u != db, u))[0] if us else None
            note = "cPanel %s" % a.user + (" (users: %s)" % ", ".join(us) if len(us) > 1 else "")
            if not re.match(r"^[A-Za-z][A-Za-z0-9_]{0,47}$", db):
                warnings.append("%s: database %s: name not supported by Cockpit (letters, digits, _; 48 max): restore it by hand" % (tag, db))
            if user is None:
                warnings.append("%s: database %s has no user with a usable password: add one in Cockpit" % (tag, db))
            create = a.p("mysql", db + ".create")
            try:
                size = int(round(os.path.getsize(f) / 1048576.0))
            except OSError:
                size = None
            databases.append({"name": db, "engine": "mariadb", "username": user, "note": note, "in_panel": True, "remote": False,
                              "size_mb": size, "account": a.user, "dump": os.path.abspath(f),
                              "create": os.path.abspath(create) if os.path.exists(create) else None})
            secrets["databases"][db] = {"username": user, "password": None}
        for f in sorted(glob.glob(a.p("psql", "*"))):
            b = os.path.basename(f)
            if b.endswith(".tar") or b.endswith(".sql"):
                warnings.append("%s: PostgreSQL database %s is NOT migrated (out of scope): dump/restore it by hand" % (tag, b.rsplit(".", 1)[0]))

        # ---- mail
        fmt = (read(os.path.join(a.homedir, "mail", "mailbox_format.cpanel")) or "").strip().lower()
        mdbox = "mdbox" in fmt
        if mdbox:
            warnings.append("%s: mailboxes are stored as mdbox, only Maildir is supported: mailboxes of this account are NOT migrated "
                            "(convert them on cPanel: WHM > Mailbox Conversion, then run the inventory again)" % tag)
        acct_domains = set(doms)
        boxes = set()
        for pw in sorted(glob.glob(os.path.join(a.homedir, "etc", "*", "passwd"))):
            dom = os.path.basename(os.path.dirname(pw)).lower()
            if dom not in acct_domains or not valid_domain(dom):
                warnings.append("%s: mail folder etc/%s is not a domain of the account: skipped" % (tag, dom))
                continue
            quota = {}
            for line in (read(os.path.join(os.path.dirname(pw), "quota")) or "").splitlines():
                k, sep, v = line.partition(":")
                if sep and v.strip().isdigit():
                    quota[k.strip().lower()] = int(v.strip())
            locked = set()
            for line in (read(os.path.join(os.path.dirname(pw), "shadow")) or "").splitlines():
                f = line.split(":")
                if len(f) > 1 and "*LOCKED*" in f[1]:
                    locked.add(f[0].lower())
            for line in (read(pw) or "").splitlines():
                f = line.split(":")
                if len(f) < 2 or not f[0]:
                    continue
                local = f[0].strip().lower()
                addr = "%s@%s" % (local, dom)
                # no ".", "..", leading/trailing or doubled dots: the local part becomes /www/vmail/<domain>/<local>
                if not MAIL_LOCAL.match(local):
                    warnings.append("%s: mailbox %s skipped (address not supported)" % (tag, addr))
                    continue
                if local.endswith("_logs"):
                    continue
                q = quota.get(local, 0)
                qmb = 0 if q <= 0 else (q if q < 1048576 else (q + 1048575) // 1048576)
                md_old = "%s/mail/%s/%s" % (a.home, dom, local)
                md_local = a.local(md_old) or os.path.join(a.homedir, "mail", dom, local)
                if a.mode == "archive" and a.local(md_old) is None:
                    warnings.append("%s: mailbox %s: its mail folder is a symbolic link: messages NOT copied" % (tag, addr))
                    md_local = None
                if mdbox:
                    continue
                if a.mode == "archive" and md_local and not os.path.isdir(md_local):
                    warnings.append("%s: mailbox %s has no mail folder in the archive: created empty" % (tag, addr))
                boxes.add(addr)
                mailboxes.append({"address": addr, "full_name": f[4] if len(f) > 4 and f[4] != local else "", "quota_mb": qmb,
                                  "active": local not in locked and not a.suspended, "account": a.user,
                                  "source_maildir": md_local if a.mode == "archive" else md_old})
                mail_domains.setdefault(dom, {"domain": dom, "mailboxes": 0, "aliases": 0})["mailboxes"] += 1
                if local in locked:
                    warnings.append("%s: mailbox %s was suspended on cPanel: imported disabled" % (tag, addr))
        if a.mode == "archive":
            sysbox = sum(len(os.listdir(os.path.join(a.homedir, "mail", x))) for x in ("cur", "new") if os.path.isdir(os.path.join(a.homedir, "mail", x)))
            if sysbox:
                warnings.append("%s: the account's default mailbox (%d messages in ~/mail/cur,new) is not migrated" % (tag, sysbox))
            gz = gz_mail(os.path.join(a.homedir, "mail"))
            if gz:
                warnings.append("%s: some messages are gzip-compressed (cPanel mail compression): Dovecot needs the zlib plugin to read them" % tag)
        for vf in sorted(glob.glob(a.p("va", "*"))):
            dom = os.path.basename(vf).lower()
            if dom not in acct_domains:
                continue
            mx = zone_mx.get(dom)
            remote_mx = bool(mx) and all(not (h == dom or h.endswith("." + dom)) for h in mx)
            found = parse_valiases(read(vf) or "", dom)
            for addr, goto, skipped in found:
                for why in skipped:
                    warnings.append("%s: forwarder %s: %s" % (tag, addr, why))
                if not goto:
                    continue
                if remote_mx and addr not in boxes:
                    warnings.append("%s: forwarder %s skipped: the MX of %s points elsewhere (%s)" % (tag, addr, dom, ", ".join(mx)))
                    continue
                if addr in boxes and addr not in goto:
                    goto = goto + [addr]  # cPanel delivers to the mailbox too
                aliases.append({"address": addr, "goto": goto, "active": not a.suspended, "account": a.user})
                mail_domains.setdefault(dom, {"domain": dom, "mailboxes": 0, "aliases": 0})["aliases"] += 1
        for d in sorted(glob.glob(a.p("vad", "*"))):
            if (read(d) or "").strip():
                warnings.append("%s: domain forwarder for %s (vad/) is NOT migrated: add it by hand" % (tag, os.path.basename(d)))
        for d in sorted(glob.glob(a.p("vf", "*"))):
            t = "\n".join(l for l in (read(d) or "").splitlines() if l.strip() and not l.strip().startswith("#"))
            if t.strip():
                warnings.append("%s: email filters for %s (Exim filter) are NOT migrated: recreate them as Sieve rules" % (tag, os.path.basename(d)))
        if glob.glob(os.path.join(a.homedir, ".autorespond", "*")):
            warnings.append("%s: autoresponders are NOT migrated: recreate them" % tag)
        if glob.glob(a.p("mm", "*")):
            warnings.append("%s: Mailman mailing lists are NOT migrated" % tag)
        for mdom, mx in zone_mx.items():
            if mdom in mail_domains and mx and all(not (h == mdom or h.endswith("." + mdom)) for h in mx) and mail_domains[mdom]["mailboxes"]:
                warnings.append("%s: %s has mailboxes but its MX points elsewhere (%s): check where its mail really lives" % (tag, mdom, ", ".join(mx)))

        # ---- FTP
        site_bases = sorted(((s["base_dir"], s) for s in acct_sites), key=lambda x: -len(x[0]))
        for line in (read(a.p("proftpdpasswd")) or "").splitlines():
            f = line.split(":")
            if len(f) < 6 or not f[0]:
                continue
            login, hsh, home = f[0], f[1], f[5].rstrip("/")
            if login in (a.user, "ftp", "anonymous", a.user + "_logs") or login.endswith("_logs"):
                continue
            if not (home == a.home or home.startswith(a.home + "/")):
                warnings.append("%s: FTP account %s skipped: its folder %s is outside the home" % (tag, login, home))
                continue
            new = login
            note = ""
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$", login):
                local_part = login.split("@", 1)[0]
                new = re.sub(r"[^A-Za-z0-9_.-]", "_", "%s_%s" % (a.user, local_part))[:32]
                note = "was %s on cPanel" % login
            base_new, i = new, 2
            while new in used_ftp:
                new = ("%s%d" % (base_new[:30], i))
                i += 1
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$", new):
                warnings.append("%s: FTP account %s skipped: no usable login" % (tag, login))
                continue
            used_ftp.add(new)
            ok_hash = re.match(r"^\$(1|5|6)\$[./A-Za-z0-9$]{8,120}$", hsh) is not None
            if not ok_hash:
                warnings.append("%s: FTP account %s: password hash not reusable (%s): it is skipped, create it again in Cockpit"
                                % (tag, login, "locked" if "LOCKED" in hsh or hsh.startswith("!") else "unknown scheme"))
            if new != login:
                warnings.append("%s: FTP login %s becomes %s (Cockpit logins cannot hold @)" % (tag, login, new))
            ftp.append({"login": new, "path": home, "enabled": not a.suspended, "note": note, "account": a.user})
            secrets["ftp"][new] = {"hash": hsh if ok_hash else None, "password": None}

        # ---- cron
        cron += parse_cron(read(a.p("cron", a.user)) or "", a, acct_sites, owner, warnings)

        # ---- misc
        if glob.glob(a.p("domainkeys", "private", "*")):
            warnings.append("%s: DKIM keys are not carried: the new mail server signs with its own key; publish its DNS record" % tag)
        hl = os.path.join(a.homedir, ".htpasswds")
        if os.path.isdir(hl) and os.listdir(hl):
            warnings.append("%s: ~/.htpasswds holds Directory Privacy passwords: nginx does not use them" % tag)

    # nested folders first: import.rs maps FTP paths to the first site whose folder holds them
    sites.sort(key=lambda s: (-s["base_dir"].count("/"), s["account"], s["name"]))
    if not opts["source_ips"] and not ips:
        warnings.append("the old server's IP is unknown: pass --source-ip so dns-to-cloudflare can move A records")
    inventory = {
        "version": 1,
        "generated_at": now,
        "source": {"hostname": opts["hostname"], "panel": "cpanel", "panel_version": opts.get("panel_version"),
                   "os": {"id": opts.get("os_id"), "name": opts.get("os_name")}, "ips": ips,
                   "accounts": [a.user for a in accounts], "mode": opts["mode"]},
        "sites": sites,
        "certs": certs,
        "databases": databases,
        "ftp": ftp,
        "cron": cron,
        "stacks": [],
        "mail": {"installed": bool(mailboxes or aliases), "domains": sorted(mail_domains.values(), key=lambda d: d["domain"]),
                 "mailboxes": mailboxes, "aliases": aliases},
        "dns": {"zone_files": zone_files, "zones": zones},
        "panel_sites_without_vhost": [],
        "warnings": warnings,
    }
    secrets["mysql_users_sql"] = "\n".join(users_sql_parts)
    return {"inventory": inventory, "secrets": secrets}


def du_lookup(a, path):
    t = read(os.path.join(a.path, ".cockpit-du.tsv"))
    if not t:
        return None
    for line in t.splitlines():
        f = line.split("\t", 1)
        if len(f) == 2 and f[1].rstrip("/") == path and f[0].isdigit():
            return int(f[0])
    return None


def gz_mail(root, limit=200):
    n = 0
    for r, dirs, files in os.walk(root):
        if os.path.basename(r) not in ("cur", "new"):
            continue
        for f in files:
            n += 1
            try:
                with open(os.path.join(r, f), "rb") as fh:
                    if fh.read(2) == b"\x1f\x8b":
                        return True
            except OSError:
                pass
            if n >= limit:
                return False
    return False


VA_TOKEN = re.compile(r'\s*,?\s*(?:"([^"]*)"|([^,\s]+))')
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def parse_valiases(text, dom):
    """va/<domain> -> [(address, [targets], [reasons skipped])], the default `*: :fail:` left out silently."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^(\S+?):\s*(.*)$", line.strip())
        if not m:
            continue
        addr, rest = m.group(1).lower(), m.group(2).strip()
        goto, skipped = [], []
        if addr == "*":
            if rest.strip('"').startswith((":fail:", ":blackhole:")):
                continue
            out.setdefault("*@" + dom, ([], []))[1].append("catch-all (default address) is NOT migrated: set it in Cockpit if needed")
            continue
        if "@" not in addr:
            addr = "%s@%s" % (addr, dom)
        if not EMAIL.match(addr):
            out.setdefault(addr, ([], []))[1].append("address not supported")
            continue
        pos = 0
        while pos < len(rest):
            tm = VA_TOKEN.match(rest, pos)
            if not tm or tm.end() == pos:
                break
            pos = tm.end()
            quoted = tm.group(1) is not None
            t = (tm.group(1) if quoted else tm.group(2)).strip()
            if not t:
                continue
            if not quoted and t.startswith(("|", ":fail:", ":blackhole:")):
                pos = len(rest)  # the rest of the line is the program's arguments / the bounce text
            if t.startswith("|"):
                skipped.append("autoresponder is NOT migrated" if "autorespond" in t else "pipe to a program (%s) is NOT migrated" % t[1:].split()[0][:60])
            elif t.startswith(":fail:"):
                skipped.append("bounce (:fail:) is NOT migrated")
            elif t.startswith(":blackhole:"):
                skipped.append("discard (:blackhole:) is NOT migrated")
            elif t.startswith("/"):
                skipped.append("delivery to the file %s is NOT migrated" % t[:60])
            elif EMAIL.match(t):
                if t.lower() not in goto:
                    goto.append(t.lower())
            else:
                skipped.append("target %r (a system user?) is NOT migrated" % t[:60])
        e = out.setdefault(addr, ([], []))
        e[0].extend(g for g in goto if g not in e[0])
        e[1].extend(skipped)
    return [(a, g, s) for a, (g, s) in sorted(out.items())]


CRON_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
EA_PHP = re.compile(r"/opt/cpanel/ea-php(\d)(\d)/root/usr/bin/php(?:-cgi)?\b|/usr/local/bin/ea-php(\d)(\d)\b|/opt/alt/php(\d)(\d)/usr/bin/php\b")


def parse_cron(text, a, acct_sites, owner, warnings):
    out = []
    bases = sorted(((s["base_dir"], s["slug"]) for s in acct_sites), key=lambda x: -len(x[0]))
    n = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if CRON_ENV.match(s):
            k = s.split("=", 1)[0].strip()
            if k not in ("MAILTO", "SHELL", "PATH", "HOME"):
                warnings.append("%s: crontab variable %s is not carried over" % (a.user, k))
            continue
        if s.startswith("@"):
            parts = s.split(None, 1)
            sched, cmd = parts[0], parts[1] if len(parts) > 1 else ""
        else:
            parts = s.split(None, 5)
            if len(parts) < 6:
                warnings.append("%s: crontab line not understood: %s" % (a.user, s[:80]))
                continue
            sched, cmd = " ".join(parts[:5]), parts[5]
        n += 1
        orig = cmd

        def php(m):
            g = [x for x in m.groups() if x is not None]
            return "/usr/bin/php%s.%s" % (g[0], g[1])
        cmd = EA_PHP.sub(php, cmd)
        cmd = re.sub(r"/usr/local/bin/php\b", "/usr/bin/php", cmd)

        def path(m):
            p = m.group(0)
            for base, slug in bases:
                if p == base or p.startswith(base + "/"):
                    return "/var/www/users/%s/sites/%s%s" % (owner, slug, p[len(base):])
            return p
        cmd = re.sub(re.escape(a.home) + r"(?:/[^\s'\";|&<>]*)?(?![A-Za-z0-9_.-])", path, cmd)
        enabled = True
        if "/usr/local/cpanel/" in cmd:
            enabled = False
            warnings.append("%s: cron job uses cPanel's own tools, imported disabled: %s" % (a.user, orig[:80]))
        elif a.home + "/" in cmd or re.search(re.escape(a.home) + r"\b", cmd):
            warnings.append("%s: cron job still names %s (not a site folder): check it: %s" % (a.user, a.home, cmd[:80]))
        out.append({"name": "%s #%d: %s" % (a.user, n, re.sub(r"\s+", " ", orig)[:40]), "schedule": sched, "type": "toShell",
                    "command": cmd, "enabled": enabled, "aapanel_internal": False, "account": a.user})
    return out


# ---------------------------------------------------------------- CLI

def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.stdout.write(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "check-archive":
        if len(rest) != 1:
            sys.exit(__doc__)
        try:
            top, user, n = check_archive(rest[0])
        except Refused as e:
            sys.stderr.write("refused: %s\n" % e)
            return 2
        json.dump({"top": top, "user": user, "members": n}, sys.stdout)
        sys.stdout.write("\n")
        return 0
    if cmd == "drop-unsafe-links":
        if len(rest) != 1:
            sys.exit(__doc__)
        for p in drop_unsafe_links(rest[0]):
            sys.stderr.write("symbolic link %s removed (points outside the archive)\n" % p)
        return 0
    if cmd == "convert-dump":
        db = definer = create = None
        files, sandbox, foreign, allow = [], True, set(), set()
        it = iter(rest)
        for x in it:
            if x == "--no-sandbox":
                sandbox = False
            elif x == "--foreign-file":
                foreign |= {l.strip() for l in open(next(it)) if l.strip()}
            elif x == "--allow":
                allow.add(next(it))
            elif x == "--db":
                db = next(it)
            elif x == "--definer":
                definer = next(it) or None
            elif x == "--create":
                create = next(it) or None
            else:
                files.append(x)
        if not db or len(files) != 1:
            sys.exit(__doc__)
        out = sys.stdout.buffer
        problems = convert_dump(files[0], db, definer, create, out, sandbox=sandbox, foreign=foreign - allow)
        if problems:
            sys.stderr.write("dump of %s refused:\n  %s\n" % (db, "\n  ".join(problems)))
            return 3
        return 0
    if cmd != "inventory":
        sys.exit(__doc__)
    opts = {"mode": "archive", "owner": "andi", "hostname": "cpanel", "panel_version": None, "os_id": None, "os_name": None,
            "source_ips": [], "php_default": None, "dns_dir": None, "suspended": []}
    dirs = []
    it = iter(rest)
    for x in it:
        if x == "--mode":
            opts["mode"] = next(it)
        elif x == "--owner":
            opts["owner"] = next(it)
        elif x == "--hostname":
            opts["hostname"] = next(it)
        elif x == "--panel-version":
            opts["panel_version"] = next(it) or None
        elif x == "--os-id":
            opts["os_id"] = next(it) or None
        elif x == "--os-name":
            opts["os_name"] = next(it) or None
        elif x == "--source-ip":
            opts["source_ips"].append(next(it))
        elif x == "--php-default":
            opts["php_default"] = next(it) or None
        elif x == "--dns-dir":
            opts["dns_dir"] = next(it)
        elif x == "--suspended":
            opts["suspended"].append(next(it))
        else:
            dirs.append(x)
    if opts["mode"] not in ("live", "archive") or not dirs:
        sys.exit(__doc__)
    if not re.match(r"^[a-z][a-z0-9_]{2,30}$", opts["owner"]):
        sys.exit("bad --owner")
    if opts["dns_dir"]:
        os.makedirs(opts["dns_dir"], exist_ok=True)
    out = build(dirs, opts)
    if os.environ.get("INVENTORY_VERBOSE"):
        for w in out["inventory"]["warnings"]:
            log(w)
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
