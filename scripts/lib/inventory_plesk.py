#!/usr/bin/env python3
"""Plesk inventory for the Neximus Cockpit migration (scripts/migrate-plesk.sh).

Three sub-commands, one file (Python 3.6+, standard library only for everything that runs on the Plesk server):

  collect [--subscriptions a.com,b.com]
        ON the Plesk server as root (piped over SSH: `ssh root@old python3 - collect < inventory_plesk.py`).
        Reads the psa database (`plesk db`, or `mysql -uadmin` with /etc/psa/.psa.shadow), probes the site folders
        (size, app markers, .htaccess, additional nginx/Apache directives, served host names) and decrypts the
        `sym` passwords of FTP and database users with /etc/psa/private/secret_key, which never leaves the server.
        Mail passwords are never read. Prints one raw JSON document (holds passwords and private keys).

  collect-via [--subscriptions ...] -- CMD...
        The same, run from the NEW server when the Plesk server has no python3: every query and probe is a shell
        command sent through CMD... (e.g. `ssh -o BatchMode=yes root@old`); sym passwords are decrypted on the
        Plesk server with the openssl CLI.

  users-sql RAW.txt --dbs a,b
        On the new server: SHOW CREATE USER / SHOW GRANTS output of the Plesk MySQL -> users.sql statements built
        from checked fields (stdout); "LOCKED<TAB>user<TAB>host" and "warn<TAB>..." lines on stderr.

  map RAW.json [--owner andi] [--subscriptions ...] [--dns-dir DIR]
        On the new server: turns the raw document into {"inventory": ..., "secrets": ...} (inventory contract v1,
        see backend/crates/api/src/import.rs) and writes one BIND master file per DNS zone into DIR.

Read-only on the Plesk server: it never writes, starts or stops anything there.
"""
import base64
import binascii
import datetime
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time

MARKERS = ("wp-config.php", "artisan", "index.php", "index.html", "composer.json", ".htaccess", "package.json",
           "config/config.inc.php", "configuration.php", "core/lib/Drupal.php", "system/core/CodeIgniter.php")
LOCAL_DB_HOSTS = {"", "localhost", "127.0.0.1", "::1", "localhost.localdomain"}
DEFAULT_PHP = "8.3"
MAIL_LOCAL = re.compile(r"^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*$")
MAIL_DOMAIN = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
SECRET_KEY = os.environ.get("PLESK_SECRET_KEY") or "/etc/psa/private/secret_key"
CRYPT_RE = re.compile(r"^\$[0-9a-z]{1,2}\$[./A-Za-z0-9$]{8,120}$")   # same as Cockpit's validate::crypt_hash

# (name, [SQL, fallback SQL...], optional). Only columns present in Plesk 18's psadb.xml.
QUERIES = [
    ("domains", ["SELECT id, name, displayName, htype, status, webspace_id, parentDomainId, dns_zone_id FROM domains"], False),
    ("hosting", ["SELECT dom_id, sys_user_id, www_root, php, php_handler_id, `ssl`, certificate_id, sslRedirect, cgi, perl, python, ssi FROM hosting",
                 "SELECT dom_id, sys_user_id, www_root, php, php_handler_id, `ssl`, certificate_id FROM hosting"], False),
    ("sys_users", ["SELECT id, login, home, shell, account_id FROM sys_users"], False),
    ("domain_aliases", ["SELECT id, dom_id, name, status, web, mail, dns, dns_zone_id FROM domain_aliases"], True),
    ("ftp_users", ["SELECT id, dom_id, sys_user_id FROM ftp_users"], True),
    ("databases", ["SELECT db.id, db.name, db.type, db.dom_id, db.db_server_id, db.default_user_id, ds.host AS server_host, "
                   "ds.port AS server_port, ds.type AS server_type FROM data_bases db LEFT JOIN DatabaseServers ds ON ds.id = db.db_server_id"], True),
    ("db_users", ["SELECT id, login, db_id, dom_id, account_id, status FROM db_users"], True),
    ("certificates", ["SELECT id, name, cert, pvt_key, ca_cert FROM certificates WHERE id IN (SELECT certificate_id FROM hosting WHERE certificate_id > 0)"], True),
    ("mail", ["SELECT id, mail_name, dom_id, postbox, mail_group, autoresponder, mbox_quota, description FROM mail"], True),
    ("mail_redir", ["SELECT mn_id, address FROM mail_redir"], True),
    ("mail_aliases", ["SELECT mn_id, alias FROM mail_aliases"], True),
    ("mail_lists", ["SELECT name, dom_id FROM MailLists"], True),
    ("scheduled_tasks", ["SELECT id, sysUserId, sysUserLogin, isActive, type, command, arguments, description, minute, hour, "
                         "dayOfMonth, month, dayOfWeek FROM ScheduledTasks"], True),
    ("dns_zone", ["SELECT id, name, type, email, ttl, refresh, retry, expire, minimum, serial, status FROM dns_zone"], True),
    ("dns_recs", ["SELECT dns_zone_id, type, host, val, opt, ttl FROM dns_recs"], True),
    ("forwarding", ["SELECT dom_id, redirect FROM forwarding"], True),
    ("protected_dirs", ["SELECT dom_id, path FROM protected_dirs"], True),
    ("ip_addresses", ["SELECT ip_address, public_ip_address FROM IP_Addresses", "SELECT ip_address FROM IP_Addresses"], True),
    ("db_sizes", ["SELECT table_schema AS name, ROUND(SUM(data_length + index_length) / 1048576) AS mb "
                  "FROM information_schema.tables GROUP BY table_schema"], True),
    ("mysql_version", ["SELECT VERSION() AS version"], True),
]

# runs `$1` against the psa database; output: mysql batch format (header line, tab separated, \n \t \\ escaped)
SQL_SH = ('if command -v plesk >/dev/null 2>&1 && plesk db -B -e "$1" 2>/dev/null; then exit 0; fi; '
          'MYSQL_PWD="$(cat /etc/psa/.psa.shadow)"; export MYSQL_PWD; '
          'exec "$(command -v mysql || command -v mariadb)" -uadmin -B psa -e "$1"')

HOST_SH = r'''
echo "@@NX hostname"; hostname -f 2>/dev/null || hostname
echo; echo "@@NX ips"; hostname -I 2>/dev/null
echo; echo "@@NX os"; cat /etc/os-release 2>/dev/null
echo; echo "@@NX version"; cat /usr/local/psa/version 2>/dev/null || cat /opt/psa/version 2>/dev/null
echo; echo "@@NX psa_conf"; cat /etc/psa/psa.conf 2>/dev/null
echo; echo "@@NX php_handlers"; plesk bin php_handler --list -json true 2>/dev/null
echo; echo "@@NX vendor_php"; php -v 2>/dev/null | head -n 1
echo; echo "@@NX end"
'''

# one site: $1 = document root, $2 = folder copied (base dir), $3 = /var/www/vhosts/system/<domain>/conf
SITE_SH = r'''
r=$1; b=$2; c=$3
echo "@@NX size"; du -sm "$b" 2>/dev/null | cut -f1
echo "@@NX markers"; for m in %(markers)s; do [ -e "$r/$m" ] && echo "$m"; done
echo "@@NX base_markers"; for m in %(markers)s; do [ -e "$b/$m" ] && echo "$m"; done
echo "@@NX htaccess"
find "$r" -maxdepth 3 -name .htaccess -type f 2>/dev/null | head -n 50 | while IFS= read -r f; do
  echo "## ${f#$r}"
  grep -iE '^[[:space:]]*(RewriteRule|Deny|Allow from|Require|Order|php_value|php_flag|php_admin_value|php_admin_flag|AuthType|AuthUserFile|Redirect|RedirectMatch|ErrorDocument|Header|SetEnv|AddHandler|AddType|Options|<Files)' "$f" 2>/dev/null | head -n 20
done
echo "@@NX nginx_extra"; head -c 8192 "$c/vhost_nginx.conf" 2>/dev/null; echo
echo "@@NX apache_extra"; for f in vhost.conf vhost_ssl.conf; do [ -s "$c/$f" ] && { echo "## $f"; head -c 4096 "$c/$f"; echo; }; done
echo "@@NX server_names"; grep -hE '^[[:space:]]*server_name[[:space:]]' "$c/nginx.conf" "$c/last_nginx.conf" 2>/dev/null | head -n 50
echo; echo "@@NX end"
''' % {"markers": " ".join(shlex.quote(m) for m in MARKERS)}

# sym passwords, shell path: stdin lines "ID IV_B64 CT_B64", stdout "ID HEX"; the key stays on the server
# (it is on openssl's command line for a moment: the python3 path decrypts in-process instead)
DECRYPT_SH = r'''
K=$(od -An -tx1 -v "${PLESK_SECRET_KEY:-/etc/psa/private/secret_key}" 2>/dev/null | tr -d ' \n' | cut -c1-32)
[ -n "$K" ] || exit 0
while read -r id iv ct; do
  ivh=$(printf '%s' "$iv" | base64 -d 2>/dev/null | od -An -tx1 -v | tr -d ' \n')
  out=$(printf '%s' "$ct" | base64 -d 2>/dev/null | openssl enc -d -aes-128-cbc -K "$K" -iv "$ivh" -nopad 2>/dev/null | od -An -tx1 -v | tr -d ' \n')
  echo "$id $out"
done
'''


def log(msg):
    sys.stderr.write("inventory: %s\n" % msg)


# ---------------------------------------------------------------- AES-128-CBC (pure Python, decrypt only)
# Plesk's `sym` values: $AES-128-CBC$<base64 IV>$<base64 ciphertext>, key = /etc/psa/private/secret_key,
# zero padded (some versions PKCS#7). Done in-process so the key is never on a command line.

def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q = (q ^ (q << 1)) & 0xFF
        q = (q ^ (q << 2)) & 0xFF
        q = (q ^ (q << 4)) & 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda x, s: ((x << s) | (x >> (8 - s))) & 0xFF
        sbox[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
M9, M11, M13, M14 = ([_gmul(x, k) for x in range(256)] for k in (9, 11, 13, 14))


def _round_keys(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def _decrypt_block(rk, block):
    s = [b ^ k for b, k in zip(block, rk[10])]
    for rnd in range(9, -1, -1):
        s = [INV_SBOX[s[((c - r) % 4) * 4 + r]] for c in range(4) for r in range(4)]   # InvShiftRows + InvSubBytes
        s = [b ^ k for b, k in zip(s, rk[rnd])]
        if rnd:
            out = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                out += [M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3], M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3],
                        M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3], M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3]]
            s = out
    return s


def aes128_cbc_decrypt(key, iv, data):
    """Raw AES-128-CBC decryption (no padding removed). key: 16 bytes (longer is cut, shorter NUL padded)."""
    key = (bytes(key)[:16]).ljust(16, b"\0")
    if len(iv) != 16 or not data or len(data) % 16:
        raise ValueError("bad IV or ciphertext length")
    rk = _round_keys(key)
    prev, out = list(iv), bytearray()
    for i in range(0, len(data), 16):
        blk = list(data[i:i + 16])
        out += bytes(a ^ b for a, b in zip(_decrypt_block(rk, blk), prev))
        prev = blk
    return bytes(out)


def clean_plaintext(raw):
    """Decrypted bytes -> password text: trailing NULs (Plesk) or PKCS#7 padding removed; None when not text."""
    raw = raw.rstrip(b"\0")
    if raw and raw[-1] < 17 and raw.endswith(bytes([raw[-1]]) * raw[-1]):
        raw = raw[:-raw[-1]]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or any(ord(c) < 32 or ord(c) == 127 for c in text):
        return None
    return text


def split_sym(value):
    """$AES-128-CBC$iv$ct -> (iv bytes, ct bytes) or None."""
    parts = (value or "").split("$")
    if len(parts) != 4 or parts[0] != "" or parts[1].upper() != "AES-128-CBC":
        return None
    try:
        return base64.b64decode(parts[2]), base64.b64decode(parts[3])
    except (binascii.Error, ValueError):
        return None


def decrypt_sym(value, key):
    """Plaintext of a Plesk `sym` value, None when it cannot be decrypted."""
    p = split_sym(value)
    if not p or not key:
        return None
    try:
        return clean_plaintext(aes128_cbc_decrypt(key, p[0], p[1]))
    except ValueError:
        return None


# ---------------------------------------------------------------- mysql batch output

def unescape_mysql(v):
    """Undo `mysql -B` escaping (\\n \\t \\0 \\\\)."""
    if "\\" not in v:
        return v
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v):
            n = v[i + 1]
            out.append({"n": "\n", "t": "\t", "0": "\0", "\\": "\\", "r": "\r", "b": "\b"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_tsv(text):
    """`mysql -B` output (with its header line) -> list of dicts; NULL -> None."""
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return []
    head = lines[0].split("\t")
    out = []
    for line in lines[1:]:
        f = line.split("\t")
        if len(f) != len(head):
            continue
        out.append({h: (None if v == "NULL" else unescape_mysql(v)) for h, v in zip(head, f)})
    return out


def sections(text):
    """Output of the probe scripts: "@@NX name" lines start a section -> {name: text}."""
    out, cur, buf = {}, None, []
    for line in text.split("\n"):
        if line.startswith("@@NX "):
            if cur is not None:
                out[cur] = "\n".join(buf).strip("\n")
            cur, buf = line[5:].strip(), []
        elif cur is not None:
            buf.append(line)
    if cur is not None and cur != "end":
        out[cur] = "\n".join(buf).strip("\n")
    out.pop("end", None)
    return out


# ---------------------------------------------------------------- the Plesk server: local or through a command

class LocalHost(object):
    """Collector running on the Plesk server itself."""
    kind = "python"

    def sh(self, script, args=(), stdin=None, timeout=600):
        try:
            p = subprocess.Popen(["/bin/sh", "-c", script, "sh"] + list(args), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = p.communicate(stdin, timeout=timeout)
            return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 - any failure is "no answer"
            return 1, "", str(e)

    def decrypt(self, items):
        """items: {id: sym value} -> {id: plaintext or None}"""
        try:
            with open(SECRET_KEY, "rb") as f:
                key = f.read()
        except OSError:
            log("cannot read %s: sym passwords stay unknown" % SECRET_KEY)
            key = b""
        return {i: decrypt_sym(v, key) for i, v in items.items()}


class RemoteHost(LocalHost):
    """Collector running on the new server: each script goes through CMD... (ssh root@old)."""
    kind = "shell"

    def __init__(self, prefix):
        self.prefix = list(prefix)

    def sh(self, script, args=(), stdin=None, timeout=600):
        line = "sh -c %s sh %s" % (shlex.quote(script), " ".join(shlex.quote(a) for a in args))
        try:
            p = subprocess.Popen(self.prefix + [line], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = p.communicate(stdin, timeout=timeout)
            return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            return 1, "", str(e)

    def decrypt(self, items):
        lines = []
        for i, v in items.items():
            p = split_sym(v)
            if p:
                lines.append("%s %s %s" % (i, base64.b64encode(p[0]).decode(), base64.b64encode(p[1]).decode()))
        out = {i: None for i in items}
        if not lines:
            return out
        rc, text, _ = self.sh(DECRYPT_SH, stdin=("\n".join(lines) + "\n").encode())
        for line in text.splitlines():
            f = line.split()
            if len(f) == 2 and f[0] in out:
                try:
                    out[f[0]] = clean_plaintext(binascii.unhexlify(f[1]))
                except (binascii.Error, ValueError):
                    pass
        return out


def query(host, sqls, errors, name, optional):
    for sql in sqls:
        rc, out, err = host.sh(SQL_SH, [sql], timeout=300)
        if rc == 0:
            return parse_tsv(out)
        last = (err.strip().splitlines() or ["exit %d" % rc])[-1]
    errors.append("%s: %s%s" % (name, last, "" if optional else " (required)"))
    return [] if optional else None


# ---------------------------------------------------------------- shared helpers (collect and map)

def slugify(s):
    """Same as the API's util::slugify: "example.com" -> "example-com" (50 chars max)."""
    out = ""
    for c in s.lower():
        if ord(c) < 128 and c.isalnum():
            out += c
        elif out and not out.endswith("-"):
            out += "-"
    return out.strip("-")[:50].strip("-")


def as_int(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def is_true(v):
    return str(v or "").strip().lower() == "true"


def subs_set(subs):
    return {s.strip().lower().rstrip(".") for s in (subs or "").split(",") if s.strip()}


def subscription_root(dom, domains):
    """The subscription (main) domain row a domain belongs to."""
    seen = set()
    while dom and dom["id"] not in seen:
        seen.add(dom["id"])
        up = as_int(dom.get("webspace_id")) or as_int(dom.get("parentDomainId"))
        if not up or str(up) not in domains:
            return dom
        dom = domains[str(up)]
    return dom


def in_scope(domains, subs):
    """ids (str) of the domains to migrate: all, or those of the subscriptions named in subs."""
    want = subs_set(subs)
    out = set()
    for i, d in domains.items():
        if not want:
            out.add(i)
            continue
        root = subscription_root(d, domains)
        if (root.get("name") or "").lower() in want or (root.get("displayName") or "").lower() in want:
            out.add(i)
    return out


def index(rows, key="id"):
    return {str(r[key]): r for r in rows or [] if r.get(key) is not None}


def site_candidates(t, scope):
    """Hosted domains (htype vrt_hst with a hosting row) in scope, sorted by name."""
    domains, hosting = index(t.get("domains")), index(t.get("hosting"), "dom_id")
    out = []
    for i in sorted(scope, key=lambda x: (domains[x].get("name") or "")):
        d = domains[i]
        if d.get("htype") == "vrt_hst" and i in hosting and (hosting[i].get("www_root") or "").startswith("/"):
            out.append((d, hosting[i]))
    return out


def site_dirs(cands, sys_users):
    """{dom_id: (base_dir, web_root, warnings)}: the folder copied is the first folder under the subscription
    home that holds the document root (httpdocs/public -> base httpdocs, web root public), unless that folder is
    shared with another site; then the document root itself."""
    roots = {d["id"]: h["www_root"].rstrip("/") for d, h in cands}
    out = {}
    for d, h in cands:
        root = roots[d["id"]]
        home = ((sys_users.get(str(h.get("sys_user_id"))) or {}).get("home") or "").rstrip("/")
        base, web, warns = root, "", []
        if home and root.startswith(home + "/"):
            first = home + "/" + root[len(home) + 1:].split("/")[0]
            others = [r for k, r in roots.items() if k != d["id"]]
            if first != root and not any(r == first or r.startswith(first + "/") for r in others):
                base, web = first, root[len(first) + 1:]
        for k, r in roots.items():
            if k != d["id"] and base.startswith(r + "/"):
                warns.append("its folder %s lies inside the folder of another site (%s): those files are copied twice" % (base, r))
        out[d["id"]] = (base, web, warns)
    return out


def conf_dir(psa_conf, domain):
    vhosts = "/var/www/vhosts"
    for line in (psa_conf or "").splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] == "HTTPD_VHOSTS_D":
            vhosts = f[1].rstrip("/")
    return "%s/system/%s/conf" % (vhosts, domain)


def mailnames_dir(psa_conf):
    for line in (psa_conf or "").splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] == "PLESK_MAILNAMES_D":
            return f[1].rstrip("/")
    return "/var/qmail/mailnames"


# ---------------------------------------------------------------- collect

def collect(host, subs=""):
    errors = []
    t = {}
    for name, sqls, optional in QUERIES:
        rows = query(host, sqls, errors, name, optional)
        if rows is None:
            raise SystemExit("inventory: cannot read the psa database (%s). Is this a Plesk server, run as root?" % "; ".join(errors))
        t[name] = rows
    domains = index(t["domains"])
    scope = in_scope(domains, subs)
    hosting = index(t["hosting"], "dom_id")

    # accounts of the FTP/SSH and database users in scope (never mail accounts)
    sys_ids = {str(h.get("sys_user_id")) for i, h in hosting.items() if i in scope}
    sys_ids |= {str(f.get("sys_user_id")) for f in t["ftp_users"] if str(f.get("dom_id")) in scope}
    db_ids = {str(d["id"]) for d in t["databases"] if str(d.get("dom_id")) in scope}
    acc_ids = {str(u.get("account_id")) for u in index(t["sys_users"]).values() if str(u["id"]) in sys_ids}
    acc_ids |= {str(u.get("account_id")) for u in t["db_users"] if str(u.get("db_id")) in db_ids}
    acc_ids = sorted(a for a in acc_ids if a.isdigit() and a != "0")
    accounts = {}
    if acc_ids:
        rows = query(host, ["SELECT id, type, password FROM accounts WHERE id IN (%s)" % ",".join(acc_ids)], errors, "accounts", True)
        sym = {str(r["id"]): r.get("password") for r in rows if (r.get("type") or "").lower() == "sym"}
        plain = host.decrypt(sym) if sym else {}
        for r in rows:
            typ = (r.get("type") or "plain").lower()
            pw = r.get("password")
            a = {"type": typ, "password": None, "hash": None}
            if typ == "sym":
                a["password"] = plain.get(str(r["id"]))
            elif typ == "crypt":
                a["hash"] = pw
            else:
                a["password"] = pw
            accounts[str(r["id"])] = a
        failed = [i for i in sym if not plain.get(i)]
        if failed:
            errors.append("accounts: %d encrypted password(s) could not be decrypted" % len(failed))

    rc, out, _ = host.sh(HOST_SH, timeout=120)
    hs = sections(out)

    cands = site_candidates(t, scope)
    dirs = site_dirs(cands, index(t["sys_users"]))
    probes = {}
    for d, h in cands:
        base, _, _ = dirs[d["id"]]
        rc, out, _ = host.sh(SITE_SH, [h["www_root"].rstrip("/"), base, conf_dir(hs.get("psa_conf"), d["name"])], timeout=1800)
        probes[d["id"]] = sections(out)

    return {"collector": host.kind, "collected_at": int(time.time()), "subscriptions": subs or "",
            "tables": t, "accounts": accounts, "host": hs, "probes": probes, "errors": errors}


# ---------------------------------------------------------------- map: PHP

def php_version_of(handler_id, handlers=None, vendor=None):
    """(version, warning) of a hosting.php_handler_id."""
    h = (handler_id or "").strip()
    m = re.match(r"^(?:plesk-|alt-)?php-?(\d)(\d{1,2})(?:-|$)", h)
    if m:
        return "%s.%s" % (m.group(1), int(m.group(2))), None
    for e in handlers or []:
        if isinstance(e, dict) and str(e.get("id")) == h:
            for k in ("fullVersion", "version", "displayname", "display_name", "path"):
                mm = re.search(r"(\d)\.(\d{1,2})", str(e.get(k) or ""))
                if mm:
                    return "%s.%s" % (mm.group(1), mm.group(2)), None
    if h in ("fpm", "module", "fastcgi", "cgi", "php-fpm", "") and vendor:
        mm = re.search(r"PHP (\d)\.(\d{1,2})", vendor)
        if mm:
            return "%s.%s" % (mm.group(1), mm.group(2)), None
    return DEFAULT_PHP, "PHP handler %r not recognised: PHP %s chosen, check the site" % (h, DEFAULT_PHP)


def php_handlers(text):
    try:
        v = json.loads(text or "[]")
    except ValueError:
        return []
    if isinstance(v, dict):
        v = v.get("handlers") or list(v.values())
    return v if isinstance(v, list) else []


# ---------------------------------------------------------------- map: DNS

def fqdn(v):
    v = (v or "").strip()
    return v if v.endswith(".") or not v else v + "."


def quote_txt(v):
    v = v or ""
    if v.startswith('"'):
        return v
    chunks = [v[i:i + 250] for i in range(0, len(v), 250)] or [""]
    return " ".join('"%s"' % c.replace("\\", "\\\\").replace('"', '\\"') for c in chunks)


def render_record(r):
    """One dns_recs row -> BIND line, or None (PTR, Plesk placeholders...)."""
    t = (r.get("type") or "").upper()
    host, val, opt = fqdn(r.get("host")), (r.get("val") or "").strip(), (r.get("opt") or "").strip()
    if t not in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "CAA", "TLSA", "HTTPS", "DS") or not host or (not val and t != "TXT"):
        return None
    if t == "MX":
        rdata = "%d %s" % (as_int(opt, 10), fqdn(val))
    elif t in ("CNAME", "NS"):
        rdata = fqdn(val)
    elif t == "TXT":
        rdata = quote_txt(val)
    elif t == "SRV":
        o = opt.split()
        if len(val.split()) == 4:
            rdata = val
        elif len(o) == 3 and all(x.isdigit() for x in o):
            rdata = "%s %s %s %s" % (o[0], o[1], o[2], fqdn(val))
        else:
            return None
    elif t == "CAA":
        if re.match(r"^\d+\s+\S+\s+\S", val):
            rdata = val
        else:
            o = opt.split()
            flags, tag = (o[0], o[1]) if len(o) == 2 else ("0", o[0] if o else "issue")
            rdata = '%s %s "%s"' % (flags, tag, val.strip('"'))
    else:
        rdata = val
    ttl = as_int(r.get("ttl"), 0)
    return "%s%s IN %s %s" % (host, " %d" % ttl if ttl > 0 else "", t, rdata)


def render_zone(zone, recs):
    name = (zone.get("name") or "").rstrip(".").lower()
    email = (zone.get("email") or "hostmaster@" + name).strip()
    local, _, dom = email.partition("@")
    rname = "%s.%s." % (local.replace(".", "\\."), dom.rstrip(".") or name) if dom else fqdn(email)
    serial = as_int(zone.get("serial"), 0) or int(time.time())
    lines = ["; zone %s exported from Plesk by Neximus Cockpit's migrate-plesk.sh" % name,
             "$ORIGIN %s." % name, "$TTL %d" % (as_int(zone.get("ttl"), 86400) or 86400),
             "@ IN SOA ns1.%s. %s %d %d %d %d %d" % (name, rname, serial, as_int(zone.get("refresh"), 10800),
                                                    as_int(zone.get("retry"), 3600), as_int(zone.get("expire"), 604800),
                                                    as_int(zone.get("minimum"), 10800))]
    for r in recs:
        line = render_record(r)
        if line:
            lines.append(line)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- map: cron

def rewrite_cron(cmd, sites, owner, home="", chroot=False):
    """(command, notes): /opt/plesk/php/X.Y/bin/php -> /usr/bin/phpX.Y, paths inside a site folder -> the new
    site folder. sites: [(old base_dir, slug)]. chroot: the user's shell is Plesk's chrooted shell, absolute
    paths in the job are relative to the subscription home."""
    notes = []
    out = re.sub(r"/opt/plesk/php/(\d+\.\d+)/bin/php(?:-cgi)?(?![\w.-])", r"/usr/bin/php\1", cmd or "")
    bases = sorted(((b.rstrip("/"), s) for b, s in sites if b), key=lambda x: -len(x[0]))
    new_of = lambda slug: "/var/www/users/%s/sites/%s" % (owner, slug)
    for base, slug in bases:
        out = re.sub(re.escape(base) + r"(?=$|[/\s'\";&|)<>])", new_of(slug), out)
    if chroot and home:
        home = home.rstrip("/")

        def chrooted(m):
            p = m.group(2)
            full = home + p
            for base, slug in bases:
                if full == base or full.startswith(base + "/"):
                    return m.group(1) + new_of(slug) + full[len(base):]
            return m.group(0)
        out = re.sub(r"(^|[\s'\"=])(/(?!var/www/|usr/|bin/|opt/|etc/|tmp/|dev/)[^\s'\";&|)<>]+)", chrooted, out)
    if re.search(r"/var/www/vhosts/", out):
        notes.append("still uses a path under /var/www/vhosts that is not a migrated site folder: fix it")
    if re.search(r"/opt/plesk|/usr/local/psa|\bplesk\b", out):
        notes.append("calls a Plesk tool: fix it")
    return out, notes


# ---------------------------------------------------------------- map: certificates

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
    info = {"not_after": None, "domains": [], "cn": None}
    try:
        p = subprocess.Popen(["openssl", "x509", "-noout", "-enddate", "-subject", "-ext", "subjectAltName"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out = p.communicate(pem.encode(), timeout=30)[0].decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return info
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("notAfter="):
            info["not_after"] = parse_date(line[len("notAfter="):])
        elif line.startswith("subject="):
            m = re.search(r"CN\s*=\s*([^,/]+)", line)
            info["cn"] = m.group(1).strip().lower() if m else None
        elif "DNS:" in line:
            info["domains"] = [d.strip()[4:].lower() for d in line.split(",") if d.strip().startswith("DNS:")]
    if not info["domains"] and info["cn"]:
        info["domains"] = [info["cn"]]
    return info


def covers(cert_domains, domain):
    for c in cert_domains:
        if c == domain or (c.startswith("*.") and domain.count(".") == c.count(".") and domain.endswith(c[1:])):
            return True
    return False


# ---------------------------------------------------------------- map

def server_names(text, domain):
    names = []
    for line in (text or "").splitlines():
        for n in line.replace(";", " ").split()[1:]:
            n = n.strip().lower().rstrip(".")
            if not n or n == "_" or n.startswith(("ipv4.", "ipv6.", "~")) or re.match(r"^[0-9.:\[\]]+$", n):
                continue
            if n not in names:
                names.append(n)
    return names


# front-controller rules of WordPress/Laravel/...: Cockpit's try_files does the same
BORING_HTACCESS = re.compile(r"^(rewriterule\s+(\^index\\\.php\$\s+-|\.\s+/?index\.php|\^\s+index\.php|\.\*\s+-\s+\[e=http_authorization"
                             r"|\^\(\.\*\)/\$\s+/\$1|\^\s+%1)|options\b)")


def htaccess_warning(text):
    if not (text or "").strip():
        return None
    files, kinds = [], set()
    for line in text.splitlines():
        if line.startswith("## "):
            files.append(line[3:] or "/.htaccess")
            continue
        low = line.strip().lower()
        if BORING_HTACCESS.match(low):
            continue
        if low.startswith(("rewriterule", "redirect")):
            kinds.add("rewrites/redirects")
        elif low.startswith(("deny", "allow from", "require", "order", "authtype", "authuserfile", "<files")):
            kinds.add("access rules")
        elif low.startswith("php_"):
            kinds.add("php_value/php_flag")
        elif low:
            kinds.add("other Apache directives")
    if not kinds:
        return None
    return ".htaccess (%s) uses %s: nginx ignores .htaccess, convert these by hand (Cockpit rewrite / PHP settings)" % (
        ", ".join(files[:5]) + (" ..." if len(files) > 5 else ""), ", ".join(sorted(kinds)))


def directives(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "}", "##")):
            continue
        w = re.split(r"[\s{;]", line, maxsplit=1)[0]
        if w and w not in out:
            out.append(w)
    return out


def public_ips(*texts):
    out = []
    for text in texts:
        for v in (text or "").split():
            try:
                ip = ipaddress.ip_address(v.strip())
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                continue
            if str(ip) not in out:
                out.append(str(ip))
    return out


def os_release(text):
    d = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"')
    return {"id": d.get("ID"), "version": d.get("VERSION_ID"), "name": d.get("PRETTY_NAME"), "codename": d.get("VERSION_CODENAME")}


def build(raw, owner="andi", subs=None, dns_dir=None, now=None):
    now = now or int(time.time())
    subs = raw.get("subscriptions") if subs is None else subs
    t = raw["tables"]
    hs = raw.get("host") or {}
    probes = raw.get("probes") or {}
    accounts = raw.get("accounts") or {}
    domains = index(t.get("domains"))
    hosting = index(t.get("hosting"), "dom_id")
    sys_users = index(t.get("sys_users"))
    scope = in_scope(domains, subs)
    top = []                                     # inventory-level warnings (printed by the script's plan)
    secrets = {"databases": {}, "ftp": {}, "certs": {}}
    handlers = php_handlers(hs.get("php_handlers"))
    for e in raw.get("errors") or []:
        top.append("collector: %s" % e)

    aliases_of = {}
    for a in t.get("domain_aliases") or []:
        aliases_of.setdefault(str(a.get("dom_id")), []).append(a)
    prot = {}
    for p in t.get("protected_dirs") or []:
        prot.setdefault(str(p.get("dom_id")), []).append(p.get("path") or "/")

    # certificates used by the sites in scope
    cert_rows = index(t.get("certificates"))
    certs, cert_name = [], {}
    for cid, c in sorted(cert_rows.items(), key=lambda x: as_int(x[0])):
        used = any(i in scope and is_true(h.get("ssl")) and str(h.get("certificate_id")) == cid for i, h in hosting.items())
        if not used or not (c.get("cert") and c.get("pvt_key")):
            continue
        # the id comes from the old server: only its digits go into the name (a folder under certs/ on this server)
        name = ("%s-%s" % (slugify(c.get("name") or "cert")[:40].strip("-") or "cert", re.sub(r"[^0-9]", "", str(cid))[:12] or "0"))
        pem = c["cert"].strip() + "\n"
        chain = pem + ((c.get("ca_cert") or "").strip() + "\n" if (c.get("ca_cert") or "").strip() else "")
        info = cert_info(pem)
        certs.append({"name": name, "slug": name, "domains": info["domains"], "not_after": info["not_after"],
                      "expired": bool(info["not_after"] and info["not_after"] < now),
                      "expires_in_days": (info["not_after"] - now) // 86400 if info["not_after"] else None,
                      "plesk_name": c.get("name")})
        secrets["certs"][name] = {"fullchain": chain, "privkey": c["pvt_key"].strip() + "\n"}
        cert_name[cid] = name
    cert_by_name = {c["name"]: c for c in certs}

    # sites
    cands = site_candidates(t, scope)
    dirs = site_dirs(cands, sys_users)
    sites, slugs = [], set()
    for d, h in cands:
        i, name = d["id"], (d.get("name") or "").lower()
        pr = probes.get(i) or {}
        warns = list(dirs[i][2])
        base, web = dirs[i][0], dirs[i][1]
        names = server_names(pr.get("server_names"), name)
        if not names:
            names = [name] + ([] if as_int(d.get("parentDomainId")) else ["www." + name])
        for a in aliases_of.get(i, []):
            an = (a.get("name") or "").lower()
            if an and is_true(a.get("web")):
                for n in (an, "www." + an):
                    if n not in names and (n == an or not names or "www." + name in names):
                        names.append(n)
        if name in names:
            names.remove(name)
        names.insert(0, name)
        php = is_true(h.get("php"))
        version, w = php_version_of(h.get("php_handler_id"), handlers, hs.get("vendor_php")) if php else (None, None)
        if w:
            warns.append(w)
        if version and as_int(version.split(".")[0]) * 10 + as_int(version.split(".")[1]) < 74:
            warns.append("PHP %s is end-of-life: check the application on a newer PHP" % version)
        ssl = is_true(h.get("ssl")) and str(h.get("certificate_id")) in cert_name
        cert = cert_name.get(str(h.get("certificate_id"))) if ssl else None
        if is_true(h.get("ssl")) and not cert and as_int(h.get("certificate_id")):
            warns.append("its certificate (#%s) could not be read: HTTP only until `certs` issues one" % h.get("certificate_id"))
        if cert:
            c = cert_by_name[cert]
            missing = [n for n in names if not covers(c["domains"], n)]
            if missing:
                warns.append("certificate %s does not cover %s: re-issued by `certs`" % (cert, ", ".join(missing)))
            if c["expired"]:
                warns.append("certificate %s expired" % cert)
        hw = htaccess_warning(pr.get("htaccess"))
        if hw:
            warns.append(hw)
        nd = directives(pr.get("nginx_extra"))
        if nd:
            warns.append("additional nginx directives in Plesk (%s): add them by hand if still needed" % ", ".join(nd[:12]))
        if (pr.get("apache_extra") or "").strip():
            warns.append("additional Apache directives (vhost.conf/vhost_ssl.conf): not carried over, convert by hand")
        legacy = [k for k in ("cgi", "perl", "python", "ssi") if is_true(h.get(k))]
        if legacy:
            warns.append("Apache %s support was on: not available on nginx" % "/".join(legacy))
        for p in prot.get(i, []):
            warns.append("password-protected directory %s: recreate it (nginx auth_basic) by hand" % p)
        markers = [m for m in (pr.get("markers") or "").splitlines() if m.strip()]
        if web:
            markers += ["parent:" + m for m in (pr.get("base_markers") or "").splitlines() if m.strip()]
        if "package.json" in markers and "index.php" not in markers and "index.html" not in markers:
            warns.append("package.json found: a Node.js app (Plesk Passenger) needs a Cockpit app/proxy by hand")
        slug = slugify(name) or "site-%s" % i
        n = 2
        while slug in slugs:
            slug = "%s-%d" % (slugify(name)[:46], n)
            n += 1
        slugs.add(slug)
        size = (pr.get("size") or "").strip()
        sites.append({
            "name": name, "slug": slug, "domains": names, "kind": "php" if php else "static",
            "root": h["www_root"].rstrip("/"), "base_dir": base, "web_root": web, "php_version": version,
            "proxy": None, "cert": cert, "ssl": bool(cert), "force_https": bool(cert) and is_true(h.get("sslRedirect")),
            "hsts": False, "http2": True, "client_max_body_mb": None, "rewrite": "",
            "enabled": as_int(d.get("status")) == 0,
            "files": {"size_mb": as_int(size, None) if size else None, "markers": markers},
            "warnings": warns, "plesk_id": as_int(i), "subscription": (subscription_root(d, domains).get("name") or "").lower(),
        })
    site_bases = [(s["base_dir"], s["slug"]) for s in sites]

    # domains that are not migrated as sites
    fwd = index(t.get("forwarding"), "dom_id")
    for i in sorted(scope, key=lambda x: domains[x].get("name") or ""):
        d = domains[i]
        if d.get("htype") in ("std_fwd", "frm_fwd"):
            top.append("%s is a %s forwarding to %s: not migrated (make a redirect by hand)" % (
                d.get("name"), "frame" if d["htype"] == "frm_fwd" else "standard", (fwd.get(i) or {}).get("redirect") or "?"))

    # databases
    db_users = t.get("db_users") or []
    dbs, mysql_ver = [], ((t.get("mysql_version") or [{}])[0].get("version") or "")
    sizes = {r.get("name"): as_int(r.get("mb"), None) for r in t.get("db_sizes") or []}
    for r in sorted(t.get("databases") or [], key=lambda x: x.get("name") or ""):
        if str(r.get("dom_id")) not in scope:
            continue
        users = [u for u in db_users if str(u.get("db_id")) == str(r["id"])]
        default = [u for u in users if str(u.get("id")) == str(r.get("default_user_id"))]
        main = (default or users or [None])[0]
        local = (r.get("server_host") or "").strip().lower() in LOCAL_DB_HOSTS
        mysql = (r.get("type") or "mysql") == "mysql"
        sub = (subscription_root(domains[str(r["dom_id"])], domains).get("name") or "") if str(r.get("dom_id")) in domains else ""
        note = "Plesk subscription %s" % sub
        if len(users) > 1:
            note += "; users %s (all restored, Cockpit shows %s)" % (", ".join(u["login"] for u in users), main["login"])
        if not mysql:
            note = "PostgreSQL: not migrated, dump and restore it by hand; " + note
            top.append("database %s is PostgreSQL: not migrated" % r["name"])
        elif not local:
            note = "on the remote server %s: not migrated; " % r.get("server_host") + note
            top.append("database %s lives on the remote server %s: not migrated (the application keeps using it)" % (r["name"], r.get("server_host")))
        dbs.append({"name": r["name"], "engine": "mariadb" if mysql else "postgres",
                    "username": main["login"] if main else None, "note": note, "in_panel": True,
                    "remote": not (mysql and local), "users": [u["login"] for u in users],
                    "size_mb": sizes.get(r["name"]), "server": r.get("server_host")})
        if main:
            acc = accounts.get(str(main.get("account_id"))) or {}
            secrets["databases"][r["name"]] = {"username": main["login"], "password": acc.get("password")}
    db_names = {d["name"] for d in dbs if not d["remote"]}
    any_db = sorted({u["login"] for u in db_users if as_int(u.get("db_id")) == 0 and str(u.get("dom_id")) in scope})
    if any_db:
        top.append("database user(s) %s may use every database of their subscription: their grants are copied as they are" % ", ".join(any_db))
    if mysql_ver and "mariadb" not in mysql_ver.lower() and any(not d["remote"] for d in dbs):
        top.append("the Plesk server runs MySQL %s: users with caching_sha2_password are recreated from their "
                   "decrypted password (or locked when it is unknown)" % mysql_ver)
    # every user of a migrated database, for MySQL 8 accounts that MariaDB cannot take with their hash
    mig_ids = {str(r["id"]) for r in t.get("databases") or [] if r.get("name") in db_names and str(r.get("dom_id")) in scope}
    secrets["db_users"] = {}
    for u in db_users:
        acc = accounts.get(str(u.get("account_id"))) or {}
        if acc.get("password") and str(u.get("db_id")) in mig_ids:
            secrets["db_users"][u["login"]] = acc["password"]

    # FTP: the subscription's system user + additional FTP users
    subs_in_scope = {(subscription_root(domains[i], domains).get("name") or "").lower() for i in scope}
    ftp, seen = [], set()
    entries = []
    for i, h in sorted(hosting.items(), key=lambda x: as_int(x[0])):
        d = domains.get(i)
        if i in scope and d and not as_int(d.get("webspace_id")) and not as_int(d.get("parentDomainId")):
            entries.append((h.get("sys_user_id"), d, "main FTP/SSH user of the subscription %s" % d.get("name")))
    for f in t.get("ftp_users") or []:
        d = domains.get(str(f.get("dom_id")))
        if d and str(d["id"]) in scope:
            entries.append((f.get("sys_user_id"), d, "additional FTP account of %s" % d.get("name")))
    for uid, d, note in entries:
        u = sys_users.get(str(uid))
        if not u or u["login"] in seen:
            continue
        seen.add(u["login"])
        acc = accounts.get(str(u.get("account_id"))) or {}
        home = (u.get("home") or "").rstrip("/")
        path = home
        if not any(home == b or home.startswith(b + "/") for b, _ in site_bases):
            main = [s for s in sites if s["plesk_id"] == as_int(d["id"])]
            if len(subs_in_scope) > 1 and main:
                # several subscriptions share one Cockpit owner: the owner's home would open every one of them
                path = main[0]["base_dir"]
                note += "; was %s (the subscription root): limited to the site folder %s, because the owner's home " \
                        "holds other subscriptions too" % (home, path)
            else:
                note += "; its folder %s is the subscription root: it opens the owner's home" % home
        ftp.append({"login": u["login"], "path": path, "enabled": as_int(d.get("status")) == 0, "note": note})
        h = acc.get("hash")
        secrets["ftp"][u["login"]] = {"hash": h if h and CRYPT_RE.match(h) else None, "password": acc.get("password")}
        if not acc.get("password") and not secrets["ftp"][u["login"]]["hash"]:
            top.append("FTP %s: password unknown (%s): set a new one in Cockpit" % (u["login"], acc.get("type") or "no account"))

    # cron
    cron = []
    for c in sorted(t.get("scheduled_tasks") or [], key=lambda x: as_int(x.get("id"))):
        u = sys_users.get(str(c.get("sysUserId")))
        login = c.get("sysUserLogin") or (u or {}).get("login") or "root"
        label = "plesk-%s %s" % (c.get("id"), (c.get("description") or c.get("command") or "").strip().replace("\n", " ")[:60])
        if login == "root" or not u:
            top.append("cron %s of %s (server administrator): not migrated, recreate it by hand if needed" % (label.strip(), login))
            continue
        if str(u["id"]) not in {str(h.get("sys_user_id")) for i, h in hosting.items() if i in scope} and \
                login not in {f["login"] for f in ftp}:
            continue
        typ = (c.get("type") or "exec").lower()
        if typ != "exec":
            top.append("cron %s of %s is a Plesk '%s' task (%s): recreate it as a command by hand" % (
                label.strip(), login, typ, (c.get("command") or "").strip()[:80]))
            continue
        cmd = " ".join(x for x in ((c.get("command") or "").strip(), (c.get("arguments") or "").strip()) if x)
        new, notes = rewrite_cron(cmd, site_bases, owner, u.get("home") or "", "chroot" in (u.get("shell") or ""))
        fields = [(c.get(k) or "").strip() for k in ("minute", "hour", "dayOfMonth", "month", "dayOfWeek")]
        cron.append({"name": label.strip(), "schedule": " ".join(fields) if all(fields) else None, "type": "exec",
                     "command": new, "enabled": as_int(c.get("isActive")) == 1, "aapanel_internal": False,
                     "plesk_user": login, "original": cmd, "notes": notes})
        for n in notes:
            top.append("cron %s: %s" % (label.strip(), n))

    # mail
    mailnames = mailnames_dir(hs.get("psa_conf"))
    mail_rows = [m for m in t.get("mail") or [] if str(m.get("dom_id")) in scope and str(m.get("dom_id")) in domains]
    redirs, malias = {}, {}
    for r in t.get("mail_redir") or []:
        redirs.setdefault(str(r.get("mn_id")), []).append((r.get("address") or "").strip().lower())
    for r in t.get("mail_aliases") or []:
        malias.setdefault(str(r.get("mn_id")), []).append((r.get("alias") or "").strip().lower())
    boxes, aliases, mdomains = [], [], {}
    for m in sorted(mail_rows, key=lambda x: (as_int(x.get("dom_id")), x.get("mail_name") or "")):
        dom = (domains[str(m["dom_id"])].get("name") or "").lower()
        addr = "%s@%s" % ((m.get("mail_name") or "").lower(), dom)
        # the address becomes /www/vmail/<domain>/<local> here: ".", "..", dots at either end are refused
        if not MAIL_LOCAL.match((m.get("mail_name") or "").lower()) or not MAIL_DOMAIN.match(dom):
            top.append("mail %r skipped: address not supported" % addr)
            continue
        box = is_true(m.get("postbox"))
        if box:
            q = as_int(m.get("mbox_quota"), -1)
            boxes.append({"address": addr, "full_name": (m.get("description") or "").strip(),
                          "quota_mb": 0 if q <= 0 else (q + 1048575) // 1048576, "active": True,
                          "source_maildir": "%s/%s/%s/Maildir" % (mailnames, dom, (m.get("mail_name") or "").lower())})
        targets = [a for a in redirs.get(str(m["id"]), []) if a]
        if is_true(m.get("mail_group")) and targets:
            aliases.append({"address": addr, "goto": ([addr] if box else []) + [a for a in targets if a != addr], "active": True})
        for al in malias.get(str(m["id"]), []):
            if al:
                aliases.append({"address": "%s@%s" % (al, dom), "goto": [addr], "active": True})
        if is_true(m.get("autoresponder")):
            top.append("mail %s has an autoresponder: not migrated, set it again" % addr)
        if box or targets or malias.get(str(m["id"])):
            md = mdomains.setdefault(dom, {"domain": dom, "mailboxes": 0, "aliases": 0})
            md["mailboxes"] += 1 if box else 0
    for a in aliases:
        mdomains[a["address"].split("@", 1)[1]]["aliases"] += 1
    # domain aliases that receive mail: every address of the main domain exists there too
    for i in sorted(scope):
        dom = (domains[i].get("name") or "").lower()
        if dom not in mdomains:
            continue
        for a in aliases_of.get(i, []):
            an = (a.get("name") or "").lower()
            if not an or not is_true(a.get("mail")) or an in mdomains:
                continue
            addrs = sorted({b["address"] for b in boxes if b["address"].endswith("@" + dom)} |
                           {x["address"] for x in aliases if x["address"].endswith("@" + dom)})
            md = mdomains.setdefault(an, {"domain": an, "mailboxes": 0, "aliases": 0, "alias_of": dom})
            for x in addrs:
                aliases.append({"address": x.split("@")[0] + "@" + an, "goto": [x], "active": True})
                md["aliases"] += 1
    for ml in t.get("mail_lists") or []:
        if str(ml.get("dom_id")) in scope and str(ml.get("dom_id")) in domains:
            top.append("mailing list %s@%s (Mailman): not migrated" % (ml.get("name"), domains[str(ml["dom_id"])].get("name")))
    if boxes:
        top.append("every mailbox gets a NEW password (written to mail-passwords.txt at import): hand them to the users")

    # DNS
    zones_by_id = index(t.get("dns_zone"))
    recs_by_zone = {}
    for r in t.get("dns_recs") or []:
        recs_by_zone.setdefault(str(r.get("dns_zone_id")), []).append(r)
    zone_ids = []
    for i in sorted(scope):
        zone_ids.append(str(domains[i].get("dns_zone_id")))
        zone_ids += [str(a.get("dns_zone_id")) for a in aliases_of.get(i, []) if is_true(a.get("dns"))]
    zone_list, zone_files = [], {}
    names = {(zones_by_id[z].get("name") or "").rstrip(".").lower() for z in zone_ids if z in zones_by_id}
    for z in sorted(set(zone_ids), key=lambda x: (zones_by_id.get(x) or {}).get("name") or ""):
        zr = zones_by_id.get(z)
        if not zr or (zr.get("type") or "master") != "master":
            continue
        zn = (zr.get("name") or "").rstrip(".").lower()
        if not zn or any(zn.endswith("." + other) for other in names):
            continue          # a subdomain's own zone: its records are in the parent zone
        recs = sorted(recs_by_zone.get(z, []), key=lambda r: ((r.get("type") or ""), (r.get("host") or "")))
        zone_list.append({"name": zn, "records": len(recs), "enabled": as_int(zr.get("status")) == 0})
        if dns_dir:
            path = os.path.join(dns_dir, "%s.db" % zn)
            with open(path, "w") as f:
                f.write(render_zone(zr, recs))
            zone_files[zn] = os.path.abspath(path)
        if as_int(zr.get("status")) != 0:
            top.append("DNS zone %s is switched off in Plesk: its DNS is hosted elsewhere, do not copy it blindly" % zn)

    version_file = (hs.get("version") or "").split()
    inventory = {
        "version": 1,
        "generated_at": now,
        "source": {"hostname": (hs.get("hostname") or "").strip() or None, "panel": "plesk",
                   "panel_version": version_file[0] if version_file else None, "os": os_release(hs.get("os")),
                   "ips": public_ips(hs.get("ips"), " ".join("%s %s" % (r.get("ip_address") or "", r.get("public_ip_address") or "")
                                                            for r in t.get("ip_addresses") or [])),
                   "collector": raw.get("collector"), "mysql_version": mysql_ver or None},
        "subscriptions": sorted({(subscription_root(domains[i], domains).get("name") or "").lower() for i in scope}),
        "sites": sites,
        "certs": certs,
        "databases": dbs,
        "ftp": ftp,
        "cron": cron,
        "stacks": [],
        "mail": {"installed": bool(boxes or aliases), "domains": sorted(mdomains.values(), key=lambda x: x["domain"]),
                 "mailboxes": boxes, "aliases": aliases, "mailnames_dir": mailnames},
        "dns": {"zone_files": zone_files, "zones": zone_list, "running": bool(zone_list)},
        "panel_sites_without_vhost": [],
        "warnings": top,
    }
    want = subs_set(subs)
    missing = sorted(want - set(inventory["subscriptions"]))
    if missing:
        top.append("subscription(s) not found in Plesk: %s" % ", ".join(missing))
    return {"inventory": inventory, "secrets": secrets}


# ---------------------------------------------------------------- users.sql (on the new server)

USER_NAME = re.compile(r"^[A-Za-z0-9_.@$-]{1,80}$")
USER_HOST = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")
SHOW_CREATE = re.compile(r"^CREATE USER (?:IF NOT EXISTS )?[`'](?P<u>[^`']+)[`']@[`'](?P<h>[^`']+)[`'](?P<rest>.*)$")
NATIVE = re.compile(r"\bIDENTIFIED (?:BY PASSWORD|WITH '?mysql_native_password'? AS|VIA '?mysql_native_password'? USING) '(\*[0-9A-Fa-f]{40})'")
SHA2 = re.compile(r"\bIDENTIFIED WITH '?(?:caching_sha2_password|sha256_password)'?")


def users_sql(text, dbs):
    """SHOW CREATE USER / SHOW GRANTS output of the Plesk MySQL (untrusted: it comes from the old server) -> MariaDB
    statements built from parsed, checked fields only: CREATE USER with a native hash (or ACCOUNT LOCK for MySQL 8
    caching_sha2 accounts: their password is set afterwards), GRANTs of database privileges on the migrated
    databases. Returns (sql, [(user, host)] locked, warnings)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import inventory_cpanel as ic  # noqa: E402 (new server only; the collector never needs it)
    grants, warns = ic.parse_grants("\n".join(l for l in text.splitlines() if l.strip().upper().startswith("GRANT ")), None, sorted(dbs))
    auth = {}
    for line in text.splitlines():
        m = SHOW_CREATE.match(line.strip().rstrip(";"))
        if not m:
            continue
        key, rest = (m.group("u"), m.group("h")), m.group("rest")
        n = NATIVE.search(rest)
        auth[key] = ("native", n.group(1).upper()) if n else ("locked", None) if SHA2.search(rest) else ("unknown", None)
    for key, e in grants.items():
        if key not in auth and e.get("hash") and ic.NATIVE_HASH.match(e["hash"]):
            auth[key] = ("native", e["hash"].upper())     # MariaDB 5.5: the hash is on the GRANT line
    lines, locked = [], []
    for (u, h) in sorted(auth):
        kind, hsh = auth[(u, h)]
        if not USER_NAME.match(u or "") or not USER_HOST.match(h or ""):
            warns.append("database user %r@%r: odd name, not migrated" % (u, h))
            continue
        if kind == "native":
            lines.append("CREATE USER '%s'@'%s' IDENTIFIED BY PASSWORD '%s';" % (u, h, hsh))
        elif kind == "locked":
            lines.append("CREATE USER '%s'@'%s' ACCOUNT LOCK;" % (u, h))
            locked.append((u, h))
        else:
            warns.append("database user %s@%s: password stored in a way MariaDB cannot use: not migrated, set one in Cockpit" % (u, h))
            continue
        seen = []
        for g in (grants.get((u, h)) or {}).get("grants", []):
            if g in seen:
                continue
            seen.append(g)
            privs, db, table = g
            lines.append("GRANT %s ON `%s`.%s TO '%s'@'%s';" % (privs, db.replace("`", "``"), "*" if table is None else "`%s`" % table.replace("`", "``"), u, h))
    return "\n".join(lines) + ("\n" if lines else ""), locked, warns


# ---------------------------------------------------------------- CLI

def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.stdout.write(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    opts = {"--subscriptions": "", "--owner": "andi", "--dns-dir": None, "--dbs": ""}
    pos, prefix = [], []
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            prefix = rest[i + 1:]
            break
        if a in opts:
            opts[a] = rest[i + 1]
            i += 2
            continue
        pos.append(a)
        i += 1
    if cmd == "collect":
        raw = collect(LocalHost(), opts["--subscriptions"])
    elif cmd == "collect-via":
        if not prefix:
            raise SystemExit("collect-via needs -- CMD... (e.g. -- ssh root@old)")
        raw = collect(RemoteHost(prefix), opts["--subscriptions"])
    elif cmd == "users-sql":
        if not pos:
            raise SystemExit("users-sql RAW.txt --dbs a,b")
        with open(pos[0], errors="replace") as f:
            sql, locked, warns = users_sql(f.read(), {d for d in opts["--dbs"].split(",") if d})
        sys.stdout.write(sql)
        for u, h in locked:
            sys.stderr.write("LOCKED\t%s\t%s\n" % (u, h))
        for w in warns:
            sys.stderr.write("warn\t%s\n" % w)
        return 0
    elif cmd == "map":
        if not pos:
            raise SystemExit("map RAW.json")
        with open(pos[0]) as f:
            raw = json.load(f)
        if opts["--dns-dir"]:
            os.makedirs(opts["--dns-dir"], exist_ok=True)
        out = build(raw, opts["--owner"], opts["--subscriptions"] or raw.get("subscriptions") or "", opts["--dns-dir"])
        json.dump(out, sys.stdout, indent=1)
        sys.stdout.write("\n")
        return 0
    else:
        raise SystemExit("unknown command %s (collect | collect-via | map)" % cmd)
    json.dump(raw, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
