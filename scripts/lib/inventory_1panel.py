#!/usr/bin/env python3
"""1Panel (v1.10 and v2.x) inventory for the Neximus Cockpit migration.

Runs ON the 1Panel server as root (locally, or piped over SSH: `ssh root@host python3 - < inventory_1panel.py`),
Python 3.6+ standard library only; decrypts 1Panel's stored passwords with the `openssl` command line tool.

Reads 1Panel's SQLite database read-only (v1: db/1Panel.db, v2: db/agent.db): websites, certificates, MySQL/MariaDB
databases, FTP accounts, cron jobs, installed apps and runtimes. Prints ONE JSON document on stdout:
{"inventory": {...}, "secrets": {...}}. "inventory" never holds a password, a hash or a private key.

Options:   --stack-root DIR   where the migration script copies app stacks on the NEW server (remote mode);
                              without it the stacks stay where they are (in-place)
Environment (tests and unusual installs):
  ONEPANEL_BASE              install base dir (the parent of "1panel"); default: BASE_DIR in /usr/local/bin/1pctl
  ONEPANEL_CTL               path of 1pctl (default /usr/local/bin/1pctl)
  ONEPANEL_NO_DOCKER=1       do not ask docker anything (mounts, ports, compose labels, database list)
  ONEPANEL_PUREFTPD_PASSWD   Pure-FTPd passwd file (default /etc/pure-ftpd/pureftpd.passwd)

Column names come from 1Panel's GORM models, never verified against every release: every query only asks for the
columns PRAGMA table_info reports, and a missing table reads as empty.
"""
import base64
import binascii
import datetime
import glob
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

try:
    from urllib.parse import quote
except ImportError:  # pragma: no cover
    from urllib import quote



def use_docker():
    return os.environ.get("ONEPANEL_NO_DOCKER") != "1"

MYSQL_KEYS = ("mysql", "mariadb")
PHP_APP_RE = re.compile(r"^php[0-9]*$")


def log(msg):
    sys.stderr.write("inventory: %s\n" % msg)


def run(cmd, stdin=None, timeout=60):
    """(returncode, stdout bytes); (-1, b"") when the command cannot run."""
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out, _ = p.communicate(stdin, timeout=timeout)
        return p.returncode, out
    except Exception:
        return -1, b""


def out_of(cmd, stdin=None, timeout=60):
    rc, out = run(cmd, stdin, timeout)
    return out.decode("utf-8", "replace") if rc == 0 else ""


def read(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except Exception:
        return ""


def slugify(s):
    """Same as the API's util::slugify: "example.com" -> "example-com" (50 chars max)."""
    out = ""
    for c in (s or "").lower():
        if ord(c) < 128 and c.isalnum():
            out += c
        elif out and not out.endswith("-"):
            out += "-"
    return out.strip("-")[:50].strip("-")


def unique(slug, taken, fallback):
    slug = slug or fallback
    s, n = slug, 2
    while s in taken:
        suffix = "-%d" % n
        s = slug[:50 - len(suffix)].rstrip("-") + suffix
        n += 1
    taken.add(s)
    return s


# ---------------------------------------------------------------- install layout

def ctl_values(path=None):
    """KEY=VALUE pairs of 1pctl (BASE_DIR, ORIGINAL_VERSION, ORIGINAL_PORT, ...)."""
    vals = {}
    for line in read(path or os.environ.get("ONEPANEL_CTL", "/usr/local/bin/1pctl")).splitlines():
        m = re.match(r"^\s*([A-Z_]+)=(.*)$", line)
        if m:
            vals[m.group(1)] = m.group(2).strip().strip("\"'")
    return vals


def find_base(base=None):
    """(base dir, 1pctl values)."""
    vals = ctl_values()
    base = base or os.environ.get("ONEPANEL_BASE") or vals.get("BASE_DIR") or "/opt"
    return base.rstrip("/") or "/", vals


def detect(data):
    """(major version 1|2, path of the hosting database) for the data dir {base}/1panel."""
    agent = os.path.join(data, "db", "agent.db")
    v1 = os.path.join(data, "db", "1Panel.db")
    if os.path.isfile(agent):
        return 2, agent
    if os.path.isfile(v1):
        return 1, v1
    return None, None


# ---------------------------------------------------------------- read-only database access

class DB(object):
    def __init__(self, path):
        self.path = path
        self.tmp = None
        self.conn = None
        c = None
        try:
            c = sqlite3.connect("file:%s?mode=ro" % quote(path), uri=True)
            c.execute("SELECT count(*) FROM sqlite_master").fetchone()
            self.conn = c
        except Exception as e:
            if c is not None:
                c.close()
            # WAL database in a folder we may not write to: read a copy of db + wal + shm
            log("read-only open of %s failed (%s): reading a copy" % (path, e))
            self.tmp = tempfile.mkdtemp(prefix="1panel-inv-")
            os.chmod(self.tmp, 0o700)
            for suf in ("", "-wal", "-shm"):
                if os.path.exists(path + suf):
                    shutil.copy2(path + suf, os.path.join(self.tmp, "db" + suf))
            self.conn = sqlite3.connect(os.path.join(self.tmp, "db"))
        self.conn.row_factory = sqlite3.Row
        self._cols = {}

    def close(self):
        try:
            self.conn.close()
        finally:
            if self.tmp:
                shutil.rmtree(self.tmp, ignore_errors=True)

    def columns(self, table):
        if table not in self._cols:
            try:
                self._cols[table] = [r[1] for r in self.conn.execute('PRAGMA table_info("%s")' % table)]
            except Exception:
                self._cols[table] = []
        return self._cols[table]

    def select(self, table, cols, where="", args=()):
        """Rows of TABLE as dicts with every name in COLS (None when the column does not exist)."""
        have = self.columns(table)
        if not have:
            return []
        use = [c for c in cols if c in have]
        if not use:
            return []
        sql = 'SELECT %s FROM "%s"' % (", ".join('"%s"' % c for c in use), table)
        if where:
            sql += " WHERE " + where
        try:
            out = []
            for r in self.conn.execute(sql, args):
                d = dict((c, None) for c in cols)
                d.update(dict(r))
                out.append(d)
            return out
        except Exception as e:
            log("query on %s failed: %s" % (table, e))
            return []

    def setting(self, key):
        r = self.select("settings", ["key", "value"], '"key" = ?', (key,))
        return r[0]["value"] if r else None


# ---------------------------------------------------------------- secrets

def aes_key(key, v2):
    k = (key or "").encode("utf-8")
    if v2 or len(k) not in (16, 24, 32):
        k = (k + b"u" * 16)[:16]
    return k


def looks_encrypted(value):
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None
    if len(raw) < 32 or len(raw) % 16:
        return None
    return raw


def decrypt(value, key, v2):
    """(plaintext, ok). 1Panel: base64(IV[16] || AES-CBC(PKCS#7(plaintext))), key = settings.EncryptKey.

    A value that is not shaped like that is returned as it is (rows written before 1Panel encrypted them).
    A value shaped like ciphertext that does not decrypt returns (None, False): a wrong password is worse than none.
    """
    if not value:
        return "", True
    raw = looks_encrypted(value)
    if raw is None:
        return value, True
    if not key:
        return None, False
    k = aes_key(key, v2)
    rc, out = run(["openssl", "enc", "-d", "-aes-%d-cbc" % (len(k) * 8), "-K", binascii.hexlify(k).decode(),
                   "-iv", binascii.hexlify(raw[:16]).decode()], stdin=raw[16:], timeout=20)
    if rc != 0:
        return None, False
    try:
        return out.decode("utf-8"), True
    except UnicodeDecodeError:
        return None, False


# ---------------------------------------------------------------- docker (optional, read-only)

def docker_json(args):
    if not use_docker():
        return None
    txt = out_of(["docker"] + args, timeout=30)
    try:
        return json.loads(txt) if txt.strip() else None
    except ValueError:
        return None


def container_info(name):
    """mounts, published ports, compose project, running state of a container (empty when docker says nothing)."""
    info = {"mounts": {}, "ports": [], "project": None, "running": None}
    if not name:
        return info
    d = docker_json(["inspect", "--type", "container", name])
    if not d:
        return info
    d = d[0]
    for m in d.get("Mounts") or []:
        if m.get("Destination"):
            info["mounts"][m["Destination"]] = m.get("Source")
    for cport, binds in ((d.get("NetworkSettings") or {}).get("Ports") or {}).items():
        for b in binds or []:
            if (b.get("HostPort") or "").isdigit():
                info["ports"].append({"container": cport, "host_ip": b.get("HostIp") or "", "host_port": int(b["HostPort"])})
    labels = (d.get("Config") or {}).get("Labels") or {}
    info["project"] = labels.get("com.docker.compose.project")
    info["running"] = bool((d.get("State") or {}).get("Running"))
    return info


def container_databases(container, engine, root_pw):
    """{name: size_mb} of every database inside a MySQL/MariaDB container (password over stdin)."""
    if not use_docker() or not container or not root_pw:
        return None
    sql = ("SELECT s.schema_name, ROUND(COALESCE(SUM(t.data_length + t.index_length), 0) / 1048576) "
           "FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema = s.schema_name "
           "GROUP BY s.schema_name")
    script = ('umask 077; f=$(mktemp) || exit 1; trap \'rm -f "$f"\' EXIT; IFS= read -r P; '
              'printf "[client]\\nuser=root\\npassword=\\"%s\\"\\n" "$P" >"$f"; '
              'B=$(command -v mariadb || command -v mysql) || exit 127; "$B" --defaults-extra-file="$f" -N -B -e "$1"')
    pw = root_pw.replace("\\", "\\\\").replace('"', '\\"')
    rc, out = run(["docker", "exec", "-i", container, "sh", "-c", script, "sh", sql],
                  stdin=(pw + "\n").encode(), timeout=60)
    if rc != 0:
        return None
    res = {}
    for line in out.decode("utf-8", "replace").splitlines():
        f = line.split("\t")
        if len(f) == 2:
            try:
                res[f[0]] = int(float(f[1]))
            except ValueError:
                res[f[0]] = None
    return res


# ---------------------------------------------------------------- small helpers

def du_mb(path):
    txt = out_of(["du", "-sm", path], timeout=600)
    try:
        return int(txt.split()[0])
    except Exception:
        return None


def site_markers(path):
    out = []
    if path and os.path.isdir(path):
        for m in ("wp-config.php", "artisan", "index.php", "index.html", "composer.json", ".user.ini", ".htaccess",
                  "config/config.inc.php", "configuration.php", "core/lib/Drupal.php", "system/core/CodeIgniter.php",
                  ".env"):
            if os.path.exists(os.path.join(path, m)):
                out.append(m)
    return out


def parse_date(s):
    s = " ".join((s or "").split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            d = datetime.datetime.strptime(s, fmt)
            return int((d - datetime.datetime(1970, 1, 1)).total_seconds())
        except ValueError:
            pass
    return None


def db_time(v):
    """GORM time column ("2026-03-01 10:00:00.123+07:00" and friends) -> unix, or None."""
    if not v:
        return None
    if isinstance(v, (int, float)):
        return int(v)
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?", str(v))
    if not m:
        return None
    d = datetime.datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    off = 0
    tz = m.group(3)
    if tz and tz != "Z":
        tz = tz.replace(":", "")
        off = (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60) * (1 if tz[0] == "+" else -1)
    return int((d - datetime.datetime(1970, 1, 1)).total_seconds()) - off


def pem_info(pem):
    """not_after + DNS names of the first certificate of a PEM chain."""
    info = {"not_after": None, "domains": [], "issuer": None}
    txt = out_of(["openssl", "x509", "-noout", "-enddate", "-issuer", "-text"], stdin=pem.encode(), timeout=20)
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("notAfter="):
            info["not_after"] = parse_date(line[len("notAfter="):])
        elif line.startswith("issuer=") and info["issuer"] is None:
            m = re.search(r"O\s*=\s*([^,]+)", line)
            info["issuer"] = m.group(1).strip() if m else line[7:].strip()
        elif "DNS:" in line:
            for d in line.split(","):
                d = d.strip()
                if d.startswith("DNS:") and d[4:].lower() not in info["domains"]:
                    info["domains"].append(d[4:].lower())
    return info


def covers(cert_domains, domain):
    for c in cert_domains:
        if c == domain or (c.startswith("*.") and domain.count(".") == c.count(".") and domain.endswith(c[1:])):
            return True
    return False


def size_mb(v):
    m = re.match(r"^(\d+)([kKmMgG]?)$", v or "")
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2).lower()
    if unit == "g":
        return n * 1024
    if unit == "k":
        return max(1, n // 1024)
    if unit == "":
        return max(1, n // (1024 * 1024))
    return n


def json_obj(v):
    if isinstance(v, dict):
        return v
    try:
        d = json.loads(v or "{}")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def first_port(v):
    m = re.search(r"\d+", str(v or ""))
    return int(m.group(0)) if m else None


def public_ips():
    out = []
    for line in out_of(["ip", "-o", "addr", "show", "scope", "global"]).splitlines():
        m = re.search(r"\binet6?\s+([0-9a-fA-F.:]+)/", line)
        if not m:
            continue
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            continue
        if str(ip) not in out:
            out.append(str(ip))
    return out


def os_release():
    d = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip('"')
    return {"id": d.get("ID"), "version": d.get("VERSION_ID"), "name": d.get("PRETTY_NAME"), "codename": d.get("VERSION_CODENAME")}


def listening():
    out = []
    for line in out_of(["ss", "-ltnpH"]).splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        port = f[3].rsplit(":", 1)[-1]
        proc = re.search(r'\(\("([^"]+)"', line)
        out.append({"addr": f[3], "port": int(port) if port.isdigit() else port, "process": proc.group(1) if proc else ""})
    return out


def services(version):
    units = ["1panel"] if version == 1 else ["1panel-core", "1panel-agent"]
    return [{"unit": u, "active": out_of(["systemctl", "is-active", u]).strip() == "active"} for u in units]


# ---------------------------------------------------------------- nginx site config (light scan)

KNOWN_LOCATIONS = re.compile(r"acme-challenge|well-known|\\\.php|\.php|\\\.user|\.user\.ini|htaccess|^/$|^\^~ /$|^/\s*$")


def scan_conf(text):
    """hsts / http2 / client_max_body_size / custom bits of a 1Panel site config."""
    res = {"hsts": False, "http2": False, "client_max_body_mb": None, "extra": []}
    t = "\n".join(l.split("#", 1)[0] for l in text.splitlines())
    res["hsts"] = bool(re.search(r"add_header\s+Strict-Transport-Security", t, re.I))
    res["http2"] = bool(re.search(r"listen[^;]*\bhttp2\b|^\s*http2\s+on\s*;", t, re.M))
    m = re.search(r"client_max_body_size\s+([0-9]+[kKmMgG]?)\s*;", t)
    if m:
        res["client_max_body_mb"] = size_mb(m.group(1))
    for m in re.finditer(r"location\s+([^{]+)\{", t):
        arg = m.group(1).strip()
        if not KNOWN_LOCATIONS.search(arg):
            res["extra"].append("location %s" % arg)
    for d in ("auth_basic", "valid_referers", "limit_conn", "limit_rate", "deny"):
        if re.search(r"^\s*%s\s" % d, t, re.M):
            res["extra"].append(d)
    for m in re.finditer(r"^\s*include\s+([^;]+);", t, re.M):
        inc = m.group(1).strip()
        if not re.search(r"(fastcgi[-_]php\.conf|fastcgi_params|/proxy/\*\.conf|/rewrite/|/redirect/\*\.conf|/ssl\.conf|/default/|/upstream/)", inc):
            res["extra"].append("include %s" % inc)
    res["extra"] = sorted(set(res["extra"]))
    return res


PROXY_RE = re.compile(r"^(https?)://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::(\d+))?(/.*)?$")


def parse_upstream(v):
    """"http://127.0.0.1:8080/" or "127.0.0.1:8080" -> (scheme, host, port, path) or None."""
    v = (v or "").strip()
    if not v:
        return None
    if "://" not in v:
        v = "http://" + v
    m = PROXY_RE.match(v)
    if not m:
        return None
    port = int(m.group(3) or (443 if m.group(1) == "https" else 80))
    return m.group(1), m.group(2).strip("[]"), port, m.group(4) or ""


def proxy_conf(site_dir):
    """The default proxy block 1Panel writes (proxy/root.conf; else the only file there)."""
    files = sorted(glob.glob(os.path.join(site_dir, "proxy", "*.conf")))
    main = os.path.join(site_dir, "proxy", "root.conf")
    if main not in files:
        main = files[0] if len(files) == 1 else None
    res = {"pass": None, "websocket": False, "streaming": False, "read_timeout": None,
           "others": [os.path.basename(f) for f in files if f != main]}
    if not main:
        return res
    t = "\n".join(l.split("#", 1)[0] for l in read(main).splitlines())
    m = re.search(r"location\s+(?:\^~\s+)?/\s*\{(.*?)\n\s*\}", t, re.S) or re.search(r"(.*)", t, re.S)
    body = m.group(1)
    pp = re.search(r"proxy_pass\s+([^;\s]+)\s*;", body)
    res["pass"] = pp.group(1) if pp else None
    res["websocket"] = bool(re.search(r"proxy_set_header\s+Upgrade\s", body, re.I))
    res["streaming"] = bool(re.search(r"proxy_(request_)?buffering\s+off\s*;", body))
    rt = re.search(r"proxy_read_timeout\s+(\d+)(s|m)?\s*;", body)
    if rt:
        n = int(rt.group(1)) * (60 if rt.group(2) == "m" else 1)
        if 1 <= n <= 86400:
            res["read_timeout"] = n
    return res


def rewrite_text(site_dir, names):
    for n in names:
        if not n:
            continue
        t = read(os.path.join(site_dir, "rewrite", "%s.conf" % n))
        if t.strip():
            return "\n".join(l for l in t.splitlines() if l.strip() and not l.strip().startswith("#"))
    return ""


# ---------------------------------------------------------------- the panel

class Panel(object):
    def __init__(self, base=None, stack_root=None):
        self.base, self.ctl = find_base(base)
        self.data = os.path.join(self.base, "1panel")
        self.version, self.db_path = detect(self.data)
        if not self.version:
            raise SystemExit("inventory: no 1Panel database under %s/db (is BASE_DIR %s right?)" % (self.data, self.base))
        self.v2 = self.version == 2
        self.stack_root = stack_root.rstrip("/") if stack_root else None
        self.db = DB(self.db_path)
        self.key = self.db.setting("EncryptKey")
        self.secrets = {"databases": {}, "ftp": {}, "certs": {}, "mysql_servers": {}, "mysql_root": None}
        self.warnings = []
        self.now = int(time.time())

    def dec(self, value, what):
        pt, ok = decrypt(value, self.key, self.v2)
        if not ok:
            self.warnings.append("%s: stored password could not be decrypted" % what)
        return pt

    # ---- apps
    def apps(self):
        apps = dict((a["id"], a) for a in self.db.select("apps", ["id", "key", "name", "resource", "type"]))
        out = []
        for i in self.db.select("app_installs", ["id", "name", "app_id", "version", "param", "env", "status",
                                                  "container_name", "service_name", "http_port", "https_port"]):
            a = apps.get(i["app_id"]) or {}
            i["key"] = a.get("key") or ""
            i["resource"] = a.get("resource") or ""
            i["env_d"] = json_obj(i.get("env"))
            i["param_d"] = json_obj(i.get("param"))
            out.append(i)
        return out

    def app_dir(self, a):
        key = a["key"]
        if a.get("resource") == "local":
            d = os.path.join(self.data, "apps", "local", re.sub(r"^local", "", key), a["name"])
            if os.path.isdir(d):
                return d
        return os.path.join(self.data, "apps", key, a["name"])

    def openresty(self, apps):
        ors = [a for a in apps if a["key"] == "openresty"]
        return ors[0] if ors else None

    def website_dir(self, orx, info):
        """Folder that OpenResty mounts at /www (holds sites/<alias>/)."""
        cands = []
        if info["mounts"].get("/www"):
            cands.append(info["mounts"]["/www"])
        if self.v2:
            wd = self.db.setting("WEBSITE_DIR")
            if wd:
                cands.append(wd if wd.startswith("/") else os.path.join(self.data, wd))
            cands.append(os.path.join(self.data, "www"))
        if orx:
            cands.append(os.path.join(self.app_dir(orx), "www"))
        for c in cands:
            if os.path.isdir(os.path.join(c, "sites")):
                return c
        return cands[0] if cands else os.path.join(self.data, "www")

    def conf_file(self, wd, orx, alias, primary):
        dirs = [os.path.join(wd, "conf.d")]
        if orx:
            dirs.append(os.path.join(self.app_dir(orx), "conf", "conf.d"))
        for d in dirs:
            for n in (alias, primary):
                if n and os.path.isfile(os.path.join(d, "%s.conf" % n)):
                    return os.path.join(d, "%s.conf" % n)
        return None

    # ---- everything
    def collect(self):
        apps = self.apps()
        apps_by_id = dict((a["id"], a) for a in apps)
        orx = self.openresty(apps)
        or_info = container_info(orx.get("container_name") if orx else None)
        wd = self.website_dir(orx, or_info)

        mysql_servers, db_list = self.databases(apps)
        runtimes = dict((r["id"], r) for r in self.db.select(
            "runtimes", ["id", "name", "type", "version", "image", "port", "resource", "container_name", "code_dir",
                         "params", "env", "status"]))
        sites, certs, php_containers, used_runtime_ids = self.sites(wd, orx, apps_by_id, runtimes, mysql_servers)
        stacks = self.stacks(apps, sites, mysql_servers, runtimes, used_runtime_ids)
        # databases that belong to an app stack stay in their server container (the stack keeps using them)
        for d in db_list:
            owner = self.app_dbs.get(d["name"])
            if owner and d["engine"] == "mariadb" and not d["remote"]:
                d["remote"] = True
                d["note"] = ("used by the app %s: stays in its 1Panel MySQL container" % owner)[:200]
        ftp = self.ftp(wd, sites)
        cron = self.cron()

        or_row = None
        if orx:
            or_row = {"name": orx["name"], "container": orx.get("container_name"), "dir": self.app_dir(orx),
                      "http_port": orx.get("http_port"), "https_port": orx.get("https_port"),
                      "running": or_info["running"], "website_dir": wd}
        inventory = {
            "version": 1,
            "generated_at": self.now,
            "source": {
                "hostname": socket.gethostname(),
                "panel": "1panel",
                "panel_version": self.ctl.get("ORIGINAL_VERSION"),
                "panel_major": self.version,
                "panel_port": first_port(self.ctl.get("ORIGINAL_PORT")),
                "base_dir": self.base,
                "data_dir": self.data,
                "db_file": self.db_path,
                "os": os_release(),
                "ips": public_ips(),
                "services": services(self.version),
            },
            "sites": sites,
            "unsupported_sites": self.unsupported,
            "panel_sites_without_vhost": [],
            "certs": certs,
            "databases": db_list,
            "mysql_servers": mysql_servers,
            "ftp": ftp,
            "cron": cron,
            "stacks": stacks,
            "openresty": or_row,
            "php_containers": php_containers,
            "mail": {"installed": False, "domains": [], "mailboxes": [], "aliases": []},
            "dns": {"zone_files": {}},
            "listening": listening(),
            "warnings": self.warnings,
        }
        return {"inventory": inventory, "secrets": self.secrets}

    # ---- databases
    def databases(self, apps):
        """MySQL/MariaDB servers (local app containers or remote) and their databases."""
        apps_by_id = dict((a["id"], a) for a in apps)
        servers = {}
        mysql_servers = []
        for s in self.db.select("databases", ["id", "app_install_id", "name", "type", "version", "from", "address",
                                              "port", "username", "password"]):
            if (s["type"] or "").lower() not in MYSQL_KEYS:
                continue
            a = apps_by_id.get(s["app_install_id"])
            local = (s["from"] or "local") == "local" and a is not None
            row = {"name": s["name"], "engine": (s["type"] or "mysql").lower(), "version": s["version"],
                   "local": local, "address": s["address"], "port": s["port"]}
            if local:
                info = container_info(a.get("container_name"))
                root = a["env_d"].get("PANEL_DB_ROOT_PASSWORD") or a["param_d"].get("PANEL_DB_ROOT_PASSWORD")
                if not root:
                    root = self.dec(s["password"], "database server %s" % s["name"])
                row.update({"app_install": a["name"], "app_key": a["key"], "container": a.get("container_name"),
                            "service": a.get("service_name"), "dir": self.app_dir(a),
                            "host_ports": sorted(set([p["host_port"] for p in info["ports"]] +
                                                     ([int(a["http_port"])] if str(a.get("http_port") or "").isdigit() and int(a["http_port"]) > 0 else []))),
                            "running": info["running"], "project": info["project"] or a["name"], "used_by_stacks": []})
                self.secrets["mysql_servers"][s["name"]] = {"container": a.get("container_name"), "root_password": root,
                                                            "engine": row["engine"]}
                if self.secrets["mysql_root"] is None:
                    self.secrets["mysql_root"] = root
            servers[s["name"]] = row
            mysql_servers.append(row)
        # an app install of mysql/mariadb without a `databases` row (older v1 rows)
        for a in apps:
            if a["key"] in MYSQL_KEYS and not any(r.get("app_install") == a["name"] for r in mysql_servers):
                info = container_info(a.get("container_name"))
                root = a["env_d"].get("PANEL_DB_ROOT_PASSWORD") or a["param_d"].get("PANEL_DB_ROOT_PASSWORD")
                row = {"name": a["name"], "engine": a["key"], "version": a.get("version"), "local": True,
                       "address": a.get("service_name"), "port": 3306, "app_install": a["name"], "app_key": a["key"],
                       "container": a.get("container_name"), "service": a.get("service_name"), "dir": self.app_dir(a),
                       "host_ports": sorted(set(p["host_port"] for p in info["ports"])), "running": info["running"],
                       "project": info["project"] or a["name"], "used_by_stacks": []}
                self.secrets["mysql_servers"][a["name"]] = {"container": a.get("container_name"), "root_password": root,
                                                            "engine": a["key"]}
                if self.secrets["mysql_root"] is None:
                    self.secrets["mysql_root"] = root
                servers[a["name"]] = row
                mysql_servers.append(row)

        out = []
        seen = set()
        for d in self.db.select("database_mysqls", ["id", "name", "from", "mysql_name", "format", "username", "password",
                                                    "permission", "is_delete", "description"]):
            if not d["name"] or str(d.get("is_delete") or "").lower() in ("1", "true"):
                continue
            srv = servers.get(d["mysql_name"])
            pw = self.dec(d["password"], "database %s" % d["name"])
            hosts = [h.strip() for h in (d["permission"] or "%").split(",") if h.strip()] or ["%"]
            item = {"name": d["name"], "engine": "mariadb", "username": d["username"] or None,
                    "note": (d["description"] or "")[:200], "in_panel": True,
                    "remote": not (srv and srv["local"]), "server": d["mysql_name"],
                    "source_engine": srv["engine"] if srv else None, "charset": d["format"],
                    "grants": [{"user": d["username"], "host": h} for h in hosts] if d["username"] else [],
                    "panel_id": d["id"], "size_mb": None}
            if item["remote"]:
                item["note"] = ("on remote server %s: not migrated" % d["mysql_name"])[:200]
            if d["name"] in seen:
                item["remote"] = True
                item["note"] = "same name on a second MySQL server: not migrated (rename it first)"
                self.warnings.append("database %s exists on two 1Panel MySQL servers: only the first is migrated" % d["name"])
            seen.add(d["name"])
            out.append(item)
            if d["username"]:
                self.secrets["databases"][d["name"]] = {"username": d["username"], "password": pw}
        # databases inside the containers that 1Panel does not list (created by apps or by hand)
        for srv in mysql_servers:
            if not srv["local"]:
                continue
            sec = self.secrets["mysql_servers"].get(srv["name"]) or {}
            found = container_databases(srv.get("container"), srv["engine"], sec.get("root_password"))
            if found is None:
                continue
            for name, mb in sorted(found.items()):
                if name in ("information_schema", "mysql", "performance_schema", "sys"):
                    continue
                hit = [x for x in out if x["name"] == name and x["server"] == srv["name"]]
                if hit:
                    hit[0]["size_mb"] = mb
                elif name not in seen:
                    seen.add(name)
                    out.append({"name": name, "engine": "mariadb", "username": None, "in_panel": False,
                                "note": "not in 1Panel's list: dumped and restored, its users are not migrated",
                                "remote": False, "server": srv["name"], "source_engine": srv["engine"], "charset": None,
                                "grants": [], "panel_id": None, "size_mb": mb})
        for d in self.db.select("database_postgresqls", ["name", "postgresql_name", "username", "is_delete"]):
            if d["name"] and str(d.get("is_delete") or "").lower() not in ("1", "true"):
                out.append({"name": d["name"], "engine": "postgres", "username": d["username"], "in_panel": True,
                            "remote": True, "server": d["postgresql_name"], "source_engine": "postgresql",
                            "note": "PostgreSQL stays in its 1Panel app container (adopted as a Docker stack)",
                            "grants": [], "panel_id": None, "size_mb": None})
        return mysql_servers, out

    # ---- websites + certificates
    def sites(self, wd, orx, apps_by_id, runtimes, mysql_servers):
        self.unsupported = []
        ssl_rows = dict((s["id"], s) for s in self.db.select(
            "website_ssls", ["id", "primary_domain", "domains", "pem", "private_key", "expire_date", "provider", "type"]))
        rows = self.db.select("websites", ["id", "protocol", "primary_domain", "type", "alias", "remark", "status",
                                           "http_config", "site_dir", "proxy", "proxy_type", "rewrite",
                                           "website_ssl_id", "runtime_id", "app_install_id", "ftp_id",
                                           "parent_website_id", "default_server"])
        by_id = dict((r["id"], r) for r in rows)
        domains = {}
        for d in self.db.select("website_domains", ["website_id", "domain", "port", "ssl"]):
            domains.setdefault(d["website_id"], []).append(d)
        slugs, cert_slugs = set(), set()
        certs, cert_by_ssl = [], {}
        sites, php_containers, used_runtimes = [], [], set()
        db_hosts = set()
        for srv in mysql_servers:
            if srv["local"]:
                for h in (srv.get("container"), srv.get("service"), srv.get("address")):
                    if h and h not in ("127.0.0.1", "localhost"):
                        db_hosts.add(h)

        for w in rows:
            alias = w["alias"] or w["primary_domain"] or ("site-%s" % w["id"])
            wtype = (w["type"] or "static").lower()
            warnings = []
            doms, ports = [], set()
            primary = (w["primary_domain"] or "").lower().rstrip(".")
            if primary:
                doms.append(primary)
            for d in domains.get(w["id"], []):
                name = (d["domain"] or "").strip().lower().rstrip(".")
                if name and name not in doms:
                    doms.append(name)
                if d.get("port"):
                    ports.add(int(d["port"]))
            if wtype == "stream":
                self.unsupported.append({"name": alias, "type": wtype, "reason": "TCP/UDP stream sites are not supported by Cockpit"})
                continue
            if not doms:
                self.unsupported.append({"name": alias, "type": wtype, "reason": "no domain"})
                continue
            odd = sorted(p for p in ports if p not in (80, 443))
            if odd:
                warnings.append("listens on port(s) %s in 1Panel: Cockpit serves 80/443 only" % ", ".join(map(str, odd)))

            parent = by_id.get(w.get("parent_website_id")) if wtype == "subsite" else None
            folder_alias = (parent["alias"] if parent else None) or alias
            site_folder = os.path.join(wd, "sites", folder_alias)
            index = os.path.join(site_folder, "index")
            sub = (w["site_dir"] or "/").strip("/")
            container_root = "/www/sites/%s/index" % folder_alias
            if parent:
                base_dir = os.path.join(index, sub) if sub else index
                web_root = ""
                root = base_dir
                container_root = container_root + ("/" + sub if sub else "")
                warnings.append("sub-site of %s: its files are copied apart (they also stay in the parent's copy)" % parent["alias"])
                own_folder = os.path.join(wd, "sites", parent["alias"])
            else:
                base_dir = index
                web_root = sub
                root = os.path.join(index, sub) if sub else index
                own_folder = site_folder

            proto = (w["protocol"] or "").upper()
            http_config = w["http_config"] or ""
            ssl = proto == "HTTPS" or any(str(d.get("ssl")) in ("1", "True", "true") for d in domains.get(w["id"], []))
            conf_path = self.conf_file(wd, orx, alias, primary)
            conf = scan_conf(read(conf_path)) if conf_path else scan_conf("")
            if not conf_path:
                warnings.append("nginx config of the site not found under %s/conf.d" % wd)
            if conf["extra"]:
                warnings.append("custom nginx settings Cockpit does not carry over: %s" % ", ".join(conf["extra"]))
            if os.path.isdir(os.path.join(own_folder, "redirect")) and glob.glob(os.path.join(own_folder, "redirect", "*.conf")):
                warnings.append("1Panel redirects (redirect/*.conf) are not carried over")
            if glob.glob(os.path.join(own_folder, "auth_basic", "*")) or glob.glob(os.path.join(own_folder, "path_auth", "*")):
                warnings.append("password protection (auth_basic) is not carried over")

            kind, php_version, proxy = "static", None, None
            runtime = runtimes.get(w.get("runtime_id")) if w.get("runtime_id") else None
            if parent and not runtime and parent.get("runtime_id"):
                runtime = runtimes.get(parent["runtime_id"])
            if wtype in ("runtime", "subsite") and runtime:
                rtype = (runtime["type"] or "php").lower()
                if rtype == "php":
                    used_runtimes.add(runtime["id"])
                    m = re.match(r"^(\d)\.(\d)", str(runtime["version"] or ""))
                    if m:
                        kind, php_version = "php", "%s.%s" % (m.group(1), m.group(2))
                    else:
                        kind = "php"
                        warnings.append("PHP version of runtime %s unknown (%s): set it in Cockpit" % (runtime["name"], runtime["version"]))
                    if runtime.get("image"):
                        warnings.append("ran in the 1Panel PHP image %s: compare its PHP extensions with Cockpit's" % runtime["image"])
                    if runtime.get("container_name"):
                        php_containers.append({"container": runtime["container_name"], "kind": "runtime", "name": runtime["name"]})
                    app = apps_by_id.get(w.get("app_install_id"))
                    if app:  # v1: one php-fpm app container per site
                        php_containers.append({"container": app.get("container_name"), "kind": "site-php", "name": app["name"],
                                               "app_id": app["id"]})
                else:
                    port = first_port(runtime.get("port"))
                    kind = "proxy"
                    proxy = {"scheme": "http", "host": "127.0.0.1", "port": port or 0, "websocket": True,
                             "streaming": False, "read_timeout": None}
                    warnings.append("%s runtime %s: proxied to 127.0.0.1:%s; its container is kept as a Docker stack" % (rtype, runtime["name"], port))
            elif wtype == "runtime":
                app = apps_by_id.get(w.get("app_install_id"))
                if app and PHP_APP_RE.match(app["key"] or ""):
                    kind = "php"
                    php_containers.append({"container": app.get("container_name"), "kind": "site-php", "name": app["name"],
                                           "app_id": app["id"]})
                    warnings.append("PHP version unknown (no runtime row): set it in Cockpit")
                else:
                    kind = "static"
                    warnings.append("runtime site without a runtime: imported as static")
            elif wtype == "deployment":
                app = apps_by_id.get(w.get("app_install_id"))
                port = first_port(app.get("http_port")) if app else None
                up = parse_upstream(w["proxy"])
                if port:
                    proxy = {"scheme": "http", "host": "127.0.0.1", "port": port}
                elif up:
                    proxy = {"scheme": up[0], "host": up[1], "port": up[2]}
                kind = "proxy"
                if proxy:
                    proxy.update({"websocket": True, "streaming": False, "read_timeout": None})
                if app:
                    warnings.append("served by the app %s (kept running as a Docker stack)" % app["name"])
            elif wtype == "proxy":
                kind = "proxy"
                pc = proxy_conf(own_folder)
                up = parse_upstream(pc["pass"]) or parse_upstream(w["proxy"])
                if up:
                    scheme, host, port, path = up
                    if host not in ("127.0.0.1", "localhost", "::1") and not re.match(r"^[0-9.]+$", host) and ":" not in host:
                        # a container name or compose service name: reachable from the host only by its published port
                        hit = [a for a in apps_by_id.values() if host in (a.get("container_name"), a.get("service_name"), a.get("name"))]
                        hp = first_port(hit[0].get("http_port")) if hit else None
                        if hit and hp:
                            warnings.append("proxied to container %s: now 127.0.0.1:%s (its published port)" % (host, hp))
                            host, port = "127.0.0.1", hp
                        else:
                            warnings.append("proxied to %s, a name the host cannot resolve: fix the target after import" % host)
                    proxy = {"scheme": scheme, "host": host, "port": port, "websocket": pc["websocket"] if pc["pass"] else True,
                             "streaming": pc["streaming"], "read_timeout": pc["read_timeout"]}
                    if path and path != "/":
                        warnings.append("proxy_pass keeps a path (%s): check the app after migration" % path)
                else:
                    warnings.append("proxy target %r cannot be expressed as host:port" % (pc["pass"] or w["proxy"]))
                if pc["others"]:
                    warnings.append("extra proxy rules not carried over: %s" % ", ".join(pc["others"]))
            elif wtype not in ("static", "subsite"):
                warnings.append("1Panel site type %s imported as static" % wtype)

            # certificate
            cert_name = None
            ssl_row = ssl_rows.get(w.get("website_ssl_id")) if w.get("website_ssl_id") else None
            if ssl:
                pem, key = None, None
                if ssl_row and ssl_row.get("pem") and ssl_row.get("private_key"):
                    pem, key = ssl_row["pem"], ssl_row["private_key"]
                if not pem:
                    f, k = os.path.join(own_folder, "ssl", "fullchain.pem"), os.path.join(own_folder, "ssl", "privkey.pem")
                    if os.path.isfile(f) and os.path.isfile(k):
                        pem, key = read(f), read(k)
                if pem and key:
                    sid = ssl_row["id"] if ssl_row else "site-%s" % w["id"]
                    if sid in cert_by_ssl:
                        cert_name = cert_by_ssl[sid]
                    else:
                        info = pem_info(pem)
                        cdoms = info["domains"] or [x.strip().lower() for x in ((ssl_row or {}).get("domains") or "").split(",") if x.strip()]
                        if ssl_row and ssl_row.get("primary_domain") and ssl_row["primary_domain"].lower() not in cdoms:
                            cdoms.insert(0, ssl_row["primary_domain"].lower())
                        not_after = info["not_after"] or db_time((ssl_row or {}).get("expire_date"))
                        cert_name = unique(slugify((ssl_row or {}).get("primary_domain") or primary), cert_slugs, "cert-%s" % sid)
                        cert_by_ssl[sid] = cert_name
                        certs.append({"name": cert_name, "slug": cert_name, "domains": cdoms, "not_after": not_after,
                                      "issuer": info["issuer"] or (ssl_row or {}).get("provider"),
                                      "expired": bool(not_after and not_after < self.now),
                                      "expires_in_days": (not_after - self.now) // 86400 if not_after else None,
                                      "panel_ssl_id": ssl_row["id"] if ssl_row else None})
                        self.secrets["certs"][cert_name] = {"fullchain": pem, "privkey": key}
                    c = [x for x in certs if x["name"] == cert_name][0]
                    missing = [d for d in doms if not covers(c["domains"], d)]
                    if missing:
                        warnings.append("certificate %s does not cover %s: re-issue it" % (cert_name, ", ".join(missing)))
                    if c["expired"]:
                        warnings.append("certificate %s expired" % cert_name)
                else:
                    warnings.append("HTTPS is on but no certificate was found: the site starts HTTP-only")
                    ssl = False
            if any(d.startswith("*.") for d in doms):
                warnings.append("wildcard domain: its certificate needs the Cloudflare DNS challenge")

            files = {"size_mb": None, "markers": []}
            if kind != "proxy":
                if os.path.isdir(base_dir):
                    files = {"size_mb": du_mb(base_dir), "markers": site_markers(root) +
                             ["parent:" + m for m in site_markers(base_dir) if web_root]}
                else:
                    warnings.append("site folder %s not found" % base_dir)
            slug = unique(slugify(alias), slugs, "site-%s" % w["id"])
            sites.append({
                "name": alias, "slug": slug, "panel_id": w["id"], "panel_type": wtype, "domains": doms,
                "ports": sorted(ports), "kind": kind, "root": root if kind != "proxy" else None,
                "base_dir": base_dir if kind != "proxy" else None, "web_root": web_root if kind != "proxy" else "",
                "container_root": container_root if kind != "proxy" else None,
                "php_version": php_version, "proxy": proxy, "cert": cert_name, "ssl": bool(ssl and cert_name),
                "force_https": bool(cert_name) and http_config in ("HTTPToHTTPS", "HTTPSOnly"),
                "hsts": conf["hsts"], "http2": conf["http2"] or bool(cert_name),
                "client_max_body_mb": conf["client_max_body_mb"],
                "rewrite": rewrite_text(own_folder, [primary, alias, w.get("rewrite")]) if kind != "proxy" else "",
                "enabled": (w["status"] or "Running") != "Stopped", "note": (w["remark"] or "")[:200],
                "conf_file": conf_path, "db_hosts": sorted(db_hosts) if kind == "php" else [],
                "files": files, "warnings": warnings,
            })
        seen = set()
        uniq = []
        for p in php_containers:
            if p.get("container") and p["container"] not in seen:
                seen.add(p["container"])
                uniq.append(p)
        return sites, certs, uniq, used_runtimes

    # ---- app stacks
    def stacks(self, apps, sites, mysql_servers, runtimes, used_runtime_ids):
        php_app_ids = set()
        for w in self.db.select("websites", ["type", "app_install_id"]):
            if (w["type"] or "") == "runtime" and w["app_install_id"]:
                php_app_ids.add(w["app_install_id"])
        server_by_app = dict((s["app_install"], s) for s in mysql_servers if s.get("local"))
        hosts_of = {}
        for s in server_by_app.values():
            hosts_of[s["name"]] = set(h for h in (s.get("container"), s.get("service"), s.get("address")) if h)
        # which app uses which database server / database (app_install_resources + env values)
        links = self.db.select("app_install_resources", ["app_install_id", "link_id", "resource_id", "key", "from"])
        dbs = dict((d["id"], d) for d in self.db.select("database_mysqls", ["id", "name", "mysql_name"]))
        apps_by_id = dict((a["id"], a) for a in apps)
        uses = {}
        db_of_app = {}
        for l in links:
            a = apps_by_id.get(l["app_install_id"])
            if not a:
                continue
            target = apps_by_id.get(l["link_id"])
            if target and target["key"] in MYSQL_KEYS:
                srv = server_by_app.get(target["name"])
                if srv:
                    uses.setdefault(a["id"], set()).add(srv["name"])
            d = dbs.get(l["resource_id"]) if (l["key"] or "").lower() in MYSQL_KEYS + ("",) else None
            if d:
                db_of_app.setdefault(a["id"], set()).add(d["name"])
                if d["mysql_name"] in hosts_of:
                    uses.setdefault(a["id"], set()).add(d["mysql_name"])
        for a in apps:
            vals = set(str(v) for v in a["env_d"].values())
            for name, hs in hosts_of.items():
                if vals & hs and server_by_app.get(a["name"], {}).get("name") != name:
                    uses.setdefault(a["id"], set()).add(name)

        out = []
        for a in apps:
            key = a["key"]
            if key == "openresty" or a["id"] in php_app_ids or PHP_APP_RE.match(key):
                continue
            if key in MYSQL_KEYS:
                continue  # added below when a stack uses it
            out.append(self.stack_row(a, sorted(uses.get(a["id"], [])), sorted(db_of_app.get(a["id"], []))))
        for s in out:
            for srv in s["db_servers"]:
                for m in mysql_servers:
                    if m["name"] == srv and s["name"] not in m["used_by_stacks"]:
                        m["used_by_stacks"].append(s["name"])
        for m in mysql_servers:
            if m.get("local") and m["used_by_stacks"]:
                a = [x for x in apps if x["name"] == m["app_install"]][0]
                row = self.stack_row(a, [], [])
                row["db_server"] = m["name"]
                out.append(row)
        # databases that belong to an app stay in its server container
        app_dbs = {}
        for s in out:
            for d in s["databases"]:
                app_dbs[d] = s["name"]
        self.app_dbs = app_dbs
        # non-PHP runtimes (node, java, go, python, dotnet) keep running as compose projects
        for r in runtimes.values():
            if (r["type"] or "php").lower() == "php":
                continue
            src = os.path.join(self.data, "runtime", r["type"], r["name"])
            compose = self.compose_in(src)
            if not compose:
                continue
            info = container_info(r.get("container_name"))
            name = info["project"] or r["name"]
            dest = os.path.join(self.stack_root, "runtime-" + r["type"], r["name"]) if self.stack_root else src
            w = []
            if self.stack_root and r.get("code_dir"):
                w.append("its code folder %s is mounted from the old server: copy it by hand" % r["code_dir"])
            out.append({"name": name, "app_key": "runtime-" + r["type"], "install_name": r["name"], "source_dir": src,
                        "dir": dest, "compose_file": os.path.join(dest, os.path.basename(compose)),
                        "status": r.get("status"), "container": r.get("container_name"), "db_servers": [],
                        "databases": [], "http_port": first_port(r.get("port")), "warnings": w})
        return out

    def compose_in(self, d):
        for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            if os.path.isfile(os.path.join(d, n)):
                return os.path.join(d, n)
        return None

    def stack_row(self, a, db_servers, databases):
        src = self.app_dir(a)
        compose = self.compose_in(src)
        info = container_info(a.get("container_name"))
        name = info["project"] or a["name"]
        dest = os.path.join(self.stack_root, a["key"], a["name"]) if self.stack_root else src
        w = []
        if not compose:
            w.append("no compose file in %s" % src)
        if info["project"] and info["project"] != a["name"]:
            w.append("compose project is %s (install name %s)" % (info["project"], a["name"]))
        if self.stack_root and self.data in (read(compose) if compose else "") + read(os.path.join(src, ".env")):
            w.append("its compose/.env files name paths under %s: check them on the new server" % self.data)
        return {"name": name, "app_key": a["key"], "install_name": a["name"], "source_dir": src, "dir": dest,
                "compose_file": os.path.join(dest, os.path.basename(compose) if compose else "docker-compose.yml"),
                "status": a.get("status"), "container": a.get("container_name"), "db_servers": db_servers,
                "databases": databases, "http_port": first_port(a.get("http_port")), "warnings": w}

    # ---- FTP
    def ftp(self, wd, sites):
        hashes = {}
        for line in read(os.environ.get("ONEPANEL_PUREFTPD_PASSWD", "/etc/pure-ftpd/pureftpd.passwd")).splitlines():
            f = line.split(":")
            if len(f) > 2 and f[0]:
                hashes[f[0]] = f[1]
        out = []
        for r in self.db.select("ftps", ["id", "user", "password", "status", "path", "description"]):
            login = r["user"]
            if not login:
                continue
            path = (r["path"] or "").rstrip("/")
            note = (r["description"] or "")[:200]
            # an FTP home at the site folder itself (sites/<alias>) opens the copied files (sites/<alias>/index)
            m = re.match(r"^%s/sites/([^/]+)$" % re.escape(wd.rstrip("/")), path)
            if m and os.path.isdir(os.path.join(path, "index")):
                path = os.path.join(path, "index")
                note = (note + " (home was the 1Panel site folder; now its files)").strip()
            pw = self.dec(r["password"], "ftp %s" % login)
            st = str(r["status"] or "").lower()
            out.append({"login": login, "path": path, "enabled": st in ("", "enable", "enabled", "on", "1", "true"),
                        "note": note})
            usable = pw is not None and 8 <= len(pw) <= 128
            self.secrets["ftp"][login] = {"password": pw if usable else None,
                                          "hash": None if usable else hashes.get(login)}
        return out

    # ---- cron
    def cron(self):
        out = []
        sep = "&&" if self.v2 else ","
        for r in self.db.select("cronjobs", ["id", "name", "type", "spec", "spec_custom", "script", "command",
                                             "container_name", "url", "status", "executor", "script_mode", "user"]):
            jtype = r["type"] or ""
            spec = (r["spec"] or "").strip()
            parts = [p.strip() for p in spec.split(sep)] if sep in spec else [spec]
            if not all(len(p.split()) == 5 or p.startswith("@") for p in parts):
                parts = [spec]
            command, internal, note = "", True, ""
            script = (r["script"] or "").strip()
            lines = [l for l in script.splitlines() if l.strip() and not l.strip().startswith("#")]
            if jtype == "shell":
                mode = (r.get("script_mode") or "input").lower()
                executor = (r.get("executor") or "bash").lower()
                if r.get("container_name"):
                    note = "ran inside container %s: recreate it by hand (docker exec needs root)" % r["container_name"]
                elif mode not in ("input", ""):
                    note = "uses a 1Panel script %s: recreate it by hand" % ("file" if mode == "select" else "library entry")
                elif executor not in ("bash", "sh", ""):
                    note = "runs with %s: recreate it by hand" % executor
                elif len(lines) != 1:
                    note = "multi-line script: recreate it by hand"
                    internal = False
                    command = script
                else:
                    command, internal = lines[0].strip(), False
                    note = "ran as %s in 1Panel; Cockpit runs it as the owner's Linux user" % (r.get("user") or "root")
            elif jtype == "curl":
                url = (r["url"] or "").strip()
                if url and "'" not in url:
                    command, internal = "curl -fsS --max-time 600 '%s' >/dev/null" % url, False
                else:
                    note = "URL job without a usable URL"
            else:
                note = "1Panel's own %s job: Cockpit has its own backups/log rotation" % jtype
            enabled = str(r["status"] or "").lower() in ("enable", "enabled", "1", "true", "on")
            for n, p in enumerate(parts):
                out.append({"name": (r["name"] or "job-%s" % r["id"]) + ("" if n == 0 else " (%d)" % (n + 1)),
                            "schedule": p, "type": jtype, "command": command, "enabled": enabled,
                            "aapanel_internal": internal, "note": note, "panel_id": r["id"]})
        return out


def collect(base=None, stack_root=None):
    p = Panel(base, stack_root)
    try:
        return p.collect()
    finally:
        p.db.close()


# ---------------------------------------------------------------- helpers run on the NEW server (by migrate-1panel.sh)

def sql_str(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def users_sql(inv, secrets, server):
    """MariaDB statements that recreate the users of the migrated databases of one 1Panel MySQL server.

    1Panel stores every database user's password (encrypted, decrypted by the inventory): the users are created
    with that password, which works whether the source was MySQL 8 (caching_sha2 hashes MariaDB cannot read) or
    MariaDB. Users allowed from one docker IP only (the PHP container) also get localhost/127.0.0.1: PHP now runs on
    the host. Returns (sql, [(user, host, db, host on the source)] without a known password).
    """
    lines, missing, done = [], [], set()
    for d in inv.get("databases", []):
        if d.get("remote") or d.get("engine") != "mariadb" or d.get("server") != server:
            continue
        sec = (secrets.get("databases") or {}).get(d["name"]) or {}
        pw = sec.get("password")
        hosts = []
        for g in d.get("grants", []):
            user, host = g.get("user"), g.get("host") or "%"
            if not user:
                continue
            hosts.append((user, host, host))
            if host not in ("%", "localhost", "127.0.0.1", "::1"):
                hosts += [(user, "localhost", host), (user, "127.0.0.1", host)]
        for user, host, src_host in hosts:
            # names come from the old server: only plain ones reach SQL here (quoted as well)
            if not SQL_USER.match(user or "") or not SQL_HOST.match(host or "") or not re.match(r"^[A-Za-z0-9_$-]{1,64}$", d["name"]):
                sys.stderr.write("SKIPPED\t%s\t%s\t%s\todd name\n" % (user, host, d["name"]))
                continue
            if pw is None or pw == "":
                missing.append((user, host, d["name"], src_host))
                continue
            if (user, host) not in done:
                done.add((user, host))
                lines.append("CREATE USER %s@%s IDENTIFIED BY %s;" % (sql_str(user), sql_str(host), sql_str(pw)))
                lines.append("ALTER USER %s@%s IDENTIFIED BY %s;" % (sql_str(user), sql_str(host), sql_str(pw)))
            lines.append("GRANT ALL PRIVILEGES ON `%s`.* TO %s@%s;" % (d["name"].replace("`", "``"), sql_str(user), sql_str(host)))
    return "\n".join(lines) + ("\n" if lines else ""), missing


SQL_USER = re.compile(r"^[A-Za-z0-9_.@$-]{1,80}$")
SQL_HOST = re.compile(r"^[A-Za-z0-9_.:%-]{1,255}$")


def convert_create_user(line, engine, host=None):
    """SHOW CREATE USER output of the source -> a statement MariaDB accepts (for HOST when given), or None.
    The line comes from the old server: nothing of it is passed through, the statement is rebuilt from the user, the
    host and a native password hash (MariaDB "IDENTIFIED BY PASSWORD '*...'", MySQL "IDENTIFIED WITH
    mysql_native_password AS '*...'"); anything else (other plugins, extra clauses) -> None."""
    line = line.strip().rstrip(";")
    m = re.match(r"^CREATE USER [`']([^`']+)[`']@[`']([^`']+)[`'] (.*)$", line)
    if not m:
        return None
    user, h = m.group(1), host or m.group(2)
    if not SQL_USER.match(user) or not SQL_HOST.match(h):
        return None
    rest = m.group(3)
    if engine == "mariadb":
        n = re.match(r"^IDENTIFIED (?:BY PASSWORD|VIA '?mysql_native_password'? USING) '(\*[0-9A-Fa-f]{40})'(?: REQUIRE NONE)?"
                     r"(?: PASSWORD EXPIRE DEFAULT)?(?: ACCOUNT UNLOCK)?\s*$", rest)
    else:
        n = re.match(r"^IDENTIFIED WITH '?mysql_native_password'? AS '(\*[0-9A-Fa-f]{40})'", rest)
    if not n:
        return None
    return "CREATE USER %s@%s IDENTIFIED BY PASSWORD '%s';" % (sql_str(user), sql_str(h), n.group(1).upper())


DB_HOST_FILES = re.compile(r"(\.php|\.env|\.ini|\.json|\.ya?ml|\.conf|\.xml|^\.env.*)$")


def db_host_patterns(host):
    h = re.escape(host)
    q = r"""(['"])%s(:\d+)?\2""" % h
    return [
        # define('DB_HOST', 'mysql') (WordPress and friends)
        re.compile(r"""(define\(\s*['"]DB_HOST(?:NAME)?['"]\s*,\s*)%s""" % q, re.I),
        # 'host' => 'mysql', 'hostname' => ..., 'db_host' => ...
        re.compile(r"""(['"](?:db_?)?host(?:name)?['"]\s*=>\s*)%s""" % q, re.I),
        # $db_host = 'mysql'; $cfg['host'] = 'mysql'
        re.compile(r"""(\$[A-Za-z_]*host[A-Za-z_]*(?:\[['"][A-Za-z_]+['"]\])?\s*=\s*)%s""" % q, re.I),
        re.compile(r"""(\[['"](?:db_?)?host(?:name)?['"]\]\s*=\s*)%s""" % q, re.I),
        # env('DB_HOST', 'mysql')
        re.compile(r"""(env\(\s*['"]DB_HOST['"]\s*,\s*)%s""" % q, re.I),
    ], re.compile(r"""^(\s*(?:export\s+)?(?:DB_HOST|DATABASE_HOST|MYSQL_HOST|WORDPRESS_DB_HOST|DB_HOSTNAME)\s*=\s*)(["']?)%s(:\d+)?\2\s*$""" % h, re.M)


def fix_db_hosts(root, hosts, backup_dir=None, new="127.0.0.1"):
    """Point an app's database host at the host MariaDB: the old host was the name of 1Panel's MySQL container or
    compose service, reachable only inside the docker network. Only well-known config patterns are rewritten;
    other files that quote the old name are reported, never changed.
    Returns (changed files, files that still mention an old host)."""
    changed, suspects = [], []
    hosts = [h for h in hosts if h and h not in ("127.0.0.1", "localhost")]
    if not hosts or not os.path.isdir(root):
        return changed, suspects
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("vendor", "node_modules", ".git", "cache")]
        for fn in filenames:
            if not DB_HOST_FILES.search(fn):
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path) or os.path.getsize(path) > 1024 * 1024:
                    continue
                with open(path, encoding="utf-8", errors="surrogateescape") as f:
                    text = f.read()
            except (OSError, IOError):
                continue
            if not any(h in text for h in hosts):
                continue
            new_text = text
            for h in hosts:
                pats, envpat = db_host_patterns(h)
                for p in pats:
                    new_text = p.sub(lambda m: "%s%s%s%s%s" % (m.group(1), m.group(2), new, m.group(3) or "", m.group(2)), new_text)
                new_text = envpat.sub(lambda m: "%s%s%s%s%s" % (m.group(1), m.group(2), new, m.group(3) or "", m.group(2)), new_text)
            if new_text != text:
                if backup_dir:
                    # same name as migrate-lib.sh's rewrite_paths; the first (original) copy wins
                    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
                    keep = os.path.join(backup_dir, path.replace("/", "_"))
                    if not os.path.exists(keep):
                        shutil.copy2(path, keep)
                st = os.stat(path)
                with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
                    f.write(new_text)
                os.chmod(path, st.st_mode & 0o7777)
                changed.append(path)
            for h in hosts:
                # the old name quoted shortly after the word "host" somewhere else: a human has to look
                near = re.compile(r"""(?i)host[^\n]{0,40}?['"=]\s*%s(:\d+)?(?![\w.-])""" % re.escape(h))
                for line in new_text.splitlines():
                    if near.search(line):
                        suspects.append("%s: %s" % (path, line.strip()[:160]))
                        break
    return changed, suspects


def main(argv):
    if argv[:1] == ["--users-sql"] and len(argv) == 4:
        inv, secrets = json.load(open(argv[1])), json.load(open(argv[2]))
        sql, missing = users_sql(inv, secrets, argv[3])
        sys.stdout.write(sql)
        for user, host, db, src_host in missing:
            sys.stderr.write("MISSING\t%s\t%s\t%s\t%s\n" % (user, host, db, src_host))
        return
    if argv[:1] == ["--convert-create-user"] and len(argv) in (2, 3):
        for line in sys.stdin:
            s = convert_create_user(line, argv[1], argv[2] if len(argv) == 3 else None)
            if s:
                print(s)
            elif line.strip():
                sys.exit(1)
        return
    if argv[:1] == ["--fix-db-hosts"] and len(argv) >= 4:
        changed, suspects = fix_db_hosts(argv[1], argv[3:], argv[2] or None)
        for c in changed:
            print("CHANGED\t%s" % c)
        for s in suspects:
            print("CHECK\t%s" % s)
        return
    stack_root = None
    base = None
    i = 0
    while i < len(argv):
        if argv[i] == "--stack-root" and i + 1 < len(argv):
            stack_root = argv[i + 1]
            i += 1
        elif argv[i] == "--base" and i + 1 < len(argv):
            base = argv[i + 1]
            i += 1
        i += 1
    doc = collect(base, stack_root)
    json.dump(doc, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:])
