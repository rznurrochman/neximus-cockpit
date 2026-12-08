"""Tests of scripts/lib/inventory_plesk.py (Plesk -> Cockpit inventory).

    python3 -m unittest discover -s scripts/tests            # unit tests (Python 3.6+, stdlib; openssl CLI optional)
    NXTEST_DOCKER=1 python3 -m unittest discover -s scripts/tests -p test_plesk.py
        # + the collector end-to-end in a throwaway container nxtest-plesk-<pid> (MariaDB holding a fake psa
        #   database, a fake `plesk` command, fake vhost folders); the container is removed afterwards

The fixtures (fixtures/plesk/) are rows as `plesk db -B` prints them; schema.sql holds only the tables and columns
the collector reads (names from Plesk's psadb.xml). secret_key.hex is a throwaway test key.
"""
import base64
import binascii
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "lib")
sys.path.insert(0, LIB)
import inventory_plesk as P  # noqa: E402
import cfdns  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "plesk")
TABLES = ["domains", "hosting", "sys_users", "accounts", "domain_aliases", "ftp_users", "data_bases", "DatabaseServers",
          "db_users", "mail", "mail_redir", "mail_aliases", "MailLists", "ScheduledTasks", "dns_zone", "dns_recs",
          "forwarding", "protected_dirs", "IP_Addresses"]
PLAINTEXTS = ["Ftp-Example-2024", "Wp-Secret-99", "Shop-Pass-123", "pg-Pass-777", "shortpw"]
MAIL_PASSWORD = "Mail-Never-Read"   # sym value of the mail account 30: must never be decrypted
HAVE_OPENSSL = shutil.which("openssl") is not None


def read(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


def write(path, data, mode="w"):
    with open(path, mode) as f:
        f.write(data)


def fixture_rows(table):
    return P.parse_tsv(read(os.path.join(FIX, table + ".tsv")))


KEY = binascii.unhexlify(read(os.path.join(FIX, "secret_key.hex")).strip())


def esc(v):
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace("\0", "\\0")


def make_cert(tmp, names):
    """Self-signed certificate + key (PEM text) for names, made with the openssl CLI."""
    key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
    subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                           "-days", "30", "-subj", "/CN=%s" % names[0],
                           "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return read(crt), read(key)


def openssl_sym(key, plain, pkcs7=False):
    """A Plesk-style sym value made with the openssl CLI (zero padding like Plesk, or PKCS#7)."""
    iv = os.urandom(16)
    data = plain.encode()
    args = ["openssl", "enc", "-aes-128-cbc", "-K", binascii.hexlify(key).decode(), "-iv", binascii.hexlify(iv).decode()]
    if not pkcs7:
        data += b"\0" * (-len(data) % 16)
        args.append("-nopad")
    ct = subprocess.check_output(args, input=data)
    return "$AES-128-CBC$%s$%s" % (base64.b64encode(iv).decode(), base64.b64encode(ct).decode())


class FakePsa(object):
    """The psa database in SQLite, answering like `plesk db -B` (header line, escaped, NULL)."""

    def __init__(self, extra=None):
        self.db = sqlite3.connect(":memory:")
        self.db.create_function("VERSION", 0, lambda: "10.11.6-MariaDB")
        self.db.executescript(read(os.path.join(FIX, "schema.sql")))
        for t in TABLES:
            self.insert(t, fixture_rows(t))
        for t, rows in (extra or {}).items():
            self.insert(t, rows)
        self.log = []

    def insert(self, table, rows):
        for r in rows:
            cols = list(r)
            self.db.execute("INSERT INTO %s (%s) VALUES (%s)" % (table, ",".join("`%s`" % c for c in cols), ",".join("?" * len(cols))),
                            [r[c] for c in cols])

    def batch(self, sql):
        self.log.append(sql)
        try:
            cur = self.db.execute(sql)
        except sqlite3.Error as e:
            return 1, "", "ERROR: %s" % e
        lines = ["\t".join(d[0] for d in cur.description)]
        for row in cur.fetchall():
            lines.append("\t".join("NULL" if v is None else esc(str(v)) for v in row))
        return 0, "\n".join(lines) + "\n", ""


class FakeHost(P.LocalHost):
    kind = "fake"

    def __init__(self, psa):
        self.psa = psa
        self.host = read(os.path.join(FIX, "host.txt"))
        self.probes = json.loads(read(os.path.join(FIX, "probes.json")))
        self.decrypted = []

    def sh(self, script, args=(), stdin=None, timeout=0):
        if script == P.SQL_SH:
            return self.psa.batch(args[0])
        if script == P.HOST_SH:
            return 0, self.host, ""
        if script == P.SITE_SH:
            return 0, self.probes.get(args[0], "@@NX end\n"), ""
        raise AssertionError("unexpected script")

    def decrypt(self, items):
        self.decrypted += list(items)
        return {i: P.decrypt_sym(v, KEY) for i, v in items.items()}


def cert_rows(tmp):
    if not HAVE_OPENSSL:
        return {}
    crt, key = make_cert(tmp, ["example.com", "www.example.com"])
    return {"certificates": [{"id": "5", "name": "Lets Encrypt example.com", "cert": crt, "pvt_key": key, "ca_cert": crt}]}


class Crypto(unittest.TestCase):
    def test_fixture_values(self):
        acc = {r["id"]: r["password"] for r in fixture_rows("accounts")}
        self.assertEqual(P.decrypt_sym(acc["20"], KEY), "Ftp-Example-2024")    # exactly one block, no padding
        self.assertEqual(P.decrypt_sym(acc["21"], KEY), "Wp-Secret-99")
        self.assertEqual(P.decrypt_sym(acc["26"], KEY), "shortpw")

    def test_wrong_key_or_garbage(self):
        acc = {r["id"]: r["password"] for r in fixture_rows("accounts")}
        self.assertIsNone(P.decrypt_sym(acc["21"], b"0123456789abcdef"))
        self.assertIsNone(P.decrypt_sym("$AES-128-CBC$bad$bad", KEY))
        self.assertIsNone(P.decrypt_sym("plain-text", KEY))
        self.assertIsNone(P.decrypt_sym(acc["21"], b""))

    def test_aes_known_answer(self):
        # FIPS-197 appendix C.1 (AES-128), as one CBC block with a zero IV
        key = binascii.unhexlify("000102030405060708090a0b0c0d0e0f")
        ct = binascii.unhexlify("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(P.aes128_cbc_decrypt(key, b"\0" * 16, ct), binascii.unhexlify("00112233445566778899aabbccddeeff"))

    @unittest.skipUnless(HAVE_OPENSSL, "openssl CLI missing")
    def test_openssl_generated(self):
        key = os.urandom(16)
        for plain in ("a", "Passw0rd!", "x" * 16, "ünïcødé-pass", "y" * 40):
            self.assertEqual(P.decrypt_sym(openssl_sym(key, plain), key), plain)
            self.assertEqual(P.decrypt_sym(openssl_sym(key, plain, pkcs7=True), key), plain)

    @unittest.skipUnless(HAVE_OPENSSL and shutil.which("od") and shutil.which("base64"), "openssl/od/base64 missing")
    def test_shell_decrypt_path(self):
        """RemoteHost.decrypt: the openssl CLI on the "Plesk server" (here: a local sh), key read there."""
        tmp = tempfile.mkdtemp()
        try:
            key = os.urandom(16)
            kf = os.path.join(tmp, "secret_key")
            write(kf, key, "wb")
            os.environ["PLESK_SECRET_KEY"] = kf
            host = P.RemoteHost(["sh", "-c"])
            vals = {"1": openssl_sym(key, "Remote-Pass-1"), "2": openssl_sym(key, "short"), "3": "$AES-128-CBC$x$y"}
            self.assertEqual(host.decrypt(vals), {"1": "Remote-Pass-1", "2": "short", "3": None})
        finally:
            os.environ.pop("PLESK_SECRET_KEY", None)
            shutil.rmtree(tmp)


class Parsers(unittest.TestCase):
    def test_parse_tsv(self):
        rows = P.parse_tsv("a\tb\tc\n1\tNULL\tx\\ny\\tz\\\\w\n2\t\t-\n")
        self.assertEqual(rows, [{"a": "1", "b": None, "c": "x\ny\tz\\w"}, {"a": "2", "b": "", "c": "-"}])
        self.assertEqual(P.parse_tsv(""), [])

    def test_sections(self):
        s = P.sections("junk\n@@NX a\n1\n2\n@@NX b\n\n@@NX end\n")
        self.assertEqual(s, {"a": "1\n2", "b": ""})

    def test_php_handlers(self):
        handlers = P.php_handlers(P.sections(read(os.path.join(FIX, "host.txt")))["php_handlers"])
        cases = {
            "plesk-php83-fpm": "8.3", "plesk-php74-cgi": "7.4", "plesk-php56-fastcgi": "5.6",
            "plesk-php80-fpm-dedicated": "8.0", "plesk-php81-fpm": "8.1", "alt-php82-fpm": "8.2", "fpm": "8.1",
        }
        for h, v in cases.items():
            self.assertEqual(P.php_version_of(h, handlers, None), (v, None), h)
        self.assertEqual(P.php_version_of("module", [], "PHP 7.4.33 (cli) (built: x)"), ("7.4", None))
        v, w = P.php_version_of("x-unknown", handlers, None)
        self.assertEqual(v, "8.3")
        self.assertIn("not recognised", w)

    def test_htaccess(self):
        self.assertIsNone(P.htaccess_warning("## /.htaccess\nRewriteRule ^index\\.php$ - [L]\nRewriteRule . /index.php [L]\n"))
        w = P.htaccess_warning("## /.htaccess\nRewriteRule ^old$ /new [R=301]\nphp_flag display_errors on\n")
        self.assertIn("rewrites/redirects", w)
        self.assertIn("php_value/php_flag", w)

    def test_site_dirs(self):
        su = {"10": {"home": "/var/www/vhosts/example.com"}}
        mk = lambda i, root: ({"id": i}, {"www_root": root, "sys_user_id": "10"})
        d = P.site_dirs([mk("1", "/var/www/vhosts/example.com/httpdocs"),
                         mk("2", "/var/www/vhosts/example.com/app/public"),
                         mk("3", "/var/www/vhosts/example.com/httpdocs/blog")], su)
        self.assertEqual(d["1"][:2], ("/var/www/vhosts/example.com/httpdocs", ""))
        self.assertEqual(d["2"][:2], ("/var/www/vhosts/example.com/app", "public"))
        self.assertEqual(d["3"][:2], ("/var/www/vhosts/example.com/httpdocs/blog", ""))   # inside site 1: not widened
        self.assertTrue(any("copied twice" in w for w in d["3"][2]))


class Cron(unittest.TestCase):
    SITES = [("/var/www/vhosts/example.com/httpdocs", "example-com"), ("/var/www/vhosts/example.com/shop", "shop")]

    def test_php_binary_and_paths(self):
        c, notes = P.rewrite_cron("/opt/plesk/php/8.2/bin/php -q /var/www/vhosts/example.com/httpdocs/cron.php >/dev/null 2>&1",
                                  self.SITES, "andi")
        self.assertEqual(c, "/usr/bin/php8.2 -q /var/www/users/andi/sites/example-com/cron.php >/dev/null 2>&1")
        self.assertEqual(notes, [])

    def test_longest_base_and_boundaries(self):
        sites = self.SITES + [("/var/www/vhosts/example.com/httpdocs/sub", "sub")]
        c, _ = P.rewrite_cron("cd /var/www/vhosts/example.com/httpdocs/sub && ls /var/www/vhosts/example.com/httpdocs2", sites, "andi")
        self.assertEqual(c, "cd /var/www/users/andi/sites/sub && ls /var/www/vhosts/example.com/httpdocs2")

    def test_chroot(self):
        c, notes = P.rewrite_cron("/usr/bin/php /httpdocs/cron/run.php --quiet", self.SITES, "andi", "/var/www/vhosts/example.com", True)
        self.assertEqual(c, "/usr/bin/php /var/www/users/andi/sites/example-com/cron/run.php --quiet")
        c, _ = P.rewrite_cron("/usr/bin/php /httpdocs/x.php", self.SITES, "andi", "/var/www/vhosts/example.com", False)
        self.assertEqual(c, "/usr/bin/php /httpdocs/x.php")

    def test_notes(self):
        _, notes = P.rewrite_cron("/var/www/vhosts/example.com/private/backup.sh", self.SITES, "andi")
        self.assertTrue(any("/var/www/vhosts" in n for n in notes))
        _, notes = P.rewrite_cron("plesk bin domain --list", self.SITES, "andi")
        self.assertTrue(any("Plesk tool" in n for n in notes))


class Zone(unittest.TestCase):
    def zone(self, zid="1"):
        z = [r for r in fixture_rows("dns_zone") if r["id"] == zid][0]
        recs = [r for r in fixture_rows("dns_recs") if r["dns_zone_id"] == zid]
        return z, recs, P.render_zone(z, recs)

    def test_roundtrip_through_cfdns(self):
        _, recs, text = self.zone()
        got = cfdns.parse_zone(text, "example.com")
        by = {}
        for r in got:
            by.setdefault((r["name"], r["type"]), []).append(r)
        self.assertEqual(by[("example.com", "SOA")][0]["content"].split()[:2], ["ns1.example.com.", "admin.example.com."])
        self.assertEqual(by[("example.com", "MX")][0]["content"], "10 mail.example.com.")
        self.assertEqual(by[("www.example.com", "CNAME")][0]["content"], "example.com.")
        self.assertEqual(by[("example.com", "NS")][0]["content"], "ns1.example.com.")
        self.assertEqual(by[("_sip._tcp.example.com", "SRV")][0]["content"], "10 5 5060 sip.example.com.")
        self.assertEqual(by[("example.com", "CAA")][0]["content"], '0 issue "letsencrypt.org"')
        self.assertEqual(by[("example.com", "AAAA")][0]["ttl"], 300)
        self.assertEqual(by[("example.com", "A")][0]["ttl"], 86400)
        self.assertNotIn("PTR", {r["type"] for r in got})
        spf = [r for r in by[("example.com", "TXT")]][0]["content"]
        self.assertEqual(spf, '"v=spf1 +a +mx ip4:203.0.113.10 -all"')
        dkim = by[("default._domainkey.example.com", "TXT")][0]["content"]
        self.assertEqual("".join(dkim.split('"')[1::2]), [r for r in recs if r["id"] == "8"][0]["val"])   # 300+ chars split
        note = by[("_note.example.com", "TXT")][0]["content"]
        self.assertEqual(note, '"say \\"hi\\" \\\\ bye"')

    def test_cfdns_from_file_moves_ips(self):
        _, _, text = self.zone()
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "example.com.db")
            write(path, text)
            cfdns.A = {"files": {"example.com": path}, "replace": {"203.0.113.10": "198.51.100.20"}, "drop": {"webmail"}, "source": "Plesk"}
            recs = cfdns.from_file("example.com")
            a = [r for r in recs if r["type"] == "A" and r["name"] == "example.com"][0]
            self.assertEqual(a["content"], "198.51.100.20")
            spf = [r for r in recs if r["type"] == "TXT" and r["name"] == "example.com"][0]
            self.assertIn("ip4:198.51.100.20", spf["content"])
            self.assertFalse([r for r in recs if r["type"] in ("SOA", "PTR")])
            self.assertFalse([r for r in recs if r["type"] == "NS" and r["name"] == "example.com"])
        finally:
            shutil.rmtree(tmp)

    def test_srv_caa_variants(self):
        self.assertEqual(P.render_record({"type": "SRV", "host": "_x._tcp.example.com.", "val": "1 2 3 t.example.com.", "opt": ""}),
                         "_x._tcp.example.com. IN SRV 1 2 3 t.example.com.")
        self.assertIsNone(P.render_record({"type": "SRV", "host": "_x._tcp.example.com.", "val": "t.example.com.", "opt": "bad"}))
        self.assertEqual(P.render_record({"type": "CAA", "host": "example.com.", "val": '0 issuewild "letsencrypt.org"', "opt": ""}),
                         'example.com. IN CAA 0 issuewild "letsencrypt.org"')
        self.assertIsNone(P.render_record({"type": "PTR", "host": "1.0.0.10.in-addr.arpa.", "val": "x.", "opt": ""}))


def build_fixture(subs="", tmp=None):
    tmp = tmp or tempfile.mkdtemp()
    psa = FakePsa(cert_rows(tmp))
    host = FakeHost(psa)
    raw = P.collect(host, subs)
    dns = os.path.join(tmp, "dns")
    os.makedirs(dns, exist_ok=True)
    out = P.build(json.loads(json.dumps(raw)), "andi", subs, dns, now=int(time.time()))
    return raw, out, psa, host, dns


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.raw, cls.out, cls.psa, cls.host, cls.dns = build_fixture("", cls.tmp)
        cls.inv, cls.sec = cls.out["inventory"], cls.out["secrets"]
        cls.sites = {s["name"]: s for s in cls.inv["sites"]}

    @classmethod
    def tearDownClass(cls):
        cls.psa.db.close()
        shutil.rmtree(cls.tmp)

    def test_source(self):
        src = self.inv["source"]
        self.assertEqual(src["panel"], "plesk")
        self.assertEqual(src["panel_version"], "18.0.76")
        self.assertEqual(src["hostname"], "plesk.example.com")
        self.assertEqual(src["os"]["id"], "almalinux")
        self.assertEqual(src["ips"], ["203.0.113.10", "10.0.0.5", "2001:db8::10", "198.51.100.7"])
        self.assertEqual(self.inv["version"], 1)

    def test_sites(self):
        self.assertEqual(sorted(self.sites), ["blog.example.com", "example.com", "other.example.net", "shop.example.net", "static.example.com"])
        ex = self.sites["example.com"]
        self.assertEqual(ex["slug"], "example-com")
        self.assertEqual(ex["domains"], ["example.com", "www.example.com", "example.org", "www.example.org"])
        self.assertEqual((ex["kind"], ex["php_version"]), ("php", "8.3"))
        self.assertEqual((ex["root"], ex["base_dir"], ex["web_root"]), ("/var/www/vhosts/example.com/httpdocs",) * 2 + ("",))
        self.assertTrue(ex["enabled"])
        self.assertEqual(ex["files"]["size_mb"], 120)
        self.assertIn("wp-config.php", ex["files"]["markers"])
        w = " | ".join(ex["warnings"])
        self.assertIn("php_value/php_flag", w)
        self.assertIn("access rules", w)
        self.assertIn("location, client_max_body_size", w)
        self.assertIn("password-protected directory /admin", w)
        shop = self.sites["shop.example.net"]
        self.assertEqual((shop["base_dir"], shop["web_root"]), ("/var/www/vhosts/example.com/shop.example.net", "public"))
        self.assertEqual(shop["php_version"], "7.4")
        self.assertEqual(shop["domains"], ["shop.example.net", "www.shop.example.net"])      # no nginx.conf: name + www
        self.assertIn("parent:artisan", shop["files"]["markers"])
        sw = " | ".join(shop["warnings"])
        self.assertNotIn(".htaccess", sw)                    # Laravel front controller only
        self.assertIn("Apache perl", sw)
        self.assertIn("vhost.conf", sw)
        self.assertEqual(self.sites["blog.example.com"]["php_version"], "8.1")              # vendor fpm handler
        self.assertEqual(self.sites["blog.example.com"]["domains"], ["blog.example.com"])  # subdomain: no www
        st = self.sites["static.example.com"]
        self.assertEqual((st["kind"], st["php_version"], st["enabled"]), ("static", None, False))
        other = self.sites["other.example.net"]
        self.assertEqual(other["php_version"], "8.3")
        self.assertTrue(any("not recognised" in x for x in other["warnings"]))
        for s in self.inv["sites"]:
            self.assertRegex(s["slug"], r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$")
        self.assertFalse([s for s in self.inv["sites"] if s["name"] in ("forward.example.net", "mailonly.example.org")])

    @unittest.skipUnless(HAVE_OPENSSL, "openssl CLI missing")
    def test_certs(self):
        self.assertEqual(len(self.inv["certs"]), 1)
        c = self.inv["certs"][0]
        self.assertEqual(c["name"], "lets-encrypt-example-com-5")
        self.assertEqual(c["domains"], ["example.com", "www.example.com"])
        self.assertFalse(c["expired"])
        ex = self.sites["example.com"]
        self.assertEqual((ex["cert"], ex["ssl"], ex["force_https"]), (c["name"], True, True))
        self.assertTrue(any("does not cover example.org, www.example.org" in w for w in ex["warnings"]))
        pem = self.sec["certs"][c["name"]]
        self.assertEqual(pem["fullchain"].count("BEGIN CERTIFICATE"), 2)
        self.assertIn("PRIVATE KEY", pem["privkey"])
        self.assertIsNone(self.sites["shop.example.net"]["cert"])

    def test_databases(self):
        dbs = {d["name"]: d for d in self.inv["databases"]}
        self.assertEqual(sorted(dbs), ["pg_other", "remote_db", "shop", "wp_example"])
        self.assertEqual((dbs["wp_example"]["engine"], dbs["wp_example"]["remote"], dbs["wp_example"]["username"]), ("mariadb", False, "wpuser"))
        self.assertEqual(dbs["shop"]["users"], ["shopuser", "shopro"])
        self.assertTrue(dbs["remote_db"]["remote"])
        self.assertEqual((dbs["pg_other"]["engine"], dbs["pg_other"]["remote"]), ("postgres", True))
        self.assertEqual(self.sec["databases"]["wp_example"], {"username": "wpuser", "password": "Wp-Secret-99"})
        self.assertEqual(self.sec["databases"]["shop"], {"username": "shopuser", "password": "Shop-Pass-123"})
        self.assertEqual(self.sec["db_users"], {"wpuser": "Wp-Secret-99", "shopuser": "Shop-Pass-123"})
        w = " | ".join(self.inv["warnings"])
        self.assertIn("pg_other is PostgreSQL", w)
        self.assertIn("remote server db.example.net", w)
        self.assertIn("anyuser", w)

    def test_ftp(self):
        ftp = {f["login"]: f for f in self.inv["ftp"]}
        self.assertEqual(sorted(ftp), ["exampleftp", "otherftp", "shopftp"])
        # three subscriptions go to one owner: the main FTP user is limited to its main site folder
        self.assertEqual(ftp["exampleftp"]["path"], "/var/www/vhosts/example.com/httpdocs")
        self.assertIn("was /var/www/vhosts/example.com", ftp["exampleftp"]["note"])
        self.assertEqual(ftp["shopftp"]["path"], "/var/www/vhosts/example.com/shop.example.net")
        self.assertNotIn("subscription root", ftp["shopftp"]["note"])
        self.assertEqual(self.sec["ftp"]["exampleftp"], {"hash": None, "password": "Ftp-Example-2024"})
        self.assertEqual(self.sec["ftp"]["shopftp"]["password"], "shortpw")
        self.assertTrue(self.sec["ftp"]["otherftp"]["hash"].startswith("$6$"))

    def test_mail(self):
        m = self.inv["mail"]
        self.assertTrue(m["installed"])
        boxes = {b["address"]: b for b in m["mailboxes"]}
        self.assertEqual(sorted(boxes), ["info@example.com", "sales@example.com", "team@other.example.net"])
        self.assertEqual(boxes["info@example.com"]["quota_mb"], 0)
        self.assertEqual(boxes["sales@example.com"]["quota_mb"], 100)
        self.assertEqual(boxes["team@other.example.net"]["quota_mb"], 5)
        self.assertEqual(boxes["info@example.com"]["full_name"], "Info Desk")
        self.assertEqual(boxes["info@example.com"]["source_maildir"], "/var/qmail/mailnames/example.com/info/Maildir")
        al = {a["address"]: a["goto"] for a in m["aliases"]}
        self.assertEqual(al["sales@example.com"], ["sales@example.com", "boss@example.net"])
        self.assertEqual(al["fwd@example.com"], ["a@example.net", "b@example.net"])
        self.assertEqual(al["contact@example.com"], ["info@example.com"])
        self.assertEqual(al["info@example.org"], ["info@example.com"])            # alias domain receiving mail
        self.assertEqual(al["fwd@example.org"], ["fwd@example.com"])
        doms = {d["domain"]: d for d in m["domains"]}
        self.assertEqual(sorted(doms), ["example.com", "example.org", "other.example.net"])
        self.assertEqual((doms["example.com"]["mailboxes"], doms["example.com"]["aliases"]), (2, 3))
        w = " | ".join(self.inv["warnings"])
        self.assertIn("sales@example.com has an autoresponder", w)
        self.assertIn("mailing list news@example.com", w)

    def test_mail_passwords_never_read(self):
        acc_sql = [s for s in self.psa.log if "FROM accounts" in s]
        self.assertEqual(len(acc_sql), 1)
        self.assertNotIn("30", re.findall(r"\d+", acc_sql[0].split("IN", 1)[1]))
        self.assertNotIn("30", self.host.decrypted)
        blob = json.dumps(self.raw) + json.dumps(self.out)
        self.assertNotIn(MAIL_PASSWORD, blob)
        self.assertNotIn([r for r in fixture_rows("accounts") if r["id"] == "30"][0]["password"], blob)

    def test_inventory_has_no_secret(self):
        blob = json.dumps(self.inv)
        for p in PLAINTEXTS + ["$AES-128-CBC$", "$6$abcdefgh", "PRIVATE KEY", "*2470C0C06DEE"]:
            self.assertNotIn(p, blob)

    def test_cron(self):
        cron = {c["name"].split()[0]: c for c in self.inv["cron"]}
        self.assertEqual(sorted(cron), ["plesk-1", "plesk-2", "plesk-5", "plesk-6"])
        self.assertEqual(cron["plesk-1"]["command"], "/usr/bin/php8.3 /var/www/users/andi/sites/example-com/wp-cron.php")
        self.assertEqual(cron["plesk-1"]["schedule"], "*/5 * * * *")
        self.assertEqual(cron["plesk-2"]["command"], "/usr/bin/php /var/www/users/andi/sites/example-com/cron/run.php --quiet")
        self.assertEqual(cron["plesk-5"]["command"], "cd /var/www/users/andi/sites/shop-example-net && /usr/bin/php7.4 artisan schedule:run")
        self.assertFalse(cron["plesk-5"]["enabled"])
        self.assertTrue(cron["plesk-6"]["notes"])
        self.assertTrue(all(c["type"] == "exec" and not c["aapanel_internal"] for c in self.inv["cron"]))
        w = " | ".join(self.inv["warnings"])
        self.assertIn("'http' task", w)
        self.assertIn("server administrator", w)

    def test_dns(self):
        files = self.inv["dns"]["zone_files"]
        self.assertEqual(sorted(files), ["example.com", "example.org", "shop.example.net"])   # subdomain zones, slave skipped
        for z, path in files.items():
            self.assertTrue(path.startswith(self.dns))
            recs = cfdns.parse_zone(read(path), z)
            self.assertTrue(any(r["type"] == "A" for r in recs))
        w = " | ".join(self.inv["warnings"])
        self.assertIn("forward.example.net is a standard forwarding to https://example.com/", w)

    def test_contract_types(self):
        inv = self.inv
        for k in ("sites", "certs", "databases", "ftp", "cron", "stacks", "panel_sites_without_vhost"):
            self.assertIsInstance(inv[k], list)
        for s in inv["sites"]:
            for k in ("name", "slug", "domains", "kind", "root", "base_dir", "web_root", "php_version", "proxy", "cert", "ssl",
                      "force_https", "hsts", "http2", "client_max_body_mb", "rewrite", "enabled", "files", "warnings"):
                self.assertIn(k, s)
            self.assertIn(s["kind"], ("static", "php"))
        for c in inv["cron"]:
            self.assertRegex(c["schedule"], r"^\S+ \S+ \S+ \S+ \S+$")
        for d in inv["mail"]["domains"]:
            self.assertIn("mailboxes", d)   # plan.py prints these counts
        json.dumps(inv)

    def test_subscription_filter(self):
        tmp = tempfile.mkdtemp()
        try:
            raw, out, psa, host, dns = build_fixture("other.example.net", tmp)
            inv, sec = out["inventory"], out["secrets"]
            self.assertEqual([s["name"] for s in inv["sites"]], ["other.example.net"])
            self.assertEqual([d["name"] for d in inv["databases"]], ["pg_other"])
            self.assertEqual([(f["login"], f["path"]) for f in inv["ftp"]], [("otherftp", "/var/www/vhosts/other.example.net")])
            self.assertEqual([b["address"] for b in inv["mail"]["mailboxes"]], ["team@other.example.net"])
            self.assertEqual(inv["cron"], [])
            self.assertEqual(inv["dns"]["zone_files"], {})
            self.assertEqual(inv["subscriptions"], ["other.example.net"])
            self.assertEqual(sorted(raw["probes"]), ["6"])          # only the subscription's folders were probed
            self.assertNotIn("Wp-Secret-99", json.dumps(raw))       # other subscriptions' passwords not decrypted
            self.assertEqual(sec["databases"]["pg_other"]["password"], "pg-Pass-777")
            psa.db.close()
        finally:
            shutil.rmtree(tmp)

    def test_cli_map(self):
        tmp = tempfile.mkdtemp()
        try:
            rawf = os.path.join(tmp, "raw.json")
            write(rawf, json.dumps(self.raw))
            out = subprocess.check_output([sys.executable, os.path.join(LIB, "inventory_plesk.py"), "map", rawf,
                                           "--owner", "bob", "--dns-dir", os.path.join(tmp, "dns")])
            d = json.loads(out.decode())
            self.assertEqual(sorted(d), ["inventory", "secrets"])
            self.assertTrue(os.path.isfile(os.path.join(tmp, "dns", "example.com.db")))
            self.assertIn("/var/www/users/bob/sites/", d["inventory"]["cron"][0]["command"])
        finally:
            shutil.rmtree(tmp)


# ---------------------------------------------------------------- end-to-end in docker

SETUP_SH = r'''
set -e
mkdir -p /etc/psa/private /usr/local/psa /etc/fake-plesk /usr/local/bin
printf '%s' '$AES-128-CBC$ZmFrZQ==$ZmFrZQ==' > /etc/psa/.psa.shadow
printf 'HTTPD_VHOSTS_D /var/www/vhosts\nPLESK_MAILNAMES_D /var/qmail/mailnames\n' > /etc/psa/psa.conf
echo "18.0.76 Ubuntu 24.04 1800251010.10" > /usr/local/psa/version
cat > /usr/local/bin/plesk <<'EOF'
#!/bin/sh
# fake `plesk`: `plesk db ARGS` -> the client on the psa database, `plesk bin php_handler --list` -> fixture
case "$1" in
  db) shift; exec mariadb psa "$@" ;;
  bin) [ "$2" = php_handler ] && exec cat /etc/fake-plesk/php_handlers.json ;;
esac
echo "fake plesk: $*" >&2; exit 1
EOF
chmod 755 /usr/local/bin/plesk
V=/var/www/vhosts
mkdir -p $V/example.com/httpdocs/wp-content/uploads $V/example.com/shop.example.net/public $V/example.com/blog.example.com \
         $V/example.com/static.example.com $V/other.example.net/httpdocs $V/system/example.com/conf $V/system/shop.example.net/conf
touch $V/example.com/httpdocs/wp-config.php $V/example.com/httpdocs/index.php $V/example.com/shop.example.net/artisan \
      $V/example.com/shop.example.net/composer.json $V/example.com/shop.example.net/public/index.php \
      $V/example.com/blog.example.com/index.php $V/example.com/static.example.com/index.html $V/other.example.net/httpdocs/index.php
printf '# BEGIN WordPress\nRewriteEngine On\nRewriteRule ^index\\.php$ - [L]\nRewriteRule . /index.php [L]\nphp_value upload_max_filesize 64M\n' > $V/example.com/httpdocs/.htaccess
printf 'Deny from all\n' > $V/example.com/httpdocs/wp-content/uploads/.htaccess
printf '<IfModule mod_rewrite.c>\nOptions -MultiViews -Indexes\nRewriteRule ^ index.php [L]\n</IfModule>\n' > $V/example.com/shop.example.net/public/.htaccess
printf 'location /legacy { return 301 /new; }\nclient_max_body_size 64m;\n' > $V/system/example.com/conf/vhost_nginx.conf
printf 'server {\n\tserver_name example.com;\n\tserver_name www.example.com;\n\tserver_name example.org;\n\tserver_name www.example.org;\n\tserver_name ipv4.example.com;\n}\n' > $V/system/example.com/conf/nginx.conf
ln -s nginx.conf $V/system/example.com/conf/last_nginx.conf
printf '<Directory %s>\n</Directory>\n' $V/example.com/shop.example.net > $V/system/shop.example.net/conf/vhost.conf
'''


def sql_value(v):
    if v is None:
        return "NULL"
    return "'%s'" % v.replace("\\", "\\\\").replace("'", "\\'")


@unittest.skipUnless(os.environ.get("NXTEST_DOCKER") == "1" and shutil.which("docker"), "end-to-end: set NXTEST_DOCKER=1")
class CollectorInDocker(unittest.TestCase):
    NAME = "nxtest-plesk-%d" % os.getpid()
    IMAGE = os.environ.get("NXTEST_PLESK_IMAGE", "mariadb:11")

    @classmethod
    def dx(cls, script, stdin=None, check=True):
        p = subprocess.Popen(["docker", "exec", "-i", cls.NAME, "sh", "-c", script], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate(stdin)
        if check and p.returncode:
            raise AssertionError("docker exec failed (%d): %s\n%s" % (p.returncode, script[:200], err.decode()))
        return out

    @classmethod
    def setUpClass(cls):
        subprocess.check_call(["docker", "run", "-d", "--name", cls.NAME, "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1", cls.IMAGE],
                              stdout=subprocess.DEVNULL)
        try:
            for _ in range(90):
                # over TCP: the image's entrypoint first runs a temporary socket-only server, then restarts it
                if subprocess.call(["docker", "exec", cls.NAME, "mariadb", "-h127.0.0.1", "-e", "SELECT 1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError("MariaDB in %s did not start" % cls.NAME)
            cls.dx("command -v python3 >/dev/null && command -v openssl >/dev/null || "
                   "(apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openssl >/dev/null)")
            cls.dx(SETUP_SH)
            cls.dx("cat > /etc/psa/private/secret_key && chmod 600 /etc/psa/private/secret_key", KEY)
            handlers = P.sections(read(os.path.join(FIX, "host.txt")))["php_handlers"]
            cls.dx("cat > /etc/fake-plesk/php_handlers.json", handlers.encode())
            # the fake psa database: fixture schema + rows + a certificate made now
            cls.tmp = tempfile.mkdtemp()
            sql = ["CREATE DATABASE psa;", "USE psa;", read(os.path.join(FIX, "schema.sql"))]
            tables = {t: fixture_rows(t) for t in TABLES}
            tables.update(cert_rows(cls.tmp))
            for t, rows in tables.items():
                for r in rows:
                    sql.append("INSERT INTO %s (%s) VALUES (%s);" % (t, ",".join("`%s`" % c for c in r), ",".join(sql_value(v) for v in r.values())))
            cls.dx("mariadb", "\n".join(sql).encode())
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        subprocess.call(["docker", "rm", "-f", cls.NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if getattr(cls, "tmp", None):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def check(self, raw):
        self.assertEqual(raw["errors"], [], raw["errors"])
        dns = os.path.join(self.tmp, "dns-" + raw["collector"])
        os.makedirs(dns, exist_ok=True)
        out = P.build(raw, "andi", "", dns)
        inv, sec = out["inventory"], out["secrets"]
        sites = {s["name"]: s for s in inv["sites"]}
        self.assertEqual(sorted(sites), ["blog.example.com", "example.com", "other.example.net", "shop.example.net", "static.example.com"])
        ex = sites["example.com"]
        self.assertEqual(ex["domains"], ["example.com", "www.example.com", "example.org", "www.example.org"])   # from nginx.conf
        self.assertIn("wp-config.php", ex["files"]["markers"])
        self.assertIsNotNone(ex["files"]["size_mb"])
        w = " | ".join(ex["warnings"])
        self.assertIn("php_value/php_flag", w)
        self.assertIn("/wp-content/uploads/.htaccess", w)
        self.assertIn("location, client_max_body_size", w)
        shop = sites["shop.example.net"]
        self.assertEqual(shop["web_root"], "public")
        self.assertIn("parent:artisan", shop["files"]["markers"])
        self.assertFalse([x for x in shop["warnings"] if ".htaccess" in x])
        self.assertTrue([x for x in shop["warnings"] if "vhost.conf" in x])
        self.assertEqual(sites["blog.example.com"]["php_version"], "8.1")
        self.assertEqual(sec["databases"]["wp_example"]["password"], "Wp-Secret-99")
        self.assertEqual(sec["ftp"]["exampleftp"]["password"], "Ftp-Example-2024")
        self.assertEqual(sec["ftp"]["shopftp"]["password"], "shortpw")
        self.assertTrue(sec["ftp"]["otherftp"]["hash"].startswith("$6$"))
        self.assertEqual(inv["source"]["panel_version"], "18.0.76")
        self.assertIn("MariaDB", inv["source"]["mysql_version"])
        self.assertTrue(inv["source"]["ips"])
        self.assertEqual(sorted(inv["dns"]["zone_files"]), ["example.com", "example.org", "shop.example.net"])
        self.assertEqual(len(inv["mail"]["mailboxes"]), 3)
        if HAVE_OPENSSL:
            self.assertEqual(ex["cert"], "lets-encrypt-example-com-5")
        self.assertNotIn(MAIL_PASSWORD, json.dumps(raw) + json.dumps(out))
        return out

    def test_python_collector(self):
        with open(os.path.join(LIB, "inventory_plesk.py"), "rb") as f:
            raw = json.loads(self.dx("python3 - collect", f.read()).decode())
        self.assertEqual(raw["collector"], "python")
        self.check(raw)

    def test_shell_collector(self):
        raw = P.collect(P.RemoteHost(["docker", "exec", "-i", self.NAME, "sh", "-c"]))
        self.assertEqual(raw["collector"], "shell")
        self.check(raw)

    def test_both_collectors_agree(self):
        with open(os.path.join(LIB, "inventory_plesk.py"), "rb") as f:
            a = json.loads(self.dx("python3 - collect", f.read()).decode())
        b = P.collect(P.RemoteHost(["docker", "exec", "-i", self.NAME, "sh", "-c"]))
        for k in ("tables", "accounts", "probes"):
            self.assertEqual(a[k], b[k], k)


# ---------------------------------------------------------------- migrate-plesk.sh

SCRIPT = os.path.join(HERE, "..", "migrate-plesk.sh")


def state_dir(tmp, mysql_version=None):
    """A state folder holding the inventory/secrets built from the fixtures (what `inventory` would save)."""
    _, out, psa, _, _ = build_fixture("", tmp)
    psa.db.close()
    if mysql_version:
        out["inventory"]["source"]["mysql_version"] = mysql_version
    st = os.path.join(tmp, "state")
    os.makedirs(st, exist_ok=True)
    write(os.path.join(st, "inventory.json"), json.dumps(out["inventory"]))
    write(os.path.join(st, "secrets.json"), json.dumps(out["secrets"]))
    return st


def fake_bin(tmp, files):
    d = os.path.join(tmp, "bin")
    os.makedirs(d, exist_ok=True)
    for name, body in files.items():
        write(os.path.join(d, name), body)
        os.chmod(os.path.join(d, name), 0o755)
    return d


class ScriptDryRun(unittest.TestCase):
    """Every command of migrate-plesk.sh with --dry-run on a fixture inventory: nothing is run, nothing contacted."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.state = state_dir(cls.tmp)
        # no network in tests: the public-IP lookup fails and falls back to `hostname -I`; ssh must never run
        cls.bin = fake_bin(cls.tmp, {"curl": "#!/bin/sh\nexit 7\n", "ssh": "#!/bin/sh\necho 'ssh called' >&2\nexit 99\n",
                                      "hostname": "#!/bin/sh\necho 198.51.100.20\n"})
        cls.token = os.path.join(cls.tmp, "cf-token")
        write(cls.token, "test-token\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_script(self, *args):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], COCKPIT_LOG=os.path.join(self.tmp, "log"),
                   COCKPIT_FAMILY="debian")
        p = subprocess.Popen(["bash", SCRIPT, "--dry-run", "--from", "root@plesk.example.com", "--state-dir", self.state] + list(args),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, stdin=subprocess.DEVNULL)
        out = p.communicate()[0].decode()
        self.assertEqual(p.returncode, 0, out)
        self.assertNotIn("ssh called", out)
        return out

    def test_help(self):
        p = subprocess.Popen(["bash", SCRIPT, "-h"], stdout=subprocess.PIPE)
        self.assertIn("final-sync", p.communicate()[0].decode())

    def test_plan(self):
        out = self.run_script("plan")
        self.assertIn("Plesk", out)
        self.assertIn("== Plesk specifics", out)
        self.assertIn("forward.example.net is a standard forwarding", out)

    def test_inventory(self):
        out = self.run_script("inventory")
        self.assertIn("Reading Plesk on root@plesk.example.com", out)

    def test_prepare(self):
        out = self.run_script("prepare")
        self.assertIn("install.sh --admin-user andi --panel-port 7843 --dry-run --with-mail", out)
        self.assertIn("rsync -a --delete -e ssh -o BatchMode=yes", out)
        self.assertIn("root@plesk.example.com:/var/www/vhosts/example.com/shop.example.net/ /var/www/users/andi/sites/shop-example-net/", out)
        self.assertIn("root@plesk.example.com:/var/qmail/mailnames/example.com/info/Maildir/ /www/vmail/example.com/info/", out)
        self.assertIn("dump wp_example", out)
        self.assertNotIn("dump remote_db", out)
        self.assertNotIn("dump pg_other", out)

    def test_import_final_sync_cutover(self):
        self.assertIn("neximus import --file", self.run_script("import"))
        self.assertIn("Databases from root@plesk.example.com", self.run_script("final-sync"))
        out = self.run_script("cutover")
        self.assertIn("Point DNS at this server", out)
        self.assertIn("203.0.113.10", out)

    def test_other_commands(self):
        self.assertIn("would re-issue", self.run_script("certs"))
        out = self.run_script("dns-to-cloudflare", "--cf-token-file", self.token)
        self.assertIn("--zone-file example.com=", out)
        self.assertIn("--replace-ip 203.0.113.10=", out)
        self.assertIn("inventory", self.run_script("status"))

    def test_bad_options(self):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], COCKPIT_LOG=os.path.join(self.tmp, "log"),
                   COCKPIT_FAMILY="debian")
        for args in (["--from", "bad host", "plan"], ["--subscriptions", "a b", "plan"], ["prepare", "--state-dir", self.tmp + "/none"],
                     ["--in-place", "plan"]):
            p = subprocess.Popen(["bash", SCRIPT, "--dry-run"] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            p.communicate()
            self.assertNotEqual(p.returncode, 0, args)


class ScriptPlatforms(unittest.TestCase):
    """migrate-plesk.sh --dry-run on a new server of the RHEL family / Arch (stubbed platform table, docs/PLATFORMS.md):
    web group of the site folders, SELinux relabels (RHEL), no firewall command, the Debian run unchanged."""

    STUBS = {
        "rhel": {"COCKPIT_FAMILY": "rhel", "COCKPIT_OS_PRETTY": "Rocky Linux 9.5 (Blue Onyx)", "COCKPIT_PKG": "dnf",
                 "COCKPIT_FIREWALL": "firewalld", "COCKPIT_WEB_USER": "nginx", "COCKPIT_WEB_GROUP": "nginx",
                 "COCKPIT_SELINUX_APPLICABLE": "1", "COCKPIT_MAIL_GROUP": "mail"},
        "arch": {"COCKPIT_FAMILY": "arch", "COCKPIT_OS_PRETTY": "Arch Linux", "COCKPIT_PKG": "pacman", "COCKPIT_FIREWALL": "ufw",
                 "COCKPIT_WEB_USER": "http", "COCKPIT_WEB_GROUP": "http", "COCKPIT_SELINUX_APPLICABLE": "0", "COCKPIT_MAIL_GROUP": "mail"},
    }

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.state = state_dir(cls.tmp)
        cls.bin = fake_bin(cls.tmp, {"curl": "#!/bin/sh\nexit 7\n", "ssh": "#!/bin/sh\necho 'ssh called' >&2\nexit 99\n",
                                      "hostname": "#!/bin/sh\necho 198.51.100.20\n"})

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_script(self, family, *args):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], COCKPIT_LOG=os.path.join(self.tmp, "log"),
                   **self.STUBS[family])
        p = subprocess.Popen(["bash", SCRIPT, "--dry-run", "--from", "root@plesk.example.com", "--state-dir", self.state] + list(args),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, stdin=subprocess.DEVNULL)
        out = p.communicate()[0].decode()
        self.assertEqual(p.returncode, 0, out)
        self.assertNotIn("ssh called", out)
        for w in ("ufw ", "firewall-cmd", "--reload"):
            self.assertNotIn(w, out)
        return out

    @unittest.skipIf(os.path.exists("/etc/neximus/cockpit.env"), "this machine has an installed panel")
    def test_rhel_prepare(self):
        out = self.run_script("rhel", "prepare")
        self.assertIn("install -d -m 2750 -o cp-andi -g nginx /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:nginx /var/www/users/andi/sites/shop-example-net", out)
        self.assertNotIn("www-data", out)
        self.assertIn("SELinux: would relabel (restorecon -R -F) /var/www/users/andi/sites\n", out)
        self.assertIn("SELinux: would relabel (restorecon -R -F) /www/vmail/example.com/info", out)
        self.assertIn("install.sh --admin-user andi --panel-port 7843 --dry-run --with-mail", out)

    @unittest.skipIf(os.path.exists("/etc/neximus/cockpit.env"), "this machine has an installed panel")
    def test_arch_prepare(self):
        out = self.run_script("arch", "prepare")
        self.assertIn("chown -R cp-andi:http /var/www/users/andi/sites/shop-example-net", out)
        self.assertNotIn("www-data", out)
        self.assertNotIn("SELinux", out)

    def test_rhel_import_final_sync_cutover(self):
        self.assertIn("neximus import --file", self.run_script("rhel", "import"))
        out = self.run_script("rhel", "final-sync")
        self.assertIn("SELinux: would relabel (restorecon -R -F) /var/www/users/andi/sites", out)
        self.assertIn("Point DNS at this server", self.run_script("rhel", "cutover"))

    def test_inventory_needs_no_tools_in_dry_run(self):
        # the tools (python3, rsync, ...) are on this machine: nothing to install, no package manager run
        out = self.run_script("rhel", "inventory")
        self.assertNotIn("dnf ", out)


@unittest.skipUnless(os.environ.get("NXTEST_DOCKER") == "1" and shutil.which("docker") and shutil.which("zstd"),
                     "end-to-end: set NXTEST_DOCKER=1 (needs docker and zstd)")
class DumpRestoreInDocker(unittest.TestCase):
    """dump_databases / restore_databases / fix_locked_users of migrate-plesk.sh between two throwaway containers:
    "Plesk" (MariaDB, or MySQL 8.4 when the image is here) and "new server" (MariaDB). ssh and mariadb are fake
    commands that go through `docker exec`."""
    NEW_IMAGE = os.environ.get("NXTEST_PLESK_IMAGE", "mariadb:11")
    SHADOW = "$AES-128-CBC$ZmFrZQ==$ZmFrZQ=="

    def start(self, name, image, env):
        subprocess.check_call(["docker", "run", "-d", "--name", name] + sum((["-e", e] for e in env), []) + [image], stdout=subprocess.DEVNULL)
        self.addCleanup(subprocess.call, ["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        client = "mysql" if image.startswith("mysql") else "mariadb"
        for _ in range(120):
            if subprocess.call(["docker", "exec", name, client, "-uroot", "-h127.0.0.1", "-e", "SELECT 1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
                return client
            time.sleep(1)
        raise AssertionError("%s did not start" % name)

    def sql(self, name, client, sql, user="root", pw=None, extra=()):
        cmd = ["docker", "exec", "-i"] + (["-e", "MYSQL_PWD=" + pw] if pw else []) + [name, client, "-u" + user, "-N", "-B"] + list(extra)
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate(sql.encode())
        return p.returncode, out.decode(), err.decode()

    def roundtrip(self, src_image, mysql_version):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        src, new = "nxtest-plesk-%d-src" % os.getpid(), "nxtest-plesk-%d-new" % os.getpid()
        sc = self.start(src, src_image, ["MYSQL_ALLOW_EMPTY_PASSWORD=1", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1"])
        nc = self.start(new, self.NEW_IMAGE, ["MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1"])
        subprocess.check_call(["docker", "exec", src, "sh", "-c", "mkdir -p /etc/psa && printf '%s' '" + self.SHADOW + "' > /etc/psa/.psa.shadow"])
        rc, _, err = self.sql(src, sc, """
            CREATE USER 'admin'@'localhost' IDENTIFIED BY '%s'; GRANT ALL ON *.* TO 'admin'@'localhost' WITH GRANT OPTION;
            CREATE DATABASE wp_example DEFAULT CHARACTER SET utf8mb4;
            CREATE TABLE wp_example.posts (id INT PRIMARY KEY, title VARCHAR(100), data BLOB) DEFAULT CHARSET=utf8mb4;
            INSERT INTO wp_example.posts VALUES (1, 'h\\u00e9llo', 0x00ff00);
            CREATE DATABASE shop; CREATE TABLE shop.t (a INT);
            CREATE PROCEDURE shop.p() SELECT 42;
            CREATE USER 'wpuser'@'%%' IDENTIFIED BY 'Wp-Secret-99'; GRANT ALL ON wp_example.* TO 'wpuser'@'%%';
            CREATE USER 'shopuser'@'localhost' IDENTIFIED BY 'Shop-Pass-123'; GRANT ALL ON shop.* TO 'shopuser'@'localhost';
            CREATE USER 'shopro'@'%%' IDENTIFIED BY 'Ro-Pass-456'; GRANT SELECT ON shop.* TO 'shopro'@'%%';
        """.replace("\\u00e9", "é") % self.SHADOW, extra=["--default-character-set=utf8mb4"])
        self.assertEqual(rc, 0, err)
        st = state_dir(tmp, mysql_version)
        fb = fake_bin(tmp, {
            # ssh [-o X]... HOST COMMAND -> docker exec SRC sh -c COMMAND
            "ssh": '#!/bin/sh\nwhile [ "$1" = -o ]; do shift 2; done\nshift\nexec docker exec -i %s sh -c "$*"\n' % src,
            "mariadb": '#!/bin/sh\nexec docker exec -i %s mariadb "$@"\n' % new,
        })
        env = dict(os.environ, PATH=fb + os.pathsep + os.environ["PATH"], COCKPIT_LOG=os.path.join(tmp, "log"), MIGRATE_PLESK_FUNCTIONS_ONLY="1")
        step = ('. "$0" --from root@plesk.example.com --state-dir "$1" status >/dev/null && '
                'for i in 1 2; do dump_databases "$1/db" && drop_migrated_databases && restore_databases "$1/db" && fix_locked_users "$1/db"; done')
        p = subprocess.Popen(["bash", "-c", step, SCRIPT, st], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, stdin=subprocess.DEVNULL)
        out = p.communicate()[0].decode()
        self.assertEqual(p.returncode, 0, out)
        self.assertTrue(os.path.getsize(os.path.join(st, "db", "wp_example.sql.zst")) > 0)
        self.assertEqual(oct(os.stat(os.path.join(st, "db", "users.sql")).st_mode & 0o777), "0o600")
        users_sql = read(os.path.join(st, "db", "users.sql"))
        self.assertNotIn("Wp-Secret-99", users_sql)
        rc, got, err = self.sql(new, nc, "SELECT title, HEX(data) FROM wp_example.posts")
        self.assertEqual((rc, got.strip()), (0, "héllo\t00FF00"), err)
        rc, got, err = self.sql(new, nc, "CALL shop.p()")
        self.assertEqual(got.strip(), "42", err)
        # the applications' users log in with their old passwords
        rc, got, err = self.sql(new, nc, "SELECT COUNT(*) FROM posts", "wpuser", "Wp-Secret-99", ["-h127.0.0.1", "wp_example"])
        self.assertEqual((rc, got.strip()), (0, "1"), err)
        rc, got, err = self.sql(new, nc, "SELECT COUNT(*) FROM t", "shopuser", "Shop-Pass-123", ["shop"])
        self.assertEqual((rc, got.strip()), (0, "0"), err)
        return out, users_sql, new, nc

    def test_from_mariadb(self):
        out, users_sql, new, nc = self.roundtrip(self.NEW_IMAGE, "11.4.2-MariaDB")
        self.assertIn("CREATE USER `wpuser`@`%`", users_sql)
        self.assertNotIn("ACCOUNT LOCK", users_sql)
        rc, got, _ = self.sql(new, nc, "SELECT 1", "shopro", "Ro-Pass-456", ["-h127.0.0.1"])
        self.assertEqual(got.strip(), "1")       # its hash moved as it is

    @unittest.skipUnless(subprocess.call(["docker", "image", "inspect", "mysql:8.4"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
                         if shutil.which("docker") else False, "mysql:8.4 image not present")
    def test_from_mysql8(self):
        out, users_sql, new, nc = self.roundtrip("mysql:8.4", "8.4.3")
        self.assertIn("CREATE USER 'wpuser'@'%' ACCOUNT LOCK;", users_sql)
        self.assertNotIn("caching_sha2", users_sql)
        # shopro's Plesk password is a crypt hash (fixture): unknown, so the account stays locked
        self.assertIn("shopro@%: MySQL 8 password unknown", out)
        rc, _, _ = self.sql(new, nc, "SELECT 1", "shopro", "Ro-Pass-456", ["-h127.0.0.1"])
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
