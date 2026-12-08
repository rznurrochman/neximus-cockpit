"""Tests of scripts/lib/inventory_cpanel.py and a dry run of scripts/migrate-cpanel.sh on a fixture archive.

    python3 -m unittest discover -s scripts/tests

The fixture account (fixtures/cpanel/cpmove-andi) is shaped like a pkgacct archive. Certificates are made here with
openssl (throwaway, self-signed); Maildir tmp/ folders are created here too (git keeps no empty folder).
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SCRIPTS, "lib"))
import inventory_cpanel as ic  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "cpanel", "cpmove-andi")
HAVE_OPENSSL = shutil.which("openssl") is not None


def readf(path):
    with open(path) as f:
        return f.read()


def sh(*args, **kw):
    return subprocess.run(list(args), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def make_account(dest):
    """Copy the fixture to dest/cpmove-andi and add certificates + Maildir tmp folders."""
    acct = os.path.join(dest, "cpmove-andi")
    shutil.copytree(FIXTURE, acct, symlinks=True)
    for box in ("example.com/info", "example.com/sales", "example.net/contact"):
        for sub in ("cur", "new", "tmp"):
            os.makedirs(os.path.join(acct, "homedir", "mail", box, sub), exist_ok=True)
    tls = os.path.join(acct, "apache_tls")
    os.makedirs(tls, exist_ok=True)
    if HAVE_OPENSSL:
        w = os.path.join(dest, "pki")
        os.makedirs(w)
        p = lambda n: os.path.join(w, n)  # noqa: E731
        # example.com: EC key in PKCS#8 ("BEGIN PRIVATE KEY"), key then certificate
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", p("k1"),
           "-out", p("c1"), "-days", "30", "-subj", "/CN=example.com",
           "-addext", "subjectAltName=DNS:example.com,DNS:www.example.com,DNS:example.org")
        with open(os.path.join(tls, "example.com"), "w") as f:
            f.write(readf(p("k1")) + readf(p("c1")))
        # example.net: traditional RSA key, then the CA certificate BEFORE the leaf (the leaf is found by its key)
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", p("cak"), "-out", p("ca"), "-days", "30", "-subj", "/CN=Test CA")
        sh("openssl", "genrsa", "-traditional", "-out", p("k2"), "2048")
        sh("openssl", "req", "-new", "-key", p("k2"), "-subj", "/CN=example.net", "-out", p("csr"))
        with open(p("ext"), "w") as f:
            f.write("subjectAltName=DNS:example.net,DNS:www.example.net\n")
        sh("openssl", "x509", "-req", "-in", p("csr"), "-CA", p("ca"), "-CAkey", p("cak"), "-CAcreateserial", "-days", "30",
           "-extfile", p("ext"), "-out", p("c2"))
        with open(os.path.join(tls, "example.net"), "w") as f:
            f.write(readf(p("k2")) + readf(p("ca")) + readf(p("c2")))
        # an unusable one: certificate without its key
        with open(os.path.join(tls, "broken.example.com"), "w") as f:
            f.write(readf(p("c2")))
    return acct


def opts(**kw):
    o = {"mode": "archive", "owner": "andi", "hostname": "cpanel-archive", "panel_version": None, "os_id": None, "os_name": None,
         "source_ips": [], "php_default": None, "dns_dir": None, "suspended": []}
    o.update(kw)
    return o


class Inventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="nxtest-cpanel-")
        cls.acct = make_account(cls.tmp)
        cls.dns = os.path.join(cls.tmp, "dns")
        os.makedirs(cls.dns)
        cls.out = ic.build([cls.acct], opts(dns_dir=cls.dns))
        cls.inv = cls.out["inventory"]
        cls.sec = cls.out["secrets"]
        cls.sites = {s["slug"]: s for s in cls.inv["sites"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_contract_shape(self):
        i = self.inv
        self.assertEqual(i["version"], 1)
        self.assertEqual(i["source"]["panel"], "cpanel")
        self.assertEqual(i["source"]["ips"], ["203.0.113.10"])
        for k in ("sites", "certs", "databases", "ftp", "cron", "stacks", "mail", "dns", "panel_sites_without_vhost"):
            self.assertIn(k, i)
        for s in i["sites"]:
            for k in ("name", "slug", "domains", "kind", "root", "base_dir", "web_root", "php_version", "proxy", "cert", "ssl",
                      "force_https", "hsts", "http2", "client_max_body_mb", "rewrite", "enabled", "files", "warnings"):
                self.assertIn(k, s)
            self.assertRegex(s["slug"], r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$")
        json.dumps(self.out)

    def test_no_secret_in_inventory(self):
        text = json.dumps(self.inv)
        for bad in ("$6$", "$1$", "*74EA09413B2B", "PRIVATE KEY", "BEGIN CERTIFICATE"):
            self.assertNotIn(bad, text)

    def test_sites(self):
        self.assertEqual(sorted(self.sites), ["app-example-com", "blog-example-com", "example-com", "example-net", "static-example-com"])
        main = self.sites["example-com"]
        # parked example.org joins the main site; www.example.org has no DNS record, so it is left out
        self.assertEqual(main["domains"], ["example.com", "www.example.com", "example.org"])
        self.assertEqual((main["kind"], main["php_version"], main["base_dir"], main["web_root"]), ("php", "8.1", "/home/andi/public_html", ""))
        self.assertEqual(sorted(main["copy_exclude"]), ["blog", "example.net"])
        self.assertEqual(main["rewrite"], "")  # standard WordPress block + wp-config.php: Cockpit's preset covers it
        self.assertIn("wp-config.php", main["files"]["markers"])
        self.assertEqual(main["copy_src"], os.path.join(self.acct, "homedir", "public_html"))
        net = self.sites["example-net"]
        self.assertEqual(net["domains"], ["example.net", "www.example.net"])  # the addon's internal subdomain is not carried
        self.assertEqual(net["php_version"], "8.1")  # inherit -> the handler in public_html/.htaccess
        self.assertTrue(net["force_https"])
        self.assertIn("location ^~ /private/ {\n    deny all;\n}", net["rewrite"])
        w = "\n".join(net["warnings"])
        for frag in ("rewrite/redirect rules", "Directory Privacy", "php_value", "examplenet.example.com", "'inherit' resolved to 8.1"):
            self.assertIn(frag, w)
        blog = self.sites["blog-example-com"]
        self.assertEqual((blog["kind"], blog["php_version"], blog["domains"]), ("php", "7.4", ["blog.example.com"]))
        self.assertTrue(any("end-of-life" in x for x in blog["warnings"]))
        self.assertEqual((self.sites["static-example-com"]["kind"], self.sites["static-example-com"]["php_version"]), ("static", None))
        app = self.sites["app-example-com"]
        self.assertEqual((app["base_dir"], app["web_root"], app["php_version"]), ("/home/andi/app", "public", "8.3"))
        self.assertIn("parent:artisan", app["files"]["markers"])
        self.assertEqual(app["copy_exclude"], [])  # its own public/ is part of it
        # nested folders come first (import.rs maps FTP paths to the first matching site)
        order = [s["slug"] for s in self.inv["sites"]]
        self.assertLess(order.index("example-net"), order.index("example-com"))
        self.assertLess(order.index("blog-example-com"), order.index("example-com"))

    @unittest.skipUnless(HAVE_OPENSSL, "openssl missing")
    def test_certs(self):
        certs = {c["name"]: c for c in self.inv["certs"]}
        self.assertEqual(sorted(certs), ["example.com", "example.net"])
        self.assertEqual(self.sites["example-com"]["cert"], "example.com")
        self.assertTrue(self.sites["example-com"]["ssl"])
        self.assertEqual(self.sites["example-net"]["cert"], "example.net")
        self.assertIsNone(self.sites["blog-example-com"]["cert"])
        self.assertFalse(certs["example.com"]["expired"])
        self.assertIn(certs["example.com"]["expires_in_days"], (29, 30))
        net = self.sec["certs"]["example.net"]
        self.assertTrue(net["privkey"].startswith("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertEqual(net["fullchain"].count("BEGIN CERTIFICATE"), 2)
        # the leaf (matching the key) comes first although the archive had the CA first
        leaf = net["fullchain"].split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
        self.assertEqual(ic.cert_pubkey(leaf), ic.key_pubkey(net["privkey"]))
        self.assertTrue(self.sec["certs"]["example.com"]["privkey"].startswith("-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(any("broken.example.com" in w and "no private key" in w for w in self.inv["warnings"]))

    def test_databases(self):
        dbs = {d["name"]: d for d in self.inv["databases"]}
        self.assertEqual(sorted(dbs), ["andi_shop", "andi_wp"])
        self.assertEqual(dbs["andi_wp"]["username"], "andi_wp")
        self.assertEqual(dbs["andi_shop"]["username"], "andi_ro")
        self.assertTrue(dbs["andi_wp"]["create"].endswith("mysql/andi_wp.create"))
        self.assertEqual(self.sec["databases"]["andi_wp"], {"username": "andi_wp", "password": None})
        w = "\n".join(self.inv["warnings"])
        self.assertIn("PostgreSQL database andi_pg is NOT migrated", w)
        self.assertIn("andi_new: password stored as caching_sha2_password", w)
        self.assertIn("remote access from 198.51.100.7 not carried", w)

    def test_users_sql(self):
        sql = self.sec["mysql_users_sql"]
        self.assertIn("CREATE USER 'andi_wp'@'localhost' IDENTIFIED BY PASSWORD '*74EA09413B2B6188F3581F5AD0DEA1B38E7C3A24';", sql)
        self.assertIn("ALTER USER 'andi_wp'@'localhost' IDENTIFIED BY PASSWORD '*74EA09413B2B6188F3581F5AD0DEA1B38E7C3A24';", sql)
        self.assertIn("GRANT ALL PRIVILEGES ON `andi\\_wp`.* TO 'andi_wp'@'localhost';", sql)
        # '%'-only user recreated on localhost, backtick quoting and \_ escaping understood
        self.assertIn("CREATE USER 'andi_ro'@'localhost' IDENTIFIED BY PASSWORD '*DB01D9C891EC67B8BC1D28D5CD914BF8532D698F';", sql)
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON `andi\\_shop`.* TO 'andi_ro'@'localhost';", sql)
        for absent in ("'andi'@", "andi_new", "198.51.100.7", "cpses_", "SUPER", "FILE", "otheruser", "andi\\_%", "'%'"):
            self.assertNotIn(absent, sql)

    def test_grants_unit(self):
        users, warns = ic.parse_grants(
            "GRANT USAGE ON *.* TO 'bob_x'@'localhost' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\n"
            "GRANT SELECT ON `bob\\_%`.* TO 'bob_x'@'localhost';\n"
            "CREATE USER `bob_y`@`localhost` IDENTIFIED WITH 'mysql_native_password' AS '*0123456789ABCDEF0123456789ABCDEF01234567';\n"
            "GRANT ALL PRIVILEGES ON `bob\\_a`.`t1` TO `bob_y`@`localhost` WITH GRANT OPTION;\n",
            "bob", ["bob_a", "bob_b"])
        sql, owners, w2 = ic.users_sql(users, "bob")
        self.assertIn("GRANT SELECT ON `bob\\_a`.* TO 'bob_x'@'localhost';", sql)  # wildcard expanded to the account's DBs
        self.assertIn("GRANT SELECT ON `bob\\_b`.* TO 'bob_x'@'localhost';", sql)
        self.assertIn("GRANT ALL PRIVILEGES ON `bob_a`.`t1` TO 'bob_y'@'localhost';", sql)
        self.assertTrue(any("WITH GRANT OPTION dropped" in x for x in warns))
        self.assertEqual(sorted(owners), ["bob_a", "bob_b"])

    def test_ftp(self):
        ftp = {f["login"]: f for f in self.inv["ftp"]}
        self.assertEqual(sorted(ftp), ["andi_deploy", "andi_weird", "uploads"])
        self.assertEqual(ftp["andi_deploy"]["path"], "/home/andi/public_html/example.net")
        self.assertEqual(ftp["andi_deploy"]["note"], "was deploy@example.com on cPanel")
        self.assertTrue(self.sec["ftp"]["andi_deploy"]["hash"].startswith("$6$"))
        self.assertTrue(self.sec["ftp"]["uploads"]["hash"].startswith("$1$"))
        self.assertIsNone(self.sec["ftp"]["andi_weird"]["hash"])  # {MD5}: not a crypt hash
        self.assertTrue(any("outside@example.com skipped" in w for w in self.inv["warnings"]))

    def test_cron(self):
        cron = self.inv["cron"]
        self.assertEqual(len(cron), 5)
        self.assertEqual(cron[0]["command"], "/usr/bin/php8.1 -q /var/www/users/andi/sites/example-com/wp-cron.php >/dev/null 2>&1")
        self.assertEqual(cron[0]["schedule"], "*/5 * * * *")
        self.assertEqual(cron[1]["command"], "/usr/bin/php8.3 /var/www/users/andi/sites/app-example-com/artisan schedule:run")
        self.assertEqual(cron[2]["command"], "/home/andi/bin/backup.sh > /home/andi/logs/backup.log 2>&1")  # not a site folder
        self.assertEqual(cron[3]["command"], "/usr/bin/php /home/andi2/other.php")  # /home/andi2 is not /home/andi
        self.assertEqual((cron[4]["schedule"], cron[4]["enabled"]), ("@daily", False))
        self.assertFalse(any(c["aapanel_internal"] for c in cron))

    def test_mail(self):
        m = self.inv["mail"]
        self.assertTrue(m["installed"])
        boxes = {b["address"]: b for b in m["mailboxes"]}
        self.assertEqual(sorted(boxes), ["contact@example.net", "info@example.com", "sales@example.com"])
        self.assertEqual(boxes["info@example.com"]["quota_mb"], 1024)
        self.assertEqual(boxes["contact@example.net"]["quota_mb"], 500)  # tiny value: read as MB
        self.assertFalse(boxes["sales@example.com"]["active"])  # *LOCKED*
        self.assertEqual(boxes["sales@example.com"]["full_name"], "Sales Team")
        self.assertEqual(boxes["info@example.com"]["source_maildir"], os.path.join(self.acct, "homedir", "mail", "example.com", "info"))
        aliases = {a["address"]: a["goto"] for a in m["aliases"]}
        self.assertEqual(aliases["sales@example.com"], ["alice@example.org", "bob@example.com", "sales@example.com"])
        self.assertEqual(aliases["info@example.com"], ["info-archive@example.net", "info@example.com"])
        self.assertNotIn("team@example.org", aliases)  # MX of example.org is elsewhere
        self.assertNotIn("pipe@example.com", aliases)
        self.assertEqual({d["domain"]: (d["mailboxes"], d["aliases"]) for d in m["domains"]},
                         {"example.com": (2, 2), "example.net": (1, 0)})
        w = "\n".join(self.inv["warnings"])
        for frag in ("pipe to a program", "autoresponder is NOT migrated", ":blackhole:", "catch-all", "Exim filter",
                     "default mailbox (1 messages", "DKIM keys"):
            self.assertIn(frag, w)

    def test_live_paths(self):
        out = ic.build([self.acct], opts(mode="live", source_ips=["198.51.100.20"], php_default="ea-php82"))
        inv = out["inventory"]
        s = {x["slug"]: x for x in inv["sites"]}
        self.assertEqual(s["example-com"]["copy_src"], "/home/andi/public_html")
        b = {x["address"]: x for x in inv["mail"]["mailboxes"]}
        self.assertEqual(b["info@example.com"]["source_maildir"], "/home/andi/mail/example.com/info")
        self.assertEqual(inv["source"]["ips"], ["198.51.100.20", "203.0.113.10"])

    def test_dns(self):
        zf = self.inv["dns"]["zone_files"]
        self.assertEqual(sorted(zf), ["example.com", "example.net", "example.org"])
        self.assertEqual(zf["example.com"], os.path.join(self.dns, "example.com.db"))
        self.assertTrue(os.path.isfile(zf["example.net"]))
        recs = ic.parse_zone(readf(zf["example.net"]), "example.net")
        self.assertIn(("www.example.net", "A", ["203.0.113.10"]), recs)
        self.assertIn(("example.net", "MX", ["10", "mail.example.net."]), recs)

    def test_legacy_layout(self):
        """No cache.json and no userdata YAML: addons/pds/sds/sds2 + cp/<user> DNS= still give the sites."""
        d = tempfile.mkdtemp(prefix="nxtest-cpanel-legacy-")
        try:
            acct = make_account(d)
            shutil.rmtree(os.path.join(acct, "userdata"))
            inv = ic.build([acct], opts())["inventory"]
            roots = {s["name"]: s["root"] for s in inv["sites"]}
            self.assertEqual(roots, {"example.com": "/home/andi/public_html", "example.net": "/home/andi/public_html/example.net",
                                     "blog.example.com": "/home/andi/public_html/blog", "static.example.com": "/home/andi/static",
                                     "app.example.com": "/home/andi/app/public"})
            main = [s for s in inv["sites"] if s["name"] == "example.com"][0]
            self.assertIn("example.org", main["domains"])
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_without_python_yaml(self):
        """python3-yaml missing: the built-in reader gives the same sites."""
        saved = ic.yaml
        ic.yaml = None
        try:
            inv = ic.build([self.acct], opts())["inventory"]
        finally:
            ic.yaml = saved
        key = lambda i: [(s["slug"], s["domains"], s["kind"], s["php_version"], s["root"]) for s in i["sites"]]  # noqa: E731
        self.assertEqual(key(inv), key(self.inv))

    def test_mini_yaml_matches_yaml(self):
        for name in ("main", "example.com", "examplenet.example.com"):
            text = readf(os.path.join(FIXTURE, "userdata", name))
            mine = ic.mini_yaml(text)
            if ic.yaml is not None:
                ref = ic.yaml.safe_load(text)
                for k in ("main_domain", "addon_domains", "parked_domains", "sub_domains", "documentroot", "phpversion", "homedir"):
                    if k in ref:
                        self.assertEqual(mine[k], ref[k], k)
        self.assertEqual(ic.mini_yaml(readf(os.path.join(FIXTURE, "userdata", "main")))["addon_domains"],
                         {"example.net": "examplenet.example.com"})


class PhpEolWarning(unittest.TestCase):
    def test_per_family(self):
        # Debian keeps the text of before the RHEL/Arch port; the other families get their own repository
        self.assertEqual(ic.php_eol_warning("7.4", "debian"), "PHP 7.4 is end-of-life: it installs from the sury/ondrej packages, plan an upgrade")
        self.assertIn("Remi", ic.php_eol_warning("7.4", "rhel"))
        self.assertIn("php-legacy", ic.php_eol_warning("7.4", "arch"))
        for fam in ("rhel", "arch", ""):
            self.assertNotIn("sury", ic.php_eol_warning("7.4", fam))
            self.assertIn("end-of-life", ic.php_eol_warning("7.4", fam))


class Htaccess(unittest.TestCase):
    WP = ("# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n"
          "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n")

    def test_wordpress_exact(self):
        r = ic.analyse_htaccess(self.WP, "")
        self.assertEqual(r["wp_base"], "/")
        self.assertFalse(r["rewrites"])

    def test_wordpress_changed(self):
        r = ic.analyse_htaccess(self.WP.replace("RewriteRule . /index.php [L]", "RewriteRule . /index.php [L]\nRewriteRule ^x$ /y [R]"), "")
        self.assertIsNone(r["wp_base"])
        self.assertTrue(r["rewrites"])

    def test_subdir_wordpress(self):
        r = ic.analyse_htaccess(self.WP.replace("RewriteBase /", "RewriteBase /shop/").replace(". /index.php", ". /shop/index.php"), "shop")
        self.assertEqual(r["wp_base"], "/shop/")

    def test_handler_and_deny(self):
        r = ic.analyse_htaccess("# php -- BEGIN cPanel-generated handler, do not edit\n<IfModule mime_module>\n"
                                "  AddHandler application/x-httpd-ea-php74 .php\n</IfModule>\n# php -- END cPanel-generated handler, do not edit\n", "")
        self.assertEqual(r["handler"], "7.4")
        self.assertTrue(ic.analyse_htaccess("Require all denied\n", "x")["deny_all"])
        self.assertFalse(ic.analyse_htaccess("<Files *.php>\ndeny from all\n</Files>\n", "x")["deny_all"])
        self.assertEqual(ic.php_from_name("ea-php81"), "8.1")
        self.assertEqual(ic.php_from_name("alt-php74"), "7.4")
        self.assertIsNone(ic.php_from_name("inherit"))


class Valiases(unittest.TestCase):
    def test_parse(self):
        got = {a: (g, s) for a, g, s in ic.parse_valiases(
            'a@example.com: x@example.org, "y@example.net"\n'
            'b@example.com: |/usr/local/cpanel/bin/autorespond b@example.com /home/u/.autorespond\n'
            'c@example.com: :fail: No such user\n'
            'd: local-user\n'
            '*: ":fail: No Such User Here"\n', "example.com")}
        self.assertEqual(got["a@example.com"][0], ["x@example.org", "y@example.net"])
        self.assertEqual(got["b@example.com"][0], [])  # the autoresponder's arguments are not targets
        self.assertEqual(got["c@example.com"][0], [])
        self.assertEqual(got["d@example.com"][0], [])
        self.assertNotIn("*@example.com", got)


class Archives(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="nxtest-cpanel-tar-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def tar(self, members):
        path = os.path.join(self.d, "a%d.tar.gz" % len(os.listdir(self.d)))
        with tarfile.open(path, "w:gz") as t:
            for m in members:
                if isinstance(m, tuple):
                    name, kind, target = m
                    ti = tarfile.TarInfo(name)
                    ti.type = kind
                    ti.linkname = target
                    t.addfile(ti)
                else:
                    ti = tarfile.TarInfo(m)
                    data = b"x\n"
                    ti.size = len(data)
                    t.addfile(ti, io.BytesIO(data))
        return path

    def test_good(self):
        p = self.tar(["cpmove-andi/cp/andi", "cpmove-andi/userdata/main", "cpmove-andi/homedir/public_html/index.php",
                      ("cpmove-andi/homedir/www", tarfile.SYMTYPE, "public_html"),
                      ("cpmove-andi/homedir/access-logs", tarfile.SYMTYPE, "/usr/local/apache/domlogs/andi")])
        self.assertEqual(ic.check_archive(p), ("cpmove-andi", "andi", 5))

    def test_backup_name_and_no_top(self):
        self.assertEqual(ic.check_archive(self.tar(["backup-12.7.2026_10-00-00_bob/cp/bob"]))[:2], ("backup-12.7.2026_10-00-00_bob", "bob"))
        self.assertEqual(ic.check_archive(self.tar(["cp/carl", "userdata/main"]))[:2], ("", "carl"))

    def test_refused(self):
        bad = [
            ["cpmove-andi/cp/andi", "cpmove-andi/../../etc/cron.d/x"],
            ["/etc/passwd"],
            ["./cpmove-andi/cp/andi", "cpmove-andi/homedir/../../../root/.ssh/authorized_keys"],
            [("cpmove-andi/homedir/link", tarfile.SYMTYPE, "/etc"), "cpmove-andi/homedir/link/cron.d/evil"],
            [("cpmove-andi/x", tarfile.LNKTYPE, "/etc/shadow")],
            [("cpmove-andi/x", tarfile.LNKTYPE, "../../etc/shadow")],
            [("cpmove-andi/dev", tarfile.CHRTYPE, "")],
            [("cpmove-andi/fifo", tarfile.FIFOTYPE, "")],
        ]
        for members in bad:
            with self.assertRaises(ic.Refused, msg=str(members)):
                ic.check_archive(self.tar(members))

    def test_not_a_tar(self):
        p = os.path.join(self.d, "x.tar.gz")
        with open(p, "w") as f:
            f.write("nope")
        with self.assertRaises(ic.Refused):
            ic.check_archive(p)


class Dumps(unittest.TestCase):
    def conv(self, sql, definer="andi_wp"):
        f = tempfile.NamedTemporaryFile("wb", delete=False, suffix=".sql")
        f.write(sql.encode())
        f.close()
        out = io.BytesIO()
        try:
            problems = ic.convert_dump(f.name, "andi_wp", definer, None, out, warn=lambda m: None)
        finally:
            os.unlink(f.name)
        return problems, out.getvalue().decode()

    def test_fixture_dump(self):
        out = io.BytesIO()
        p = ic.convert_dump(os.path.join(FIXTURE, "mysql", "andi_wp.sql"), "andi_wp", "andi_wp",
                            os.path.join(FIXTURE, "mysql", "andi_wp.create"), out, warn=lambda m: None)
        self.assertEqual(p, [])
        text = out.getvalue().decode()
        self.assertTrue(text.startswith("/*M!999999\\- enable the sandbox mode */\n"))
        self.assertIn("CREATE DATABASE IF NOT EXISTS `andi_wp` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\nUSE `andi_wp`;\n", text)
        self.assertIn("DEFINER=`andi_wp`@`localhost`", text)
        self.assertIn("'GRANT ALL; it''s fine'", text)  # row data untouched

    def test_definer_and_drop(self):
        p, text = self.conv("CREATE TABLE `t` (`a` int);\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n", definer=None)
        self.assertEqual(p, [])
        self.assertIn("DROP TABLE IF EXISTS `t`;\nCREATE TABLE `t`", text)
        self.assertNotIn("`root`", text)
        self.assertIn("DEFINER=`cockpit_nodefiner`@`localhost`", text)

    def test_views_replaced(self):
        p, text = self.conv("/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`x`@`localhost` SQL SECURITY DEFINER */\n"
                            "/*!50001 VIEW `v` AS select 1 */;\nCREATE VIEW `w` AS select 2;\n/*!50001 CREATE OR REPLACE VIEW `z` AS select 3*/;\n")
        self.assertEqual(p, [])
        self.assertIn("/*!50001 CREATE OR REPLACE ALGORITHM=UNDEFINED */", text)
        self.assertIn("CREATE OR REPLACE VIEW `w`", text)
        self.assertEqual(text.count("OR REPLACE"), 3)

    def test_gtid_line_dropped(self):
        p, text = self.conv("SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'abc:1-5';\nCREATE TABLE `t` (`a` int);\n")
        self.assertEqual(p, [])
        self.assertNotIn("GTID_PURGED=", text)

    def test_refused(self):
        for sql in ("INSERT INTO `t` VALUES ('a');GRANT ALL ON *.* TO 'x'@'%';\n",
                    "INSERT INTO `t` VALUES ('abc\n'); GRANT ALL ON *.* TO 'x'@'%';\n",
                    "/* multi\nline */ GRANT ALL ON *.* TO x;\n",
                    "\\! touch /tmp/pwned\n",
                    "system touch /tmp/x\n",
                    "USE mysql;\n",
                    "DROP DATABASE /*!32312 IF EXISTS*/ `other`;\n",
                    "SELECT 1 INTO OUTFILE '/tmp/x';\n",
                    "SET @s='x'; PREPARE st FROM @s; EXECUTE st;\n",
                    "UPDATE `mysql`.`user` SET x=1;\n",
                    "INSERT INTO `t` VALUES ('never closed\n"):
            p, out = self.conv(sql)
            self.assertTrue(p, sql)
            self.assertEqual(out, "", sql)


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar") and HAVE_OPENSSL, "bash/tar/openssl missing")
class DryRun(unittest.TestCase):
    """migrate-cpanel.sh in archive mode: inventory and plan really run (local only), the rest with --dry-run."""

    def test_archive_dry_run(self):
        d = tempfile.mkdtemp(prefix="nxtest-cpanel-e2e-")
        try:
            src = os.path.join(d, "src")
            os.makedirs(src)
            make_account(src)
            arc = os.path.join(d, "cpmove-andi.tar.gz")
            with tarfile.open(arc, "w:gz") as t:
                t.add(os.path.join(src, "cpmove-andi"), "cpmove-andi")
            state = os.path.join(d, "state")
            # the platform is pinned (the dev host may be any distribution): Debian, as before the RHEL/Arch port
            env = dict(os.environ, COCKPIT_LOG=os.path.join(d, "log"), COCKPIT_FAMILY="debian")
            script = os.path.join(SCRIPTS, "migrate-cpanel.sh")

            def run(*cmd):
                p = subprocess.run([script, "--archive", arc, "--state-dir", state, "--dry-run"] + list(cmd),
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=300)
                out = p.stdout.decode()
                return p.returncode, out

            rc, out = run("inventory")
            self.assertEqual(rc, 0, out)
            self.assertIn("== cPanel accounts: andi (from archives)", out)
            inv = json.loads(readf(os.path.join(state, "inventory.json")))
            self.assertEqual(len(inv["sites"]), 5)
            self.assertEqual(oct(os.stat(os.path.join(state, "secrets.json")).st_mode & 0o777), "0o600")
            self.assertTrue(os.path.isfile(os.path.join(state, "dns", "example.com.db")))
            self.assertTrue(os.path.isdir(os.path.join(state, "archives", "andi", "homedir", "public_html")))
            rc, out = run("prepare")
            self.assertEqual(rc, 0, out)
            self.assertIn("--php 8.3 8.1 7.4", out)
            self.assertIn("--exclude=/blog/", out)
            self.assertIn("--safe-links", out)
            rc, out = run("import")
            self.assertEqual(rc, 0, out)
            self.assertIn("neximus import --file", out)
            rc, out = run("final-sync")
            self.assertNotEqual(rc, 0)
            self.assertIn("final-sync needs --from", out)
            rc, out = run("cutover")
            self.assertEqual(rc, 0, out)
            self.assertIn("no final sync is possible", out)
            rc, out = run("status")
            self.assertEqual(rc, 0, out)
        finally:
            shutil.rmtree(d, ignore_errors=True)



# ---------------------------------------------------------------- the new server on another family (docs/PLATFORMS.md)

# what `neximus-agent platform --format sh` gives on each family (the part the migration scripts read)
PLATFORM_STUBS = {
    "debian": {"COCKPIT_FAMILY": "debian", "COCKPIT_OS_PRETTY": "Ubuntu 22.04.5 LTS", "COCKPIT_PKG": "apt", "COCKPIT_FIREWALL": "ufw",
               "COCKPIT_WEB_USER": "www-data", "COCKPIT_WEB_GROUP": "www-data", "COCKPIT_SELINUX_APPLICABLE": "0",
               "COCKPIT_MAIL_GROUP": "mail", "COCKPIT_MARIADB_SOCKET": "/run/mysqld/mysqld.sock"},
    "rhel": {"COCKPIT_FAMILY": "rhel", "COCKPIT_OS_PRETTY": "Rocky Linux 9.5 (Blue Onyx)", "COCKPIT_PKG": "dnf",
             "COCKPIT_FIREWALL": "firewalld", "COCKPIT_WEB_USER": "nginx", "COCKPIT_WEB_GROUP": "nginx",
             "COCKPIT_SELINUX_APPLICABLE": "1", "COCKPIT_MAIL_GROUP": "mail", "COCKPIT_MARIADB_SOCKET": "/var/lib/mysql/mysql.sock",
             "COCKPIT_PHP_KEYS": "74 80 81 82 83 84 85"},
    "arch": {"COCKPIT_FAMILY": "arch", "COCKPIT_OS_PRETTY": "Arch Linux", "COCKPIT_PKG": "pacman", "COCKPIT_FIREWALL": "ufw",
             "COCKPIT_WEB_USER": "http", "COCKPIT_WEB_GROUP": "http", "COCKPIT_SELINUX_APPLICABLE": "0", "COCKPIT_MAIL_GROUP": "mail",
             "COCKPIT_MARIADB_SOCKET": "/run/mysqld/mysqld.sock", "COCKPIT_PHP_KEYS": "CURRENT LEGACY"},
}
# a pacman that knows php 8.4 and php-legacy 8.2 (Arch's two PHP packages)
FAKE_PACMAN = """#!/bin/sh
case "$*" in
  "-Si php") echo "Name            : php"; echo "Version         : 8.4.5-1" ;;
  "-Si php-legacy") echo "Name            : php-legacy"; echo "Version         : 8.2.28-1" ;;
  *) exit 1 ;;
esac
"""
COCKPIT_ENV_EXISTS = os.path.exists("/etc/neximus/cockpit.env")
BASH = shutil.which("bash") or "/bin/bash"


def write_exec(path, body):
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o755)


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar") and HAVE_OPENSSL, "bash/tar/openssl missing")
@unittest.skipIf(COCKPIT_ENV_EXISTS, "this machine has an installed panel (its cockpit.env decides the web group)")
class PlatformDryRun(unittest.TestCase):
    """migrate-cpanel.sh (archive mode) on a new server of each family, with a stubbed platform: web group of the
    site folders, the PHP versions given to install.sh, SELinux relabels; no firewall command (install.sh opens ports)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="nxtest-cpanel-platform-")
        src = os.path.join(cls.tmp, "src")
        os.makedirs(src)
        make_account(src)
        cls.arc = os.path.join(cls.tmp, "cpmove-andi.tar.gz")
        with tarfile.open(cls.arc, "w:gz") as t:
            t.add(os.path.join(src, "cpmove-andi"), "cpmove-andi")
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        write_exec(os.path.join(cls.bin, "pacman"), FAKE_PACMAN)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_family(self, family, *cmds, **extra):
        state = os.path.join(self.tmp, "state-" + family + "-" + str(len(os.listdir(self.tmp))))
        env = dict(os.environ, COCKPIT_LOG=os.path.join(self.tmp, "log"), **PLATFORM_STUBS[family])
        if family == "arch":
            env["PATH"] = self.bin + os.pathsep + env["PATH"]
        env.update(extra)
        outs = []
        for cmd in cmds:
            p = subprocess.run([os.path.join(SCRIPTS, "migrate-cpanel.sh"), "--archive", self.arc, "--state-dir", state, "--dry-run", cmd],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=300)
            out = p.stdout.decode()
            self.assertEqual(p.returncode, 0, out)
            outs.append(out)
        return outs

    def assert_no_firewall(self, out):
        for w in ("ufw ", "firewall-cmd", "--reload"):
            self.assertNotIn(w, out)

    def test_debian(self):
        _, out = self.run_family("debian", "inventory", "prepare")
        self.assertIn("install -d -m 2750 -o cp-andi -g www-data /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:www-data /var/www/users/andi/sites/example-com", out)
        self.assertIn("--php 8.3 8.1 7.4", out)
        self.assertNotIn("SELinux", out)
        self.assertNotIn("dnf", out)
        self.assert_no_firewall(out)

    def test_rhel(self):
        _, out, imp = self.run_family("rhel", "inventory", "prepare", "import")
        self.assertIn("install -d -m 2750 -o cp-andi -g nginx /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:nginx /var/www/users/andi/sites/example-com", out)
        self.assertNotIn("www-data", out)
        self.assertIn("--php 8.3 8.1 7.4", out)                       # Remi offers all three
        # site folders relabeled once after the copies, every Maildir after its copy
        self.assertEqual(out.count("SELinux: would relabel (restorecon -R -F) /var/www/users/andi/sites\n"), 1)
        self.assertIn("SELinux: would relabel (restorecon -R -F) /www/vmail/example.com/info", out)
        self.assertIn("chown -R vmail:mail /www/vmail/example.net/contact", out)
        self.assertLess(out.index("chown -R cp-andi:nginx /var/www/users/andi/sites/static-example-com"),
                        out.index("relabel (restorecon -R -F) /var/www/users/andi/sites\n"))
        self.assert_no_firewall(out)
        self.assertIn("neximus import --file", imp)

    def test_rhel_php_not_offered(self):
        _, out = self.run_family("rhel", "inventory", "prepare", COCKPIT_PHP_KEYS="81 82 83 84")
        self.assertIn("--php 8.3 8.1\n", out)
        self.assertIn("PHP 7.4 is not offered on Rocky Linux 9.5", out)

    def test_arch(self):
        _, out = self.run_family("arch", "inventory", "prepare")
        self.assertIn("install -d -m 2750 -o cp-andi -g http /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:http /var/www/users/andi/sites/blog-example-com", out)
        self.assertNotIn("www-data", out)
        self.assertNotIn("SELinux", out)
        # 8.3, 8.1, 7.4 wanted; Arch has php 8.4 and php-legacy 8.2: all go to php-legacy, current is always there
        self.assertIn("--php current legacy\n", out)
        self.assertIn("PHP 7.4 is not in Arch's repositories: installing php-legacy 8.2 instead", out)
        self.assert_no_firewall(out)


class MigrateLibPlatform(unittest.TestCase):
    """The platform helpers of scripts/lib/migrate-lib.sh, per family (sourced with a stubbed platform)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nxtest-migrate-lib-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.rec = os.path.join(self.tmp, "calls")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub(self, name, body=None):
        write_exec(os.path.join(self.bin, name), body or '#!/bin/sh\necho "%s $*" >>"%s"\n' % (name, self.rec))

    def calls(self):
        return readf(self.rec).splitlines() if os.path.exists(self.rec) else []

    def sh(self, family, script, path=None, **extra):
        env = dict(os.environ, COCKPIT_LOG=os.path.join(self.tmp, "log"), **PLATFORM_STUBS.get(family, {}))
        env["PATH"] = path or (self.bin + os.pathsep + env["PATH"])
        env.update(extra)
        pre = 'set -Eeuo pipefail; HERE=%s; . "$HERE/lib/common.sh"; . "$HERE/lib/migrate-lib.sh"; ' % SCRIPTS
        return subprocess.run([BASH, "-c", pre + script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=env, timeout=60)

    def out(self, *a, **kw):
        p = self.sh(*a, **kw)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        return p.stdout.decode()

    def test_tools_per_family(self):
        # rsync, python3 and ssh missing (have() answers no for them): installed by the family's package manager
        fake_have = 'have() { case "$1" in rsync|python3|ssh) return 1 ;; esac; command -v "$1" >/dev/null 2>&1; }; '
        out = self.out("rhel", fake_have + "DRY_RUN=1; migrate_tools")
        self.assertIn("dnf -y --setopt=timeout=30 --setopt=retries=3 install python3 rsync openssh-clients", out)
        out = self.out("arch", fake_have + "DRY_RUN=1; migrate_tools")
        self.assertIn("pacman --noconfirm -Syu --needed python rsync openssh", out)
        self.assertEqual(self.out("debian", fake_have + "DRY_RUN=1; migrate_tools"), "")     # Debian: as before the port

    def test_open_port(self):
        out = self.out("rhel", "DRY_RUN=1; migrate_open_port 7843")
        self.assertIn("firewall-cmd --permanent --add-port=7843/tcp", out)
        self.assertIn("firewall-cmd --add-port=7843/tcp", out)
        self.assertNotIn("reload", out)
        # firewalld not running: nothing is done
        self.stub("firewall-cmd", '#!/bin/sh\necho "firewall-cmd $*" >>"%s"\n[ "$1" = --state ] && exit 252\nexit 0\n' % self.rec)
        self.assertEqual(self.out("rhel", "DRY_RUN=0; migrate_open_port 7843"), "")
        self.assertEqual(self.calls(), ["firewall-cmd --state"])
        # ufw (Debian, Arch): only when active
        self.stub("ufw", '#!/bin/sh\necho "ufw $*" >>"%s"\n[ "$1" = status ] && echo "Status: active"\nexit 0\n' % self.rec)
        for fam in ("debian", "arch"):
            os.remove(self.rec)
            self.out(fam, "DRY_RUN=0; migrate_open_port 7843")
            self.assertEqual(self.calls(), ["ufw status", "ufw allow 7843/tcp"])

    @unittest.skipIf(COCKPIT_ENV_EXISTS, "this machine has an installed panel")
    def test_web_group(self):
        for fam, g in (("debian", "www-data"), ("rhel", "nginx"), ("arch", "http")):
            self.assertEqual(self.out(fam, "migrate_web_group").strip(), g)
        self.assertEqual(self.out("none", "migrate_web_group", COCKPIT_FAMILY="debian").strip(), "www-data")

    def test_php_versions(self):
        self.assertEqual(self.out("debian", 'migrate_php_versions "8.3 8.1 7.4"').strip(), "8.3 8.1 7.4")
        self.assertEqual(self.out("rhel", 'migrate_php_versions "8.3 7.4"').strip(), "8.3 7.4")
        out = self.out("rhel", 'migrate_php_versions "8.3 5.6"')
        self.assertTrue(out.endswith("8.3\n"), out)
        self.assertIn("PHP 5.6 is not offered", out)
        self.stub("pacman", FAKE_PACMAN)
        self.assertEqual(self.out("arch", 'migrate_php_versions "8.4" 2>/dev/null').strip(), "current")
        self.assertEqual(self.out("arch", 'migrate_php_versions "8.2 8.4" 2>/dev/null').strip(), "current legacy")
        self.assertEqual(self.out("arch", 'migrate_php_versions "8.5" 2>/dev/null').strip(), "current")
        self.assertEqual(self.out("arch", 'migrate_php_versions "8.3 7.4" 2>/dev/null').strip(), "current legacy")

    def test_mariadb_client(self):
        sock = os.path.join(self.tmp, "mysql.sock")
        import socket
        s = socket.socket(socket.AF_UNIX)
        s.bind(sock)
        self.addCleanup(s.close)
        # only the old client name: `mysql`, with the platform's socket (PATH = the stubs only: no host mariadb)
        self.stub("mysql")
        self.assertEqual(self.out("rhel", 'mdb_init; echo "${MDB[*]}"', path=self.bin, COCKPIT_MARIADB_SOCKET=sock).strip(),
                         "mysql --socket=" + sock)
        self.stub("mariadb")
        self.assertEqual(self.out("rhel", 'mdb_init; echo "${MDB[*]}"', path=self.bin, COCKPIT_MARIADB_SOCKET=sock).strip(),
                         "mariadb --socket=" + sock)
        self.assertEqual(self.out("arch", 'mdb_init; echo "${MDB[*]}"', path=self.bin).strip(), "mariadb")   # no socket there
        self.assertEqual(self.out("debian", 'mdb_init; echo "${MDB[*]}"', path=self.bin, COCKPIT_MARIADB_SOCKET=sock).strip(), "mariadb")

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_restore_databases_rhel(self):
        sock = os.path.join(self.tmp, "mysql.sock")
        import socket
        s = socket.socket(socket.AF_UNIX)
        s.bind(sock)
        self.addCleanup(s.close)
        # a client that only knows the old name; records its arguments and what it reads
        self.stub("mysql", '#!/bin/sh\necho "mysql $*" >>"%s"\n[ "$1" = --help ] && exit 0\ncat >>"%s.in"\n' % (self.rec, self.rec))
        dumps = os.path.join(self.tmp, "db")
        os.makedirs(dumps)
        sql = os.path.join(self.tmp, "shop.sql")
        with open(sql, "w") as f:
            f.write("-- neximus: checked dump\nCREATE TABLE t (c TEXT) COLLATE utf8mb4_0900_ai_ci;\n")
        subprocess.run(["zstd", "-q", sql, "-o", os.path.join(dumps, "shop.sql.zst")], check=True)
        with open(os.path.join(dumps, "users.sql"), "w") as f:
            f.write("CREATE USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '*%s';\n" % ("0" * 40))
        # PATH: the stubs + only the tools restore_databases runs (a host mariadb must not be found)
        tools = os.path.join(self.tmp, "tools")
        os.makedirs(tools)
        for tool in ("zstd", "sed", "basename", "grep", "date", "cat", "head", "python3", "mktemp", "rm", "printf"):
            if shutil.which(tool):
                os.symlink(shutil.which(tool), os.path.join(tools, tool))
        path = self.bin + os.pathsep + tools
        state = os.path.join(self.tmp, "state")
        os.makedirs(state)
        self.out("rhel", 'DRY_RUN=0; STATE=%s; restore_databases %s' % (state, dumps), path=path, COCKPIT_MARIADB_SOCKET=sock)
        c = [x for x in self.calls() if " -N -B -e " not in x]      # the preflight queries (no clash: empty answers)
        self.assertEqual(c[0], "mysql --help")
        self.assertEqual(c[1], "mysql --socket=%s --default-character-set=utf8mb4 --max-allowed-packet=1G" % sock)
        self.assertEqual(c[2], "mysql --socket=%s --force" % sock)
        self.assertEqual(c[3], "mysql --socket=%s -e FLUSH PRIVILEGES" % sock)
        fed = readf(self.rec + ".in")
        self.assertIn("utf8mb4_unicode_ci", fed)
        self.assertIn("CREATE USER IF NOT EXISTS 'shop'@'localhost'", fed)
        self.assertEqual(readf(os.path.join(state, "restored-dbs.txt")), "shop\n")
        self.assertEqual(readf(os.path.join(state, "created-users.txt")), "shop@localhost\n")

    def test_relabel(self):
        target = os.path.join(self.tmp, "sites")
        os.makedirs(target)
        enforce = os.path.join(self.tmp, "enforce")
        with open(enforce, "w") as f:
            f.write("1\n")
        self.stub("restorecon")
        # RHEL (selinux.sh is loaded by migrate_platform): restorecon -R -F of the path
        self.out("rhel", "DRY_RUN=0; migrate_platform; migrate_relabel %s %s/missing" % (target, self.tmp), SELINUX_ENFORCE_FILE=enforce)
        self.assertEqual(self.calls(), ["restorecon -R -F " + target])
        # SELinux disabled on the host: nothing
        os.remove(self.rec)
        self.out("rhel", "DRY_RUN=0; migrate_platform; migrate_relabel %s" % target, SELINUX_ENFORCE_FILE=os.path.join(self.tmp, "none"))
        self.assertEqual(self.calls(), [])
        # Debian / Arch: never
        for fam in ("debian", "arch"):
            self.out(fam, "DRY_RUN=0; migrate_platform; migrate_relabel %s" % target, SELINUX_ENFORCE_FILE=enforce)
        self.assertEqual(self.calls(), [])

    def test_platform_from_the_release_agent(self):
        # a release folder: scripts/ (the real ones) next to bin/neximus-agent (a stub printing a Rocky table)
        rel = os.path.join(self.tmp, "rel")
        os.makedirs(os.path.join(rel, "bin"))
        # a copy, not a link: "scripts/../bin" must stay inside the release folder
        shutil.copytree(os.path.join(SCRIPTS, "lib"), os.path.join(rel, "scripts", "lib"), ignore=shutil.ignore_patterns("__pycache__"))
        table = "\n".join("%s='%s'" % kv for kv in PLATFORM_STUBS["rhel"].items())
        write_exec(os.path.join(rel, "bin", "neximus-agent"),
                   "#!/bin/sh\necho \"agent $*\" >>%s\ncat <<'EOF'\n%s\nEOF\n" % (self.rec, table))
        env = {k: v for k, v in os.environ.items() if not k.startswith("COCKPIT_")}
        env["COCKPIT_LOG"] = os.path.join(self.tmp, "log")
        p = subprocess.run(["bash", "-c", 'set -Eeuo pipefail; HERE=%s/scripts; . "$HERE/lib/common.sh"; . "$HERE/lib/migrate-lib.sh"; '
                            'migrate_platform; migrate_platform; echo "$COCKPIT_FAMILY $(migrate_web_group) $(declare -F selinux_relabel)"' % rel],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        if not COCKPIT_ENV_EXISTS:
            self.assertEqual(p.stdout.decode().strip(), "rhel nginx selinux_relabel")
        self.assertEqual(self.calls(), ["agent platform --format sh --force-os"])          # loaded once

    def test_in_place_refusal(self):
        p = self.sh("rhel", "SCRIPT=migrate-1panel.sh; refuse_in_place_off_debian 1Panel")
        self.assertNotEqual(p.returncode, 0)
        out = p.stdout.decode()
        self.assertIn("1Panel in-place migration runs on Debian/Ubuntu only; this server is Rocky Linux 9.5", out)
        self.assertIn("migrate-1panel.sh --from root@<this server> inventory", out)
        self.assertEqual(self.out("debian", "refuse_in_place_off_debian 1Panel; echo fine").strip(), "fine")


if __name__ == "__main__":
    unittest.main()
