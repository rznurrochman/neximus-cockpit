"""Tests of scripts/lib/inventory_1panel.py against small 1Panel v1 / v2 installs built in a temp folder.

    python3 -m unittest discover -s scripts/tests

The SQLite databases are created here from fixtures/1panel/schema_*.sql; passwords are encrypted with the openssl
command line exactly like 1Panel does (base64(IV || AES-CBC)), so the reader's decryption is exercised for real.
"""
import base64
import binascii
import importlib.util
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "1panel")
READER = os.path.join(HERE, "..", "lib", "inventory_1panel.py")

spec = importlib.util.spec_from_file_location("inventory_1panel", READER)
inv1p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv1p)

IV = bytes(range(16))
PW = {
    "root": "root-secret-pw",
    "wp": "wp-user-secret-1",
    "app": "app-user-secret-2",
    "shop": "shop'quote\\pw",
    "ftp": "ftp-secret-123",
    "short": "tiny7",
}


def encrypt(plain, key, v2):
    k = inv1p.aes_key(key, v2)
    ct = subprocess.run(["openssl", "enc", "-aes-%d-cbc" % (len(k) * 8), "-K", binascii.hexlify(k).decode(),
                         "-iv", binascii.hexlify(IV).decode()], input=plain.encode(), stdout=subprocess.PIPE,
                        check=True).stdout
    return base64.b64encode(IV + ct).decode()


def self_signed(dirpath, names):
    key, crt = os.path.join(dirpath, "k.pem"), os.path.join(dirpath, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "30", "-subj", "/CN=%s" % names[0],
                    "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names), "-keyout", key, "-out", crt],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    with open(crt) as c, open(key) as k:
        return c.read(), k.read()


def slurp(path):
    with open(path) as f:
        return f.read()


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


class Install(object):
    """A fake 1Panel install: {root}/opt/1panel + a 1pctl file + a Pure-FTPd passwd file."""

    def __init__(self, version):
        self.v2 = version == 2
        self.root = tempfile.mkdtemp(prefix="nxtest-1panel-")
        self.base = os.path.join(self.root, "opt")
        self.data = os.path.join(self.base, "1panel")
        self.key = "shortkey" if self.v2 else "Abcdefgh12345678"
        self.wd = os.path.join(self.data, "www") if self.v2 else os.path.join(self.data, "apps", "openresty", "openresty", "www")
        self.confd = os.path.join(self.wd, "conf.d") if self.v2 else os.path.join(self.data, "apps", "openresty", "openresty", "conf", "conf.d")
        self.ctl = os.path.join(self.root, "1pctl")
        write(self.ctl, "#!/bin/bash\nBASE_DIR=%s\nORIGINAL_PORT=24680\nORIGINAL_VERSION=%s\nORIGINAL_ENTRANCE=entrance\n"
              % (self.base, "v2.0.5" if self.v2 else "v1.10.29-lts"))
        self.ftp_passwd = os.path.join(self.root, "pureftpd.passwd")
        write(self.ftp_passwd, "ftpshort:$6$abcdefgh$0123456789abcdefghijklmnopqrstuvwxyzABCDEF:1000:1000::/srv/other/./::::::::::::\n")
        os.makedirs(os.path.join(self.data, "db"))
        self.db_path = os.path.join(self.data, "db", "agent.db" if self.v2 else "1Panel.db")
        if self.v2:
            open(os.path.join(self.data, "db", "core.db"), "w").close()
        self.env = {"ONEPANEL_CTL": self.ctl, "ONEPANEL_NO_DOCKER": "1", "ONEPANEL_PUREFTPD_PASSWD": self.ftp_passwd}
        self.build()

    def enc(self, plain):
        return encrypt(plain, self.key, self.v2)

    def build(self):
        db = sqlite3.connect(self.db_path)
        db.executescript(slurp(os.path.join(FIX, "schema_v1.sql")))
        if self.v2:
            db.executescript(slurp(os.path.join(FIX, "schema_v2_extra.sql")))
        ins = lambda table, **kw: db.execute('INSERT INTO "%s" (%s) VALUES (%s)' % (
            table, ", ".join('"%s"' % k for k in kw), ", ".join("?" * len(kw))), tuple(kw.values()))
        ins("settings", key="EncryptKey", value=self.key)
        if self.v2:
            ins("settings", key="WEBSITE_DIR", value=self.wd)
        for i, (key, res) in enumerate([("openresty", "remote"), ("mysql", "remote"), ("php8", "remote"),
                                        ("wordpress", "remote"), ("redis", "remote")], 1):
            ins("apps", id=i, key=key, name=key, resource=res)
        ins("app_installs", id=1, name="openresty", app_id=1, container_name="1Panel-openresty-nxte", http_port=80,
            https_port=443, env="{}", status="Running")
        ins("app_installs", id=2, name="mysql", app_id=2, container_name="1Panel-mysql-nxte", service_name="mysql",
            http_port=3306, env=json.dumps({"PANEL_DB_ROOT_PASSWORD": PW["root"], "PANEL_APP_PORT_HTTP": 3306}),
            param="{}", version="8.0.36", status="Running")
        if not self.v2:
            ins("app_installs", id=3, name="examplecom", app_id=3, container_name="1Panel-php8-nxte", http_port=9001,
                env="{}", status="Running")
        ins("app_installs", id=4, name="wordpress", app_id=4, container_name="1Panel-wordpress-nxte", http_port=8090,
            env=json.dumps({"PANEL_DB_HOST": "mysql", "PANEL_DB_NAME": "wp_app"}), status="Running")
        ins("app_installs", id=5, name="redis", app_id=5, container_name="1Panel-redis-nxte", env="{}", status="Running")
        for key, name in (("mysql", "mysql"), ("wordpress", "wordpress"), ("redis", "redis"), ("openresty", "openresty")):
            write(os.path.join(self.data, "apps", key, name, "docker-compose.yml"), "services: {}\n")
        ins("app_install_resources", app_install_id=4, link_id=2, resource_id=2, key="mysql", **{"from": "local"})
        ins("databases", id=1, app_install_id=2, name="mysql", type="mysql", version="8.0.36", address="mysql", port=3306,
            username="root", password=self.enc(PW["root"]), **{"from": "local"})
        ins("databases", id=2, name="remote1", type="mysql", address="198.51.100.7", port=3306, username="root",
            password=self.enc("x" * 12), **{"from": "remote"})
        ins("database_mysqls", id=1, name="wp_example", mysql_name="mysql", username="wp_user", password=self.enc(PW["wp"]),
            permission="%", format="utf8mb4", **{"from": "local"})
        ins("database_mysqls", id=2, name="wp_app", mysql_name="mysql", username="app_user", password=self.enc(PW["app"]),
            permission="%", format="utf8mb4", **{"from": "local"})
        ins("database_mysqls", id=3, name="shop_db", mysql_name="mysql", username="shop", password=self.enc(PW["shop"]),
            permission="172.18.0.5", format="utf8mb4", **{"from": "local"})
        ins("database_mysqls", id=4, name="ghost_db", mysql_name="remote1", username="g", password=self.enc("y" * 12),
            permission="%", **{"from": "remote"})
        if self.v2:
            ins("runtimes", id=1, name="php82", type="php", version="8.2", image="1panel/php:8.2", resource="appstore",
                container_name="1Panel-php82-nxte", port="9002", status="Running")
            ins("runtimes", id=2, name="nodeapp", type="node", version="20", image="node:20", resource="appstore",
                container_name="1Panel-node-nxte", port="3000", code_dir="/srv/nodeapp", status="Running")
            write(os.path.join(self.data, "runtime", "node", "nodeapp", "docker-compose.yml"), "services: {}\n")
        else:
            ins("runtimes", id=1, name="php83", type="php", version="8.3.4", image="1panel/php:8.3.4", resource="appstore",
                status="normal")
        pem, key = self_signed(self.root, ["example.com", "www.example.com"])
        ins("website_ssls", id=1, primary_domain="example.com", domains="www.example.com", pem=pem, private_key=key,
            provider="selfSigned", expire_date="2027-01-01 00:00:00+07:00")
        ins("websites", id=1, protocol="HTTPS", primary_domain="example.com", type="runtime", alias="example.com",
            status="Running", http_config="HTTPToHTTPS", site_dir="/", website_ssl_id=1, runtime_id=1,
            app_install_id=None if self.v2 else 3, rewrite="wordpress", proxy="127.0.0.1:9001")
        ins("websites", id=2, protocol="HTTP", primary_domain="static.example.net", type="static",
            alias="static.example.net", status="Stopped", site_dir="/public")
        ins("websites", id=3, protocol="HTTPS", primary_domain="proxy.example.org", type="proxy", alias="proxy.example.org",
            status="Running", proxy="http://127.0.0.1:8080", site_dir="/")
        ins("websites", id=4, protocol="HTTP", primary_domain="blog.example.org", type="deployment",
            alias="blog.example.org", status="Running", app_install_id=4, proxy="127.0.0.1:8090", site_dir="/")
        doms = [(1, "example.com", 80), (1, "www.example.com", 80), (2, "static.example.net", 80),
                (2, "static.example.net", 8080), (3, "proxy.example.org", 80), (4, "blog.example.org", 80)]
        if self.v2:
            ins("websites", id=5, protocol="HTTP", primary_domain="tcp.example.org", type="stream", alias="tcp-example",
                status="Running", site_dir="/")
            ins("websites", id=6, protocol="HTTP", primary_domain="node.example.org", type="runtime",
                alias="node.example.org", status="Running", runtime_id=2, site_dir="/")
            doms += [(5, "tcp.example.org", 9000), (6, "node.example.org", 80)]
        for wid, d, p in doms:
            ins("website_domains", website_id=wid, domain=d, port=p)
        ins("ftps", id=1, user="ftpexample", password=self.enc(PW["ftp"]), status="Enable",
            path=os.path.join(self.wd, "sites", "example.com"))
        ins("ftps", id=2, user="ftpshort", password=self.enc(PW["short"]), status="Disable", path="/srv/other")
        sep = "&&" if self.v2 else ","
        ins("cronjobs", id=1, name="site-cron", type="shell", spec="0 1 * * *%s0 13 * * *" % sep,
            script="php %s/sites/example.com/index/cron.php" % self.wd, status="Enable")
        ins("cronjobs", id=2, name="multi", type="shell", spec="0,30 * * * *", script="cd /tmp\nls -l", status="Enable")
        ins("cronjobs", id=3, name="backup-sites", type="website", spec="0 2 * * *", website="all", status="Enable")
        ins("cronjobs", id=4, name="wp-cron", type="curl", spec="*/5 * * * *", url="https://example.com/wp-cron.php",
            status="Disable")
        ins("cronjobs", id=5, name="in-container", type="shell", spec="0 4 * * *", script="php artisan schedule:run",
            container_name="1Panel-php8-nxte", status="Enable")
        db.commit()
        if self.v2:
            db.execute("PRAGMA journal_mode=WAL")
        db.close()

        # files on disk
        site = os.path.join(self.wd, "sites", "example.com")
        write(os.path.join(site, "index", "index.php"), "<?php echo 1;\n")
        shutil.copy(os.path.join(FIX, "wp-config.php"), os.path.join(site, "index", "wp-config.php"))
        write(os.path.join(site, "rewrite", "example.com.conf"), slurp(os.path.join(FIX, "rewrite.conf")))
        write(os.path.join(self.confd, "example.com.conf"), slurp(os.path.join(FIX, "site-php.conf")))
        write(os.path.join(self.wd, "sites", "static.example.net", "index", "public", "index.html"), "<h1>hi</h1>\n")
        write(os.path.join(self.confd, "static.example.net.conf"), "server { listen 80; listen 8080; server_name static.example.net; }\n")
        write(os.path.join(self.wd, "sites", "proxy.example.org", "proxy", "root.conf"), slurp(os.path.join(FIX, "proxy-root.conf")))
        write(os.path.join(self.wd, "sites", "proxy.example.org", "proxy", "api.conf"), "location /api { proxy_pass http://127.0.0.1:9999; }\n")
        write(os.path.join(self.confd, "proxy.example.org.conf"), "server { listen 80; server_name proxy.example.org; include /www/sites/proxy.example.org/proxy/*.conf; }\n")
        write(os.path.join(self.confd, "blog.example.org.conf"), "server { listen 80; server_name blog.example.org; }\n")

    def collect(self, stack_root=None):
        old = dict(os.environ)
        os.environ.update(self.env)
        try:
            return inv1p.collect(None, stack_root)
        finally:
            os.environ.clear()
            os.environ.update(old)

    def cleanup(self):
        for dirpath, dirnames, _ in os.walk(self.root):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o755)
        shutil.rmtree(self.root, ignore_errors=True)


def by(items, key, value):
    hit = [i for i in items if i.get(key) == value]
    assert hit, "%s=%s not in %s" % (key, value, [i.get(key) for i in items])
    return hit[0]


class Common(object):
    VERSION = 1

    @classmethod
    def setUpClass(cls):
        cls.inst = Install(cls.VERSION)
        cls.doc = cls.inst.collect()
        cls.inv, cls.sec = cls.doc["inventory"], cls.doc["secrets"]

    @classmethod
    def tearDownClass(cls):
        cls.inst.cleanup()

    def test_source(self):
        s = self.inv["source"]
        self.assertEqual(s["panel"], "1panel")
        self.assertEqual(s["panel_major"], self.VERSION)
        self.assertEqual(s["panel_version"], "v2.0.5" if self.VERSION == 2 else "v1.10.29-lts")
        self.assertEqual(s["panel_port"], 24680)
        self.assertIsInstance(s["ips"], list)
        self.assertEqual(self.inv["version"], 1)

    def test_php_site(self):
        s = by(self.inv["sites"], "slug", "example-com")
        self.assertEqual(s["kind"], "php")
        self.assertEqual(s["php_version"], "8.2" if self.VERSION == 2 else "8.3")
        self.assertEqual(s["base_dir"], os.path.join(self.inst.wd, "sites", "example.com", "index"))
        self.assertEqual(s["web_root"], "")
        self.assertEqual(s["container_root"], "/www/sites/example.com/index")
        self.assertEqual(s["domains"], ["example.com", "www.example.com"])
        self.assertTrue(s["ssl"] and s["force_https"] and s["hsts"] and s["http2"])
        self.assertEqual(s["client_max_body_mb"], 64)
        self.assertIn("try_files", s["rewrite"])
        self.assertIn("wp-config.php", s["files"]["markers"])
        self.assertIn("mysql", s["db_hosts"])
        self.assertIn("1Panel-mysql-nxte", s["db_hosts"])
        self.assertTrue(any("auth_basic" in w for w in s["warnings"]), s["warnings"])
        self.assertEqual(s["cert"], "example-com")
        self.assertTrue(s["enabled"])

    def test_static_site(self):
        s = by(self.inv["sites"], "slug", "static-example-net")
        self.assertEqual(s["kind"], "static")
        self.assertEqual(s["web_root"], "public")
        self.assertTrue(s["root"].endswith("/index/public"))
        self.assertFalse(s["enabled"])
        self.assertIsNone(s["cert"])
        self.assertTrue(any("8080" in w for w in s["warnings"]))

    def test_proxy_site(self):
        s = by(self.inv["sites"], "slug", "proxy-example-org")
        self.assertEqual(s["kind"], "proxy")
        p = s["proxy"]
        self.assertEqual((p["scheme"], p["host"], p["port"]), ("http", "127.0.0.1", 8080))
        self.assertTrue(p["websocket"] and p["streaming"])
        self.assertEqual(p["read_timeout"], 300)
        self.assertFalse(s["ssl"])  # HTTPS in 1Panel but no certificate anywhere
        self.assertIsNone(s["base_dir"])
        self.assertTrue(any("api.conf" in w for w in s["warnings"]))

    def test_deployment_site(self):
        s = by(self.inv["sites"], "slug", "blog-example-org")
        self.assertEqual(s["kind"], "proxy")
        self.assertEqual(s["proxy"]["port"], 8090)

    def test_certs(self):
        c = by(self.inv["certs"], "name", "example-com")
        self.assertIn("www.example.com", c["domains"])
        self.assertGreater(c["not_after"], time.time())
        self.assertFalse(c["expired"])
        pem = self.sec["certs"]["example-com"]
        self.assertIn("BEGIN CERTIFICATE", pem["fullchain"])
        self.assertIn("PRIVATE KEY", pem["privkey"])

    def test_databases(self):
        dbs = self.inv["databases"]
        wp = by(dbs, "name", "wp_example")
        self.assertFalse(wp["remote"])
        self.assertEqual(wp["engine"], "mariadb")
        self.assertEqual(wp["source_engine"], "mysql")
        self.assertEqual(wp["grants"], [{"user": "wp_user", "host": "%"}])
        self.assertTrue(by(dbs, "name", "wp_app")["remote"])          # belongs to the WordPress app stack
        self.assertTrue(by(dbs, "name", "ghost_db")["remote"])        # remote server
        self.assertEqual(by(dbs, "name", "shop_db")["grants"][0]["host"], "172.18.0.5")
        self.assertEqual(self.sec["databases"]["wp_example"], {"username": "wp_user", "password": PW["wp"]})
        self.assertEqual(self.sec["databases"]["shop_db"]["password"], PW["shop"])
        self.assertEqual(self.sec["mysql_root"], PW["root"])
        self.assertEqual(self.sec["mysql_servers"]["mysql"]["container"], "1Panel-mysql-nxte")
        srv = by(self.inv["mysql_servers"], "name", "mysql")
        self.assertEqual(srv["engine"], "mysql")
        self.assertIn(3306, srv["host_ports"])
        self.assertEqual(srv["used_by_stacks"], ["wordpress"])
        self.assertFalse(by(self.inv["mysql_servers"], "name", "remote1")["local"])

    def test_stacks(self):
        names = sorted(s["name"] for s in self.inv["stacks"])
        expect = ["mysql", "redis", "wordpress"] + (["nodeapp"] if self.VERSION == 2 else [])
        self.assertEqual(names, sorted(expect))
        wp = by(self.inv["stacks"], "name", "wordpress")
        self.assertEqual(wp["dir"], os.path.join(self.inst.data, "apps", "wordpress", "wordpress"))
        self.assertTrue(wp["compose_file"].endswith("/docker-compose.yml"))
        self.assertEqual(wp["db_servers"], ["mysql"])
        self.assertEqual(by(self.inv["stacks"], "name", "mysql")["db_server"], "mysql")
        self.assertEqual(self.inv["openresty"]["container"], "1Panel-openresty-nxte")

    def test_stack_root(self):
        doc = self.inst.collect(stack_root="/opt/cockpit-stacks/1panel")
        wp = by(doc["inventory"]["stacks"], "name", "wordpress")
        self.assertEqual(wp["dir"], "/opt/cockpit-stacks/1panel/wordpress/wordpress")
        self.assertEqual(wp["source_dir"], os.path.join(self.inst.data, "apps", "wordpress", "wordpress"))

    def test_php_containers(self):
        names = [p["container"] for p in self.inv["php_containers"]]
        self.assertIn("1Panel-php82-nxte" if self.VERSION == 2 else "1Panel-php8-nxte", names)

    def test_ftp(self):
        f = by(self.inv["ftp"], "login", "ftpexample")
        self.assertEqual(f["path"], os.path.join(self.inst.wd, "sites", "example.com", "index"))
        self.assertTrue(f["enabled"])
        self.assertEqual(self.sec["ftp"]["ftpexample"], {"password": PW["ftp"], "hash": None})
        self.assertFalse(by(self.inv["ftp"], "login", "ftpshort")["enabled"])
        short = self.sec["ftp"]["ftpshort"]
        self.assertIsNone(short["password"])                 # too short for Cockpit: the Pure-FTPd hash is kept
        self.assertTrue(short["hash"].startswith("$6$"))

    def test_cron(self):
        cron = self.inv["cron"]
        a = by(cron, "name", "site-cron")
        b = by(cron, "name", "site-cron (2)")
        self.assertEqual((a["schedule"], b["schedule"]), ("0 1 * * *", "0 13 * * *"))
        self.assertFalse(a["aapanel_internal"])
        self.assertTrue(a["command"].startswith("php "))
        self.assertEqual(by(cron, "name", "multi")["schedule"], "0,30 * * * *")
        self.assertIn("\n", by(cron, "name", "multi")["command"])
        self.assertTrue(by(cron, "name", "backup-sites")["aapanel_internal"])
        self.assertTrue(by(cron, "name", "in-container")["aapanel_internal"])
        w = by(cron, "name", "wp-cron")
        self.assertIn("curl", w["command"])
        self.assertFalse(w["enabled"])

    def test_no_secret_in_inventory(self):
        text = json.dumps(self.inv)
        for p in PW.values():
            self.assertNotIn(p, text)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn("$6$", text)

    def test_users_sql(self):
        sql, missing = inv1p.users_sql(self.inv, self.sec, "mysql")
        self.assertIn("CREATE USER 'wp_user'@'%' IDENTIFIED BY 'wp-user-secret-1';", sql)
        self.assertIn("GRANT ALL PRIVILEGES ON `wp_example`.* TO 'wp_user'@'%';", sql)
        self.assertIn("'shop'@'localhost'", sql)
        self.assertIn("'shop'@'127.0.0.1'", sql)
        self.assertIn("IDENTIFIED BY 'shop\\'quote\\\\pw'", sql)
        self.assertNotIn("app_user", sql)                      # wp_app stays with its app
        self.assertFalse(sql.count("CREATE USER IF NOT EXISTS"))  # restore_databases adds IF NOT EXISTS itself
        self.assertEqual(missing, [])


class TestV1(Common, unittest.TestCase):
    VERSION = 1


class TestV2(Common, unittest.TestCase):
    VERSION = 2

    def test_stream_unsupported(self):
        self.assertEqual([u["name"] for u in self.inv["unsupported_sites"]], ["tcp-example"])

    def test_node_runtime(self):
        s = by(self.inv["sites"], "slug", "node-example-org")
        self.assertEqual(s["kind"], "proxy")
        self.assertEqual(s["proxy"]["port"], 3000)

    def test_read_only_wal_copy(self):
        """A WAL database in a folder we cannot write: the reader works on a copy."""
        dbdir = os.path.dirname(self.inst.db_path)
        for f in os.listdir(dbdir):
            if f.endswith(("-wal", "-shm")):
                os.remove(os.path.join(dbdir, f))
        os.chmod(dbdir, stat.S_IRUSR | stat.S_IXUSR)
        try:
            if os.access(dbdir, os.W_OK):
                self.skipTest("running as root: cannot make the folder read-only")
            doc = self.inst.collect()
            self.assertEqual(len(doc["inventory"]["sites"]), len(self.inv["sites"]))
        finally:
            os.chmod(dbdir, 0o755)

    def test_script_over_stdin(self):
        """`ssh host python3 - < inventory_1panel.py` style run."""
        env = dict(os.environ, **self.inst.env)
        with open(READER, "rb") as f:
            out = subprocess.run([sys.executable, "-", "--stack-root", "/opt/cockpit-stacks/1panel"], stdin=f,
                                 stdout=subprocess.PIPE, env=env, check=True).stdout
        doc = json.loads(out)
        self.assertEqual(doc["inventory"]["source"]["panel"], "1panel")
        self.assertEqual(doc["secrets"]["mysql_root"], PW["root"])


class TestHelpers(unittest.TestCase):
    def test_decrypt_roundtrip_and_fallbacks(self):
        for v2, key in ((False, "Abcdefgh12345678"), (True, "short"), (True, "averyveryverylongkey123")):
            self.assertEqual(inv1p.decrypt(encrypt("s3cret-Ü", key, v2), key, v2), ("s3cret-Ü", True))
        self.assertEqual(inv1p.decrypt("plain-old-password", "Abcdefgh12345678", False), ("plain-old-password", True))
        self.assertEqual(inv1p.decrypt("", "k", True), ("", True))
        bogus = base64.b64encode(bytes(48)).decode()
        self.assertEqual(inv1p.decrypt(bogus, "Abcdefgh12345678", False), (None, False))

    def test_convert_create_user(self):
        my = ("CREATE USER `u1`@`%` IDENTIFIED WITH 'mysql_native_password' AS '*0123456789ABCDEF0123456789ABCDEF01234567' "
              "REQUIRE NONE PASSWORD EXPIRE DEFAULT ACCOUNT UNLOCK PASSWORD HISTORY DEFAULT")
        self.assertEqual(inv1p.convert_create_user(my, "mysql"),
                         "CREATE USER 'u1'@'%' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';")
        sha2 = "CREATE USER `u2`@`%` IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$xyz' REQUIRE NONE"
        self.assertIsNone(inv1p.convert_create_user(sha2, "mysql"))
        maria = "CREATE USER `u3`@`%` IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567'"
        self.assertEqual(inv1p.convert_create_user(maria, "mariadb"),
                         "CREATE USER 'u3'@'%' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';")
        self.assertTrue(inv1p.convert_create_user(my, "mysql", "localhost").startswith("CREATE USER 'u1'@'localhost' "))

    def test_fix_db_hosts(self):
        d = tempfile.mkdtemp(prefix="nxtest-1panel-")
        try:
            shutil.copy(os.path.join(FIX, "wp-config.php"), os.path.join(d, "wp-config.php"))
            shutil.copy(os.path.join(FIX, "app.env"), os.path.join(d, ".env"))
            write(os.path.join(d, "config", "database.php"),
                  "<?php return ['default' => 'mysql', 'connections' => ['mysql' => ['driver' => 'mysql', "
                  "'host' => 'mysql:3306', 'port' => 3306]]];\n")
            write(os.path.join(d, "odd.php"), "<?php $cfg = array('server_host_name' => 'mysql');\n")
            write(os.path.join(d, "vendor", "x.php"), "<?php define('DB_HOST', 'mysql');\n")
            backup = os.path.join(d, "..", os.path.basename(d) + "-bak")
            changed, suspects = inv1p.fix_db_hosts(d, ["mysql", "1Panel-mysql-nxte"], backup)
            self.assertEqual(sorted(os.path.basename(c) for c in changed), [".env", "database.php", "wp-config.php"])
            wp = slurp(os.path.join(d, "wp-config.php"))
            self.assertIn("define( 'DB_HOST', '127.0.0.1' );", wp)
            self.assertIn("$driver = 'mysql';", wp)
            env = slurp(os.path.join(d, ".env"))
            self.assertIn("DB_HOST=127.0.0.1\n", env)
            self.assertIn("DB_CONNECTION=mysql\n", env)
            dbp = slurp(os.path.join(d, "config", "database.php"))
            self.assertIn("'host' => '127.0.0.1:3306'", dbp)
            self.assertIn("'driver' => 'mysql'", dbp)
            self.assertIn("define('DB_HOST', 'mysql')", slurp(os.path.join(d, "vendor", "x.php")))
            self.assertEqual(len(suspects), 1)
            self.assertIn("odd.php", suspects[0])
            self.assertEqual(len(os.listdir(backup)), 3)
            shutil.rmtree(backup)
        finally:
            shutil.rmtree(d)

    def test_slugify(self):
        self.assertEqual(inv1p.slugify("Example.COM"), "example-com")
        taken = set()
        self.assertEqual(inv1p.unique("a", taken, "x"), "a")
        self.assertEqual(inv1p.unique("a", taken, "x"), "a-2")

    def test_missing_tables_and_columns(self):
        d = tempfile.mkdtemp(prefix="nxtest-1panel-")
        try:
            path = os.path.join(d, "x.db")
            c = sqlite3.connect(path)
            c.execute("CREATE TABLE websites (id integer, alias text)")
            c.execute("INSERT INTO websites VALUES (1, 'a')")
            c.commit()
            c.close()
            db = inv1p.DB(path)
            rows = db.select("websites", ["id", "alias", "primary_domain"])
            self.assertEqual(rows, [{"id": 1, "alias": "a", "primary_domain": None}])
            self.assertEqual(db.select("ftps", ["user"]), [])
            db.close()
        finally:
            shutil.rmtree(d)



# ---------------------------------------------------------------- the new server's family (docs/PLATFORMS.md)

SCRIPTS = os.path.dirname(HERE)
OSR = os.path.join(HERE, "..", "..", "backend", "crates", "proto", "tests", "fixtures", "os-release")
STUBS = {
    "debian": {"COCKPIT_FAMILY": "debian", "COCKPIT_OS_PRETTY": "Ubuntu 22.04.5 LTS", "COCKPIT_PKG": "apt", "COCKPIT_FIREWALL": "ufw",
               "COCKPIT_WEB_USER": "www-data", "COCKPIT_WEB_GROUP": "www-data", "COCKPIT_SELINUX_APPLICABLE": "0"},
    "rhel": {"COCKPIT_FAMILY": "rhel", "COCKPIT_OS_PRETTY": "Rocky Linux 9.5 (Blue Onyx)", "COCKPIT_PKG": "dnf",
             "COCKPIT_FIREWALL": "firewalld", "COCKPIT_WEB_USER": "nginx", "COCKPIT_WEB_GROUP": "nginx",
             "COCKPIT_SELINUX_APPLICABLE": "1", "COCKPIT_PHP_KEYS": "74 80 81 82 83 84 85"},
    "arch": {"COCKPIT_FAMILY": "arch", "COCKPIT_OS_PRETTY": "Arch Linux", "COCKPIT_PKG": "pacman", "COCKPIT_FIREWALL": "ufw",
             "COCKPIT_WEB_USER": "http", "COCKPIT_WEB_GROUP": "http", "COCKPIT_SELINUX_APPLICABLE": "0"},
}
NO_PANEL = not os.path.exists("/etc/neximus/cockpit.env")


class FamilyDryRuns(unittest.TestCase):
    """migrate-1panel.sh, migrate-aapanel.sh and migrate-now.sh with a stubbed platform: the in-place migrations are
    refused off Debian/Ubuntu; remote migrations into a RHEL/Arch server use its web group and SELinux relabels."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nxtest-family-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for name, body in (("ssh", "#!/bin/sh\necho 'ssh called' >&2\nexit 99\n"), ("curl", "#!/bin/sh\nexit 7\n")):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(self.bin, name), 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def state(self, inventory, secrets=None):
        st = os.path.join(self.tmp, "state%d" % len(os.listdir(self.tmp)))
        os.makedirs(st)
        with open(os.path.join(st, "inventory.json"), "w") as f:
            json.dump(inventory, f)
        with open(os.path.join(st, "secrets.json"), "w") as f:
            json.dump(secrets or {}, f)
        return st

    def run_script(self, script, family, *args, ok=True, env_extra=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("COCKPIT_")}
        env.update(PATH=self.bin + os.pathsep + os.environ["PATH"], COCKPIT_LOG=os.path.join(self.tmp, "log"))
        if family:
            env.update(STUBS[family])
        env.update(env_extra or {})
        p = subprocess.run(["bash", os.path.join(SCRIPTS, script)] + list(args), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=120)
        out = p.stdout.decode()
        self.assertNotIn("ssh called", out)
        if ok:
            self.assertEqual(p.returncode, 0, out)
        else:
            self.assertNotEqual(p.returncode, 0, out)
        return out

    INV_1P = {"version": 1, "source": {"panel_port": 24680, "ips": ["203.0.113.10"], "services": []},
              "sites": [{"name": "shop", "slug": "shop-example-com", "domains": ["shop.example.com"], "kind": "php",
                         "base_dir": "/opt/1panel/www/sites/shop.example.com/index", "php_version": "8.2",
                         "container_root": "/www/sites/shop.example.com/index", "db_hosts": []}],
              "stacks": [{"name": "uptime", "source_dir": "/opt/1panel/apps/uptime-kuma/uptime",
                          "dir": "/opt/cockpit-stacks/1panel/uptime-kuma/uptime",
                          "compose_file": "/opt/cockpit-stacks/1panel/uptime-kuma/uptime/docker-compose.yml"}],
              "databases": [], "mysql_servers": [], "mail": {}, "certs": [], "cron": []}

    def test_1panel_in_place_refused_off_debian(self):
        st = self.state(self.INV_1P, {"certs": {}})
        for fam in ("rhel", "arch"):
            for cmd in ("inventory", "prepare", "cutover", "rollback", "remove-1panel"):
                out = self.run_script("migrate-1panel.sh", fam, "--dry-run", "--state-dir", st, cmd, ok=False)
                self.assertIn("1Panel in-place migration runs on Debian/Ubuntu only", out)
                self.assertIn("--from root@<this server> inventory", out)
            self.run_script("migrate-1panel.sh", fam, "--dry-run", "--state-dir", st, "status")

    def test_1panel_in_place_debian(self):
        st = self.state(self.INV_1P, {"certs": {}})
        out = self.run_script("migrate-1panel.sh", "debian", "--dry-run", "--state-dir", st, "prepare")
        self.assertIn("--php 8.2 8.3 --defer-conflicting --skip-firewall", out)
        self.assertIn("chown -R cp-andi:www-data /var/www/users/andi/sites/shop-example-com", out)
        self.assertNotIn("SELinux", out)

    @unittest.skipUnless(NO_PANEL, "this machine has an installed panel")
    def test_1panel_remote_into_rhel(self):
        st = self.state(self.INV_1P, {"certs": {}})
        out = self.run_script("migrate-1panel.sh", "rhel", "--dry-run", "--from", "root@old.example.com", "--state-dir", st, "prepare")
        self.assertIn("install.sh --admin-user andi --panel-port 7843 --dry-run --php 8.2 8.3\n", out)
        self.assertIn("install -d -m 2750 -o cp-andi -g nginx /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:nginx /var/www/users/andi/sites/shop-example-com", out)
        self.assertIn("SELinux: would relabel (restorecon -R -F) /var/www/users/andi/sites", out)
        self.assertIn("root@old.example.com:/opt/1panel/apps/uptime-kuma/uptime/ /opt/cockpit-stacks/1panel/uptime-kuma/uptime/", out)
        for w in ("ufw", "firewall-cmd", "www-data", "--defer-conflicting"):
            self.assertNotIn(w, out)
        out = self.run_script("migrate-1panel.sh", "rhel", "--dry-run", "--from", "root@old.example.com", "--state-dir", st, "cutover")
        self.assertIn("chown -R cp-andi:nginx", out)

    @unittest.skipUnless(NO_PANEL, "this machine has an installed panel")
    def test_1panel_remote_into_arch(self):
        st = self.state(self.INV_1P, {"certs": {}})
        out = self.run_script("migrate-1panel.sh", "arch", "--dry-run", "--from", "root@old.example.com", "--state-dir", st, "prepare")
        self.assertIn("chown -R cp-andi:http /var/www/users/andi/sites/shop-example-com", out)
        self.assertNotIn("SELinux", out)

    INV_AA = {"sites": [{"name": "shop.example.com", "slug": "shop-example-com", "kind": "php", "domains": ["shop.example.com"],
                         "base_dir": "/www/wwwroot/shop.example.com"}],
              "certs": [{"name": "shop.example.com", "domains": ["shop.example.com"]}], "databases": [],
              "dns": {"zones": [{"name": "example.com"}]}}

    def test_aapanel_in_place_refused_off_debian(self):
        st = self.state(self.INV_AA)
        for fam in ("rhel", "arch"):
            for cmd in ("inventory", "prepare", "cutover", "rollback", "firewall", "remove-aapanel", "schedule-cutover"):
                out = self.run_script("migrate-aapanel.sh", fam, "--dry-run", "--state-dir", st, cmd, ok=False)
                self.assertIn("aaPanel in-place migration runs on Debian/Ubuntu only", out)
            self.run_script("migrate-aapanel.sh", fam, "--dry-run", "--state-dir", st, "status")

    def test_aapanel_in_place_debian(self):
        st = self.state(self.INV_AA)
        out = self.run_script("migrate-aapanel.sh", "debian", "--dry-run", "--state-dir", st, "prepare")
        self.assertIn("--defer-conflicting", out)
        self.assertIn("install -d -m 2750 -o cp-andi -g www-data /var/www/users/andi/sites", out)
        self.assertIn("chown -R cp-andi:www-data /var/www/users/andi/sites/shop-example-com", out)
        self.assertNotIn("SELinux", out)

    @unittest.skipUnless(NO_PANEL, "this machine has an installed panel")
    def test_aapanel_remote_into_rhel(self):
        st = self.state(self.INV_AA)
        args = ("--dry-run", "--from", "root@old.example.com", "--state-dir", st)
        out = self.run_script("migrate-aapanel.sh", "rhel", *args, "prepare")
        self.assertIn("chown -R cp-andi:nginx /var/www/users/andi/sites/shop-example-com", out)
        self.assertIn("SELinux: would relabel (restorecon -R -F) /var/www/users/andi/sites", out)
        self.assertNotIn("--defer-conflicting", out)
        self.assertNotIn("www-data", out)
        out = self.run_script("migrate-aapanel.sh", "rhel", *args, "cutover")
        self.assertIn("chown -R cp-andi:nginx /var/www/users/andi/sites/shop-example-com", out)
        self.assertIn("SELinux: would relabel", out)
        # firewalld: nothing of aaPanel's ufw cleanup applies; never a ufw command
        out = self.run_script("migrate-aapanel.sh", "rhel", *args, "firewall")
        self.assertIn("firewalld", out)
        self.assertNotIn("ufw ", out)
        out = self.run_script("migrate-aapanel.sh", "rhel", *args, "disable-pdns", ok=False)
        self.assertIn("on the aaPanel server itself", out)

    @unittest.skipUnless(NO_PANEL, "this machine has an installed panel")
    def test_aapanel_remote_into_arch(self):
        st = self.state(self.INV_AA)
        out = self.run_script("migrate-aapanel.sh", "arch", "--dry-run", "--from", "root@old.example.com", "--state-dir", st, "prepare")
        self.assertIn("chown -R cp-andi:http /var/www/users/andi/sites/shop-example-com", out)
        self.assertNotIn("SELinux", out)

    def test_migrate_now_refused_off_debian(self):
        out = self.run_script("migrate-now.sh", "rhel", "run", ok=False)
        self.assertIn("runs on Debian/Ubuntu only", out)
        # no platform from the caller: /etc/os-release decides
        for osr in ("rocky9", "arch"):
            out = self.run_script("migrate-now.sh", None, "run", ok=False, env_extra={"PLATFORM_OS_RELEASE": os.path.join(OSR, osr)})
            self.assertIn("runs on Debian/Ubuntu only", out)


if __name__ == "__main__":
    unittest.main()
