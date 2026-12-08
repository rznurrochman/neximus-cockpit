"""Security review findings H2-H5 (migration scripts): values from the OLD server never steer root writes or SQL here.

    python3 -m unittest discover -s scripts/tests

H2  a mailbox local part "." / ".." / dotted at either end (copy_maildir would rsync --delete into /www/vmail)
H3  inventory fields used in root paths (site slugs, stack folders, certificate names, mail addresses, database names)
H4  cPanel archives: document roots with ".." or behind a symbolic link, absolute / ".." symlinks in the archive
H5  dumps and users.sql restored as MariaDB root: client commands, other databases, CALL, users of other tenants

The shell helpers of scripts/lib/migrate-lib.sh run in bash with stubs (rsync, mariadb) that record their calls.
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
sys.path.insert(0, HERE)
import inventory_cpanel as ic  # noqa: E402
import inventory_1panel as op  # noqa: E402
import inventory_plesk as P  # noqa: E402

BASH = shutil.which("bash") or "/bin/bash"
HASH = "*" + "A1" * 20


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def readf(path):
    with open(path) as f:
        return f.read()


def good_inventory():
    return {
        "sites": [{"slug": "example-com", "kind": "php", "base_dir": "/home/andi/public_html", "copy_src": "/home/andi/public_html",
                   "copy_exclude": ["blog"], "db_hosts": ["mysql"]}],
        "certs": [{"name": "example.com", "slug": "example.com"}],
        "mail": {"mailboxes": [{"address": "info@example.com", "source_maildir": "/home/andi/mail/example.com/info"},
                               {"address": "first.last@example.com", "source_maildir": "/home/andi/mail/example.com/first.last"}],
                 "domains": [{"domain": "example.com"}]},
        "databases": [{"name": "andi_wp", "users": ["andi_wp"], "grants": [{"user": "andi_wp", "host": "localhost"}], "server": "mysql"}],
        "mysql_servers": [{"name": "mysql", "container": "1Panel-mysql-abcd"}],
        "stacks": [{"name": "uptime", "source_dir": "/opt/1panel/apps/uptime-kuma/uptime",
                    "dir": "/opt/cockpit-stacks/1panel/uptime-kuma/uptime",
                    "compose_file": "/opt/cockpit-stacks/1panel/uptime-kuma/uptime/docker-compose.yml"}],
        "dns": {"zone_files": {"example.com": "/var/lib/neximus/migration/dns/example.com.db"}},
    }


class Shell(unittest.TestCase):
    """bash with common.sh + migrate-lib.sh sourced; PATH starts with recording stubs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nxtest-migsec-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.rec = os.path.join(self.tmp, "calls")
        for tool in ("rsync", "chown", "chmod", "install", "restorecon"):
            self.stub(tool)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub(self, name, body=None):
        write(os.path.join(self.bin, name), body or '#!/bin/sh\necho "%s $*" >>"%s"\n' % (name, self.rec), 0o755)

    def calls(self):
        return readf(self.rec).splitlines() if os.path.exists(self.rec) else []

    def sh(self, script, **env):
        e = dict(os.environ, COCKPIT_LOG=os.path.join(self.tmp, "log"), COCKPIT_FAMILY="debian", PATH=self.bin + os.pathsep + os.environ["PATH"])
        e.update(env)
        pre = 'set -Eeuo pipefail; HERE=%s; . "$HERE/lib/common.sh"; . "$HERE/lib/migrate-lib.sh"; DRY_RUN=0; ASSUME_YES=1; ' % SCRIPTS
        return subprocess.run([BASH, "-c", pre + script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env=e, timeout=120)

    def guard(self, inv, secrets=None, **env):
        p = os.path.join(self.tmp, "inv.json")
        s = os.path.join(self.tmp, "sec.json")
        write(p, json.dumps(inv))
        write(s, json.dumps(secrets or {}))
        return self.sh('inventory_guard %s %s' % (p, s), **env)


class InventoryGuard(Shell):
    """H3 (and H2): the whole inventory is checked on this server before any step uses it."""

    def test_good_inventory_passes(self):
        p = self.guard(good_inventory(), {"certs": {"example.com": {}}}, MIGRATE_STACK_ROOT="/opt/cockpit-stacks/1panel")
        self.assertEqual(p.returncode, 0, p.stdout.decode())

    def test_refusals(self):
        def mutate(fn):
            inv = good_inventory()
            fn(inv)
            return inv
        cases = {
            "slug with ..": mutate(lambda i: i["sites"][0].update(slug="../../etc")),
            "slug with tab (TSV rows)": mutate(lambda i: i["sites"][0].update(slug="a\tb")),
            "base_dir with ..": mutate(lambda i: i["sites"][0].update(base_dir="/home/andi/../../etc")),
            "copy_src newline": mutate(lambda i: i["sites"][0].update(copy_src="/home/andi/x\n/etc")),
            "copy_exclude ..": mutate(lambda i: i["sites"][0].update(copy_exclude=["../../x"])),
            "mailbox ..": mutate(lambda i: i["mail"]["mailboxes"][0].update(address="..@example.com")),
            "mailbox .": mutate(lambda i: i["mail"]["mailboxes"][0].update(address=".@example.com")),
            "mailbox leading dot": mutate(lambda i: i["mail"]["mailboxes"][0].update(address=".info@example.com")),
            "mailbox trailing dot": mutate(lambda i: i["mail"]["mailboxes"][0].update(address="info.@example.com")),
            "mailbox double dot": mutate(lambda i: i["mail"]["mailboxes"][0].update(address="a..b@example.com")),
            "mailbox domain ..": mutate(lambda i: i["mail"]["mailboxes"][0].update(address="info@..")),
            "mailbox slash": mutate(lambda i: i["mail"]["mailboxes"][0].update(address="a/b@example.com")),
            "mail domain": mutate(lambda i: i["mail"]["domains"][0].update(domain="../x")),
            "cert name ..": mutate(lambda i: i["certs"][0].update(name="..")),
            "cert slug slash": mutate(lambda i: i["certs"][0].update(slug="cert-../../x")),
            "db name backtick": mutate(lambda i: i["databases"][0].update(name="a`b")),
            "db user quote": mutate(lambda i: i["databases"][0].update(users=["x'@'%"])),
            "grant host": mutate(lambda i: i["databases"][0]["grants"][0].update(host="h' OR 1")),
            "container": mutate(lambda i: i["mysql_servers"][0].update(container="-v /:/x")),
            "stack outside the stack root": mutate(lambda i: i["stacks"][0].update(dir="/etc", compose_file="/etc/docker-compose.yml")),
            "stack .. ": mutate(lambda i: i["stacks"][0].update(dir="/opt/cockpit-stacks/1panel/../../../etc")),
            "compose file elsewhere": mutate(lambda i: i["stacks"][0].update(compose_file="/etc/cron.d/x")),
            "zone name": mutate(lambda i: i["dns"].update(zone_files={"../x": "/tmp/x"})),
        }
        for what, inv in cases.items():
            p = self.guard(inv, MIGRATE_STACK_ROOT="/opt/cockpit-stacks/1panel")
            self.assertNotEqual(p.returncode, 0, what)
            self.assertIn("inventory refused", p.stdout.decode(), what)
        p = self.guard(good_inventory(), {"certs": {"../../etc/cron.d/x": {}}})
        self.assertNotEqual(p.returncode, 0)

    def test_need_inventory_refuses(self):
        inv = good_inventory()
        inv["sites"][0]["slug"] = ".."
        write(os.path.join(self.tmp, "state", "inventory.json"), json.dumps(inv))
        p = self.sh('STATE=%s/state; INV=$STATE/inventory.json; SECRETS=$STATE/secrets.json; SCRIPT=x; need_inventory; echo reached' % self.tmp)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("reached", p.stdout.decode())

    def test_save_inventory_refuses_and_keeps_nothing(self):
        inv = good_inventory()
        inv["mail"]["mailboxes"][0]["address"] = "..@example.com"
        raw = os.path.join(self.tmp, "raw.json")
        write(raw, json.dumps({"inventory": inv, "secrets": {"databases": {}}}))
        state = os.path.join(self.tmp, "state")
        os.makedirs(state)
        p = self.sh('STATE=%s; INV=$STATE/inventory.json; SECRETS=$STATE/secrets.json; save_inventory %s; echo reached' % (state, raw))
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(state, "inventory.json")))
        self.assertFalse(os.path.exists(os.path.join(state, "secrets.json")))


class CopyHelpers(Shell):
    """H2/H3: the copy helpers re-check what they build from inventory values, whatever the inventory said."""

    def test_copy_maildir_refuses_dot_names(self):
        for addr in ("..@example.com", ".@example.com", "a..b@example.com", ".a@example.com", "a.@example.com", "info@..", "info@.",
                     "x/../..@example.com", "info@example.com/.."):
            p = self.sh('MODE=remote; FROM=root@203.0.113.9; copy_maildir /home/u/mail/x %s; echo "rc=$?"' % addr.replace("/", "/"))
            self.assertNotEqual(p.returncode, 0, addr)
        self.assertEqual(self.calls(), [], "no rsync/chown may run")

    def test_copy_maildir_good_name(self):
        p = self.sh('MODE=remote; FROM=root@203.0.113.9; DRY_RUN=1; copy_maildir /home/u/mail/example.com/first.last first.last@example.com')
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.assertIn("/www/vmail/example.com/first.last/", p.stdout.decode())

    def test_copy_maildir_archive_source_inside_state(self):
        state = os.path.join(self.tmp, "state")
        os.makedirs(os.path.join(state, "archives"))
        os.symlink("/etc", os.path.join(state, "archives", "evil"))
        p = self.sh('MODE=archive; STATE=%s; DRY_RUN=1; copy_maildir %s/archives/evil/x info@example.com' % (state, state))
        self.assertNotEqual(p.returncode, 0)
        p = self.sh('MODE=archive; STATE=%s; DRY_RUN=1; copy_maildir /etc info@example.com' % state)
        self.assertNotEqual(p.returncode, 0)

    def test_path_inside(self):
        root = os.path.join(self.tmp, "root")
        os.makedirs(os.path.join(root, "real"))
        os.symlink("/etc", os.path.join(root, "link"))
        ok = ["%s/real", "%s/real/new/deeper", "%s/new"]
        bad = ["%s", "%s/..", "%s/../x", "%s/real/../../x", "%s/link", "%s/link/x", "%s//x", "%s/./x", "/etc"]
        for t in ok:
            self.assertEqual(self.sh('path_inside %s %s' % (root, t.replace("%s", root))).returncode, 0, t)
        for t in bad:
            self.assertNotEqual(self.sh('path_inside %s %s' % (root, t.replace("%s", root))).returncode, 0, t)

    def test_store_cert_refuses_names(self):
        certs = os.path.join(self.tmp, "certs")
        for name in ("..", ".", "../x", "a/../../b", ".hidden", "x.."):
            p = self.sh('CERTS=%s; store_cert %s /dev/null /dev/null' % (certs, name))
            self.assertIn("refused", p.stdout.decode(), name)
        self.assertFalse(os.path.exists(certs))

    def test_copy_sites_refuses_bad_slug(self):
        inv = {"sites": [{"slug": "..", "kind": "php", "base_dir": "/var/www/vhosts/x/httpdocs"}]}
        write(os.path.join(self.tmp, "inv.json"), json.dumps(inv))
        p = self.sh('MODE=remote; FROM=root@203.0.113.9; INV=%s/inv.json; SITES_DIR=%s/sites; TENANT_USER=cp-andi; copy_sites' % (self.tmp, self.tmp))
        self.assertIn("unsafe", p.stdout.decode())
        self.assertFalse([c for c in self.calls() if c.startswith("rsync")])


class CpanelReader(unittest.TestCase):
    """H2 + H4 in inventory_cpanel.py (it runs on the new server)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nxtest-migsec-cp-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def account(self):
        from test_cpanel import make_account
        return make_account(self.tmp)

    def build(self, acct):
        return ic.build([acct], {"mode": "archive", "owner": "andi", "hostname": "h", "panel_version": None, "os_id": None,
                                 "os_name": None, "source_ips": [], "php_default": None, "dns_dir": None, "suspended": []})

    def test_mailbox_dot_names_skipped(self):
        acct = self.account()
        pw = os.path.join(acct, "homedir", "etc", "example.com", "passwd")
        with open(pw, "a") as f:
            for local in ("..", ".", ".x", "x.", "a..b"):
                f.write("%s:x:1:1::/home/andi/mail/example.com/%s:/bin/false\n" % (local, local))
        out = self.build(acct)["inventory"]
        addrs = {b["address"] for b in out["mail"]["mailboxes"]}
        self.assertIn("info@example.com", addrs)
        for local in ("..", ".", ".x", "x.", "a..b"):
            self.assertNotIn("%s@example.com" % local, addrs)
        self.assertTrue(any("..@example.com skipped" in w for w in out["warnings"]))

    def test_local_refuses_dotdot_and_symlinks(self):
        acct = self.account()
        a = ic.Account(acct, "archive", [])
        self.assertIsNone(a.local(a.home + "/../../etc"))
        self.assertIsNone(a.local(a.home + "/public_html/../../../etc"))
        self.assertEqual(a.local(a.home + "/public_html"), os.path.join(a.homedir, "public_html"))
        os.symlink("/", os.path.join(a.homedir, "rootlink"))
        self.assertIsNone(a.local(a.home + "/rootlink"))
        self.assertIsNone(a.local(a.home + "/rootlink/etc"))

    def test_docroot_with_dotdot_not_copied(self):
        acct = self.account()
        # the subdomain's folder as cPanel's cache lists it: /home/andi/static/../../../etc passes a prefix test
        cache = os.path.join(acct, "userdata", "cache.json")
        write(cache, readf(cache).replace('"/home/andi/static"', '"/home/andi/static/../../../etc"'))
        out = self.build(acct)["inventory"]
        site = [s for s in out["sites"] if s["name"] == "static.example.com"][0]
        self.assertIsNone(site["copy_src"])
        self.assertTrue(any("outside the home" in w for w in site["warnings"]))

    def test_drop_unsafe_links(self):
        root = os.path.join(self.tmp, "x")
        os.makedirs(os.path.join(root, "homedir", "public_html"))
        os.symlink("/", os.path.join(root, "homedir", "abs"))
        os.symlink("../../../etc", os.path.join(root, "homedir", "up"))
        os.symlink("public_html", os.path.join(root, "homedir", "www"))
        removed = sorted(ic.drop_unsafe_links(root))
        self.assertEqual(removed, ["homedir/abs", "homedir/up"])
        self.assertTrue(os.path.islink(os.path.join(root, "homedir", "www")))

    @unittest.skipUnless(shutil.which("tar"), "tar missing")
    def test_archive_with_public_html_to_root(self):
        """end to end: an archive whose public_html is a symlink to / gives no site copy of this server's /"""
        src = os.path.join(self.tmp, "src")
        os.makedirs(src)
        from test_cpanel import make_account
        acct = make_account(src)
        shutil.rmtree(os.path.join(acct, "homedir", "public_html"))
        os.symlink("/", os.path.join(acct, "homedir", "public_html"))
        arc = os.path.join(self.tmp, "cpmove-andi.tar.gz")
        with tarfile.open(arc, "w:gz") as t:
            t.add(acct, "cpmove-andi")
        state = os.path.join(self.tmp, "state")
        env = dict(os.environ, COCKPIT_LOG=os.path.join(self.tmp, "log"), COCKPIT_FAMILY="debian")
        p = subprocess.run([os.path.join(SCRIPTS, "migrate-cpanel.sh"), "--archive", arc, "--state-dir", state, "--dry-run", "inventory"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=300)
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 0, out)
        self.assertIn("public_html removed (points outside the archive)", out)
        self.assertFalse(os.path.lexists(os.path.join(state, "archives", "andi", "homedir", "public_html")))
        inv = json.loads(readf(os.path.join(state, "inventory.json")))
        for s in inv["sites"]:
            if s.get("copy_src"):
                self.assertTrue(s["copy_src"].startswith(os.path.join(state, "archives", "andi", "homedir") + "/"), s["copy_src"])
                self.assertNotEqual(os.path.realpath(s["copy_src"]), "/")


class PleskAnd1PanelReaders(unittest.TestCase):
    """H3 in the readers themselves (the local guard is the main line; these keep the inventory clean)."""

    def test_plesk_cert_id_and_mail_name(self):
        import test_plesk as T
        raw, _, _, _, _ = T.build_fixture()
        raw = json.loads(json.dumps(raw))
        cert = raw["tables"]["certificates"][0]
        cert["id"] = "../../../etc/cron.d/5"
        for h in raw["tables"]["hosting"]:
            if str(h.get("certificate_id")) == "5":
                h["certificate_id"] = cert["id"]
        raw["tables"]["mail"].append(dict(raw["tables"]["mail"][0], id="99", mail_name=".."))
        tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(tmp, "dns"))
        try:
            out = P.build(raw, "andi", "", os.path.join(tmp, "dns"))
        finally:
            shutil.rmtree(tmp)
        for c in out["inventory"]["certs"]:
            self.assertNotIn("/", c["name"])
            self.assertNotIn("..", c["name"])
        for n in out["secrets"]["certs"]:
            self.assertNotIn("/", n)
        addrs = {b["address"] for b in out["inventory"]["mail"]["mailboxes"]}
        self.assertNotIn("..@example.com", addrs)
        self.assertTrue(any("skipped" in w and ".." in w for w in out["inventory"]["warnings"]))

    def test_1panel_convert_create_user_rebuilds(self):
        ok = op.convert_create_user("CREATE USER `shop`@`%%` IDENTIFIED BY PASSWORD '%s'" % HASH, "mariadb", "localhost")
        self.assertEqual(ok, "CREATE USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '%s';" % HASH)
        evil = [
            "CREATE USER `shop`@`%%` IDENTIFIED BY PASSWORD '%s'; GRANT ALL ON *.* TO 'x'@'%%' IDENTIFIED BY 'p'" % HASH,
            "CREATE USER `shop`@`%` IDENTIFIED VIA unix_socket",
            "CREATE USER `sh'op`@`%%` IDENTIFIED BY PASSWORD '%s'" % HASH,
            "CREATE USER `shop`@`%` IDENTIFIED BY PASSWORD '*00'",
        ]
        for line in evil:
            self.assertIsNone(op.convert_create_user(line, "mariadb"), line)
        self.assertEqual(op.convert_create_user("CREATE USER `a`@`%%` IDENTIFIED WITH 'mysql_native_password' AS '%s' REQUIRE NONE" % HASH, "mysql"),
                         "CREATE USER 'a'@'%%' IDENTIFIED BY PASSWORD '%s';" % HASH)

    def test_1panel_users_sql_skips_odd_names(self):
        inv = {"databases": [{"name": "shop", "engine": "mariadb", "server": "mysql",
                              "grants": [{"user": "shop", "host": "%"}, {"user": "x'; DROP", "host": "%"}]}]}
        sec = {"databases": {"shop": {"password": "pw'1"}}}
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            sql, missing = op.users_sql(inv, sec, "mysql")
        self.assertIn("SKIPPED\tx'; DROP", err.getvalue())
        self.assertIn("CREATE USER 'shop'@'%' IDENTIFIED BY 'pw\\'1';", sql)
        self.assertNotIn("DROP", sql)


class DumpScanner(unittest.TestCase):
    """H5 (b): the statement scanner every tool's dumps go through."""

    def conv(self, sql, foreign=("other", "shop2")):
        f = tempfile.NamedTemporaryFile("wb", delete=False, suffix=".sql")
        f.write(sql.encode())
        f.close()
        out = io.BytesIO()
        try:
            problems = ic.convert_dump(f.name, "shop", "shop", None, out, warn=lambda m: None, foreign=set(foreign))
        finally:
            os.unlink(f.name)
        return problems, out.getvalue().decode()

    def test_refused(self):
        for sql in ("\\! touch /tmp/pwned\n",
                    "INSERT INTO `t` VALUES (1);\\! touch /tmp/pwned\n",
                    "UPDATE other.t SET a=1;\n",
                    "UPDATE `other`.`t` SET a=1;\n",
                    "INSERT INTO t SELECT * FROM other.secret;\n",
                    "CREATE TABLE t AS SELECT * FROM `other` . `secret`;\n",
                    "CREATE TABLE t (a int, FOREIGN KEY (a) REFERENCES other.p (id));\n",
                    "DELIMITER ;;\nCREATE TRIGGER tr AFTER INSERT ON t FOR EACH ROW BEGIN UPDATE other.t SET a=1; END ;;\nDELIMITER ;\n",
                    "CALL p();\n",
                    "INSERT INTO t SELECT info FROM information_schema.processlist;\n",
                    "INSERT INTO t SELECT * FROM sys.x;\n",
                    "INSERT INTO t SELECT * FROM performance_schema.threads;\n",
                    "CREATE TABLE t (a int) DATA DIRECTORY='/etc';\n",
                    "CREATE TABLE t (a int) ENGINE=FEDERATED CONNECTION='mysql://root@localhost/other/t';\n",
                    "USE other;\n"):
            p, out = self.conv(sql)
            self.assertTrue(p, sql)
            self.assertEqual(out, "", sql)

    def test_allowed(self):
        p, out = self.conv("CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop` /*!40100 DEFAULT CHARACTER SET latin1 */;\nUSE `shop`;\n"
                           "/*M!999999\\- enable the sandbox mode */\n"
                           "CREATE TABLE `t` (`a` decimal(10,2) DEFAULT 1.50);\n"
                           "INSERT INTO `t` VALUES ('other.t is just text'),(1.5);\n"
                           "/*!50001 VIEW `v` AS select `t`.`a` AS `a` from `t` */;\n"
                           "UPDATE shop.t SET a = 2;\n"
                           "/*!50717 SELECT COUNT(*) INTO @x FROM INFORMATION_SCHEMA.SESSION_VARIABLES WHERE 1 */;\n"
                           "SET @@SESSION.SQL_LOG_BIN = @@SESSION.SQL_LOG_BIN;\n")
        self.assertEqual(p, [])
        self.assertTrue(out.startswith("/*M!999999\\- enable the sandbox mode */\n-- neximus: checked dump\n"), out[:200])
        self.assertEqual(out.count("enable the sandbox mode"), 1)          # the dump's own line is dropped
        self.assertIn("CREATE DATABASE IF NOT EXISTS `shop` CHARACTER SET latin1;", out)   # charset of the dump kept

    def test_migrated_databases_allowed(self):
        # the other databases of the same migration (same owner) may be named: convert-dump --allow
        p, _ = self.conv("INSERT INTO t SELECT * FROM shop2.x;\n", foreign=("other",))
        self.assertEqual(p, [])


class RestoreGuards(Shell):
    """H5 (c)(d) + the restore itself: users.sql line check, clashes, unchecked dumps."""

    def mariadb_stub(self, dbs=(), users=()):
        dbs_f = os.path.join(self.tmp, "dbs")
        users_f = os.path.join(self.tmp, "users")
        write(dbs_f, "".join(d + "\n" for d in dbs))
        write(users_f, "".join(u + "\n" for u in users))
        self.stub("mariadb", """#!/bin/sh
echo "mariadb $*" >>"%(rec)s"
case "$*" in
  *"SHOW DATABASES LIKE"*) want=$(printf '%%s' "$*" | sed -n "s/.*LIKE '\\(.*\\)'.*/\\1/p" | sed 's/\\\\\\(.\\)/\\1/g'); grep -xF "$want" "%(dbs)s" || true ;;
  *"FROM mysql.user"*) cat "%(users)s" ;;
  *--help*) echo "  --sandbox  Disallow commands that access the file system" ;;
  *) cat >>"%(rec)s.in" ;;
esac
""" % {"rec": self.rec, "dbs": dbs_f, "users": users_f})

    def dumps(self, users_sql, dbs=("shop",), checked=True):
        d = os.path.join(self.tmp, "db")
        os.makedirs(d, exist_ok=True)
        for db in dbs:
            sql = os.path.join(self.tmp, db + ".sql")
            write(sql, ("-- neximus: checked dump\n" if checked else "") + "CREATE TABLE t (a int);\n")
            subprocess.run(["zstd", "-q", "-f", sql, "-o", os.path.join(d, db + ".sql.zst")], check=True)
        write(os.path.join(d, "users.sql"), users_sql)
        os.makedirs(os.path.join(self.tmp, "state"), exist_ok=True)
        return d

    def restore(self, d):
        return self.sh('STATE=%s/state; restore_databases %s' % (self.tmp, d))

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_good_restore(self):
        self.mariadb_stub()
        d = self.dumps("CREATE USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '%s';\nALTER USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '%s';\n"
                       "GRANT SELECT, INSERT ON `shop`.* TO 'shop'@'localhost';\n" % (HASH, HASH))
        p = self.restore(d)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        fed = readf(self.rec + ".in")
        self.assertIn("CREATE USER IF NOT EXISTS 'shop'@'localhost'", fed)
        self.assertIn("GRANT SELECT, INSERT ON `shop`.* TO", fed)
        self.assertIn("mariadb --default-character-set=utf8mb4 --max-allowed-packet=1G --sandbox", self.calls())
        self.assertEqual(readf(os.path.join(self.tmp, "state", "created-users.txt")), "shop@localhost\n")

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_existing_user_of_someone_else_stops_the_restore(self):
        # d: ALTER USER would reset the password of another tenant's user
        self.mariadb_stub(users=["shop@localhost"])
        d = self.dumps("CREATE USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '%s';\nALTER USER 'shop'@'localhost' IDENTIFIED BY PASSWORD '%s';\n" % (HASH, HASH))
        p = self.restore(d)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("exists on this server already", p.stdout.decode())
        self.assertFalse(os.path.exists(self.rec + ".in"), "nothing may reach MariaDB")
        # ... unless this migration created it (a second run: final-sync)
        write(os.path.join(self.tmp, "state", "created-users.txt"), "shop@localhost\n")
        p = self.restore(d)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.assertIn("ALTER USER 'shop'@'localhost'", readf(self.rec + ".in"))

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_existing_database_stops_the_restore(self):
        # c: a database of another tenant with the same name
        self.mariadb_stub(dbs=["shop"])
        p = self.restore(self.dumps(""))
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("exist on this server already", p.stdout.decode())
        self.assertFalse(os.path.exists(self.rec + ".in"))
        write(os.path.join(self.tmp, "state", "restored-dbs.txt"), "shop\n")
        self.assertEqual(self.restore(self.dumps("")).returncode, 0)

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_unchecked_dump_refused(self):
        self.mariadb_stub()
        p = self.restore(self.dumps("", checked=False))
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("was not checked", p.stdout.decode())
        self.assertFalse(os.path.exists(self.rec + ".in"))

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_users_sql_lines_refused(self):
        self.mariadb_stub()
        bad = [
            "GRANT ALL PRIVILEGES ON *.* TO 'shop'@'%';",
            "GRANT ALL PRIVILEGES ON `other`.* TO 'shop'@'%';",
            "GRANT ALL PRIVILEGES ON `sh%`.* TO 'shop'@'%';",
            "GRANT SUPER ON `shop`.* TO 'shop'@'%';",
            "GRANT ALL ON `shop`.* TO 'shop'@'%' WITH GRANT OPTION;",
            "CREATE USER 'shop'@'%' IDENTIFIED VIA unix_socket;",
            "CREATE USER 'shop'@'%' IDENTIFIED BY PASSWORD '*00'; DROP DATABASE other;",
            "\\! touch /tmp/pwned",
            "DROP DATABASE other;",
            "SET PASSWORD FOR 'root'@'localhost' = PASSWORD('x');",
        ]
        for line in bad:
            if os.path.exists(self.rec + ".in"):
                os.remove(self.rec + ".in")
            p = self.restore(self.dumps(line + "\n"))
            self.assertNotEqual(p.returncode, 0, line)
            self.assertFalse(os.path.exists(self.rec + ".in"), line)

    @unittest.skipUnless(shutil.which("zstd"), "zstd missing")
    def test_grant_wildcards_escaped(self):
        self.mariadb_stub()
        d = self.dumps("GRANT ALL PRIVILEGES ON `shop_db`.* TO 'shop'@'localhost';\n", dbs=("shop_db",))
        p = self.restore(d)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.assertIn("GRANT ALL PRIVILEGES ON `shop\\_db`.* TO 'shop'@'localhost';", readf(self.rec + ".in"))


class PleskUsersSql(unittest.TestCase):
    """H5 (a): users.sql of a Plesk migration is built on the new server from parsed fields."""

    def test_built_from_fields(self):
        raw = "\n".join([
            "CREATE USER `wp`@`localhost` IDENTIFIED BY PASSWORD '%s'" % HASH,
            "GRANT USAGE ON *.* TO `wp`@`localhost` IDENTIFIED BY PASSWORD '%s'" % HASH,
            "GRANT ALL PRIVILEGES ON `wp_example`.* TO `wp`@`localhost` WITH GRANT OPTION",
            "GRANT ALL PRIVILEGES ON `someone_else`.* TO `wp`@`localhost`",
            "GRANT SUPER, FILE ON *.* TO `wp`@`localhost`",
            "CREATE USER `m8`@`%` IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$xx' REQUIRE NONE",
            "GRANT SELECT ON `shop`.* TO `m8`@`%`",
            "CREATE USER `evil`@`localhost` IDENTIFIED BY PASSWORD '%s'; DROP DATABASE other; --" % HASH,
            "CREATE USER `x'y`@`localhost` IDENTIFIED BY PASSWORD '%s'" % HASH,
            "CREATE USER `sock`@`localhost` IDENTIFIED VIA unix_socket",
        ])
        sql, locked, warns = P.users_sql(raw, {"wp_example", "shop"})
        lines = sql.splitlines()
        self.assertIn("CREATE USER 'wp'@'localhost' IDENTIFIED BY PASSWORD '%s';" % HASH, lines)
        self.assertIn("GRANT ALL PRIVILEGES ON `wp_example`.* TO 'wp'@'localhost';", lines)
        self.assertIn("CREATE USER 'm8'@'%' ACCOUNT LOCK;", lines)
        self.assertIn("GRANT SELECT ON `shop`.* TO 'm8'@'%';", lines)
        self.assertIn("CREATE USER 'evil'@'localhost' IDENTIFIED BY PASSWORD '%s';" % HASH, lines)   # the rest is dropped
        self.assertEqual(locked, [("m8", "%")])
        text = "\n".join(lines)
        for bad in ("someone_else", "SUPER", "GRANT OPTION", "DROP", "x'y", "sock", "*.*"):
            self.assertNotIn(bad, text)


if __name__ == "__main__":
    unittest.main()
