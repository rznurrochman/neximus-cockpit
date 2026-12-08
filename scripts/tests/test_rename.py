"""The release 0.2 rename (scripts/lib/rename_paths.py, scripts/lib/rename.sh): exact-path rewrites of files and of
the panel database, and the journaled file operations with their rollback, on a fixture tree (no root needed)."""
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(os.path.dirname(HERE), "lib")
sys.path.insert(0, LIB)
import rename_paths as rp  # noqa: E402


def wr(path, text):
    with open(path, "w") as f:
        f.write(text)


def rd(path):
    with open(path) as f:
        return f.read()


class RewriteText(unittest.TestCase):
    def test_paths(self):
        t = textwrap.dedent("""\
            include /etc/nginx/cockpit/sites/*.conf;
            include /etc/nginx/cockpit/modules.conf;
            ssl_certificate /etc/cockpit/ssl/panel/fullchain.pem;
            root /var/lib/cockpit/acme;
            proxy_pass http://unix:/run/cockpit-apps/shop/app.sock;
            EnvironmentFile=-/etc/cockpit/cockpit.env
            LoadCredential=webmail.toml:/etc/cockpit/webmail.toml
            ReadWritePaths=/var/lib/cockpit
            webroot_path = /var/lib/cockpit/acme,
            dir="/var/lib/cockpit/stacks/budi/app"
            ExecStart=/usr/local/bin/cockpit-agent serve
            log /var/log/cockpit-install.log
            """)
        n = rp.rewrite_text(t, "paths")
        self.assertNotIn("/etc/cockpit", n)
        self.assertNotIn("/var/lib/cockpit", n)
        self.assertIn("include /etc/nginx/neximus/sites/*.conf;", n)
        self.assertIn("include /etc/nginx/neximus/modules.conf;", n)
        self.assertIn("ssl_certificate /etc/neximus/ssl/panel/fullchain.pem;", n)
        self.assertIn("unix:/run/neximus-apps/shop/app.sock", n)
        self.assertIn("EnvironmentFile=-/etc/neximus/cockpit.env", n)
        self.assertIn("webmail.toml:/etc/neximus/webmail.toml", n)
        self.assertIn("ReadWritePaths=/var/lib/neximus\n", n)
        self.assertIn("webroot_path = /var/lib/neximus/acme,", n)
        self.assertIn('dir="/var/lib/neximus/stacks/budi/app"', n)
        self.assertIn("ExecStart=/usr/local/bin/neximus-agent serve", n)
        self.assertIn("/var/log/neximus-install.log", n)

    def test_never_blind(self):
        keep = textwrap.dedent("""\
            ssl_certificate /etc/letsencrypt/live/cockpit-blog/fullchain.pem;
            fastcgi_pass unix:/run/php/cockpit-blog.sock;
            access_log /var/log/nginx/cockpit/shop.access.log cockpit_access;
            if ($cockpit_waf_hit) { return 403; }
            /var/lib/neximus/cockpit.db
            /srv/var/lib/cockpit/x
            /home/u/etc/cockpit/x
            /var/lib/cockpitx
            /etc/cockpit.d/x
            /opt/cockpit/runtimes/node/22/bin
            X-Cockpit-Proxy cockpit.owner=budi cockpit-rollback/app:1
            cockpit: login failed ip=1.2.3.4 user=x
            """)
        for profile in rp.PROFILES:
            self.assertEqual(rp.rewrite_text(keep, profile), keep, profile)

    def test_units(self):
        t = textwrap.dedent("""\
            After=network-online.target cockpit-agent.service docker.service
            Before=cockpit.service
            Wants=cockpit-rspamd-redis.service
            RuntimeDirectory=cockpit-rspamd-redis
            journalmatch = _SYSTEMD_UNIT=cockpit-webmail.service
            # unit cockpit-app-shop-2.service and its timer cockpit-reboot.timer
            """)
        n = rp.rewrite_text(t, "units")
        self.assertIn("After=network-online.target neximus-agent.service docker.service", n)
        self.assertIn("Before=neximus-panel.service", n)
        self.assertIn("Wants=neximus-rspamd-redis.service", n)
        self.assertIn("RuntimeDirectory=neximus-rspamd-redis\n", n)
        self.assertIn("_SYSTEMD_UNIT=neximus-webmail.service", n)
        self.assertIn("neximus-app-shop-2.service", n)
        self.assertIn("neximus-reboot.timer", n)
        # paths profile leaves unit names alone
        self.assertIn("cockpit-agent.service", rp.rewrite_text(t, "paths"))

    def test_f2b(self):
        t = "[cockpit-panel]\nenabled = true\nfilter = cockpit-panel\n\n[cockpit-waf]\nfilter = cockpit-waf\nlogpath = /var/log/nginx/cockpit/waf.log\n[cockpit-webmail]\nfilter = cockpit-webmail\n"
        n = rp.rewrite_text(t, "f2b")
        self.assertEqual(n, t.replace("cockpit-", "neximus-"))
        self.assertEqual(rp.rewrite_text(t, "units"), t)


class RewriteFiles(unittest.TestCase):
    def test_file_mode_kept_and_binary_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "site.conf")
            wr(f, "include /etc/nginx/cockpit/snippets/a.conf;\n")
            os.chmod(f, 0o640)
            self.assertTrue(rp.rewrite_file(f, "paths", write=False))
            self.assertTrue(rp.rewrite_file(f, "paths"))
            self.assertEqual(rd(f), "include /etc/nginx/neximus/snippets/a.conf;\n")
            self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o640)
            self.assertFalse(rp.rewrite_file(f, "paths"), "second run is a no-op")
            b = os.path.join(d, "blob")
            with open(b, "wb") as fh:
                fh.write(b"\0/etc/cockpit/x")
            self.assertFalse(rp.rewrite_file(b, "paths"))
            self.assertEqual(sorted(os.listdir(d)), ["blob", "site.conf"], "no temp file left")


def make_db(path):
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE docker_stacks (id INTEGER PRIMARY KEY, name TEXT, dir TEXT NOT NULL, compose_file TEXT);
        CREATE TABLE backups (id INTEGER PRIMARY KEY, file_name TEXT, size INTEGER);
        CREATE TABLE certificates (id INTEGER PRIMARY KEY, name TEXT, cert_path TEXT);
        CREATE TABLE log_alerts (id INTEGER PRIMARY KEY, sources TEXT NOT NULL);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY, detail TEXT);
        CREATE TABLE metrics_host (t INTEGER, note TEXT);
        INSERT INTO settings VALUES ('fail2ban', '{"bantime":3600,"jails":[{"name":"sshd","enabled":true},{"name":"cockpit-panel","enabled":false},{"name":"cockpit-waf","enabled":true}]}');
        INSERT INTO settings VALUES ('backup_local', '{"dir":"/var/lib/cockpit/backups/extra","note":"cockpit-panel stays here"}');
        INSERT INTO settings VALUES ('theme', 'cockpit');
        INSERT INTO docker_stacks VALUES (1, 'app', '/var/lib/cockpit/stacks/budi/app', 'compose.yaml');
        INSERT INTO docker_stacks VALUES (2, 'adopted', '/www/dk_master/cockpit', 'compose.yaml');
        INSERT INTO backups VALUES (1, 'site-shop.tar.zst', 10);
        INSERT INTO certificates VALUES (1, 'shop', '/etc/cockpit/ssl/shop/fullchain.pem');
        INSERT INTO certificates VALUES (2, 'blog', '/etc/letsencrypt/live/cockpit-blog/fullchain.pem');
        INSERT INTO log_alerts VALUES (1, '["journal:cockpit","journal:cockpit-agent","journal:nginx","file:cockpit"]');
        INSERT INTO audit_log VALUES (1, 'moved /var/lib/cockpit/stacks/x');
        INSERT INTO metrics_host VALUES (1, '/var/lib/cockpit');
    """)
    con.commit()
    con.close()


class RewriteDb(unittest.TestCase):
    def test_db(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "cockpit.db")
            make_db(db)
            check = rp.rewrite_db(db, write=False)
            self.assertIn(("docker_stacks", "dir", 1), check)
            con = sqlite3.connect(db)
            self.assertEqual(con.execute("SELECT dir FROM docker_stacks WHERE id = 1").fetchone()[0], "/var/lib/cockpit/stacks/budi/app", "check changes nothing")
            con.close()
            changes = rp.rewrite_db(db)
            self.assertEqual(changes, check)
            con = sqlite3.connect(db)
            q = lambda sql: con.execute(sql).fetchone()[0]  # noqa: E731
            self.assertEqual(q("SELECT dir FROM docker_stacks WHERE id = 1"), "/var/lib/neximus/stacks/budi/app")
            self.assertEqual(q("SELECT dir FROM docker_stacks WHERE id = 2"), "/www/dk_master/cockpit")
            self.assertEqual(q("SELECT cert_path FROM certificates WHERE id = 1"), "/etc/neximus/ssl/shop/fullchain.pem")
            self.assertEqual(q("SELECT cert_path FROM certificates WHERE id = 2"), "/etc/letsencrypt/live/cockpit-blog/fullchain.pem")
            f2b = q("SELECT value FROM settings WHERE key = 'fail2ban'")
            self.assertIn('"neximus-panel"', f2b)
            self.assertIn('"neximus-waf"', f2b)
            self.assertNotIn("cockpit", f2b)
            other = q("SELECT value FROM settings WHERE key = 'backup_local'")
            self.assertIn('"/var/lib/neximus/backups/extra"', other)
            self.assertIn("cockpit-panel stays here", other, "jail names only in the fail2ban setting")
            self.assertEqual(q("SELECT value FROM settings WHERE key = 'theme'"), "cockpit")
            self.assertEqual(q("SELECT sources FROM log_alerts"), '["journal:neximus-panel","journal:neximus-agent","journal:nginx","file:cockpit"]')
            # history is left as written
            self.assertEqual(q("SELECT detail FROM audit_log"), "moved /var/lib/cockpit/stacks/x")
            self.assertEqual(q("SELECT note FROM metrics_host"), "/var/lib/cockpit")
            con.close()
            self.assertEqual(rp.rewrite_db(db), [], "second run is a no-op")

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "cockpit.db")
            make_db(db)
            out = subprocess.run([sys.executable, os.path.join(LIB, "rename_paths.py"), "db", db, "--check"], capture_output=True, text=True, check=True).stdout
            self.assertIn("docker_stacks.dir 1", out)
            copy = os.path.join(d, "copy.db")
            subprocess.run([sys.executable, os.path.join(LIB, "rename_paths.py"), "backup-db", db, copy], check=True)
            con = sqlite3.connect(copy)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM docker_stacks").fetchone()[0], 2)
            con.close()


SHELL_TEST = r'''
set -u
. "$LIB/common.sh"
. "$LIB/rename.sh"
# no real system calls in this test
systemctl() { return 0; }
usermod() { echo "usermod called" >&2; return 1; }
T=$1
RN_MODE=apply
RN_BACKUP=$T/backup; RN_JOURNAL=$RN_BACKUP/journal
mkdir -p "$RN_BACKUP"; : >"$RN_JOURNAL"
rn_mv "$T/etc/cockpit" "$T/etc/neximus" || exit 11
rn_link "$T/etc/cockpit" "$T/etc/neximus" || exit 12
rn_rewrite paths "$T/etc/nginx/site.conf"; [ $? = 0 ] || exit 13
rn_rewrite paths "$T/etc/nginx/plain.conf"; [ $? = 1 ] || exit 14
rn_remove "$T/bin/cockpit" || exit 15
rn_link "$T/bin/cockpit" "$T/bin/neximus" || exit 16
rn_install "$T/new-unit" "$T/units/neximus-panel.service" 644 || exit 17
rn_mv "$T/etc/cockpit-missing" "$T/etc/whatever" || exit 18
# refuses to overwrite
rn_mv "$T/etc/nginx/plain.conf" "$T/etc/nginx/site.conf" 2>/dev/null && exit 19
[ "$(cat "$T/etc/nginx/site.conf")" = "include /etc/nginx/neximus/x.conf;" ] || exit 20
[ -L "$T/etc/cockpit" ] && [ -f "$T/etc/neximus/secret.key" ] || exit 21
[ -f "$T/units/neximus-panel.service" ] && [ -L "$T/bin/cockpit" ] || exit 22
if [ "${2:-}" = rollback ]; then
    rn_rollback 2>/dev/null
fi
exit 0
'''


class ShellJournal(unittest.TestCase):
    def fixture(self, d):
        os.makedirs(os.path.join(d, "etc/cockpit"))
        os.makedirs(os.path.join(d, "etc/nginx"))
        os.makedirs(os.path.join(d, "bin"))
        os.makedirs(os.path.join(d, "units"))
        wr(os.path.join(d, "etc/cockpit/secret.key"), "k")
        wr(os.path.join(d, "etc/nginx/site.conf"), "include /etc/nginx/cockpit/x.conf;")
        wr(os.path.join(d, "etc/nginx/plain.conf"), "nothing to do")
        wr(os.path.join(d, "bin/cockpit"), "old binary")
        wr(os.path.join(d, "new-unit"), "[Unit]")

    def run_sh(self, d, *extra):
        env = dict(os.environ, LIB=LIB, COCKPIT_LOG=os.path.join(d, "log"))
        return subprocess.run(["bash", "-c", SHELL_TEST, "test", d, *extra], env=env, capture_output=True, text=True)

    def test_apply(self):
        with tempfile.TemporaryDirectory() as d:
            self.fixture(d)
            r = self.run_sh(d)
            self.assertEqual(r.returncode, 0, r.stderr)
            journal = rd(os.path.join(d, "backup/journal")).splitlines()
            kinds = [j.split("\t")[0] for j in journal]
            self.assertEqual(kinds, ["MV", "LN", "FILE", "RM", "LN", "NEW"])

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            self.fixture(d)
            r = self.run_sh(d, "rollback")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.isdir(os.path.join(d, "etc/cockpit")) and not os.path.islink(os.path.join(d, "etc/cockpit")))
            self.assertFalse(os.path.exists(os.path.join(d, "etc/neximus")))
            self.assertEqual(rd(os.path.join(d, "etc/nginx/site.conf")), "include /etc/nginx/cockpit/x.conf;")
            self.assertEqual(rd(os.path.join(d, "bin/cockpit")), "old binary")
            self.assertFalse(os.path.islink(os.path.join(d, "bin/cockpit")))
            self.assertFalse(os.path.exists(os.path.join(d, "units/neximus-panel.service")))


if __name__ == "__main__":
    unittest.main()
