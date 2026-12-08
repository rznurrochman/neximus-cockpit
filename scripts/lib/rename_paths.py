#!/usr/bin/env python3
"""Rewrite the names release 0.1 used ("cockpit") to the release 0.2 ones ("neximus") in files and in the panel's
SQLite database. Used by scripts/lib/rename.sh (the installer's upgrade step) and scripts/restore-server.sh (a full
backup taken before the upgrade). Standard library only.

Only exact, whole-path prefixes and whole unit/jail names are replaced, never a blind "cockpit" -> "neximus":
  /var/lib/cockpit/stacks/a   -> /var/lib/neximus/stacks/a
  /var/lib/cockpitx, /srv/var/lib/cockpit, /etc/letsencrypt/live/cockpit-blog, cockpit.db, $cockpit_waf_hit: unchanged

Profiles (what a file may contain):
  paths  absolute paths only (nginx, PHP-FPM, certbot, compose files, the database)
  units  paths + systemd unit names (unit files, drop-ins, cron.d, tmpfiles.d)
  f2b    units + the panel's fail2ban jail/filter names (jail.d, filter.d)

  rename_paths.py check PROFILE FILE...     print the files that would change (exit 0)
  rename_paths.py rewrite PROFILE FILE...   rewrite them in place (mode, owner kept), print the changed ones
  rename_paths.py text PROFILE              stdin -> stdout
  rename_paths.py db DBFILE [--check]       rewrite the panel database, print "table.column rows" per change
"""
import os
import re
import sqlite3
import sys
import tempfile

# (old, new, whole): whole = the old text is a complete path component (no letter, digit, ".", "_" or "-" may
# follow it), otherwise it is the start of a file name ("/var/log/cockpit-" + "install.log").
PATHS = [
    ("/etc/nginx/conf.d/cockpit.conf", "/etc/nginx/conf.d/neximus.conf", True),
    ("/etc/nginx/cockpit", "/etc/nginx/neximus", True),
    ("/etc/cockpit", "/etc/neximus", True),
    ("/var/lib/cockpit-webmail", "/var/lib/neximus-webmail", True),
    ("/var/lib/cockpit-rspamd-redis", "/var/lib/neximus-rspamd-redis", True),
    ("/var/lib/cockpit", "/var/lib/neximus", True),
    ("/run/cockpit-apps", "/run/neximus-apps", True),
    ("/run/cockpit-rspamd-redis", "/run/neximus-rspamd-redis", True),
    ("/run/cockpit", "/run/neximus", True),
    ("/usr/local/bin/cockpit-agent", "/usr/local/bin/neximus-agent", True),
    ("/usr/local/bin/cockpit-webmail", "/usr/local/bin/neximus-webmail", True),
    ("/usr/local/bin/cockpit", "/usr/local/bin/neximus", True),
    ("/usr/local/sbin/cockpit-modsec-check", "/usr/local/sbin/neximus-modsec-check", True),
    ("/usr/local/share/doc/cockpit", "/usr/local/share/doc/neximus", True),
    ("/etc/apt/apt.conf.d/52cockpit-unattended", "/etc/apt/apt.conf.d/52neximus-unattended", True),
    ("/etc/apt/apt.conf.d/99cockpit-modsec", "/etc/apt/apt.conf.d/99neximus-modsec", True),
    ("/etc/apt/preferences.d/cockpit-redis", "/etc/apt/preferences.d/neximus-redis", True),
    ("/etc/fail2ban/jail.d/cockpit.local", "/etc/fail2ban/jail.d/neximus.local", True),
    ("/etc/systemd/system/cockpit.service", "/etc/systemd/system/neximus-panel.service", True),
    ("/var/log/cockpit-", "/var/log/neximus-", False),
    ("/etc/cron.d/cockpit-", "/etc/cron.d/neximus-", False),
    ("/etc/tmpfiles.d/cockpit-app-", "/etc/tmpfiles.d/neximus-app-", False),
    ("/etc/systemd/system/cockpit-", "/etc/systemd/system/neximus-", False),
    ("/etc/fail2ban/jail.d/cockpit-", "/etc/fail2ban/jail.d/neximus-", False),
    ("/etc/fail2ban/filter.d/cockpit-", "/etc/fail2ban/filter.d/neximus-", False),
]

# a path starts after something that cannot be part of a path ("-" may: EnvironmentFile=-/etc/...)
_BEFORE = r"(?<![A-Za-z0-9_.~/])"
_AFTER_WHOLE = r"(?![A-Za-z0-9_.-])"


def _compile_paths():
    out = []
    for old, new, whole in PATHS:
        out.append((re.compile(_BEFORE + re.escape(old) + (_AFTER_WHOLE if whole else "")), new))
    return out


_PATH_RES = _compile_paths()

# names, never inside a longer name, a path or a host name
_NAME_BEFORE = r"(?<![A-Za-z0-9_.@/-])"
_NAME_AFTER = r"(?![A-Za-z0-9_-])"
_UNIT_RES = [
    (re.compile(_NAME_BEFORE + r"cockpit\.service" + _NAME_AFTER), "neximus-panel.service"),
    (re.compile(_NAME_BEFORE + r"cockpit-(agent|webmail|rspamd-redis|reboot|cutover|ufw-revert|fw-revert|db-restart-[a-z]+|app-[a-z0-9][a-z0-9-]*)\.(service|timer)" + _NAME_AFTER),
     r"neximus-\1.\2"),
    # RuntimeDirectory= of rspamd's Redis (and its unit name in comments)
    (re.compile(_NAME_BEFORE + r"cockpit-rspamd-redis" + _NAME_AFTER), "neximus-rspamd-redis"),
]
_F2B_RES = [
    (re.compile(r"(?<![A-Za-z0-9_.@/-])cockpit-(panel|waf|webmail|mail)" + _NAME_AFTER), r"neximus-\1"),
]

PROFILES = ("paths", "units", "f2b")


def rewrite_text(text, profile="paths"):
    if profile not in PROFILES:
        raise ValueError("unknown profile %r" % profile)
    if "cockpit" not in text:
        return text
    for rx, new in _PATH_RES:
        text = rx.sub(new, text)
    if profile in ("units", "f2b"):
        for rx, new in _UNIT_RES:
            text = rx.sub(new, text)
    if profile == "f2b":
        for rx, new in _F2B_RES:
            text = rx.sub(new, text)
    return text


def rewrite_file(path, profile, write=True):
    """True when the file changes. Binary files (a NUL byte) and files over 4 MB are left alone."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if not os.path.isfile(path) or os.path.islink(path) or st.st_size > 4 * 1024 * 1024:
        return False
    with open(path, "rb") as f:
        raw = f.read()
    if b"\0" in raw or b"cockpit" not in raw:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
        enc = "latin-1"
    else:
        enc = "utf-8"
    new = rewrite_text(text, profile)
    if new == text:
        return False
    if write:
        d = os.path.dirname(path) or "."
        fd, tmp = tempfile.mkstemp(prefix=".neximus-rename.", dir=d)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(new.encode(enc))
            os.chmod(tmp, st.st_mode & 0o7777)
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except PermissionError:
                pass
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
    return True


# ------------------------------------------------------------------------------------------------ database

# history: kept as it was written
DB_SKIP_TABLES = {"audit_log", "notification_log", "maintenance_log", "waf_daily", "sqlite_sequence", "_sqlx_migrations"}
DB_SKIP_PREFIXES = ("metrics_", "traffic_", "monitor_checks", "sqlite_")
# saved settings that name the panel's own jails / journal sources (the code also reads the old names)
JAIL_RE = re.compile(r'"cockpit-(panel|waf)"')
SOURCE_RE = re.compile(r'"journal:cockpit(-agent|-webmail)?"')


def _source_new(m):
    return {None: '"journal:neximus-panel"', "-agent": '"journal:neximus-agent"', "-webmail": '"journal:neximus-webmail"'}[m.group(1)]


def rewrite_db_value(table, column, value, key=None):
    new = rewrite_text(value, "paths")
    if table == "settings" and column == "value" and key == "fail2ban":
        new = JAIL_RE.sub(r'"neximus-\1"', new)
    if table == "log_alerts" and column == "sources":
        new = SOURCE_RE.sub(_source_new, new)
    return new


def rewrite_db(path, write=True):
    """[(table, column, rows changed)]. The panel must be stopped."""
    con = sqlite3.connect(path, timeout=30)
    changes = []
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        for t in tables:
            if t in DB_SKIP_TABLES or t.startswith(DB_SKIP_PREFIXES):
                continue
            q = '"' + t.replace('"', '""') + '"'
            cols = [r[1] for r in con.execute("PRAGMA table_info(%s)" % q)]
            try:
                con.execute("SELECT rowid FROM %s LIMIT 1" % q)
            except sqlite3.OperationalError:
                print("skipped %s (no rowid)" % t, file=sys.stderr)
                continue
            has_key = t == "settings" and "key" in cols
            for c in cols:
                cq = '"' + c.replace('"', '""') + '"'
                sel = "SELECT rowid, %s%s FROM %s WHERE typeof(%s) = 'text' AND %s LIKE '%%cockpit%%'" % (
                    cq, ", key" if has_key else "", q, cq, cq)
                n = 0
                for row in con.execute(sel).fetchall():
                    rowid, val = row[0], row[1]
                    new = rewrite_db_value(t, c, val, row[2] if has_key else None)
                    if new != val:
                        n += 1
                        if write:
                            con.execute("UPDATE %s SET %s = ? WHERE rowid = ?" % (q, cq), (new, rowid))
                if n:
                    changes.append((t, c, n))
        if write:
            con.commit()
    finally:
        con.close()
    return changes


def backup_db(src, dst):
    """Consistent copy of a live SQLite database (online backup API)."""
    s = sqlite3.connect(src, timeout=30)
    d = sqlite3.connect(dst)
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd in ("check", "rewrite") and len(argv) >= 3:
        profile = argv[2]
        if profile not in PROFILES:
            print("unknown profile " + profile, file=sys.stderr)
            return 2
        for f in argv[3:]:
            if rewrite_file(f, profile, write=cmd == "rewrite"):
                print(f)
        return 0
    if cmd == "text" and len(argv) == 3:
        sys.stdout.write(rewrite_text(sys.stdin.read(), argv[2]))
        return 0
    if cmd == "db" and len(argv) >= 3:
        for t, c, n in rewrite_db(argv[2], write="--check" not in argv[3:]):
            print("%s.%s %d" % (t, c, n))
        return 0
    if cmd == "backup-db" and len(argv) == 4:
        backup_db(argv[2], argv[3])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
