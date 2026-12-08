"""The installer's platform layer (scripts/lib/pkg.sh, scripts/lib/platform-{debian,rhel,arch}.sh, the platform
helpers of scripts/lib/common.sh and the shared nginx.conf fix of scripts/install.sh): the commands each family
would run, built with a stub `run` and stub system tools on PATH (no root, no network, no package manager).

The os-release files are the platform fixtures of backend/crates/proto/tests/fixtures/os-release; the nginx.conf and
pure-ftpd.conf fixtures under fixtures/installer are shaped like the distro files (Arch, EL AppStream, nginx.org,
EPEL) - the container matrix (scripts/tests/platform) runs the real ones."""
import os
import shlex
import stat
import subprocess
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
LIB = os.path.join(SCRIPTS, "lib")
REPO = os.path.dirname(SCRIPTS)
OSR = os.path.join(REPO, "backend", "crates", "proto", "tests", "fixtures", "os-release")
FIX = os.path.join(HERE, "fixtures", "installer")

# platform values as `neximus-agent platform --format sh` prints them (only what the tested functions read)
RHEL9 = {
    "COCKPIT_FAMILY": "rhel", "COCKPIT_OS_ID": "rocky", "COCKPIT_OS_MAJOR": "9", "COCKPIT_OS_STREAM": "0",
    "COCKPIT_OS_PRETTY": "Rocky Linux 9.5", "COCKPIT_PKG": "dnf", "COCKPIT_AUTO_UPDATES": "dnf-automatic",
    "COCKPIT_WEB_USER": "nginx", "COCKPIT_UNIT_REDIS_SERVER": "redis", "COCKPIT_UNIT_CRON": "crond",
    "COCKPIT_UNIT_CERTBOT_TIMER": "certbot-renew.timer",
    "COCKPIT_PKGS_BASE": "ca-certificates curl gnupg2 firewalld",
    "COCKPIT_PKGS_NGINX": "nginx", "COCKPIT_PKGS_MARIADB": "MariaDB-server MariaDB-client",
    "COCKPIT_PKGS_POSTGRESQL": "postgresql-server postgresql-contrib",
    "COCKPIT_PKGS_PURE_FTPD": "pure-ftpd pure-ftpd-selinux",
    "COCKPIT_PKGS_CERTBOT": "certbot python3-certbot-dns-cloudflare",
    "COCKPIT_PKGS_DOCKER": "docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin",
    "COCKPIT_PHP_KEYS": "74 80 81 82 83 84 85",
    "COCKPIT_PHP_UNIT_83": "php83-php-fpm", "COCKPIT_PHP_UNIT_82": "php82-php-fpm",
    "COCKPIT_PHP_PKGS_83": "php83-php-fpm php83-php-cli php83-php-pdo php83-php-soap",
    "COCKPIT_PHP_PKGS_82": "php82-php-fpm php82-php-cli",
    "COCKPIT_PHP_CLI_BIN_83": "/opt/remi/php83/root/usr/bin/php",
    "COCKPIT_REPO_EPEL": "epel-release", "COCKPIT_REPO_CRB_TOOL": "dnf", "COCKPIT_REPO_CRB": "crb",
    "COCKPIT_REPO_REMI": "https://rpms.remirepo.net/enterprise/remi-release-9.rpm",
    "COCKPIT_REPO_NGINX_BASEURL": "https://nginx.org/packages/rhel/$releasever/$basearch/",
    "COCKPIT_REPO_NGINX_GPGKEY": "https://nginx.org/keys/nginx_signing.key",
    "COCKPIT_REPO_MARIADB_BASEURL": "https://rpm.mariadb.org/10.11/rhel/$releasever/$basearch",
    "COCKPIT_REPO_MARIADB_GPGKEY": "https://rpm.mariadb.org/RPM-GPG-KEY-MariaDB",
    "COCKPIT_REPO_MARIADB_MODULE_DISABLE": "0", "COCKPIT_REPO_POSTGRESQL_MODULE": "postgresql:16",
    "COCKPIT_REPO_DOCKER": "https://download.docker.com/linux/rhel/docker-ce.repo",
    "COCKPIT_REPO_DOCKER_CONFLICTS": "",
}
ARCH = {
    "COCKPIT_FAMILY": "arch", "COCKPIT_OS_ID": "arch", "COCKPIT_PKG": "pacman", "COCKPIT_WEB_USER": "http",
    "COCKPIT_PKGS_BASE": "ca-certificates curl ufw cronie", "COCKPIT_PKGS_NGINX": "nginx",
    "COCKPIT_PKGS_MARIADB": "mariadb", "COCKPIT_PKGS_CERTBOT": "certbot certbot-dns-cloudflare",
    "COCKPIT_PKGS_POSTGRESQL": "postgresql", "COCKPIT_PKGS_DOCKER": "docker docker-buildx docker-compose",
    "COCKPIT_PHP_UNIT_CURRENT": "php-fpm", "COCKPIT_PHP_UNIT_LEGACY": "php-fpm-legacy",
    "COCKPIT_PHP_PKGS_CURRENT": "php php-fpm php-gd", "COCKPIT_PHP_PKGS_LEGACY": "php-legacy php-legacy-fpm",
    "COCKPIT_FTP_UNIT": "neximus-pure-ftpd", "COCKPIT_UNIT_CERTBOT_TIMER": "neximus-certbot.timer",
}

# shared by every snippet: the libraries, a `run` that only records, quiet logging
PRELUDE = textwrap.dedent(r"""
    set -euo pipefail
    COCKPIT_LOG=/dev/null
    . "$LIB/common.sh"
    . "$LIB/pkg.sh"
    run() { printf 'RUN'; printf ' %s' "$@"; printf '\n'; }
    run_quiet() { run "$@"; }
    info() { printf 'INFO %s\n' "$*"; }
    warn() { printf 'WARN %s\n' "$*"; }
    ok() { printf 'OK %s\n' "$*"; }
    # only the stub commands of the test exist (not the test machine's docker, ufw...)
    have() { [ -x "$STUBBIN/$1" ]; }
    DRY_RUN=0 ASSUME_YES=1 NO_START_WEB=0 PHP_VERSIONS=8.3 PHP_SET=0 MARIADB=10.11 WITH_PG=0 DEFER=0
    PASSIVE_PORTS="39000 40000" PANEL_PORT=7843 WITH_MAIL=0 MAIL_SKIPPED=0 RELEASE=/rel HERE=/rel/scripts
""")


class Bash:
    """Runs a snippet after PRELUDE with stub commands (name -> shell body) first on PATH."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bin = os.path.join(self.tmp.name, "bin")
        os.mkdir(self.bin)
        self.calls = os.path.join(self.tmp.name, "calls")

    def stub(self, name, body="exit 0"):
        p = os.path.join(self.bin, name)
        with open(p, "w") as f:
            f.write("#!/bin/bash\necho \"%s $*\" >>%s\n%s\n" % (name, shlex.quote(self.calls), body))
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)

    def recorded(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return f.read().splitlines()

    def sh(self, script, env=None, check=True, files=()):
        e = {"PATH": self.bin + ":/usr/bin:/bin", "STUBBIN": self.bin, "LIB": LIB, "HOME": self.tmp.name, "LC_ALL": "C"}
        e.update(env or {})
        src = PRELUDE
        for f in files:
            src += '. "$LIB/%s"\n' % f
        src += textwrap.dedent(script)
        r = subprocess.run(["bash", "-c", src], env=e, capture_output=True, text=True)
        if check and r.returncode != 0:
            self.fail("bash failed (%d):\n%s\n%s" % (r.returncode, r.stdout, r.stderr))
        return r

    def runs(self, out):
        return [l[4:] for l in out.splitlines() if l.startswith("RUN ")]


class PkgCommands(Bash, unittest.TestCase):
    def test_install_per_manager(self):
        out = self.sh("""
            for COCKPIT_PKG in apt dnf pacman; do pkg_install nginx php; pkg_refresh; done
            COCKPIT_PKG=apt pkg_download_only nginx
        """).stdout
        self.assertEqual(self.runs(out), [
            "apt_wait apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confmiss install nginx php",
            "apt_wait apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confmiss update",
            "dnf -y --setopt=timeout=30 --setopt=retries=3 install nginx php",
            "dnf -q makecache",
            # Arch: never -S alone (no partial upgrades); nothing to refresh separately
            "pkg_wait_lock pacman --noconfirm -Syu --needed nginx php",
            "apt_wait apt-get -y -o DPkg::Lock::Timeout=600 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confmiss install --download-only nginx",
        ])

    def test_install_nothing(self):
        self.assertEqual(self.runs(self.sh("COCKPIT_PKG=dnf; pkg_install").stdout), [])

    def test_unknown_manager_dies(self):
        r = self.sh("COCKPIT_PKG=zypper; pkg_install x", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unknown package manager", r.stderr)

    def test_pacman_waits_for_lock(self):
        lock = os.path.join(self.tmp.name, "db.lck")
        open(lock, "w").close()
        self.stub("sleep", 'rm -f %s' % shlex.quote(lock))  # the other pacman finishes during the first wait
        out = self.sh("COCKPIT_PKG=pacman PACMAN_LOCK=%s pkg_wait_lock echo done" % lock).stdout
        self.assertIn("waiting for another pacman", out)
        self.assertTrue(out.rstrip().endswith("done"))


class Holding(Bash, unittest.TestCase):
    def test_apt_policy_rc_d(self):
        pol = os.path.join(self.tmp.name, "policy-rc.d")
        out = self.sh("COCKPIT_PKG=apt POLICY=%s NO_START_WEB=1; hold_begin; cat $POLICY; hold_end; [ ! -e $POLICY ]" % pol).stdout
        self.assertIn("Holding postfix, dovecot, rspamd, docker and containerd as they are during apt", out)
        self.assertIn('case "$1" in nginx|mariadb|mysql|mysqld|pure-ftpd|pure-ftpd-mysql|pure-ftpd-ldap|postfix|postfix@*|'
                      'dovecot|rspamd|redis-server|docker|containerd) exit 101 ;; esac', out)

    def test_apt_foreign_policy_left_alone(self):
        pol = os.path.join(self.tmp.name, "policy-rc.d")
        with open(pol, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        out = self.sh("COCKPIT_PKG=apt POLICY=%s; hold_begin; hold_end; cat $POLICY" % pol).stdout
        self.assertIn("exists already: leaving it", out)
        self.assertIn("exit 0", out)

    def test_dnf_masks_running_units_at_runtime(self):
        # postfix and redis run, dovecot does not
        self.stub("systemctl", 'case "$*" in "is-active --quiet postfix.service"|"is-active --quiet redis.service") exit 0 ;; '
                               '"is-active "*) exit 3 ;; esac; exit 0')
        state = os.path.join(self.tmp.name, "held")
        out = self.sh("""
            COCKPIT_PKG=dnf COCKPIT_UNIT_REDIS_SERVER=redis HOLD_STATE=%s
            hold_begin
            cat "$HOLD_STATE"
            hold_end
            [ ! -e "$HOLD_STATE" ]
        """ % state).stdout
        self.assertIn("(running: postfix redis)", out)
        calls = [c for c in self.recorded() if "mask" in c]
        self.assertEqual(calls, ["systemctl mask --runtime --quiet postfix.service",
                                 "systemctl mask --runtime --quiet redis.service",
                                 "systemctl unmask --runtime --quiet postfix.service",
                                 "systemctl unmask --runtime --quiet redis.service"])

    def test_dnf_leftover_mask_is_undone_first(self):
        self.stub("systemctl", 'case "$1" in is-active) exit 3 ;; esac; exit 0')
        state = os.path.join(self.tmp.name, "held")
        with open(state, "w") as f:
            f.write("dovecot\n")
        self.sh("COCKPIT_PKG=dnf HOLD_STATE=%s; hold_begin" % state)
        self.assertIn("systemctl unmask --runtime --quiet dovecot.service", self.recorded())
        self.assertFalse(os.path.exists(state))

    def test_dnf_unmask_fallback_systemd_239(self):
        # systemd 239 refuses `unmask --runtime`: the /dev/null link in /run is removed instead
        self.stub("systemctl", 'case "$1" in unmask) exit 1 ;; esac; exit 0')
        run_dir = os.path.join(self.tmp.name, "run-systemd")
        os.mkdir(run_dir)
        os.symlink("/dev/null", os.path.join(run_dir, "docker.service"))
        state = os.path.join(self.tmp.name, "held")
        with open(state, "w") as f:
            f.write("docker\n")
        r = self.sh("COCKPIT_PKG=dnf HOLD_STATE=%s HOLD_RUNTIME_DIR=%s; hold_end; echo after" % (state, run_dir))
        self.assertIn("after", r.stdout)
        self.assertFalse(os.path.lexists(os.path.join(run_dir, "docker.service")))
        self.assertIn("systemctl daemon-reload", self.recorded())
        self.assertFalse(os.path.exists(state))

    def test_pacman_holds_nothing(self):
        self.stub("systemctl")
        out = self.sh("COCKPIT_PKG=pacman; hold_begin; hold_end").stdout
        self.assertEqual(out.strip(), "")
        self.assertEqual(self.recorded(), [])


class PlatformLoad(Bash, unittest.TestCase):
    def agent(self, body):
        self.stub("fake-agent", body)
        return os.path.join(self.bin, "fake-agent")

    def test_eval_only_quoted_cockpit_lines(self):
        flag = os.path.join(self.tmp.name, "pwned")
        out = self.sh("""
            platform_eval "COCKPIT_FAMILY='rhel'
            COCKPIT_Q='a'\\''b'
            COCKPIT_X='x'; touch %s
            OTHER='y'
            COCKPIT_URL='https://nginx.org/packages/rhel/\\$releasever/'"
            echo "$COCKPIT_FAMILY|$COCKPIT_Q|${COCKPIT_X:-unset}|${OTHER:-unset}|$COCKPIT_URL"
        """ % flag).stdout
        self.assertEqual(out.strip(), "rhel|a'b|unset|unset|https://nginx.org/packages/rhel/$releasever/")
        self.assertFalse(os.path.exists(flag))

    def test_agent_table(self):
        a = self.agent("echo \"COCKPIT_FAMILY='arch'\"; echo \"COCKPIT_WEB_USER='http'\"")
        out = self.sh('platform_load %s; echo "$COCKPIT_FAMILY $COCKPIT_WEB_USER $COCKPIT_PLATFORM_FALLBACK"' % a).stdout
        self.assertEqual(out.strip(), "arch http 0")
        self.assertIn("fake-agent platform --format sh", self.recorded()[0])

    def test_agent_options(self):
        a = self.agent("echo \"COCKPIT_FAMILY='debian'\"")
        self.sh("FORCE_OS=1 PLATFORM_OS_RELEASE=/x/os-release; platform_load %s" % a)
        self.assertEqual(self.recorded()[0], "fake-agent platform --format sh --os-release /x/os-release --force-os")

    def test_unsupported_refused(self):
        a = self.agent("echo 'neximus-agent: Fedora 41 is not a supported distribution' >&2; exit 3")
        r = self.sh("platform_load %s" % a, check=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("This system is not supported: Fedora 41 is not a supported distribution", r.stderr)

    def test_unsupported_dry_run_forces(self):
        a = self.agent('case "$*" in *--force-os*) echo "COCKPIT_FAMILY=\'arch\'"; echo "COCKPIT_OS_SUPPORTED=\'0\'";; '
                       '*) echo "neximus-agent: CachyOS is not supported" >&2; exit 3;; esac')
        r = self.sh('DRY_RUN=1; platform_load %s; echo "$COCKPIT_FAMILY $COCKPIT_OS_SUPPORTED"' % a)
        self.assertIn("arch 0", r.stdout)
        self.assertIn("dry run continues with --force-os", r.stdout)

    def test_broken_agent_falls_back_to_os_release(self):
        a = self.agent("echo 'GLIBC_2.34 not found' >&2; exit 1")
        out = self.sh('PLATFORM_OS_RELEASE=%s/ubuntu2204; platform_load %s; '
                      'echo "$COCKPIT_FAMILY $COCKPIT_OS_ID $COCKPIT_OS_VERSION_ID $COCKPIT_OS_CODENAME $COCKPIT_PKG '
                      '$COCKPIT_WEB_USER $COCKPIT_PLATFORM_FALLBACK"' % (OSR, a)).stdout
        self.assertEqual(out.strip(), "debian ubuntu 22.04 jammy apt www-data 1")

    def fallback(self, name, **kw):
        return self.sh('platform_fallback %s/%s; echo "$COCKPIT_FAMILY $COCKPIT_OS_MAJOR $COCKPIT_OS_STREAM '
                       '$COCKPIT_PKG $COCKPIT_WEB_USER $COCKPIT_FIREWALL"' % (OSR, name), **kw)

    def test_fallback_families(self):
        cases = {
            "debian12": "debian 12 0 apt www-data ufw", "ubuntu2404": "debian 24 0 apt www-data ufw",
            "rocky8": "rhel 8 0 dnf nginx firewalld", "alma10": "rhel 10 0 dnf nginx firewalld",
            "rhel9": "rhel 9 0 dnf nginx firewalld", "centos-stream10": "rhel 10 1 dnf nginx firewalld",
            "arch": "arch 0 0 pacman http ufw",
        }
        for name, want in cases.items():
            with self.subTest(name):
                self.assertEqual(self.fallback(name).stdout.strip(), want)

    def test_fallback_refuses(self):
        for name in ("ubuntu2004", "debian11", "centos7", "centos-stream8", "fedora41", "ol9", "manjaro", "alpine"):
            with self.subTest(name):
                r = self.fallback(name, check=False)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("is not supported", r.stderr)


class Debian(Bash, unittest.TestCase):
    def test_php_and_packages(self):
        self.stub("docker")
        out = self.sh("""
            COCKPIT_PKG=apt PHP_VERSIONS="8.3 8.5" WITH_PG=1
            configure_nginx() { echo CONFIGURE_NGINX; }
            debian_ftp_configure() { echo FTP; }
            debian_packages
        """, files=["platform-debian.sh"]).stdout
        runs = self.runs(out)
        self.assertTrue(runs[0].endswith(
            "install php8.3-fpm php8.3-cli php8.3-mysql php8.3-pgsql php8.3-sqlite3 php8.3-mbstring php8.3-xml "
            "php8.3-curl php8.3-zip php8.3-gd php8.3-intl php8.3-bcmath php8.3-soap php8.3-imagick php8.3-redis "
            "php8.3-opcache php8.5-fpm php8.5-cli php8.5-mysql php8.5-pgsql php8.5-sqlite3 php8.5-mbstring php8.5-xml "
            "php8.5-curl php8.5-zip php8.5-gd php8.5-intl php8.5-bcmath php8.5-soap php8.5-imagick php8.5-redis "
            "certbot python3-certbot-dns-cloudflare unattended-upgrades postgresql postgresql-client"), runs[0])
        self.assertTrue(runs[1].endswith("install nginx mariadb-server mariadb-client pure-ftpd"))
        self.assertIn("CONFIGURE_NGINX\nFTP", out)

    def test_defer_only_downloads(self):
        self.stub("docker")
        out = self.sh("COCKPIT_PKG=apt DEFER=1; debian_packages", files=["platform-debian.sh"]).stdout
        self.assertTrue(self.runs(out)[1].endswith("install --download-only nginx mariadb-server mariadb-client pure-ftpd"))

    def test_ftp_restarted_after_config_change(self):
        self.stub("pure-ftpd-wrapper")
        self.stub("systemctl", 'exit 3')  # not active: no stale check
        out = self.sh("FTP_CONF_CHANGED=1; debian_ftp_start; FTP_CONF_CHANGED=0; debian_ftp_start",
                      files=["platform-debian.sh"]).stdout
        self.assertEqual(self.runs(out), ["systemctl enable --now pure-ftpd", "systemctl restart pure-ftpd",
                                          "systemctl enable --now pure-ftpd"])


class Rhel(Bash, unittest.TestCase):
    def env(self, **kw):
        e = dict(RHEL9)
        e.update(kw)
        return e

    def test_repos_fresh_server(self):
        self.stub("rpm", "exit 1")           # nothing installed
        self.stub("dnf", "exit 0")           # repolist: CRB not enabled
        out = self.sh("""
            rhel_write_repo() { echo "WRITE $1 $2 $4"; }
            rhel_add_repos
        """, env=self.env(), files=["platform-rhel.sh"]).stdout
        self.assertEqual(self.runs(out), [
            "dnf -y --setopt=timeout=30 --setopt=retries=3 install ca-certificates curl gnupg2 firewalld",
            "dnf -y --setopt=timeout=30 --setopt=retries=3 install epel-release",
            "dnf config-manager --set-enabled crb",
            "dnf -y --setopt=timeout=30 --setopt=retries=3 install https://rpms.remirepo.net/enterprise/remi-release-9.rpm",
            "curl -fsSL --retry 3 -o /etc/yum.repos.d/docker-ce.repo https://download.docker.com/linux/rhel/docker-ce.repo",
            "dnf -q makecache",
        ])
        # (repo files exist on the test machine or not: only check the writes that happen)
        for line in out.splitlines():
            if line.startswith("WRITE /etc/yum.repos.d/MariaDB.repo"):
                self.assertIn("https://rpm.mariadb.org/10.11/rhel/$releasever/$basearch", line)

    def test_rhel_proper_uses_subscription_manager_and_epel_url(self):
        self.stub("rpm", "exit 1")
        self.stub("dnf", "exit 0")
        out = self.sh("""
            rhel_write_repo() { :; }
            rhel_add_repos
        """, env=self.env(COCKPIT_OS_ID="rhel", COCKPIT_REPO_CRB_TOOL="subscription-manager",
                          COCKPIT_REPO_CRB="codeready-builder-for-rhel-9-x86_64-rpms",
                          COCKPIT_REPO_EPEL="https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm"),
            files=["platform-rhel.sh"]).stdout
        runs = self.runs(out)
        self.assertIn("dnf -y --setopt=timeout=30 --setopt=retries=3 install "
                      "https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm", runs)
        self.assertIn("subscription-manager repos --enable codeready-builder-for-rhel-9-x86_64-rpms", runs)

    def test_epel_falls_back_to_fedora_url(self):
        self.stub("rpm", "exit 1")
        self.stub("dnf", "exit 0")
        out = self.sh("""
            rhel_write_repo() { :; }
            run() { printf 'RUN'; printf ' %s' "$@"; printf '\\n'; [ "${*: -1}" != epel-release ]; }
            rhel_add_repos
        """, env=self.env(COCKPIT_OS_MAJOR="10"), files=["platform-rhel.sh"]).stdout
        self.assertIn("dnf -y --setopt=timeout=30 --setopt=retries=3 install "
                      "https://dl.fedoraproject.org/pub/epel/epel-release-latest-10.noarch.rpm", self.runs(out))

    def test_nginx_org_unreachable_el8_uses_newer_stream(self):
        self.stub("rpm", "exit 1")
        self.stub("dnf", "exit 0")
        out = self.sh("""
            rhel_write_repo() { :; }
            rhel_probe_repo() { return 1; }
            rhel_add_repos
        """, env=self.env(COCKPIT_OS_MAJOR="8"), files=["platform-rhel.sh"]).stdout
        self.assertIn("nginx.org did not answer", out)
        self.assertIn("dnf -y module enable nginx:1.24", self.runs(out))

    def test_repo_text_and_mariadb_version(self):
        out = self.sh("""
            rhel_repo_text nginx-stable "nginx stable" "$COCKPIT_REPO_NGINX_BASEURL" "$COCKPIT_REPO_NGINX_GPGKEY"
            MARIADB=11.4 rhel_mariadb_baseurl
        """, env=self.env(), files=["platform-rhel.sh"]).stdout
        self.assertIn("[nginx-stable]\nname=nginx stable\nbaseurl=https://nginx.org/packages/rhel/$releasever/$basearch/\n"
                      "gpgcheck=1\ngpgkey=https://nginx.org/keys/nginx_signing.key\nenabled=1\nmodule_hotfixes=1\n", out)
        self.assertTrue(out.rstrip().endswith("https://rpm.mariadb.org/11.4/rhel/$releasever/$basearch"))

    def test_php_packages_units_and_check(self):
        out = self.sh("""
            PHP_VERSIONS="8.3 8.2"
            rhel_php_check 8.3; rhel_php_check 8.2
            rhel_php_packages | xargs
            rhel_php_unit 8.2
        """, env=self.env(), files=["platform-rhel.sh"]).stdout.splitlines()
        self.assertEqual(out[0], "php83-php-fpm php83-php-cli php83-php-pdo php83-php-soap php83-php-process "
                                 "php82-php-fpm php82-php-cli php82-php-pdo php82-php-soap php82-php-process")
        self.assertEqual(out[1], "php82-php-fpm")
        r = self.sh("rhel_php_check 7.3", env=self.env(), files=["platform-rhel.sh"], check=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("PHP 7.3 is not offered on Rocky Linux 9.5 (offered: 7.4 8.0 8.1 8.2 8.3 8.4 8.5)", r.stderr)

    def test_packages(self):
        self.stub("rpm", "exit 1")
        out = self.sh("""
            WITH_PG=1
            configure_nginx() { echo CONFIGURE_NGINX; }
            rhel_ftp_configure() { echo FTP; }
            RHEL_MARIADB_PKGS=(MariaDB-server MariaDB-client)
            rhel_packages
        """, env=self.env(), files=["platform-rhel.sh"]).stdout
        d = "dnf -y --setopt=timeout=30 --setopt=retries=3 install "
        self.assertEqual(self.runs(out), [
            d + "php83-php-fpm php83-php-cli php83-php-pdo php83-php-soap php83-php-process",
            d + "certbot python3-certbot-dns-cloudflare",
            d + "dnf-automatic",
            "dnf -y module enable postgresql:16",
            d + "postgresql-server postgresql-contrib",
            d + "docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin",
            d + "nginx MariaDB-server MariaDB-client",
            d + "pure-ftpd",
            d + "pure-ftpd-selinux",
        ])
        self.assertIn("CONFIGURE_NGINX\nFTP", out)

    def test_stream_has_no_dnf_automatic(self):
        self.stub("docker")
        out = self.sh("""
            configure_nginx() { :; }; rhel_ftp_configure() { :; }
            rhel_packages
        """, env=self.env(COCKPIT_AUTO_UPDATES="notify"), files=["platform-rhel.sh"]).stdout
        self.assertNotIn("dnf-automatic", out)

    def test_el8_docker_conflicts(self):
        self.stub("rpm", 'case "$*" in *podman*|*runc*) exit 0 ;; esac; exit 1')
        out = self.sh("rhel_docker", env=self.env(COCKPIT_REPO_DOCKER_CONFLICTS="podman buildah runc"),
                      files=["platform-rhel.sh"]).stdout
        self.assertEqual(self.runs(out)[0], "dnf -y remove --noautoremove podman runc")

    def test_certbot_venv_fallback(self):
        out = self.sh("""
            run() { printf 'RUN'; printf ' %s' "$@"; printf '\\n'; [ "${*: -1}" != python3-certbot-dns-cloudflare ]; }
            configure_nginx() { :; }; rhel_ftp_configure() { :; }; rhel_docker() { :; }
            rhel_packages
            echo "TIMER=$CERTBOT_TIMER"
        """, env=self.env(), files=["platform-rhel.sh"], check=False).stdout
        self.assertIn("RUN python3 -m venv /opt/neximus/certbot", out)
        self.assertIn("RUN ln -sfn /opt/neximus/certbot/bin/certbot /usr/local/bin/certbot", out)

    def test_firewall_args(self):
        self.stub("sshd", 'printf "port 22\\nport 2222\\n"')
        out = self.sh("""
            MAIL_PORTS_PUBLIC="25 465 587 993"
            rhel_fw_args mail
        """, env=self.env(), files=["platform-rhel.sh"]).stdout.split()
        self.assertEqual(out, ["--add-service=ssh", "--add-service=http", "--add-service=https", "--add-service=ftp",
                               "--add-port=39000-40000/tcp", "--add-port=7843/tcp", "--add-port=2222/tcp",
                               "--add-port=25/tcp", "--add-port=465/tcp", "--add-port=587/tcp", "--add-port=993/tcp"])

    def test_firewall_runtime_and_permanent_never_reload(self):
        self.stub("firewall-cmd", 'case "$1" in --get-zone-of-interface=*) echo public ;; esac')
        self.stub("systemctl", "exit 0")  # firewalld active
        self.stub("ip", 'echo "default via 203.0.113.1 dev eth0 proto static"')
        out = self.sh("rhel_firewall", env=self.env(), files=["platform-rhel.sh"]).stdout
        runs = self.runs(out)
        self.assertIn("firewall-cmd --zone=public --add-service=ssh", runs)
        self.assertIn("firewall-cmd --permanent --zone=public --add-port=7843/tcp", runs)
        self.assertFalse(any("--reload" in r for r in runs + self.recorded()))

    def test_firewall_off_rules_first_then_start(self):
        self.stub("firewall-cmd", "exit 252")
        self.stub("firewall-offline-cmd", 'case "$1" in --get-default-zone) echo public ;; esac')
        self.stub("systemctl", 'case "$1" in is-active) exit 3 ;; esac')
        out = self.sh("rhel_firewall", env=self.env(), files=["platform-rhel.sh"]).stdout
        runs = self.runs(out)
        first_start = runs.index("systemctl enable --now firewalld")
        self.assertIn("firewall-offline-cmd --zone=public --add-service=ssh", runs[:first_start])

    def test_pure_ftpd_single_file(self):
        conf = os.path.join(self.tmp.name, "pure-ftpd.conf")
        with open(os.path.join(FIX, "pure-ftpd-epel.conf")) as f, open(conf, "w") as g:
            g.write(f.read())
        self.sh("""
            conf_set_kv "$CONF" PAMAuthentication no
            conf_set_kv "$CONF" PureDB /etc/pure-ftpd/pureftpd.pdb
            conf_set_kv "$CONF" PassivePortRange "39000 40000"
            conf_set_kv "$CONF" ChrootEveryone yes
            conf_set_kv "$CONF" CertFile /etc/neximus/ssl/pure-ftpd.pem
        """, env=self.env(CONF=conf), files=["platform-rhel.sh"])
        with open(conf) as f:
            text = f.read()
        lines = [l for l in text.splitlines() if l and not l.startswith("#")]
        self.assertIn("PAMAuthentication no", lines)
        self.assertNotIn("PAMAuthentication             yes", lines)
        self.assertEqual([l for l in lines if l.split()[0] == "ChrootEveryone"], ["ChrootEveryone yes"])
        self.assertIn("PureDB /etc/pure-ftpd/pureftpd.pdb", lines)
        self.assertIn("PassivePortRange 39000 40000", lines)
        self.assertIn("CertFile /etc/neximus/ssl/pure-ftpd.pem", lines)
        self.assertIn("# PureDB                        /etc/pure-ftpd/pureftpd.pdb", text)  # comments kept
        self.assertIn("Daemonize                   yes", text)
        before = os.stat(conf).st_mtime_ns
        self.sh('conf_set_kv "$CONF" PAMAuthentication no', env=self.env(CONF=conf), files=["platform-rhel.sh"])
        self.assertEqual(os.stat(conf).st_mtime_ns, before)  # unchanged value: file not rewritten

    def test_cgroup_v1_el8_switch(self):
        self.stub("systemd-detect-virt", "exit 1")
        self.stub("grubby", "exit 0")
        out = self.sh('rhel_cgroup_check; echo "REBOOT=$REBOOT_NEEDED"',
                      env=self.env(COCKPIT_OS_MAJOR="8", COCKPIT_CGROUP_V2="0"), files=["platform-rhel.sh"]).stdout
        self.assertIn("RUN grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1", out)
        self.assertIn("REBOOT=cgroup v2 was switched on", out)

    def test_cgroup_v2_nothing(self):
        out = self.sh('rhel_cgroup_check; echo "REBOOT=${REBOOT_NEEDED:-}"',
                      env=self.env(COCKPIT_OS_MAJOR="8", COCKPIT_CGROUP_V2="1"), files=["platform-rhel.sh"]).stdout
        self.assertEqual(out.strip(), "REBOOT=")

    def test_cgroup_container_untouched(self):
        self.stub("systemd-detect-virt", "exit 0")
        out = self.sh("rhel_cgroup_check", env=self.env(COCKPIT_OS_MAJOR="8", COCKPIT_CGROUP_V2="0"),
                      files=["platform-rhel.sh"]).stdout
        self.assertNotIn("grubby", out)

    def test_post_packages(self):
        self.stub("docker")
        out = self.sh("""
            platform_tmpfiles() { echo TMPFILES; }
            certbot_timer_enable() { echo TIMER; }
            WITH_PG=1 COCKPIT_PG_DATA_DIR=/nonexistent/pgdata
            pg_include_dir() { echo "INCLUDE $1"; }
            rhel_post_packages
        """, env=self.env(), files=["platform-rhel.sh"]).stdout
        runs = self.runs(out)
        self.assertEqual(runs[0], "systemctl enable --now crond")
        self.assertEqual(runs[1], "systemctl enable --now docker")
        self.assertIn("env PGSETUP_INITDB_OPTIONS=--auth-local=peer --auth-host=scram-sha-256 postgresql-setup --initdb", runs)
        self.assertEqual(runs[-1], "systemctl enable --now postgresql")
        self.assertIn("INCLUDE /nonexistent/pgdata", out)


class Arch(Bash, unittest.TestCase):
    def env(self, **kw):
        e = dict(ARCH)
        e.update(kw)
        return e

    def pacman(self):
        self.stub("pacman", 'case "$2" in php) echo "Version         : 8.4.14-1" ;; php-legacy) echo "Version         : 8.3.27-1" ;; esac')

    def test_php_slots(self):
        self.pacman()
        out = self.sh("""
            arch_resolve_php; echo "default=$PHP_VERSIONS"
            PHP_SET=1 PHP_VERSIONS="8.3 current 8.4"; arch_resolve_php; echo "set=$PHP_VERSIONS"
            arch_php_packages | xargs
            arch_php_unit legacy
        """, env=self.env(), files=["platform-arch.sh"]).stdout.splitlines()
        self.assertEqual(out, ["default=current", "set=legacy current", "php-legacy php-legacy-fpm php php-fpm php-gd",
                               "php-fpm-legacy"])
        r = self.sh("PHP_SET=1 PHP_VERSIONS=7.4; arch_resolve_php", env=self.env(), files=["platform-arch.sh"], check=False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("PHP 7.4 is not in Arch's repositories: php is 8.4, php-legacy is 8.3", r.stderr)

    def test_packages(self):
        self.pacman()
        out = self.sh("""
            WITH_PG=1
            configure_nginx() { echo CONFIGURE_NGINX; }
            arch_packages
        """, env=self.env(), files=["platform-arch.sh"]).stdout
        self.assertEqual(self.runs(out), [
            "pkg_wait_lock pacman --noconfirm -Syu --needed php php-fpm php-gd certbot certbot-dns-cloudflare postgresql "
            "docker docker-buildx docker-compose",
            "pkg_wait_lock pacman --noconfirm -Syu --needed nginx mariadb",
            "install -d -m 755 /var/log/nginx",
        ])

    def test_post_packages_without_ftp_container_lib(self):
        self.stub("docker")
        out = self.sh("""
            platform_tmpfiles() { :; }; certbot_timer_enable() { :; }; arch_php_extensions() { :; }
            arch_post_packages
        """, env=self.env(), files=["platform-arch.sh"]).stdout
        runs = self.runs(out)
        self.assertEqual(runs[:3], ["systemctl enable --now cronie", "systemctl enable --now logrotate.timer",
                                    "systemctl enable --now docker"])
        if not os.path.isdir("/var/lib/mysql/mysql"):
            self.assertIn("mariadb-install-db --user=mysql --basedir=/usr --datadir=/var/lib/mysql --skip-test-db", runs)
        self.assertIn("ftp-container.sh, which this release does not have", out)

    def test_ftp_container_hook(self):
        out = self.sh("""
            ftp_container_build() { echo BUILD; }
            ftp_container_install() { echo INSTALL; }
            arch_ftp_configure
        """, env=self.env(), files=["platform-arch.sh"]).stdout
        self.assertIn("BUILD\nINSTALL", out)

    def test_php_extensions(self):
        ext = os.path.join(self.tmp.name, "modules")
        conf = os.path.join(self.tmp.name, "etc", "php")
        os.makedirs(ext)
        for e in ("gd", "mysqli", "intl", "opcache"):
            open(os.path.join(ext, e + ".so"), "w").close()
        self.stub("php", 'case "$1" in -r) printf %%s %s ;; -m) printf "[PHP Modules]\\nCore\\nintl\\n" ;; esac' % shlex.quote(ext))
        self.sh("""
            run() { "$@"; }
            PHP_VERSIONS=current
            arch_php_extensions
        """, env=self.env(COCKPIT_PHP_CLI_BIN_CURRENT=os.path.join(self.bin, "php"),
                          COCKPIT_PHP_POOL_DIR_CURRENT=os.path.join(conf, "php-fpm.d"),
                          PHP_VERSIONS="current"), files=["platform-arch.sh"])
        got = sorted(os.listdir(os.path.join(conf, "conf.d")))
        # intl is loaded already, opcache is no "extension=" module of the list
        self.assertEqual(got, ["cockpit-ext-gd.ini", "cockpit-ext-mysqli.ini"])
        with open(os.path.join(conf, "conf.d", "cockpit-ext-gd.ini")) as f:
            self.assertIn("extension=gd\n", f.read())

    def test_firewall_keeps_custom_ssh_port_and_enables_unit(self):
        self.stub("sshd", 'printf "port 2222\\n"')
        self.stub("ufw", 'case "$1" in status) echo "Status: active" ;; esac')
        out = self.sh("""
            firewall_ufw() { echo "UFW $*"; }
            arch_firewall
        """, env=self.env(), files=["platform-arch.sh"]).stdout
        self.assertIn("UFW 2222/tcp", out)
        self.assertIn("RUN systemctl enable ufw", out)


class Helpers(Bash, unittest.TestCase):
    def test_put_line_keeps_time(self):
        f = os.path.join(self.tmp.name, "TLS")
        self.sh('put_line "$F" 1', env={"F": f})
        t = os.stat(f).st_mtime_ns
        self.sh('put_line "$F" 1', env={"F": f})
        self.assertEqual(os.stat(f).st_mtime_ns, t)
        self.sh('put_line "$F" 2', env={"F": f})
        with open(f) as g:
            self.assertEqual(g.read(), "2\n")

    def test_ftp_conf_sum_changes(self):
        f = os.path.join(self.tmp.name, "a")
        with open(f, "w") as g:
            g.write("x")
        a = self.sh('ftp_conf_sum "$F" /nonexistent', env={"F": f}).stdout
        with open(f, "w") as g:
            g.write("y")
        b = self.sh('ftp_conf_sum "$F" /nonexistent', env={"F": f}).stdout
        self.assertNotEqual(a, b)

    def test_ftp_stale(self):
        f = os.path.join(self.tmp.name, "conf")
        open(f, "w").close()
        os.utime(f, (2000000000, 2000000000))
        self.stub("systemctl", 'case "$1" in is-active) exit 0 ;; show) echo "Thu 2020-01-02 03:04:05 UTC" ;; esac')
        self.assertEqual(self.sh('ftp_stale pure-ftpd "$F"', env={"F": f}, check=False).returncode, 0)
        os.utime(f, (1500000000, 1500000000))
        self.assertEqual(self.sh('ftp_stale pure-ftpd "$F"', env={"F": f}, check=False).returncode, 1)


def extract_function(path, name):
    """the text of a top-level shell function (and the variable line above it, if any) of install.sh"""
    lines = open(path).read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith(name + "() {"))
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1]) + "\n"


class Tmpfiles(Bash, unittest.TestCase):
    def test_rendered_with_web_user(self):
        out_dir = os.path.join(self.tmp.name, "etc")
        os.mkdir(out_dir)
        fn = extract_function(os.path.join(SCRIPTS, "install.sh"), "platform_tmpfiles")
        fn = fn.replace("/etc/tmpfiles.d/", out_dir + "/")
        out = self.sh(fn + 'RELEASE=%s COCKPIT_WEB_USER=nginx COCKPIT_WEB_GROUP=nginx; platform_tmpfiles\n' % REPO).stdout
        with open(os.path.join(out_dir, "neximus.conf")) as f:
            self.assertIn("\nd /run/php 0755 nginx nginx -\n", f.read())
        self.assertIn("RUN systemd-tmpfiles --create", out)


class NginxConf(Bash, unittest.TestCase):
    def normalize(self, fixture, user="http", dry=0):
        conf = os.path.join(self.tmp.name, "nginx.conf")
        with open(os.path.join(FIX, fixture)) as f, open(conf, "w") as g:
            g.write(f.read())
        fn = extract_function(os.path.join(SCRIPTS, "install.sh"), "nginx_conf_normalize")
        out = self.sh(fn + 'NGINX_CONF="$CONF" WEB_USER=%s DRY_RUN=%d; nginx_conf_normalize\n' % (user, dry),
                      env={"CONF": conf}).stdout
        with open(conf) as f:
            return conf, f.read(), out

    def test_arch(self):
        conf, text, out = self.normalize("nginx-arch.conf")
        self.assertTrue(text.startswith("user http;\nerror_log /var/log/nginx/error.log warn;\n"), text[:80])
        self.assertIn("http {\n    access_log /var/log/nginx/access.log;\n", text)
        self.assertIn("#user http;", text)
        self.assertNotIn("listen       80;", text)          # the inline default server is gone
        self.assertIn("#server {", text)                     # commented examples stay
        self.assertEqual(text.count("include /etc/nginx/conf.d/*.conf;"), 1)
        self.assertIn("    types_hash_max_size 4096;\n", text)
        http = text[text.index("http {"):]
        self.assertLess(http.index("include /etc/nginx/conf.d/*.conf;"), http.rindex("}"))
        self.assertTrue(os.path.exists(conf + ".neximus-orig"))
        self.assertIn("original: ", out)
        # idempotent
        fn = extract_function(os.path.join(SCRIPTS, "install.sh"), "nginx_conf_normalize")
        out2 = self.sh(fn + 'NGINX_CONF="$CONF" WEB_USER=http DRY_RUN=0; nginx_conf_normalize\n', env={"CONF": conf}).stdout
        self.assertEqual(out2.strip(), "")
        self.assertEqual(open(conf).read(), text)

    def test_el_appstream(self):
        conf, text, _ = self.normalize("nginx-el-appstream.conf", user="nginx")
        self.assertNotIn("server_name  _;", text)
        self.assertIn("include /usr/share/nginx/modules/*.conf;", text)
        self.assertEqual(text.count("include /etc/nginx/conf.d/*.conf;"), 1)
        self.assertEqual(text.count("user nginx;"), 1)
        self.assertEqual(text.count("types_hash_max_size"), 1)
        self.assertEqual(text.count("error_log"), 1)   # the package's own lines stay
        self.assertEqual(text.count("access_log"), 1)
        self.assertIn("#    server {", text)

    def test_nginx_org_untouched(self):
        conf, text, out = self.normalize("nginx-org.conf", user="nginx")
        with open(os.path.join(FIX, "nginx-org.conf")) as f:
            self.assertEqual(text, f.read())
        self.assertFalse(os.path.exists(conf + ".neximus-orig"))
        self.assertEqual(out.strip(), "")

    def test_dry_run_writes_nothing(self):
        conf, text, out = self.normalize("nginx-arch.conf", dry=1)
        with open(os.path.join(FIX, "nginx-arch.conf")) as f:
            self.assertEqual(text, f.read())
        self.assertIn("INFO nginx.conf", out)


class Scripts(unittest.TestCase):
    def test_syntax(self):
        for f in ("install.sh", "get.sh", "lib/common.sh", "lib/pkg.sh", "lib/platform-debian.sh",
                  "lib/platform-rhel.sh", "lib/platform-arch.sh"):
            with self.subTest(f):
                r = subprocess.run(["bash", "-n", os.path.join(SCRIPTS, f)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_help_shows_the_whole_header(self):
        for f in ("install.sh", "get.sh"):
            with self.subTest(f):
                r = subprocess.run(["bash", os.path.join(SCRIPTS, f), "--help"], capture_output=True, text=True,
                                   env={"PATH": "/usr/bin:/bin"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("set -euo pipefail", r.stdout)
                self.assertIn("--help" if f == "get.sh" else "--dry-run", r.stdout)

    def test_packaging_files(self):
        pk = os.path.join(REPO, "packaging")
        with open(os.path.join(pk, "tmpfiles", "neximus.conf")) as f:
            self.assertIn("d /run/php 0755 @WEB_USER@ @WEB_GROUP@ -", f.read())
        with open(os.path.join(pk, "systemd", "neximus-webmail.service.d", "legacy-systemd.conf")) as f:
            t = f.read()
        self.assertIn("[Service]\nEnvironment=COCKPIT_WEBMAIL_CONFIG=/etc/neximus-webmail/webmail.toml", t)
        with open(os.path.join(pk, "systemd", "neximus-certbot.timer")) as f:
            self.assertIn("WantedBy=timers.target", f.read())
        with open(os.path.join(pk, "systemd", "neximus-certbot.service")) as f:
            self.assertIn("ExecStart=/usr/bin/env certbot -q renew", f.read())


if __name__ == "__main__":
    unittest.main()
