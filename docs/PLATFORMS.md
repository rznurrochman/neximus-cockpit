# Platforms

Neximus Cockpit runs on three Linux families. Everything that differs between them (package names, systemd units,
paths, users, the firewall, PHP layout, update mechanism) comes from one table in
`backend/crates/proto/src/platform.rs`, so the API, the root agent and the installer always agree.

## Supported systems

| Distribution | Versions | Family | Notes |
|---|---|---|---|
| Ubuntu | 22.04, 24.04 | debian | the reference platform (production) |
| Debian | 12 | debian | |
| Rocky Linux | 8, 9, 10 | rhel | EL8: the installer switches to cgroup v2 (one reboot); EL10: ModSecurity is built from source |
| AlmaLinux | 8, 9, 10 | rhel | as Rocky |
| Red Hat Enterprise Linux | 8, 9, 10 | rhel | needs a registered subscription (CRB) |
| CentOS Stream | 9, 10 | rhel | security updates: check + notify only (no errata) |
| Arch Linux | rolling | arch | official repositories only; updates: check + notify only |

Anything else is refused: other versions (Debian 11/13, Ubuntu 20.04, CentOS 7, CentOS Stream 8), derivatives
(Linux Mint, Manjaro, CachyOS, CloudLinux, ...) and unrelated systems (Fedora, Oracle Linux, openSUSE, Alpine).
A derivative can be tried with `--force-os` (installer) / `neximus-agent platform --force-os`: it is then treated as
its closest family and reported as unsupported (`supported: false`) everywhere. x86_64 only (one release binary,
built against glibc 2.28).

### What differs per family

| | Debian / Ubuntu | RHEL family | Arch |
|---|---|---|---|
| packages | apt (nginx.org, sury/ondrej, mariadb.org, Docker) | dnf (EPEL + CRB, Remi, nginx.org, rpm.mariadb.org on EL8/9, Docker, rspamd.com) | pacman, official repos |
| PHP | `/etc/php/<v>`, `php<v>-fpm`, 7.4-8.5 | Remi SCL `/etc/opt/remi/php<XY>`, `php<XY>-php-fpm` | two slots: `php` (current) + `php-legacy` |
| firewall | ufw | firewalld (never `--reload`) | ufw |
| web user | www-data | nginx | http |
| SELinux | - | enforcing, managed labels/booleans | - |
| Pure-FTPd | native | native (EPEL, single config file) | panel-managed container (`neximus-pure-ftpd`) |
| auto security updates | unattended-upgrades | dnf-automatic (Stream: notify only) | notify only |
| OpenLiteSpeed / LSPHP | yes | yes | hidden (not in the official repos) |
| aaPanel in-place migration, Redis migration | yes | no | no |

### Per-family notes

**Apache (behind nginx, per site)** — the panel's global file and the site configs live in the family's layout
(`cockpit_proto::engines::apache_layout`):

| | Debian / Ubuntu | RHEL family | Arch |
|---|---|---|---|
| binary / test | `apache2`, `apache2ctl -t` | `/usr/sbin/httpd -t` | `/usr/bin/httpd -t` |
| user | www-data | apache | http |
| global file | `/etc/apache2/conf-available/cockpit.conf` (+ `conf-enabled` link) | `/etc/httpd/conf.d/neximus.conf` | `/etc/httpd/conf/conf.d/neximus.conf` (an `IncludeOptional conf/conf.d/*.conf` line is added to `httpd.conf`) |
| sites | `/etc/apache2/sites-available` + `sites-enabled` | `/etc/httpd/neximus/sites` | `/etc/httpd/neximus/sites` |
| ports | `ports.conf` replaced | `Listen` lines of `httpd.conf` and `conf.d/ssl.conf` commented out | `Listen` lines of `httpd.conf` and `extra/httpd-ssl.conf` commented out |
| modules | `a2enmod` / `a2dismod` | loaded by the global file (`IfModule` guarded) | same as RHEL |
| logs | `/var/log/apache2` | `/var/log/httpd` | `/var/log/httpd` |

Remi's / AppStream's `php.conf` in `conf.d` would hand every `.php` to a shared PHP-FPM pool: the panel's per-site
vhost block switches it off for its sites.

**OpenLiteSpeed / LSPHP (RHEL)** — LiteSpeed's RPM repository (`/etc/yum.repos.d/litespeed.repo`, signed; EL10 has its
own key) needs **EPEL + CRB + Remi** for the LSPHP dependencies. LSPHP of the RPMs: `/usr/local/lsws/lsphp<XY>/etc/php.ini`
and `etc/php.d/` (Debian: `etc/php/<x.y>/litespeed/php.ini` + `mods-available/`); PECL extensions are
`lsphp<XY>-pecl-<ext>`, MySQL is `lsphp<XY>-mysqlnd`, curl/sqlite3/xsl/bz2 are built in (`engines::lsphp_layout`,
`lsphp_ext_package`). Hidden on Arch (not in the official repositories).

**Pure-FTPd on Arch** — runs in a panel-managed Docker container: unit `neximus-pure-ftpd.service`, local image
`neximus/pure-ftpd` built from `packaging/pure-ftpd/Dockerfile`; the helper and the build context are installed to
`/usr/local/share/neximus/pure-ftpd` (`ftp-container.sh`). `neximus-pure-ftpd-rebuild.timer` rebuilds the image
weekly (fresh base + upgrades; the new image replaces the old one only when it builds). The container runs with
`--network host`, a read-only root, `no-new-privileges`, `--cap-drop ALL` plus exactly the capabilities Pure-FTPd keeps
at startup: `SETUID SETGID CHOWN NET_BIND_SERVICE SYS_CHROOT SYS_NICE DAC_READ_SEARCH AUDIT_WRITE`. Configuration and
certificate are mounted read-only, `/var/www/users` read-write. Passive ports 39000-40000 on every family.

**ModSecurity + OWASP CRS** — Debian uses the distribution's `modsecurity-crs`. RHEL and Arch use the panel's own CRS
copy under `/usr/local/share/neximus/crs/<version>`, with a `current` symlink switched atomically after a verified
download (old versions are pruned). RHEL builds the nginx connector against `libmodsecurity` from EPEL; Arch uses the
packaged `nginx-mod-modsecurity` (its install runs `pacman -Syu`: Arch does not support partial upgrades).
**EL10 builds libmodsecurity itself** (Rocky/Alma 10, CentOS Stream 10): EPEL 10 has no `libmodsecurity`
(ModSecurity v3), only Apache's mod_security 2, and EL10 has no `yajl` at all. The install downloads two pinned
releases and checks their sha256 (`agent/src/security.rs`: ModSecurity 3.0.17, yajl 2.1.0), compiles yajl into a
static archive in the build folder (with the CVE-2022-24795 overflow check the distributions add), then builds
libmodsecurity into `/usr/local/lib64` with PCRE2, libxml2, curl, Lua and libmaxminddb from the distribution (CRB).
The nginx module finds it through its rpath; `/usr/local/lib64` is `lib_t` for SELinux. The library is built once
(`/etc/neximus/modsec/libmodsecurity-built`); after an nginx upgrade the install only rebuilds the module. JSON request
bodies are inspected as on the other platforms. Removing it from System → Packages is refused (switch it off per
site); a newer ModSecurity comes with a panel release that changes the pinned version.

**Fail2ban** — RHEL: `fail2ban-firewalld`, banaction `firewallcmd-rich-rules` (one rich rule per ban); Arch: banaction
`nftables-multiport` / `nftables-allports` (needs `nft`); Debian unchanged.

**ClamAV** — RHEL (EPEL) installs `clamav` + `clamav-freshclam` and the panel enables `clamav-freshclam.service` itself
(RPMs start nothing); Arch: `clamav`, unit `clamav-freshclam`.

**PHP on Arch** — only the official `php` (current) and `php-legacy` packages: two slots whose real x.y the agent
probes; no other versions can be installed. A migrated site on another PHP version must be set to one of the two
(the importers do not map versions automatically; the cPanel inventory warns about end-of-life versions).

**Apps (Node.js / Python / Go) on old systemd** — RHEL 8 (systemd 239) has no `ProtectProc=` and no `SocketBind*=`: the
units leave them out and the panel's port watchdog stops a process that squats on another app's port. RHEL 9
(systemd 252 built without BPF LSM) accepts `SocketBindAllow/Deny` but does not enforce them: the watchdog covers it too.
The container monitor needs cgroup v2 (RHEL 8 is switched by the installer; until the reboot `GET /api/docker/monitor`
carries `metrics_unavailable`).

**Mail server on Arch** — Dovecot 2.4 (new configuration syntax): `scripts/lib/mail-install.sh` writes a second
template (`dovecot_config_version = 2.4.0`, SQL in `dovecot.conf`, no `dovecot-sql.conf.ext`); Valkey instead of Redis
for rspamd (also on EL10); ManageSieve = `pigeonhole` (RHEL `dovecot-pigeonhole`, Debian `dovecot-managesieved`).

**Webmail on systemd < 247 (RHEL 8)** — no `LoadCredential=`: the config moves to `/etc/neximus-webmail/webmail.toml`
(0640 root:neximus-webmail) with a drop-in, `/etc/neximus/webmail.toml` links to it.

## The abstraction (for contributors)

```rust
use cockpit_proto::platform::{self, Family, Feature};

let p = platform::host();                 // this server (set at startup; generic Debian in unit tests)
p.family;                                 // Family::Debian | Rhel | Arch
p.unit("cron");                           // Some("crond") on RHEL: logical service name → systemd unit
p.web_user();                             // "www-data" | "nginx" | "http"
p.component_packages(&Component::Nginx);  // also behind Component::packages()
p.supports(Feature::FirewallLimit);       // capability flags (also sent to the UI)
let b = platform::host_php().resolve("8.3").unwrap();   // one PHP build of this host
b.unit(); b.fpm_bin(); b.cli_bin(); b.ini(Sapi::Fpm); b.dropin(Sapi::Fpm); b.pool_file("shop");
```

Rules:

- **Never branch on the distribution yourself** (no `if os == "ubuntu"`, no hard-coded `/etc/php/...`, `www-data`,
  `apt-get`, `ufw`): ask `platform::host()`. A missing value belongs in `platform.rs`, with a unit test for every
  family.
- **Logical service names stay on the wire and in the UI**: `nginx`, `php8.3-fpm`, `mariadb`, `postgresql`,
  `pure-ftpd`, `redis-server`, `cron`, `ssh`, `firewall` (`ufw` is accepted as its old name), `certbot.timer`,
  `apache2`, `lshttpd`, `clamav-freshclam`, `docker`, `postfix`, `dovecot`, `rspamd`, `fail2ban`, `pdns`. Only the
  agent turns them into units (`sys::unit(logical)`, reverse `sys::logical(unit)`), right before it runs `systemctl` /
  `journalctl`, and answers with the logical name.
- Values marked UNVERIFIED in `platform.rs` are best knowledge without a test system: the agent must still ask the
  package manager / the file system before it relies on one (e.g. which PHP extension packages exist).
- Pure functions only in `platform.rs`. Probing (systemd version, SELinux mode, cgroup v2, installed PHP builds) is the
  agent's job (`agent/src/sys.rs`: `host_facts`, `php_slots`).
- Every per-family branch gets a unit test. Detection is tested with real `os-release` files in
  `backend/crates/proto/tests/fixtures/os-release/`; add one when you add a distribution.

### Where the platform comes from

- **Agent** (`neximus-agent`, root): `sys::init_platform()` at startup reads `/etc/os-release` and calls
  `platform::set_host`. `Op::Platform` answers a `PlatformInfo` with fresh `HostFacts` (and updates the process-wide
  PHP slots, needed on Arch).
- **API** (`neximus`): `state::init_platform()` does the same local detection at startup, then asks the agent
  (`AppState::refresh_platform`, retried until the agent answers; refreshed on `GET /api/system/info` and after 10
  minutes). `AppState::platform()` is the cached `PlatformInfo`.
- **UI**: `GET /api/system/platform` (any signed-in user) → `PlatformInfo` (`frontend/src/lib/types.ts`);
  `platformInfo()` / `platformSupports(feature)` in `frontend/src/lib/api.ts` cache it per page load.
- **Installer**: `eval "$(neximus-agent platform --format sh)"` (the binary of the release, run before anything is
  installed). Exit 3 + reason on stderr when the system is not supported; `--force-os` continues with the closest
  family (`COCKPIT_OS_SUPPORTED=0`). `--os-release FILE` and `--no-facts` are for dry runs and tests;
  `--format json` prints the `PlatformInfo`.

### `neximus-agent platform --format sh`

Every value is single-quoted (`'` as `'\''`, control characters as spaces), names are `COCKPIT_[A-Z0-9_]*`:

| variable | example (Rocky 9) |
|---|---|
| `COCKPIT_PLATFORM_SCHEMA` | `1` (bumped when a variable changes meaning) |
| `COCKPIT_FAMILY`, `COCKPIT_OS_ID`, `COCKPIT_OS_ID_LIKE`, `COCKPIT_OS_VERSION_ID`, `COCKPIT_OS_MAJOR`, `COCKPIT_OS_CODENAME`, `COCKPIT_OS_STREAM`, `COCKPIT_OS_PRETTY`, `COCKPIT_OS_SUPPORTED`, `COCKPIT_OS_UNSUPPORTED_REASON` | `rhel`, `rocky`, `rhel centos fedora`, `9.5`, `9`, ``, `0`, ..., `1`, `` |
| `COCKPIT_PKG`, `COCKPIT_PKG_CACHE_DIR` | `dnf`, `/var/cache/dnf` |
| `COCKPIT_FIREWALL`, `COCKPIT_AUTO_UPDATES`, `COCKPIT_DNF_EXCLUDES`, `COCKPIT_SELINUX_APPLICABLE` | `firewalld`, `dnf-automatic`, `docker-ce* ...`, `1` |
| `COCKPIT_WEB_USER`, `COCKPIT_WEB_GROUP`, `COCKPIT_ADMIN_GROUP`, `COCKPIT_LOG_GROUP`, `COCKPIT_NOLOGIN`, `COCKPIT_MAIL_GROUP`, `COCKPIT_RSPAMD_GROUP` | `nginx`, `nginx`, `wheel`, `adm`, `/usr/sbin/nologin`, `mail`, `_rspamd` |
| `COCKPIT_NGINX_MODULES_DIR`, `COCKPIT_NGINX_ADD_CONFD_INCLUDE` | `/usr/lib64/nginx/modules`, `0` (Arch: `1`) |
| `COCKPIT_MARIADB_SOCKET`, `COCKPIT_MYSQL_CNF`, `COCKPIT_MYSQL_CONF_DIR` | `/var/lib/mysql/mysql.sock`, `/etc/my.cnf`, `/etc/my.cnf.d` |
| `COCKPIT_PG_DATA_DIR`, `COCKPIT_PG_INIT`, `COCKPIT_PG_NEEDS_INCLUDE_DIR` | `/var/lib/pgsql/data`, `postgresql-setup` (Debian `package`, Arch `initdb`), `1` |
| `COCKPIT_CA_BUNDLE`, `COCKPIT_CA_DIR` | `/etc/pki/tls/certs/ca-bundle.crt`, `` |
| `COCKPIT_FTP_MODE`, `COCKPIT_FTP_UNIT`, `COCKPIT_FTP_CONF`, `COCKPIT_FTP_IMAGE`, `COCKPIT_FTP_CERT`, `COCKPIT_FTP_PASSIVE_PORTS` | `native`, `pure-ftpd`, `/etc/pure-ftpd/pure-ftpd.conf`, ``, `/etc/neximus/ssl/pure-ftpd.pem`, `39000:40000` |
| `COCKPIT_REBOOT_PROBE` | `needs-restarting` (Debian `file:/var/run/reboot-required`, Arch `kernel-modules`) |
| `COCKPIT_UNIT_<LOGICAL>` (one per logical service: `NGINX`, `CRON`, `FIREWALL`, `REDIS_SERVER`, `CERTBOT_TIMER`, ...) | `COCKPIT_UNIT_CRON='crond'` |
| `COCKPIT_PHP_LAYOUT`, `COCKPIT_PHP_KEYS` | `remi-scl`, `74 80 81 82 83 84 85` (Arch: `CURRENT LEGACY`) |
| `COCKPIT_PHP_{UNIT,PKGS,POOL_DIR,FPM_BIN,CLI_BIN}_<KEY>` | `COCKPIT_PHP_UNIT_83='php83-php-fpm'` |
| `COCKPIT_PKGS_BASE`, `COCKPIT_PKGS_{NGINX,MARIADB,POSTGRESQL,PURE_FTPD,CERTBOT,DOCKER,FIREWALL,FAIL2BAN,ZSTD,MODSECURITY,APACHE}` | the installer's lists (`Platform::installer_packages`; Debian = install.sh before the port; the agent's component installs use `component_install_packages`) |
| `COCKPIT_REPO_{EPEL,CRB_TOOL,CRB,REMI,NGINX_BASEURL,NGINX_GPGKEY,MARIADB_BASEURL,MARIADB_GPGKEY,MARIADB_MODULE_DISABLE,POSTGRESQL_MODULE,DOCKER,DOCKER_CONFLICTS,RSPAMD}` | RHEL only (empty elsewhere) |
| facts (absent with `--no-facts`): `COCKPIT_SYSTEMD`, `COCKPIT_SELINUX`, `COCKPIT_CGROUP_V2`, `COCKPIT_PHP_INSTALLED` | `252`, `enforcing`, `1`, `8.3` (Arch: `current=8.4 legacy=8.2`) |

Procedures (adding repositories, SELinux commands, initdb) stay in the installer's family scripts; names and paths
come from this output.

### Wire contracts

- `Op::Platform` → `PlatformInfo` (`{family, id, id_like, version_id, major, codename, stream, pretty, supported,
  unsupported_reason, pkg, firewall, auto_updates, php, ftp, web_user, selinux_applicable, features, units,
  php_versions, facts}`).
- `GET /api/system/platform` → the same JSON.
- `Op::ServiceStatus` / `Op::ServiceAction` take logical names; the status rows of a mapped name carry `unit`.
  `GET /api/system/services` rows carry `unit` too; the firewall row is `firewall` (label `Firewall (ufw)` /
  `Firewall (firewalld)`).
- `Op::FirewallDelete { number, id }`: `id` (optional, from the status listing) lets the firewalld backend refuse a
  stale number. Old clients that send only `number` keep working.
- `Component` keeps its wire names (`{"name":"ufw"}` is "the firewall": firewalld on RHEL).

## Adding a distribution

1. Add its `os-release` to `backend/crates/proto/tests/fixtures/os-release/` and a case to the detection tests.
2. Map it in `platform::detect` (family + accepted versions). Prefer an existing family; a new family means a new
   `Family` variant and a branch in every table (the compiler lists them).
3. Run the container matrix (`scripts/tests/platform/matrix.sh -j 3 --repo-scripts --tarball <release>`; `--dns IP`
   when the host's resolver refuses repositories) and, for SELinux/firewall behaviour, a VM. What a container cannot
   show: SELinux (no policy inside), real firewalld/ufw packet filtering, cgroup v1 (the containers share the host's
   cgroup v2), and `LoadCredential=` (systemd cannot mount the credentials ramfs there: the install scenario starts
   the webmail through a test-only runtime drop-in and says so).
