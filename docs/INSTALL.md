# Install Neximus Cockpit

Supported (x86_64, a fresh server or one being migrated):

| Distribution | Versions | Notes |
|---|---|---|
| Ubuntu | 22.04, 24.04 | the reference platform; in-place migration from aaPanel (`scripts/migrate-aapanel.sh`) |
| Debian | 12 | same as Ubuntu |
| Rocky Linux, AlmaLinux | 8, 9, 10 | EL8: switch to cgroup v2 (one reboot), see below |
| Red Hat Enterprise Linux | 8, 9, 10 | the system must be registered (`subscription-manager register`): EPEL needs CodeReady Builder |
| CentOS Stream | 9, 10 | security updates are checked and reported, not installed automatically |
| Arch Linux | rolling | official repositories only; FTP runs in a container; updates are reported, never automatic |

Anything else is refused (`--force-os` tries a derivative as its closest family, untested). What differs per family
(packages, PHP layout, firewall, users): [PLATFORMS.md](PLATFORMS.md).

## Quick install from GitHub Releases

```bash
curl -fsSL https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh | sudo bash -s -- --admin-user andi
```

`get.sh` checks the OS (the list above), downloads the latest release (or `--version vX.Y.Z`) and `SHA256SUMS`, verifies the checksum,
unpacks it to `/opt/neximus-cockpit/releases/<tag>` (symlink `current`, the three newest kept) and runs
`scripts/install.sh` with the remaining options. Run it again to update. `--download-only` stops before the installer.

## Build a release (on your machine)

```bash
scripts/build-release.sh            # frontend + binaries in a Rocky Linux 8 container → dist/neximus-<v>-x86_64.tar.gz
```

The binaries are built in a container on purpose: one release runs on every supported system, so it is linked against
the oldest glibc among them (2.28, EL8); a binary built on a newer desktop distro would not start there.

## Install (on the server, as root)

```bash
tar xzf neximus-<v>-x86_64.tar.gz && cd neximus-<v>-x86_64
./scripts/install.sh --admin-user andi            # add --dry-run first to see every step
```

What it does (idempotent, run it again to repair). The package names, units, users and paths come from the release's
own platform table (`bin/neximus-agent platform --format sh`, [PLATFORMS.md](PLATFORMS.md)); the per-family steps are
in `scripts/lib/platform-{debian,rhel,arch}.sh`, the package manager helpers in `scripts/lib/pkg.sh`.

- **Repositories:**
  - Debian/Ubuntu: nginx.org (stable), ondrej/sury PHP, MariaDB 10.11 LTS (`--mariadb distro` uses the distro's
    version instead), and Docker when missing.
  - RHEL family: EPEL + CodeReady Builder (PowerTools on EL8), Remi (PHP), nginx.org, MariaDB 10.11 LTS from
    rpm.mariadb.org on EL8/9 (EL10 and `--mariadb distro`: the distro's MariaDB), Docker CE when missing. A
    repository that has no packages for this EL version yet is removed again and the distro's package is used
    (with a warning).
  - Arch: the official repositories only.
- **Packages:**
  - nginx, PHP-FPM with common extensions: `php8.3-fpm` on Debian/Ubuntu, Remi's `php83-php-fpm` on the RHEL family
    (several versions side by side, `/usr/local/bin/php` points at the first one), `php` (and `php-legacy`) on Arch
    (`--php "8.3 8.2"` for more versions; Arch: `--php "current legacy"` or the x.y of either package);
  - MariaDB;
  - certbot with the Cloudflare DNS plugin (EPEL; when EPEL has none for this version: a pip install in
    `/opt/neximus/certbot`), with its renewal timer (`certbot.timer`, `certbot-renew.timer`, or the panel's
    `neximus-certbot.timer` on Arch);
  - Pure-FTPd, configured with virtual users (PureDB), chroot, TLS and passive ports 39000–40000 (restarted when its
    configuration changed); on Arch it runs in a panel-managed container (`neximus-pure-ftpd`);
  - the firewall (ufw; firewalld on the RHEL family), zstd, rsync, cron (enabled);
  - the automatic security update tool the panel drives: unattended-upgrades (Debian/Ubuntu), dnf-automatic
    (Rocky/Alma/RHEL);
  - PostgreSQL with `--with-postgresql` (RHEL/Arch: a new cluster with `include_dir = 'conf.d'`, local peer and TCP
    scram-sha-256 logins);
  - a mail server (postfix, dovecot, rspamd) with `--with-mail`, see below (Debian/Ubuntu in this release).
- **Services are held while packages are installed**: postfix, dovecot, rspamd, Redis, Docker and containerd are never
  started, stopped or restarted by a package install (Debian/Ubuntu: `/usr/sbin/policy-rc.d`; RHEL family: a runtime
  `systemctl mask` of the running ones for the duration of the dnf transactions; Arch: pacman never restarts
  services). With `--no-start-web` nginx, MariaDB and Pure-FTPd are not started either.
- **The `neximus` system user** runs the web API and is in the `docker` group.
- **Folders:**
  - `/var/lib/neximus` (database, backups, stacks);
  - `/etc/neximus`:
    - `secret.key`;
    - `cockpit.env`;
    - `db.env`, which holds the panel's MariaDB/PostgreSQL admin passwords (0600);
    - `ssl/`;
  - `/var/www/users` (tenant homes);
  - RHEL/Arch: `/run/php` for the sites' PHP-FPM sockets (`/etc/tmpfiles.d/neximus.conf`).
- **Binaries and services:**
  - `/usr/local/bin/neximus` (API + SPA, `neximus-panel.service`, unprivileged and sandboxed);
  - `/usr/local/bin/neximus-agent` (root daemon on `/run/neximus/agent.sock`, `neximus-agent.service`);
  - `/usr/local/bin/neximus-webmail` (`neximus-webmail.service`). systemd older than 247 (RHEL 8) has no
    `LoadCredential=`: the webmail config then lives in `/etc/neximus-webmail/webmail.toml` (0640
    root:neximus-webmail; `/etc/neximus/webmail.toml` links to it) and a drop-in
    (`neximus-webmail.service.d/legacy-systemd.conf`) points the service at it.
- **SELinux** (RHEL family, enforcing or permissive): ports (including `--panel-port`), booleans and file labels for
  nginx, PHP-FPM and Pure-FTPd are set by `scripts/lib/selinux.sh` before the services start, and again after a mail
  install (its folders exist only then).
- **Panel setup:**
  - writes the nginx base files (`neximus-agent bootstrap`); on Arch (and with the distro nginx of EL) `nginx.conf`
    first gets `user`, `include /etc/nginx/conf.d/*.conf;`, log files under `/var/log/nginx` (Arch logs to stderr
    otherwise; `logrotate.timer` is enabled) and loses its inline default server (original kept as
    `nginx.conf.neximus-orig`);
  - creates the panel's database login `cockpit_admin`;
  - creates the first administrator, asking for a password (with `--yes` one is generated and shown once).
- **Firewall:** 22 (and a custom SSH port on RHEL/Arch), 80, 443, 21, 39000–40000 (TCP) and the panel port (default
  7843, `--panel-port`):
  - ufw on Debian/Ubuntu and Arch (Arch: `ufw.service` is enabled too, or the rules are gone after a reboot);
  - firewalld on the RHEL family, in the zone of the default-route interface: services ssh, http, https, ftp and the
    ports, written to the runtime and the permanent configuration (never `firewall-cmd --reload`, which would drop
    Fail2ban's bans). When firewalld is off, the rules are written first and the installer asks before starting it.
  - After a migration from aaPanel, `migrate-aapanel.sh firewall` also closes the ports aaPanel left open.

### RHEL 8: cgroup v2

EL8 boots with cgroup v1, where app memory limits and Docker container metrics do not work. The installer asks to
switch the kernel to cgroup v2 (`grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1`; with `--yes`
it does it); the installation continues and the summary ends with **REBOOT NEEDED**: reboot the server once when
convenient. Declined: everything else works, app memory limits and container metrics stay off.

### Only on Debian/Ubuntu

`--defer-conflicting`, `--only-conflicting` and `--finish` (the in-place aaPanel migration) and, in this release,
`--with-mail` / `--only-mail` are refused on the other families.

### Mail server

The panel's Mail menu needs a postfix/dovecot/rspamd server in aaPanel's layout. A server migrated from aaPanel keeps
its own; anywhere else, let the installer set one up (details, DNS records and security notes: `docs/MAIL-SERVER.md`):

| Option | |
|---|---|
| `--with-mail` | also install and configure the mail server (an existing mail server is detected and left alone) |
| `--only-mail` | install or repair just the mail server on a Cockpit server, open its ports in the firewall, and exit |
| `--mail-hostname NAME` | the mail host name, e.g. `mail.example.com` (default `hostname -f`; needs an A record and a matching PTR) |

With the mail server, the firewall also allows 25, 465, 587, 143, 993, 110 and 995 (TCP).

Open `https://<server-ip>:7843/`. The certificate is self-signed until you attach a domain: add a Proxy Host for
`panel.example.com` → `127.0.0.1:7800` with Let's Encrypt.

## Upgrading from 0.1 (the "cockpit" names)

Release 0.1 named everything on the server `cockpit`: `cockpit.service`, `cockpit-agent.service`,
`cockpit-webmail.service`, `/etc/cockpit`, `/var/lib/cockpit`, the user `cockpit`... On RHEL, Rocky and Alma those
names belong to the distribution's own web console, so since 0.2 the OS-level names are `neximus-*` on every
platform (the product is still called Neximus Cockpit). `install.sh` (and so `get.sh`, which runs it) finds a 0.1
layout and moves it in place before anything else. To see the plan, or to run only this step:

```bash
sudo ./scripts/install.sh --rename-only --dry-run    # the list below, for this server; nothing changes
sudo ./scripts/install.sh --rename-only              # asks once (--yes: no question), then renames
```

What the step changes (`scripts/lib/rename.sh`), in this order:

1. **Checks first, changes nothing when** both the old and the new folder hold data (`/etc/cockpit` and
   `/etc/neximus`, ...), both users `cockpit` and `neximus` exist, or the distro's `cockpit-ws` package is installed
   (it shares `/etc/cockpit`): rename by hand in that case.
2. **Backup** in `/var/backups/neximus-rename-<time>/`: `etc-cockpit.tar.gz`, `etc-nginx-cockpit.tar.gz`, a copy of
   the panel database, the old unit files, a copy of every file it changes and the journal used for a rollback.
3. **Stops** `cockpit-webmail`, `cockpit` and `cockpit-agent` (about a minute). nginx, PHP-FPM, MariaDB/PostgreSQL,
   the mail server and Docker keep running: websites stay online.
4. **Users:** `cockpit` → `neximus` and `cockpit-webmail` → `neximus-webmail` with `usermod -l` / `groupmod -n`
   (same uid/gid, so file ownership and the `docker` group membership stay); home `/var/lib/neximus`.
5. **Folders:** `/etc/cockpit` → `/etc/neximus`, `/var/lib/cockpit` → `/var/lib/neximus`, `/etc/nginx/cockpit` →
   `/etc/nginx/neximus`, `/etc/nginx/conf.d/cockpit.conf` → `neximus.conf`, `/var/lib/cockpit-webmail` →
   `/var/lib/neximus-webmail`, `/run/cockpit-apps` → `/run/neximus-apps`, `/var/log/cockpit-*.log` →
   `/var/log/neximus-*.log`, `/root/cockpit-admin-password.txt` → `/root/neximus-admin-password.txt`.
6. **Files named after the panel:** `/etc/cron.d/cockpit-<user>` → `neximus-<user>`, `/etc/tmpfiles.d/cockpit-app-*`,
   `/etc/apt/apt.conf.d/52cockpit-unattended` and `99cockpit-modsec`, `/etc/apt/preferences.d/cockpit-redis`,
   `/usr/local/sbin/cockpit-modsec-check`, fail2ban `jail.d/cockpit*.local` and `filter.d/cockpit-*.conf` (the jails
   become `neximus-panel`, `neximus-waf`, `neximus-webmail`; bans fail2ban held under the old jail names are not
   carried over).
7. **Paths inside files** (only exact old paths, e.g. `/var/lib/cockpit/acme` → `/var/lib/neximus/acme`; never a
   blind text replacement): everything under `/etc/nginx/neximus`, `conf.d/neximus.conf`, the ModSecurity include in
   `nginx.conf`, the sites' PHP-FPM pools / Apache / OpenLiteSpeed vhosts, certbot renewal configs (webroot) and the
   deploy hook, `/etc/neximus/*.env|toml|conf|json` (not the apps' environment files), the stacks' compose files,
   cron files, systemd drop-ins, the apt hook, and the **panel database** (every table except the history ones:
   audit log, notifications, metrics, traffic; e.g. stack folders, backup paths; plus the saved fail2ban jail names
   and log-alert sources).
8. **Binaries and units:** `/usr/local/bin/neximus`, `neximus-agent`, `neximus-webmail` and the units
   `neximus-panel`, `neximus-agent`, `neximus-webmail` are installed, the old unit files removed (their drop-in folders
   follow). Every app site's `cockpit-app-<site>.service` is stopped and started again as `neximus-app-<site>.service`
   (a few seconds per app); rspamd's Redis (`--with-mail` servers) becomes `neximus-rspamd-redis` and rspamd is
   reloaded.
9. **Start** agent → panel → webmail, `nginx -t` and reload, fail2ban reload, and a check that the panel answers on
   its port. **Any failure undoes every step** from the journal and starts the old units again.

Left with the old name on purpose (data or internal, no clash): the database file `cockpit.db`, `/etc/neximus/cockpit.env`,
the `COCKPIT_*` variables, Let's Encrypt lineages `/etc/letsencrypt/live/cockpit-<name>` and the deploy hook
`cockpit-nginx-reload`, PHP-FPM pools `cockpit-<site>` and their sockets, Apache/OpenLiteSpeed vhosts `cockpit-<site>`,
tenant users `cp-*`, `/var/log/nginx/cockpit/`, `/opt/cockpit/runtimes`, the mail files (`/etc/ssl/cockpit-mail`,
dovecot `*-cockpit-*.conf`, `*.cockpit-orig`), the webmail's Sieve script name, Docker labels `cockpit.*`, the nginx
variables `$cockpit_*`, firewall rules already tagged `cockpit-db-*` / `cockpit-bot` (still recognised; new rules say
`neximus-*`).

**Compatibility symlinks for one release:** `/etc/cockpit`, `/var/lib/cockpit`, `/etc/nginx/cockpit` and
`/usr/local/bin/cockpit*` point at the new places, so anything that still names an old path keeps working (for
example postfix/dovecot settings with a certificate under `/etc/cockpit/ssl`: re-apply **Mail → TLS** in the panel,
and Docker containers of the panel's stacks, whose bind mounts were created under `/var/lib/cockpit/stacks`:
redeploy them from the Stacks page). Release 0.3 removes these symlinks. Fresh installs never create them.

## Security notes

- **The `docker` group is root-equivalent.** Anyone controlling the `neximus` user can start a privileged container. The API is sandboxed by systemd and refuses dangerous container settings for tenants (`privileged`, host mounts outside the tenant's home, `docker.sock`…). Turn the Docker module off per user if you do not need it.
- **Every root action goes through `neximus-agent`** as typed operations, never as shell text. Only the `neximus` user may use its socket.
- **Back up `/etc/neximus/secret.key`.** Saved passwords (databases, Cloudflare tokens) cannot be decrypted without it.

## Files

| Path | What |
|---|---|
| `/var/lib/neximus/cockpit.db` | panel database (SQLite) |
| `/etc/neximus/cockpit.env` | `COCKPIT_LISTEN`, `COCKPIT_PANEL_PORT`, `COCKPIT_WEB_USER` |
| `/etc/neximus/db.env` | `COCKPIT_MARIADB_PASSWORD`, `COCKPIT_POSTGRES_PASSWORD` |
| `/etc/nginx/neximus/` | nginx files written by the agent |
| `/var/log/nginx/cockpit/` | access/error logs per site |
| `/var/www/users/<user>/` | tenant home: `sites/`, `logs/`, `tmp/` |
| `/var/log/neximus-install.log` | installer log |
| `/etc/tmpfiles.d/neximus.conf` | `/run/php` (RHEL family, Arch) |
| `/etc/neximus-webmail/webmail.toml` | webmail config on systemd < 247 (RHEL 8) |

Logs: `journalctl -u neximus-panel -u neximus-agent`. Lost admin password: `sudo -u neximus neximus admin --username admin`
(reads the new password from stdin).
