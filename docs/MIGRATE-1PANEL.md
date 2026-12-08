# Migrating from 1Panel to Neximus Cockpit

`scripts/migrate-1panel.sh` moves a 1Panel server (v1.10 or v2.x) to Neximus Cockpit, step by step. Two modes:

- **in-place** (default, Debian/Ubuntu only): Cockpit is installed on the 1Panel server itself. At the cutover 1Panel's OpenResty
  container is stopped, the distro nginx/MariaDB/Pure-FTPd take over, every domain is checked, and the script rolls
  back by itself when a domain got worse.
- **remote** (`--from root@old-host`): the script runs on the NEW server and pulls everything from the 1Panel server
  over SSH. The old server keeps serving until you change DNS. The new server can be any supported system, the
  1Panel server any system 1Panel runs on (Ubuntu, Debian, CentOS/Rocky/Alma...).

Everything is imported for ONE Cockpit user (`--owner`, default `andi`).

## Requirements

- Cockpit side: root, an unpacked Cockpit release (the script calls `install.sh`). In-place: Ubuntu 22.04/24.04 or
  Debian 12 only; on a 1Panel server running another system (CentOS, Rocky, Alma...) the script refuses and tells
  you to use the remote mode from a new server. Remote: any supported system (below).
- 1Panel side: root, `python3` (3.6 or newer, standard library only), `openssl`, `docker`.
- Remote mode: key-based SSH from the new server to `root@old-host` (`ssh -o BatchMode=yes` must work), `rsync` on
  both sides.
- In-place: 1Panel's own panel port must differ from `--panel-port` (default 7843).

## The new server's system

The new server can run any system Cockpit supports (docs/PLATFORMS.md): Ubuntu 22.04/24.04, Debian 12, Rocky
Linux / AlmaLinux / RHEL 8, 9, 10, CentOS Stream 9/10, Arch Linux. The script reads the platform table of the
release (`bin/neximus-agent platform --format sh`, else `/etc/os-release`) and adapts:

| | Debian / Ubuntu | RHEL family | Arch |
|---|---|---|---|
| group of the site folders (`cp-<owner>:<group>`) | `www-data` | `nginx` | `http` |
| tools missing before Cockpit is installed (python3, rsync, zstd, tar, ssh, curl) | not installed by the script | `dnf install` | `pacman -Syu --needed` |
| SELinux | - | `restorecon -RF` of the copied site folders, Maildirs and certificates (enforcing stays on) | - |
| MariaDB client of the restore | `mariadb` | `mariadb` (or `mysql`), socket `/var/lib/mysql/mysql.sock` | `mariadb`, socket `/run/mysqld/mysqld.sock` |
| firewall | ufw | firewalld (never `--reload`) | ufw |
| PHP versions passed to `install.sh --php` | as used by the sites | the ones Remi offers (others: warning) | `current` / `legacy` (see below) |

The ports are opened by `install.sh` on every family; in-place (Debian/Ubuntu) the script opens only the panel port, in ufw, because
1Panel manages the firewall there (`install.sh --skip-firewall`). Maildirs go to `/www/vmail` (owner `vmail:mail`) everywhere.
On Arch only two PHP builds exist (`php` = current, `php-legacy`): a site on another version is imported with its
old version number and the script warns; switch it to the installed current/legacy version in Cockpit after the
import (the import report lists the sites whose PHP-FPM pool could not be written).

In-place is Debian/Ubuntu only because the cutover depends on `install.sh --defer-conflicting / --only-conflicting`
(download nginx/MariaDB/Pure-FTPd while OpenResty holds the ports, install them at the cutover), which exist for the
Debian family only. Docker app stacks copied by the remote mode need no SELinux label: Docker CE runs with
`selinux-enabled: false` (docs/SELINUX.md).

## Steps

```bash
cd /path/to/neximus-release/scripts
./migrate-1panel.sh inventory           # read-only; prints the plan
./migrate-1panel.sh plan                # the plan again
./migrate-1panel.sh prepare             # install Cockpit, copy sites/certs (remote: app stacks too), rehearse dumps
./migrate-1panel.sh import              # register everything in Cockpit
./migrate-1panel.sh final-sync          # optional: copy what changed (remote: also fresh dumps + re-import)
./migrate-1panel.sh cutover             # the switch (in-place: a few minutes of downtime)
./migrate-1panel.sh certs               # Let's Encrypt for every imported host (after DNS points here)
./migrate-1panel.sh remove-1panel       # days later, once everything is fine (in-place only)
./migrate-1panel.sh status
```

Remote mode: add `--from root@203.0.113.10` to every command. Test the new server before the cutover with a hosts
file entry (`198.51.100.20 example.com`); app stacks only start at the cutover. Add `--stop-stacks` to
`final-sync`/`cutover` to stop the app containers on the old server before their last copy (needed for a
consistent copy of databases that live inside app containers). After the cutover, point the A/AAAA records at the
new server (`dns-to-cloudflare` only prints this: 1Panel has no DNS server).

Every command accepts `--dry-run` (prints the commands, changes nothing; `inventory --dry-run` still writes the
inventory into `--state-dir`, since it only reads 1Panel) and `--yes` (no questions). State, dumps and reports are
in `/var/lib/neximus/migration-1panel` (`--state-dir`); `secrets.json` there (0600, root) holds the decrypted
passwords and the certificate keys.

## What is migrated

| 1Panel | Cockpit |
|---|---|
| Static, PHP (`runtime`), sub-sites | websites; files copied from `{www}/sites/<alias>/index` to `/var/www/users/<owner>/sites/<slug>`; `site_dir` becomes the web root; rewrite file, HTTPS, HTTP→HTTPS, HSTS, body size kept |
| PHP version | `runtimes.version` (v2 shared runtime, v1 per-site container); Cockpit installs those PHP versions (`install.sh --php`) and serves them with the host PHP-FPM |
| Reverse proxies, `deployment` sites, Node/Go/Java/Python runtimes | reverse proxies to `127.0.0.1:<port>` (container names are mapped to their published port) |
| Certificates (`website_ssls`, plain-text PEM) | imported as custom certificates, re-issued with `certs` |
| MySQL/MariaDB app databases | dumped with `mysqldump`/`mariadb-dump` inside the container and restored into the host MariaDB; users recreated with their 1Panel passwords (decrypted from 1Panel's database), so applications keep working, including MySQL 8 `caching_sha2` users |
| FTP (Pure-FTPd virtual users) | Cockpit FTP accounts with the same password; homes inside a site folder map to the new site |
| Cron: shell (one line, on the host) and URL jobs | Cockpit cron jobs of the owner; paths of old site folders rewritten |
| App Store apps (except OpenResty, MySQL/MariaDB, PHP) | adopted as Docker compose stacks: in place (in-place) or copied to `/opt/cockpit-stacks/1panel/<app>/<name>` and started at the cutover (remote) |

Site config files that named the database by its container or compose service name (`mysql`,
`1Panel-mysql-AbC1`) are pointed at `127.0.0.1` in the COPY (WordPress `DB_HOST`, `'host' => ...`, `.env`
`DB_HOST=`...). Files that mention the old name in another form are listed in `$STATE/db-host-check.txt`, never
changed. Originals of rewritten files are kept in `$STATE/rewritten/`. Paths `/www/sites/<alias>/index` (as the
PHP container saw them) and the host path are rewritten to the new folder.

## What is not migrated (the plan lists each case)

- TCP/UDP `stream` sites, 1Panel redirects, basic auth, anti-leech, custom `location` blocks, extra proxy rules
  (`proxy/*.conf` other than the default one), non-80/443 listen ports.
- 1Panel's own cron jobs (backups, log cutting, snapshots, clean-up): Cockpit has its own backups. Shell jobs that
  ran inside a container, multi-line scripts, script-library jobs: recreate them by hand. Imported shell jobs ran as
  root in 1Panel; in Cockpit they run as the owner's Linux user.
- Databases on remote MySQL servers, databases used by an App Store app (they stay in the app's MySQL container,
  which keeps running), PostgreSQL databases (they stay in their app container, adopted as a stack).
- 1Panel firewall rules (ufw keeps them), WAF settings, panel users, backup accounts, snapshots.

## How the in-place cutover works

1. Pre-flight: when a 1Panel MySQL container publishes port 3306 **and** App Store apps use it, the cutover refuses
   to start: change its port in 1Panel (App Store > Installed > mysql > Parameters, e.g. 13306), run `inventory`
   again. A MySQL container nobody else uses is simply stopped after the last dump.
2. 1Panel's service is stopped (its scheduler would run the cron jobs twice), OpenResty is stopped with
   `docker update --restart=no` so it does not come back at boot (its restart policy is saved).
3. Last copy of the site files, last dumps, `install.sh --only-conflicting`, MariaDB started, dumps restored,
   `neximus import` applied (nginx, PHP-FPM, cron), `install.sh --finish`.
4. Every domain is requested again (`--resolve` to 127.0.0.1) and compared with the baseline recorded by `prepare`.
   A domain that answered before and does not now, a new 5xx, or a certificate that verified and does not now
   triggers the rollback (unless `--no-auto-rollback`).

`rollback` stops the host nginx, restores `/etc/pure-ftpd`, starts the MySQL container again when the cutover
stopped it (MariaDB is stopped first if it was not running before), starts OpenResty and 1Panel. Data written to
MariaDB after the cutover is not copied back. Cron jobs already in Cockpit stay: disable them while 1Panel runs.

## remove-1panel

Backs up 1Panel's `db/` folder and unit files to `/var/backups/1panel-<date>`, stops and disables `1panel`
(v1) or `1panel-core` + `1panel-agent` (v2), stops OpenResty and the PHP containers (with `--restart=no`), and the
MySQL containers no App Store app uses. **It never deletes `{base}/1panel`** (in-place app stacks still live in
`{base}/1panel/apps`) and never runs `1pctl uninstall`: in v1 that command deletes the whole data folder,
including the data of every app. The command prints what can be deleted by hand.

## Known limits

- Column names of 1Panel's SQLite tables come from its GORM models; the reader only asks for columns that exist
  and treats a missing table as empty. Check `plan` output against the 1Panel UI before the cutover.
- Stored passwords are decrypted with `settings.EncryptKey` (AES-CBC, base64(IV||ciphertext)). A value that is not
  shaped like 1Panel ciphertext is used as it is (old plain-text rows); one that is shaped like it but does not
  decrypt is dropped with a warning (database users then keep their MariaDB hash when MariaDB can read it; FTP
  accounts keep their Pure-FTPd hash).
- In-place, FTP accounts of 1Panel that are not imported stay in `/etc/pure-ftpd/pureftpd.passwd`; remove them
  with `pure-pw userdel` once the migration is done.
- PHP extensions of 1Panel's PHP images are not compared with the host PHP: check the sites that need unusual ones.
- Remote mode copies app folders while the apps run unless `--stop-stacks` is used. A MySQL app that other apps
  use is copied as a stack; on the new server it publishes 13306 instead of 3306.
