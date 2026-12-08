# Migrating cPanel accounts to Neximus Cockpit

`scripts/migrate-cpanel.sh` moves one or more cPanel accounts to a NEW server running Cockpit (Ubuntu 22.04/24.04,
Debian 12, Rocky/Alma/RHEL 8-10, CentOS Stream 9/10 or Arch; see "The new server's system" below). Everything is imported for one Cockpit user (`--owner`, default `andi`). The cPanel server keeps serving
until you change the DNS, so there is no downtime while you prepare and test.

Two ways to read the old accounts:

- **Live** (`--from root@old-host`): the script runs on the new server and reads the cPanel server over SSH. It lists
  the accounts with `whmapi1 listaccts`, runs `pkgacct --skiphomedir` per account (settings and database dumps, in a
  temporary folder `/home/.cockpit-migrate.*` that is removed right after), and copies site files and mail with
  `rsync`. A `final-sync` can copy the changes again just before the switch.
- **Archives** (`--archive cpmove-USER.tar.gz`, repeatable, or `--archive-dir DIR`): full account backups made by
  WHM *Transfer or Restore* / `pkgacct`, or *Download a Full Account Backup* (`backup-…_USER.tar.gz`). Nothing
  connects to the old server. Archives are a frozen copy: there is no final sync.

Both modes can be combined: with `--from`, an `--archive` replaces the pkgacct run for that account (files and mail
still come over SSH).

## Requirements

- New server: root, a supported system (below), the Cockpit release unpacked (the script calls `install.sh`).
  `python3` (with `python3-yaml` if available; not required), `rsync`, `tar`, `zstd`, `openssl` (on RHEL/Arch the
  `inventory` step installs the missing ones; on Debian/Ubuntu install them first).
- Live mode: SSH key login as root from the new server to the cPanel server (`ssh root@old-host true` works without
  a password). `rsync` on the cPanel server (installed on cPanel by default). Free space under `/home` on the cPanel
  server for one account's compressed database dumps at a time.
- Archive mode: space for the archive, its extracted copy (in the state folder) and the copied sites: about three
  times the archive size. Split archives (`.partNNNNN`) must be joined first (`cat cpmove-u.tar.gz.part* > cpmove-u.tar.gz`).
- Only use archives you trust: the script checks every member (no absolute paths, no `..`, no devices, nothing
  written through a symlink of the archive), refuses database dumps that touch users, grants, other databases,
  files or plugins, and runs the dumps with MariaDB's sandbox mode, but the SQL itself is still executed.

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

The ports are opened by `install.sh` on every family; the script itself opens none. Maildirs go to `/www/vmail` (owner `vmail:mail`) everywhere.
On Arch only two PHP builds exist (`php` = current, `php-legacy`): a site on another version is imported with its
old version number and the script warns; switch it to the installed current/legacy version in Cockpit after the
import (the import report lists the sites whose PHP-FPM pool could not be written).

## Steps

All commands accept `--dry-run` (print, change nothing) and `--yes` (do not ask). State and logs:
`/var/lib/neximus/migration-cpanel/` (`--state-dir`) and `/var/log/neximus-migration.log`.

```bash
cd /root/neximus-*-x86_64
S=scripts/migrate-cpanel.sh
SRC="--from root@old.example.com"            # or: SRC="--archive /root/cpmove-andi.tar.gz"
# optional: --accounts andi,shop   --owner andi

$S $SRC inventory     # read everything (read-only on cPanel, except pkgacct's temp folder); prints the plan
$S $SRC plan          # print the plan again; read every warning
$S $SRC prepare       # install Cockpit (+ mail server, + the PHP versions in use), copy sites, certs, Maildirs,
                      # convert the database dumps, record how every domain answers on the old server
$S $SRC import        # restore databases + users (same passwords), create sites, FTP, cron, mailboxes, forwarders;
                      # nginx serves the sites here. Prints hosts-file lines: test every site from your computer
$S $SRC final-sync    # live only, optional rehearsal: fresh dumps, file and mail delta, restore, import again
$S $SRC cutover       # live: final-sync + check every domain here against the baseline + DNS instructions
# change the DNS (by hand, or:)
$S $SRC --cf-token-file /root/cf.token dns-to-cloudflare
$S $SRC mail-catchup  # live: once the old server receives no more mail (no deletes here)
$S $SRC certs         # Let's Encrypt for every imported host (needs the DNS here); --api-token-file F unattended
$S $SRC status
```

Before `cutover` on a live server, stop writes on the old sites that take orders, comments or uploads (maintenance
mode): anything written on cPanel after the final dumps is not copied. New mailboxes get a **new password**: they
are in `mail-passwords.txt` in the state folder (root only); hand them to the users. Do not run `final-sync` after
the MX points here: it copies the old Maildirs with `--delete` and would remove mail delivered here since. Use
`mail-catchup` for that.

## What is migrated

| cPanel | Cockpit | Notes |
|---|---|---|
| Main, addon, sub and parked (alias) domains | One website per document root; parked domains and `www.` names join the site | `www.X` is added when the account's zone has it (no zone: for non-subdomains). The addon's internal subdomain (`addon.main.tld`) is not carried. Nested folders (an addon inside `public_html`) are copied to their own site and left out of the parent. A docroot `…/public` with `artisan`/`composer.json` above it becomes site folder + web root `public`. |
| PHP version (MultiPHP `ea-phpXY`, CloudLinux `alt-phpXY`) | PHP-FPM of the same version | `inherit`: the `.htaccess` handler of the folder or a parent, then the server default (live), then the main domain. A folder without PHP files and without an explicit version becomes a static site. PHP older than 8.2 is end-of-life: it still installs (sury/ondrej packages), plan an upgrade. |
| `.htaccess` | nginx | nginx ignores `.htaccess`. The standard WordPress block is covered by Cockpit's WordPress preset (or converted when `wp-config.php` is missing). A folder whose `.htaccess` only denies access gets an nginx `deny` rule. Everything else is listed as a warning per site: rewrites, partial denies, Directory Privacy (password-protected folders are **not protected** any more), `php_value` (move to `.user.ini`). Sites with many rules can switch their engine to Apache in Cockpit. "Force HTTPS" redirects become Cockpit's force-HTTPS. |
| SSL certificates (`apache_tls/`, `sslcerts`+`sslkeys`, `~/ssl`) | Custom certificates, then Let's Encrypt (`certs`) | PEM blocks are split by type (RSA, EC, PKCS#8 keys); the leaf is the certificate that matches the key. Encrypted keys are skipped. |
| MySQL databases (`mysql/*.sql`) | MariaDB, same names | Users and grants are rebuilt from `mysql.sql` with the same password hashes (`mysql_native_password`), so applications keep working. The main cPanel user, `cpses_*` users, server-wide privileges and remote hosts are left out (a user that only had `'%'` is created on `localhost`). `caching_sha2_password` users are skipped: set a new password in Cockpit. Views/triggers/routines get the database user as definer. MySQL 8 collations are mapped to `utf8mb4_unicode_ci`. |
| Mailboxes (`etc/<domain>/passwd`, `quota`, Maildir) | Mailboxes on the new mail server | All messages and folders; quotas kept; suspended mailboxes imported disabled; **new passwords**. Dovecot indexes are rebuilt, `dovecot-uidlist` is kept. |
| Forwarders (`va/<domain>`) | Aliases | A forwarder on an existing mailbox keeps a copy in the mailbox (as cPanel does). |
| FTP accounts (`proftpdpasswd`) | Pure-FTPd, same password | `user@domain` logins become `<cpaneluser>_<user>` (Cockpit logins cannot hold `@`). Only `$1$`/`$5$`/`$6$` hashes are reused; others are skipped. The folder maps into the new site folder. |
| Cron (`cron/<user>`) | Cockpit cron jobs (run as the Linux user `cp-<owner>`) | `ea-phpXY`/`alt-phpXY` binaries become `/usr/bin/phpX.Y`; `/home/<user>/<site folder>` paths become the new site folders. Jobs calling `/usr/local/cpanel/…` are imported disabled. |
| DNS zones (`dnszones/*.db`) | Cloudflare (optional, `dns-to-cloudflare`) | A/AAAA and SPF `ip4:` of the old server move to this one; cPanel service names (`cpanel`, `whm`, `webdisk`, …) are dropped. |
| Paths in config files | Rewritten | `/home/<user>/public_html/…` in `*.php`, `.env`, `*.ini`, `*.json`, `*.yml`, `*.conf` of each site (originals kept in `rewritten/`). |

## Not migrated (warnings in the plan)

- PostgreSQL databases (dump and restore by hand).
- Mail in **mdbox** format: convert it to Maildir on cPanel first (WHM > Mailbox Conversion), then run `inventory`
  again. The account's default system mailbox (`~/mail/cur`), autoresponders, Exim filters (recreate as Sieve),
  pipe/`:fail:`/`:blackhole:` forwarders, catch-all addresses, domain forwarders, Mailman lists.
- Mail passwords (new ones are generated), DKIM keys (the new mail server signs with its own: publish its DNS
  record; the old `default._domainkey` TXT copied by `dns-to-cloudflare` must be replaced).
- Forwarders of domains whose MX points elsewhere (Google, Microsoft): their mail never reached cPanel.
- cPanel accounts, packages, resellers, AutoSSL settings, WebDisk, Softaculous metadata, logs and statistics.

## Serialized paths in databases

The script rewrites `/home/<user>/…` paths in configuration files only. Applications also store absolute paths and
URLs in their databases, often PHP-serialized, where a text replacement corrupts the data. For WordPress use WP-CLI on
the new server after `import` (install WP-CLI if missing), first with `--dry-run`:

```bash
cd /var/www/users/andi/sites/example-com
sudo -u cp-andi wp search-replace '/home/andi/public_html' '/var/www/users/andi/sites/example-com' --all-tables --dry-run
sudo -u cp-andi wp search-replace '/home/andi/public_html' '/var/www/users/andi/sites/example-com' --all-tables
```

Other applications: use their own tools (Joomla, Magento `env.php`, Laravel `.env` are config files and already
rewritten).

## Known limits

- The archive layout is not a stable cPanel interface; the reader accepts the documented and older layouts
  (`cache.json` or YAML userdata or `addons`/`sds`/`sds2`/`pds`; `homedir/` or `homedir.tar`; `apache_tls/` or
  `sslcerts/`+`sslkeys/`). It has been tested against fixture archives, not every cPanel version.
- `final-sync` restores the databases again: changes made on the NEW server's databases since the last restore are
  overwritten (that is the point: cPanel stays the source until the switch). Tables deleted on cPanel since the first
  restore remain.
- After `mail-catchup`, a message whose flags changed on the old server in the meantime can appear twice.
- One `--owner` for all accounts: names that clash between accounts get the cPanel user as prefix
  (`shop-example-com`).
