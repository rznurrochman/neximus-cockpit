# Migrating a Plesk server to Neximus Cockpit

`scripts/migrate-plesk.sh` moves the websites, databases, mailboxes, FTP accounts, cron jobs, certificates and DNS
zones of a Plesk Obsidian (Linux) server to a **new** server running Neximus Cockpit. Plesk itself is never changed:
the script only reads from it, so going back means leaving DNS where it is.

Everything is imported for **one** Cockpit user (`--owner`, default `andi`), whatever Plesk customer or reseller
owned it.

## Requirements

- **New server**: Ubuntu 22.04/24.04, Debian 12, Rocky/Alma/RHEL 8-10, CentOS Stream 9/10 or Arch (see "The new
  server's system" below), fresh or already running Cockpit, root shell, the Cockpit release
  folder (the script is `scripts/migrate-plesk.sh` in it). Free disk space for all sites, mail and database dumps.
- **Old server**: Plesk Obsidian on Linux (AlmaLinux/Rocky/CentOS/Ubuntu/Debian). The new server must reach it over
  SSH as **root with a key** (no password prompt):
  ```bash
  ssh-keygen -t ed25519                              # on the new server, if it has no key yet
  ssh-copy-id root@old.example.com
  ssh -o BatchMode=yes root@old.example.com true     # must print nothing and succeed
  ```
- `python3` (3.6 or newer) on the Plesk server is used when present; without it the script reads Plesk one SSH call
  per query (slower, same result).
- Lower the TTL of the A, AAAA and MX records to 300 seconds a day before the cutover.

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

Run as root on the new server. Every command accepts `--dry-run` (prints what it would do) and asks before changing
anything unless `--yes` is given. The state (inventory, dumps, certificates, reports) is kept in
`/var/lib/neximus/migration-plesk/` (`--state-dir`); the log is `/var/log/neximus-migration.log`.

```bash
cd /root/neximus-*/scripts
./migrate-plesk.sh --from root@old.example.com inventory      # read-only; prints the plan and the warnings
./migrate-plesk.sh plan                                       # print the plan again (no SSH needed)
./migrate-plesk.sh prepare        # installs Cockpit (+ mail server), copies certs, sites, Maildirs, test dumps
./migrate-plesk.sh import         # restores the databases, creates everything in Cockpit, serves it here
#   test each site with a hosts-file entry: <new server IP> example.com www.example.com
#   read /var/lib/neximus/migration-plesk/mail-passwords.txt and hand the NEW mailbox passwords to the users
./migrate-plesk.sh final-sync     # optional, repeatable: changed files, fresh database dumps, new mail
./migrate-plesk.sh cutover        # final sync + health check against Plesk; prints the DNS changes to make
#   change DNS (or: ./migrate-plesk.sh dns-to-cloudflare --cf-token-file /root/cf.token)
./migrate-plesk.sh certs --api-token-file /root/neximus-api.token   # Let's Encrypt, once DNS points here
./migrate-plesk.sh final-sync     # a day later: fetches mail that still reached Plesk (adds only, never deletes)
./migrate-plesk.sh status
```

`--from` is remembered after `inventory`. `--subscriptions a.example,b.example` limits the migration to those Plesk
subscriptions (main domains, with their additional domains and subdomains); run the whole sequence again with
another list and another `--state-dir` to move the server in batches.

Freeze changes on Plesk (content edits, new orders, new mail accounts) before `cutover`: whatever is written to the
Plesk databases after its final dump stays there.

## What is migrated

| Plesk | Cockpit | Notes |
|---|---|---|
| Domains, additional domains and subdomains with hosting | one Website each | Host names from Plesk's own nginx config (`server_name`), else the name + `www.` (not for subdomains). Domain aliases with "web" on are added as host names. The folder copied is the first folder under the subscription home that holds the document root (`httpdocs/public` copies `httpdocs`, web root `public`). |
| PHP handler (`plesk-phpXY-*`, OS vendor handlers) | PHP X.Y | Unknown handler: PHP 8.3 and a warning. PHP off: static site. |
| SSL/TLS certificate of each site | imported as custom certificate, then `certs` issues Let's Encrypt | From the `certificates` table (certificate + CA chain + key). "Redirect HTTP to HTTPS" is kept. |
| MySQL/MariaDB databases on the local server | databases + users | Dumped on Plesk (`--single-transaction --routines --triggers --events --hex-blob`), streamed over SSH. Users keep their password hashes, so applications keep working. From MySQL 8, `caching_sha2_password` accounts are recreated with their decrypted Plesk password (or stay locked when unknown). |
| FTP: the subscription's system user, additional FTP accounts | FTP accounts | Passwords decrypted on Plesk (`sym`), or the crypt hash. When several subscriptions are migrated, a subscription's main FTP user is limited to its main site folder. |
| Mailboxes and all messages | mailboxes (new passwords) | Maildirs from `PLESK_MAILNAMES_D` (`/var/qmail/mailnames/<domain>/<user>/Maildir`), IMAP UIDs kept. Quotas kept. Mail passwords are not read at all: every mailbox gets a new one. |
| Forwarding, mail aliases, domain aliases with mail on | mail aliases | A mailbox with forwarding keeps a local copy. |
| Scheduled tasks "Run a command" | cron jobs | `/opt/plesk/php/X.Y/bin/php` becomes `/usr/bin/phpX.Y`; paths inside a migrated site folder (also chrooted `/httpdocs/...`) point at the new folder. |
| DNS zones of the migrated domains | BIND files in `<state>/dns/`, copied by `dns-to-cloudflare` | A/AAAA and SPF `ip4:`/`ip6:` move to the new server IP. Slave zones and subdomain zones are skipped. |

## Not migrated (warnings in the plan)

- `.htaccess` rules (Plesk runs Apache behind nginx; Cockpit is nginx only). Front-controller rules (WordPress,
  Laravel) are covered by Cockpit; other rewrites, access rules and `php_value` lines are listed per site.
- Additional nginx/Apache directives (`vhost_nginx.conf`, `vhost.conf`), password-protected directories, CGI/Perl/
  Python/SSI, Node.js apps (Passenger).
- Forwarding-only domains (standard/frame forwarding), mailing lists, autoresponders, Sieve filters, spam settings.
- IMAP UIDs of servers still on Courier IMAP (Plesk's default is Dovecot): mail clients download everything again.
- PostgreSQL databases and databases on remote servers (the latter keep working from the new server if the remote
  database allows it).
- Scheduled tasks of type "Fetch a URL" / "Run a PHP script" and the server administrator's own tasks.
- Plesk customers, resellers, panel logins, WP Toolkit metadata, backups, statistics, logs.
- DKIM: the old public key stays in the copied zone; replace `default._domainkey` with the key Cockpit shows under
  Mail once mail runs here.

## How it works

- `inventory` sends `scripts/lib/inventory_plesk.py` to the Plesk server (`ssh root@old python3 - collect`). It reads
  the `psa` database with `plesk db` (or `mysql -uadmin` with `/etc/psa/.psa.shadow`), probes the site folders and
  decrypts the `$AES-128-CBC$` passwords of FTP and database users in-process with `/etc/psa/private/secret_key`;
  the key never leaves the server. Without python3 the same queries run one by one over SSH and `openssl` decrypts
  on the Plesk server (the key is on openssl's command line there for a moment).
- On the new server the raw result becomes `inventory.json` (no passwords) and `secrets.json` (root only, 0600:
  database/FTP passwords, certificate keys). The raw file is shredded.
- `import` runs `neximus import` (the same importer as the aaPanel migration) and writes nginx/PHP-FPM, FTP, cron and
  mail configuration. Re-running it is safe: existing items are left as they are.

## Troubleshooting

- `Cannot log in ... over SSH`: test `ssh -o BatchMode=yes root@old true`; the script never asks for a password.
- `collector: ...` lines in the warnings: a psa table could not be read (older Plesk); that part is skipped.
- A site differs after `cutover`: Plesk is untouched; fix the site here (or keep DNS on Plesk) and run `final-sync`.
- Tests: `python3 -m unittest discover -s scripts/tests -p test_plesk.py`; with `NXTEST_DOCKER=1` also the collector
  and the dump/restore against throwaway `nxtest-plesk-*` containers.
