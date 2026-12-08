# Mail server (install.sh --with-mail)

The panel's **Mail** menu (domains, mailboxes, aliases, DKIM, mail TLS, queue, spam, webmail filters) manages a
postfix + dovecot + rspamd server laid out like aaPanel's `mail_sys`. A server migrated from aaPanel already has one;
a fresh server, or one moving from cPanel/Plesk, gets one from the installer:

```bash
sudo ./scripts/install.sh --admin-user andi --with-mail --mail-hostname mail.example.com   # new server
sudo ./scripts/install.sh --only-mail --mail-hostname mail.example.com                     # add it to a Cockpit server
```

- `--with-mail` installs the mail server as part of the normal install. `--only-mail` installs or repairs just the
  mail server, opens its firewall ports (unless `--skip-firewall`) and exits.
- `--mail-hostname` is the server's mail name (`myhostname`, the TLS certificate name). The default is `hostname -f`.
  When you run the installer again, it keeps the name from the first run unless you pass `--mail-hostname` again.
- The installer is idempotent. A file is written only when its content changes, and a service is restarted only when
  one of its files changed. Run `--only-mail` again to repair a broken setup.
- **An existing mail server is left alone.** If postfix already has virtual domains, dovecot has an SQL login
  configuration or a customised `dovecot.conf` (on RHEL / Arch: one that differs from the package's, `rpm -V` /
  `pacman -Qkk`; Arch's own file has a `passdb pam` block), or aaPanel's `mail_sys` plugin is present, the installer
  only warns.
  With `--only-mail` it then exits with status 1. The panel manages an aaPanel mail server in place.
- `--dry-run` lists what would be done.

The code is `scripts/lib/mail-install.sh` (functions only, sourced by `install.sh`).

## What gets installed

The same server on every supported system (docs/PLATFORMS.md); only the package names, the way services are held
during the install and a few paths differ:

| | Debian / Ubuntu | RHEL family (Rocky, Alma, RHEL 8-10, CentOS Stream 9/10) | Arch |
|---|---|---|---|
| packages | `postfix postfix-sqlite dovecot-core dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sqlite dovecot-sieve dovecot-managesieved rspamd redis-server sqlite3` | `postfix postfix-sqlite dovecot dovecot-pigeonhole sqlite` (AppStream), `rspamd` from rspamd.com (`rpm-stable/centos-<8,9,10>`, needs EPEL), `redis` (EL8: 5, EL9: 6) or `valkey` (EL10) | `postfix postfix-sqlite dovecot pigeonhole rspamd valkey sqlite` (extra) |
| versions seen in the tests | postfix 3.6, dovecot 2.3.16 (Ubuntu 22.04) | postfix 3.5 (EL8/9, `compatibility_level = 2`), 3.8 (EL10); dovecot 2.3.16 (EL8/9), 2.3.21 (EL10); rspamd 4.x | postfix 3.11, **dovecot 2.4** (second configuration template), rspamd 4.x, valkey 9 |
| services held while packages install | temporary `/usr/sbin/policy-rc.d` | running mail units masked in `/run` (`pkg.sh hold_begin`); RPM scriptlets start nothing new | nothing to do (pacman never starts or restarts services) |
| group `mail` | gid 8 | gid 12 | gid 12 |
| rspamd user | `_rspamd` | `_rspamd` | `rspamd` |
| rspamd's Redis configuration | `/etc/redis/rspamd.conf` | `/etc/rspamd/neximus-redis.conf` (`/etc/redis` is `redis:root` 0750), binary `redis-server` or `valkey-server` | `/etc/rspamd/neximus-redis.conf` |
| CA for outgoing TLS | `smtp_tls_CApath = /etc/ssl/certs` | `smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt` | `smtp_tls_CApath = /etc/ssl/certs` |
| submission/smtps chroot | as the package's `smtp` service (`y`) | `n` (as `smtp`) | `n` (as `smtp`) |
| firewall | ufw | firewalld, runtime and permanent (`install.sh` `rhel_mail_firewall`, never `--reload`) | ufw |
| fail2ban journal bindings | `python3-systemd` | `python3-systemd` | `python-systemd` |
| SELinux | - | `selinux.sh` (when the release has it) labels `/www` and rspamd's Redis folders before the services start (see below) | - |

On Debian / Ubuntu, a temporary `policy-rc.d` keeps postfix, dovecot, rspamd and redis from starting with the package
defaults while apt installs them; on every system they start once, after they are configured. If the distribution's
Redis (`redis-server`, `redis`, `valkey`) was not installed before, its default instance (127.0.0.1:6379) is disabled,
because rspamd has its own instance (see below). On Debian 12, installing postfix replaces exim4. On RHEL / Arch the
installer also runs `newaliases` once (the local alias database does not exist after the package install).

| Part | Setting |
|---|---|
| Accounts | `/www/vmail/postfixadmin.db` (SQLite, `root:mail` 0640: only neximus-agent, as root, writes it; postfix and dovecot read it): tables `domain`, `mailbox`, `alias`, `alias_domain`, the columns neximus-agent uses |
| Mail | `/www/vmail/<domain>/<local>/` Maildir, user `vmail` (uid 150), group `mail` (gid 8 on Debian, 12 on RHEL / Arch; always by name), `/www/vmail` 0770 |
| Passwords | MD5-CRYPT (`$1$…`, what the panel writes with `openssl passwd -1`); a `{SCHEME}` prefix is honoured too |
| Postfix | `myhostname`, `mynetworks` = loopback only, `message_size_limit` 100 MB, milter `unix:neximus-rspamd/milter.sock` (below the queue directory; security review N1), SASL through dovecot, LMTP delivery to dovecot, the SQLite maps below (through `proxy:`) |
| Submission | 587 (STARTTLS required) and 465 (implicit TLS, `smtpd_tls_wrappermode=yes`): authenticated users only, `milter_macro_daemon_name=ORIGINATING` (rspamd signs DKIM) |
| Dovecot | IMAP 143/993, POP3 110/995, LMTP for postfix, ManageSieve on **127.0.0.1:4190** only, quota plugin, `auth_mechanisms = plain login`, `disable_plaintext_auth = yes` (2.4: `auth_allow_cleartext = no`), `ssl = required` |
| Folders | Drafts, Junk, Sent, Trash (created and subscribed); "Sent Messages" marked `\Sent` if a client creates it |
| Sieve | `sieve_before`: mail rspamd marked `X-Spam: Yes` goes to Junk. imapsieve: moving a message into Junk teaches rspamd "spam"; moving it out (not to Trash) teaches "not spam" |
| rspamd | proxy/milter on `/var/spool/postfix/neximus-rspamd/milter.sock` (folder 2750 rspamd:postfix), normal worker on `/var/lib/rspamd/neximus-normal.sock` (0600: rspamd only; the proxy scans itself), controller 127.0.0.1:11334 **with a password** (no address trusted without it), Bayes in Redis, `milter_headers`, DKIM signing |
| Redis | `neximus-rspamd-redis.service`: rspamd's own Redis (Valkey on EL10 / Arch) on a unix socket (`/run/neximus-rspamd-redis/redis.sock`, mode 0600, rspamd's user), no TCP port, 256 MB max |
| DKIM | keys in `/www/server/dkim/<domain>/default.{private,pub}` (`root:_rspamd`); `/etc/rspamd/local.d/dkim_signing.conf` is created once with `allow_username_mismatch = true;` and an empty `domain { }` block that the panel fills |
| TLS | self-signed `/etc/ssl/cockpit-mail/{cert,key}.pem` for the mail host name until you choose a certificate under **Mail → TLS** |
| Fail2ban | if installed: jails `postfix` (SASL failures on 25/465/587) and `dovecot` in `/etc/fail2ban/jail.d/neximus-mail.local`, until the panel's Fail2ban page writes `jail.d/neximus.local` (that file is read later and wins) |
| Firewall | ufw (Debian, Arch) or firewalld (RHEL): 25, 465, 587, 143, 993, 110, 995/tcp. Never 4190 or 11334 (they listen on 127.0.0.1 only anyway; rspamd's milter and normal worker are Unix sockets) |

### Postfix lookup tables

All query `/www/vmail/postfixadmin.db`. The first six are aaPanel's; the last two are new (see "Differences").

| File (`/etc/postfix/`) | Used in | Query |
|---|---|---|
| `sqlite_virtual_domains_maps.cf` | `virtual_mailbox_domains` | active domain |
| `sqlite_virtual_mailbox_maps.cf` | `virtual_mailbox_maps` | active mailbox |
| `sqlite_virtual_alias_domain_mailbox_maps.cf` | `virtual_mailbox_maps` | mailbox under an alias domain |
| `sqlite_virtual_alias_maps.cf` | `virtual_alias_maps` | alias → `goto` |
| `sqlite_virtual_alias_domain_maps.cf` | `virtual_alias_maps` | alias under an alias domain |
| `sqlite_virtual_alias_domain_mailbox_rewrite_maps.cf` | `virtual_alias_maps` | `user@<alias domain>` → `user@<target domain>` |
| `sqlite_virtual_mailbox_self_maps.cf` | `virtual_alias_maps` | every mailbox is its own alias |
| `sqlite_virtual_alias_domain_catchall_maps.cf` | `virtual_alias_maps` | catch-all of an alias domain |

`postfix` is added to the `mail` group, so that `proxymap` (user `postfix`) can read the database.

### Dovecot 2.4 (Arch)

`mail-install.sh` asks `dovecot --version` and writes `dovecot.conf` in 2.4 syntax for 2.4 and later
(`mail_dovecot24`). It is the same server with the settings 2.4 renamed:

| 2.3 (Debian, RHEL) | 2.4 (Arch) |
|---|---|
| `mail_location = maildir:/www/vmail/%d/%n` | `mail_driver = maildir`, `mail_path` / `mail_home = /www/vmail/%{user \| domain}/%{user \| username}` |
| `passdb { driver = sql args = /etc/dovecot/dovecot-sql.conf.ext }` | `sql_driver = sqlite`, `sqlite_path`, `passdb sql { query = ... }`, `userdb sql { query = ... iterate_query = ... }` in `dovecot.conf` (no `dovecot-sql.conf.ext`) |
| (the database is opened read-write, see "Account database") | `sqlite_readonly = yes`, `sqlite_journal_mode = delete` (2.4's default would switch the panel's database to WAL) |
| `default_pass_scheme = MD5-CRYPT` | `default_password_scheme = MD5-CRYPT` and `auth_allow_weak_schemes = yes` (2.4 refuses MD5-CRYPT otherwise) |
| `disable_plaintext_auth = yes`, `auth_username_format = %Lu` | `auth_allow_cleartext = no`, `auth_username_format = %{user \| lower}` |
| `quota = maildir:User quota`, `quota_rule = *:bytes=N` from the userdb | `quota "User quota" { driver = maildir }`, `quota_storage_size = N` (or `unlimited`) from the userdb |
| `ssl_cert = <file`, `ssl_key = <file` | `ssl_server_cert_file = file`, `ssl_server_key_file = file` (also in the panel's `99-cockpit-ssl.conf`) |
| `inet_listener sieve { address = 127.0.0.1 }` | `inet_listener sieve { listen = 127.0.0.1 }` (also in the panel's `95-cockpit-managesieve.conf`) |
| `sieve_before`, `imapsieve_mailbox1_*` | `sieve_script spam-to-junk { type = before }`, `sieve_script report-spam` inside `mailbox Junk`, `imapsieve_from Junk { sieve_script report-ham }` |
| `mail_plugins = $mail_plugins quota` | boolean lists: `mail_plugins { quota = yes }` |

The panel follows the same switch: `MailSetCert` writes `ssl_server_cert_file`, **Mail → TLS** reads
`ssl_server_cert_file` when `ssl_cert` is empty, the ManageSieve drop-in uses `protocols { sieve = yes }` and `listen`,
the mailbox import's temporary config starts with `dovecot_config_version` and uses `ssl_client_require_valid_cert`
(no `imapc_ssl_verify`, no `imapc_features`: fetching headers and sizes is 2.4's default), and the vmail uid/gid come
from the `userdb sql` query in `dovecot.conf`. A `pacman -Syu` that moves Dovecot to a later 2.x keeps working as long
as 2.4 syntax is accepted; run `install.sh --only-mail` after a major change.

### Account database and SELinux

The account database is `root:mail` 0640. Dovecot 2.3 opens it with `sqlite3_open()`, i.e. read-write first and
read-only only when that fails (`?mode=ro` URIs are not available: neither Debian's nor RHEL's libsqlite3 is built
with `SQLITE_USE_URI`). Measured in the test containers (`/proc/<auth-worker>/fdinfo`): with the old `vmail:mail` 0660
the auth worker held the file `O_RDWR` (flags `02500002`); with `root:mail` 0640 it holds it `O_RDONLY` (`02500000`)
on Dovecot 2.3 and 2.4. The file mode refuses the write open before SELinux is asked, so on an enforcing RHEL host
`dovecot_auth_t` causes no AVC denial on the `etc_t` file, and a compromised auth worker cannot change accounts.
Nothing else writes the file (the webmail does not; full backups restore it with its owner and mode).

On RHEL, `selinux.sh` (WP6) labels `/www` `var_t`, `/www/vmail` `mail_spool_t`, `postfixadmin.db` `etc_t`,
`/www/server` (DKIM) `var_t`, rspamd's Redis socket/data `redis_var_run_t`/`redis_var_lib_t`. The installer calls
`selinux_setup` before it starts the mail services (the folders it just created carry their parent's label until
then) and `selinux_relabel /www /run/neximus-rspamd-redis /var/lib/neximus-rspamd-redis` after. The agent runs
`restorecon` on a new mailbox's Maildir and, after **Mail → Import**, on the mailbox it imported into.

## How the panel works with it

- **Domains, mailboxes, aliases:** neximus-agent writes the SQLite database (`backend/crates/agent/src/mail.rs`). Postfix
  and dovecot read it on every lookup, so nothing is reloaded. The quota (`mailbox.quota`, bytes, 0 = unlimited) reaches
  dovecot as `quota_rule = *:bytes=<quota>`.
- **DKIM:** **Mail → DKIM** generates `default.private`/`default.pub` with `rspamadm dkim_keygen`, adds the domain to
  `dkim_signing.conf`, runs `rspamadm configtest` and reloads rspamd. Publish the record it shows.
- **Mail TLS:** **Mail → TLS** (MailSetCert) sets postfix's `smtpd_tls_cert_file`/`smtpd_tls_key_file` and writes
  `/etc/dovecot/conf.d/99-cockpit-ssl.conf`. `dovecot.conf` reads `conf.d/*-cockpit-*.conf` after its own
  `ssl_cert`, so the panel's choice wins, and running the installer again keeps it. The installer puts back its own
  certificate only when postfix has none, the package's snakeoil, or the installer's own.
- **Webmail filters:** ManageSieve already listens on 127.0.0.1:4190. The panel's ManageSieve action finds it working and
  only adds its own drop-in (`conf.d/95-cockpit-managesieve.conf`).
- **Spam:** the panel reads rspamd's history and statistics and sends "learn" requests through the controller with the
  password from `/etc/rspamd/local.d/worker-controller.inc`.

`/etc/neximus/agent.toml` is not changed. If it has `mail_db`, `vmail_dir` or `dkim_dir` lines pointing elsewhere, the
installer warns: remove them so the panel uses this server.

## DNS for each mail domain

Replace `mail.example.com` / `203.0.113.10` with your host name and IPv4 address.

| Record | Name | Value |
|---|---|---|
| A | `mail.example.com` | `203.0.113.10` |
| PTR (rDNS, set at the server provider) | `203.0.113.10` | `mail.example.com` |
| MX | `example.com` | `10 mail.example.com` |
| SPF (TXT) | `example.com` | `v=spf1 mx -all` (add other senders, e.g. `include:` of a newsletter service) |
| DKIM (TXT) | `default._domainkey.example.com` | the record from **Mail → DKIM** |
| DMARC (TXT) | `_dmarc.example.com` | `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com` (start with `p=none` while testing) |

The installer warns when the host name has no A record or when the PTR of its address is not the host name. Gmail,
Microsoft and others reject mail from addresses without a matching PTR. Many providers also block **outgoing port 25**:
check with `timeout 5 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' && echo open`, and if it is blocked, ask the
provider to open it (or relay through a smarthost with `relayhost`).

Do not use the mail host name itself (`mail.example.com`) as a mail domain: it is in postfix's `mydestination` (local
system mail).

## Differences from the aaPanel layout

These were found by testing the reference configuration on a real dovecot 2.3 / postfix 3.6 system:

- **Quota.** aaPanel's `'maildir:storage=' || quota AS quota` gives dovecot a quota root named `storage=<bytes>` with no
  limit, so quotas were never enforced. A `*:storage=N` rule would read N as KiB, 1024 times too much. The installer
  uses `'*:bytes=' || quota AS quota_rule`, and over-quota mail is refused with `552 5.2.2`.
- **465** has `smtpd_tls_wrappermode=yes`; aaPanel's smtps entry did not.
- **Alias domains and catch-all.** aaPanel relies on PostfixAdmin's "self" alias row for each mailbox, which the panel
  does not write. Without it, `user@<alias domain>` is accepted and then bounced over LMTP ("User doesn't exist"), and a
  catch-all alias swallows the mail of existing mailboxes. Two more lookup tables (above) fix both.
- **Lookups through `proxy:sqlite:`**, so chrooted postfix daemons never open the database file themselves.
- **No plain-text logins** over unencrypted connections (`disable_plaintext_auth = yes`, `ssl = required`; loopback, such
  as the webmail on 127.0.0.1, is still allowed). SMTP AUTH is offered only after STARTTLS (`smtpd_tls_auth_only`).
- **The rspamd controller** needs its password from everyone (`secure_ip = null`), because on a hosting server every
  website can connect to 127.0.0.1. Its Redis is private for the same reason. The imapsieve learn scripts post the
  message to the controller (`/learnspam`, `/learnham`) with curl, which reads the password from a file: `rspamc -P`
  would show it to every local user in the process list.
- rspamd's milter removes an `X-Spam` header the sender put in the message, so outsiders cannot push mail into Junk.
- `dovecot auth-worker` runs as `vmail`, not root.

## Files

| Path | What |
|---|---|
| `/etc/neximus/mail-server.conf` | marker: this mail server was set up by the installer (host name, paths) |
| `/etc/postfix/main.cf`, `master.cf` | changed with `postconf`; originals in `*.cockpit-orig` |
| `/etc/postfix/sqlite_*.cf` | lookup tables (0640 `root:postfix`) |
| `/etc/dovecot/dovecot.conf` | written whole; original in `dovecot.conf.cockpit-orig`. Local additions go in `/etc/dovecot/local.conf` (read last) |
| `/etc/dovecot/dovecot-sql.conf.ext` | login and user queries (0640 `root:dovecot`; Dovecot 2.3 only, 2.4 has them in `dovecot.conf`) |
| `/etc/dovecot/sieve/`, `/etc/dovecot/sieve-pipe/` | global Sieve scripts (compiled with `sievec`) and the rspamd learn scripts |
| `/etc/dovecot/rspamd-controller.header` | controller password for the learn scripts (0400, owner `vmail`) |
| `/etc/rspamd/local.d/*.inc`, `*.conf` | worker addresses, controller password (0640 `root:_rspamd`), Redis, Bayes, headers, DKIM |
| `/etc/rspamd/override.d/worker-controller.inc` | `secure_ip = null` |
| `/etc/redis/rspamd.conf` (RHEL, Arch: `/etc/rspamd/neximus-redis.conf`), `/etc/systemd/system/neximus-rspamd-redis.service` | rspamd's Redis; data in `/var/lib/neximus-rspamd-redis` |
| `/etc/ssl/cockpit-mail/` | self-signed certificate |
| `/etc/fail2ban/jail.d/neximus-mail.local` | mail jails (only when fail2ban is installed and the panel has not written its own) |

Files marked "Managed by Neximus Cockpit" are rewritten by the next run. Put your own changes in `/etc/dovecot/local.conf`,
new files under `/etc/rspamd/local.d/`, or postfix settings the installer does not set.

## Troubleshooting

- Logs: `journalctl -u postfix@- -u dovecot -u neximus-rspamd-redis` (RHEL / Arch: `-u postfix`), `/var/log/rspamd/rspamd.log`, installer log
  `/var/log/neximus-install.log`.
- Login test: `doveadm auth test user@example.com`. Lookup: `doveadm user user@example.com`, `doveadm quota get -u user@example.com`.
- Postfix tables: `postmap -q user@example.com proxy:sqlite:/etc/postfix/sqlite_virtual_mailbox_maps.cf`.
- rspamd: `rspamadm configtest`; the web interface is only on 127.0.0.1:11334 (use an SSH tunnel), and its password is in
  `/etc/rspamd/local.d/worker-controller.inc`.
- Queue: `postqueue -p` (or **Mail → Queue** in the panel).
- Full backups include `/etc/postfix`, `/etc/dovecot`, `/etc/rspamd`, `/etc/redis`, the DKIM folder, the mailboxes and the
  database. After `restore-server.sh`, run `install.sh --only-mail` once to recreate `neximus-rspamd-redis.service` and
  the self-signed certificate if they are missing.

## Tests

`install.sh --only-mail` was tested in throwaway systemd containers (Ubuntu 22.04 and Debian 12): delivery on port 25
into `/www/vmail/<domain>/<local>/new`, aliases, alias domains, catch-all, `+` addresses, IMAP/POP3 logins (plain-text
refused without TLS from another host), 587 requiring STARTTLS and authentication, 465, open-relay refusal, quota
enforcement, the rspamd milter (GTUBE rejected, `X-Spam: Yes` → Junk, a sender's own `X-Spam` header removed),
imapsieve learning, DKIM signatures verified against the published key, the real `neximus-agent` mail operations
(domains, mailboxes, aliases, DKIM, TLS status, MailSetCert, ManageSieve, rspamd statistics), three runs in a row
(the third changed no file and restarted nothing), and a reboot.

The RHEL / Arch port (WP11) was tested the same way in systemd containers of Rocky Linux 8 and 9, AlmaLinux 10 and
Arch (Dovecot 2.4.5): `install.sh --only-mail` twice (the second run started and restarted nothing), delivery on port 25
and through an alias, the rspamd milter scanning every message, IMAPS logins (wrong password refused), 587 refusing
mail without AUTH and with a wrong password, relay refused from a non-loopback address, DKIM signatures after
`neximus-agent op '{"op":"mail_dkim",...}'`, imapsieve learning (copy to Junk → rspamd controller), quota from the
database, `MailSetCert` + `MailTlsStatus`, `WebmailManageSieve` and a `MailImport` over IMAPS with certificate
verification (CA bundle file on RHEL, hashed folder on Arch). Ubuntu 22.04 was re-tested with the panel installed first
(`scenarios/install` + `scenarios/mail`): the `sievec` failure below is fixed. Not testable in containers: SELinux in
enforcing mode (Docker hosts have SELinux off; the labels are set but no AVC was observed), firewalld filtering.

`sievec` is run as `sievec -c /etc/dovecot/dovecot.conf`: without `-c` it asks a running dovecot's config service,
which on Ubuntu 22.04 still had the package's configuration (apt's postinst had started it despite `policy-rc.d`), so
`vnd.dovecot.pipe` / `imapsieve` were "unknown Sieve capability".
