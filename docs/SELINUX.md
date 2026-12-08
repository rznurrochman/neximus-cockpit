# SELinux (RHEL family)

On Rocky Linux / AlmaLinux / RHEL 8, 9, 10 and CentOS Stream 9, 10, SELinux stays **enforcing**. Neximus Cockpit
gives its folders the right labels, labels the ports its web servers listen on, turns on a few booleans and installs
a small policy module. Debian/Ubuntu and Arch have no SELinux by default: there, none of this runs.

| Piece | File |
|---|---|
| install-time setup, status, relabel | `scripts/lib/selinux.sh` (install.sh calls `selinux_setup`) |
| policy module (CIL, no `selinux-policy-devel` needed) | `packaging/selinux/neximus.cil`, installed as module `neximus` (copy in `/usr/local/share/neximus/selinux/`) |
| runtime (agent) | `backend/crates/agent/src/selinux.rs`: `relabel`, `relabel_created`, `copy_label`, `ensure_http_port`, `status` |

## What is labeled

File contexts (`semanage fcontext`; the same table is in `selinux.sh` and `selinux.rs`, a unit test keeps them equal):

| Path | Type | Why |
|---|---|---|
| `/var/www/users(/.*)?` | `httpd_sys_content_t` | tenants' homes: nginx/PHP read, nothing writes |
| `/var/www/users/[^/]+/sites(/.*)?` | `httpd_sys_rw_content_t` | websites: PHP may write (uploads, updates, caches) |
| `/var/www/users/[^/]+/tmp(/.*)?` | `httpd_sys_rw_content_t` | PHP sessions, upload_tmp_dir, sys_temp_dir |
| `/var/www/users/[^/]+/logs(/.*)?` | `httpd_log_t` | nginx and PHP error logs of the sites |
| `/var/lib/neximus/acme(/.*)?` | `httpd_sys_content_t` | HTTP-01 challenges served by nginx |
| `/etc/neximus/ssl(/.*)?` | `cert_t` | imported certificates, Pure-FTPd/mail certificates |
| `/run/php(/.*)?` | `httpd_var_run_t` | the panel's PHP-FPM pool sockets |
| `/run/neximus-apps(/.*)?` | `httpd_var_run_t` | app sites listening on a Unix socket |
| `/www` | `var_t` | mail on the aaPanel layout (same on every family) |
| `/www/vmail(/.*)?` | `mail_spool_t` | Maildirs (Dovecot) |
| `/www/vmail/postfixadmin\.db` | `etc_t` | account database, read by Postfix (proxymap) and Dovecot auth |
| `/www/server(/.*)?` | `var_t` | DKIM keys (rspamd runs unconfined) |
| `/run/neximus-rspamd-redis(/.*)?` | `redis_var_run_t` | rspamd's own Redis/Valkey socket |
| `/var/lib/neximus-rspamd-redis(/.*)?` | `redis_var_lib_t` | its data |

Rules under `/run` are stored the way the policy's equivalence wants: EL8/EL9 say `/run = /var/run` (rules are
written `/var/run/...`), EL10 says `/var/run = /run` (written `/run/...`). `matchpathcon` gives the same answer for
both spellings.

Labeled by the distribution already (only `restorecon`): `/etc/nginx/**` (`httpd_config_t`, includes
`/etc/nginx/neximus`), `/var/log/nginx/**` (`httpd_log_t`), `/var/cache/nginx` (`httpd_cache_t`), `/etc/letsencrypt`
(`cert_t`), `/etc/neximus` and `/etc/pure-ftpd` (`etc_t`), `/var/lib/neximus` (`var_lib_t`: panel state, never served),
binaries in `/usr/local/bin` (`bin_t`: panel, agent and webmail run as `unconfined_service_t`, no policy needed).
Remi's SCL PHP (`/opt/remi/phpXY/root`, `/etc/opt/remi/phpXY`, `/var/opt/remi/phpXY`) gets its labels from Remi's
own equivalence rules (`/opt/remi/php83/root = /` ...: `php-fpm` is `httpd_exec_t`, so PHP runs as `httpd_t`);
`selinux_setup` adds them again if a Remi package was installed while the SELinux tools were missing.

Ports (`semanage port`): the panel's HTTPS port (`--panel-port`, default 7843) and 8081 (Apache behind nginx; the
stock type of 8081 is `transproxy_port_t`) get `http_port_t`. The API (7800) and webmail (7810) are only connected
to (boolean below); OpenLiteSpeed runs unconfined; Pure-FTPd's passive range 39000-40000 lies in `ephemeral_port_t`,
which `ftpd_t` may bind without a boolean.

Booleans (persistent):

| Boolean | Why |
|---|---|
| `httpd_can_network_connect` | nginx → API, webmail, app sites, containers, Apache/OLS; PHP → HTTP APIs (WordPress updates), databases over TCP |
| `httpd_can_sendmail` | PHP `mail()` (sendmail/postdrop) |
| `httpd_setrlimit` | nginx/PHP-FPM raising their own limits (worker_rlimit_nofile, rlimit_files) |
| `ftpd_full_access` | Pure-FTPd (`ftpd_t`, EPEL `pure-ftpd-selinux`) writes in `/var/www/users/*/sites` |

Left off on purpose: `httpd_can_network_connect_db` (covered by `httpd_can_network_connect`), `httpd_unified` (write
access only where labeled rw), `httpd_execmem` (PHP runs without JIT on SELinux hosts: `pcre.jit = 0`,
`opcache.jit = off` in the panel's PHP drop-in), `ftpd_use_passive_mode` (not needed, see ports).

Module `neximus` (`packaging/selinux/neximus.cil`), only what no boolean or label can express:

- `allow httpd_t unconfined_service_t:unix_stream_socket connectto`: nginx → app sites on a Unix socket (apps run
  from units in `/etc/systemd/system` with a `bin_t`/`usr_t` program, i.e. as `unconfined_service_t`);
- `allow dovecot_auth_t mail_spool_t:dir { getattr search }`: Dovecot's auth workers reach
  `/www/vmail/postfixadmin.db`; the stock policy lets only `dovecot_t` pass through `mail_spool_t` folders.

New rules only from denials seen on a real enforcing host (`ausearch -m AVC,USER_AVC`), never from
`audit2allow -a` wholesale.

Docker: Docker CE keeps `selinux-enabled: false`, so bind mounts need no `:z`. nginx never serves files from Docker
volumes; containers are reached over TCP (`httpd_can_network_connect`).

## Commands

```sh
sudo bash scripts/lib/selinux.sh status        # mode, missing rules/ports/booleans, module, mislabeled files (exit 1 = problem)
sudo bash scripts/lib/selinux.sh setup         # idempotent; --panel-port N, --dry-run
sudo bash scripts/lib/selinux.sh plan          # the semanage import lines still needed
sudo bash scripts/lib/selinux.sh relabel PATH  # restorecon -RF
```

`setup` collects every missing rule, port and boolean into one `semanage import` (one policy rebuild), installs the
module only when it differs from the installed one (`semodule -c -E neximus` gives the CIL back unchanged), then runs
`restorecon -RF` on the panel's trees and `restorecon -R` on the system trees it writes into. With SELinux disabled it
still stores everything (it applies after enabling: `SELINUX=enforcing` in `/etc/selinux/config`,
`touch /.autorelabel`, reboot). It never switches SELinux off or to permissive.

## Runtime: keeping labels right

A new file takes its folder's label: uploads, the editor, nginx/PHP logs, Maildirs need nothing. A **rename** or a
`cp -a` keeps the label of where the file came from, and a folder created with its parents takes its parent's label
instead of the one its path should have. The agent therefore:

- `fsx::ensure_dir`: relabels the folders it creates (`selinux::relabel_created`, synchronous; e.g.
  `/var/lib/neximus/acme`, `/var/www/users/<u>/logs`);
- `fsx::write_atomic`: the temporary file gets the label of the file it replaces (`selinux::copy_label`), so a
  rewritten config keeps a label set on purpose;
- `selinux::relabel(path)` (`restorecon -R -F`) after: file manager rename/copy/extract/mkdir and site folders
  (`files.rs`), tenant creation (`tenants.rs`), site ownership transfer (`transfer.rs`).

`relabel` is a no-op off the RHEL family, with SELinux disabled, for a missing path, for a path with a symlinked
component (restorecon resolves symlinks: a tenant could swap a folder for a link to `/`), for `/`, top-level folders
and `/proc`, `/sys`, `/dev`. It never fails the operation; problems go to the agent's journal. Residual risk: a tenant
who swaps a folder for a symlink in the instant between the check and `restorecon` makes it reset labels elsewhere to
the policy defaults (no access is granted by that).

### Call sites other modules must add

Code that moves or unpacks files into a labeled tree calls `crate::fsx::selinux::relabel(path).await` (or
`crate::selinux::relabel` once `main.rs` declares the module) on the destination when the work is done:

| Module | Where |
|---|---|
| `fullbackup.rs` | after a site / home / `/etc/...` / mail restore (tar -x into place), on each restored root |
| `backup.rs` | after restoring a site backup into `sites/<site>` |
| `wordpress.rs`, `extras/apps.rs` | after unpacking WordPress/Laravel/app downloads into the site folder; after staging clones |
| `certs.rs` | after an import into `/etc/neximus/ssl/<name>` (renamed from a staging folder) |
| `apprun.rs` | after build/deploy steps that move a release folder into the site |
| `mail.rs`, `mailops.rs`, `extras/mailx.rs` | after a mailbox import/restore/migration into `/www/vmail` |
| `web.rs` (`bootstrap --panel-port N`) | `selinux::ensure_http_port(N)` before nginx reloads with the new port |
| `scripts/lib/migrate-lib.sh`, `migrate-*.sh` | `selinux_relabel "$SITES_DIR"` (or `restorecon -RF`) after copying sites |
| `scripts/lib/mail-install.sh` | `selinux_relabel /www /run/neximus-rspamd-redis /var/lib/neximus-rspamd-redis` after creating them (or `selinux_setup` again) |

## Diagnosing a denial

```sh
ausearch -m AVC,USER_AVC -ts recent             # or -ts boot / -ts today
ausearch -m AVC -ts recent | audit2why          # which boolean or label would allow it
journalctl -t setroubleshoot                     # if setroubleshoot-server is installed: plain-language advice
matchpathcon -V /var/www/users/budi/sites/blog   # is the label what the policy says?
ls -Z /var/www/users/budi/sites/blog             # current label
restorecon -RFv /var/www/users/budi/sites/blog   # fix labels (prints what it changes)
semanage fcontext -l -C ; semanage port -l -C ; semanage boolean -l -C   # the panel's local changes
semodule -l | grep neximus
```

Typical cases:

| Symptom | Likely cause | Fix |
|---|---|---|
| nginx 403 on a site, AVC `read` on `var_lib_t` / `admin_home_t` / `user_tmp_t` | files moved in with `mv` from elsewhere | `restorecon -RF <site folder>` |
| PHP cannot write uploads/cache, AVC `write` on `httpd_sys_content_t` | file outside `sites/` or `tmp/` (e.g. home root) | move it under `sites/`, or `semanage fcontext -a -t httpd_sys_rw_content_t '<path>(/.*)?'` + restorecon |
| 502 from nginx to an app or the API, AVC `name_connect` | `httpd_can_network_connect` off | `setsebool -P httpd_can_network_connect 1` (or `selinux.sh setup`) |
| 502 to an app socket, AVC `connectto` on `unconfined_service_t` | module missing | `selinux.sh setup` |
| nginx does not start on the panel port, AVC `name_bind` | port not `http_port_t` | `semanage port -a -t http_port_t -p tcp <port>` |
| PHP `mail()` fails, AVC on `sendmail_exec_t` / `postdrop` | `httpd_can_sendmail` off | `setsebool -P httpd_can_sendmail 1` |
| `preg_*` returns false, AVC `execmem` | PCRE JIT on | the panel's PHP drop-in sets `pcre.jit=0`; do not enable `httpd_execmem` |
| FTP upload refused, AVC for `ftpd_t` | `ftpd_full_access` off | `setsebool -P ftpd_full_access 1` |

Permissive for one domain while investigating (never for the whole system): `semanage permissive -a httpd_t`,
afterwards `semanage permissive -d httpd_t`.

## Verifying on a VM (containers have no SELinux of their own)

Run the full install scenario on an enforcing VM (Rocky/Alma 8, 9, 10, CentOS Stream 10), then:

```sh
getenforce                                          # Enforcing
bash scripts/lib/selinux.sh status                  # exit 0
for p in /var/www/users/*/sites /var/www/users/*/logs /var/www/users/*/tmp /var/lib/neximus/acme /etc/neximus/ssl \
         /run/php /run/neximus-apps /www/vmail /www/vmail/postfixadmin.db /www/server; do
    [ -e "$p" ] && matchpathcon -V "$p"; done        # every line "verified"
ausearch -m AVC,USER_AVC -ts boot                   # empty (the gate)
```
