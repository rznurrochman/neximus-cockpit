# Neximus Cockpit — HTTP API contract

The SvelteKit SPA and the Rust API agree on this file. JSON everywhere; times are unix seconds.

## Conventions

- Base path `/api`. The SPA is served by the same binary at `/` (fallback `index.html`).
- **Auth:** `Authorization: Bearer <access_token>` (JWT HS256, 15 min). The refresh token is an httpOnly cookie
  `cockpit_rt` (path `/api/auth`, 14 days, rotated on every refresh). WebSockets pass the access token as
  `?token=<access_token>` (browsers cannot set headers on WebSocket).
- **Errors:** non-2xx with `{"error": "Human readable message"}`. 401 = log in again (SPA tries `/api/auth/refresh`
  once first), 403 = feature not allowed / not owner, 404, 409 conflict (name taken), 422 validation, 429 rate limit.
- **Ownership:** every resource has `owner_id` and `owner` (username). Users see their own; admins see all and may pass
  `?owner_id=` on lists and `owner_id` in create bodies.
- **Long tasks** (certificates, image pulls, apt, stack up, backups) answer `202 {"job_id": "..."}`; poll
  `GET /api/jobs/{id}?since=N` → `{"id","kind","status":"running|done|error","lines":[...],"next":N,"error":null,"result":{}}`.
- Feature gates (403 when off, admins always pass): web hosting `can_manage_web_hosting`, proxies/SSL/Cloudflare
  `can_manage_proxy_ssl`, databases `can_manage_dbms`, FTP `can_manage_ftp`, docker `can_manage_docker`, files
  `can_manage_files`, terminal `can_use_terminal`, cron `can_manage_cron`, backups `can_manage_backups`, mail
  `can_manage_mail`. Admin-only: `/api/admin/*`, services, packages, firewall, settings, system update.

## Shapes

```ts
type Permissions = {
  can_manage_web_hosting: boolean; can_manage_ftp: boolean; can_manage_dbms: boolean; can_manage_docker: boolean;
  can_manage_proxy_ssl: boolean; can_manage_files: boolean; can_use_terminal: boolean; can_manage_cron: boolean;
  can_manage_backups: boolean; can_manage_mail: boolean;
  max_websites: number; max_databases: number; max_ftp_accounts: number; max_containers: number; max_mail_domains: number;
  docker_cpu_limit: number; docker_mem_limit_mb: number; disk_quota_mb: number;
};
type User = { id: number; username: string; email: string|null; role: 'admin'|'user'; active: boolean;
  totp_enabled: boolean; created_at: number; last_login_at: number|null; permissions: Permissions };
type Usage = { websites: number; databases: number; ftp_accounts: number; containers: number; mail_domains: number; disk_mb: number };

type PhpSettings = { upload_max_mb: number; memory_limit_mb: number; max_execution_time: number; max_children: number;
  display_errors: boolean; open_basedir: boolean };
type Website = { id; owner_id; owner; name; kind: 'static'|'php'; domains: string[]; web_root: string;
  php_version: string|null; preset: 'none'|'spa'|'laravel'|'wordpress'|'codeigniter'|'drupal'|'joomla';
  php: PhpSettings; cert_id: number|null; cert_name: string|null; force_https; http2; hsts; rewrite: string;
  client_max_body_mb: number|null; enabled: boolean; source: 'panel'|'aapanel'; path: string; created_at; updated_at };
type ProxyHost = { id; owner_id; owner; name; domains: string[]; target_kind: 'port'|'container'; scheme: 'http'|'https';
  upstream_host: string; upstream_port: number; container_name: string|null; container_port: number|null;
  websocket; block_exploits; cert_id; cert_name; force_https; http2; hsts; client_max_body_mb; cf_config_id: number|null;
  cf_proxied: boolean; enabled; source; created_at; updated_at };
type Certificate = { id; owner_id; owner; name; domains: string[]; kind: 'letsencrypt'|'custom'; challenge: 'http01'|'dns01'|null;
  cf_config_id; expires_at: number|null; status: 'pending'|'valid'|'expired'|'error'; last_error: string|null; auto_renew: boolean;
  used_by: {type:'website'|'proxy', id:number, name:string}[] };
type CloudflareConfig = { id; owner_id; owner; label; account_id: string|null; created_at; token_hint: string /* "…a1b2" */ };
type Database = { id; owner_id; owner; engine: 'mariadb'|'postgres'; name; note; size_bytes: number|null; users: {id, username, privileges}[]; created_at };
type DbUser = { id; owner_id; owner; engine; username; host; grants: {database_id, database, privileges:'all'|'readwrite'|'readonly'}[]; created_at };
type FtpAccount = { id; owner_id; owner; login; dir; enabled; note; created_at };
type CronJob = { id; owner_id; owner; name; schedule; command; enabled; created_at; next_runs: number[] };
type Backup = { id; owner_id; owner; kind: 'site'|'database'|'stack'|'files'; target_id; target_name; file_name; size; status; error; created_at };
type Job = { id: string; kind: string; status: 'running'|'done'|'error'; lines: string[]; next: number; error: string|null; result: any };
```

## Auth & account

| Method | Path | Body → Answer |
|---|---|---|
| POST | `/api/auth/login` | `{username, password, totp?}` → `{access_token, expires_in, user: User}` (+ cookie). `{"totp_required":true}` with 401 when 2FA code missing |
| POST | `/api/auth/refresh` | (cookie) → `{access_token, expires_in, user}` |
| POST | `/api/auth/logout` | → 204 |
| GET | `/api/auth/me` | → `{user: User, usage: Usage}` |
| PUT | `/api/account/password` | `{current, new}` → 204 |
| POST | `/api/account/totp/setup` | → `{secret, otpauth_url}` |
| POST | `/api/account/totp/enable` | `{code}` → 204 |
| POST | `/api/account/totp/disable` | `{code}` → 204 |
| GET | `/api/account/sessions` | → `[{id, created_at, user_agent, ip, current}]`; DELETE `/api/account/sessions/{id}` |

## System & dashboard

| Method | Path | |
|---|---|---|
| GET | `/api/system/info` | `{hostname, os, kernel, uptime, cpu_model, cores, versions: {nginx, php: string[], mariadb, postgres, pure_ftpd, docker, certbot}, public_ipv4, public_ipv6, panel_version}` |
| GET | `/api/system/stats` | `Stats` (below) |
| WS | `/api/ws/stats` | pushes `Stats` every 2 s |
| GET | `/api/dashboard` | `{stats: Stats, usage: Usage, counts: {websites, proxies, certificates, databases, ftp, containers_running, containers_total, stacks, cron}, expiring_certs: Certificate[], services: Service[] /* admin */}` |
| GET | `/api/system/platform` (any signed-in user) | `PlatformInfo` (docs/PLATFORMS.md "Wire contracts"): `{family: 'debian'\|'rhel'\|'arch', id, id_like, version_id, major, codename, stream, pretty, supported, unsupported_reason, pkg: 'apt'\|'dnf'\|'pacman', firewall: 'ufw'\|'firewalld', auto_updates: 'unattended'\|'dnf_automatic'\|'notify_only', php, ftp, web_user, selinux_applicable, features: {feature: boolean}, units: {logical: unit}, php_versions: string[], facts: {systemd, selinux, cgroup_v2, php_slots, kernel}\|null}` |
| GET | `/api/system/services` (admin) | `Service[] = {name, label, active: 'active'|'inactive'|'failed'|'missing', enabled: boolean, controllable: boolean}` |
| POST | `/api/system/services/{name}/{start\|stop\|restart\|reload\|enable\|disable}` (admin) | → 204 |
| POST | `/api/system/packages` (admin) | `{component: {name:'php', version:'8.3'} \| {name:'mariadb'} ...}` → `{job_id}` |
| POST | `/api/system/update` (admin) | `{upgrade: boolean}` → `{job_id}` |
| GET | `/api/jobs/{id}?since=N` | `Job` |

`Stats = {time, cpu: {pct, cores: number[]}, mem: {total, used, available, cached, pct}, swap: {total, used, pct}, load: [l1,l5,l15], uptime, net: {rx_rate, tx_rate}, disk_io: {read_rate, write_rate}, disks: [{mount, fs, total, used, pct}]}` (bytes, bytes/s).

## Admin: users

| Method | Path | |
|---|---|---|
| GET | `/api/admin/users` | `(User & {usage: Usage})[]` |
| POST | `/api/admin/users` | `{username, email?, password, role, permissions?: Partial<Permissions>}` → `User` (creates the Linux user) |
| GET/PUT/DELETE | `/api/admin/users/{id}` | PUT `{email?, role?, active?}`; DELETE `?remove_files=true` |
| PUT | `/api/admin/users/{id}/permissions` | `Partial<Permissions>` → `User` |
| POST | `/api/admin/users/{id}/password` | `{password}` → 204 |
| GET | `/api/admin/audit?limit=&before=&user_id=&action=` | `[{id, user_id, username, action, target, detail, ip, created_at}]` |
| GET/PUT | `/api/admin/settings` | `{panel_name, letsencrypt_email, public_ipv4, public_ipv6, default_php, backup_keep_days, ...}` |

## Websites

| Method | Path | |
|---|---|---|
| GET | `/api/websites` | `Website[]` |
| POST | `/api/websites` | `{name, kind, domains, web_root?, php_version?, preset?, php?, owner_id?, ssl?: {issue: true, challenge: 'http01'\|'dns01', cf_config_id?}, dns?: {cf_config_id, proxied}}` → `Website` (`job_id` field when a cert was requested) |
| GET/PUT/DELETE | `/api/websites/{id}` | PUT takes the same fields; DELETE `?remove_files=true` |
| POST | `/api/websites/{id}/enable` · `/disable` | → `Website` |
| GET | `/api/websites/{id}/config` | `{text}` (nginx file as written) |
| GET | `/api/websites/{id}/logs?kind=access\|error\|php&lines=200` | `{text}` |
| GET | `/api/php/versions` | `{installed: string[], available: string[]}` |
| GET | `/api/websites/rewrite-templates` | `{name: text}` |

## Reverse proxy, SSL, Cloudflare

| Method | Path | |
|---|---|---|
| GET/POST | `/api/proxies` | POST `{name, domains, target_kind, scheme?, upstream_host?, upstream_port?, container_name?, container_port?, websocket?, block_exploits?, force_https?, http2?, hsts?, client_max_body_mb?, ssl?: {issue, challenge, cf_config_id?}, dns?: {cf_config_id, proxied}, owner_id?}` |
| GET/PUT/DELETE | `/api/proxies/{id}` | |
| GET | `/api/proxies/targets` | containers the user may target: `[{container: name, owner, ports: [{private, public, ip}], ip}]` |
| GET | `/api/certificates` | `Certificate[]` |
| POST | `/api/certificates` | `{name?, domains, challenge, cf_config_id?}` → `{certificate, job_id}` |
| POST | `/api/certificates/import` | `{name, cert_pem, key_pem}` → `Certificate` |
| POST | `/api/certificates/{id}/renew` | → `{job_id}` |
| PUT | `/api/certificates/{id}` | `{auto_renew}` |
| DELETE | `/api/certificates/{id}` | 409 when used |
| GET/POST | `/api/cloudflare` | POST `{label, api_token}` (verified first) → `CloudflareConfig` |
| DELETE | `/api/cloudflare/{id}` | |
| GET | `/api/cloudflare/{id}/zones` | `[{id, name, status, name_servers}]` |
| POST | `/api/cloudflare/{id}/zones` | `{name}` → zone (adds a zone to the account) |
| GET | `/api/cloudflare/{id}/zones/{zone}/records` | `[{id, type, name, content, proxied, ttl, comment}]` |
| POST | `/api/cloudflare/{id}/zones/{zone}/records` | `{type, name, content, proxied, ttl}` |
| PUT/DELETE | `/api/cloudflare/{id}/zones/{zone}/records/{rid}` | |

## Databases

| Method | Path | |
|---|---|---|
| GET | `/api/databases` | `Database[]` |
| POST | `/api/databases` | `{engine, name, user?: {username, password?}, owner_id?}` → `{database, user?, password?}` (password shown once if generated) |
| DELETE | `/api/databases/{id}` | |
| GET | `/api/databases/{id}/tables` | `[{name, rows, size_bytes}]` |
| POST | `/api/databases/{id}/query` | `{sql, limit?: 1000}` → `{results: [{columns: string[], rows: any[][], affected: number|null, truncated: boolean}], elapsed_ms}` |
| POST | `/api/databases/{id}/backup` | → `{job_id}` (creates a `Backup`) |
| POST | `/api/databases/{id}/import` | multipart `file` (.sql / .sql.gz) → `{job_id}` |
| GET/POST | `/api/database-users` | POST `{engine, username, password?, grants: [{database_id, privileges}]}` |
| PUT | `/api/database-users/{id}` | `{password?, grants?}` |
| GET | `/api/database-users/{id}/password` | `{password}` |
| DELETE | `/api/database-users/{id}` | |
| GET | `/api/databases/engines` | `[{engine, installed, running, version}]` |

## FTP

`GET/POST /api/ftp` (POST `{login, password, dir, owner_id?}`), `PUT /api/ftp/{id}` (`{password?, dir?, enabled?, note?}`), `DELETE /api/ftp/{id}`. Response `FtpAccount`. `GET /api/ftp/info` → `{host, port: 21, passive_ports: "39000-40000"}` (the passive range the server announces and the firewall opens; the same range on every family since the RHEL/Arch port, also Debian).

## Files (root = the user's home; admins may pass `scope=server` for `/`)

| Method | Path | |
|---|---|---|
| GET | `/api/files?path=` | `{path, entries: [{name, kind: 'file'|'dir'|'link', size, mode: '0644', mtime, owner, target?}]}` |
| GET | `/api/files/content?path=` | `{path, content, size, binary: boolean}` (≤ 5 MB, text) |
| PUT | `/api/files/content` | `{path, content}` |
| POST | `/api/files/mkdir` · `/delete` · `/rename` · `/copy` · `/chmod` · `/extract` · `/compress` | `{path}` · `{paths}` · `{from,to}` · `{from,to}` · `{path,mode,recursive}` · `{path,dest}` · `{paths,dest,format:'zip'|'tar_gz'|'tar_zst'}` |

`/extract` handles `.zip`, `.7z`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, as the owner's Linux user. A `.7z`
is listed first and refused when an entry has an absolute path, a `..` component, a symlink or a device/fifo/socket
entry; password-protected archives are refused. 7-Zip (`7zip`; EPEL 8: `p7zip p7zip-plugins`) is installed on first use.
| POST | `/api/files/upload?path=dir` | multipart, one or more `file` parts |
| GET | `/api/files/download?path=` | the file (attachment) |

## Terminal

`WS /api/ws/terminal?token=&cols=&rows=` (`scope=server` for admins = root shell). Client → `{"t":"in","d":"..."}`,
`{"t":"resize","cols":N,"rows":N}`; server → `{"t":"out","d":"..."}`, `{"t":"exit"}`.

## Docker

| Method | Path | |
|---|---|---|
| GET | `/api/docker/info` | `{version, containers, running, images, volumes, ...}` |
| GET | `/api/docker/containers` | `[{id, name, image, state, status, created, ports: [{private, public, type, ip}], owner, stack, cpu_pct?, mem?}]` |
| POST | `/api/docker/containers` | `{name, image, ports: [{host, container, proto}], env: string[], volumes: [{source, target, readonly}], restart: 'no'|'always'|'unless-stopped'|'on-failure', cpus?, memory_mb?, command?, network?}` → `{id}` |
| GET | `/api/docker/containers/{id}` | inspect JSON (owner-filtered) |
| POST | `/api/docker/containers/{id}/{start\|stop\|restart\|kill\|pause\|unpause}` | 204 |
| DELETE | `/api/docker/containers/{id}?force=true&volumes=false` | |
| WS | `/api/ws/docker/containers/{id}/logs?tail=200&timestamps=false` | server → `{"t":"out","d":"..."}` |
| WS | `/api/ws/docker/containers/{id}/stats` | server → `{cpu_pct, mem_used, mem_limit, mem_pct, net_rx, net_tx, blk_read, blk_write, pids}` |
| WS | `/api/ws/docker/containers/{id}/exec?cmd=/bin/sh&cols=&rows=` | terminal protocol |
| GET | `/api/docker/images` · POST `/api/docker/images/pull` `{image}` → `{job_id}` · DELETE `/api/docker/images/{id}?force=` · POST `/api/docker/images/prune` |
| GET | `/api/docker/volumes` · POST `{name}` · DELETE `/{name}` · POST `/prune` |
| GET | `/api/docker/networks` · POST `{name, driver?}` · DELETE `/{id}` |
| GET/POST | `/api/docker/stacks` | POST `{name, compose, env?}` → stack; list: `[{id, name, owner, dir, external, status: 'running'|'partial'|'stopped', services: [{name, container, state}]}]` |
| GET/PUT/DELETE | `/api/docker/stacks/{id}` | GET → `{stack, compose, env}`; PUT `{compose, env?}` (validated) |
| POST | `/api/docker/stacks/{id}/{up\|down\|restart\|pull}` | → `{job_id}` |

Tenant rules on containers/stacks: no `privileged`, `cap_add`, `devices`, host network/pid/ipc, docker.sock, or bind
mounts outside `/var/www/users/<owner>/`; CPU/memory limits from `Permissions`; `cockpit.owner` label added.

## Cron

`GET/POST /api/cron` (POST `{name, schedule, command, enabled?}`), `PUT/DELETE /api/cron/{id}`, `POST /api/cron/{id}/run` → `{job_id}`.

## Backups

`GET /api/backups`, `POST /api/backups` `{kind, target_id}` → `{job_id}`, `GET /api/backups/{id}/download`,
`POST /api/backups/{id}/restore` → `{job_id}`, `DELETE /api/backups/{id}`;
`GET/POST /api/backups/schedules` (`{kind, target_id, schedule, keep}`), `DELETE /api/backups/schedules/{id}`.

## Mail (postfix + dovecot)

| Method | Path | |
|---|---|---|
| GET | `/api/mail` | `{installed: boolean, domains: [{domain, owner, active, mailboxes, aliases, quota_mb, mailbox_quota_mb, dns: {mx, spf, dkim, dmarc}}]}` |
| POST/PUT/DELETE | `/api/mail/domains[/{domain}]` | `{domain, active?, quota_mb?, mailbox_quota_mb?}` |
| GET | `/api/mail/domains/{domain}/mailboxes` | `[{address, full_name, quota_mb, used_bytes, active}]` |
| POST/PUT/DELETE | `/api/mail/mailboxes[/{address}]` | `{address, password?, full_name, quota_mb, active}` |
| GET | `/api/mail/domains/{domain}/aliases` · POST/PUT/DELETE `/api/mail/aliases[/{address}]` | `{address, goto: string[], active}` |
| GET | `/api/mail/domains/{domain}/dns` | records to publish: `[{type, name, content, present: boolean}]` |

## Firewall (admin)

`GET /api/firewall` → `{installed, active, rules: [{number, id?, to, action, from, comment}], backend: 'ufw'|'firewalld',
supports_limit: boolean, zone?: string}` (`zone` and the rule `id` only on firewalld; `supports_limit` false on firewalld, so the UI
hides `limit`),
`POST /api/firewall/rules` `{action: 'allow'|'deny'|'limit', port, proto: 'tcp'|'udp'|'any', from?, comment?}`,
`DELETE /api/firewall/rules/{number}?id=<rule id>` (`id` optional, from the listing: firewalld refuses a stale number whose rule
changed meanwhile; old clients that send only the number keep working), `POST /api/firewall/enable` `{enabled}`.

---

# Phase 2 additions

## WAF & Fail2ban (`routes/security.rs`)

Types (Rust: `cockpit_proto::security`):

```ts
type WafMode = 'off' | 'log' | 'block';
type WafSite = { mode: WafMode; rate_limit_rps: number; burst: number; allow: string[]; deny: string[];
  modsecurity: WafMode; paranoia: 1|2|3|4; app_exclusions: string[] /* wordpress nextcloud drupal phpmyadmin xenforo cpanel dokuwiki */;
  disabled_rules: number[] };
type WafGlobal = { blacklist: string[]; whitelist: string[]; block_sqli: boolean; block_xss: boolean; block_traversal: boolean;
  block_sensitive_files: boolean; block_scanners: boolean; block_rce: boolean };
type F2bJail = { name: string; enabled: boolean; maxretry?: number|null; findtime?: number|null; bantime?: number|null };
type F2bSettings = { bantime: number /* s, -1 forever */; findtime: number; maxretry: number; ignoreip: string[]; jails: F2bJail[] };
type WafEvent = { time: number; ip: string; site: string; host: string; method: string; uri: string; reason: string; status: number; ua: string };
```

- `Website` and `ProxyHost` gain `waf: WafSite`; `POST/PUT /api/websites[/{id}]` and `/api/proxies[/{id}]` accept `waf`
  (tenants may set everything in `WafSite`; ModSecurity only works once an admin installed it).
- `GET /api/security/waf` (admin) → `{global: WafGlobal, modsecurity: {installed, module_loaded, crs_version, nginx_version},
  today: {blocked, by_reason: [{reason, count}], by_site: [{site, count}]}, last_7_days: [{day, blocked}]}`
- `PUT /api/security/waf` (admin) `WafGlobal` → same as GET
- `GET /api/security/waf/events?site=&lines=200` → `WafEvent[]` (admins: all or one site; tenants: `site` required and owned)
- `POST /api/security/modsecurity/install` (admin) → `{job_id}`
- `GET /api/security/fail2ban` (admin) → `{installed, running, settings: F2bSettings, jails: [{name, enabled, currently_banned, total_banned, banned_ips: string[]}]}`
- `PUT /api/security/fail2ban` (admin) `F2bSettings` → same as GET
- `POST /api/security/fail2ban/ban` `{jail, ip}` · `POST /api/security/fail2ban/unban` `{jail?, ip}` (admin) → 204
- `POST /api/security/fail2ban/install` (admin) → `{job_id}`

## Mail TLS & DKIM (`routes/mail.rs`)

- `GET /api/mail/tls` (admin) → `{hostname, cert_file, self_signed, expires_at, domains: string[], cert_id: number|null}`
- `PUT /api/mail/tls` (admin) `{cert_id}` → applies the certificate to postfix + dovecot → same as GET
- `POST /api/mail/tls/issue` (admin) `{challenge?, cf_config_id?}` → issues a Let's Encrypt certificate for the mail
  hostname + `mail.<domain>` of every mail domain, then applies it → `{certificate_id, job_id}`
- `GET /api/mail/domains/{domain}/dkim` → `{selector, public_record, exists}`
- `POST /api/mail/domains/{domain}/dkim` `{force?: boolean}` → generates (409 when one exists and !force) → same as GET
- `GET /api/mail/domains/{domain}/dns` now includes the real DKIM record; `POST /api/mail/domains/{domain}/dns/cloudflare`
  `{cf_config_id}` publishes the missing records in Cloudflare → `{created: string[], skipped: string[]}`

## Notifications — Telegram (`routes/notifications.rs`, admin)

- `GET /api/notifications/settings` → `{telegram: {configured: boolean, chat_id: string, bot_hint: string}, events: Events, thresholds: {disk_pct: 90, cert_days: 14, login_failures: 10, waf_blocks_per_10min: 200, mem_pct: 95, load_per_core: 4}, quiet: {from: "", to: ""} }`
  with `Events = {cert_expiry, cert_failed, service_down, disk_full, memory_high, backup_failed, login_failed_burst, login_new_ip, container_down, waf_attack, fail2ban_ban, panel_update, migration}` (booleans)
- `PUT /api/notifications/settings` `{telegram_bot_token?, telegram_chat_id?, events?, thresholds?, quiet?}` → same as GET
- `POST /api/notifications/test` → `{ok: true}` or 422 with Telegram's error
- `GET /api/notifications/log?limit=100` → `[{id, event, title, body, status, error, created_at}]`
- CLI for scripts: `neximus notify --event migration "text"` (sends when Telegram is configured; exit 0 otherwise too)

## Metrics history & traffic (`routes/metrics.rs`)

`range` = `1h | 6h | 24h | 7d | 30d` (points are aggregated so a chart gets ≤ 360 points).
- `GET /api/metrics/host?range=24h` (admin) → `{points: [{t, cpu, mem_pct, load1, net_rx, net_tx, disk_read, disk_write, disk_pct}]}`
- `GET /api/metrics/containers?range=1h` → `{containers: [{name, cpu, mem}]}` latest values of visible containers
- `GET /api/metrics/containers/{name}?range=24h` → `{points: [{t, cpu, mem}]}`
- `GET /api/websites/{id}/traffic?range=24h` and `GET /api/proxies/{id}/traffic?range=24h` →
  `{series: [{t, requests, bytes, s2xx, s3xx, s4xx, s5xx}], totals: {requests, bytes, s2xx, s3xx, s4xx, s5xx, waf_blocked},
  top: {paths: [{key, count}], ips: [...], statuses: [...], user_agents: [...]}}`
- `GET /api/metrics/traffic?range=24h` → `{sites: [{site, kind: 'website'|'proxy', id, requests, bytes, s5xx}]}` (owner-filtered)

## API tokens (`routes/account.rs` + `auth.rs`)

- `GET /api/account/tokens` → `[{id, name, prefix, expires_at, last_used_at, last_used_ip, created_at}]`
- `POST /api/account/tokens` `{name, expires_days?: number}` → `{token: "ck_<prefix>_<secret>" /* shown once */, id, name, prefix, expires_at}`
- `DELETE /api/account/tokens/{id}` → 204
- Any API call accepts `Authorization: Bearer ck_...` (acts as the token's user; not allowed on `/api/account/tokens`,
  `/api/account/password`, `/api/account/totp/*`, terminal and admin user management).

## One-click apps (`routes/apps.rs`)

- `GET /api/apps` → `[{id, name, kind: 'site'|'stack', category, description, icon, fields: [{key, label, type: 'text'|'password'|'domain'|'number'|'select', default?, required, options?}]}]`
  Site apps: `wordpress`, `laravel`. Stack apps (compose templates): `uptime-kuma`, `n8n`, `gitea`, `vaultwarden`,
  `nextcloud`, `minio`, `redis`, `postgres`, `mariadb`, `adminer`, `filebrowser`, `code-server`.
- `POST /api/apps/{id}/install` `{domain, owner_id?, ssl?: {issue, challenge, cf_config_id}, dns?: {cf_config_id, proxied}, ...fields}` →
  `{job_id, website_id?, proxy_id?, stack_id?, database_id?, credentials?: {..} /* shown once */}`
  (site apps: website + database + files; stack apps: stack + reverse proxy to its port)

## UI language

`users.ui_language` is kept in the browser (localStorage) — no API.

## Reverse proxy options (migration 0003)

`ProxyHost` gains `streaming: boolean` (proxy_buffering and proxy_request_buffering off) and
`read_timeout: number|null` (seconds, 1-86400; default 600, or 3600 with websocket). Both are accepted on
`POST/PUT /api/proxies[/{id}]` (`read_timeout: null` clears it). The aaPanel import carries them over from the vhost.

## UI redesign support (phase 3)

- `GET /api/search?q=` (≥ 2 chars) → `[{type: 'website'|'proxy'|'certificate'|'database'|'ftp'|'cron'|'mail'|'stack'|'container'|'user', label, sub, href}]`
  (max 40, owner-filtered, exact/prefix matches first). `href` is the SPA route to open (list pages get `?q=<name>`).
- `GET /api/system/info` gains `panel: {rss_bytes, agent_ok}` (sidebar "core" memory + API/agent health); any logged-in user.
- `GET /api/account/activity` → the caller's last 30 audit entries `[{id, action, target, detail, ip, created_at}]`.
- **View as tenant** (admin): `POST /api/admin/users/{id}/view-as` → `{access_token, expires_in: 900, user, read_only: true}` (tenants only;
  refused for admins, API tokens and an active view). Use that token instead of the admin's for the view; every non-GET call, the terminal
  WebSocket and container exec answer 403 "Read-only view…". `GET /api/auth/me` then includes `view_as: {admin_id, admin, read_only}` (null otherwise).
  The view token cannot be refreshed: on its 401 the SPA drops it and goes back to the admin session.

## Recreate certificates (phase 3)

- `Certificate` gains `uncovered: string[]` — names of the sites/proxies using it that it does not cover (wrong-name certificates).
- `GET /api/certificates/{id}/recreate-plan` → `{certificate, current_domains, host_domains, suggested_domains, uncovered, used_by,
  challenge: 'http01'|'dns01', needs_dns01, cloudflare_configs: [{id, label}], dns: [{domain, ips, points_here, cloudflare, ok, note}],
  port80: {listening, firewall_active, firewall_allows, ok}, rate_limit: {issued_last_7_days, limit: 5, ok}, replaces_imported}`
- `POST /api/certificates/recreate` `{items: [{id, domains?, challenge?: 'auto'|'http01'|'dns01', cf_config_id?}]}` (1-100 items; every item is
  validated before anything starts) → `{job_id}`. The job issues a new Let's Encrypt certificate per item (force renewal); only on success
  the row becomes `kind: letsencrypt` (imported ones get the name `<name>-le`), every site/proxy using it is rewritten, and imported files
  are removed. On failure the current certificate stays in use and `last_error` is set. Job result `{done: [names], failed: [{certificate, error}]}`.

## Panel domain (phase 3)

- `GET /api/admin/panel-domain` → `{domain, url, basic_auth: {enabled, user}, waf, certificate: {id, domains, status, expires_at}|null,
  dns: {domain, ips, points_here, cloudflare, ok, note}|null, fallback}`
- `PUT /api/admin/panel-domain` `{domain: '' (remove) | 'panel.example.com', basic_auth: {enabled, user, password?}, waf: true}` → `{job_id}`
  (DNS must already point here; HTTP-01 certificate `panel-domain`; IP:7843 keeps working). Not with API tokens or "view as".
- **Token header:** the SPA must send its access token as `X-Cockpit-Token: <token>` (not `Authorization`), so a basic auth gate in front
  of the panel keeps the `Authorization` header. `Authorization: Bearer` still works (API tokens, CLI). WebSockets/downloads keep `?token=`.
  With basic auth on, the browser asks for the basic auth user/password once before the login page.

## Container resource monitor (phase 4)

Sampling: every 5 s from cgroup v2 files (cpu.stat, memory.current/max, io.stat, pids.current) and /proc/<pid>/net/dev of the
container's main process (host-network containers: no per-container network → `net_host: true`, rates null). Owner-filtered like
the container list. `cpu_pct`: 100 = one full core.

- `GET /api/docker/monitor` → `{interval: 5, time, host: {cores, mem_total}, containers: [Mon], stacks: [StackMon], metrics_unavailable?: string}`
  (`metrics_unavailable`: only on a cgroup v1 host, e.g. RHEL 8 before the switch — the English reason, translated by the UI; CPU,
  memory, disk and pid figures are then null, network/restarts/OOM still work)
  `Mon = {id, name, stack: string|null, owner: string|null, state, uptime_s, restarts, cpu_pct, cpu_limit_cores: number|null,
  mem_bytes, mem_limit_bytes: number|null, mem_pct: number|null /* of limit, else of host */, disk_read_bps, disk_write_bps,
  net_rx_bps: number|null, net_tx_bps: number|null, net_host: boolean, pids, spark: {cpu: number[], mem: number[]} /* last 60 samples = 5 min */}`
  `StackMon = {name, containers, running, cpu_pct, mem_bytes, disk_read_bps, disk_write_bps, net_rx_bps, net_tx_bps}`
- `WS /api/ws/docker/monitor` → the same object every 5 s.
- `GET /api/metrics/containers/{name}?range=1h|6h|24h|7d|30d` → `{bucket, points: [{t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx}]}`
  (per-minute rows for ≤ 24 h, 15-minute averages up to 30 days).
- `GET /api/metrics/stacks/{name}?range=…` → the same shape, summed over the stack's containers.
- `GET /api/docker/monitor/alerts` / `PUT` (admin) → `{enabled, defaults: {cpu_pct: 90, mem_pct: 90, minutes: 5, restarts: 3, restarts_window_min: 10, oom: true},
  overrides: {<container name>: {cpu_pct?, mem_pct?, disabled?}}}`. Alerts go to Telegram as event `container_resource`
  (toggle in notification settings), once per container and kind per hour, plus a "back to normal" message.
- `POST /api/docker/containers/{id}/limits` `{cpus: number|null /* 0 or null = no limit */, memory_mb: number|null}` → `{nano_cpus, memory, warning?}`
  (docker update; tenants within their quota; `warning` when the container belongs to a compose stack: the next `up` restores the compose values).

## Software packages status (phase 5)

- `GET /api/system/packages` (admin) → `[{component: {name, version?} /* same as POST install */, label, installed: boolean, version: string|null,
  candidate: string|null, upgradable: boolean, held: boolean, in_use: string[] /* why it cannot be removed */, warnings: string[]
  /* e.g. "Upgrading Docker restarts every container", "nginx is held for ModSecurity: upgrading needs a module rebuild" */}]`
  Components: nginx, php (one row per version 7.4–8.4), mariadb, postgresql, pure_ftpd, certbot, docker, ufw, fail2ban, zstd, modsecurity.
- `POST /api/system/packages` (install, unchanged) · `POST /api/system/packages/upgrade` `{component}` → `{job_id}` · `POST /api/system/packages/remove`
  `{component, confirm: "<label>"}` → `{job_id}` (apt remove, never purge: data and config stay; 409 with `in_use` reasons when used: PHP version
  used by a site, MariaDB/PostgreSQL with databases, Docker with containers, Pure-FTPd with accounts, certbot with Let's Encrypt certificates,
  nginx always; the typed `confirm` must equal the label).

## PHP settings (phase 5)

Per PHP version (admin). Form values go to a drop-in `/etc/php/<v>/{fpm,cli}/conf.d/99-cockpit.ini` (survives package upgrades); the raw editor
edits `/etc/php/<v>/fpm/php.ini` (and cli/php.ini). Every change: backup → `php-fpm<v> -t` → reload `php<v>-fpm` → restore on failure.

- `GET /api/php` → `{versions: [{version, fpm_running, sites: number, cli_default: boolean}], available: string[]}`
- `GET /api/php/{v}/ini` → `{version, settings: [{key, value /* effective FPM value */, cockpit: string|null /* value set in 99-cockpit.ini */,
  type: 'size'|'int'|'bool'|'string'|'select', options?: string[], group: 'resources'|'errors'|'uploads'|'session'|'opcache'|'security'|'misc',
  description}], cli_follows: boolean /* the CLI drop-in matches FPM */, php_ini_path}`
- `PUT /api/php/{v}/ini` `{values: {key: value|null /* null = remove override */}, cli_too: boolean}` → same as GET (validated per type; keys
  limited to the curated list)
- `GET /api/php/{v}/ini/raw?sapi=fpm|cli` → `{path, content}` · `PUT /api/php/{v}/ini/raw` `{sapi, content}` → `{ok}` (≤ 512 KB; refused with
  the php-fpm/php error text when invalid; previous file restored)
- `GET /api/php/{v}/extensions` → `[{name, installed: boolean, enabled_fpm: boolean, enabled_cli: boolean, package: string|null /* apt package
  to install */, bundled: boolean /* compiled in, cannot be toggled */, description}]`
- `POST /api/php/{v}/extensions/{name}` `{enabled: boolean, cli_too: boolean}` → the extension row (phpenmod/phpdismod + reload)
- `POST /api/php/{v}/extensions/{name}/install` → `{job_id}` (apt php<v>-<name>, then enabled)
- PHP versions: install = `POST /api/system/packages {component:{name:'php',version}}`; remove = `POST /api/system/packages/remove`
- Per-site overrides: `Website.php` (PhpSettings) gains `max_input_vars: number`, `timezone: string|null`, `custom: {key: value}` (only keys from
  the curated list, as php_admin_value/flag in the site's pool).

## Database tuning, remote access & users (phase 6)

Engine = `mariadb` | `postgres` (query `?engine=`, default mariadb). Tuning, status, slow log and restart are admin-only;
users/remote/processes follow ownership (tenants: own DB users only; remote hosts need permission `can_db_remote` and
quota `max_db_remote_hosts`, both new in `Permissions`, defaults false / 3).

### Tuning (admin)
Cockpit owns one drop-in: MariaDB `/etc/mysql/mariadb.conf.d/99-cockpit.cnf` (`[mariadbd]` section), PostgreSQL
`/etc/postgresql/<v>/main/conf.d/99-cockpit.conf`. Never edits other files.
- `GET /api/databases/tuning` → `{engine, version, running, server: {ram_mb, cpus}, profiles: [{id: 'small'|'balanced'|'heavy'|'dedicated',
  label, description, values: {key: value}}], recommended: string, settings: DbSetting[], restart_pending: string[],
  scheduled_restart: number|null, dropin_path}`
  `DbSetting = {key, value /* running */, configured: string|null /* in the drop-in */, default: string|null, type: 'size'|'int'|'bool'|'select'|'string'|'duration',
  options?: string[], group: 'memory'|'connections'|'innodb'|'logging'|'query'|'network'|'replication'|'autovacuum'|'wal', dynamic: boolean,
  description, recommended: string|null, min?: number, max?: number}`
  MariaDB curated keys: innodb_buffer_pool_size, innodb_buffer_pool_instances, innodb_log_file_size, innodb_log_buffer_size,
  innodb_flush_log_at_trx_commit, innodb_flush_method, innodb_file_per_table, innodb_io_capacity, max_connections,
  max_allowed_packet, thread_cache_size, table_open_cache, table_definition_cache, tmp_table_size, max_heap_table_size,
  sort_buffer_size, join_buffer_size, key_buffer_size, query_cache_type, query_cache_size, wait_timeout,
  interactive_timeout, slow_query_log, long_query_time, log_queries_not_using_indexes, skip_name_resolve,
  character_set_server, collation_server, performance_schema, max_connect_errors.
  PostgreSQL: shared_buffers, effective_cache_size, work_mem, maintenance_work_mem, max_connections, wal_buffers,
  checkpoint_completion_target, random_page_cost, effective_io_concurrency, default_statistics_target,
  log_min_duration_statement, autovacuum, max_wal_size, min_wal_size.
- `PUT /api/databases/tuning` `{engine, values: {key: value|null}, restart: 'now'|'schedule'|'none'}` →
  `{applied_live: string[], needs_restart: string[], restarted: boolean, scheduled_at: number|null}`. Validate types/ranges;
  write drop-in (backup kept), validate config (MariaDB: `mariadbd --defaults-file=<tmp merged> --help --verbose`
  must exit 0 / PostgreSQL: `postgres -C` per key), `SET GLOBAL` / `pg_reload_conf()` for dynamic keys; restart now →
  if the server does not come back within 60 s restore the old drop-in and start again (error reports the log tail).
  `schedule` = next 01:00 Asia/Jakarta via a transient systemd timer `neximus-db-restart-<engine>`.
- `GET/PUT /api/databases/tuning/raw` `{engine, content}` (the drop-in only, ≤ 64 KB, same validation & restart choice; PUT
  body also has `restart`).
- `POST /api/databases/restart` `{engine, when: 'now'|'schedule'}` · `DELETE /api/databases/restart?engine=` cancels the schedule.
- `GET /api/databases/status` → `{engine, version, uptime_s, connections: {current, max_used, max, aborted_connects, refused},
  threads_running, qps, slow_queries, buffer_pool: {size_bytes, used_pct, hit_rate}|null, tmp_disk_pct, open_tables_pct,
  cache_hit_rate /* pg */, deadlocks, bytes_received, bytes_sent, advice: [{level: 'info'|'warn', key: string|null, message, suggestion}]}`
- `GET /api/databases/slow-log?engine=&limit=100` → `{enabled, path, entries: [{time, user, host, db, query_time, lock_time, rows_sent,
  rows_examined, sql}]}` (newest first, sql ≤ 4 KB).

### Users (extends `DbUser`)
```ts
type DbUser = { id; owner_id; owner; engine; username; host /* always 'localhost' (pg: local) */; locked: boolean;
  remote_hosts: {host: string /* IPv4/IPv6 or CIDR */, note: string|null, created_at: number}[];
  limits: {max_user_connections: number, max_queries_per_hour: number, max_updates_per_hour: number, max_connections_per_hour: number} /* 0 = unlimited; pg: only max_user_connections */;
  grants: {database_id, database, privileges: 'all'|'readwrite'|'readonly'|'custom', custom: string[] /* when custom */}[]; created_at };
```
- `GET /api/databases/privileges?engine=` → `[{name: 'SELECT', group: 'data'|'structure'|'admin', description}]` (DB-level
  privileges only; never GRANT OPTION/SUPER/FILE/global).
- `POST /api/database-users` adds optional `locked`, `limits`, `remote_hosts`, grants with `custom`.
- `PUT /api/database-users/{id}` `{password?, grants?, locked?, limits?}`. Lock = `ACCOUNT LOCK` (pg `NOLOGIN`).
- `POST /api/database-users/{id}/hosts` `{host, note?}` · `DELETE /api/database-users/{id}/hosts/{host}` (host URL-encoded).
  MariaDB: creates/drops `'user'@'<ip or ip/netmask>'` with the same password hash, same grants, `REQUIRE SSL`, same limits.
  PostgreSQL: `hostssl <db> <user> <cidr> scram-sha-256` lines inside a `# BEGIN cockpit` … `# END cockpit` block of
  pg_hba.conf, then reload.
- `GET /api/databases/processes?engine=` → `[{id, user, host, db, command, time_s, state, info /* sql ≤ 1000 chars */}]`
  (tenants: only their users) · `DELETE /api/databases/processes/{id}?engine=&mode=query|connection` (KILL QUERY / KILL;
  pg_cancel_backend / pg_terminate_backend); never system threads.

### Remote access
- `GET /api/databases/remote?engine=` → `{engine, port, bind_address, listening_public: boolean, tls: {enabled, ca_fingerprint},
  rules: [{source, users: string[]}], firewall_ok: boolean, restart_required: boolean}`
- Firewall is derived, never edited by hand: the union of all `remote_hosts` of the engine becomes ufw rules
  `allow from <source> to any port <port> proto tcp comment 'neximus-db-<engine>'` (rules tagged `cockpit-db-<engine>` by release 0.1 count as the panel's too; agent op reconciles: adds missing, deletes
  stale ones with that comment only). No hosts → no rules (port closed). The first remote host also sets `bind-address = 0.0.0.0`
  (pg `listen_addresses='*'`) in the drop-in, which needs a restart → response `{restart_required: true}` and the UI asks
  now / 01:00 like tuning (`POST /api/databases/restart`).
- TLS: on first use the agent creates a CA + server cert in `/etc/mysql/cockpit-ssl/` (pg `/etc/postgresql/cockpit-ssl/`),
  10 years, and sets ssl_ca/ssl_cert/ssl_key (MariaDB `FLUSH SSL` if running). `GET /api/databases/remote/ca.pem?engine=` downloads
  the CA for clients (any authenticated user with can_manage_dbms).
- The response of a DbUser includes `connection: {host: <public ipv4 setting>, port, ssl_required: true}` for remote use.

### As implemented (phase 6 notes for the frontend)
- Drop-in: MariaDB writes `99-cockpit.cnf` in the **last** `!includedir` of my.cnf (Debian: `/etc/mysql/mariadb.conf.d/`), section
  `[mysqld]`; the agent also checks with `my_print_defaults --mysqld` that no later file overrides a value (error names the key).
- `innodb_buffer_pool_instances` is not offered (removed in MariaDB 10.6+). Extra type `'float'` (long_query_time,
  checkpoint_completion_target, random_page_cost). `options` is null when not a select. `min`/`max` are bytes for sizes.
- `GET /api/databases/tuning` also returns `version`, `running`, `service`. `restart_pending` = non-dynamic keys whose
  configured value differs from the running one. PUT accepts JSON strings, numbers, booleans (→ ON/OFF) or null.
- `PUT /api/databases/tuning/raw` → `{restarted, scheduled_at, restart_pending, content}`; GET → `{engine, path, content}`.
- `POST /api/databases/restart` → `{restarted: true}` or `{scheduled_at}`; `DELETE` → `{scheduled_at: null}`. The schedule is a
  transient systemd timer (a reboot drops it — the reboot restarts the server anyway). A restart that does not come back in
  60 s restores the drop-in the server last started with and restarts again; the error says so.
- Slow-log entries: `{time: unix|null, time_text, user, host, db, query_time, lock_time, rows_sent, rows_examined, sql}`;
  an extra `note` when MariaDB's slow log is outside /var/lib/mysql and /var/log/mysql (not read).
- Status: PostgreSQL fills `cache_hit_rate`, leaves MariaDB-only fields null.
- DbUser: `limits` object as typed above, `grants[].custom` always present (`[]` unless custom), `connection.port` 3306/5432.
  `POST /api/database-users` and `POST …/hosts` answer with the user plus `restart_required` (the server must restart once
  before remote clients can connect: listen address / TLS). `POST …/hosts` body `{host, note?, allow_any?}` (admins only,
  needed for 0.0.0.0/0 and ::/0). `DELETE …/hosts/{host}` with the host URL-encoded (`203.0.113.0%2F24`). Sources are
  canonical (`203.0.113.7`, `203.0.113.0/24`; host bits must be zero). MariaDB refuses IPv6 networks (single IPv6 addresses
  are fine). The firewall (ufw) must be installed AND active, otherwise 422 — the port would be open to everyone.
- Remote quota: `max_db_remote_hosts` counts sources over all of a tenant's users; 0 = unlimited (like the other quotas).
- `GET /api/databases/remote` also returns `firewall_active` and `public_host`; `rules` list only the caller's users for tenants.
  MariaDB listens on `0.0.0.0` (all sources IPv4) or `*`; TLS files in `/etc/mysql/cockpit-ssl` (PostgreSQL
  `/etc/postgresql/cockpit-ssl`). Removing the last source removes the panel's listen override (base config applies again)
  and every `neximus-db-<engine>` (or 0.1 `cockpit-db-<engine>`) ufw rule.
- Processes (PostgreSQL): `command` = activity state (active / idle / idle in transaction), `state` = wait event.

## Full server backup (phase 7, admin)

A **backup set** = one run, stored as a directory `/var/lib/neximus/backups/full/<YYYYMMDD-HHMMSS>/` (root:root 0700, files 0600)
with `manifest.json` + one archive per item. Existing per-item backups (`/api/backups`) stay as they are.

Items (`kind` / archive name):
- `site` → `site-<name>.tar.zst` (site directory) · `database` → `db-<engine>-<name>.sql.zst` (mariadb-dump --single-transaction
  --routines --events --triggers / pg_dump -Fp) · `db-globals` → `db-mariadb-users.sql.zst` (CREATE USER + GRANTs of panel users,
  `pg_dumpall --globals-only`)
- `stack` → `stack-<name>.tar.zst` (compose dir) · `volume` → `volume-<name>.tar.zst` (live tar of the volume's mountpoint) ·
  `container-db` → `cdb-<container>.sql.zst` (containers whose image is postgres/postgis/timescale/mysql/mariadb: `docker exec` pg_dumpall
  / mariadb-dump --all-databases using the container's own env credentials; its data volume is still archived as well, flagged
  `"consistent": false` in the manifest)
- `mail` → `mail-vmail.tar.zst` (/www/vmail or the configured maildir root), `mail-db.sql.zst` (postfixadmin DB, sqlite `.backup` or dump),
  `mail-config.tar.zst` (/etc/postfix, /etc/dovecot, /etc/rspamd, DKIM key dir, /etc/pki/dovecot)
- `config` → `config.tar.zst`: /var/lib/neximus/cockpit.db (sqlite online backup), /etc/neximus (incl. secret.key), /etc/nginx,
  /etc/letsencrypt, /etc/php, /etc/mysql, /etc/postgresql, /etc/pure-ftpd, /etc/ufw, /etc/fail2ban, /etc/cron.d, /var/spool/cron,
  /etc/ssh/sshd_config*, /etc/systemd/system/neximus*.service, /var/lib/neximus-webmail, `dpkg --get-selections` and
  `apt-mark showmanual` outputs, `docker network ls` json.

`manifest.json` = `{version: 1, id, hostname, public_ipv4, cockpit_version, started_at, finished_at, status: 'ok'|'partial'|'error',
items: [{kind, name, file, size, sha256, ok, error: string|null, consistent: boolean, meta: {}}], total_size, encrypted: boolean}`.
A failing item makes the set `partial` (others continue).

Off-site upload (optional, `destinations`): S3-compatible (endpoint, region, bucket, prefix, access key, secret — secrets stored encrypted
with the panel key) and/or SFTP (host, port, user, path; auth by an ed25519 key the agent generates, public key shown in the UI;
host key pinned on first test). Remote layout `<prefix>/<hostname>/<set id>/<file>` + manifest last. Uploaded files are encrypted
with **age** (passphrase/scrypt) when `encryption` is on (default on; passphrase generated, shown once, stored encrypted in the panel;
the disaster script asks for it). Local copies are not encrypted (root-only).

Retention (GFS, applied after every successful run, separately for local and each destination): keep the newest set of each of the last
`daily` days, `weekly` ISO weeks, `monthly` months (defaults 7/4/6); `partial` sets count, `error` sets are deleted after 3 days;
the newest successful set is never deleted.

Endpoints:
- `GET /api/backup-full/config` → `{enabled, schedule: '0 2 * * *', timezone: 'Asia/Jakarta', scope: {sites, databases, docker, volumes,
  mail, config: boolean}, exclude: {sites: string[], stacks: string[], volumes: string[]}, retention: {daily, weekly, monthly},
  local_retention: {daily, weekly, monthly}, encryption: boolean, destinations: Destination[], notify: {success: boolean, failure: true},
  verify_schedule: '0 4 * * 0', estimate: {bytes_last: number|null, free_bytes: number}}`
  `Destination = {id, kind: 's3'|'sftp', label, enabled, s3?: {endpoint, region, bucket, prefix, access_key, secret_hint}, sftp?: {host, port,
  user, path, public_key, host_key_fp|null}, last_ok_at, last_error}`
- `PUT /api/backup-full/config` (same shape; `secret`/`passphrase` write-only) · `POST /api/backup-full/destinations/{id}/test` →
  `{ok, error, latency_ms}` (write+read+delete a small object) · `POST /api/backup-full/passphrase/reveal {password}` (admin password
  re-auth) → `{passphrase}`
- `POST /api/backup-full/run` `{scope?}` → `{job_id}` (one at a time; 409 if running) · `GET /api/backup-full/sets` →
  `[{id, started_at, finished_at, status, total_size, items_ok, items_failed, uploaded: [{destination_id, ok, at, error}], verified_at, verify_ok}]`
  · `GET /api/backup-full/sets/{id}` → manifest + upload status · `DELETE /api/backup-full/sets/{id}` (local only; `?remote=1` also remote)
- `GET /api/backup-full/sets/{id}/items/{file}/download` (token query allowed like other downloads) ·
  `GET /api/backup-full/sets/{id}/items/{file}/tree?path=` → `[{name, path, type: 'file'|'dir'|'link', size, mtime}]` (from a cached tar listing) ·
  `POST /api/backup-full/sets/{id}/items/{file}/extract` `{paths: string[], to: 'download'|'original'|'folder', folder?}` →
  `{job_id}` (download → zip/tar.zst prepared then `result.download_url`) 
- `POST /api/backup-full/restore` `{set_id, file, mode: 'original'|'new', new_name?, confirm}` → `{job_id}`. Per kind:
  site original → files replaced (current dir moved aside to `<dir>.before-restore-<ts>` first) / new → new website `<new_name>` disabled,
  files restored there; database original → `DROP` + recreate + import (current DB dumped first to a safety file) / new → new DB
  `<new_name>` owned by the same owner; stack+volume original → stack stopped, volume contents replaced (old moved aside), stack started /
  new volume name; container-db → imported into the running container (confirm); mail → whole vmail or one mailbox `{mailbox}`
  restored (maildir merged, dovecot `doveadm force-resync`), config → **not** restorable in place from the panel (download / disaster script only).
  `confirm` must equal the item name. Remote-only sets are downloaded to a temp dir first.
- `POST /api/backup-full/verify` `{set_id?}` → `{job_id}`: sha256 of local files vs manifest + `zstd -t`; remote: size listing check for
  every set, full download+hash of the newest set monthly. Results stored, Telegram on failure.
- Telegram events (`notify.rs`): `backup_full_ok` (opt-in: size, duration, items), `backup_full_failed`, `backup_full_partial`,
  `backup_verify_failed`, `backup_missed` (no successful set for 36 h), `backup_disk_low` (free < 2× last set size).

Disaster recovery: `scripts/restore-server.sh` (shipped in the release and downloadable from the UI as a one-liner instruction):
`restore-server.sh --from s3|sftp|dir ... [--set latest|<id>] [--only sites,databases,...]` on a fresh Ubuntu 22.04/24.04:
installs Cockpit (install.sh), fetches + decrypts (age passphrase prompt) the set, restores config first (panel db + secret.key,
nginx, certs, php/mariadb/ftp conf), then databases (incl. db users), sites, mail (installs postfix/dovecot/rspamd from distro and
the saved config), docker (installs docker, recreates volumes, restores data, `docker compose up -d` for stacks), finally reloads
services and prints a health report; `--dry-run` lists what would happen. Never touches a server that already runs Cockpit unless
`--force`.

### Implementation notes (as built)

- **Archive names:** MariaDB accounts `db-mariadb-users.sql.zst` (CREATE USER IF NOT EXISTS + GRANTs), PostgreSQL roles
  `db-postgres-globals.sql.zst`; the mail account database is an online SQLite copy `mail-db.sqlite.zst` (not SQL);
  `config.tar.zst` also holds `cockpit-extra/` (cockpit.db and webmail.db online copies, the package lists of the family —
  Debian `dpkg-selections.txt` + `apt-manual.txt`, RHEL `rpm-packages.txt` + `dnf-userinstalled.txt` (+ `selinux-local.txt` =
  `semanage export` when SELinux is on), Arch `pacman-explicit.txt` + `pacman-foreign.txt` — docker-networks.txt, info.json).
- **Manifest `platform`** (sets made after the RHEL/Arch port): `{family, id, version_id, pretty}` of the server that made the set.
  Absent in older sets (then `cockpit-extra/info.json`'s os-release decides, else Debian/Ubuntu). `restore-server.sh` reads it: a
  set of another family is restored only with `--only databases,docker` (configuration, websites, mail and packages differ per
  family). Database containers: `cdb-<container>.sql.zst`.
- **Remote layout:** `<prefix>/<hostname>/<set>/<file>[.age]`, then `manifest.json[.age]`, then an unencrypted `index.json`
  (`{id, hostname, status, finished_at, encrypted, files: [{name, size}]}`) written last. A set without index.json is an
  incomplete upload (pruned after 3 days). `.age` files decrypt with the standard `age -d` CLI as well.
- **Config GET** also returns `timezone` ("Asia/Jakarta", fixed), `passphrase_set`, `ssh_public_key`, `next_runs` (unix, 3),
  `next_verify`, `running`, `job_id` (current run/verify), `last_success_at`, `level`, `threads` (zstd, defaults 6 / 2).
  Defaults: `enabled: true`, schedule `0 2 * * *`, retention and local_retention 7/4/6, encryption on, notify
  `{success: false, failure: true}`.
  Destination JSON: `{id, kind, label, enabled, last_ok_at, last_error, s3?: {endpoint, region, bucket, prefix, access_key,
  path_style, secret_hint}, sftp?: {host, port, user, path, public_key, host_key_fp}}`.
- **Config PUT** body = the config fields + `destinations?: [{id?, kind, label, enabled, s3?: {endpoint, region, bucket,
  prefix, access_key, secret_key? /* omit to keep */, path_style}, sftp?: {host, port, user, path}}]` (the list replaces
  the stored one: missing ids are deleted) + `passphrase?` (your own, ≥ 12 chars) + `regenerate_passphrase?`. When
  encryption is on and no passphrase exists one is generated and returned **once** as `passphrase_generated`. Older
  passphrases are kept (encrypted) so sets uploaded before a change still fetch; `reveal` returns `{passphrase, previous}`
  (count of older ones). Changing an SFTP host/port forgets its pinned key.
- **Destination test:** always 200 `{ok, error, latency_ms, host_key_fp, where}`; SFTP pins the host key on first contact
  (ssh-keyscan), later contacts refuse a different key.
- **Extra endpoints:** `GET /api/backup-full/sets?remote=1` also lists sets found on the destinations (rows with
  `local: false, remote_only: true`); `POST /api/backup-full/sets/{id}/fetch` → `{job_id}` downloads a remote-only set
  (restore/extract do it automatically); `GET /api/backup-full/downloads/{name}/download` (extract to download →
  job `result: {download_url, size, name}`, kept 24 h).
- **Set rows:** `{id, started_at, finished_at, status, total_size, items_ok, items_failed, uploaded: [{destination_id, ok,
  at, error, size}], local, remote_only, verified_at, verify_ok, trigger: 'manual'|'schedule'|'disk'|'remote'}`;
  `GET …/sets/{id}` adds `manifest` and `verify_detail`.
- **Tree** answers an array `[{name, path, type, size, mtime}]` (direct children, max 5000); only `.tar.zst` items have one.
- **Restore specifics:** site `new` restores the files into `/var/www/users/<owner>/sites/<new_name>` (must not exist; no
  website is created: create one with that name to serve it); stack `new` → `<parent folder>/<new_name>`, not started;
  volume `new` → a new Docker volume; database `new` joins the panel with the original's owner (admin when unmanaged);
  `db-globals` and `mail-db` restore in place only (mail-db: the current file is copied aside first); `mail-vmail` adds
  back missing messages (`cp -an`, never overwrites) for everything or one `mailbox`, then `doveadm force-resync`;
  `config` and `mail-config` are download/disaster-script only (400). `confirm` = the item's `name`.
- **One heavy job at a time:** run, verify and fetch share a lock → 409 while one is running.
- **Verify** body `{set_id?, deep?}`; job result `{ok, local: [{id, ok, errors}], remote: [{destination_id, ok, errors,
  checked_sets, deep: {set, ok, errors}|null}], at}`. The weekly schedule makes it `deep` when the last deep check is
  older than 27 days and a destination exists.
- **Telegram:** `backup_full_ok` only when `notify.success`; failures/partial/verify/missed (36 h, once a day)/disk low
  (free < 2× last set) when `notify.failure`.
- **Agent ops:** `full_backup_run|sets|delete|open|tree|extract|restore|fetch|remote_sets|verify|dest_test|ssh_key`.
- **Disaster recovery:** `scripts/restore-server.sh` fetches with the release's own agent
  (`neximus-agent backup-fetch --spec FILE --out DIR [--set latest|ID] [--hostname H] [--list]`, spec file 0600:
  `{"dest": {...}, "passphrase": ...}`), so neither curl nor the age CLI is needed; `--from s3|sftp|dir` or `--set-dir`,
  `--only config,databases,sites,mail,docker`, `--with-firewall` (ufw rules are NOT restored by default),
  `--passphrase-file`, `--list`, `--dry-run`, `--force`, `--yes`. It keeps the new server's `/etc/neximus/db.env`
  (fresh database logins) and restores the old `secret.key` + panel database.

## Web engines: Apache & OpenLiteSpeed behind nginx, PHP 8.5 (phase 8)

nginx keeps 80/443 (TLS, HTTP/2, WAF lite / ModSecurity, rate limits, proxies, ACME). A PHP/static website chooses an **engine**:
`nginx` (default, unchanged), `apache`, `ols`. For apache/ols the site's nginx vhost proxies everything to the backend on loopback
with `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` (backend sees the real client IP — Apache mod_remoteip, OLS
`useIpInProxyHeader` trusted only from 127.0.0.1 — and HTTPS=on via the forwarded proto). Backends never listen on public interfaces.
Tenant files are read through the web group (sites dir 2750 group = web user), so Apache/OLS run as (or with the supplementary group
of) the configured web user.

- **Apache** (`apache2`, ondrej/apache2 PPA or distro): `Listen 127.0.0.1:8081`, mpm_event, mods rewrite headers remoteip expires deflate
  proxy_fcgi setenvif; vhost `/etc/apache2/sites-available/cockpit-<site>.conf` (+ enabled symlink), `AllowOverride All`, PHP via
  `SetHandler proxy:unix:<the site's existing PHP-FPM pool socket>|fcgi://localhost` (same pool/limits/per-site php settings as nginx
  sites); ports.conf / default site disabled. Validate `apachectl -t`, `systemctl reload apache2`, rollback on failure.
- **OpenLiteSpeed** (LiteSpeed repo, `/usr/local/lsws`): listener `127.0.0.1:8088` only, WebAdmin listener bound to 127.0.0.1:7080
  (never public; ufw untouched). Vhost dir `/usr/local/lsws/conf/vhosts/cockpit-<site>/vhconf.conf` + map in httpd_config.conf
  managed inside a `# BEGIN cockpit` block; `autoLoadHtaccess 1`, rewrite on; PHP via **LSPHP** external app per site
  (`lsphp<XY>`, `extUser/extGroup` = the tenant user, so scripts run as the tenant like FPM pools); per-site PHP settings from
  `Website.php` rendered as `phpIniOverride`; LSCache module enabled, per-site `storagePath /var/cache/lsws/cockpit-<site>`.
  Validate with a dry config test (`/usr/local/lsws/bin/openlitespeed -t` when available, else start-check through `lswsctrl` and the
  error log), graceful restart, rollback on failure.
- `Website` gains `engine: 'nginx'|'apache'|'ols'` (default nginx) and `lscache: boolean` (ols only). Create/update accept them;
  `ols` requires the matching lsphp version installed, `apache`/`ols` require the engine installed (422 with a hint otherwise).
- `POST /api/websites/{id}/engine` `{engine, php_version?}` → `{job_id}`: for each domain record `curl` status + content-length through
  127.0.0.1 with the Host header (before), apply the new engine, wait for the backend, compare (after); any domain that turns into 5xx
  or 000 (or a 2xx/3xx that becomes 4xx) → automatic rollback to the previous engine, job error lists the differences. Audit logged.
- `GET /api/websites/{id}/htaccess` → `{path, content, exists, engine_reads_it: boolean /* false for nginx */}` ·
  `PUT` `{content}` (≤ 256 KB): previous file kept as `.htaccess.cockpit-bak` outside the web root? — no: kept in `/var/lib/neximus/htaccess/<site>/`,
  the file is written as the tenant, then every domain is probed; a new 500 → previous content restored, 422 with the backend error
  log tail.
- `PUT /api/websites/{id}/lscache` `{enabled}` · `POST /api/websites/{id}/lscache/purge` → `{ok}` (deletes the site's cache storage contents).
- `GET /api/web-engines` → `[{engine: 'nginx'|'apache'|'ols', installed, running, version, listen, sites: number, status: {workers_busy,
  workers_idle, requests_per_sec, connections}|null}]` (apache: mod_status on 127.0.0.1 only; ols: `/tmp/lshttpd/.rtreport`) ·
  `POST /api/web-engines/{engine}/restart` (admin) · logs: `GET /api/websites/{id}/logs?type=access|error&source=nginx|apache|ols`.
- Packages (`/api/system/packages`): new components `apache`, `openlitespeed`, and `lsphp` with `version` 8.1–8.5 (lsphp<XY> + common
  extensions: common mysql curl intl opcache imap imagick redis where available); `php` versions are now 7.4–**8.5** (8.5 listed, not
  installed by default). Removing apache/openlitespeed/lsphp is refused while a site uses it.
- PHP settings (`/api/php…`) accept `?flavor=fpm|lsphp` (default fpm); for lsphp the ini lives in
  `/usr/local/lsws/lsphp<XY>/etc/php/<v>/litespeed/php.ini` (+ `mods-available`/conf.d drop-in `99-cockpit.ini`; RHEL RPMs:
  `lsphp<XY>/etc/php.ini` + `etc/php.d/`), extensions are the `lsphp<XY>-<ext>` packages (RHEL: PECL ones `lsphp<XY>-pecl-<ext>`), validation runs `lsphp<XY> -i`-style checks, and "reload" = OLS graceful restart. `GET /api/php` returns
  `{versions: [...{flavor}], available: [{version, flavor}]}`.

### Phase 8 as built (deviations and details for the frontend)

- `Website` has `engine: 'nginx'|'apache'|'ols'` and `lscache: boolean`; `POST /api/websites` accepts both (422 when the engine /
  LSPHP version is not installed). `PUT /api/websites/{id}` also accepts them but switches **without** the health check: the UI uses
  `POST /api/websites/{id}/engine` (job; `result = {engine, before: Probe[], after: Probe[]}`, `Probe = {domain, status /* 0 = no
  answer */, size}`; after the switch the probes are retried for ~11 s before deciding; a 200 that becomes 301 is fine).
- Logs: the existing query names stay — `GET /api/websites/{id}/logs?kind=access|error|php&source=nginx|apache|ols&lines=`.
- `GET /api/php/versions` also returns `lsphp_installed`, `lsphp_available`. `GET /api/php` returns `versions[].flavor` and
  `available: [{version, flavor}]` (fpm 7.4–8.5, lsphp 8.1–8.5). Every `/api/php/{v}/…` endpoint takes `?flavor=lsphp`; for LSPHP
  there is one configuration (`sapi` and `cli_too` are ignored, `enabled_cli` = `enabled_fpm`, `cli_follows` = true, the raw editor
  edits `litespeed/php.ini`, `fpm_running` = OpenLiteSpeed installed). LSPHP modules are switched off by renaming their ini to
  `*.ini.cockpit-disabled`.
- `GET /api/web-engines` is readable by users with web hosting (to choose an engine; `status` is null for them) and adds `sites`.
- `.htaccess`: `PUT` with empty content deletes the file; the answer is `{ok, checked: Probe[]}`; probes run only for enabled
  Apache/OpenLiteSpeed sites (nginx ignores .htaccess, `engine_reads_it: false`); a symlinked .htaccess is refused; the last 10
  versions are kept in `/var/lib/neximus/htaccess/<site>/`.
- Apache is the distro `apache2` (not the PPA). `.htaccess` may override AuthConfig, FileInfo, Indexes, Limit and
  `Options=Indexes,SymLinksIfOwnerMatch,MultiViews` — not `FollowSymLinks`/`ExecCGI` (a tenant's symlink could publish another
  tenant's files through the shared web group). `Options +FollowSymLinks` therefore answers 500, and the .htaccess editor puts the
  previous file back with that message; use `+SymLinksIfOwnerMatch`.
- The site's nginx rewrite rules are not used when the engine is Apache or OpenLiteSpeed (.htaccess replaces them).
- OpenLiteSpeed has no usable config-test command: a change is a graceful restart, then the panel waits up to 10 s for
  127.0.0.1:8088 and restores the previous files when it does not answer. Its config files keep their `lsadm` owner; the server
  group is the web user's group (`nogroup` when that group does not exist). The stock listeners (`*:8088`, `*:80`, `*:443`),
  virtual hosts and templates are removed; WebAdmin is moved to 127.0.0.1:7080.
- Package components: `{"name":"apache"}`, `{"name":"openlitespeed"}`, `{"name":"lsphp","version":"8.3"}` (installs the base set
  plus imap/redis/imagick/memcached/igbinary/sqlite3/pgsql when the repository has them; 422 when that LSPHP version is not in the
  repository for the distro). Services `apache2`, `lshttpd`, `lsws` are controllable.
- Fixed: a component is `upgradable` only when it is installed (a leftover `php8.1-common` no longer flags PHP 8.1).

## Sharing & ownership transfer (phase 9)

Every resource keeps **one owner**. Admins (and, when the setting `owners_can_share` is on, the owner) can add **collaborators**
with a role, or **transfer** the resource to another user. Resource types: `website`, `proxy`, `stack`, `container`, `database`,
`mail_domain`.

Table `resource_shares (id, resource_type, resource_id, user_id, role CHECK IN ('viewer','operator','manager'), granted_by,
created_at, UNIQUE(resource_type, resource_id, user_id))`; rows are deleted with the resource or the user.

Roles (delete, transfer and sharing itself stay owner/admin-only; the collaborator also needs the module's feature permission,
e.g. `can_manage_docker`, otherwise the share is listed but inactive with a reason; shared resources never count toward the
collaborator's quotas):

| type | viewer | operator (+viewer) | manager (+operator) |
|---|---|---|---|
| website | detail, logs, traffic, PHP info | file manager scoped to the site dir, .htaccess, LSCache purge | settings (domains, PHP, rewrite, engine, WAF, SSL), site backups + restore, FTP account limited to the site dir (owned by the owner) |
| stack / container | detail, logs, stats/monitor | start/stop/restart, container terminal (exec) | compose/env edit, redeploy/pull, limits, stack backups |
| database | detail, size, tables | SQL client read-only (SELECT/SHOW/EXPLAIN only) | full SQL client, import, backup/restore, DB users' grants on this DB (users stay the owner's) |
| proxy | detail, logs | enable/disable | edit, SSL |
| mail_domain | domain + mailbox list | mailbox password reset, aliases, quota | create/delete mailboxes, DKIM/DNS, catch-all |

Files a collaborator writes through the panel are written **as the resource owner's Linux user** (same code path as the owner),
so PHP/FTP permissions keep working.

Response additions: every list/detail item gets `access: 'admin'|'owner'|'manager'|'operator'|'viewer'`; lists include resources
shared with the caller (`?shared=only|exclude` filter); details for owner/admin include `shared_with: [{share_id, user_id, username,
role, active, inactive_reason}]`. Dashboard counts/usage stay owner-based.

- `GET /api/shares?resource_type=&resource_id=` → `Share[]` (owner/admin) · `POST /api/shares` `{resource_type, resource_id, user_id, role}`
  (not to the owner, not to admins, user must be active) · `PUT /api/shares/{id}` `{role}` · `DELETE /api/shares/{id}`
- `GET /api/shares/mine` → resources shared with me `[{resource_type, resource_id, name, owner, role, href}]`
- `GET /api/admin/users/{id}/shares` → shares granted to that user (admin)
- `GET /api/transfer/preflight?resource_type=&resource_id=&new_owner_id=` → `{ok, checks: [{level:'ok'|'warn'|'error', message}],
  moves: [{what, from, to}], needs_restart: boolean, restart_reason: string|null, linked: {ftp: [...], cron: [...], certificates: [...],
  backups: number, db_users: [...]}}`
- `POST /api/transfer` (admin) `{resource_type, resource_id, new_owner_id, options: {move_ftp, move_cron, move_backups, move_db_users,
  move_certificates: boolean (default true), keep_old_owner_as: 'none'|'viewer'|'operator'|'manager' (default none), allow_restart: boolean}}`
  → `{job_id}`; refused with 422 + checks when preflight has errors (quota of the new owner, name clash, feature permission) or when
  `needs_restart` and not `allow_restart`.
  Per type: **website** — tenant prepared for the new owner, PHP pool stopped only for the move, `sites/<name>` moved
  (rename within the filesystem, else copy+verify+remove) to the new owner's home, `chown -R cp-<new>` (group = web group,
  setgid dirs kept), pool/nginx/Apache/OLS configs re-rendered for the new user, logs dir moved, linked FTP accounts re-pointed
  (login kept), cron jobs whose command references the site path moved, attached certificates' owner changed, per-item site backups moved
  to the new owner's backup dir; health probe before/after with automatic rollback. **proxy** — owner change (+ certificate).
  **database** — owner change; DB users whose grants are only on this DB move with it (others stay, grant kept). **mail_domain** —
  owner change (mailboxes/aliases follow). **stack/container** — owner change in the panel DB and the `cockpit.owner` label in the
  compose file for the next deploy; containers are NOT recreated (label on running containers updates at the next redeploy; ownership
  is enforced from the panel DB). A tenant stack whose directory lives under the old owner's home is moved only with
  `allow_restart` (compose down → move → up); root-owned/migrated stacks (e.g. /www/dk_master) keep their directory.
  Audit `resource.transfer`, `share.add|update|remove`; optional Telegram event `resource_transfer`.

### Phase 9 — implementation notes (as built)

- **Keys:** `resource_shares.resource_key` (TEXT): the numeric id for website/proxy/stack/database, the **container name**
  and the **mail domain** otherwise. `resource_id` in bodies/queries may be a number or a string accordingly. Share rows are
  removed by triggers when the resource row goes (also when the owner's account cascades) and with the user.
- **Shares API:** `GET /api/shares?resource_type=&resource_id=` → `Share[]` (`{share_id, id, user_id, username, role, active,
  inactive_reason}`; owner/admin). `POST /api/shares` accepts `username` instead of `user_id` (send `user_id: 0`) because owners
  cannot list users; 409 when that user already has a share (use PUT), 201 with the share. `DELETE /api/shares/{id}` may also be
  called by the collaborator to leave. `GET /api/shares/mine` and `GET /api/admin/users/{id}/shares` → `[{share_id, id,
  resource_type, resource_id, name, owner, role, href, active, inactive_reason}]`. Setting `owners_can_share` is `"0"`/`"1"`
  (Settings API); owners also need the module permission to share.
- **Access on every item:** lists and details of websites, proxies, stacks, containers, databases and mail domains carry
  `access`; details (and database / mail overview items) carry `shared_with` for owner/admin. `?shared=only|exclude` works on
  `/api/websites`, `/api/proxies`, `/api/docker/stacks`, `/api/docker/containers`, `/api/databases`, `/api/mail`
  (admins: resources with / without shares). Containers inherit the role of their stack's share (the higher role wins).
- **Website collaborators:** file manager = the files API with `scope=website:<id>` (operator+; paths are relative to the
  site folder; the agent confines them to it and works as the owner's Linux user). FTP: `GET/POST /api/websites/{id}/ftp`
  (manager; `{login, password, dir?, note?}`, `dir` relative to the site, account owned by the site owner and counted on the
  owner's quota); managers may also `PUT/DELETE /api/ftp/{id}` for accounts inside a site they manage (and only keep them inside
  it). Managers attach only the **owner's existing certificates** (issuing new ones stays with the owner/admin). New routes
  `POST /api/proxies/{id}/enable|disable` (operator).
- **Databases:** operators get a read-only SQL console (one SELECT/SHOW/EXPLAIN/DESCRIBE/WITH statement; refused with 403
  otherwise; run in a `READ ONLY` session). Managers: full console, import, backups/restore, and grants on that database via
  `GET /api/databases/{id}/grants` → `[{db_user_id, username, privileges|null, custom}]` (the owner's users of that engine) and
  `PUT /api/databases/{id}/grants` `{db_user_id, privileges|null, custom}`. Database users themselves stay owner-only.
- **Stacks:** `GET /api/docker/stacks/{id}` returns `compose`/`env` = null below manager. Actions start/stop/restart need
  operator; up/down/pull manager (container quota = the owner's). Container limits are capped by the owner's quota.
- **Backups:** `/api/backups` also lists per-item backups of sites/stacks/databases shared with the caller as manager (items
  carry `access`); download/restore need manager, delete owner/admin; schedules stay owner-only.
- **Transfer:** admin only. Preflight answers `{ok, checks, moves, needs_restart: false, restart_reason: null, linked: {ftp: [{id,
  login, dir}], cron: [{id, name}], certificates: [{id, name, moves}], backups: number, db_users: [{id, username, moves}]}}`;
  `POST /api/transfer` answers 422 with the same body plus `error` when a check fails. **Nothing restarts:** stacks live in
  `/var/lib/neximus/stacks/<creator>/<name>` (the folder stays; the owner label follows at the next `up`), and a container's
  owner comes from the panel row first (the label of a running container cannot change), so `allow_restart` is accepted but
  unused. A container that belongs to a compose stack is refused (transfer the stack). Certificates move only when no other
  site/proxy uses them; a proxy aimed at the old owner's container gets a warning. Website moves are done by the agent op
  `SiteMove` (rename or copy+verify, chown of what the old tenant owned, logs moved, configs re-applied, automatic undo) and
  health-checked before/after with an automatic move back; per-item backups move with agent op `BackupMove`. FTP accounts keep
  their login and relative folder; cron commands get the new path. Audit `resource.transfer`, Telegram event `resource_transfer`.

## ManageSieve restart (phase 11)
`POST /api/mail/webmail/managesieve` accepts `{restart?: boolean}`. Without it the op reloads dovecot; when the new listener does not
appear because the running dovecot predates the package ("Unknown protocol: sieve" in the journal) the job fails with
`result.needs_restart = true` (config restored). With `restart: true`: validate with a fresh `doveconf -n`, `systemctl restart dovecot`,
wait ≤ 15 s for dovecot active + its IMAP/POP listeners + 127.0.0.1:4190; on failure remove the drop-in and restart again.

## Logs system (phase 11)
Admin sees every source; tenants see only logs of websites/containers they can access (viewer+) and their own audit entries.
Sources are a fixed whitelist (no arbitrary paths/units):
- `journal:<unit>` — nginx, php<v>-fpm, mariadb, postgresql, postfix, dovecot, rspamd, redis(-server), docker, containerd, pure-ftpd,
  fail2ban, neximus-panel, neximus-agent, neximus-webmail, cron, ssh, apache2, lshttpd, ufw, kernel (`journal:kernel` = `-k`;
  the 0.1 ids `cockpit`, `cockpit-agent`, `cockpit-webmail` still resolve, for saved alerts).
- `file:<id>` — syslog, auth, kern, mail, mail.err, nginx-error, nginx-access, apt-history, apt-term, dpkg, letsencrypt, ufw, fail2ban
  (fixed paths under /var/log, rotated `.1` included when the range needs it).
- `site:<id>:error|access` (existing site logs), `container:<name>` (docker logs with timestamps), `audit` (panel audit_log).

`LogEntry = {ts: number /* unix ms */, source: string, level: 'error'|'warn'|'info'|'debug', unit: string|null, message: string /* ≤ 8 KB */}`
(journal PRIORITY → level; files/containers: heuristic on error|crit|fatal|emerg|alert / warn).

- `GET /api/logs/sources` → `[{id, kind: 'journal'|'file'|'site'|'container'|'audit', label, group, available: boolean, size: number|null}]`
- `GET /api/logs/query?sources=a,b&since=&until=&level=error,warn&q=&regex=0|1&case=0|1&limit=500&before=<cursor>` →
  `{entries: LogEntry[] /* newest first, merged by ts */, cursor: string|null /* older page */, truncated: boolean, scanned_bytes}`.
  Limits: ≤ 10 sources, ≤ 2000 entries, regex ≤ 200 chars (RE2-style `regex` crate, no backtracking), scan ≤ 200 MB per request.
- `GET /api/logs/stream?sources=&level=&q=&regex=&token=` — WebSocket live tail (`{type:'entry', entry}` / `{type:'gap'}` / heartbeat),
  same filters, server-side rate limit 200 lines/s (then `{type:'dropped', count}`).
- `GET /api/logs/download?sources=&since=&until=&level=&q=&regex=&format=log|gz&token=` → the filtered lines (≤ 50 MB).
- Audit: `GET /api/audit?user=&action=&target=&since=&until=&q=&page=&size=` → `{total, items: [{id, ts, username, action, target, detail, ip}]}`,
  `GET /api/audit/export?…&format=csv&token=`.
- Alerts (admin): `GET/POST /api/logs/alerts`, `PUT/DELETE /api/logs/alerts/{id}`, `POST /api/logs/alerts/{id}/test` —
  `{id, name, sources: string[], pattern /* regex */, level: string|null, threshold: {count, window_s}, cooldown_s, enabled, last_fired_at}`.
  Built-in presets (disabled until enabled): OOM killer (`journal:kernel` "Out of memory|oom-kill"), segfault, SSH root login failures
  (`file:auth` "Failed password for root" 5/300 s), nginx upstream timeouts (20/300 s), MariaDB crash/restart, dovecot/postfix fatal,
  disk I/O errors. A background follower in the API (agent stream op on journal + file tail with rotation handling) evaluates enabled
  alerts and sends Telegram event `log_alert` (title = alert name, body = count + last matching line, link to the Logs page with filters).
- UI permalink: the Logs page encodes `sources, q, regex, level, since, until, at` in the URL.

### Logs system — implementation notes (as built)
- **Times** are unix **milliseconds** everywhere: `since`/`until` of `/api/logs/query|download|stream` and of `/api/audit(/export)`.
  `regex=0|1` and `case=0|1` (case-insensitive by default); plain text is matched literally.
- **Sources** (`GET /api/logs/sources`): `group` is `services|files|websites|containers|panel`; file rows also carry `path`; journal names are
  the fixed list plus `php<v>-fpm` for every supported version (`journal:kernel` = current boot only). Journal/file sources are admin-only
  (403 for tenants); `site:` needs viewer on the website (+ web hosting permission), `container:` viewer on the container (+ Docker).
  `site:<id>:error` = the site's engine error log (nginx / Apache / OpenLiteSpeed), `site:<id>:access` = nginx's access log (always in front).
- **Files**: the live file, `.1`, then `.2.gz`… `.6.gz` (gzip decompressed in memory, newest 64 MB). Lines without a time of their own
  (stack traces, apt output) are joined under the record above them (≤ 200 lines). Times without a zone use the server's current UTC offset;
  syslog lines without a year get the current one (the previous one when that would be in the future).
- **Entries**: `unit` = journal identifier, container name, or the audit `action`; `source` is the requested id. `truncated` = a source hit
  the 200 MB scan cap before filling the page (continue with `cursor`). The cursor is opaque (base64url JSON of per-source positions).
- **Live tail** (`/api/logs/stream`, `?token=` accepted): agent sources and the audit log are polled every 2 s (`LogTail`, rotation-aware),
  containers follow Docker's stream; one follower per source is shared by all viewers and alerts and stops when nobody listens. Messages:
  `{type:'entry', entry}`, `{type:'gap'}` (agent unreachable / > 2000 lines between polls / slow client), `{type:'dropped', count}` (over 200
  lines/s, once per second), `{type:'heartbeat'}` every 25 s.
- **Download**: lines `"<local RFC 3339 time> <source> <LEVEL> <unit>: <message>"`, continuation lines indented by 4 spaces; cut at 50 MB.
- **Audit**: `GET /api/audit` → `{total, page, size, items: [{id, ts /* ms */, username, action, target, detail, ip}]}` (`size` ≤ 200);
  `user` = exact username, `action` = prefix, `target` = substring, `q` = substring over all columns (wildcards are literal).
  `GET /api/audit/export?format=csv` (≤ 100 000 rows; cells starting with `= + - @` are prefixed with `'` against formula injection).
  Tenants only ever get their own rows (`audit` source and both endpoints).
- **Alerts**: body `{name, sources, pattern, level|null, threshold: {count, window_s}, cooldown_s /* default 1800 */, enabled /* default false */}`;
  the pattern is a regex **as written** (case-sensitive unless it starts with `(?i)`); responses add `preset`, `last_fired_at`, `created_at`.
  `POST …/test` → `{scanned, count, would_fire_now, matches /* ≤ 50 */}`. The evaluator reloads on every change (and every minute); counts are
  by arrival time. Telegram: event `log_alert` (toggle in notification settings), title = alert name, body = threshold, sources, the last
  matching line and a link (`https://<panel_domain>` or `https://<public_ipv4>:7843`) to `/logs` with the filters. The notification gate
  drops an identical title within 1 h, so cooldowns below 1 h behave like 1 h.
- **ManageSieve**: the body is optional (`{restart: true}`); a reload that fails because dovecot predates the package ends the job with
  `status: 'error'` and `result: {managesieve: false, needs_restart: true, error}`.

## Container file manager (phase 11)
Paths are absolute inside the container. Reads/listing use the Docker archive API (works for running and stopped containers); listing of a
running container first tries `docker exec` with `find -maxdepth 1 -printf` / busybox `stat` for speed, falling back to the archive
API (header streaming, abort after 20 000 entries / 64 MB). Writes use PUT archive (keeps the existing file's mode/uid/gid; new files
get the parent dir's uid/gid); delete/rename/mkdir use `docker exec` (rm/mv/mkdir) when running; when stopped they are allowed only inside a
volume or bind mount and are done on the host mountpoint by the agent (refusing paths that escape the mount after symlink resolution).
Each response carries `mount: {kind: 'volume'|'bind'|'tmpfs'|'image', name: string|null, persistent: boolean}` for the path; editing an
`image` path shows "lost when the container is recreated".
Access: owner/admin/manager → everything; operator → list/read/download only (phase 9 roles).
- `GET /api/docker/containers/{id}/files?path=/` → `{path, running, mount, entries: [{name, type: 'file'|'dir'|'link'|'other', size, mtime, mode, uid, gid, link_target}]}`
- `GET /api/docker/containers/{id}/files/content?path=` → `{path, content, encoding: 'utf8'|'base64', size, mode, mount}` (≤ 2 MB; binary → base64)
- `PUT /api/docker/containers/{id}/files/content` `{path, content, encoding, create?: boolean}`
- `POST /api/docker/containers/{id}/files/upload?path=<dir>` multipart (files, ≤ 200 MB total, `overwrite=0|1`)
- `POST /api/docker/containers/{id}/files/mkdir` `{path}` · `POST /api/docker/containers/{id}/files/rename` `{from, to}` ·
  `DELETE /api/docker/containers/{id}/files?path=&recursive=0|1` (refuses `/`, `/proc`, `/sys`, `/dev`)
- `GET /api/docker/containers/{id}/files/download?path=&token=` → file, or `<name>.tar.gz` for a directory
- `POST /api/docker/containers/{id}/files/extract` `{path, dest}` → `{dest, files, bytes, mount}`: unpacks a `.zip`, `.7z` or
  `.tar*` of the container into one of its folders, running or stopped, with no unzip/7z needed in the image. Agent op
  `container_extract`: `docker cp` copies the archive out to a throwaway `/var/tmp/neximus-cfx-*` folder, the listing is
  checked (absolute paths, `..`, links, devices/fifos and content above min(16 GB, half the free space) are refused;
  archive ≤ 4 GB), it is unpacked as `nobody`, and the files go back with `docker cp`, owned by the destination folder's
  uid:gid (the folder itself is not changed). The throwaway folder is always removed.
Every write is audited (`container.file_write|upload|delete|rename|mkdir|extract`).

**Container file manager — implementation notes (as built)**
- Listing / reading / writing / downloading follow symlinks (≤ 8 hops); responses then carry `resolved` (the real path). Delete and rename
  act on the link itself.
- List response extras: `resolved`, `truncated` (exec output > 16 MB or archive caps hit), `via: 'find'|'stat'|'archive'`. Listings
  are sorted folders first, then by name. Busybox images (alpine) answer through the `stat -c` fallback; images without a shell
  (distroless) and stopped containers through the archive.
- `GET …/files/content` extras: `resolved, uid, gid, mtime`; > 2 MB → 413 (download instead). `PUT …/files/content` accepts ≤ 5 MB;
  `create: false` (default) on a missing file → 404; refuses folders and special files.
- `mkdir` goes through PUT archive (a directory entry, mode 0755, owner = the parent folder's uid/gid), so it works for running AND
  stopped containers, anywhere in the filesystem, and needs no program in the image. Writes and uploads likewise work on stopped
  containers (Docker copies into the container's filesystem); only **delete / rename** of a stopped container are limited to volumes
  and bind mounts (agent op `ContainerMountFs`, which inspects the container itself, refuses running containers, mount roots,
  read-only mounts, tmpfs, moves across mounts and symlink escapes).
- Upload: every multipart part with a file name (base name only) goes into `path`; a name present twice → 400; existing names → 409
  `Already exists: … Send overwrite=1 to replace.`; an existing folder is never replaced; overwritten files keep their mode/uid/gid,
  new ones get 0644 and the folder's owner; files are spooled to a temp dir and streamed to Docker as one tar.
- Delete: a non-empty folder needs `recursive=1` (otherwise `rmdir` fails with its message); a mount root (`destination` itself) is
  refused; paths on a read-only mount → 409. Running containers: `rm`/`rmdir`/`mv` via `docker exec` as root (uid 0); a missing program
  (minimal images) → 400 "This container has no `rm` program …".
- Download: a file streams with `Content-Length` and `X-Content-Type-Options: nosniff`; a folder streams as `<name>.tar.gz` (gzip on the
  fly, nothing buffered). `/` downloads as `root.tar.gz`.
- Access levels live in `access::act::DOCKER_FILES_READ` (operator) and `DOCKER_FILES_WRITE` (manager).
- Live test: `cargo test -p cockpit-api docker_files::tests::live -- --ignored` (throwaway `nxtest-fm` container + `nxtest-fm-vol`).

## Phase 12 — F4 Login security

Owner decisions: 2FA stays **optional** (policy default `none`); the IP allowlist is built but **disabled**.
Everything here refuses API tokens (`refuse_token`) except the public `GET /api/auth/methods` and the passkey login endpoints.

### Passkeys (WebAuthn)
Implemented natively (pure-Rust ES256 / EdDSA / RS256 verification, own CBOR reader) instead of the `webauthn-rs` crate, which needs
OpenSSL in the release build. Attestation is not requested (`attestation: "none"`), credentials are discoverable (`residentKey:
"required"`). **RP ID = the request host without port**; WebAuthn does not work on IP-address hosts, so on `https://<ip>:7843`
everything answers `available: false` with a reason, and passkeys only work on the panel domain they were registered on.
Binary fields in options/credentials are base64url without padding (as in `PublicKeyCredential.toJSON()`).

- `GET /api/auth/methods` (public) → `{passkeys: {available, rp_id: string|null, reason: string|null}}`
- `POST /api/auth/passkey/start` `{login_ticket?: string}` → `{challenge_id, mode: 'passwordless'|'second_factor', options: PublicKeyCredentialRequestOptionsJSON}`
  (no ticket = passwordless with discoverable credentials and `userVerification: "required"`; with the ticket from a password
  login = second factor, `allowCredentials` = that user's passkeys, `userVerification: "preferred"`). Challenges live 5 minutes.
- `POST /api/auth/passkey/finish` `{challenge_id, credential: {id, rawId, type, response: {clientDataJSON, authenticatorData, signature, userHandle?}}}`
  → same body and cookies as a successful `POST /api/auth/login`. Rate limited like login.
- `GET /api/account/passkeys` → `{available, rp_id, reason, items: [{id, name, rp_id, created_at, last_used_at, backup_eligible, backed_up, transports: string[]}]}`
- `POST /api/account/passkeys/register/start` `{name?}` → `{challenge_id, options: PublicKeyCredentialCreationOptionsJSON}` (409 when unavailable on this host)
- `POST /api/account/passkeys/register/finish` `{challenge_id, name, credential: {id, rawId, type, response: {clientDataJSON, attestationObject, transports?}}}` → the passkey item
- `PATCH /api/account/passkeys/{id}` `{name}` · `DELETE /api/account/passkeys/{id}` (409 when it is the last second factor and the policy requires 2FA for this user)

### Login flow changes (`POST /api/auth/login`)
- A user has a **second factor** when TOTP is set. Then the password step answers `401 {error, totp_required: true,
  second_factor_required: true, methods: ['totp'|'passkey'...], login_ticket}`; finish with `totp` in the login body (as before) or with the
  passkey endpoints and `login_ticket` (valid 5 minutes, single use, bound to the user and the host). Users with passkeys but no TOTP
  log in with the password alone, or passwordless with a passkey — unless the policy requires 2FA for them, in which case the passkey
  becomes the required second factor (`methods: ['passkey']`).
- IP allowlist refusal after a correct password: `403 {error, ip_denied: true}` (audit `auth.ip_denied`).
- Success body adds `setup_2fa_required: boolean`. When true (policy requires 2FA and the user has neither TOTP nor a passkey) the session
  is restricted: every request except `/api/auth/*`, `/api/account/totp/*`, `/api/account/passkeys*`, `/api/account/password`,
  `GET /api/account/login-activity` answers `403 {error: "Set up two-factor authentication first."}`. API tokens are not affected by the 2FA policy.
- New device: a long-lived `cockpit_dev` cookie (HttpOnly, SameSite=Strict, Path=/api/auth, 400 days) identifies the browser; the first
  login of a user from an unknown device sends Telegram event **`login_new_device`** (not for the user's very first device).
  Audit detail of `auth.login` is `method=password|totp|passkey; device=<label>; new_device=0|1`.

### Sessions, devices, activity
- `POST /api/account/sessions/revoke-all` `{keep_current: boolean}` → `{revoked}`: revokes refresh tokens (except the caller's when
  `keep_current`) and invalidates every access token issued before now (`users.tokens_valid_after`); the caller refreshes silently.
- `GET /api/account/devices` → `[{id, label, first_ip, last_ip, first_seen, last_seen, current}]` · `DELETE /api/account/devices/{id}`
- `GET /api/account/login-activity?limit=50` → `[{id, ts, success, event, method, ip, device, new_device}]` (`event`: login, login_failed,
  totp_failed, passkey_failed, ip_denied, rate_limited)
- Admin: `GET /api/security/login/activity?user_id=&failed=0|1&limit=100` (same rows + `username`),
  `POST /api/security/login/users/{id}/revoke-sessions` → `{revoked}`.

### Policy (admin)
- `GET/PUT /api/security/login/policy` `{require_2fa: 'none'|'admins'|'all', min_password_length: 8-128 (default 8), session_ttl_hours:
  1-2160 (default 336 = 14 days, the refresh-token lifetime)}`. `min_password_length` applies to password changes and new users
  (account + admin endpoints); the CLI emergency reset keeps the built-in minimum of 8. Switching the requirement on for admins is
  refused (422) while the calling admin has neither TOTP nor a passkey, so an admin cannot restrict their own session by accident.
  A "view as" session is checked against the viewing admin (allowlist, log-out-everywhere), not the tenant.

### IP allowlist (admin)
State in setting `login_allowlist`: `{enabled, rules: [{cidr, note, user_id: number|null}]}` + an optional pending change.
A user may connect when the allowlist is disabled, or the client IP is loopback, or it matches a global rule (`user_id: null`) or one
of the user's own rules; a user with no matching rules at all **and** no global rules exists is not restricted (so rules for one admin
only restrict that admin). Checked at login, refresh, passkey login and on **every authenticated request** (sessions and API tokens).
- `GET /api/security/login/allowlist` → `{enabled, rules: [{cidr, note, user_id, username}], pending: {deadline, by, previous: {enabled, rules}}|null, your_ip, you_allowed}`
- `PUT /api/security/login/allowlist` `{enabled, rules}` → same (CIDR/IP validated, ≤ 200 rules). The change applies at once but stays
  **pending for 5 minutes**; if `POST /api/security/login/allowlist/confirm` is not called within that time (necessarily from an IP the
  new rules allow) the previous state comes back automatically. `POST /api/security/login/allowlist/cancel` reverts at once.
- Emergency: `neximus admin --allow-ip-reset` (as root on the server) disables the allowlist and drops a pending change.

### Security review fixes (phase 12, F4)
- **Client IP behind nginx (X-Cockpit-Proxy).** The API now trusts `X-Real-IP` only when the peer is loopback **and** the request
  carries `X-Cockpit-Proxy: <secret>` (constant-time compare). The secret (64 hex chars) lives in `/etc/neximus/proxy.secret`
  (0640 root:neximus, inside the full-backup config archive). Every panel-facing vhost (panel port, panel domain, status-page
  domains — all managed files in `/etc/nginx/neximus/http/` that `proxy_pass` to the API port) sends it with `proxy_set_header`,
  which replaces any header of that name a client sends (verified with nginx 1.30). A local process talking to 127.0.0.1:7800
  directly (tenant PHP, an SSRF in a hosted site) is therefore just `127.0.0.1`: it cannot borrow another address for the
  allowlist or the login rate limits. All addresses are canonical (IPv4-mapped IPv6 → IPv4) in `client_ip`, the allowlist and
  the rate-limit keys.
- **Upgrade without a blind window.** At every start the agent (`web::proxy_secret_upgrade`) creates the secret as
  `/etc/neximus/proxy.secret.pending` (0600), patches the managed http/ vhosts (insert or refresh the header after each
  `proxy_pass http://127.0.0.1:<api_port>`), runs `nginx -t` + reload with rollback, and only then publishes
  `/etc/neximus/proxy.secret`. While that file does not exist the API behaves as before (X-Real-IP from loopback trusted); once it
  exists (re-read every 30 s) the header is required. A failed patch keeps the secret pending and retries at the next start.
  Fresh renders (`panel_config`, `panel_domain_config`, `status_page_config`) include the header once the secret is published.
- **No loopback exemption** in the IP allowlist any more. Nothing on the server needs the API over HTTP for normal operation
  (the `neximus` CLI uses the database directly). Known HTTP callers: `scripts/migrate-aapanel.sh` phase `certs` (direct
  `http://127.0.0.1:7800` with an API token) and manual `curl` checks through `https://127.0.0.1:7843`; with the allowlist enabled
  they need a rule for `127.0.0.1` (or run with the allowlist off).
- **Passkeys only on the configured panel domain**: the RP ID must equal the `panel_domain` setting (Settings → Panel domain);
  any other Host — even a valid name — answers `available: false` / 409. `localhost` is accepted in development only.
- **Re-authentication to add a passkey:** `POST /api/account/passkeys/register/start` needs `password` (or `totp` when TOTP is set)
  in its body (422 otherwise; failures audited as `account.reauth_failed`, 10 tries / 15 min). A new passkey sends Telegram event
  **`passkey_added`**. `PUT /api/account/password` now answers `200 {passkeys: [...]}` and
  `POST /api/account/sessions/revoke-all` adds `passkeys`: passkeys are listed, never removed automatically.
- Challenges are consumed atomically (`DELETE … RETURNING`); `POST /api/auth/passkey/start` and `register/start` are limited to
  30 per IP per 15 minutes; `/api/auth/*` and the passkey endpoints accept bodies up to 64 KB (413 above).
- Signature counter: once a passkey has counted (stored > 0), a value ≤ the stored one is refused (also 0); the stored value never
  goes down. RSA keys must have a real modulus size of 2048–4096 bits.

## Phase 12 — F2 Uptime

Checks run inside the API (`routes/uptime.rs`, started from `tasks.rs`), at most 16 at a time, each with its own timeout.
Migration `0011_uptime.sql`.

Tables:
- `monitors (id, owner_id, name, kind 'http'|'tcp'|'cert', target, port, expect_status, keyword, interval_s, timeout_s, warn_days,
  auto 0|1, resource_type 'website'|'proxy'|NULL, resource_id, enabled, notify, paused_until, status 'pending'|'up'|'down'|'paused'|
  'disabled', fails, oks, last_check_at, last_latency_ms, last_status, last_error, last_cause, created_by_admin, created_at, updated_at)`.
  Auto monitors: one per enabled website and proxy (`UNIQUE(resource_type, resource_id) WHERE auto = 1`), reconciled every minute:
  created for new items, target follows the first domain (https when a certificate is attached), removed with the item, status
  `disabled` (no checks) while the item is disabled. Opting out = `enabled = 0` on the auto monitor (the row stays, so it is not re-created).
- `monitor_checks (monitor_id, t, ok, latency_ms, status, error, cause)` — raw, one per check, kept 30 days.
- `monitor_daily (monitor_id, day 'YYYY-MM-DD' WIB, checks, ok, latency_sum)` — kept 400 days.
- `monitor_incidents (id, monitor_id, started_at, ended_at, cause, error, notified_down, notified_up)`.
- `status_pages (id, slug UNIQUE, title, description, entries JSON [{monitor_id, label}], public, domain UNIQUE NULL, cert_name, created_at, updated_at)`.
- `user_permissions.max_monitors` (default 10, 0 = unlimited): manual monitors a tenant may own (auto monitors do not count).

Kinds:
- `http` — `target` = http(s) URL; up when the status matches `expect_status` (list/ranges, e.g. `200-399` default for manual, `100-499`
  for auto monitors: any answer below 500) and, when set, the body (first 1 MB) contains `keyword` (case-insensitive). Redirects followed (≤ 5).
- `tcp` — `target` = host, `port` required; up when a TCP connection opens.
- `cert` — `target` = host, `port` default 443; up while the certificate validates and expires in more than `warn_days` (default 14).
  `last_status` = days left. Checked every 6 h by default.

Auto monitors of websites/proxies probe twice when the public check fails: the same URL through 127.0.0.1 with the site's Host/SNI.
`cause` = `site_down` (fails locally too), `unreachable` (works locally: DNS, firewall or network), `certificate`, `timeout`,
`status`, `keyword`, `refused`, `dns`, `blocked` (SSRF guard).

State machine: 2 consecutive failures → `down` + incident opened + Telegram `monitor_down`; 2 consecutive successes while down →
`up` + incident closed + Telegram `monitor_up` with the downtime. Titles carry the incident id (`Situs mati: x (#12)` /
`Situs pulih: x (#12)`), so the 1-hour dedupe never hides a recovery; both events are sent during quiet hours. Telegram only for
monitors with `notify = 1` (default: auto monitors and monitors created by an admin; tenant monitors default off until F3 routes
messages to the tenant's own chat).

SSRF guard (monitors created by a non-admin): only `http`/`https` URLs or host names; addresses are checked at connection time (custom
DNS resolver, also for redirects): loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16 incl. metadata,
fe80::/10), CGNAT 100.64/10, 0/8, multicast, broadcast, documentation/benchmark ranges and IPv4-mapped forms are refused; the server's
own addresses are allowed only for HTTP(S) on ports 80/443 (their own sites), never for `tcp`.

Access: auto monitors follow their website/proxy (Viewer+ sees, Operator+ pauses/resumes/checks now, Manager+ opts out, changes
notify/interval). Manual monitors: the owner (creator) and admins; a manual monitor linked to a website/proxy is also visible to that
resource's collaborators (Viewer+). Status pages: admin only.

Endpoints:
- `GET /api/monitors?resource_type=&resource_id=&kind=&status=&auto=0|1` → `[Monitor]`
  `Monitor = {id, owner_id, owner, name, kind, target, port, expect_status, keyword, interval_s, timeout_s, warn_days, auto,
  resource_type, resource_id, resource_name, enabled, notify, paused_until, status, last_check_at, last_latency_ms, last_status,
  last_error, last_cause, uptime_24h: number|null, uptime_30d: number|null, recent: [{t, ok, ms}] /* last 30 checks */,
  open_incident: Incident|null, access}`
- `POST /api/monitors` `{name, kind, target, port?, expect_status?, keyword?, interval_s? (60–86400), timeout_s? (2–30, default 10),
  warn_days? (1–90), resource_type?, resource_id?, notify?, owner_id? (admin)}` → `Monitor` (quota `max_monitors`)
- `GET /api/monitors/{id}` · `PUT /api/monitors/{id}` (manual: every field above; auto: `enabled`, `notify`, `interval_s`, `timeout_s`)
  · `DELETE /api/monitors/{id}` (manual only; 409 for auto → set `enabled: false`)
- `POST /api/monitors/{id}/pause` `{minutes?: number /* omitted = until resumed */}` · `POST /api/monitors/{id}/resume`
- `POST /api/monitors/{id}/check` → `{ok, latency_ms, status, error, cause}` (runs now, not recorded; 6 per minute per user)
- `GET /api/monitors/{id}/history?range=24h|7d|30d|90d` → `{range, bucket_s, points: [{t, checks, ok, uptime, avg_ms}]}`
  (24h: per minute raw; 7d: 15 min; 30d: 1 h; 90d: 1 day from `monitor_daily`)
- `GET /api/incidents?monitor_id=&open=1&since=&limit=` → `[Incident]`
  `Incident = {id, monitor_id, monitor_name, started_at, ended_at, duration_s, cause, error}`
- `GET /api/uptime/summary` → `{total, up, down, paused, disabled, pending, open_incidents: [Incident]}` (what the caller can see;
  used by the dashboard, Pusat Kesehatan and the Telegram bot through `uptime::summary` / `uptime::open_incidents`)
- Status pages (admin): `GET/POST /api/status-pages`, `PUT/DELETE /api/status-pages/{id}` —
  `{id, slug, title, description, entries: [{monitor_id, label}], public, domain, cert_name, url}`;
  `POST /api/status-pages/{id}/domain` `{domain}` → `{job_id}` (DNS check, HTTP vhost, Let's Encrypt `status-<slug>`, HTTPS vhost
  proxying only `/` and `/status.json` to the page) · `DELETE /api/status-pages/{id}/domain`
- Public, no login: `GET /status/{slug}` (small HTML page, no JS, refresh 60 s) and `GET /status/{slug}.json`
  → `{title, description, state: 'operational'|'degraded'|'outage', updated_at, monitors: [{label, status: 'up'|'down'|'paused',
  uptime_24h, uptime_30d, uptime_90d, days: [{day, uptime|null}] /* 90 */}], incidents: [{label, started_at, ended_at, duration_s}] /* 14 days */}`.
  Only labels and states: never targets, addresses, errors or causes. 404 unless `public`. Cached 30 s; 120 requests per minute per IP.
- Agent ops: `StatusPageVhostApply {domain, cert, slug}` / `StatusPageVhostRemove {domain}` → `/etc/nginx/neximus/http/31-status-<domain>.conf`.

## Phase 12 — F1 Health & F14 Cleanup/Redis

All endpoints admin-only (`require_admin`); the ones marked † also refuse API tokens (`refuse_token`). Times are unix seconds;
"WIB" = Asia/Jakarta (UTC+7, no DST).

### F1 Health center
- `GET /api/health` → `{score: 0-100, level: 'ok'|'warn'|'error', generated_at, server: {uptime_s, boot_id, reboot_required,
  reboot_packages: string[]}, checks: HealthCheck[]}`
  `HealthCheck = {id, group: 'setup'|'security'|'reliability'|'updates', level: 'ok'|'warn'|'error', title, detail,
  fix: {href: string} | {action: 'updates_run'|'reboot'|'redis_migrate'} | null}` (titles/details in Indonesian).
  Check ids: `telegram`, `offsite_backup`, `full_backup_recent` (successful set < 36 h), `le_email`, `panel_domain`, `admin_2fa`
  (warn only), `cert_expiry` (< 14 days warn, expired error), `services` (watched service not active), `disk` (> 85 % warn, > 95 %
  error), `fail2ban`, `ufw`, `security_updates` (pending security updates; the held-back critical packages are listed separately
  in `detail` as "manual"), `unattended` (auto security updates off), `reboot_required` (warn + its packages), `password_file`
  (`/root/neximus-admin-password.txt` exists), `disabled_sites` (disabled websites whose files are kept), `php_eol` (sites on a PHP
  version past its end of life = error, < 60 days = warn), `redis_legacy` (aaPanel Redis still in use, fix `redis_migrate`).
  Score = 100 − 15 per error − 5 per warn (floor 0); level = worst check.
- `GET /api/health/updates` → `{unattended: {installed, enabled, dropin: boolean, blacklist: string[], default_blacklist: string[]},
  pending: [{package, version, suites, security: boolean, held: boolean}], reboot: {required, packages, auto_enabled, time: 'HH:MM',
  scheduled_at: number|null, last: {at, status}|null}, apt_busy: boolean, mechanism: 'unattended'|'dnf_automatic'|'notify_only',
  pkg: 'apt'|'dnf'|'pacman', family, pattern_syntax: 'regex'|'glob', checked_at: number|null}`. RHEL/Arch port: `unattended` keeps its
  name on every family (`installed`/`enabled` describe dnf-automatic on RHEL, the notify-only check elsewhere); the blacklist is apt
  regexes on Debian and dnf `exclude=` globs on RHEL (`pattern_syntax`); `checked_at` = last check of the notify-only families.
  `PUT` on Rocky/Alma/RHEL writes `/etc/dnf/automatic.conf` (security updates, the excludes in `[base]`, no reboot by dnf-automatic)
  and enables `dnf-automatic.timer`; on CentOS Stream / Arch nothing is applied automatically: `enabled: true` only makes sure the
  check tools are installed, pending updates are listed and notified. Health check `selinux_setup` (RHEL, warn): the panel's SELinux rules are incomplete
  (`problems` from the agent probe) — rerun install.sh or `scripts/lib/selinux.sh setup`.
- `PUT /api/health/updates` `{enabled: boolean, blacklist: string[]}` → same as GET. Writes `/etc/apt/apt.conf.d/52neximus-unattended`
  (`APT::Periodic::Update-Package-Lists/Unattended-Upgrade`, `#clear` + `Unattended-Upgrade::Package-Blacklist` regexes,
  `Unattended-Upgrade::Automatic-Reboot "false"` — reboots are the panel's job), validated with `apt-config dump`, restored on failure.
  Blacklist entries: ≤ 50, 1-100 chars of `[A-Za-z0-9^$.*+_\-\[\]()|?\\]`. Default (owner decision): `^docker-ce`, `^containerd\.io$`,
  `^mariadb-`, `^postfix`, `^dovecot-`, `^rspamd$`, `^nginx`, `^redis`.
- `POST /api/health/updates/run` † → `{job_id}` (job kind `system.security_updates`): `unattended-upgrade -v` (honours the blacklist)
  under the policy-rc.d guard (mail, Redis and Docker are never restarted by package scripts), `NEEDRESTART_MODE=l`.
- `GET /api/health/reboot` → `{auto_enabled, time, required, packages, scheduled_at, last}` · `PUT /api/health/reboot`
  `{auto_enabled, time: 'HH:MM'}` · `POST /api/health/reboot` † `{confirm: 'reboot', delay_minutes?: 1-60 (default 5)}` →
  `{scheduled_at}` · `DELETE /api/health/reboot` † cancels a scheduled reboot.
- Settings: `reboot_auto` ('1' default, owner decision), `reboot_time` ('03:00' WIB), `reboot_pending` (JSON `{at, boot_id}` while a
  reboot is under way), `reboot_last` (JSON `{at, status: 'done'|'failed'|'postponed'|'skipped', detail}`), `health_notified_day`.
- Automatic reboot (tasks): at `reboot_time` WIB, if `/var/run/reboot-required` exists: postpone by 15 min while a full backup /
  verify / fetch, a restore job, the Redis migration or apt/dpkg runs (until 05:00 WIB, then skip to the next day and say so);
  otherwise Telegram `reboot_scheduled` ("Server reboot dalam 5 menit", packages) and a transient timer `neximus-reboot` reboots after
  5 minutes. After the boot (boot_id changed) Telegram `reboot_done` (uptime, failed services, health score); if the boot_id did not
  change 30 min later, `reboot_done` reports the failure.
- Health watch (tasks, every 30 min): Telegram `health_degraded` once a day when the score is < 70 (lists error checks).

### F14-A Disk cleanup
- `GET /api/maintenance/cleanup` → `{generated_at, total_bytes, categories: [{id, label, description, bytes, safe: boolean,
  default_selected: boolean, refuse_token: boolean, items: [{id, label, bytes, path: string|null, command: string /* preview */}]}],
  largest_files: [{path, bytes, mtime}] /* 50 */, tenants: [{username, bytes}], docker: {images_bytes, build_cache_bytes, volumes_bytes}}`.
  Categories: `docker_dangling` (dangling images), `docker_unused_images` (not used by any container, running or stopped),
  `docker_build_cache`, `docker_unused_volumes` (never selected by default; a volume referenced by any container is never listed),
  `journal` (vacuum to 200 MB), `rotated_logs` (`/var/log/**/*.gz|*.N` older than 7 days), `apt_cache`, `leftovers`
  (`*.before-restore-*` folders, `/usr/local/bin/{neximus,cockpit}*.prev`, `/root/{neximus,cockpit}-*.prev`, `/root/{neximus,cockpit}-deploy-*`,
  `/root/*.new.tar.gz`, `/var/lib/neximus/cockpit.db.pre-*` older than 14 days), `caches` (`/var/cache/nginx/*`, `/var/cache/lsws/*`),
  `orphan_backups` (files in `/var/lib/neximus/backups/<owner>/` not known to the panel), `old_item_backups` (per-item backups
  older than 90 days that no schedule keeps).
- `POST /api/maintenance/cleanup` `{items: string[] /* item ids from the scan */}` → `{job_id}` (kind `maintenance.cleanup`);
  refuses API tokens when a volume or backup item is included; every item is re-validated (paths must match the allowed patterns,
  volumes must still be unreferenced); result `{freed_bytes, done: [...], failed: [{id, error}]}`; audit `maintenance.cleanup`.
- `GET/PUT /api/maintenance/cleanup/schedule` `{enabled: false, time: '04:30', items: ('journal'|'apt_cache'|'docker_dangling'|
  'rotated_logs')[]}` (safe categories only) → Telegram `disk_cleanup` with the freed size.

### F14-B Redis migration (aaPanel Redis 7.4 → Redis 7.4 from packages.redis.io)
- `GET /api/maintenance/redis` → `{old: {present, running, version, port, dir, path}, new: {installed, version, running},
  migration: {state: 'idle'|'scheduled'|'running'|'done'|'failed'|'rolled_back', scheduled_at, started_at, finished_at, error, job_id,
  keys_before, keys_after, version, old_removed_at, old_backup}, window: {from: '01:00', to: '02:00'}}`
- `POST /api/maintenance/redis/schedule` † `{at?: number}` (default: next 01:00 WIB; must fall in 01:00–02:00 WIB) ·
  `DELETE /api/maintenance/redis/schedule` † · `POST /api/maintenance/redis/run` † (now, confirm `{confirm: 'redis'}`) → `{job_id}`
  (kind `maintenance.redis`) · `POST /api/maintenance/redis/rollback` † `{confirm: 'redis'}` → `{job_id}`.
- CLI on the server (root): `neximus redis-migration status|schedule [--at <unix>]|cancel` (same rules; used by the deploy step).
- CLI on the server (root): `neximus telegram set-token` (token from stdin only, checked with getMe, audited without the secret) and
  `neximus telegram status`. `GET /api/notifications/settings` → `telegram` now carries `bot_saved`, `recipients` (chat id + every
  admin chat linked by QR/key) and `bot_username`; `configured` = token saved and at least one recipient (a chat id is optional).
  `POST /api/notifications/test` sends to all those recipients.
- Steps (agent op `RedisMigrate`, streamed): (1) read `/www/server/redis/redis.conf` (port, requirepass — never logged, dir,
  dbfilename, appendonly, maxmemory*, databases) and check the old server answers PING; (2) add the redis.io apt key
  (`/usr/share/keyrings/redis-archive-keyring.gpg`, fingerprint `54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C` verified), source
  `/etc/apt/sources.list.d/redis.list`, pin `/etc/apt/preferences.d/neximus-redis` (`6:7.4.*`, priority 1001), `apt-get update`,
  `--download-only` install of redis-server + redis-tools; (3) write `/etc/redis/cockpit.conf` (`include /etc/redis/redis.conf`, then
  bind 127.0.0.1 -::1, same port and password, dir /var/lib/redis, dbfilename dump.rdb, appendonly no, daemonize no, supervised
  systemd, copied maxmemory*/databases) and the unit drop-in `/etc/systemd/system/redis-server.service.d/cockpit.conf`
  (`ExecStart=/usr/bin/redis-server /etc/redis/cockpit.conf`); (4) downtime starts: record INFO keyspace, `SHUTDOWN SAVE` the old
  server, wait until its process is gone and the port is free, move `/etc/init.d/redis` to
  `/var/lib/neximus/redis-migration/redis.initd` and `update-rc.d -f redis remove`, daemon-reload; (5) install the downloaded
  packages offline with every service start denied (policy-rc.d), copy the RDB to `/var/lib/redis/dump.rdb` (redis:redis 0660),
  `systemctl enable --now redis-server`; (6) PING, compare keyspace (every db present, total keys ≥ 95 % of before: TTL keys may
  expire), re-enable AOF live with `CONFIG SET appendonly yes` + `CONFIG REWRITE`-free (written to cockpit.conf) when the old one
  used it; (7) wait 20 s, rspamd must be active with no Redis connection errors in its journal since the switch. Any failure after
  step 4 rolls back: stop + disable redis-server, restore the init script + rc links, start the old server, PING it.
  Telegram `redis_migration` (start, done with key counts, failure/rollback). State in setting `redis_migration` and
  `/var/lib/neximus/redis-migration/state.json`.
- Old folder: 7 days after a successful migration (redis-server and rspamd active, no rollback), `/www/server/redis` is archived
  to `/var/backups/redis-aapanel-<date>.tar.zst` (kept) and removed (`RedisRemoveOld`); Telegram `redis_migration`.
- Scheduler: a scheduled migration starts at its time inside 01:00–01:50 WIB; while something else is busy (full backup, apt) it waits;
  not started by 01:50 → moved to the next night and reported.

New agent ops: `HealthProbe`, `UnattendedConfig {enabled, blacklist}`, `SecurityUpdatesRun`, `RebootSchedule {delay_secs}`,
`RebootCancel`, `CleanupScan {known_backups}`, `CleanupRun {items: CleanupItem[]}`, `RedisStatus`, `RedisMigrate`,
`RedisRollback`, `RedisRemoveOld`. Telegram events: `health_degraded`, `reboot_scheduled`, `reboot_done`, `disk_cleanup`,
`redis_migration` (the reboot and Redis ones also go out during quiet hours). Migration `0010_maintenance.sql`
(`maintenance_log` + default settings `reboot_auto`, `reboot_time`).

## Phase 12 — F11 Docker updates & scan

Owner decisions: updates are always **manual**; the panel checks registries **daily** and sends a
Telegram notification; Trivy scans **weekly**; no auto-update. Migration `0014_image_updates.sql`.

### Update check
For every image used by a container, the panel compares the local image with its registry without pulling:
`HEAD /v2/<repo>/manifests/<tag>` (Docker Hub HEAD requests do not count against its pull limit) → `Docker-Content-Digest`.
- Equal to one of the local `RepoDigests` → `up_to_date`.
- Different and the remote is a manifest list / OCI index → the host platform's entry (`linux/amd64`, variant ignored except
  arm) is resolved with one GET; if that digest is in `RepoDigests`, or its config digest equals the local image id, only
  other platforms changed → `up_to_date`; else `update_available`.
- Local image without `RepoDigests` (built on the server, or referenced by id) → `local_build` ("built locally — no registry"),
  never an error. Images referenced by digest (`repo@sha256:…`) → `pinned`.
- Registry errors (404, unauthorized without credentials, network) → `error` with the message; Docker Hub `429` pauses all
  docker.io checks until `ratelimit-reset`/`Retry-After` (default 6 h) and marks those images `rate_limited`.
Auth: anonymous bearer tokens from the registry's `WWW-Authenticate` challenge (`Bearer realm=,service=,scope=`), with the
owner's saved credentials when one exists for that registry (basic challenge supported too). Supported: Docker Hub
(`docker.io` → `registry-1.docker.io`, `library/` added to one-part names), GHCR, Quay, any v2 registry over HTTPS.

```ts
type ImageUpdate = { image: string /* normalized ref, e.g. docker.io/library/postgres:17-alpine */; display: string /* as written */;
  status: 'up_to_date'|'update_available'|'local_build'|'pinned'|'error'|'rate_limited'|'unchecked';
  local_id: string|null; local_digest: string|null; remote_digest: string|null; error: string|null; checked_at: number|null;
  containers: {name: string, stack: string|null, service: string|null, owner: string|null, access: string}[];
  scan: ScanSummary|null };
type ScanSummary = { image_id: string; scanned_at: number; critical: number; high: number; medium: number; low: number; unknown: number;
  error: string|null };
type Vuln = { id: string; pkg: string; installed: string; fixed: string|null; severity: string; title: string|null; url: string|null; target: string };
```

- `GET /api/docker/updates` → `ImageUpdate[]` for images of containers the caller can view (Viewer+; admin: all).
- `POST /api/docker/updates/check` `{images?: string[]}` → `{job_id}` (Viewer+ for the images they can view; admin: all).
- `GET /api/docker/updates/settings` / `PUT` (admin) → `{check_enabled: true, check_time: "06:00", scan_enabled: true,
  scan_weekday: 0 /* Sunday */, scan_time: "05:00", notify: true}` (times in Asia/Jakarta).
- `POST /api/docker/containers/{id}/update` `{backup_volumes?: boolean}` → `{job_id}` (Manager+; refused with 409 for containers of
  a compose project — update the stack instead). Steps: check registry → backup named volumes (optional, see below) → pull (with the
  owner's registry credentials) → tag the old image `cockpit-rollback/<container>:<unix>` (keep the newest 3, older tags removed) →
  stop + rename the old container `<name>-cockpit-old-<unix>` → create the new one with the same name and configuration (env, cmd,
  entrypoint, labels, mounts, anonymous volumes re-attached by name, networks + aliases + static IPs, ports, restart policy,
  limits, healthcheck; values equal to the old image's defaults are dropped so the new image's defaults apply, like Watchtower)
  → start → health check → remove the old container. Health check: the container's own healthcheck must become `healthy` (≤ the
  healthcheck start period + 120 s), else it must stay running without restarts for 20 s; reverse proxies pointing at the
  container are probed through 127.0.0.1 before and after (a proxy that answered < 500 before and now fails → unhealthy).
  Unhealthy or any error after the old container was stopped → automatic rollback: remove the new container, rename the old
  back, start it (`result.rolled_back = true`).
- `POST /api/docker/stacks/{id}/update` `{services?: string[], backup_volumes?: boolean}` → `{job_id}` (Manager+). Services with a
  registry image (default: those with `update_available`) are pulled (`compose pull <services>`), their current images are tagged
  `cockpit-rollback/<stack>-<service>:<unix>`, then `compose up -d --no-deps <services>`; health check per container as above;
  rollback = retag the saved image to the original reference + `compose up -d --pull never --no-deps <services>`.
- `GET /api/docker/containers/{id}/rollbacks` → `[{tag, created_at, image_id, size}]`; `POST /api/docker/containers/{id}/rollback`
  `{tag}` → `{job_id}` (Manager+; same recreate path with the saved image retagged to the container's image reference).
  Stacks: `GET /api/docker/stacks/{id}/rollbacks` → `[{service, tag, created_at, image_id}]`, `POST /api/docker/stacks/{id}/rollback`
  `{service, tag}` → `{job_id}`.
- `GET /api/docker/update-runs?target=` → recent update/rollback runs `[{id, kind: 'container'|'stack', target, started_at, finished_at, job_id /* live log while the job is kept in memory */,
  status: 'running'|'ok'|'rolled_back'|'failed', old_image, new_image, rollback_tag, error, username}]`.
- Volume backup before an update: agent op `DockerVolumeArchive {volumes, label}` writes
  `/var/lib/neximus/backups/image-updates/<label>/<volume>.tar.zst` (root-only, archived live; folders older than 14 days are
  removed); the job log names the files.

### Private registries
- `GET /api/docker/registries` → `[{id, owner_id, owner, registry, username, created_at}]` (own; admin: all) ·
  `POST /api/docker/registries` `{registry, username, password, owner_id?}` (password write-only, encrypted with the vault; the
  credentials are verified against the registry first) · `DELETE /api/docker/registries/{id}` (owner or admin).
Used for update checks, `POST /api/docker/images/pull` stays as it was (anonymous); updates pull with the container owner's
credentials (stacks: a temporary `DOCKER_CONFIG` for `compose pull`, deleted afterwards).

### Trivy
- `GET /api/docker/trivy` → `{installed, version, path, cache_dir: '/var/lib/neximus/trivy', db_updated_at: number|null}`.
- `POST /api/docker/trivy/install` `{version?}` (admin, refuses API tokens) → `{job_id}`: agent op `TrivyInstall {version}` downloads
  `trivy_<v>_Linux-64bit.tar.gz` + `trivy_<v>_checksums.txt` from the official GitHub release (latest when omitted, resolved by
  the API), verifies the SHA-256, installs `/usr/local/bin/trivy` (root, 0755) and creates the cache dir owned by the panel user.
- `POST /api/docker/trivy/db-update` (admin) → `{job_id}` (`trivy image --download-db-only`).
- `POST /api/docker/images/scan` `{image}` → `{job_id}` (Operator+ of a container using the image; admin: any) — runs
  `trivy image --scanners vuln --format json --quiet --skip-db-update --cache-dir …` as the panel user (10 min timeout).
- `GET /api/docker/images/scan?image=` → `{summary: ScanSummary, vulns: Vuln[] /* sorted by severity, ≤ 2000 */}`.
Weekly schedule (settings above): DB update, then every image in use is scanned one at a time.

Telegram events: `image_update_available` (once per image and remote digest, one message per daily check listing them) and
`image_vulnerable` (CRITICAL > 0 for a new image id or more criticals than the previous scan; one message per weekly run).
Audit: `docker.update.check`, `docker.container.update`, `docker.stack.update`, `docker.*.rollback`, `docker.registry.add|remove`,
`docker.trivy.install`, `docker.image.scan`.

## Phase 12 — F6 Protection & F13 Analytics

### F6 Per-site protection

Part of each website's and proxy's WAF settings: `WafSite.protection` (nested object; existing rows without it get the safe preset).
Rendered in the nginx server block of nginx sites, of the nginx front of Apache/OpenLiteSpeed sites, and of proxies (not the panel,
webmail or status-page vhosts). Requests from the server itself (127.0.0.1, ::1, the server's own addresses), from the global WAF
whitelist, and to `/.well-known/acme-challenge/` are never blocked by these rules.

```ts
type Protection = {
  countries: { mode: 'off'|'block'|'allow'; list: string[] /* ISO alpha-2, upper case; allow mode always lets ZZ (reserved/private) in */ };
  bots: { block_bad: boolean; block_empty_ua: boolean; custom_ua: string[] /* substrings, case-insensitive, ≤ 50 × 100 chars */;
          allow_verified_search_only: boolean /* UA claims Googlebot/bingbot but the IP is not in Google's/Bing's published ranges → 403 */ };
  path_limits: { pattern: string /* literal path, `*` = wildcard; exact match unless it ends with `/` or `*` (prefix) */;
                 rpm: number /* requests per minute per IP, 1-6000 */; burst: number /* 0-1000 */ }[];
  hotlink: { enabled: boolean; extensions: string[] /* default jpg jpeg png gif webp avif svg mp4 webm mp3 */;
             allowed_referers: string[] /* domains or *.domain; the site's own names are always allowed */ };
  protected_paths: { path: string; users: { name: string; password?: string /* write-only */; has_password?: boolean /* read */ }[] }[];
};
```
Safe preset (default for new and existing sites): `bots.block_bad = true`, `bots.block_empty_ua = true`,
`path_limits = [{pattern: '/wp-login.php', rpm: 20, burst: 10}, {pattern: '/xmlrpc.php', rpm: 10, burst: 5}]`, everything else off.
Blocked requests get 403; path limits answer 429; protected paths 401 (basic auth, one htpasswd file per path under
`/etc/nginx/neximus/htpasswd/<site>/`, SHA-512 crypt hashes, file mode 0640 root:<web group>).

- `GET /api/websites/{id}/protection` · `PUT /api/websites/{id}/protection` `{protection}` (Manager+, `SITE_SETTINGS`) → `{protection, geo}`
- `GET /api/proxies/{id}/protection` · `PUT /api/proxies/{id}/protection` (Manager+, `PROXY_EDIT`)
  Password rules: a new user needs `password` (8-128 chars); an existing user without `password` keeps the old hash.
  Country rules are refused (422) while the country database is not downloaded.
  The generic `PUT /api/websites/{id}` / `PUT /api/proxies/{id}` `waf` field never changes `protection` (only these endpoints do);
  `waf.protection` in responses never contains password hashes.
- `GET /api/security/protection/defaults` → `{preset: Protection, bad_bots: string[], search_bots: string[], countries: string[] /* ISO codes */,
  hotlink_extensions: string[], path_presets: {wordpress: PathLimit[], api: PathLimit[]}}`
- `GET /api/security/geo` (admin) → `{available, updated_at, source_month, ranges_v4, ranges_v6, countries_in_use: string[],
  search_ranges: {updated_at, prefixes}|null, attribution: {text: 'IP Geolocation by DB-IP', url: 'https://db-ip.com'}}`
- `POST /api/security/geo/update` (admin) → `{job_id}`: downloads DB-IP Lite country data (`dbip-country-lite-YYYY-MM.csv.gz`, current
  month, falling back to the previous one) into `/var/lib/neximus/geo/`, Google's and Bing's crawler IP ranges, regenerates the nginx
  geo files when sites use country rules, reloads nginx. Runs by itself when the data is missing or older than 30 days (checked every 6 h).

nginx files: `http/07-protect.conf` (log format `cockpit_access`, shared bot/UA/country/self maps), `geo/country-v4.conf` (geo
`ranges`) and `geo/country-v6.conf` (CIDRs) holding only the countries used by some site (plus ZZ), `geo/self.conf`,
`geo/search-ips.conf`. A site's own maps and rate-limit zones are written at the top of its own config file (http level), so a
site/proxy config needs nothing but these shared files; the agent creates any missing shared file (placeholders, WAF globals
included) inside every `nginx_apply`, before `nginx -t`, so bootstrap, fresh installs and restores never reference undefined variables.

### F13 Traffic analytics

Same pipeline as before (`TrafficCollect` → `traffic_minute`/`traffic_daily`/`traffic_top`), extended:
- access logs of sites and proxies use log format `cockpit_access` = combined + ` $request_time` (the parser reads both);
- per minute/day: `bots`, `rt_count`, `rt_sum_ms`, `rt_p95_ms`; new top kinds `referrer` (host), `country`, `bot` (`<category>:<name>`,
  categories `search|ai|monitor|tool|unknown`), `method`, `ext`;
- unique visitors per site/day: `sha256(daily salt ‖ ip)` (first 16 hex) stored only for today (`traffic_uniques`); at the end of the day the
  count goes to `traffic_uniques_daily` and the hashes are deleted. The salt lives in the agent (`/var/lib/neximus/traffic-salt`, 0600) and
  is replaced every UTC day. Raw IP top lists keep the existing behaviour (top 50 per day).
- retention: minutes 30 days, days 1 year; top lists: top 50 per kind for 90 days, top 10 per kind up to 1 year.

- `GET /api/websites/{id}/analytics?range=24h|7d|30d|90d|1y` (Viewer+) and `GET /api/proxies/{id}/analytics` →
  `{range, bucket /* seconds */, series: [{t, requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, avg_ms, p95_ms}],
  totals: {requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, humans, bot_ratio, uniques, avg_ms, p95_ms, waf_blocked},
  top: {paths, referrers, countries, bots, statuses, methods, exts, user_agents, ips} /* [{key, count}] ≤ 20 */,
  geo: {available, attribution}}` (24h/7d/30d from minutes, 90d/1y per day; `p95_ms` is the request-weighted 95th percentile of the
  per-minute p95 values, an approximation; null when no line had a response time).
- `GET /api/websites/{id}/analytics/export?range=&token=` · `GET /api/proxies/{id}/analytics/export` → CSV of the series.
- `GET /api/analytics/summary?range=` (admin) → `{sites: [{kind, id, site, owner, requests, bytes, uniques, bots, bot_ratio, s4xx, s5xx,
  error_rate, p95_ms}]}` sorted by requests.
- `GET /api/analytics/engines?range=1h|24h` (visible sites only) → `{engines: [{engine: 'nginx'|'apache'|'ols'|'proxy', sites, requests,
  s5xx, p95_ms}]}` (dashboard pipeline tile).

## Phase 12 — F3 Telegram bot

The bot is the bot whose token is saved in Notifications (`telegram_bot_token`, encrypted). The API long-polls
`getUpdates` (no webhook, no new port); one poller per process. Users link their own private chat; the bot then answers
and acts **as that panel user**, through the same permission checks as the HTTP API. Replies are in Indonesian (HTML parse
mode, escaped). Audit rows written by the bot carry `ip = 'telegram'`.

### Pairing (QR or key)
- `POST /api/telegram/pairing` (any logged-in user; refused for API tokens and "view as") → `{id, code: "K7QX-M2PD",
  deep_link: "https://t.me/<bot>?start=K7QXM2PD", expires_at}`. 8 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, one
  time, 10 minutes, only its sha256 is stored; a user has at most 5 open codes (older ones are dropped). 409 when the bot is
  not configured, disabled, or its username is not known yet.
- The user scans the QR of `deep_link` (Telegram sends `/start <code>`) or types `/pair <code>` (dash and case ignored).
  Private chats only: codes sent from groups/channels are refused. 5 wrong codes from one chat within an hour → the chat is
  ignored for an hour. A chat belongs to one panel user (pairing again moves it); a user may link several chats.
- `GET /api/telegram/pairing/{id}` (the code's owner) → `{status: 'pending'|'linked'|'expired', expires_at, link: {id,
  tg_username, first_name, linked_at}|null}` — the panel polls it and shows the Telegram name for confirmation.
- `GET /api/telegram/links` → own links `[{id, user_id, username, chat_id, tg_username, first_name, linked_at, last_used_at}]`;
  admins: `?all=1` lists every link. `DELETE /api/telegram/links/{id}` (own link, or any link for admins) → 204.
- A link is removed automatically when the user's password changes or the account is disabled/deleted (checked on every
  message and every 10 minutes). `/putus` in the chat unlinks it too.

### Bot settings (admin)
- `GET /api/telegram/bot` → `{configured, enabled, bot_username, polling: {running, last_ok_at, last_error}, actions:
  string[], summary_enabled, summary_time: "07:00", links: number}`
- `PUT /api/telegram/bot` `{enabled?, actions?, summary_enabled?, summary_time?}` (refused for API tokens). `actions` ⊆
  `container` (restart/start/stop container), `web_service` (reload/restart nginx and PHP-FPM after a config test),
  `backup` (start a full backup), `ip_block` (block/unblock an IP), `monitor` (pause/resume an uptime monitor). Default: all,
  summary on at 07:00 WIB. Stored in setting `telegram_bot` (JSON).

### Commands
| Command | Who | |
|---|---|---|
| `/start [code]`, `/pair <code>` | anyone in a private chat | pairing; without a code: how to link |
| `/help` | linked | the commands this user may use |
| `/status` | linked | admin: CPU/RAM/disk/load, stopped services, monitors; tenant: own monitors, containers, sites |
| `/situs`, `/container`, `/sertifikat`, `/uptime` | linked | what the user can see (owned + shared) |
| `/kesehatan`, `/backup` | admin | health score + open issues; last/next full backup |
| `/restart`, `/nyalakan` (alias `/start_container`), `/matikan` (alias `/stop`) `<container>` | container Operator+ | confirm button (`/start` is reserved by Telegram for pairing) |
| `/reload <nginx\|phpX.Y-fpm>`, `/restart_layanan <…>` | admin | config test first; confirm button |
| `/backup_sekarang` | admin | confirm button |
| `/blokir <ip\|cidr>`, `/buka_blokir <ip\|cidr>` | admin | ufw `prepend deny` (fail2ban when ufw is off); /16 (IPv4) or /48 (IPv6) at most; loopback/link-local refused, also the server's own public IP; confirm button |
| `/jeda <monitor> [menit]`, `/lanjut <monitor>` | monitor Operator+ (auto) / owner (manual) | confirm button |
| `/putus` | linked | unlink this chat |

Action commands answer with an inline keyboard (Ya / Batal). The confirmation is single use, expires after 60 seconds, and only
the same chat **and** Telegram user can press it. Mail services and restores are never available. 20 messages per minute per
chat; more are ignored. New agent ops: `BotWebService {service, restart}`, `BotIpBlock {target, block}`.

### Daily summary
At `summary_time` (WIB, once a day, survives restarts) every linked chat gets a summary: admins — last 24 h of full backups,
disk use, certificates expiring within 14 days, uptime incidents (opened in 24 h and still open), pending security updates and
whether a reboot is required, stopped containers; tenants — their own monitors, certificates and containers.

### Notification routing
- Admin events (`notify::send`): the legacy chat id (if set) **and** every chat linked by an active admin (deduplicated). The
  bot token alone is enough when at least one admin chat is linked.
- Tenant resources: `monitor_down`/`monitor_up` of a monitor owned by a tenant go to that tenant's linked chats (whatever the
  monitor's `notify` flag says, which keeps controlling the admin chats). Event toggles and quiet hours apply to both.

## Phase 12 — F8 Staging & F10 WordPress

Owner decisions: the staging domain is typed each time; basic auth optional at creation; staging is
always `noindex`; WordPress core auto-updates minor/security only (WordPress default); plugins, themes and major core versions are
updated from the panel with a backup first and an automatic rollback; one-click admin login uses a single-use 60-second token.

### Website fields (migration 0017)
`websites.staging_of INTEGER NULL REFERENCES websites(id) ON DELETE SET NULL`, `websites.hardening TEXT DEFAULT '{}'`.
`Website` gains `staging_of: number|null` and `hardening: {noindex: boolean, block_xmlrpc: boolean, deny_uploads_php: boolean,
deny_sensitive: boolean}` (all false by default; the WordPress preset already blocks xmlrpc.php and PHP in uploads). Rendered by nginx for
every engine (in front of Apache/OLS too): `noindex` → `X-Robots-Tag: noindex, nofollow` + `/robots.txt` = `Disallow: /`;
`deny_sensitive` → 404 for wp-config.php, wp-config-sample.php, readme.html, license.txt, wp-admin/install.php,
wp-admin/setup-config.php, wp-content/debug.log.
- `PUT /api/websites/{id}/hardening` (Manager) `{noindex?, block_xmlrpc?, deny_uploads_php?, deny_sensitive?}` → `Website`.

### F8 Clone & staging
- `POST /api/websites/{id}/clone` (Owner/Admin of the source; WebHosting, plus Dbms when a database is cloned)
  `{name, domains: string[], as: 'staging'|'copy' (default staging), with_database: boolean (default true),
  search_replace: boolean (default true), basic_auth: {user, password}|null, ssl: {issue: boolean, challenge?, cf_config_id?}|null}`
  → `202 {job_id, website_id}`. Quotas of the source owner: +1 website, +1 database. The new website copies the source's settings
  (kind, web root, PHP version + settings, preset, rewrite, engine, WAF/protection, body size); no certificate unless `ssl.issue`.
  `as: 'staging'` sets `staging_of` and `hardening.noindex = true`. Job steps:
  1. files: the source folder is copied as the tenant (`sites/<src>` → `sites/<name>`); the copy's `.cockpit/` (login secrets) and the
     WordPress `cockpit-login.php` mu-plugin are removed;
  2. database (when `with_database` and the site config names a panel database: WordPress `DB_NAME`, Laravel `DB_DATABASE`): a new
     database `<owner>_<name>` (tenant prefix rules) + a new user with a generated password (kept encrypted like every panel DB user), the
     source is dumped and imported into it;
  3. config: wp-config.php `DB_NAME/DB_USER/DB_PASSWORD` (table prefix and `DB_HOST` kept) or Laravel `.env`
     `DB_DATABASE/DB_USERNAME/DB_PASSWORD/APP_URL` are rewritten as the tenant;
  4. URLs: WordPress `wp search-replace <old home> <new url> --all-tables-with-prefix --skip-columns=guid` (WP-CLI, as the tenant);
     other sites only get the config rewrite;
  5. the nginx site is written (`noindex` for staging, basic auth on `/` when given), then the certificate is requested when asked.
  Any failure removes what the job created (website, database, user, folder). Result
  `{website_id, name, url, database: {id, name, user_id, username}|null, replaced: number|null}`.
- `GET /api/websites/{id}/staging` (Viewer) → `{staging_of: {id, name, domains}|null, stagings: [{id, name, domains, created_at}]}`.
- `POST /api/websites/{id}/push` (`id` = the staging site; Owner/Admin of both sites)
  `{files: boolean (default true), database: boolean (default false), exclude: string[] (relative paths, default
  [".env", "wp-config.php", ".user.ini", "wp-content/cache"]; `.cockpit` is always excluded), delete: boolean (default false: production
  files missing on staging stay)}` → `202 {job_id}`. Job: per-item backups of the production site (and its database when `database`) →
  probe production domains → rsync staging → production as the tenant (files) and dump staging DB → import into the production DB +
  WordPress search-replace staging URL → production URL (database) → probe again; when a domain got worse (same rule as the engine
  switch: answered before, 5xx/no answer after, or 2xx/3xx → 4xx) the production folder is replaced by the backup and the database backup
  is imported back. Result `{backups: {site, database}, before, after, rolled_back}`.

### F10 WordPress toolkit
WP-CLI lives at `/usr/local/bin/wp` (phar from `https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar`, its
published `.sha512` checked). Every `wp` command runs **as the tenant** with the site's PHP CLI (`/usr/bin/php<v>`, else the LSPHP
binary of that version, else `php`), `--path=<web root>`, `WP_CLI_CACHE_DIR=<home>/tmp/wp-cli`; read commands use
`--skip-plugins --skip-themes`. Commands are a fixed list (`WpAction`), never free text.
- `GET /api/wordpress/wp-cli` (admin) → `{installed, version}` · `POST /api/wordpress/wp-cli` (admin) → `{job_id}` (install/update).
- `GET /api/wordpress` → `[{website_id, name, owner, domains, version, access, staging_of}]` WordPress sites the caller can view (detected
  by `wp-includes/version.php` + `wp-config.php` under the web root).
- `GET /api/websites/{id}/wordpress` (Viewer) → `{detected, wp_cli, version, core_updates: [{version, update_type}], plugins:
  [{name, title, status, version, update: 'available'|'none', update_version}], themes: [same], admins: [{id, login, email}], home, siteurl,
  debug, maintenance, db_size_bytes|null, auto_update: 'minor'|'none'|'all', disallow_file_edit, hardening}`. When WP-CLI is missing:
  `{detected, version, wp_cli: false}` only.
- `POST /api/websites/{id}/wordpress/update` (Manager) `{core: 'none'|'minor'|'latest', plugins: string[] ('*' = all), themes: string[]}`
  → `{job_id}`: per-item site backup (+ the database named in wp-config when it is a panel database) → probe → `wp core update [--minor]`
  + `wp core update-db`, `wp plugin update …`, `wp theme update …` → probe; worse → folder + database restored from the backups.
  Result `{backups, before, after, rolled_back, updated: {core, plugins, themes}}`.
- `POST /api/wordpress/bulk-update` `{website_ids, core, plugins, themes}` → `{job_id}`: the same per site, one after another (Manager on
  each; sites without access are skipped with a reason). Result `{sites: [{website_id, ok, rolled_back, error}]}`.
- `PUT /api/websites/{id}/wordpress/settings` (Manager) `{auto_update?: 'minor'|'none', disallow_file_edit?: boolean, hardening?: {…}}`:
  `minor` → `WP_AUTO_UPDATE_CORE = 'minor'`, `none` → `AUTOMATIC_UPDATER_DISABLED = true` (set with `wp config set` as the tenant);
  hardening as `PUT /hardening`. → the info object.
- `POST /api/websites/{id}/wordpress/login` (Manager) `{user_id?: number}` (default: the first administrator) → `{url, expires_at}`.
  The agent (re)writes `wp-content/mu-plugins/cockpit-login.php` and keeps a per-site secret in `sites/<name>/.cockpit/wp-login.key`
  (0600, the tenant; outside the web root or a dot folder nginx never serves; inside open_basedir). The token
  `<user_id>.<expires>.<nonce>.<hmac-sha256(key, "<user_id>.<expires>.<nonce>")>` is valid 60 s and once: the plugin checks the HMAC, the
  expiry and that the user is an administrator, then deletes `.cockpit/<nonce>.nonce` (no file → refused) and sets the auth cookie. Audit
  `wordpress.login`.
- `POST /api/websites/{id}/wordpress/maintenance` (Manager) `{enabled}` → `{maintenance}`.
- `POST /api/websites/{id}/wordpress/password` (Owner/Admin; refuses API tokens) `{user_id}` → `{user_id, login, password}` (shown once,
  sent to WP-CLI through stdin).
- `POST /api/websites/{id}/wordpress/search-replace` (Manager) `{from, to, dry_run}` → `{job_id}` (result `{replacements}`).
- `POST /api/websites/{id}/wordpress/fix-permissions` (Manager) → `{job_id}`: as the tenant, every entry the tenant owns under the
  site folder: folders `2750` (u=rwx, g=rx + setgid so the web group keeps reading), files `0640` (`0750` when the owner could
  execute it), nothing for others; symlinks and entries owned by someone else are skipped (result `{dirs, files, skipped}`).
- Telegram: none. Audit: `website.clone`, `website.push`, `website.hardening`, `wordpress.update|settings|login|maintenance|password|
  search_replace|fix_permissions|wp_cli`.

## Phase 12 — F7 DNS (Cloudflare editor + email DNS wizard)

Extends `routes/cloudflare.rs` (existing token/zone/record endpoints keep their paths and shapes) and adds
`routes/mail_dns.rs`. Never calls Cloudflare in tests (a local mock of the v4 API is used). DNS lookups go through
`hickory-resolver` with the host's resolv.conf, no cache, 3 s timeout × 2 attempts (`dnsx/`).

### Records (feature `can_manage_proxy_ssl`; the caller must own the Cloudflare config, admins any)
`Record = {id, type, name, content, ttl, proxied, priority, comment, warnings: string[]}`
Types: A, AAAA, CNAME, TXT, MX, NS, SRV, CAA, PTR. Rules (422 with the reason):
- name: "@" = zone apex, relative names are qualified with the zone, absolute names must be inside the zone; labels
  `[a-z0-9_-]`, `*` only as the first label, ≤ 253 chars.
- TTL 1 (automatic) or 30–86400; `proxied` only for A/AAAA/CNAME (proxied ⇒ TTL forced to 1).
- A/AAAA valid addresses (IPv6 canonicalised); CNAME/NS/PTR host names (a CNAME cannot point to itself);
  MX host + `priority` (default 10; "." = RFC 7505 null MX, priority 0); TXT unquoted/joined, ≤ 2048 chars;
  SRV name `_service._proto.name`, content `weight port target` (+ `priority`) or `priority weight port target`;
  CAA `flags tag "value"`, tag issue|issuewild|iodef|issuemail|issuevmc (iodef = mailto:/https: URL).
- 409 when a create/update would break the CNAME rule (CNAME next to any other record of the same name).
- comment ≤ 100 chars, one line.

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/cloudflare/{id}/zones/{zone}/records?q=&type=` | `Record[]` (q = substring of name or content, case-insensitive; type = exact) with per-record `warnings` |
| GET | `/api/cloudflare/{id}/zones/{zone}/records/conflicts` | `[{level: 'error'|'warn', code, name, message, ids}]` — codes: cname_with_others, cname_multiple, duplicate, multiple_addresses, mixed_proxy, spf_multiple, dmarc_multiple, target_is_cname |
| POST/PUT/DELETE | (unchanged paths) | validated as above; audit `dns.record_add|update|delete` with target = record name, detail `zone=<zone id> TYPE content` |
| POST | `/api/cloudflare/{id}/zones/{zone}/records/bulk` | `{ops: [{op: 'create', record} \| {op: 'update', id, record} \| {op: 'patch', id, proxied?, ttl?} \| {op: 'delete', id}]}` (≤ 200) → all ops are validated first (422 `{error, errors: [{index, message}]}` and nothing applied), then applied in order → `{results: [{index, ok, error, record?}], applied, failed}` |
| GET | `/api/cloudflare/{id}/zones/{zone}/export?token=` | BIND zone file (`text/plain`, attachment `<zone>.zone`): `$ORIGIN`, absolute names, TTL 1 = automatic, `; cf-proxied:true` comments |
| POST | `/api/cloudflare/{id}/zones/{zone}/import` | `{content, delete_missing?: false, apply?: false}` → preview `{zone, parsed, ignored: [{line, message}], errors: [{line, message}], plan: {create: RecordInput[], update: [{id, from, to}], delete: Record[], unchanged}}`; with `apply: true` (refused with 422 while `errors` is non-empty; refused for API tokens when `delete_missing`) → also `{results: [{action, name, type, ok, error}], applied, failed}`. Parser: $ORIGIN, $TTL (incl. 1h30m units), blank owner = previous owner, relative names, parentheses, comments, quoted strings; SOA, apex NS, records outside the zone and unsupported types (HTTPS, TLSA, …) are listed in `ignored`; TTLs outside 30–86400 become automatic (noted). Plan: identical records unchanged (updated only for TTL/proxy changes), a single changed record of a type+name is an update, the rest are creates; `delete_missing` deletes managed records absent from the file (never apex NS). ≤ 2 MB, ≤ 1000 changes. |
| GET | `/api/cloudflare/{id}/zones/{zone}/history?limit=100` | audit entries for this zone: `[{created_at, username, action, target, detail, ip}]` (dns.* and mail.dns_* actions whose detail names the zone id, or whose target is in the zone) |
| GET | `/api/cloudflare/match?domain=` | `{cf_config_id, label, zone_id, zone_name}` of the caller's Cloudflare account whose zone holds the domain (longest zone), or `null` |
| POST | `/api/cloudflare/point` | `{domains: string[], proxied?: false, cf_config_id?: number}` → A (+AAAA when `public_ipv6` is set) records pointing at this server, created or updated; without `cf_config_id` each domain's account/zone is found like `/match` → `{pointed: [{domain, cf_config_id, zone_name}]}` |

`point_domains` (used by website/proxy creation with `dns: {cf_config_id, proxied}`) treats `cf_config_id ≤ 0` as "find
the account whose zone holds each domain".

### Email DNS wizard (`routes/mail_dns.rs`; mail domain access as in phase 9: check = Viewer+, fix = Manager+)
`GET /api/mail/domains/{domain}/dns/check` → (read-only on the server; lookups bounded to 25 s)
```ts
{ domain, server: {ipv4: string|null, ipv6: string|null, helo: string /* postfix myhostname */},
  cloudflare: {cf_config_id, label, zone_id, zone_name} | null,   // the caller's account holding the domain's zone
  checks: Check[], dmarc_stage: {current: 'missing'|'none'|'quarantine'|'reject'|'invalid', next: string|null,
  next_record: string|null, explanation}, spf_lookups: number|null, summary: {ok, warn, error, info, unknown} }
Check = { id: 'mx'|'mail_host'|'spf'|'dkim'|'dmarc'|'ptr4'|'ptr6'|'helo', status: 'ok'|'warn'|'error'|'info'|'unknown',
  title, detail, found: string[], recommended: {type, name, content, priority?} | null,
  replaces: string|null /* existing record content the recommendation replaces */, fixable: boolean }
```
- **mx**: MX → hosts → addresses; ok when the lowest-preference MX reaches this server (warn for extra MX hosts that do
  not, or when another MX has a lower preference); null MX / none / elsewhere = error, recommended `MX <domain> 10 mail.<domain>`.
  **mail_host**: when that recommended host does not resolve here, recommended `A mail.<domain> <ipv4>`.
- **spf**: one `v=spf1` record; syntax (RFC 7208 terms, unknown modifiers ignored); RFC 7208 evaluation of the server's
  IPv4/IPv6 (ip4/ip6/a/mx/include/exists/redirect; ptr never matches; > 10 lookups or > 2 void lookups = permerror);
  total DNS-lookup terms counted through every include/redirect (`spf_lookups`, > 10 = error, ≥ 8 = warn); `+all` error,
  `?all`/no `all` warn. Recommended: a new `v=spf1 mx ip4:<ip> [ip6:<ip6>] ~all`, or the existing record with the server's
  addresses inserted before `all`/`redirect` (`replaces` = old content); several SPF records = error without automatic fix.
- **dkim**: rspamd key of the domain (agent `MailDkim`); `<selector>._domainkey.<domain>` must publish the same `p=` key;
  no key yet = warn (create it in Mail → DKIM).
- **dmarc**: one `v=DMARC1` record at `_dmarc.<domain>`; tags p/sp/pct/rua validated; missing → recommended
  `v=DMARC1; p=none; rua=mailto:postmaster@<domain>`; p=none = warn (monitoring only); quarantine/reject = ok; no rua = warn.
  `dmarc_stage` recommends the next step (none → quarantine → reject, other tags kept) with an explanation.
- **ptr4/ptr6**: PTR of the server's addresses must exist and resolve back (forward-confirmed); ≠ HELO name = warn.
  Recommended `{type: 'PTR', name: <reverse name>, content: <helo>}` is never fixable (set at the VPS provider).
- **helo**: postfix myhostname must be a FQDN resolving to this server (recommended `A <helo> <ipv4>`).
- `fixable` = the recommended record is A/AAAA/MX/TXT and its name lies in a Cloudflare zone of the caller's accounts.

`POST /api/mail/domains/{domain}/dns/fix` `{checks: string[] /* ids above, plus 'dmarc_next' */, cf_config_id?: number}`
→ re-runs the checks, then for each selected check publishes its recommended record in Cloudflare: TXT with `replaces`
→ the matching existing TXT record is updated (otherwise created); A/AAAA → upserted; MX → created (existing MX records are
kept; remove old ones yourself); `dmarc_next` → the DMARC record is set to `dmarc_stage.next_record`.
→ `{applied: [{id, action: 'created'|'updated', record}], skipped: [{id, reason}]}`; audit `mail.dns_fix` (detail names the
zone id). Without a Cloudflare zone for a record the check is skipped with the record to publish by hand.

**F11 implementation notes (as built).** Code: `api/src/registry.rs` (registry client), `api/src/routes/docker_updates.rs`,
`proto/src/imgupd.rs` (references, challenges, manifest lists, rollback tags, Trivy parsing), `agent/src/imgupd.rs`
(`TrivyInstall`, `DockerVolumeArchive`), migration `0014_image_updates.sql`.
- Scan triggers need Operator (`act::DOCKER_SCAN`), updates/rollbacks Manager (`act::DOCKER_UPDATE`); `GET` endpoints Viewer.
- Trivy runs as the panel user through the Docker socket (`--image-src docker`, so it never pulls); its vulnerability DB is
  downloaded from ghcr.io (the weekly run updates it first; an on-demand scan downloads it when missing).
- The scheduler keeps `docker_update_last_check` / `docker_scan_last` (WIB dates) in `settings`; the weekly run is visible as job
  kind `docker.image.scan_all`.
- Stopped containers are recreated but not started (no health check). The old container is renamed
  `<name>-cockpit-old-<unix>` during the swap and removed (without its volumes) once the new one is healthy.
- Live tests (throwaway `nxtest-upd*` resources, Docker Hub/GHCR network):
  `cargo test -p cockpit-api docker_updates::tests::live -- --ignored` and `… docker_updates::tests::live_registry -- --ignored`.

### F6/F13 implementation notes (as built)
- `Protection` is nested as `WafSite.protection`; path limits use `rpm` (per minute) because login pages need limits below 1 r/s.
- Never blocked (shared map `$cockpit_trusted`): 127.0.0.0/8, ::1, the RFC 1918 networks and fc00::/7, the server's own addresses
  (`ip -o addr`, refreshed on every site change), the global WAF whitelist, and `/.well-known/acme-challenge/`. Country codes come
  from geo files that hold only the countries some site uses plus `ZZ` (DB-IP's reserved/private ranges); any other address is `XX`
  (blocked in allow mode, passed in block mode). IPv4 uses nginx `geo … ranges`, IPv6 (no ranges support in nginx) is converted to CIDRs.
- `allow_verified_search_only` does nothing until both Google's and Bing's crawler lists are downloaded (then the shared map flags
  Googlebot/bingbot user agents from other IPs).
- `07-protect.conf` also sets `variables_hash_max_size 4096; variables_hash_bucket_size 128;` unless `/etc/nginx/nginx.conf`
  already sets them. Measured with ~400k IPv4 ranges + 100k IPv6 networks: `nginx -t` 0.27 s, ~28 MB RSS per worker (shared pages).
- First start of this version (60 s after start, then every 6 h): country data downloaded when missing/older than 30 days; once
  (setting `protection_preset_v1`) every website/proxy WAF JSON is rewritten with its protection made explicit and every enabled one is
  re-applied (new access log format + preset files), one by one with 0.5 s pauses; failures are logged and listed in the audit entry
  `security.protection_preset`.
- `GET /api/websites/{id}/analytics` also accepts `range=1h`. `totals.uniques` over several days is the sum of the daily counts
  (a visitor seen on two days counts twice: hashes cannot be linked across days by design).
- Agent ops: `GeoUpdate` (streams its log into the job), `GeoStatus`.

## Phase 12 — F5 Malware & F12 Mail operations

Owner decisions: ClamAV **`clamscan` on a schedule only** (no `clamd`), signatures from `freshclam`;
**definite ClamAV detections are quarantined automatically**, the panel's webshell heuristics are **reported only**; mail is
never modified (maildir scanned read-only, report only); rspamd configuration is not changed; postfix, dovecot and rspamd are
never restarted or reloaded by these features.

### F5 Malware scanner

Engine: `nice -n 19 ionice -c3 clamscan --infected --recursive --follow-dir-symlinks=0 --follow-file-symlinks=0
--cross-fs=no --max-filesize=25M --max-scansize=100M <dirs…>` (one run over every target, so the signature database is loaded
once), plus the panel heuristics (`cockpit_proto::malware::HEURISTICS`: eval of decoded strings, input passed to
system/exec/assert/create_function, `preg_replace /e`, variable functions called with request input, known webshell names,
very long base64 blobs in PHP, PHP files inside upload folders) over PHP-like files ≤ 2 MB. Symlinks are never followed.
A finding is `definite` (ClamAV signature) or `heuristic` (panel rule).

Quarantine = the agent moves the file (as root, through directory file descriptors opened with `O_NOFOLLOW`, so a swapped
symlink cannot redirect it) to `/var/lib/neximus/quarantine/<owner>/<site>/<id>` (0700 root) with `<id>.json` = original
relative path, uid, gid, mode, mtime, size, sha256. Restore puts it back with that metadata (refused when something exists at
the original path). Allowlisted sha256 values are skipped by later scans.

Tables (migration 0019): `malware_runs (id, started_at, finished_at, status running|done|error|cancelled, scope site|all|maildir,
website_id, files_scanned, definite, heuristic, quarantined, error, triggered_by)`, `malware_findings (id, run_id, website_id
NULL for maildir, target site|maildir, path, signature, kind definite|heuristic, sha256, size, status
open|quarantined|restored|deleted|ignored, quarantine_id, created_at, updated_at, acted_by)`, `malware_allowlist (sha256 PK,
note, created_by, created_at)`. Settings: `malware_schedule_enabled` (1), `malware_day` (0 = Sunday), `malware_time` ("04:00"
WIB), `malware_heuristics` (1), `malware_auto_quarantine` (1), `malware_maildir` (0).

| Method | Path | Who | Body / result |
|---|---|---|---|
| GET | `/api/malware/status` | admin | `{clamav: {installed, version, db_version, db_date, freshclam_active, db_present}, settings, running: {run_id, job_id}\|null, last_run, next_run}` |
| POST | `/api/malware/install` | admin (refuses tokens) | → `{job_id}` (apt `clamav clamav-freshclam`, mail/Docker held by policy-rc.d) |
| GET/PUT | `/api/malware/settings` | admin | `{schedule_enabled, day: 0-6, time: "HH:MM", heuristics, auto_quarantine, maildir}` |
| POST | `/api/malware/scan` | site Manager+ for `{website_id}`; admin for `{all: true}` or `{maildir: true}` | → `{job_id, run_id}`; 409 while another scan or a full backup runs |
| GET | `/api/malware/runs?website_id=` | admin: all; others: runs of sites they manage | `[MalwareRun]` |
| GET | `/api/malware/findings?website_id=&status=&kind=&run_id=` | admin; site Manager+ | `[Finding]` (maildir findings admin only) |
| POST | `/api/malware/findings/{id}/{quarantine\|restore\|delete\|ignore\|reopen}` | site Manager+ (maildir: admin, `ignore`/`reopen` only) | → `Finding`; `delete` refuses tokens (deletes the file in place, or the quarantined copy) |
| POST | `/api/malware/findings/bulk` | same | `{ids, action}` → `{done: [id], failed: [{id, error}]}` |
| GET | `/api/malware/allowlist` · DELETE `/api/malware/allowlist/{sha256}` | admin | entries; `ignore` adds the finding's hash |

`Finding = {id, run_id, website_id, website, target, path, signature, kind, sha256, size, status, quarantine_id, created_at,
updated_at, acted_by}`. Telegram event `malware_found` (once per run: counts per site + first paths; quarantined count).
Scheduled scans skip sites when ClamAV is not installed and postpone 30 min while a full backup runs.

### F12 Mail operations

Queue (agent: `postqueue -j`, `postsuper -d -` with ids on stdin, `postcat -hq <id>` headers only, `postqueue -f`):

| Method | Path | Who | Body / result |
|---|---|---|---|
| GET | `/api/mail/queue` | admin: all; mail-domain Viewer+: entries whose sender or a recipient is in their domains | `{entries: [{id, queue: active\|deferred\|hold\|incoming, arrival, size, sender, recipients: [{address, reason}], age_s}], counts}` |
| GET | `/api/mail/queue/{id}/headers` | same visibility | `{id, headers: [{name, value}]}` (≤ 64 KB, never the body) |
| POST | `/api/mail/queue/flush` | admin | `{flushed: true}` |
| POST | `/api/mail/queue/delete` | admin; domain Manager+ (only visible entries); refuses tokens | `{ids?: [], sender?: string, domain?: string}` → `{deleted}`. A tenant may delete an entry only when it drops no delivery to another account's mail domain here: all recipients in its domains, or its own outgoing mail (sender in its domains) with no recipient in another account's domain; otherwise **403** naming the refused ids (admins unchanged). |

Rspamd (agent talks to the controller on 127.0.0.1:11334; from 127.0.0.1 rspamd's `secure_ip` normally needs no password,
otherwise the plain password from `/etc/rspamd/local.d/worker-controller.inc` is used; never returned or logged):
`GET /api/mail/spam/history?limit=` → `[{time, message_id, sender, rcpt, subject, action, score, required, symbols:
[{name, score}], ip, size}]` (admin; domain owners: rows whose recipient is in their domains) · `GET /api/mail/spam/stat` (admin)
· `POST /api/mail/spam/learn` multipart `file` (.eml ≤ 10 MB) + `spam=1|0` (**admin only**: rspamd's Bayes data is shared by
every mail domain on this server, so a tenant could otherwise shift spam scoring for everyone — security review, phase 12).

Deliverability (admin): `GET /api/mail/deliverability` (last result) · `POST /api/mail/deliverability/check` → result:
`{checked_at, ipv4, ipv6, hostname, dnsbl: [{zone, ip, listed: true|false|null, codes, note}], ptr: {ipv4, ipv6, matches},
helo: {hostname, resolves_to_server}, tls: {starttls, subject, names, matches_hostname, expires_at}, port25_out: {ok, error},
score: 0-100, advice: [string]}`. Default zones: zen.spamhaus.org, b.barracudacentral.org, bl.spamcop.net, psbl.surriel.com,
dnsbl-1.uceprotect.net (setting `mail_dnsbl_zones`). 127.255.255.x answers (Spamhaus refusing public resolvers) = `null`
(unknown). Checked daily at 06:00 WIB; Telegram `mail_blacklisted` when a zone newly lists the server.

Mailbox import (admin or domain Manager+): `POST /api/mail/import` `{mailbox: "local@domain", host, port, security:
ssl|starttls, username, password}` → `{job_id}`. Runs `doveadm -c <temp config> import -s -u <mailbox> imapc: "" ALL`
(dovecot's own IMAP client; no local mailbox password needed, no package, no mail config change). The temp config (0600 root,
`!include` of the main dovecot config + `imapc_*` settings) holds the remote credentials, is deleted after the job and never
logged; re-running copies messages again (no deletion of local mail).

Delivery log: `GET /api/mail/delivery?address=&since=&until=&limit=` (mail-domain Viewer+ for the address's domain, admin) →
log entries from `journal:postfix` + `file:mail` matching the address (Logs module).

### F8/F10 implementation notes (as built)
- Agent ops: `SiteClone`, `SiteSync` (rsync `-a --no-owner --no-group --safe-links`, anchored `--exclude=/…`, rsync's size+mtime check),
  `SiteRestoreReplace`, `SiteDbConfigRead`, `SiteDbConfigWrite`, `WpCliInstall`, `WpCliStatus`, `WpDetect`, `WpInfo`, `WpRun`
  (`WpAction`: core_update, core_update_db, plugin_update, theme_update, config_set, config_delete, maintenance, search_replace,
  reset_password, option_get), `WpLogin`, `SiteFixPermissions`.
- WordPress detection needs `wp-includes/version.php` in the web root and a `wp-config.php` there or one folder up.
- `GET /api/websites/{id}/wordpress` also returns `website_id`; `core_updates` is `[]` when WordPress is current (WP-CLI prints text
  then). `plugins`/`themes` are WP-CLI's rows (`update` = `available`|`none`|`version higher than expected`).
- Clone: the new website row exists (disabled) while the job runs and is removed with its folder, database and user on failure. The
  database copy goes through a temporary gzip dump in the owner's backup folder (deleted afterwards). URLs are replaced from the copy's
  `home` option to `https://<first domain>` when `ssl.issue`, else `http://…`. A WordPress source without WP-CLI on the server is refused
  (400) when `search_replace` is on. The certificate is requested after the site is live; `cert_job_id` is in the result.
- Push and WordPress updates need the caller's Dbms permission when a database is involved (403 otherwise; nothing is changed). A failed
  WP-CLI command also triggers the restore. The update job ends `error` with `result = {ok:false, rolled_back:true, error, before, after}`
  after a restore. Bulk results: `{sites: [{website_id, ok, rolled_back, error}]}`.
- `POST /api/websites/{id}/wordpress/login` works without a body; the link is `<site URL>/?cockpit_login=<token>` (https when the site has
  a usable certificate). WordPress must have `wp-content/` under the web root.
- New access levels (`access::act`): `SITE_WP_MANAGE` = Manager, `SITE_WP_PASSWORD` = Owner, `SITE_CLONE` = Owner, `SITE_PUSH` = Owner.

## Phase 12 — F9 Apps (Node.js, Python, Go)

A website can be an **app**: an application started by systemd under the tenant's Linux user, listening on a loopback port
the panel assigns, with nginx in front (TLS, WAF, protection, ACME) proxying everything to it (WebSocket upgrades included).

Storage: `websites` row (its `kind` column stays `static` because of its old CHECK) + `app_sites (website_id PK, port UNIQUE
20000–29999, spec JSON without env, env_enc = vault-encrypted JSON [{key, value, secret}], last_build_at, last_build_ok)`.
API responses report `kind: "app"` and an `app` object. Quota `max_apps` (default 3, 0 = unlimited); an app also counts as a website.

```ts
type AppRuntime = 'node' | 'python' | 'go' | 'binary';
type AppSettings = {            // GET responses
  runtime: AppRuntime; version: string | null;   // node "18"|"20"|"22"|"24"; python "3.10"… (python3.X on the server); go/binary null
  start: string;                // split into arguments without a shell; ${PORT}-style references are expanded by systemd
  shell: boolean;               // run `start` with /bin/sh -c (as the tenant, sandboxed)
  workdir: string;              // relative to the site folder
  port: number;                 // given by the panel
  env: {key: string; value: string | null /* null for secrets */; secret: boolean}[];
  build: string | null;         // /bin/sh -c in a transient sandboxed unit
  health_path: string | null;   // GET 127.0.0.1:<port><path> for the status
  memory_max_mb: number; cpu_quota: number /* % of one core */; tasks_max: number; restart: 'always' | 'on-failure';
  build_memory_mb: number; build_cpu_quota: number; build_timeout_s: number;
  last_build_at: number | null; last_build_ok: boolean | null; created_at: number; logs_source: string /* "app:<id>" */;
};
type AppInput = Partial<Omit<AppSettings, 'port' | 'env' | 'last_build_at' | 'last_build_ok' | 'created_at' | 'logs_source'>> & {
  env?: {key: string; value?: string | null /* omitted/null = keep the stored value (secrets) */; secret: boolean}[];  // whole list
};
```

Defaults: node 22, memory 512 MB, CPU 100 %, 512 tasks, restart always, build 1024 MB / 200 % / 900 s.
Reserved env names (set by the panel): PORT, HOST (127.0.0.1), HOME (`<site>/.home`), PATH, USER, LOGNAME, SHELL, LD_*.
Node apps get `NODE_ENV=production`, Python apps `PYTHONUNBUFFERED=1` unless set.

- `POST /api/websites` with `kind: "app"` + `app: AppInput` (`start` required; `web_root`, PHP and engine are ignored/nginx).
  When the runtime is missing (first app of a Node.js major, or `python3.X-venv` not installed) the response carries
  `runtime_job_id`: a job that installs the runtime, then writes the site. Otherwise the unit is written at once.
  A crashing app does not fail the create (it may need a build first): see the status.
- `PUT /api/websites/{id}` refuses switching a site to/from an app and refuses `app` (use the endpoint below).
- `GET /api/websites/{id}/app` (Viewer) → `{app: AppSettings & {unit}, status: {installed, active, state, sub, enabled, pid, memory,
  restarts, since, exit_status, port, listening, port_owner: {owner: 'none'|'app'} | {owner: 'other_app', site} | {owner: 'other', unit|null},
  health /* HTTP status of health_path */}, enabled, logs_source}`; `app.port_conflict` = `"app:<site>" | "other:<unit>" | null`
  (set by the 60 s check below).
- `PUT /api/websites/{id}/app` (Manager) `AppInput` → `{app, job_id?}` (job when a runtime must be installed first); rewrites the
  unit + env file and restarts the app; restored on failure.
- `POST /api/websites/{id}/app/start|stop|restart` (Operator) → `{action, active, log?}` (`log` = last journal lines when it
  did not stay up). Start/restart refused while the website is disabled.
- `POST /api/websites/{id}/app/build` (Manager) → `{job_id}`: installs a missing runtime, runs the build (streamed), records
  `last_build_at/ok`, then restarts the app. One build per site at a time.
- `GET /api/apps/runtimes` (web hosting) → `{node: string[] /* installed majors */, node_available: string[], python: [{version, venv}], arch}`
- `POST /api/apps/runtimes` (admin) `{runtime: 'node'|'python', version}` → `{job_id}`.
- Logs: source `app:<website id>` in the Logs module (journal of `neximus-app-<site>.service`), visible to the site's viewers;
  listed by `GET /api/logs/sources` under group `websites`.

On the server:
- Unit `/etc/systemd/system/neximus-app-<site>.service`: `User/Group=cp-<tenant>`, `WorkingDirectory=<site>/<workdir>`,
  `EnvironmentFile=-/etc/neximus/apps/<site>.env` (0640 root:cp-<tenant>; the only plain copy of the env),
  `ExecStart=/usr/bin/env -- <argv…>` (PATH resolves `node`, `npm`, `.venv/bin/uvicorn`, `./server`…) or `/bin/sh -c "…"`,
  `MemoryMax`, `CPUQuota`, `TasksMax`, `Restart`, and the sandbox: `NoNewPrivileges, ProtectSystem=strict, ProtectHome,
  TemporaryFileSystem=/var/www/users:ro + BindPaths/ReadWritePaths=<site folder>` (other tenants' folders are invisible),
  `PrivateTmp, PrivateDevices, ProtectKernel*, ProtectControlGroups, ProtectClock, ProtectHostname, ProtectProc=invisible,
  RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK, RestrictNamespaces, RestrictRealtime, RestrictSUIDSGID,
  LockPersonality, SystemCallArchitectures=native, UMask=0027`, and `SocketBindAllow=tcp:<port>`, `SocketBindAllow=udp`,
  `SocketBindDeny=any` (the app may listen on its own port only; outbound connections are not limited). The port is on
  127.0.0.1 by convention (`HOST`); ufw keeps 20000–29999 closed from outside in any case.
  **Ubuntu 22.04's systemd 249 is built without the BPF framework, so SocketBind\* is silently not enforced there** (checked in
  a 22.04 container: an app could bind another port). The panel therefore checks which cgroup owns the listening socket
  (`port_owner`) in the status and after every (re)start, and warns when another process holds an app's port. Unix permissions
  plus the TemporaryFileSystem keep tenants out of each other's files either way.
  Every 60 s the API asks the agent (`AppPorts`) who listens on each enabled app's port. A new conflict is stored in
  `app_sites.port_conflict`, audited (`app.port_conflict`) and sent once (Telegram event `app_port_conflict`, to the site
  owner's linked chats and the admins); it is cleared (`app.port_conflict_resolved`) when the port is back with its app.
  When the holder is another app site, `POST …/app/start|restart` of that other app is refused (409) while the conflict lasts.
- Builds: `systemd-run --wait --pipe --collect --uid/--gid=cp-<tenant>` with the same sandbox, `MemoryMax`, `CPUQuota`,
  `RuntimeMaxSec`; Python apps get `<site>/.venv` created first (`python3.X -m venv`).
- Runtimes: Node.js from `https://nodejs.org/dist/latest-v<major>.x/` — the Linux tarball listed in `SHASUMS256.txt`,
  sha256-verified (HTTPS + checksum; the SHASUMS GPG signature is not checked), unpacked to `/opt/cockpit/runtimes/node/<major>`.
  Python: the distro's `/usr/bin/python3.X` + apt `python3.X-venv` when missing.
- Full backups already include `/etc/neximus` (env files) and every `/etc/systemd/system/neximus*.service` (app units);
  `restore-server.sh` restores the units, downloads the Node.js versions they use and starts them (Python virtualenvs come back
  with the site folders).

### F5/F12 implementation notes (as built)
- Webshell rules are the panel's own Rust/regex heuristics (`proto/src/malware.rs` `HEURISTICS` + "PHP in upload folder"),
  not a custom ClamAV database: they are reported only, ClamAV detections are the only "definite" ones (auto-quarantine).
- `ignore`: an admin also adds the file's sha256 to the global allowlist; a site manager only hides that finding (a tenant
  cannot allowlist a hash for every site). Re-scans skip files already open/ignored/quarantined with the same hash.
- ClamAV is installed from `POST /api/malware/install` (not as an "Install software" component). The weekly scan (Sunday
  04:00 WIB default) only runs when ClamAV is installed; manual scans without ClamAV run the heuristics only.
- `malware_maildir` defaults to off; mail findings can only be ignored.
- Quarantine/restore/delete go through directory fds opened with O_NOFOLLOW from /var/www/users and `renameat2(RENAME_NOREPLACE)`
  (copy + unlink across file systems); restore refuses when the original folder changed or the name exists again.
- DNSBL default list drops dnsbl.sorbs.net (the service shut down in 2024); zones are configurable in setting `mail_dnsbl_zones`
  (JSON array). IPv6 is only queried against Spamhaus.
- Mailbox import uses `doveadm import` with dovecot's imapc client instead of imapsync: imapsync needs the local mailbox
  password or a dovecot master user (a mail config change), doveadm needs neither and no new package.
- Telegram events `malware_found`, `mail_blacklisted` are registered in `notify::EVENTS`.

### Security review fixes (phase 12, after the F1–F14 review)

**App port watchdog and Unix-socket mode (F9).** systemd 249 ignores `SocketBindAllow/Deny`, so the panel enforces the app
port range (20000–29999) itself:
- Every 10 s the API calls `AppPorts {apps, enforce: true}` (every app keeps its port reserved, socket mode included). The agent
  looks at every TCP listener in the range (`ss -ltnpH`): a listener that is not the assigned app's own unit
  (`neximus-app-<site>.service` cgroup; the 0.1 name `cockpit-app-<site>.service` is recognised too) is stopped when its owner is a tenant (`cp-*`) or any uid ≥ 1000 (SIGTERM, SIGKILL after
  3 s if the same process — same start time — is still there); root and system accounts (uid < 1000) are never killed, only
  reported. Free ports of the range are watched too (pre-binding them is how a squatter waits for the next app). The answer is
  `{apps: [{name, port, owner, pid}], actions: [{port, pid, uid, user, unit, expected, verdict: 'kill'|'report', action:
  'terminated'|'killed'|'gone'|'reported'}]}`; each stopped process is audited (`app.port_squatter_stopped`) and sent as Telegram
  `app_port_conflict` (to the site owner's chats + admins); a reported root/system listener once per port + pid
  (`app.port_listener_reported`). `port_conflict` (status) still tracks the current holder as before.
- `AppControl {name, action, port?}`: on start/restart of a port-mode app the port is freed first (tenant/unprivileged squatter
  stopped, root/system holder → the start is refused with its unit/pid), and after the start the listener must be the app's own
  unit; a squatter that slipped in is stopped and the app restarted once, otherwise the app is stopped and the call fails. The
  answer carries `squatters: [...]`.
- `AppSettings.listen: 'port' | 'socket'` (default `port`; `AppInput.listen` to change it). Socket mode: the app gets
  `SOCKET=/run/neximus-apps/<site>/app.sock` instead of `PORT`/`HOST` (`SOCKET` is reserved), `ReadWritePaths` + `UMask=0007` for
  that folder, `ExecStartPre=-/bin/rm -f -- <socket>`; the folder is `2750 cp-<tenant>:<web group>` (setgid), recreated at boot
  by `/etc/tmpfiles.d/neximus-app-<site>.conf` (`systemd-tmpfiles --create` at apply); nginx proxies to
  `http://unix:/run/neximus-apps/<site>/app.sock:`. Only the tenant and the web group can reach the socket, so no other local
  process can stand in for the app. Use it with frameworks that can listen on a Unix socket (Node `server.listen(path)`,
  gunicorn/uvicorn `--uds`, Go `net.Listen("unix", …)`).

**Registry credentials (F11).** A tenant's containers/stacks are checked and pulled only with that owner's saved registry
credentials; administrators' credentials are used only when every owner of the image is an administrator (or the container has
no panel owner). An owner name the panel does not know never falls back to an administrator's credentials.

**Protection (F6).** Protected paths (basic auth) and path rate limits match the path case-insensitively (`~*`), so `/Admin`
does not get around a rule for `/admin` in front of backends that route case-insensitively.

**Root file operations on tenant paths.** See docs/SECURITY.md: per-item backups now archive as the tenant (to a file root
created), full backups enter tenant folders through descriptors, and every root rename/move/chown/delete under
`/var/www/users` (site restore/move aside, staging restore, ownership transfer, container bind-mount ops, disk cleanup) works on
`O_NOFOLLOW` descriptors; malware site scans run with the tenant's rights.


## Panel migrations: `neximus import` (1Panel, cPanel, Plesk)

`neximus import --file inventory.json --owner NAME [--dry-run]` (run by the `scripts/migrate-*.sh` scripts) now takes
inventories from several panels:

- `source.panel`: `aapanel` (default when absent), `1panel`, `cpanel` or `plesk`. Imported websites, proxies and
  databases get that value in their `source` column; the panel shows it as a badge, and the scripts' `certs` step
  re-issues Let's Encrypt only for hosts of its own source.
- `mail.mailboxes` (`address`, `full_name`, `quota_mb`, `active`) and `mail.aliases` (`address`, `goto[]`, `active`):
  created on THIS server's mail system through the agent (domain, mailbox, alias ops). A new mailbox gets a random
  16-character password; existing mailboxes keep theirs. The report's `mail_passwords` map carries the new passwords;
  the migration script moves them to a root-only file and strips them from the saved report. When the server has no
  mail system, mail is skipped with a warning (`install.sh --with-mail`).
