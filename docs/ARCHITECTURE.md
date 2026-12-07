# Arsitektur Neximus Cockpit

Panel hosting pengganti aaPanel: satu binary web API (`cockpit`, Rust + Axum) yang juga menyajikan SPA SvelteKit,
dan satu daemon root kecil (`cockpit-agent`) yang menjadi satu-satunya proses yang mengubah sistem.

## Diagram alur

```
 Browser (SvelteKit SPA, xterm.js)
    │  HTTPS :7843 (nginx, sertifikat panel)            WebSocket: stats, log, exec, terminal
    ▼
 nginx ──proxy──► cockpit  (user: cockpit, 127.0.0.1:7800)
                    │  • JWT 15 mnt + refresh cookie httpOnly (rotasi), TOTP 2FA
                    │  • RBAC: role + feature flag + kuota per user (user_permissions)
                    │  • SQLite /var/lib/cockpit/cockpit.db (sqlx, WAL)
                    │  • rahasia AES-256-GCM (nx1:) dengan /etc/cockpit/secret.key
                    │
                    ├── Unix socket /run/cockpit/agent.sock ──► cockpit-agent (root)
                    │       JSON bertipe (enum Op), dicek ulang, SO_PEERCRED      │
                    │       FD passing (SCM_RIGHTS) untuk file & PTY               ├─ nginx: /etc/nginx/cockpit/*, nginx -t, reload/rollback
                    │                                                              ├─ PHP-FPM pool per situs (user cp-<tenant>)
                    │                                                              ├─ certbot (HTTP-01 / DNS-01 Cloudflare)
                    │                                                              ├─ Pure-FTPd (pure-pw), ufw, systemctl, apt
                    │                                                              ├─ useradd tenant, file manager (setfsuid), PTY
                    │                                                              ├─ cron.d, tar backup, MariaDB/Postgres bootstrap
                    │                                                              └─ mail: postfixadmin.db, doveadm
                    ├── /var/run/docker.sock ─► Docker Engine (bollard): container, log, stats, exec, image, volume, network
                    ├── docker compose (proses) ─► stack di /var/lib/cockpit/stacks/<owner>/<name> atau diadopsi (/www/dk_master)
                    ├── MariaDB / PostgreSQL (sqlx, login cockpit_admin) ─► provisioning, SQL console, dump/restore
                    └── HTTPS ─► api.cloudflare.com (token terenkripsi): zone, record A/AAAA/CNAME, proxied
```

## Komponen

| Bagian | Isi |
|---|---|
| `backend/crates/proto` | Kontrak api↔agent: `Op` (semua operasi root), `SiteSpec`/`ProxySpec`, validasi regex (domain, username, path, cron, port...), template nginx & PHP-FPM, validator rewrite rules berbasis parser nginx (porting dari NeximusAgentCoder). |
| `backend/crates/agent` | Daemon root. Tidak pernah menyusun string shell dari input; semua perintah via argumen. |
| `backend/crates/api` | Axum: auth, RBAC, semua route `/api/*`, WebSocket, job runner, scheduler (backup, status sertifikat, proxy yang mengikuti container, disk usage), SPA yang di-embed (rust-embed). |
| `frontend` | SvelteKit (adapter-static), Svelte 5, Tailwind v4, desain ala Dockhand. |
| `scripts` | `install.sh`, `migrate-aapanel.sh` (mode `--in-place` dan `--from`). |

## Tata letak di server

```
/var/www/users/<tenant>/            home tenant (cp-<tenant>:www-data 0750, setgid)
    sites/<situs>/<web_root>/       file situs
    logs/<situs>.php-error.log      log PHP (log nginx di /var/log/nginx/cockpit, milik root)
    tmp/  backups/
/etc/nginx/conf.d/cockpit.conf      include /etc/nginx/cockpit/{http,sites}/*.conf
/etc/nginx/cockpit/sites/<nama>.conf
/etc/php/<v>/fpm/pool.d/cockpit-<situs>.conf   → /run/php/cockpit-<situs>.sock
/etc/letsencrypt/live/cockpit-<nama>/          sertifikat Let's Encrypt
/etc/cockpit/ssl/<nama>/                        sertifikat impor
/etc/cron.d/cockpit-<linux user>
/var/lib/cockpit/{cockpit.db, backups/, stacks/, acme/}
/etc/cockpit/{secret.key, db.env, agent.toml}
```

## Skema database

Lihat `backend/crates/api/migrations/0001_init.sql`: `users`, `user_permissions` (feature flag + kuota),
`refresh_tokens`, `websites`, `proxy_hosts`, `certificates`, `cloudflare_configs`, `databases`, `database_users`,
`database_grants`, `ftp_accounts`, `docker_stacks`, `docker_containers`, `cron_jobs`, `backups`,
`backup_schedules`, `mail_domains`, `audit_log`, `settings`.

## Kontrak HTTP

`docs/API.md` adalah kontrak antara SPA dan API.

## Kode yang dipakai ulang dari NeximusAgentCoder

| Dari | Ke |
|---|---|
| `src/secrets.rs` (format nx1, AES-256-GCM) | `api/src/crypto.rs` |
| `src/linux/collect.rs` (parser /proc) | `api/src/system.rs` |
| `src/netops/nginxconf.rs` (tokenizer/parser nginx) | `proto/src/nginxconf.rs` (validasi rewrite + baca vhost aaPanel) |
| `src/netops/nginx.rs`, `sites.rs` (template server block, pool FPM, snippet, alur `nginx -t` + rollback, certbot) | `proto/src/render.rs`, agent |
| `src/containers/*` (rumus CPU/mem stats, demux log, konvensi label compose) | `api/src/routes/docker*.rs` (via bollard) |
| `src/server/ws.rs` (protokol terminal WebSocket, potongan UTF-8) | `api/src/routes/terminal.rs` |
| `src/sql/drv_*` (pemetaan nilai ke JSON) | `api/src/routes/databases.rs` |
| `src/linux/cron.rs`, `systemd.rs`, `netops/firewall.rs` (perintah & parsing) | agent |
| `src/access/cf.rs` (endpoint Cloudflare) | `api/src/routes/cloudflare.rs` |
