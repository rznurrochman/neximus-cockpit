# Neximus Cockpit

Panel hosting & server ringan pengganti aaPanel: Rust (Axum, Tokio, SQLx, Bollard) + SvelteKit (Tailwind, gaya
Dockhand). Multi-tenant dengan RBAC per fitur dan kuota.

| Modul | Isi |
|---|---|
| Websites | Static & PHP (multi-versi FPM, pool per situs), preset WordPress/Laravel/..., rewrite rules tervalidasi, log |
| Reverse proxy | Ke port lokal atau container Docker (ikut berpindah saat IP container berubah), websocket |
| SSL | Let's Encrypt HTTP-01 / DNS-01 Cloudflare (wildcard), impor PEM, status kedaluwarsa |
| Cloudflare | Token terenkripsi, zone, record, pointing domain otomatis (orange cloud) |
| Databases | MariaDB & PostgreSQL: DB, user, grant, SQL console bawaan, backup/impor |
| FTP | Pure-FTPd virtual user, chroot ke folder tenant |
| Files & Terminal | File manager (upload/download streaming, edit, zip/tar), terminal web (xterm) |
| Docker | Container (log, stats, exec), stack compose (termasuk adopsi stack lama), image, volume, network |
| Cron, Backup | Cron per tenant; backup situs/DB/stack terjadwal dengan retensi |
| Mail | Domain, mailbox, alias di mail server postfix/dovecot yang sudah ada (skema aaPanel) |
| Keamanan | WAF ringan (aturan nginx: SQLi/XSS/traversal/RCE/scanner, rate limit, blacklist/whitelist) + ModSecurity v3 & OWASP CRS opsional per situs, Fail2ban (SSH, panel, WAF, FTP, mail, recidive) |
| Pemantauan | Notifikasi Telegram (layanan mati, disk/RAM, sertifikat, backup gagal, login mencurigakan, serangan WAF, ban Fail2ban), riwayat CPU/RAM host & container, statistik trafik per situs |
| Aplikasi | Pasang sekali klik: WordPress, Laravel, dan 12 template compose (Uptime Kuma, n8n, Gitea, Vaultwarden, Nextcloud, MinIO, ...) |
| Admin | User/tenant, feature flag & kuota, audit log, layanan, paket, firewall (ufw), 2FA TOTP, token API (`ck_...`) untuk CI |
| Bahasa | UI Indonesia & Inggris |

## Instalasi

Server baru dengan **Ubuntu 22.04 / 24.04 atau Debian 12 (x86_64)**, sebagai root. Satu perintah mengunduh rilis terbaru dari
[Releases](https://github.com/rznurrochman/neximus-cockpit/releases), memeriksa checksum, lalu menjalankan installer:

```bash
curl -fsSL https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh | sudo bash -s -- --admin-user andi
```

Ingin membaca skripnya dulu:

```bash
curl -fsSLO https://github.com/rznurrochman/neximus-cockpit/releases/latest/download/get.sh
less get.sh
sudo bash get.sh --admin-user andi
```

- Panel terbuka di `https://IP-SERVER:7843/`. Password admin ditanyakan di terminal; bila tidak ada terminal (misalnya lewat
  `curl | bash` tanpa TTY), password dibuat otomatis dan disimpan di `/root/cockpit-admin-password.txt`.
- Opsi lain diteruskan ke `scripts/install.sh` (`--panel-port`, `--php "8.3 8.2"`, `--with-postgresql`, `--yes`,
  `--dry-run`, ...). Opsi milik `get.sh`: `--version v0.1.0`, `--dir /opt/neximus-cockpit`, `--download-only`.
- **Update:** jalankan perintah yang sama lagi. Rilis disimpan di `/opt/neximus-cockpit/releases/` (tiga terakhir).
- Manual: unduh `cockpit-<versi>-x86_64.tar.gz` dari Releases, ekstrak, lalu `sudo ./scripts/install.sh --admin-user andi`.
  Detail lengkap: [docs/INSTALL.md](docs/INSTALL.md).

## Struktur

```
backend/            Cargo workspace
  crates/proto      kontrak api↔agent, validasi, template nginx/PHP-FPM
  crates/agent      cockpit-agent (root, Unix socket)
  crates/api        cockpit (web API + SPA tertanam)
frontend/           SvelteKit SPA
scripts/            install.sh, migrate-aapanel.sh, build-release.sh
packaging/systemd/  unit systemd
docs/               ARCHITECTURE, API (kontrak), SECURITY, INSTALL, MIGRATION, FRONTEND
```

## Pengembangan

```bash
cd frontend && npm install && npm run build      # SPA → frontend/build (di-embed ke binary)
cd backend && cargo test && cargo build

# API lokal (tanpa root): DB & kunci sementara, agent mode pengembangan di socket lain
export COCKPIT_DB=/tmp/ck/c.db COCKPIT_KEY_FILE=/tmp/ck/secret.key COCKPIT_SECURE_COOKIES=0 \
       COCKPIT_AGENT_SOCKET=$XDG_RUNTIME_DIR/ck.sock
echo 'PasswordKuat123' | cargo run -p cockpit-api -- admin --username andi
cargo run -p cockpit-agent -- serve &   # tanpa root: hanya untuk uji protokol
cargo run -p cockpit-api -- serve       # http://127.0.0.1:7800
cd frontend && npm run dev              # Vite dengan proxy /api ke :7800
```

Rilis untuk server (glibc Ubuntu 22.04): `scripts/build-release.sh`, lalu `scripts/publish-release.sh` untuk menerbitkannya
sebagai GitHub Release (naikkan dulu `version` di `backend/Cargo.toml`). Instalasi: `docs/INSTALL.md`. Migrasi dari
aaPanel: langkah-langkah di awal `scripts/migrate-aapanel.sh`.

## Lisensi

[GNU AGPL-3.0](LICENSE). Bila Anda mengubah kode ini dan menjalankannya sebagai layanan untuk orang lain, kode
sumber hasil perubahannya juga wajib dibuka dengan lisensi yang sama.
