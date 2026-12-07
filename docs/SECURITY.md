# Keamanan Neximus Cockpit

## Pemisahan hak akses
- `cockpit` (web API) berjalan sebagai user sistem non-root. Ia **tidak bisa** menulis config nginx, membuat user
  Linux, atau membaca file tenant.
- `cockpit-agent` (root) hanya menerima koneksi dari uid 0 dan uid `cockpit` (SO_PEERCRED). Permintaan berupa enum
  JSON bertipe (`cockpit_proto::Op`), divalidasi ulang di agent (`Op::check`), dan tidak pernah dijadikan teks shell.
- Config nginx dirender oleh agent dari spesifikasi bertipe. Rewrite rules tenant diparse dan hanya direktif
  whitelist yang lolos (tanpa `root`, `alias`, `include`, `*_by_lua`, `fastcgi_pass`, `access_log`, `proxy_pass` ke
  `unix:` atau berisi variabel).
- Batas kepercayaan: agent mempercayai API untuk keputusan *siapa boleh apa* (RBAC, kepemilikan, kuota). Jika
  proses API dikuasai penyerang, ia bisa memanggil operasi agent mana pun, termasuk terminal root. Untuk mematikan
  terminal root, set `allow_root_terminal = false` di `/etc/cockpit/agent.toml`.
- **Docker:** user `cockpit` ada di grup `docker`, yang setara root. Batasan tenant (tanpa privileged, cap_add,
  devices, jaringan/pid host, bind mount di luar home, docker.sock) ditegakkan oleh API. Opsi pengerasan ke depan:
  docker-socket-proxy dengan filter.

## Isolasi tenant
- Setiap tenant punya user Linux `cp-<nama>` dan home `/var/www/users/<nama>` (0750, grup = user nginx), sehingga
  tenant tidak bisa membaca folder satu sama lain.
- PHP-FPM berjalan per situs sebagai user tenant, dengan `open_basedir` dan `disable_functions` untuk eksekusi shell.
- nginx memakai `disable_symlinks if_not_owner`, sehingga symlink ke file tenant lain tidak disajikan.
- Log nginx disimpan di `/var/log/nginx/cockpit` (milik root), karena master nginx membuka file log sebagai root.
- Operasi file manager berjalan di agent dengan `setfsuid` ke tenant. Path dikanonisasi dan wajib berada di bawah
  home tenant, dan file dibuka dengan `O_NOFOLLOW`.

## Autentikasi
- Password: argon2id. 2FA: TOTP (RFC 6238).
- Access token: JWT HS256 15 menit, kunci diturunkan dari `secret.key`.
- Refresh token: cookie `HttpOnly; Secure; SameSite=Strict`, path `/api/auth`, dirotasi tiap refresh dan disimpan
  sebagai sha256. Jika token lama dipakai ulang, semua sesi user itu dicabut.
- Rate limit login: 10 percobaan per 15 menit per IP dan per username. Setiap login gagal dicatat di audit log.
- Header: CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`. Request yang mengubah data dan WebSocket
  dari origin lain ditolak.

## Rahasia
- Token Cloudflare, password database, dan secret TOTP disimpan terenkripsi AES-256-GCM (`nx1:`) dengan
  `/etc/cockpit/secret.key` (0600, milik `cockpit`).
- Password admin DB `cockpit_admin` ada di `/etc/cockpit/db.env` (0600) dan hanya dibaca lewat EnvironmentFile.
- Dump database memakai variabel lingkungan `MYSQL_PWD`/`PGPASSWORD`, tidak pernah lewat argv.

## WAF & Fail2ban
- WAF ringan: `map` nginx pada request line dan user agent saja (tanpa cookie/body, supaya false positive rendah).
  Mode per situs `off`/`log`/`block`; blacklist global berlaku di semua situs. Blok dicatat di
  `/var/log/nginx/cockpit/waf.log` (JSON).
- IP asli pengunjung dari `CF-Connecting-IP` hanya dipercaya dari rentang IP Cloudflare (`http/05-realip.conf`).
- ModSecurity v3 + OWASP CRS: modul dibangun untuk versi nginx yang terpasang, lalu nginx di-hold. Jika nginx
  berubah versi, hook apt mematikan ModSecurity (situs tetap jalan) sampai modul dibangun ulang dari panel.
- Fail2ban: jail `cockpit-panel` membaca baris `cockpit: login failed ip=... user=...` dari journal `cockpit.service`;
  `cockpit-waf` mem-ban IP yang diblok WAF 20× dalam 60 detik; `recidive` untuk pelanggar berulang.

## Token API
- Format `ck_<prefix>_<rahasia>`, disimpan sebagai sha256, bisa kedaluwarsa, pemakaian terakhir dicatat.
- Ditolak untuk: mengubah password/2FA/sesi/token, terminal, manajemen user admin, dan pengaturan notifikasi.

## Operasi root pada path milik tenant (phase 12, hasil review keamanan)
Tenant memiliki home-nya (`/var/www/users/<t>`, 2750) dan semua isinya, jadi kapan saja ia bisa menukar sebuah folder
dengan symlink (mis. `sites -> /etc`) di antara pemeriksaan dan pemakaian. Aturannya:
- **Kerjakan sebagai tenant bila hak tenant cukup.** Operasi berjalan dengan identitas tenant (`files::Scope::blocking` =
  fsuid/fsgid per-thread, atau `cmd::Run::run_as`), sehingga symlink apa pun hanya memberi akses yang memang sudah dimiliki
  tenant. Dipakai untuk: backup per item (`tar` sebagai tenant menulis ke stdout, ke file yang dibuat root dengan
  `O_EXCL|O_NOFOLLOW`), restore, file manager, clone/rsync staging, WP-CLI, perbaikan izin, hitung ukuran clone, dan scan
  malware situs (clamscan + heuristik sebagai tenant; hasil per tenant).
- **Bila memang butuh root, pakai descriptor (`agent/src/tsafe.rs`).** Path dibuka dari `TENANT_BASE` (harus milik root,
  tidak bisa ditulis orang lain) dengan `openat(O_DIRECTORY|O_NOFOLLOW)` per komponen; aksi dilakukan dengan syscall `*at`
  pada nama tunggal: `renameat2(RENAME_NOREPLACE)`, `mkdirat` + `fchown`/`fchmod` lewat descriptor, `unlinkat` bertingkat
  (`remove_tree_at`), `chown_tree_at` (symlink diubah dengan `AT_SYMLINK_NOFOLLOW`, file/folder lewat descriptor
  `O_NOFOLLOW`, bit set-id dipulihkan), dan `tally_at`. Penukaran setelah folder dibuka tidak berpengaruh: descriptor tetap
  menunjuk folder asli. Program eksternal yang harus berjalan sebagai root menerima folder sebagai `/proc/self/fd/<n>`
  (`cmd::Run::keep_fd` membuka `FD_CLOEXEC` hanya di child): backup lengkap (`tar -C /proc/self/fd/<n> .`; GNU tar berjalan
  di bawahnya dengan `openat`/`O_NOFOLLOW`) dan `cp -a` antar file system saat transfer.
- Dipakai untuk: move-aside dan folder baru saat restore situs dari backup lengkap, rename aside/kembali pada restore staging
  (`site_dirs` juga menolak bila `sites` atau folder situs kanonik tidak tepat di tempatnya), transfer pemilik (rename antar
  dua folder `sites`, chown, log, undo), operasi container saat berhenti pada bind mount di home tenant, dan pembersih disk
  (`*.before-restore-*`).
- Uji regresi (berjalan sebagai user biasa): `tsafe::tests::*` (komponen yang ditukar ditolak; rename/remove/tally/tar tetap di
  folder yang sudah dibuka walau `sites` ditukar ke symlink), `transfer::tests::move_uses_the_opened_folders`.
- Port aplikasi (F9): systemd 249 tidak menegakkan `SocketBind*`; panel menjaga rentang port 20000–29999 tiap 10 detik
  (proses tenant/uid ≥ 1000 yang bukan unit aplikasi pemilik port dihentikan, root/sistem hanya dilaporkan) dan menyediakan
  mode Unix socket (`/run/cockpit-apps/<site>/app.sock`, folder 2750 tenant:grup web) yang tidak bisa direbut proses lain.

