# Keamanan Neximus Cockpit

## Pemisahan hak akses
- `neximus` (web API, unit `neximus-panel.service`) berjalan sebagai user sistem non-root. Ia **tidak bisa** menulis config nginx, membuat user
  Linux, atau membaca file tenant.
- `neximus-agent` (root) hanya menerima koneksi dari uid 0 dan uid `neximus` (SO_PEERCRED). Permintaan berupa enum
  JSON bertipe (`cockpit_proto::Op`), divalidasi ulang di agent (`Op::check`), dan tidak pernah dijadikan teks shell.
- Config nginx dirender oleh agent dari spesifikasi bertipe. Rewrite rules tenant diparse dan hanya direktif
  whitelist yang lolos (tanpa `root`, `alias`, `include`, `*_by_lua`, `fastcgi_pass`, `access_log`, `proxy_pass` ke
  `unix:` atau berisi variabel).
- Batas kepercayaan: agent mempercayai API untuk keputusan *siapa boleh apa* (RBAC, kepemilikan, kuota). Jika
  proses API dikuasai penyerang, ia bisa memanggil operasi agent mana pun, termasuk terminal root. Untuk mematikan
  terminal root, set `allow_root_terminal = false` di `/etc/neximus/agent.toml`.
- **Docker:** user `neximus` ada di grup `docker`, yang setara root. Batasan tenant (tanpa privileged, cap_add,
  devices, jaringan/pid host, bind mount di luar home, docker.sock, image di namespace panel, `pull_policy`) ditegakkan oleh
  API; bind mount dicek ulang oleh agent sebelum dan sesudah setiap start, dan container tenant berjalan dengan
  `no-new-privileges` (lihat "Review keamanan 2026-12"). Opsi pengerasan ke depan: docker-socket-proxy dengan filter.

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
  `/etc/neximus/secret.key` (0600, milik `neximus`).
- Password admin DB `cockpit_admin` ada di `/etc/neximus/db.env` (0600) dan hanya dibaca lewat EnvironmentFile.
- Dump database memakai variabel lingkungan `MYSQL_PWD`/`PGPASSWORD`, tidak pernah lewat argv.

## WAF & Fail2ban
- WAF ringan: `map` nginx pada request line dan user agent saja (tanpa cookie/body, supaya false positive rendah).
  Mode per situs `off`/`log`/`block`; blacklist global berlaku di semua situs. Blok dicatat di
  `/var/log/nginx/cockpit/waf.log` (JSON).
- IP asli pengunjung dari `CF-Connecting-IP` hanya dipercaya dari rentang IP Cloudflare (`http/05-realip.conf`).
- ModSecurity v3 + OWASP CRS: modul dibangun untuk versi nginx yang terpasang, lalu nginx di-hold. Jika nginx
  berubah versi, hook apt mematikan ModSecurity (situs tetap jalan) sampai modul dibangun ulang dari panel.
- Fail2ban: jail `neximus-panel` membaca baris `cockpit: login failed ip=... user=...` dari journal `neximus-panel.service`;
  `neximus-waf` mem-ban IP yang diblok WAF 20× dalam 60 detik; `recidive` untuk pelanggar berulang.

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
  mode Unix socket (`/run/neximus-apps/<site>/app.sock`, folder 2750 tenant:grup web) yang tidak bisa direbut proses lain.
  Sejak review keamanan 2026-12 nginx tidak lagi terhubung ke `app.sock` di folder tenant, melainkan ke hard link milik root
  `/run/neximus-apps/<site>.sock` (lihat L5 di bawah).

## Review keamanan 2026-12 (X1, X2, H1–H5, M1, M2, L1–L6)
Semua temuan diverifikasi pada kode, diperbaiki, dan diberi uji regresi. Ringkasan per temuan:

- **X1 — bind mount container ditukar ke symlink.** Docker menyelesaikan path sumber bind mount pada *setiap* start (sebagai
  root, mengikuti symlink), jadi tenant bisa menukar folder yang sudah dicek (`data -> /`). Sekarang tepat sebelum setiap
  start/restart/recreate yang dipicu panel (container: create+start, start, restart; stack: up/start/restart, instal App
  Store, update image dan rollback-nya, swap container saat update) API meminta agent `Op::DockerBindsCheck`: setiap sumber
  di bawah `/var/www/users` atau folder stack ditelusuri dari basis milik root dengan `O_NOFOLLOW` per komponen (symlink di
  mana pun = start ditolak), dan untuk container milik tenant (bukan admin) sumber harus tetap di home tenant atau folder
  stack-nya (kebijakan yang sama dengan saat membuat). Karena masih ada jendela balapan antara cek dan start, dan karena
  restart oleh restart policy/boot tidak lewat panel, API juga mendengarkan event Docker `start`: untuk container tenant
  agent (`Op::DockerMountsVerify`) membaca mount yang benar-benar dibuat kernel (`/proc/<pid>/mountinfo`, dipetakan ke path
  host lewat `/proc/1/mountinfo`) dan menghentikan container (`docker stop -t 0`) bila ada bind yang berasal dari luar folder
  tenant; kejadian dicatat di audit log (`docker.container.bind_violation`) dan dikirim ke admin. `unpause` tidak memasang
  ulang mount, jadi tidak dicek. Container yang sudah ada tidak diubah; tanpa userns-remap. Panel sendiri tidak membuat folder
  bind di home tenant (App Store memakai named volume; folder bind yang belum ada dibuat Docker sebagai root). Uji:
  `dockerbinds::tests::*`, `policy::tests::bind_sources_of_a_compose_file`.
- **X2 — program setuid lewat container.** Container tenant berjalan sebagai root dan bisa menulis program setuid-root ke home
  tenant lewat bind mount. Tiga lapis: (1) `/var/www/users` di-mount `nosuid,nodev` (installer: bind mount folder itu ke
  dirinya sendiri lewat `/etc/fstab`, idempoten, dicetak; entri fstab milik admin tidak diubah, hanya di-remount dan
  dijelaskan; `scripts/lib/tenant-mount.sh`); (2) terminal web tenant (`prctl(PR_SET_NO_NEW_PRIVS)` sebelum `execve`),
  "jalankan sekarang" cron (`cmd::Run::no_new_privs`) dan job cron tenant (`setpriv --no-new-privs /bin/bash -c '...'` di
  `/etc/cron.d/neximus-<user>`; file lama ditulis ulang sekali saat panel versi ini pertama kali start) berjalan tanpa bisa
  menaikkan hak; (3) container tenant mendapat `security_opt: no-new-privileges:true` (compose) / `SecurityOpt` (docker
  create), dan tenant sendiri tetap tidak boleh menulis `security_opt`. Uji: `cron::tests::renders`,
  `policy::tests::rewrites`, `scripts/tests/test_tenant_mount.py`.
- **H1 — image FTP di Arch ditimpa tenant.** `neximus-pure-ftpd` kini dijalankan dengan ID image (`sha256:...`) yang dicatat
  build di `/usr/local/share/neximus/pure-ftpd/image-id` (folder root; `docker build --iidfile`, tag tidak pernah dibaca
  balik) plus cek label `org.neximus.image=pure-ftpd`; `pure-pw` dan agent juga memakai ID itu. Tenant tidak boleh pull,
  membuat, atau menulis di compose image di namespace `neximus/`, `cockpit/`, `cockpit-rollback/`; image yang di-*build*
  di compose tenant harus bernama `<user>_...` (build tidak bisa menimpa tag yang dipakai tenant lain), dan `pull_policy`
  ditolak. Uji: `policy::tests::reserved_images`, `policy::tests::refuses`, `ftp::tests::*`.
- **H2–H5 — migrasi.** Lihat bagian berikut.
- **M1 — ekstraksi arsip container menghabiskan disk.** API menolak arsip > 4 GB dari ukuran yang dilaporkan Docker (stat)
  sebelum memanggil agent; agent menghitung byte `docker cp` dan memutusnya setelah batas (file sparse besar tidak lagi
  ditulis utuh ke disk host); salinan arsip dihapus sebelum tar balik dibuat; batas isi = min(16 GB, ruang kosong / 3).
- **M2 — spoofing mail.** Postfix: `smtpd_sender_login_maps` (SQLite yang sama: mailbox → dirinya sendiri + alias yang
  menunjuk ke mailbox itu + `<user>@<alias domain>`), `reject_sender_login_mismatch` di submission/smtps dan
  `reject_authenticated_sender_login_mismatch` di port 25 (hanya klien yang login). Mail lokal (sendmail, PHP `mail()`):
  Postfix ≥ 3.6 membatasi envelope sender per login Linux (`local_login_sender_maps`: login tenant hanya boleh memakai
  loginnya sendiri dan alamat di domain mail miliknya, `/etc/postfix/neximus_login_senders`, ditulis agent dari tabel
  `mail_domains`), dan cleanup memberi milter `{daemon_name}` = `neximus-local`. rspamd: `allow_username_mismatch = false`
  dan `use_domain_custom`: login (submission) → domain From; mail lokal bertanda `neximus-local` → domain From hanya bila
  sama dengan domain envelope (yang dijaga Postfix); selain itu, termasuk SMTP dari 127.0.0.1 tanpa login, tidak
  ditandatangani. Postfix 3.5 (RHEL 8/9) tidak punya `local_login_sender_maps`: di sana mail lokal tidak pernah
  ditandatangani. Agent menerapkan semuanya secara idempoten (`Op::MailSenderPolicy`) saat panel start, setiap domain mail
  ditambah/dihapus/dipindah pemilik, dan dari `install.sh --with-mail/--only-mail`. **N1** (ditemukan saat
  membuktikan M2): worker rspamd di TCP 127.0.0.1:11332/11333 bisa dipanggil proses lokal mana pun (mis. `rspamc -u <user>`)
  dan mengembalikan tanda tangan DKIM untuk domain apa saja. Sekarang milter mendengarkan di socket Unix
  `<queue_directory>/neximus-rspamd/milter.sock` (folder 2750 user rspamd : grup postfix, socket 0660; postfix memakai
  `unix:neximus-rspamd/milter.sock`, relatif ke queue directory, berlaku chroot maupun tidak) dan worker normal di
  `/var/lib/rspamd/neximus-normal.sock` (0600, hanya rspamd; proxy memindai sendiri). Controller tetap di 127.0.0.1:11334
  dengan password (agent, skrip learn sieve). Diterapkan lewat `override.d/worker-{proxy,normal}.inc` oleh installer dan
  oleh agent (`Op::MailSenderPolicy`, juga mengganti `inet:127.0.0.1:11332` di `smtpd_milters`/`non_smtpd_milters` dan
  override master.cf); `rspamadm configtest` sebelum restart rspamd, `postfix check` sebelum reload, dan semuanya
  dikembalikan bila gagal. Belum diuji pada host SELinux enforcing (postfix_smtpd_t → socket proses rspamd).
- **L1** `.7z` selalu dibaca sebagai 7z (`-t7z` saat daftar dan ekstraksi); entri dengan `Symbolic Link`/`Hard Link` atau
  tanpa `Attributes` ditolak. **L2** ekstraksi container memakai uid/gid baru per run (rentang "unused" systemd
  1879048192–2147483647, bukan `nobody` bersama) di bawah folder root 0711 `/var/tmp/neximus-cfx`. **L3** relabel SELinux
  pada pohon tenant dilakukan agent sendiri lewat descriptor (`O_NOFOLLOW`, `lsetxattr` lewat `/proc/self/fd/<dir>/<nama>`,
  tipe sesuai aturan `FCONTEXTS` panel) alih-alih `restorecon` berbasis path. **L4** password mailbox baru:
  `{SHA512-CRYPT}$6$...` (hash MD5-CRYPT lama tetap berlaku lewat `default_pass_scheme`). **L5** nginx terhubung ke hard
  link milik root `/run/neximus-apps/<site>.sock` yang dibuat agent (`neximus-agent app-socket-link`, ExecStartPost `+` unit
  aplikasi, dan cek berkala) hanya setelah memastikan—pada link di folder root—bahwa itu socket milik pemilik folder; symlink
  `app.sock` ke socket tenant lain tidak pernah dipakai. **L6** ekstraksi container menolak Docker < 19.03.1.

### Migrasi dari server lain (cPanel, Plesk, 1Panel): data server lama tidak dipercaya
Inventory, arsip cpmove, dump database, dan keluaran `SHOW CREATE USER`/`SHOW GRANTS` berasal dari server lama (yang bisa saja
sudah dikuasai penyerang, atau arsipnya dibuat oleh pelanggan), sedangkan langkah migrasi berjalan sebagai root dan MariaDB root
di server baru. Karena itu `scripts/lib/migrate-lib.sh` memeriksa ulang inventory di server baru (`inventory_guard`, dipanggil
saat inventory disimpan dan sebelum setiap langkah): slug situs, nama sertifikat, alamat mailbox (tanpa `.`, `..`, titik di
awal/akhir), nama database/user/host, folder stack 1Panel (wajib di bawah folder stack migrasi), dan semua path (tanpa `..`,
tanpa karakter kontrol). Satu nilai tidak aman = seluruh inventory ditolak. Setiap helper penyalin juga memeriksa tujuan dengan
`path_inside` (tetap di bawah `/www/vmail/<domain>`, `sites/`, `certs/`, tanpa symlink). Arsip cPanel: symlink absolut atau
ber-`..` dihapus setelah ekstraksi, dan docroot ber-`..` atau di luar home tidak disalin. Database: setiap dump dari ketiga alat
melewati pemindai pernyataan (`inventory_cpanel.py convert-dump`) yang menolak perintah klien (`\!`, `source`…), `CALL`,
user/grant, file, plugin, dan nama `db.tabel` milik database lain di server ini; DEFINER diganti ke user database itu sendiri,
dan hanya dump bertanda "checked" yang boleh direstore (dengan `--sandbox` bila klien mendukung). `users.sql` dibangun di
server baru dari field yang sudah diparse lalu diperiksa baris per baris (`users_sql_check`); database atau user yang sudah
ada di server ini dan bukan hasil migrasi ini menghentikan restore sebelum dimulai, sehingga password user tenant lain tidak
pernah di-reset. Uji regresi: `scripts/tests/test_migration_security.py`.
