# UI panel: tetap Svelte, atau pindah ke full Rust (GPUI)?

Status per Desember 2026. Panel sekarang: SvelteKit + Svelte 5 + Tailwind 4, 43 halaman, ±20 ribu baris, JS awal ±77 KB gzip.
Webmail: aplikasi SvelteKit terpisah, ±62 KB gzip untuk halaman pertama.

## Apa itu GPUI

GPUI adalah framework UI buatan tim Zed (editor kode). UI digambar langsung di GPU, seperti game engine, bukan memakai HTML/DOM.
- **Desktop:** macOS, Windows, Linux. Ini platform utamanya, yang dipakai Zed sendiri.
- **Web:** sejak 2026 ada `gpui_web` (WebAssembly). Seluruh aplikasi digambar ke satu `<canvas>` dengan WebGPU (fallback WebGL2).
- **iOS:** ada platform awal (`gpui_ios`). **Android:** belum ada.
- **API:** masih terikat ke Zed. Kontribusi lewat repo Zed, dan API sering berubah.

## Apakah memungkinkan untuk panel ini?

**Secara teknis bisa, tapi tidak disarankan untuk panel web utama.** Panel ini dibuka lewat browser oleh admin dan tenant dari laptop maupun HP. GPUI versi web punya batasan yang langsung terasa di use case ini:

| Aspek | Svelte (sekarang) | GPUI di browser (canvas/WASM) |
|---|---|---|
| Ukuran awal | ±77 KB gzip | beberapa MB (WASM + font yang wajib di-embed); pembukaan pertama di HP 4G jauh lebih lambat |
| HP / tablet | Berjalan, responsif dengan CSS | Layout bisa dibuat responsif secara manual; **input teks di layar sentuh masih bermasalah** (komponen GPUI menonaktifkan keyboard HP di contoh resminya), scroll/zoom tidak terasa native |
| Login & password manager | Autofill browser / 1Password / Bitwarden jalan | Tidak terdeteksi, karena field bukan elemen HTML asli |
| Copy teks, Ctrl+F, klik kanan, buka link di tab baru, tombol Back | Bawaan browser | Harus dibuat ulang satu per satu; sebagian (Ctrl+F, terjemahan otomatis) tidak bisa |
| Aksesibilitas (screen reader, zoom teks) | Ya | Hampir tidak ada (canvas) |
| Editor kode (nginx, php.ini, compose), terminal, file manager | Sudah ada | Harus ditulis ulang; tree-sitter belum jalan di WASM |
| Webmail (HTML email di iframe sandbox) | Ada, aman | Tidak bisa menampilkan HTML email; tetap perlu HTML |
| Kematangan | Stabil, ekosistem besar | Muda: perlu Rust nightly untuk multi-thread, breaking change sering |
| Satu bahasa (Rust) di semua lapisan | Tidak (TypeScript) | Ya |
| Kecepatan render daftar besar / grafik | Cukup (DataTable, grafik ringan) | Sangat cepat (GPU) |
| Biaya pindah | 0 | Menulis ulang ±43 halaman + webmail, sekitar 4–8 minggu kerja, dengan risiko regresi fitur |

## Alternatif "full Rust" yang tetap berbasis HTML

Kalau tujuannya satu bahasa Rust dari backend sampai UI, framework berbasis DOM (WebAssembly yang membuat elemen HTML asli) jauh lebih cocok untuk panel web daripada GPUI:

| | Leptos | Dioxus |
|---|---|---|
| Model | Reaktif halus (mirip Svelte/Solid), SSR + hydrate | Mirip React, satu kode untuk web, desktop, dan mobile |
| HTML/CSS asli | Ya (Tailwind tetap bisa dipakai, tampilan sekarang bisa dipertahankan) | Ya |
| Autofill, aksesibilitas, Ctrl+F, HP | Ya | Ya |
| Ukuran awal | ±150–300 KB WASM gzip | ±200–400 KB |
| Bisa jadi app desktop/HP | Lewat Tauri | Bawaan (desktop, iOS, Android) |
| Bisa berbagi tipe dengan backend | Ya (crate `cockpit-proto` dipakai langsung) | Ya |

## Rekomendasi

1. **Panel web dan webmail tetap Svelte.** Semua fitur sudah jalan dan teruji, paling ringan, dan paling ramah HP. Pindah framework tidak menambah fitur bagi pengguna, hanya menambah risiko.
2. **Kalau ingin full Rust untuk UI web, pilih Leptos, bukan GPUI.** Bisa dilakukan bertahap per halaman, tampilan tetap sama (Tailwind), dan tipe data dibagi langsung dengan backend. Tetap ada biaya tulis ulang.
3. **GPUI cocok untuk aplikasi desktop pendamping (opsional):** "Cockpit Desktop" native untuk macOS/Windows/Linux yang terhubung ke banyak server sekaligus via API token. Monitor real-time, terminal, log streaming, dan notifikasi native adalah area di mana GPUI unggul. Panel web tetap ada untuk HP dan tenant.

## Kalau tetap ingin pindah

Sebelum menulis kode, saya buat mockup tampilan dulu di folder `docs/mockups/`, sesuai pilihan:
- **GPUI desktop pendamping:** layar multi-server, dashboard, monitor container, terminal, log.
- **Leptos web (pengganti Svelte):** tampilan bisa dipertahankan sama atau dirombak.
- **GPUI web penuh:** dengan catatan batasan di atas, terutama di HP.
