// Indonesian texts of the RHEL / Arch port, WP4 PHP layouts (Remi SCL, Arch php / php-legacy slots); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformPhp: Record<string, string> = {
	'PHP CLI uses the same settings (one php.ini for FPM and CLI on this system).': 'PHP CLI memakai pengaturan yang sama (satu php.ini untuk FPM dan CLI di sistem ini).',
	'PHP {v} (FPM and CLI) is tested and reloaded; on error the previous file is restored.': 'PHP {v} (FPM dan CLI) diuji lalu dimuat ulang; jika gagal, berkas sebelumnya dipulihkan.',
	'FPM + CLI': 'FPM + CLI',
	'The package manager removes the packages and keeps data and configuration. Type "{label}" to confirm.': 'Pengelola paket menghapus paketnya dan tetap menyimpan data serta konfigurasi. Ketik "{label}" untuk konfirmasi.',
	'Arch Linux ships two PHP builds: php (current) and php-legacy. Their versions follow the Arch repositories; a system upgrade can move a site to a newer PHP.': 'Arch Linux menyediakan dua build PHP: php (terbaru) dan php-legacy. Versinya mengikuti repositori Arch; pembaruan sistem dapat memindahkan situs ke PHP yang lebih baru.'
};
