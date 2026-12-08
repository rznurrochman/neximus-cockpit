// Indonesian texts of the RHEL / Arch port, WP3 packages backend (package manager neutral texts, services page); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformPkg: Record<string, string> = {
	'Runs dnf upgrade. Services may restart.': 'Menjalankan dnf upgrade. Layanan mungkin di-restart.',
	'Runs pacman -Syu (a full system upgrade). Read the Arch Linux news first; reboot afterwards if the kernel changed.':
		'Menjalankan pacman -Syu (upgrade seluruh sistem). Baca berita Arch Linux dulu; reboot sesudahnya bila kernel berubah.',
	'dnf makecache': 'dnf makecache',
	'Check for updates': 'Cek update',
	'dnf remove keeps data, configuration and dependencies. Type "{label}" to confirm.':
		'dnf remove tetap menyimpan data, konfigurasi, dan dependensi. Ketik "{label}" untuk konfirmasi.',
	'pacman -R keeps data and dependencies (configuration files are saved as .pacsave). Type "{label}" to confirm.':
		'pacman -R tetap menyimpan data dan dependensi (file konfigurasi disimpan sebagai .pacsave). Ketik "{label}" untuk konfirmasi.',
	'dnf versionlock: not upgraded with the system': 'dnf versionlock: tidak ikut di-upgrade bersama sistem',
	'held: not upgraded with the system': 'ditahan: tidak ikut di-upgrade bersama sistem',
	'Arch Linux: this upgrades the whole system (pacman -Syu).': 'Arch Linux: ini meng-upgrade seluruh sistem (pacman -Syu).'
};
