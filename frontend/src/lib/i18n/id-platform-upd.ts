// Indonesian texts of the RHEL / Arch port, WP3b updates, health checks and cleanup (dnf-automatic, notify-only updates, reboot probe); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformUpd: Record<string, string> = {
	'dnf is busy right now': 'dnf sedang dipakai',
	'pacman is busy right now': 'pacman sedang dipakai',
	'Update check installed': 'Pengecekan update terpasang',
	'Runs dnf upgrade --security with the exclusions below. Mail, Redis and Docker are never restarted by package scripts.':
		'Menjalankan dnf upgrade --security dengan pengecualian di bawah. Mail, Redis, dan Docker tidak pernah di-restart oleh skrip paket.',
	'Only when a reboot is required; postponed while a backup, restore or package job runs. Telegram before and after.':
		'Hanya bila reboot diperlukan; ditunda saat backup, restore, atau pekerjaan paket berjalan. Telegram sebelum dan sesudah.',
	'Arch Linux is a rolling release: updates are checked every few hours and reported (security fixes first), never installed automatically. Upgrade the whole system from Services when convenient.':
		'Arch Linux adalah rolling release: update dicek setiap beberapa jam dan dilaporkan (perbaikan keamanan lebih dulu), tidak pernah dipasang otomatis. Upgrade seluruh sistem dari Layanan saat sempat.',
	'CentOS Stream publishes no security errata: updates are checked and reported, never installed automatically. Upgrade from Services → Packages.':
		'CentOS Stream tidak menerbitkan errata keamanan: update dicek dan dilaporkan, tidak pernah dipasang otomatis. Upgrade dari Layanan → Paket.',
	'Last check {d}': 'Cek terakhir {d}',
	'The update check needs: {p}': 'Pengecekan update membutuhkan: {p}',
	'Installed with pacman -Syu (a full system upgrade).': 'Dipasang dengan pacman -Syu (upgrade seluruh sistem).',
	'Install the update check': 'Pasang pengecekan update',
	'dnf-automatic is not installed: switching the automatic updates on installs it.':
		'dnf-automatic belum terpasang: menyalakan update otomatis akan memasangnya.',
	'Excluded packages (dnf patterns, e.g. nginx*)': 'Paket yang dikecualikan (pola dnf, mis. nginx*)',
	'Package cache ({p})': 'Cache paket ({p})'
};
