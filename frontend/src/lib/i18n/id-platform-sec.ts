// Indonesian texts of the RHEL / Arch port, WP10 security (ModSecurity, Fail2ban, ClamAV per platform); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformSec: Record<string, string> = {
	'Installs nginx-mod-modsecurity from the Arch repositories (pacman upgrades the whole system, as always on Arch) and downloads the OWASP Core Rule Set. nginx is tested before reload.':
		'Memasang nginx-mod-modsecurity dari repositori Arch (pacman memperbarui seluruh sistem, seperti biasa di Arch) dan mengunduh OWASP Core Rule Set. nginx diuji sebelum di-reload.',
	'Builds the ModSecurity module for the installed nginx (libmodsecurity from EPEL) and downloads the OWASP Core Rule Set. nginx is then version-locked (dnf versionlock) until you rebuild. Takes a few minutes; nginx is tested before reload.':
		'Membangun modul ModSecurity untuk nginx yang terpasang (libmodsecurity dari EPEL) dan mengunduh OWASP Core Rule Set. Versi nginx lalu dikunci (dnf versionlock) sampai modul dibangun ulang. Butuh beberapa menit; nginx diuji sebelum di-reload.',
	'Not available': 'Tidak tersedia',
	'ModSecurity is not available on this system.': 'ModSecurity tidak tersedia di sistem ini.',
	'distribution package (follows nginx upgrades)': 'paket distribusi (ikut pembaruan nginx)',
	'nginx upgrades wait until the module is rebuilt for the new version': 'pembaruan nginx menunggu sampai modul dibangun ulang untuk versi baru',
	'nginx version-locked': 'versi nginx dikunci',
	'Reinstall / update rules': 'Pasang ulang / perbarui rule',
	'Bans are firewalld rich rules (runtime only): they are not listed on the Firewall page and a firewall change from the panel keeps them.':
		'Blokir berupa rich rule firewalld (runtime saja): tidak tampil di halaman Firewall dan tetap ada saat firewall diubah dari panel.',
	'Bans are nftables rules (table f2b-table, next to ufw): they are not listed on the Firewall page.':
		'Blokir berupa aturan nftables (tabel f2b-table, di samping ufw): tidak tampil di halaman Firewall.'
};
