// Indonesian texts of the RHEL / Arch port, WP11 mail server parity; merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformMail: Record<string, string> = {
	// WebmailCard.svelte (ManageSieve action) on every family: the package is dovecot-managesieved (Debian),
	// dovecot-pigeonhole (RHEL) or pigeonhole (Arch); the agent installs the right one
	'Installs ManageSieve (Debian: dovecot-managesieved, RHEL: dovecot-pigeonhole, Arch: pigeonhole) listening on 127.0.0.1:4190 only, validates the configuration and reloads Dovecot. A reload keeps IMAP connections open; on any error the change is rolled back.':
		'Memasang ManageSieve (Debian: dovecot-managesieved, RHEL: dovecot-pigeonhole, Arch: pigeonhole) yang hanya listen di 127.0.0.1:4190, memvalidasi konfigurasi lalu reload Dovecot. Reload tidak memutus koneksi IMAP; bila ada error perubahan dikembalikan.'
};
