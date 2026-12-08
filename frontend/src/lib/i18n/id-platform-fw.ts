// Indonesian texts of the RHEL / Arch port, WP5 firewall (firewalld backend, rule ids, no `limit`); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformFw: Record<string, string> = {
	"firewalld rules (zone {zone})": "Aturan firewalld (zona {zone})",
	"firewalld is not installed": "firewalld belum terpasang",
	"firewalld applies deny rules before allow rules. A rule for any protocol adds one TCP and one UDP rule. Rate limits are not available: use Fail2ban's sshd jail.":
		"firewalld menerapkan aturan tolak sebelum aturan izinkan. Aturan untuk semua protokol menambah satu aturan TCP dan satu UDP. Batas laju tidak tersedia: gunakan jail sshd Fail2ban."
};
