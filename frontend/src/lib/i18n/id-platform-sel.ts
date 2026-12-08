// Indonesian texts of the RHEL / Arch port, WP6 SELinux (labels, booleans, health); merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
// Keys are the `problems` sentences of the agent's SELinux status (backend/crates/agent/src/selinux.rs).
export const idPlatformSel: Record<string, string> = {
	"SELinux is disabled on this server.": "SELinux dinonaktifkan di server ini.",
	"SELinux is permissive: denials are only logged.": "SELinux dalam mode permissive: penolakan hanya dicatat.",
	"semanage is not installed (policycoreutils-python-utils).": "semanage belum terpasang (policycoreutils-python-utils).",
	"SELinux rules of the panel are missing: run scripts/lib/selinux.sh setup.":
		"Aturan SELinux milik panel belum ada: jalankan scripts/lib/selinux.sh setup.",
	"The SELinux module neximus is not installed.": "Modul SELinux neximus belum terpasang.",
	"Some folders have the wrong SELinux label: run restorecon -RF on them.":
		"Beberapa folder memiliki label SELinux yang salah: jalankan restorecon -RF pada folder tersebut."
};
