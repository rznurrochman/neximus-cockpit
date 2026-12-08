// Indonesian texts of the RHEL / Arch port, WP9 logs, backup and restore per platform; merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformLogs: Record<string, string> = {
	'The new server must run Ubuntu or Debian like this one: a set of another distribution family is refused (only --only databases,docker moves across).':
		'Server baru harus memakai Ubuntu atau Debian seperti server ini: set dari keluarga distribusi lain ditolak (hanya --only databases,docker yang bisa dipindahkan lintas keluarga).',
	"The new server must run the same distribution family as this one ({systems}): a set of another family is refused (only --only databases,docker moves across). The script also reinstalls this server's own packages from the list in the set; --without-packages skips that.":
		'Server baru harus memakai keluarga distribusi yang sama dengan server ini ({systems}): set dari keluarga lain ditolak (hanya --only databases,docker yang bisa dipindahkan lintas keluarga). Script juga memasang ulang paket milik server ini dari daftar di dalam set; --without-packages melewatinya.'
};
