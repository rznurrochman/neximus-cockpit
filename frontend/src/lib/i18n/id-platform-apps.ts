// Indonesian texts of the RHEL / Arch port, WP13 apps on systemd 239 / cgroup v1; merged into ./id.ts.
// Owned by that work package (docs/PLATFORMS.md): add keys here, not in id.ts.
export const idPlatformApps: Record<string, string> = {
	// GET /api/docker/monitor `metrics_unavailable` on a cgroup v1 host (api/src/routes/docker_monitor.rs CGROUP_V1_REASON)
	'Container CPU, memory, disk and process figures need cgroup v2. This server runs cgroup v1: switch it to cgroup v2 (grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1, then reboot) to see them. Network, restarts and OOM alerts work meanwhile.':
		'Angka CPU, memori, disk, dan proses container memerlukan cgroup v2. Server ini memakai cgroup v1: alihkan ke cgroup v2 (grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1, lalu reboot) untuk melihatnya. Sementara itu jaringan, restart, dan peringatan OOM tetap berjalan.',
	'Container metrics unavailable': 'Metrik container tidak tersedia'
};
