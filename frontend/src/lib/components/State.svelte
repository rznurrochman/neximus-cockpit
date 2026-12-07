<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	// Coloured pill for a status word (container states, cert status, service state...).
	let { value, label }: { value: string | boolean | null | undefined; label?: string } = $props();
	const map: Record<string, string> = {
		running: 'pill-green',
		active: 'pill-green',
		valid: 'pill-green',
		done: 'pill-green',
		enabled: 'pill-green',
		healthy: 'pill-green',
		up: 'pill-green',
		allow: 'pill-green',
		true: 'pill-green',
		exited: 'pill-zinc',
		stopped: 'pill-zinc',
		inactive: 'pill-zinc',
		created: 'pill-zinc',
		disabled: 'pill-zinc',
		false: 'pill-zinc',
		missing: 'pill-zinc',
		paused: 'pill-amber',
		restarting: 'pill-amber',
		pending: 'pill-amber',
		partial: 'pill-amber',
		limit: 'pill-amber',
		expired: 'pill-red',
		error: 'pill-red',
		failed: 'pill-red',
		dead: 'pill-red',
		removing: 'pill-red',
		deny: 'pill-red',
		unhealthy: 'pill-red'
	};
	const key = $derived(String(value ?? '').toLowerCase().split(' ')[0]);
</script>

<span class="pill pill-dot {map[key] ?? 'pill-blue'}">{label ?? t(String(value ?? '—'))}</span>
