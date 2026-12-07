<script lang="ts">
	// Docked compose windows (bottom right on desktop, full screen on phones). The editor code is loaded on first use.
	import { app } from '../app.svelte';
	const load = () => import('./Compose.svelte');
	let Compose = $state<Awaited<ReturnType<typeof load>>['default'] | null>(null);
	$effect(() => {
		if (app.composers.length && !Compose) load().then((m) => (Compose = m.default));
	});
</script>

{#if Compose && app.composers.length}
	<div class="pointer-events-none fixed right-0 bottom-0 z-40 flex items-end gap-3 md:right-4">
		{#each app.composers as w (w.id)}
			<Compose win={w} />
		{/each}
	</div>
{/if}
