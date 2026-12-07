<script lang="ts">
	// Ranked key/count list with proportional bars.
	import { t } from '#lib/i18n.svelte.ts';
	import type { TopItem } from '#lib/types.ts';
	let { title, items, mono = true, limit = 10 }: { title: string; items: TopItem[]; mono?: boolean; limit?: number } = $props();
	const shown = $derived(items.slice(0, limit));
	const max = $derived(Math.max(1, ...shown.map((i) => i.count)));
</script>

<div class="card">
	<div class="card-head"><span class="card-title">{title}</span></div>
	<ul class="p-2">
		{#each shown as it (it.key)}
			<li class="relative flex items-center gap-2 rounded px-2 py-1 text-[12.5px]">
				<span class="absolute inset-y-0 left-0 rounded bg-accent-500/10" style="width: {(it.count / max) * 100}%"></span>
				<span class="relative min-w-0 flex-1 truncate {mono ? 'mono text-[12px]' : ''}" title={it.key}>{it.key || '—'}</span>
				<span class="relative tabular-nums muted">{it.count.toLocaleString()}</span>
			</li>
		{:else}
			<li class="px-2 py-3 text-[13px] muted">{t('No data yet')}</li>
		{/each}
	</ul>
</div>
