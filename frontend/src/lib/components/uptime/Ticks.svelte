<script lang="ts">
	// The last checks as small bars (green = ok, red = failed), oldest left.
	import { t } from '#lib/i18n.svelte.ts';
	import { date } from '#lib/format.ts';
	let { recent, size = 30 }: { recent: { t: number; ok: boolean; ms: number | null }[]; size?: number } = $props();
	const items = $derived([...(recent ?? [])].sort((a, b) => a.t - b.t).slice(-size));
</script>

<div class="flex h-5 items-end gap-[2px]" role="img" aria-label={t('Last {n} checks', { n: items.length })}>
	{#each Array(Math.max(0, size - items.length)) as _, i (i)}<span class="tick tick-none"></span>{/each}
	{#each items as c (c.t)}
		<span class="tick {c.ok ? 'tick-ok' : 'tick-bad'}" title="{date(c.t)} · {c.ok ? 'OK' : t('Failed')}{c.ms != null ? ` · ${c.ms} ms` : ''}"></span>
	{/each}
</div>

<style>
	.tick {
		width: 4px;
		height: 100%;
		border-radius: 1px;
		flex: none;
	}
	.tick-ok {
		background: var(--green);
		opacity: 0.85;
	}
	.tick-bad {
		background: var(--red);
	}
	.tick-none {
		background: var(--border);
	}
</style>
