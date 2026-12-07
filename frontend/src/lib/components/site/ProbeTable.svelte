<script lang="ts">
	// Per-domain HTTP status before / after a push or a WordPress update (the same probe as the engine switch).
	import { t } from '#lib/i18n.svelte.ts';
	import type { SiteProbe } from '#lib/types.ts';
	let { before = [], after = [] }: { before?: SiteProbe[]; after?: SiteProbe[] } = $props();
	const domains = $derived(Array.from(new Set([...before.map((p) => p.domain), ...after.map((p) => p.domain)])));
</script>

<div class="overflow-x-auto">
	<table class="w-full text-[13px]">
		<thead><tr class="text-left text-xs muted"><th class="py-1">{t('Domain')}</th><th>{t('Before')}</th><th>{t('After')}</th></tr></thead>
		<tbody>
			{#each domains as d (d)}
				{@const b = before.find((p) => p.domain === d)}
				{@const a = after.find((p) => p.domain === d)}
				{@const bad = !!a && (a.status === 0 || a.status >= 500) && !!b && b.status > 0 && b.status < 500}
				<tr class="border-t border-zinc-200 dark:border-zinc-800">
					<td class="mono py-1 break-all">{d}</td>
					<td class="mono">{b ? b.status || t('no answer') : '—'}</td>
					<td class="mono {bad ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}">{a ? a.status || t('no answer') : '—'}</td>
				</tr>
			{:else}
				<tr><td colspan="3" class="py-2 muted">{t('No domain was probed (site disabled or no domains).')}</td></tr>
			{/each}
		</tbody>
	</table>
</div>
