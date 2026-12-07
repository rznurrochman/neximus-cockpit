<script lang="ts">
	// Phase 12 F13 (admin): traffic of every website and proxy side by side — busiest, most errors, most bots.
	import DataTable, { type Col, type Filter } from '#lib/components/DataTable.svelte';
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { AnalyticsRange, AnalyticsSite, EngineTraffic } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { ChartNoAxesCombined, Globe, Waypoints } from '@lucide/svelte';

	const RANGES: AnalyticsRange[] = ['1h', '24h', '7d', '30d', '90d', '1y'];
	let range = $state<AnalyticsRange>('24h');
	let sites = $state<AnalyticsSite[] | null>(null);
	let engines = $state<EngineTraffic[]>([]);

	$effect(() => {
		const r = range;
		sites = null;
		api.analytics
			.summary(r)
			.then((d) => (sites = d.sites ?? []))
			.catch((e) => {
				toasts.error(e);
				sites = [];
			});
		if (r === '1h' || r === '24h')
			api.analytics
				.engines(r)
				.then((d) => (engines = d.engines ?? []))
				.catch(() => (engines = []));
		else engines = [];
	});

	const num = (n: number | null | undefined) => (n == null ? '—' : Math.round(n).toLocaleString(i18n.locale));
	const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
	const total = $derived({
		requests: (sites ?? []).reduce((s, x) => s + x.requests, 0),
		bytes: (sites ?? []).reduce((s, x) => s + x.bytes, 0),
		uniques: (sites ?? []).reduce((s, x) => s + x.uniques, 0),
		s5xx: (sites ?? []).reduce((s, x) => s + x.s5xx, 0),
		bots: (sites ?? []).reduce((s, x) => s + x.bots, 0)
	});
	const engineLabel = (e: string) => ({ nginx: 'nginx + PHP-FPM', apache: 'Apache', ols: 'OpenLiteSpeed', proxy: t('Proxy → container') })[e] ?? e;

	const cols: Col<AnalyticsSite>[] = [
		{ key: 'site', label: t('Site'), sort: (s) => s.site },
		{ key: 'req', label: t('Requests'), sort: (s) => s.requests },
		{ key: 'uniq', label: t('Unique visitors'), sort: (s) => s.uniques },
		{ key: 'bytes', label: t('Data sent'), sort: (s) => s.bytes },
		{ key: 'bots', label: t('Bots'), sort: (s) => s.bot_ratio },
		{ key: 'err', label: t('Errors'), sort: (s) => s.error_rate },
		{ key: 'p95', label: 'p95', sort: (s) => s.p95_ms ?? -1 },
		{ key: 'owner', label: t('Owner'), sort: (s) => s.owner }
	];
	const filters: Filter<AnalyticsSite>[] = [
		{
			key: 'kind',
			label: t('Type'),
			options: [
				{ value: 'website', label: t('Websites'), test: (s) => s.kind === 'website' },
				{ value: 'proxy', label: t('Proxies'), test: (s) => s.kind === 'proxy' }
			]
		},
		{ key: 'err', label: t('Errors'), options: [{ value: '5xx', label: t('With 5xx'), test: (s) => s.s5xx > 0 }] }
	];
	const href = (s: AnalyticsSite) => (s.kind === 'website' ? `/websites/${s.id}` : `/proxies/${s.id}?tab=analytics`);
</script>

<svelte:head><title>{t('Analytics · Cockpit')}</title></svelte:head>

<PageHeader title={t('Analytics')} subtitle={t('Traffic of every website and proxy, from the access logs (no tracking script)')}>
	{#snippet actions()}
		<div class="inline-flex rounded-md border border-zinc-300 p-0.5 dark:border-zinc-700" role="radiogroup" aria-label={t('Range')}>
			{#each RANGES as r (r)}
				<button type="button" role="radio" aria-checked={range === r} class="rounded px-2.5 py-1 font-mono text-[12px] {range === r ? 'bg-zinc-200 font-medium dark:bg-zinc-700' : 'muted'}" onclick={() => (range = r)}>{r}</button>
			{/each}
		</div>
	{/snippet}
</PageHeader>

<div class="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-5">
	{#each [[t('Requests'), num(total.requests)], [t('Unique visitors'), num(total.uniques)], [t('Data sent'), bytes(total.bytes)], [t('Bots'), total.requests ? pct(total.bots / total.requests) : '—'], ['5xx', num(total.s5xx)]] as [l, v] (l)}
		<div class="card px-4 py-3"><div class="font-mono text-[20px] font-bold">{sites ? v : '—'}</div><div class="text-[12px] muted">{l}</div></div>
	{/each}
</div>

{#if engines.length}
	<div class="card mb-3">
		<div class="card-head"><span class="card-title">{t('By engine ({range})', { range })}</span></div>
		<div class="grid gap-2 p-3 sm:grid-cols-2 lg:grid-cols-4">
			{#each engines as e (e.engine)}
				<div class="rounded-md border border-zinc-200 px-3 py-2 dark:border-zinc-800">
					<div class="text-[12.5px] font-medium">{engineLabel(e.engine)}</div>
					<div class="font-mono text-[12px] muted">{t('{n} sites', { n: e.sites })} · {num(e.requests)} req · 5xx {num(e.s5xx)} · p95 {e.p95_ms == null ? '—' : `${Math.round(e.p95_ms)} ms`}</div>
				</div>
			{/each}
		</div>
	</div>
{/if}

<div class="card">
	<DataTable key="analytics-sites" rows={sites} rowId={(s) => `${s.kind}:${s.id}`} columns={cols} {filters} defaultSort={{ key: 'req', dir: 'desc' }} search={(s) => [s.site, s.owner]} placeholder={t('Search site or owner')}>
		{#snippet empty()}<Empty icon={ChartNoAxesCombined} title={t('No traffic yet')} text={t('Statistics are collected from the access logs every minute.')} />{/snippet}
		{#snippet row(s)}
			<td data-label={t('Site')}><a class="inline-flex items-center gap-1.5 font-medium link" href={href(s)}>{#if s.kind === 'website'}<Globe size={13} class="muted" />{:else}<Waypoints size={13} class="muted" />{/if}{s.site}</a></td>
			<td data-label={t('Requests')} class="font-mono">{num(s.requests)}</td>
			<td data-label={t('Unique visitors')} class="font-mono">{num(s.uniques)}</td>
			<td data-label={t('Data sent')} class="font-mono">{bytes(s.bytes)}</td>
			<td data-label={t('Bots')} class="font-mono">{pct(s.bot_ratio || 0)}</td>
			<td data-label={t('Errors')}><span class="font-mono {s.s5xx ? 'text-[var(--red)]' : ''}">{pct(s.error_rate || 0)}</span> <span class="text-[11px] muted">4xx {num(s.s4xx)} · 5xx {num(s.s5xx)}</span></td>
			<td data-label="p95" class="font-mono">{s.p95_ms == null ? '—' : `${Math.round(s.p95_ms)} ms`}</td>
			<td data-label={t('Owner')} class="muted">{s.owner}</td>
		{/snippet}
	</DataTable>
</div>
