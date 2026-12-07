<script lang="ts">
	// Traffic of one website or proxy: requests over time, status classes, top paths / IPs / statuses / agents.
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { Range, Traffic } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import RangeSelect from './RangeSelect.svelte';
	import LineChart from './LineChart.svelte';
	import BarChart from './BarChart.svelte';
	import TopList from './TopList.svelte';
	import Loading from './Loading.svelte';

	let { kind, id }: { kind: 'website' | 'proxy'; id: number } = $props();
	let range = $state<Range>('24h');
	let data = $state<Traffic | null>(null);

	$effect(() => {
		const r = range;
		data = null;
		(kind === 'website' ? api.metrics.websiteTraffic(id, r) : api.metrics.proxyTraffic(id, r))
			.then((d) => (data = d))
			.catch((e) => {
				toasts.error(e);
				data = { series: [], totals: { requests: 0, bytes: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, waf_blocked: 0 }, top: { paths: [], ips: [], statuses: [], user_agents: [] } };
			});
	});

	const times = $derived(data?.series.map((p) => p.t) ?? []);
	const barLabels = $derived(
		times.map((ts) => new Date(ts * 1000).toLocaleString(i18n.locale, range === '7d' || range === '30d' ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit' }))
	);
	const num = (n: number) => Math.round(n).toLocaleString(i18n.locale);
</script>

<div class="mb-3 flex flex-wrap items-center justify-between gap-2">
	<RangeSelect bind:value={range} />
</div>

{#if !data}
	<Loading />
{:else}
	<div class="mb-3 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
		{#each [[t('Requests'), num(data.totals.requests)], [t('Data sent'), bytes(data.totals.bytes)], ['2xx', num(data.totals.s2xx)], ['4xx', num(data.totals.s4xx)], ['5xx', num(data.totals.s5xx)], [t('WAF blocked'), num(data.totals.waf_blocked)]] as [l, v] (l)}
			<div class="card p-3"><div class="text-xs muted">{l}</div><div class="text-lg font-semibold tabular-nums">{v}</div></div>
		{/each}
	</div>
	{#if data.series.length < 2}
		<p class="mb-3 text-[13px] muted">{t('No traffic recorded in this period yet. Statistics are collected from the access log every minute.')}</p>
	{:else}
		<div class="mb-3 grid gap-3 lg:grid-cols-2">
			<div class="card p-3">
				<div class="mb-1 text-[13px] font-medium">{t('Requests')}</div>
				<LineChart {times} lines={[{ label: t('Requests'), color: 'var(--accent)', values: data.series.map((p) => p.requests), fill: true }]} format={num} />
			</div>
			<div class="card p-3">
				<div class="mb-1 text-[13px] font-medium">{t('Status codes')}</div>
				<BarChart
					labels={barLabels}
					stacks={[
						{ label: '2xx', color: 'var(--green)', values: data.series.map((p) => p.s2xx) },
						{ label: '3xx', color: 'var(--violet)', values: data.series.map((p) => p.s3xx) },
						{ label: '4xx', color: 'var(--amber)', values: data.series.map((p) => p.s4xx) },
						{ label: '5xx', color: 'var(--red)', values: data.series.map((p) => p.s5xx) }
					]}
					format={num}
				/>
			</div>
			<div class="card p-3 lg:col-span-2">
				<div class="mb-1 text-[13px] font-medium">{t('Data sent')}</div>
				<LineChart {times} lines={[{ label: t('Data sent'), color: 'var(--violet)', values: data.series.map((p) => p.bytes), fill: true }]} format={(v) => bytes(v)} height={120} />
			</div>
		</div>
	{/if}
	<div class="grid gap-3 md:grid-cols-2">
		<TopList title={t('Top paths')} items={data.top.paths} />
		<TopList title={t('Top IPs')} items={data.top.ips} />
		<TopList title={t('Status codes')} items={data.top.statuses} />
		<TopList title={t('User agents')} items={data.top.user_agents} />
	</div>
{/if}
