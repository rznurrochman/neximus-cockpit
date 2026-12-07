<script lang="ts">
	// Phase 12 F13: traffic analytics of one website or proxy (from its access log, no tracking script).
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { Analytics, AnalyticsRange, TopRow } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import LineChart from '#lib/components/LineChart.svelte';
	import BarChart from '#lib/components/BarChart.svelte';
	import TopList from '#lib/components/TopList.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { Download } from '@lucide/svelte';

	let { kind, id, name }: { kind: 'website' | 'proxy'; id: number; name: string } = $props();
	const RANGES: AnalyticsRange[] = ['1h', '24h', '7d', '30d', '90d', '1y'];
	let range = $state<AnalyticsRange>('24h');
	let data = $state<Analytics | null>(null);

	$effect(() => {
		const r = range;
		data = null;
		api.analytics
			.site(kind, id, r)
			.then((d) => (data = d))
			.catch((e) => {
				toasts.error(e);
				data = {
					range: r,
					bucket: 60,
					series: [],
					totals: { requests: 0, bytes: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, bots: 0, humans: 0, bot_ratio: 0, uniques: 0, avg_ms: null, p95_ms: null, waf_blocked: 0 },
					top: {}
				};
			});
	});

	const num = (n: number | null | undefined) => (n == null ? '—' : Math.round(n).toLocaleString(i18n.locale));
	const ms = (n: number | null | undefined) => (n == null ? '—' : `${Math.round(n)} ms`);
	const pctOf = (n: number) => `${(n * 100).toFixed(1)}%`;
	const times = $derived(data?.series.map((p) => p.t) ?? []);
	const long = $derived(range === '7d' || range === '30d' || range === '90d' || range === '1y');
	const barLabels = $derived(times.map((ts) => new Date(ts * 1000).toLocaleString(i18n.locale, long ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit' })));
	const hasRt = $derived(!!data?.series.some((p) => p.p95_ms != null));
	const top = (k: keyof Analytics['top']): TopRow[] => data?.top[k] ?? [];
	const cname = $derived.by(() => {
		try {
			return new Intl.DisplayNames([i18n.lang === 'id' ? 'id' : 'en'], { type: 'region' });
		} catch {
			return null;
		}
	});
	const countries = $derived(top('countries').map((r) => ({ key: r.key === 'ZZ' ? t('Private / reserved') : r.key === 'XX' ? t('Unknown') : `${r.key} · ${cname?.of(r.key) ?? r.key}`, count: r.count })));
	const botRows = $derived(
		top('bots').map((r) => {
			const [cat, ...rest] = r.key.split(':');
			const label = { search: t('Search'), ai: t('AI crawler'), monitor: t('Monitor'), tool: t('Tool'), unknown: t('Unknown') }[cat] ?? cat;
			return { key: `${label} · ${rest.join(':') || '—'}`, count: r.count };
		})
	);
</script>

<div class="mb-3 flex flex-wrap items-center gap-2">
	<div class="inline-flex rounded-md border border-zinc-300 p-0.5 dark:border-zinc-700" role="radiogroup" aria-label={t('Range')}>
		{#each RANGES as r (r)}
			<button type="button" role="radio" aria-checked={range === r} class="rounded px-2.5 py-1 font-mono text-[12px] {range === r ? 'bg-zinc-200 font-medium dark:bg-zinc-700' : 'muted'}" onclick={() => (range = r)}>{r}</button>
		{/each}
	</div>
	<button class="btn btn-sm ml-auto" onclick={() => api.analytics.export(kind, id, range, name)}><Download size={13} /> CSV</button>
</div>

{#if !data}
	<Loading />
{:else}
	<div class="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-8">
		{#each [[t('Requests'), num(data.totals.requests)], [t('Unique visitors'), num(data.totals.uniques)], [t('Data sent'), bytes(data.totals.bytes)], [t('Bots'), pctOf(data.totals.bot_ratio || 0)], [t('Avg. response'), ms(data.totals.avg_ms)], ['p95', ms(data.totals.p95_ms)], ['5xx', num(data.totals.s5xx)], [t('WAF blocked'), num(data.totals.waf_blocked)]] as [l, v] (l)}
			<div class="card px-3 py-2.5"><div class="text-[11.5px] muted">{l}</div><div class="font-mono text-[17px] font-semibold tabular-nums">{v}</div></div>
		{/each}
	</div>
	{#if long && data.totals.uniques}<p class="mb-3 -mt-1 text-[11.5px] muted">{t('Unique visitors over several days are the sum of daily counts (visitors are not tracked across days).')}</p>{/if}

	{#if data.series.length < 2}
		<p class="mb-3 text-[13px] muted">{t('No traffic recorded in this period yet. Statistics are collected from the access log every minute.')}</p>
	{:else}
		<div class="mb-3 grid gap-3 lg:grid-cols-2">
			<div class="card p-3">
				<div class="mb-1 text-[13px] font-medium">{t('Requests: people and bots')}</div>
				<LineChart
					{times}
					lines={[
						{ label: t('All requests'), color: 'var(--accent)', values: data.series.map((p) => p.requests), fill: true },
						{ label: t('Bots'), color: 'var(--amber)', values: data.series.map((p) => p.bots) }
					]}
					format={(v) => num(v)}
				/>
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
					format={(v) => num(v)}
				/>
			</div>
			<div class="card p-3">
				<div class="mb-1 text-[13px] font-medium">{t('Data sent')}</div>
				<LineChart {times} lines={[{ label: t('Data sent'), color: 'var(--violet)', values: data.series.map((p) => p.bytes), fill: true }]} format={(v) => bytes(v)} height={120} />
			</div>
			<div class="card p-3">
				<div class="mb-1 text-[13px] font-medium">{t('Response time')}</div>
				{#if hasRt}
					<LineChart
						{times}
						lines={[
							{ label: t('Average'), color: 'var(--cyan)', values: data.series.map((p) => p.avg_ms ?? 0) },
							{ label: 'p95', color: 'var(--red)', values: data.series.map((p) => p.p95_ms ?? 0) }
						]}
						format={(v) => `${Math.round(v)} ms`}
						height={120}
					/>
				{:else}<p class="py-6 text-center text-[12.5px] muted">{t('No response times yet: they are recorded with the new log format from now on.')}</p>{/if}
			</div>
		</div>
	{/if}

	<div class="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
		<TopList title={t('Top paths')} items={top('paths')} />
		<TopList title={t('Referrers')} items={top('referrers')} />
		<TopList title={t('Countries')} items={countries} mono={false} />
		<TopList title={t('Bots')} items={botRows} mono={false} />
		<TopList title={t('Status codes')} items={top('statuses')} />
		<TopList title={t('Methods')} items={top('methods')} />
		<TopList title={t('File types')} items={top('exts')} />
		<TopList title={t('User agents')} items={top('user_agents')} />
		<TopList title={t('Top IPs')} items={top('ips')} />
	</div>
	{#if data.geo?.attribution}<p class="mt-2 text-[11px] muted">{t('Countries:')} <a class="link" href={data.geo.attribution.url} target="_blank" rel="noreferrer">{data.geo.attribution.text}</a></p>{/if}
{/if}
