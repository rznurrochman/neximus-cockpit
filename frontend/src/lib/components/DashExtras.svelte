<script lang="ts">
	// Dashboard: host history (admins), busiest sites, WAF blocks today (admins).
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Range, HostPoint, TrafficSite, WafOverview } from '#lib/types.ts';
	import { bytes, rate } from '#lib/format.ts';
	import LineChart from './LineChart.svelte';
	import RangeSelect from './RangeSelect.svelte';
	import BarChart from './BarChart.svelte';
	import { ShieldBan } from '@lucide/svelte';

	let range = $state<Range>('24h');
	let host = $state<HostPoint[] | null>(null);
	let traffic = $state<TrafficSite[] | null>(null);
	let waf = $state<WafOverview | null>(null);

	$effect(() => {
		const r = range;
		if (!session.isAdmin) return;
		api.metrics
			.host(r)
			.then((d) => (host = d.points))
			.catch(() => (host = []));
	});
	$effect(() => {
		api.metrics
			.traffic('24h')
			.then((d) => (traffic = [...d.sites].sort((a, b) => b.requests - a.requests).slice(0, 8)))
			.catch(() => (traffic = []));
		if (session.isAdmin)
			api.security
				.waf()
				.then((w) => (waf = w))
				.catch(() => {});
	});

	const times = $derived(host?.map((p) => p.t) ?? []);
	const num = (n: number) => Math.round(n).toLocaleString(i18n.locale);
</script>

{#if session.isAdmin}
	<div class="card mt-3">
		<div class="card-head"><span class="card-title">{t('Server history')}</span><div class="ml-auto"><RangeSelect bind:value={range} /></div></div>
		{#if host && host.length > 1}
			<div class="grid gap-4 p-4 lg:grid-cols-3">
				<div>
					<div class="mb-1 text-xs muted">{t('CPU and memory')}</div>
					<LineChart
						{times}
						max={100}
						format={(v) => `${v.toFixed(0)}%`}
						lines={[
							{ label: 'CPU', color: 'var(--accent)', values: host.map((p) => p.cpu), fill: true },
							{ label: t('Memory'), color: 'var(--violet)', values: host.map((p) => p.mem_pct) }
						]}
					/>
				</div>
				<div>
					<div class="mb-1 text-xs muted">{t('Network')}</div>
					<LineChart
						{times}
						format={(v) => rate(v)}
						lines={[
							{ label: t('In'), color: 'var(--green)', values: host.map((p) => p.net_rx), fill: true },
							{ label: t('Out'), color: 'var(--amber)', values: host.map((p) => p.net_tx) }
						]}
					/>
				</div>
				<div>
					<div class="mb-1 text-xs muted">{t('Disk I/O and load')}</div>
					<LineChart
						{times}
						format={(v) => rate(v)}
						lines={[
							{ label: t('Read'), color: 'var(--cyan)', values: host.map((p) => p.disk_read), fill: true },
							{ label: t('Write'), color: 'var(--red)', values: host.map((p) => p.disk_write) }
						]}
					/>
				</div>
			</div>
		{:else}
			<p class="p-4 text-[13px] muted">{host === null ? t('Loading…') : t('History is recorded every minute; charts appear after a few minutes.')}</p>
		{/if}
	</div>
{/if}

<div class="mt-3 grid gap-3 {session.isAdmin ? 'lg:grid-cols-3' : ''}">
	<div class="card {session.isAdmin ? 'lg:col-span-2' : ''}">
		<div class="card-head"><span class="card-title">{t('Busiest sites (24 h)')}</span></div>
		{#if traffic && traffic.length}
			<div class="p-4">
				<BarChart
					height={120}
					labels={traffic.map((s) => s.site)}
					stacks={[{ label: t('Requests'), color: 'var(--accent)', values: traffic.map((s) => s.requests) }]}
					format={num}
				/>
				<ul class="mt-3 divide-y divide-zinc-100 text-[13px] dark:divide-zinc-800">
					{#each traffic as s (s.kind + s.id)}
						<li class="flex items-center gap-2 py-1.5">
							<a class="min-w-0 flex-1 truncate hover:underline" href={s.kind === 'website' ? `/websites/${s.id}` : '/proxies'}>{s.site}</a>
							<span class="tabular-nums">{num(s.requests)}</span>
							<span class="w-20 text-right text-xs muted">{bytes(s.bytes)}</span>
							{#if s.s5xx}<span class="pill pill-red">5xx {num(s.s5xx)}</span>{/if}
						</li>
					{/each}
				</ul>
			</div>
		{:else}
			<p class="p-4 text-[13px] muted">{traffic === null ? t('Loading…') : t('No traffic recorded yet.')}</p>
		{/if}
	</div>
	{#if session.isAdmin}
		<a href="/security/waf" class="card flex flex-col p-4 transition-colors hover:border-accent-500/50">
			<div class="flex items-center gap-2 text-xs muted"><ShieldBan size={15} /> {t('WAF blocked today')}</div>
			<div class="mt-1 text-2xl font-semibold tabular-nums">{waf ? num(waf.today.blocked) : '—'}</div>
			{#if waf?.today.by_reason.length}
				<ul class="mt-2 space-y-1 text-[12.5px]">
					{#each waf.today.by_reason.slice(0, 4) as r (r.reason)}
						<li class="flex justify-between"><span class="truncate">{r.reason}</span><span class="tabular-nums muted">{num(r.count)}</span></li>
					{/each}
				</ul>
			{/if}
		</a>
	{/if}
</div>
