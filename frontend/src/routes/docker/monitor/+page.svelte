<script lang="ts">
	// Live resources of every container (5 s samples): table with sparklines, or grouped by compose stack.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import type { Monitor, MonContainer, MonStack } from '#lib/types.ts';
	import { bytes, rate, pct, duration } from '#lib/format.ts';
	import { liveMonitor, level, barColor } from '#lib/monitor.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import Sparkline from '#lib/components/Sparkline.svelte';
	import State from '#lib/components/State.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { Activity, Play, Square, RotateCw, ChevronRight, ChevronDown, Layers, Cpu, MemoryStick, HardDrive, Network } from '@lucide/svelte';

	let mon = $state<Monitor | null>(null);
	let grouped = $state(false);
	let open = $state<Record<string, boolean>>({});
	let errShown = false;

	onMount(() => {
		try {
			grouped = localStorage.getItem('cockpit.monitor.grouped') === '1';
		} catch {
			/* ignore */
		}
		return liveMonitor(
			(m) => (mon = m),
			(e) => {
				if (!errShown) toasts.error(e);
				errShown = true;
			}
		);
	});
	$effect(() => {
		try {
			localStorage.setItem('cockpit.monitor.grouped', grouped ? '1' : '0');
		} catch {
			/* ignore */
		}
	});

	const list = $derived(mon?.containers ?? null);
	const cores = $derived(mon?.host?.cores || 1);
	const memTotal = $derived(mon?.host?.mem_total || 0);
	const running = $derived((list ?? []).filter((c) => c.state === 'running'));
	const sum = (k: keyof MonContainer) => running.reduce((a, c) => a + (typeof c[k] === 'number' ? (c[k] as number) : 0), 0);
	const totals = $derived({
		cpu: sum('cpu_pct'),
		mem: sum('mem_bytes'),
		read: sum('disk_read_bps'),
		write: sum('disk_write_bps'),
		rx: sum('net_rx_bps'),
		tx: sum('net_tx_bps')
	});

	/** CPU use against its limit (or the whole host): 0-100 */
	const cpuShare = (c: MonContainer) => (c.cpu_pct === null ? null : (c.cpu_pct / ((c.cpu_limit_cores || cores) * 100)) * 100);

	const columns: Col<MonContainer>[] = [
		{ key: 'name', label: t('Name'), sort: (c) => c.name },
		{ key: 'stack', label: t('Stack'), sort: (c) => c.stack },
		{ key: 'cpu', label: t('CPU'), sort: (c) => c.cpu_pct },
		{ key: 'mem', label: t('RAM'), sort: (c) => c.mem_bytes },
		{ key: 'disk', label: t('Disk I/O'), sort: (c) => (c.disk_read_bps ?? 0) + (c.disk_write_bps ?? 0) },
		{ key: 'net', label: t('Network'), sort: (c) => (c.net_host ? null : (c.net_rx_bps ?? 0) + (c.net_tx_bps ?? 0)) },
		{ key: 'pids', label: t('PIDs'), sort: (c) => c.pids },
		{ key: 'restarts', label: t('Restarts'), sort: (c) => c.restarts },
		{ key: 'uptime', label: t('Uptime'), sort: (c) => c.uptime_s }
	];
	const filters: Filter<MonContainer>[] = [
		{
			key: 'state',
			label: t('State'),
			options: [
				{ value: 'running', label: t('running'), test: (c) => c.state === 'running' },
				{ value: 'stopped', label: t('stopped'), test: (c) => c.state !== 'running' },
				{ value: 'hot', label: t('CPU or RAM ≥ 70 %'), test: (c) => (cpuShare(c) ?? 0) >= 70 || (c.mem_pct ?? 0) >= 70 }
			]
		}
	];
	const act = (a: 'start' | 'stop' | 'restart', label: string, confirm = false): BulkAction<MonContainer> => ({
		label,
		icon: a === 'start' ? Play : a === 'stop' ? Square : RotateCw,
		danger: a === 'stop',
		run: (rows) => runBulk(rows, { label, name: (c) => c.name, run: (c) => api.docker.action(c.id, a), confirm })
	});
	const bulk = [act('start', t('Start')), act('stop', t('Stop'), true), act('restart', t('Restart'))];

	const byStack = $derived.by(() => {
		const groups = new Map<string, MonContainer[]>();
		for (const c of list ?? []) {
			const k = c.stack ?? '';
			groups.set(k, [...(groups.get(k) ?? []), c]);
		}
		return [...groups.entries()]
			.map(([name, items]) => ({ name, items: items.sort((a, b) => (b.cpu_pct ?? 0) - (a.cpu_pct ?? 0)), total: (mon?.stacks ?? []).find((s) => s.name === name) }))
			.sort((a, b) => (b.total?.cpu_pct ?? 0) - (a.total?.cpu_pct ?? 0) || a.name.localeCompare(b.name));
	});
</script>

<svelte:head><title>{t('Monitor · Cockpit')}</title></svelte:head>

<PageHeader title={t('Monitor')} subtitle={mon ? t('Live resources of every container · every {s} s', { s: mon.interval || 5 }) : ''} />

{#if mon?.metrics_unavailable}
	<div class="mb-4 rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-[13px] text-amber-800 dark:text-amber-200">
		<div class="font-medium">{t('Container metrics unavailable')}</div>
		<div>{t(mon.metrics_unavailable)}</div>
	</div>
{/if}

<!-- summary strip -->
<div class="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
	<div class="card p-3">
		<div class="flex items-center gap-1.5 text-xs muted"><Activity size={13} /> {t('Running')}</div>
		<div class="mt-1 font-mono text-xl font-semibold tabular-nums">{running.length}<span class="text-sm muted">/{list?.length ?? '—'}</span></div>
	</div>
	<div class="card p-3">
		<div class="flex items-center gap-1.5 text-xs muted"><Cpu size={13} /> {t('CPU total')}</div>
		<div class="mt-1 font-mono text-xl font-semibold tabular-nums {level(totals.cpu / cores)}">{pct(totals.cpu)}</div>
		<div class="text-[11px] muted">{t('{cores} cores = {max} %', { cores, max: cores * 100 })}</div>
	</div>
	<div class="card p-3">
		<div class="flex items-center gap-1.5 text-xs muted"><MemoryStick size={13} /> {t('RAM total')}</div>
		<div class="mt-1 font-mono text-xl font-semibold tabular-nums">{bytes(totals.mem)}</div>
		<div class="text-[11px] muted">{memTotal ? t('of {total} host', { total: bytes(memTotal) }) : ''}</div>
	</div>
	<div class="card p-3">
		<div class="flex items-center gap-1.5 text-xs muted"><HardDrive size={13} /> {t('Disk I/O')}</div>
		<div class="mt-1 font-mono text-[13px] tabular-nums">↓ {rate(totals.read)}</div>
		<div class="font-mono text-[13px] tabular-nums">↑ {rate(totals.write)}</div>
	</div>
	<div class="card col-span-2 p-3 md:col-span-1">
		<div class="flex items-center gap-1.5 text-xs muted"><Network size={13} /> {t('Network')}</div>
		<div class="mt-1 font-mono text-[13px] tabular-nums">↓ {rate(totals.rx)}</div>
		<div class="font-mono text-[13px] tabular-nums">↑ {rate(totals.tx)}</div>
	</div>
</div>

{#snippet cpuCell(c: MonContainer)}
	{@const share = cpuShare(c)}
	<div class="flex min-w-36 items-center gap-2">
		<div class="w-14 font-mono tabular-nums {level(share)}">{pct(c.cpu_pct)}</div>
		<div class="h-6 w-16 text-orange-500"><Sparkline values={c.spark?.cpu ?? []} height={24} /></div>
	</div>
	<div class="mt-1 h-1 w-full max-w-32 overflow-hidden rounded bg-zinc-200 dark:bg-zinc-800">
		<div class="h-full {barColor(share)}" style="width: {Math.min(100, share ?? 0)}%"></div>
	</div>
	<div class="text-[10px] muted">{c.cpu_limit_cores ? t('limit {n} CPU', { n: c.cpu_limit_cores }) : t('no limit')}</div>
{/snippet}

{#snippet memCell(c: MonContainer)}
	<div class="flex min-w-40 items-center gap-2">
		<div class="font-mono tabular-nums {level(c.mem_pct)}">{bytes(c.mem_bytes)}</div>
		<div class="h-6 w-16 text-violet-500"><Sparkline values={c.spark?.mem ?? []} height={24} /></div>
	</div>
	<div class="text-[10px] muted">
		{c.mem_limit_bytes ? t('{pct} of {limit}', { pct: pct(c.mem_pct), limit: bytes(c.mem_limit_bytes) }) : t('{pct} of host', { pct: pct(c.mem_pct) })}
	</div>
{/snippet}

{#snippet netCell(c: MonContainer)}
	{#if c.net_host}<span class="pill pill-zinc">{t('host network')}</span>
	{:else}<div class="font-mono text-[12px] tabular-nums">↓ {rate(c.net_rx_bps)}</div><div class="font-mono text-[12px] tabular-nums">↑ {rate(c.net_tx_bps)}</div>{/if}
{/snippet}

<div class="card">
	{#if !grouped}
		<DataTable
			key="docker-monitor"
			rows={list}
			rowId={(c) => c.id}
			{columns}
			{filters}
			{bulk}
			defaultSort={{ key: 'cpu', dir: 'desc' }}
			search={(c) => [c.name, c.stack, c.owner, c.state]}
			placeholder={t('Search name, stack, owner')}
			emptyTitle={t('No containers')}
			emptyIcon={Activity}
		>
			{#snippet toolbar()}
				<button class="btn btn-sm" onclick={() => (grouped = true)}><Layers size={13} /> {t('Group by stack')}</button>
			{/snippet}
			{#snippet row(c)}
				<td data-label={t('Name')}>
					<a class="link font-medium" href="/docker/containers/{encodeURIComponent(c.id)}">{c.name}</a>
					<div class="mt-0.5"><State value={c.state} /></div>
				</td>
				<td data-label={t('Stack')}>{#if c.stack}<span class="mono text-[12px]">{c.stack}</span>{:else}<span class="muted">—</span>{/if}</td>
				<td data-label={t('CPU')}>{@render cpuCell(c)}</td>
				<td data-label={t('RAM')}>{@render memCell(c)}</td>
				<td data-label={t('Disk I/O')}><div class="font-mono text-[12px] tabular-nums">↓ {rate(c.disk_read_bps)}</div><div class="font-mono text-[12px] tabular-nums">↑ {rate(c.disk_write_bps)}</div></td>
				<td data-label={t('Network')}>{@render netCell(c)}</td>
				<td data-label={t('PIDs')} class="font-mono tabular-nums">{c.pids ?? '—'}</td>
				<td data-label={t('Restarts')} class="font-mono tabular-nums {(c.restarts ?? 0) > 0 ? 'text-amber-500' : ''}">{c.restarts ?? '—'}</td>
				<td data-label={t('Uptime')} class="font-mono text-[12px] tabular-nums">{c.uptime_s !== null && c.state === 'running' ? duration(c.uptime_s) : '—'}</td>
			{/snippet}
		</DataTable>
	{:else}
		<div class="flex items-center justify-between border-b border-zinc-200 p-2 dark:border-zinc-800/80">
			<span class="px-1 text-[13px] font-medium">{t('Grouped by stack')}</span>
			<button class="btn btn-sm" onclick={() => (grouped = false)}>{t('Show all containers')}</button>
		</div>
		{#if !list}
			<Loading rows={6} />
		{:else}
			<ul class="divide-y divide-zinc-100 dark:divide-zinc-800/70">
				{#each byStack as g (g.name)}
					{@const tot = g.total as MonStack | undefined}
					<li>
						<button class="flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-left text-[13px] hover:bg-zinc-50 dark:hover:bg-zinc-900/40" onclick={() => (open[g.name] = !open[g.name])}>
							{#if open[g.name]}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
							<span class="min-w-40 font-medium">{g.name || t('(no stack)')}</span>
							<span class="text-xs muted">{t('{running}/{n} running', { running: g.items.filter((c) => c.state === 'running').length, n: g.items.length })}</span>
							<span class="font-mono tabular-nums">{t('CPU')} {pct(tot?.cpu_pct ?? g.items.reduce((a, c) => a + (c.cpu_pct ?? 0), 0))}</span>
							<span class="font-mono tabular-nums">{t('RAM')} {bytes(tot?.mem_bytes ?? g.items.reduce((a, c) => a + (c.mem_bytes ?? 0), 0))}</span>
							<span class="font-mono text-[12px] tabular-nums muted">{t('Disk')} ↓{rate(tot?.disk_read_bps)} ↑{rate(tot?.disk_write_bps)}</span>
							<span class="font-mono text-[12px] tabular-nums muted">{t('Net')} ↓{rate(tot?.net_rx_bps)} ↑{rate(tot?.net_tx_bps)}</span>
						</button>
						{#if open[g.name]}
							<table class="tbl">
								<tbody>
									{#each g.items as c (c.id)}
										<tr data-row>
											<td data-label={t('Name')} class="pl-10"><a class="link" href="/docker/containers/{encodeURIComponent(c.id)}">{c.name}</a> <State value={c.state} /></td>
											<td data-label={t('CPU')}>{@render cpuCell(c)}</td>
											<td data-label={t('RAM')}>{@render memCell(c)}</td>
											<td data-label={t('Disk I/O')} class="font-mono text-[12px] tabular-nums">↓ {rate(c.disk_read_bps)} · ↑ {rate(c.disk_write_bps)}</td>
											<td data-label={t('Network')}>{@render netCell(c)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						{/if}
					</li>
				{:else}
					<li class="px-4 py-6 text-center text-[13px] muted">{t('No containers')}</li>
				{/each}
			</ul>
		{/if}
	{/if}
</div>
