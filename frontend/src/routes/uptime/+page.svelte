<script lang="ts">
	// Phase 12 F2: uptime monitors (automatic for every website/proxy + manual ones) and incidents.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, onDestroy } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Incident, UptimeMonitor, UptimeSummary } from '#lib/types.ts';
	import { ago, date, duration } from '#lib/format.ts';
	import { allowed, deniedHint } from '#lib/access.ts';
	import { statusLabel, statusPill, causeLabel, kindLabel, uptimeText, uptimeTone } from '#lib/uptime.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Ticks from '#lib/components/uptime/Ticks.svelte';
	import MonitorDialog from '#lib/components/uptime/MonitorDialog.svelte';
	import { Plus, Activity, Pause, Play, Zap, Pencil, Trash2, CircleAlert, CircleCheck, RefreshCw } from '@lucide/svelte';

	let list = $state<UptimeMonitor[] | null>(null);
	let sum = $state<UptimeSummary | null>(null);
	let incidents = $state<Incident[] | null>(null);
	let view = $state<'monitors' | 'incidents'>(page.url.searchParams.get('view') === 'incidents' ? 'incidents' : 'monitors');
	let dlg = $state(false);
	let editing = $state<UptimeMonitor | null>(null);
	let timer: ReturnType<typeof setInterval> | undefined;

	async function load() {
		try {
			const [l, s] = await Promise.all([api.uptime.list(), api.uptime.summary()]);
			list = l;
			sum = s;
		} catch (e) {
			toasts.error(e);
			list ??= [];
		}
	}
	async function loadIncidents() {
		try {
			incidents = await api.uptime.incidents({ limit: 200 });
		} catch (e) {
			toasts.error(e);
			incidents = [];
		}
	}
	onMount(() => {
		load();
		loadIncidents();
		timer = setInterval(() => {
			if (document.visibilityState === 'visible') load();
		}, 30_000);
	});
	onDestroy(() => clearInterval(timer));

	function setView(v: typeof view) {
		view = v;
		const u = new URL(page.url.href);
		if (v === 'incidents') u.searchParams.set('view', v);
		else u.searchParams.delete('view');
		goto(u.pathname + u.search, { replaceState: true });
	}

	const own = $derived((list ?? []).filter((m) => !m.auto && m.owner_id === session.user?.id).length);
	const canEdit = (m: UptimeMonitor) => allowed(m, m.auto ? 'manager' : 'owner');
	const canOperate = (m: UptimeMonitor) => allowed(m, m.auto ? 'operator' : 'owner');

	async function pause(m: UptimeMonitor) {
		const v = await dialogs.prompt({ title: t('Pause {name}', { name: m.name }), label: t('Minutes (empty = until resumed)'), confirm: t('Pause') });
		if (v === null) return;
		const n = v.trim() ? Number(v) : undefined;
		if (n !== undefined && (!Number.isFinite(n) || n < 1)) return toasts.push('error', t('Enter a number of minutes.'));
		try {
			await api.uptime.pause(m.id, n);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function resume(m: UptimeMonitor) {
		try {
			await api.uptime.resume(m.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function check(m: UptimeMonitor) {
		try {
			const r = await api.uptime.check(m.id);
			if (r.ok) toasts.ok(t('{name}: OK in {ms} ms', { name: m.name, ms: r.latency_ms ?? '—' }));
			else toasts.push('error', `${m.name}: ${causeLabel(r.cause) || t('failed')}${r.error ? ' — ' + r.error : ''}`);
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(m: UptimeMonitor) {
		if (!(await dialogs.confirm({ title: t('Delete {name}?', { name: m.name }), body: t('Its history and incidents are deleted too.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.uptime.remove(m.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function edit(m: UptimeMonitor | null) {
		editing = m;
		dlg = true;
	}

	const columns: Col<UptimeMonitor>[] = [
		{ key: 'name', label: t('Monitor'), sort: (m) => m.name },
		{ key: 'status', label: t('Status'), sort: (m) => ['down', 'pending', 'paused', 'up', 'disabled'].indexOf(m.status) },
		{ key: 'recent', label: t('Last checks') },
		{ key: 'u24', label: t('24 h'), sort: (m) => m.uptime_24h ?? -1 },
		{ key: 'u30', label: t('30 days'), sort: (m) => m.uptime_30d ?? -1 },
		{ key: 'latency', label: t('Response'), sort: (m) => m.last_latency_ms ?? -1 },
		{ key: 'checked', label: t('Last check'), sort: (m) => m.last_check_at ?? 0 },
		{ key: 'owner', label: t('Owner'), sort: (m) => m.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<UptimeMonitor>[] = [
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'down', label: t('Down'), test: (m) => m.status === 'down' },
				{ value: 'up', label: t('Up'), test: (m) => m.status === 'up' },
				{ value: 'paused', label: t('Paused'), test: (m) => m.status === 'paused' },
				{ value: 'off', label: t('Off'), test: (m) => m.status === 'disabled' || !m.enabled }
			]
		},
		{
			key: 'type',
			label: t('Type'),
			options: [
				{ value: 'auto', label: t('Automatic (sites)'), test: (m) => m.auto },
				{ value: 'manual', label: t('Manual'), test: (m) => !m.auto },
				{ value: 'http', label: 'HTTP(S)', test: (m) => m.kind === 'http' },
				{ value: 'tcp', label: 'TCP', test: (m) => m.kind === 'tcp' },
				{ value: 'cert', label: t('Certificate'), test: (m) => m.kind === 'cert' }
			]
		}
	];
	const bulk: BulkAction<UptimeMonitor>[] = [
		{ label: t('Check now'), icon: Zap, run: (rows) => runBulk(rows, { label: t('Check now'), name: (m) => m.name, skip: (m) => (canOperate(m) ? null : deniedHint(m, 'operator')), run: (m) => api.uptime.check(m.id) }) },
		{
			label: t('Pause'),
			icon: Pause,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Pause'), name: (m) => m.name, skip: (m) => (canOperate(m) ? null : deniedHint(m, 'operator')), run: (m) => api.uptime.pause(m.id) });
				load();
			}
		},
		{
			label: t('Resume'),
			icon: Play,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Resume'), name: (m) => m.name, skip: (m) => (canOperate(m) ? null : deniedHint(m, 'operator')), run: (m) => api.uptime.resume(m.id) });
				load();
			}
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			mutating: true,
			show: (rows) => rows.some((m) => !m.auto),
			run: async (rows) => {
				await runBulk(rows, {
					label: t('Delete'),
					name: (m) => m.name,
					confirm: true,
					skip: (m) => (m.auto ? t('Automatic monitors are switched off, not deleted.') : canEdit(m) ? null : deniedHint(m, 'owner')),
					run: (m) => api.uptime.remove(m.id)
				});
				load();
			}
		}
	];

	const incCols: Col<Incident>[] = [
		{ key: 'monitor', label: t('Monitor'), sort: (i) => i.monitor_name },
		{ key: 'state', label: t('Status'), sort: (i) => (i.ended_at ? 1 : 0) },
		{ key: 'started', label: t('Started'), sort: (i) => i.started_at },
		{ key: 'duration', label: t('Duration'), sort: (i) => i.duration_s ?? Date.now() / 1000 - i.started_at },
		{ key: 'cause', label: t('Cause'), sort: (i) => i.cause ?? '' }
	];
</script>

<svelte:head><title>{t('Uptime · Cockpit')}</title></svelte:head>

<PageHeader title={t('Uptime')} subtitle={t('Websites, proxies and your own checks, every minute')}>
	{#snippet actions()}
		<button class="btn" onclick={() => (load(), loadIncidents())} aria-label={t('Refresh')}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={() => edit(null)} disabled={session.readOnly}><Plus size={15} /> {t('New monitor')}</button>
	{/snippet}
</PageHeader>

<div class="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
	{#each [[t('Up'), sum?.up, 'text-[var(--green)]'], [t('Down'), sum?.down, sum?.down ? 'text-[var(--red)]' : ''], [t('Paused / off'), sum ? sum.paused + sum.disabled : undefined, ''], [t('Open incidents'), sum?.open_incidents.length, sum?.open_incidents.length ? 'text-[var(--red)]' : '']] as [l, n, c] (l)}
		<div class="card px-4 py-3">
			<div class="font-mono text-[22px] font-bold {c}">{n ?? '—'}</div>
			<div class="text-[12px] muted">{l}</div>
		</div>
	{/each}
</div>

{#if sum?.open_incidents.length}
	<div class="mb-3 space-y-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[13px]" role="status">
		{#each sum.open_incidents as i (i.id)}
			<div class="flex flex-wrap items-center gap-2">
				<CircleAlert size={14} class="text-[var(--red)]" />
				<a class="font-medium link" href="/uptime/{i.monitor_id}">{i.monitor_name}</a>
				<span class="muted">{t('down for {d}', { d: duration(Math.max(0, Math.floor(Date.now() / 1000) - i.started_at)) })} · {causeLabel(i.cause)}</span>
			</div>
		{/each}
	</div>
{/if}

<div class="tabs mb-3">
	<button class="tab {view === 'monitors' ? 'tab-active' : ''}" onclick={() => setView('monitors')}>{t('Monitors')}</button>
	<button class="tab {view === 'incidents' ? 'tab-active' : ''}" onclick={() => setView('incidents')}>{t('Incidents')}</button>
</div>

{#if view === 'monitors'}
	<div class="card">
		<DataTable
			key="uptime"
			rows={list}
			rowId={(m) => m.id}
			{columns}
			{filters}
			{bulk}
			defaultSort={{ key: 'status', dir: 'asc' }}
			search={(m) => [m.name, m.target, m.resource_name, m.owner]}
			placeholder={t('Search name, address')}
			rowClass={(m) => (m.status === 'down' ? 'bg-red-500/5' : '')}
		>
			{#snippet empty()}
				<Empty icon={Activity} title={t('No monitors yet')} text={t('Every enabled website and proxy gets one automatically within a minute.')}>
					<button class="btn btn-primary" onclick={() => edit(null)}><Plus size={15} /> {t('New monitor')}</button>
				</Empty>
			{/snippet}
			{#snippet row(m)}
				<td data-label={t('Monitor')} class="max-w-[18rem]">
					<a class="font-medium link" href="/uptime/{m.id}">{m.name}</a>
					{#if m.auto}<span class="pill pill-zinc ml-1">{t('auto')}</span>{:else}<span class="pill pill-blue ml-1">{kindLabel(m.kind)}</span>{/if}
					<div class="truncate font-mono text-[11.5px] faint" title={m.target}>{m.target}{m.port && m.kind !== 'http' ? `:${m.port}` : ''}</div>
				</td>
				<td data-label={t('Status')}>
					<span class="pill pill-dot {statusPill(m.status)}">{statusLabel(m.status)}</span>
					{#if m.status === 'down' && m.last_cause}<div class="mt-0.5 text-[11.5px] text-[var(--red)]" title={m.last_error ?? ''}>{causeLabel(m.last_cause)}</div>{/if}
				</td>
				<td data-label={t('Last checks')}><Ticks recent={m.recent} /></td>
				<td data-label={t('24 h')} class="font-mono {uptimeTone(m.uptime_24h)}">{uptimeText(m.uptime_24h)}</td>
				<td data-label={t('30 days')} class="font-mono {uptimeTone(m.uptime_30d)}">{uptimeText(m.uptime_30d)}</td>
				<td data-label={t('Response')} class="font-mono">{m.kind === 'cert' && m.last_status != null ? t('{n} days left', { n: m.last_status }) : m.last_latency_ms != null ? `${m.last_latency_ms} ms` : '—'}</td>
				<td data-label={t('Last check')} class="muted" title={date(m.last_check_at)}>{m.last_check_at ? ago(m.last_check_at) : '—'}</td>
				<td data-label={t('Owner')} class="muted">{m.owner}</td>
				<td class="whitespace-nowrap text-right">
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Check now')} aria-label={t('Check now')} disabled={!canOperate(m)} onclick={() => check(m)}><Zap size={14} /></button>
					{#if m.status === 'paused'}
						<button class="btn btn-ghost btn-icon btn-sm" title={canOperate(m) ? t('Resume') : deniedHint(m, 'operator')} aria-label={t('Resume')} disabled={!canOperate(m)} onclick={() => resume(m)}><Play size={14} /></button>
					{:else}
						<button class="btn btn-ghost btn-icon btn-sm" title={canOperate(m) ? t('Pause') : deniedHint(m, 'operator')} aria-label={t('Pause')} disabled={!canOperate(m) || m.status === 'disabled'} onclick={() => pause(m)}><Pause size={14} /></button>
					{/if}
					<button class="btn btn-ghost btn-icon btn-sm" title={canEdit(m) ? t('Edit') : deniedHint(m, m.auto ? 'manager' : 'owner')} aria-label={t('Edit')} disabled={!canEdit(m)} onclick={() => edit(m)}><Pencil size={14} /></button>
					{#if !m.auto}<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} aria-label={t('Delete')} disabled={!canEdit(m)} onclick={() => remove(m)}><Trash2 size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
	</div>
	{#if !session.isAdmin && (session.user?.permissions?.max_monitors ?? 0) > 0}
		<p class="hint mt-2">{t('Your monitors: {n} of {max}', { n: own, max: session.user?.permissions?.max_monitors ?? 0 })}</p>
	{/if}
{:else}
	<div class="card">
		<DataTable key="incidents" rows={incidents} rowId={(i) => i.id} columns={incCols} search={(i) => [i.monitor_name, i.cause, i.error]} placeholder={t('Search monitor, cause')} defaultSort={{ key: 'started', dir: 'desc' }}>
			{#snippet empty()}<Empty icon={CircleCheck} title={t('No incidents')} text={t('Nothing has gone down yet.')} />{/snippet}
			{#snippet row(i)}
				<td data-label={t('Monitor')}><a class="font-medium link" href="/uptime/{i.monitor_id}">{i.monitor_name}</a></td>
				<td data-label={t('Status')}>{#if i.ended_at}<span class="pill pill-green">{t('Resolved')}</span>{:else}<span class="pill pill-dot pill-red">{t('Ongoing')}</span>{/if}</td>
				<td data-label={t('Started')} class="muted" title={date(i.started_at)}>{date(i.started_at)}</td>
				<td data-label={t('Duration')} class="font-mono">{duration(i.duration_s ?? Math.max(0, Math.floor(Date.now() / 1000) - i.started_at))}</td>
				<td data-label={t('Cause')}><span title={i.error ?? ''}>{causeLabel(i.cause) || '—'}</span></td>
			{/snippet}
		</DataTable>
	</div>
{/if}

<MonitorDialog bind:open={dlg} monitor={editing} ownCount={own} onsaved={() => load()} />
