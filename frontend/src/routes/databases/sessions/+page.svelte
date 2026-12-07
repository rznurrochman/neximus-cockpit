<script lang="ts">
	// Live database sessions (SHOW PROCESSLIST / pg_stat_activity), refreshed every 5 s; stop a running query or
	// close the whole connection. Tenants only see sessions of their own users.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onDestroy } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { DbEngine, DbProcess } from '#lib/types.ts';
	import { duration } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import EngineSwitch from '#lib/components/db/EngineSwitch.svelte';
	import { RefreshCw, CircleStop, Unplug, Activity } from '@lucide/svelte';

	let engine = $state<DbEngine>('mariadb');
	let rows = $state<DbProcess[] | null>(null);
	let live = $state(true);
	let timer: ReturnType<typeof setTimeout> | null = null;
	let loadedFor: DbEngine | null = null;

	async function load() {
		const e = engine;
		try {
			const list = await api.databases.processes(e);
			if (e === engine) rows = list;
		} catch (err) {
			if (rows === null || loadedFor !== e) toasts.error(err);
			if (e === engine) rows ??= [];
		}
		loadedFor = e;
	}
	function schedule() {
		if (timer) clearTimeout(timer);
		timer = null;
		if (!live) return;
		timer = setTimeout(async () => {
			if (!document.hidden) await load();
			schedule();
		}, 5000);
	}
	$effect(() => {
		void engine;
		rows = null;
		load();
	});
	$effect(() => {
		void live;
		schedule();
	});
	onDestroy(() => timer && clearTimeout(timer));

	async function kill(p: DbProcess, mode: 'query' | 'connection') {
		const ok = await dialogs.confirm({
			title: mode === 'query' ? t('Stop query of session {id}?', { id: p.id }) : t('Close session {id}?', { id: p.id }),
			body: mode === 'query' ? t('The running statement is cancelled; the connection stays open.') : t('The client is disconnected; an open transaction is rolled back.'),
			confirm: mode === 'query' ? t('Stop query') : t('Close connection'),
			danger: mode === 'connection'
		});
		if (!ok) return;
		try {
			await api.databases.kill(engine, p.id, mode);
			toasts.ok(t('Done'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const pg = $derived(engine === 'postgres');
	/** a statement is running right now (PostgreSQL keeps the last query of idle sessions in `info`) */
	const running = (p: DbProcess) => (engine === 'postgres' ? p.command === 'active' : !!p.info && p.command !== 'Sleep');
	const secs = (n: number) => (n < 60 ? `${Math.max(0, Math.floor(n))}s` : duration(n));
	const uniq = (xs: (string | null)[]) => [...new Set(xs.filter((x): x is string => !!x))].sort();
	const columns = $derived<Col<DbProcess>[]>([
		{ key: 'id', label: 'ID', sort: (p) => p.id },
		{ key: 'user', label: t('User'), sort: (p) => p.user },
		{ key: 'host', label: t('Host'), sort: (p) => p.host },
		{ key: 'db', label: t('Database'), sort: (p) => p.db },
		{ key: 'command', label: pg ? t('Activity') : t('Command'), sort: (p) => p.command },
		{ key: 'time', label: t('Time'), sort: (p) => p.time_s },
		{ key: 'state', label: pg ? t('Wait event') : t('State'), sort: (p) => p.state },
		{ key: 'info', label: 'SQL' },
		{ key: 'actions', label: '' }
	]);
	const filters = $derived<Filter<DbProcess>[]>([
		{ key: 'user', label: t('User'), options: uniq((rows ?? []).map((p) => p.user)).map((u) => ({ value: u, label: u, test: (p: DbProcess) => p.user === u })) },
		{ key: 'db', label: t('Database'), options: uniq((rows ?? []).map((p) => p.db)).map((d) => ({ value: d, label: d, test: (p: DbProcess) => p.db === d })) },
		{
			key: 'busy',
			label: t('Activity'),
			options: [
				{ value: 'running', label: t('Running a query'), test: (p) => running(p) },
				{ value: 'idle', label: t('Idle'), test: (p) => !running(p) },
				{ value: 'slow', label: t('Longer than 10 s'), test: (p) => running(p) && p.time_s >= 10 }
			]
		}
	]);
	const bulk: BulkAction<DbProcess>[] = [
		{
			label: t('Stop query'),
			icon: CircleStop,
			mutating: true,
			run: async (sel) => {
				await runBulk(sel, { label: t('Stop query'), name: (p) => `#${p.id}`, confirm: true, run: (p) => api.databases.kill(engine, p.id, 'query') });
				load();
			}
		},
		{
			label: t('Close connection'),
			icon: Unplug,
			danger: true,
			mutating: true,
			run: async (sel) => {
				await runBulk(sel, { label: t('Close connection'), name: (p) => `#${p.id}`, confirm: true, run: (p) => api.databases.kill(engine, p.id, 'connection') });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t('Database sessions · Cockpit')}</title></svelte:head>

<PageHeader title={t('Sessions')} subtitle={t('Active connections and running queries')}>
	{#snippet actions()}
		<EngineSwitch bind:engine />
		<Toggle bind:checked={live} label={t('Auto refresh (5 s)')} />
		<button class="btn btn-ghost btn-icon" onclick={load} title={t('Refresh')}><RefreshCw size={15} /></button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="db-sessions"
		{rows}
		rowId={(p) => p.id}
		{columns}
		{filters}
		{bulk}
		search={(p) => [p.id, p.user, p.host, p.db, p.state, p.info]}
		placeholder={t('Search user, database, SQL')}
		emptyTitle={t('No sessions')}
		emptyIcon={Activity}
		defaultSort={{ key: 'time', dir: 'desc' }}
		rowClass={(p) => (running(p) && p.time_s >= 10 ? 'bg-amber-500/5' : '')}
	>
		{#snippet row(p)}
			<td data-label="ID" class="mono">{p.id}</td>
			<td data-label={t('User')} class="mono">{p.user ?? '—'}</td>
			<td data-label={t('Host')} class="mono text-xs muted">{p.host ?? '—'}</td>
			<td data-label={t('Database')} class="mono">{p.db ?? '—'}</td>
			<td data-label={pg ? t('Activity') : t('Command')} class="text-xs">{p.command ?? '—'}</td>
			<td data-label={t('Time')} class="whitespace-nowrap {running(p) && p.time_s >= 10 ? 'font-medium text-amber-600 dark:text-amber-400' : ''}">{secs(p.time_s)}</td>
			<td data-label={pg ? t('Wait event') : t('State')} class="text-xs muted">{p.state || '—'}</td>
			<td data-label="SQL" class="max-w-[28rem]"><span class="mono block truncate text-xs" title={p.info ?? ''}>{p.info ?? ''}</span></td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Stop query')} disabled={session.readOnly || !running(p)} onclick={() => kill(p, 'query')}><CircleStop size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Close connection')} disabled={session.readOnly} onclick={() => kill(p, 'connection')}><Unplug size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>
