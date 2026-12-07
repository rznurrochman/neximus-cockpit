<script lang="ts">
	// Database health (admin): uptime, connections, QPS, buffer pool, temp tables, advice with links into Tuning,
	// and the slow query log. Refreshed every 10 s.
	import DataTable, { type Col } from '#lib/components/DataTable.svelte';
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { onDestroy } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { DbEngine, DbSlowEntry, DbSlowLog, DbStatus } from '#lib/types.ts';
	import { bytes, duration, pct } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { errorText } from '#lib/ui.svelte.ts';
	import { DatabaseZap } from '@lucide/svelte';
	import Meter from '#lib/components/Meter.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import EngineSwitch from '#lib/components/db/EngineSwitch.svelte';
	import { RefreshCw, Lightbulb, TriangleAlert, ArrowRight, Turtle, ChevronDown, ChevronRight, Play } from '@lucide/svelte';

	let engine = $state<DbEngine>('mariadb');
	let loadError = $state('');
	let st = $state<DbStatus | null>(null);
	let slow = $state<DbSlowLog | null>(null);
	let open = $state<Record<string, boolean>>({});
	let timer: ReturnType<typeof setInterval> | null = null;

	async function load(e: DbEngine, quiet = false) {
		try {
			const [a, b] = await Promise.all([api.databases.status(e), api.databases.slowLog(e, 100).catch(() => null)]);
			if (e !== engine) return;
			st = a;
			slow = b;
			loadError = '';
		} catch (err) {
			if (!st) loadError = errorText(err);
			else if (!quiet) toasts.error(err);
		}
	}
	$effect(() => {
		const e = engine;
		st = null;
		slow = null;
		loadError = '';
		load(e);
		if (timer) clearInterval(timer);
		timer = setInterval(() => !document.hidden && load(e, true), 10000);
	});
	onDestroy(() => timer && clearInterval(timer));

	const connPct = $derived(st && st.connections.max ? (st.connections.current / st.connections.max) * 100 : 0);
	const hit = $derived(st?.buffer_pool?.hit_rate ?? st?.cache_hit_rate ?? null);

	async function enableSlowLog() {
		const values: Record<string, string> = engine === 'mariadb' ? { slow_query_log: 'ON', long_query_time: '2' } : { log_min_duration_statement: '2000' };
		try {
			await api.databases.saveTuning(engine, values, 'none');
			toasts.ok(t('Slow query log enabled (queries over 2 s)'));
			load(engine);
		} catch (e) {
			toasts.error(e);
		}
	}

	const when = (x: DbSlowEntry) => (x.time ? new Date(x.time * 1000).toLocaleString(i18n.locale) : (x.time_text ?? '—'));
	const rowKey = (x: DbSlowEntry) => `${x.time ?? x.time_text}-${x.query_time}-${x.rows_examined}-${x.sql.length}-${x.sql.slice(0, 40)}`;
	const columns: Col<DbSlowEntry>[] = [
		{ key: 'time', label: t('Time'), sort: (x) => x.time ?? x.time_text ?? null },
		{ key: 'qt', label: t('Duration'), sort: (x) => x.query_time },
		{ key: 'rows', label: t('Rows examined'), sort: (x) => x.rows_examined },
		{ key: 'db', label: t('Database'), sort: (x) => x.db },
		{ key: 'user', label: t('User'), sort: (x) => x.user },
		{ key: 'sql', label: 'SQL' }
	];
</script>

<svelte:head><title>{t('Database status · Cockpit')}</title></svelte:head>

<PageHeader title={t('Status')} subtitle={t('Health, advice and slow queries')}>
	{#snippet actions()}
		<EngineSwitch bind:engine />
		<button class="btn btn-ghost btn-icon" onclick={() => load(engine)} title={t('Refresh')}><RefreshCw size={15} /></button>
	{/snippet}
</PageHeader>

{#if !st && loadError}
	<div class="card"><Empty icon={DatabaseZap} title={t('Database server not reachable')} text={loadError} /></div>
{:else if !st}
	<div class="card"><Loading /></div>
{:else}
	<div class="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
		<div class="card p-4">
			<div class="text-xs muted">{t('Uptime')}</div>
			<div class="mt-1 text-xl font-semibold">{duration(st.uptime_s)}</div>
			<div class="text-xs muted">{st.version ?? ''}</div>
		</div>
		<div class="card space-y-1.5 p-4">
			<div class="text-xs muted">{t('Connections')}</div>
			<div class="text-xl font-semibold">{st.connections.current} <span class="text-sm font-normal muted">/ {st.connections.max ?? '—'}</span></div>
			<Meter pct={connPct} />
			<div class="text-[11px] muted">{#if st.connections.max_used != null}{t('peak {n}', { n: st.connections.max_used })} · {/if}{t('{n} running', { n: st.threads_running })}</div>
		</div>
		<div class="card p-4">
			<div class="text-xs muted">{t('Queries / second')}</div>
			<div class="mt-1 text-xl font-semibold">{st.qps.toFixed(st.qps < 10 ? 2 : 0)}</div>
			{#if st.bytes_received != null}<div class="text-[11px] muted">↓ {bytes(st.bytes_received)} · ↑ {bytes(st.bytes_sent)}</div>{/if}
		</div>
		<div class="card p-4">
			<div class="text-xs muted">{t('Slow queries')}</div>
			<div class="mt-1 text-xl font-semibold {st.slow_queries ? 'text-amber-600 dark:text-amber-400' : ''}">{st.slow_queries ?? '—'}</div>
			<div class="text-[11px] muted">{st.slow_queries != null ? t('since start') : t('see the slow query log below')}{#if st.deadlocks != null} · {t('{n} deadlocks', { n: st.deadlocks })}{/if}</div>
		</div>
		<div class="card space-y-1.5 p-4">
			<div class="text-xs muted">{engine === 'mariadb' ? t('Buffer pool hit rate') : t('Cache hit rate')}</div>
			<div class="text-xl font-semibold {hit !== null && hit < 95 ? 'text-amber-600 dark:text-amber-400' : ''}">{pct(hit)}</div>
			{#if st.buffer_pool?.size_bytes != null}<div class="text-[11px] muted">{bytes(st.buffer_pool.size_bytes)}</div>{/if}
		</div>
		{#if st.buffer_pool?.used_pct != null}
			<div class="card space-y-1.5 p-4">
				<div class="text-xs muted">{t('Buffer pool used')}</div>
				<div class="text-xl font-semibold">{pct(st.buffer_pool.used_pct)}</div>
				<Meter pct={st.buffer_pool.used_pct} />
			</div>
		{/if}
		{#if st.tmp_disk_pct != null}
			<div class="card space-y-1.5 p-4">
				<div class="text-xs muted">{t('Temp tables on disk')}</div>
				<div class="text-xl font-semibold {st.tmp_disk_pct > 25 ? 'text-amber-600 dark:text-amber-400' : ''}">{pct(st.tmp_disk_pct)}</div>
				<Meter pct={st.tmp_disk_pct} />
			</div>
		{/if}
		{#if st.open_tables_pct != null}
			<div class="card space-y-1.5 p-4">
				<div class="text-xs muted">{t('Open tables cache used')}</div>
				<div class="text-xl font-semibold">{pct(st.open_tables_pct)}</div>
				<Meter pct={st.open_tables_pct} />
			</div>
		{/if}
	</div>

	<div class="card mb-4">
		<div class="border-b border-zinc-200 px-4 py-3 text-[13px] font-medium dark:border-zinc-800">{t('Advice')}</div>
		{#if st.advice.length}
			<ul class="divide-y divide-zinc-200 dark:divide-zinc-800">
				{#each st.advice as a, i (i)}
					<li class="flex flex-wrap items-start justify-between gap-3 px-4 py-3 text-[13px]">
						<div class="flex min-w-0 gap-2">
							{#if a.level === 'warn'}<TriangleAlert size={15} class="mt-0.5 shrink-0 text-amber-500" />{:else}<Lightbulb size={15} class="mt-0.5 shrink-0 text-blue-500" />{/if}
							<div class="min-w-0">
								<div>{a.message}</div>
								{#if a.suggestion}<div class="text-xs muted">{a.suggestion}</div>{/if}
							</div>
						</div>
						{#if a.key}
							<a class="btn btn-sm" href="/databases/tuning?engine={engine}&key={encodeURIComponent(a.key)}"><span class="mono">{a.key}</span> <ArrowRight size={13} /></a>
						{/if}
					</li>
				{/each}
			</ul>
		{:else}
			<p class="px-4 py-3 text-[13px] muted">{t('No advice: the server looks healthy.')}</p>
		{/if}
	</div>

	<div class="card">
		<div class="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 px-4 py-3 text-[13px] dark:border-zinc-800">
			<div class="flex items-center gap-2 font-medium"><Turtle size={15} /> {t('Slow query log')}</div>
			{#if slow?.path}<span class="mono text-xs muted">{slow.path}</span>{/if}
		</div>
		{#if slow?.note}<p class="border-b border-zinc-200 px-4 py-2 text-xs text-amber-600 dark:border-zinc-800 dark:text-amber-400">{slow.note}</p>{/if}
		{#if slow && !slow.enabled}
			<div class="flex flex-wrap items-center justify-between gap-3 px-4 py-4 text-[13px]">
				<span class="muted">{t('The slow query log is off. Turn it on to see queries that take longer than 2 seconds.')}</span>
				<button class="btn btn-primary btn-sm" disabled={session.readOnly} onclick={enableSlowLog}><Play size={13} /> {t('Enable slow log')}</button>
			</div>
		{:else}
			<DataTable
				key="db-slow-log"
				rows={slow?.entries ?? []}
				rowId={(x) => rowKey(x)}
				{columns}
				search={(x) => [x.sql, x.db, x.user, x.host]}
				placeholder={t('Search SQL, database, user')}
				emptyTitle={t('No slow queries')}
				emptyIcon={Turtle}
				defaultSort={{ key: 'qt', dir: 'desc' }}
				bare
			>
				{#snippet row(x)}
					{@const k = rowKey(x)}
					<td data-label={t('Time')} class="text-xs whitespace-nowrap muted">{when(x)}</td>
					<td data-label={t('Duration')} class="mono font-medium">{x.query_time.toFixed(2)} s</td>
					<td data-label={t('Rows examined')} class="mono">{x.rows_examined ?? '—'}</td>
					<td data-label={t('Database')} class="mono">{x.db ?? '—'}</td>
					<td data-label={t('User')} class="mono text-xs">{x.user ?? '—'}</td>
					<td data-label="SQL" class="max-w-[32rem]">
						<div class="flex items-start gap-1">
							<button class="btn btn-ghost btn-icon btn-sm shrink-0" title={open[k] ? t('Collapse') : t('Expand')} onclick={() => (open = { ...open, [k]: !open[k] })}>
								{#if open[k]}<ChevronDown size={13} />{:else}<ChevronRight size={13} />{/if}
							</button>
							{#if open[k]}
								<pre class="mono min-w-0 flex-1 text-xs whitespace-pre-wrap break-all">{x.sql}</pre>
							{:else}
								<span class="mono min-w-0 flex-1 truncate text-xs" title={x.sql}>{x.sql}</span>
							{/if}
							<CopyButton text={x.sql} />
						</div>
					</td>
				{/snippet}
			</DataTable>
		{/if}
	</div>
{/if}
