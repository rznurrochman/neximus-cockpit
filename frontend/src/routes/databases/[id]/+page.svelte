<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { Database, DbTable, QueryResult } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog from '#lib/components/share/TransferDialog.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import DbGrants from '#lib/components/share/DbGrants.svelte';
	import { allowed, deniedHint, accessOf, roleLabel } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import { Play, Table2, LoaderCircle, RefreshCw, Users, ArrowRightLeft, Eye, ShieldAlert, KeyRound } from '@lucide/svelte';

	const id = $derived(Number(page.params.id));
	let db = $state<Database | null>(null);
	let tables = $state<DbTable[] | null>(null);
	let sql = $state('');
	let limit = $state(500);
	let running = $state(false);
	let result = $state<QueryResult | null>(null);
	let error = $state('');
	let active = $state(0);
	// phase 9: viewer = tables only, operator = read-only SQL, manager/owner = full SQL client
	const canQuery = $derived(allowed(db, 'operator'));
	const readOnlySql = $derived(!!db && !allowed(db, 'manager'));
	const canOwn = $derived(allowed(db, 'owner'));
	let accessOpen = $state(false);
	let grantsOpen = $state(false);
	let transferOpen = $state(false);

	async function loadTables() {
		try {
			tables = await api.databases.tables(id);
		} catch (e) {
			toasts.error(e);
			tables = [];
		}
	}
	onMount(async () => {
		try {
			db = (await api.databases.list()).find((d) => d.id === id) ?? null;
		} catch {
			/* ignore */
		}
		loadTables();
	});

	function q(name: string) {
		return db?.engine === 'postgres' ? `"${name}"` : `\`${name}\``;
	}
	function browse(tb: DbTable) {
		if (!canQuery) return;
		sql = `SELECT * FROM ${q(tb.name)} LIMIT 100;`;
		run();
	}
	async function run() {
		if (!sql.trim() || running || !canQuery) return;
		running = true;
		error = '';
		try {
			result = await api.databases.query(id, sql, limit);
			active = Math.max(0, result.results.length - 1);
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
			result = null;
		} finally {
			running = false;
		}
	}
	function key(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
			e.preventDefault();
			run();
		}
	}
	function cell(v: unknown): string {
		if (v === null || v === undefined) return 'NULL';
		if (typeof v === 'object') return JSON.stringify(v);
		return String(v);
	}
	const cur = $derived(result?.results[active]);
</script>

<svelte:head><title>{db?.name ?? t('Database')} {t("· Cockpit")}</title></svelte:head>

<PageHeader title={db?.name ?? t('Database')} subtitle={db ? t("{v} · SQL console", { v: db.engine === 'mariadb' ? 'MariaDB' : 'PostgreSQL' }) : ''} back="/databases">
	{#snippet actions()}
		{#if db}<LeaveShare item={db} type="database" id={db.id} name={db.name} back="/databases" />{/if}
		{#if db && allowed(db, 'manager')}<button class="btn" onclick={() => (grantsOpen = !grantsOpen)}><KeyRound size={15} /> {t("Grants")}</button>{/if}
		{#if db && canOwn}<button class="btn" onclick={() => (accessOpen = !accessOpen)}><Users size={15} /> {t("Access")}</button>{/if}
		{#if db && session.isAdmin && !session.readOnly}<button class="btn" onclick={() => (transferOpen = true)}><ArrowRightLeft size={15} /> {t("Transfer owner")}</button>{/if}
	{/snippet}
</PageHeader>

{#if db}
	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<span class="text-xs muted">{t("owner")} {db.owner}</span>
		<RoleBadge item={db} owner={db.owner} />
	</div>
	{#if accessOpen && canOwn}
		<div class="card mb-3 p-4">
			<div class="mb-3 text-[13px] font-medium">{t("Access")}</div>
			<AccessPanel type="database" id={db.id} name={db.name} owner={db.owner} ownerId={db.owner_id} canManage={canOwn} />
		</div>
	{/if}
	{#if grantsOpen && allowed(db, 'manager')}
		<div class="card mb-3 p-4">
			<div class="mb-3 text-[13px] font-medium">{t("Grants on {name}", { name: db.name })}</div>
			<DbGrants dbId={db.id} engine={db.engine} owner={db.owner} />
		</div>
	{/if}
	{#if !canQuery}
		<div class="mb-3 flex items-center gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-[13px] text-sky-800 dark:text-sky-200"><Eye size={14} /> {t("Shared with you as {role}: you can see the tables but not run SQL.", { role: roleLabel(accessOf(db)) })}</div>
	{:else if readOnlySql}
		<div class="mb-3 flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[13px] text-amber-800 dark:text-amber-200"><ShieldAlert size={14} /> {t("Read-only SQL: as {role} you can run one SELECT, SHOW, EXPLAIN, DESCRIBE or WITH statement at a time.", { role: roleLabel(accessOf(db)) })}</div>
	{/if}
{/if}

<div class="grid gap-3 lg:grid-cols-[220px_1fr]">
	<div class="card h-fit">
		<div class="card-head"><span class="card-title">{t("Tables")}</span><button class="btn btn-ghost btn-icon btn-sm" onclick={loadTables}><RefreshCw size={13} /></button></div>
		<ul class="max-h-[30dvh] overflow-y-auto p-1 lg:max-h-[70dvh]">
			{#each tables ?? [] as tb (tb.name)}
				<li>
					<button class="flex w-full items-center gap-2 rounded px-2 py-1 text-left text-[13px] hover:bg-zinc-100 dark:hover:bg-zinc-800" onclick={() => browse(tb)} title="{tb.rows ?? '?'} rows · {bytes(tb.size_bytes)}">
						<Table2 size={13} class="shrink-0 text-zinc-400" /><span class="mono truncate text-[12px]">{tb.name}</span>
						<span class="ml-auto text-[11px] muted">{tb.rows ?? ''}</span>
					</button>
				</li>
			{:else}
				<li class="p-2 text-[13px] muted">{tables === null ? 'Loading…' : t('No tables')}</li>
			{/each}
		</ul>
	</div>

	<div class="min-w-0 space-y-3">
		<div class="card p-3">
			<!-- svelte-ignore a11y_no_static_element_interactions -->
			<div onkeydown={key}>
				<CodeEditor bind:value={sql} height="180px" readonly={!canQuery} placeholder={t("SELECT * FROM ... ;  (Ctrl+Enter to run)")} />
			</div>
			<div class="mt-2 flex flex-wrap items-center gap-2">
				<button class="btn btn-primary" onclick={run} disabled={running || !canQuery} title={deniedHint(db, 'operator')}>
					{#if running}<LoaderCircle size={14} class="animate-spin" />{:else}<Play size={14} />{/if} {t("Run")}
				</button>
				<label class="flex items-center gap-1.5 text-xs muted">{t("Row limit")} <input type="number" class="input h-7 w-20" min="1" max="10000" bind:value={limit} /></label>
				{#if result}<span class="ml-auto text-xs muted">{result.elapsed_ms} {t("ms")}</span>{/if}
			</div>
		</div>

		{#if error}<div class="card border-red-500/40 p-3 text-[13px] text-red-600 dark:text-red-400 mono whitespace-pre-wrap">{error}</div>{/if}

		{#if result}
			<div class="card min-w-0">
				{#if result.results.length > 1}
					<div class="tabs px-2">
						{#each result.results as _, i (i)}<button class="tab {active === i ? 'tab-active' : ''}" onclick={() => (active = i)}>{t("Result")} {i + 1}</button>{/each}
					</div>
				{/if}
				{#if cur}
					{#if cur.columns.length}
						<div class="max-h-[60dvh] overflow-auto">
							<table class="w-full border-collapse text-[12px]">
								<thead class="sticky top-0 bg-zinc-100 dark:bg-zinc-800">
									<tr>{#each cur.columns as c, i (i)}<th class="border-b border-zinc-200 px-2 py-1.5 text-left font-medium whitespace-nowrap dark:border-zinc-700">{c}</th>{/each}</tr>
								</thead>
								<tbody class="mono">
									{#each cur.rows as row, ri (ri)}
										<tr class="hover:bg-zinc-50 dark:hover:bg-zinc-800/40">
											{#each row as v, ci (ci)}<td class="max-w-xs truncate border-b border-zinc-100 px-2 py-1 dark:border-zinc-800 {v === null ? 'text-zinc-400 italic' : ''}" title={cell(v)}>{cell(v)}</td>{/each}
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
						<div class="border-t border-zinc-200 px-3 py-1.5 text-xs muted dark:border-zinc-800">{cur.rows.length} {t("rows")}{cur.truncated ? t(' (limited)') : ''}</div>
					{:else}
						<div class="p-3 text-[13px]">{t("OK")}{cur.affected !== null ? t(" · {affected} rows affected", { affected: cur.affected }) : ''}</div>
					{/if}
				{/if}
			</div>
		{/if}
	</div>
</div>

{#if db}
	<TransferDialog bind:open={transferOpen} items={[{ type: 'database', id: db.id, name: db.name, owner: db.owner, owner_id: db.owner_id }]} ondone={() => api.databases.list().then((l) => (db = l.find((d) => d.id === id) ?? db)).catch(() => {})} />
{/if}
