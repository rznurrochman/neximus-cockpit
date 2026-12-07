<script lang="ts">
	// Full server backup (admin): overview + backup sets, settings, off-site destinations and disaster recovery.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, ApiError } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob, jobs } from '#lib/ui.svelte.ts';
	import type { FullBackupConfig, BackupSet, BackupSetStatus } from '#lib/types.ts';
	import { bytes, date, ago, duration } from '#lib/format.ts';
	import { nextRuns, describeCron } from '#lib/cron.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import BarChart from '#lib/components/BarChart.svelte';
	import FullBackupSettings from '#lib/components/backup/FullBackupSettings.svelte';
	import Destinations from '#lib/components/backup/Destinations.svelte';
	import RecoveryCard from '#lib/components/backup/RecoveryCard.svelte';
	import { orRunning } from '#lib/components/backup/busy.ts';
	import { Play, ShieldCheck, RefreshCw, Trash2, Archive, HardDrive, CalendarClock, CircleCheck, CircleAlert, CircleX, CloudUpload, TriangleAlert, Lock } from '@lucide/svelte';

	type Tab = 'overview' | 'settings' | 'destinations' | 'recovery';
	const tab = $derived<Tab>((['overview', 'settings', 'destinations', 'recovery'] as Tab[]).find((x) => x === page.url.searchParams.get('tab')) ?? 'overview');
	const setTab = (x: Tab) => goto(x === 'overview' ? '/backups/full' : `/backups/full?tab=${x}`, { replaceState: true });

	let config = $state<FullBackupConfig | null>(null);
	let sets = $state<BackupSet[] | null>(null);
	let unsupported = $state(false);
	let running = $state(false);

	let checking = $state(false);
	async function load(remote = false) {
		try {
			const [c, s] = await Promise.all([api.backupFull.config(), api.backupFull.sets(remote)]);
			config = c;
			sets = s;
			unsupported = false;
		} catch (e) {
			if (e instanceof ApiError && e.status === 404) unsupported = true;
			else toasts.error(e);
			sets ??= [];
		}
	}
	onMount(() => load());
	async function checkRemote() {
		checking = true;
		await load(true);
		checking = false;
	}
	function showProgress() {
		if (config?.job_id) jobs.watch(config.job_id, t('Full backup')).then(() => load());
	}

	const sorted = $derived([...(sets ?? [])].sort((a, b) => b.started_at - a.started_at));
	const last = $derived(sorted[0] ?? null);
	const lastOk = $derived(sorted.find((s) => s.status === 'ok' || s.status === 'partial') ?? null);
	const nextRun = $derived(config && config.enabled ? (config.next_runs?.[0] ?? nextRuns(config.schedule, config.timezone, 1)[0] ?? null) : null);
	const trend = $derived([...sorted].slice(0, 14).reverse());
	const est = $derived(config?.estimate?.bytes_last ?? lastOk?.total_size ?? null);
	const free = $derived(config?.estimate?.free_bytes ?? null);
	const diskLow = $derived(est !== null && free !== null && free < est * 2);
	const destName = (id: number | string) => config?.destinations?.find((d) => String(d.id) === String(id))?.label ?? `#${id}`;

	async function runNow() {
		if (!(await dialogs.confirm({ title: t('Run a full backup now?'), body: t('All websites, databases, Docker stacks and volumes, mail and the server configuration are archived with low priority, then uploaded to the enabled destinations.'), confirm: t('Run now') }))) return;
		running = true;
		await runJob(orRunning(() => api.backupFull.run()), t('Full backup'));
		running = false;
		load();
	}
	async function verify(set?: BackupSet) {
		await runJob(orRunning(() => api.backupFull.verify(set?.id)), set ? t('Verify {id}', { id: set.id }) : t('Verify backups'));
		load();
	}
	async function removeSet(s: BackupSet) {
		const r = await dialogs.confirmCheck({ title: t('Delete backup set {id}?', { id: s.id }), body: t('The local copy is deleted.'), check: t('Also delete the off-site copies'), confirm: t('Delete'), danger: true });
		if (!r.ok) return;
		try {
			await api.backupFull.removeSet(s.id, r.checked);
			toasts.ok(t('Backup set deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const STATUS: Record<BackupSetStatus, [string, string]> = {
		ok: ['pill-green', 'ok'],
		partial: ['pill-amber', 'partial'],
		error: ['pill-red', 'error'],
		running: ['pill-blue', 'running']
	};
	const statusPill = (s: BackupSetStatus) => STATUS[s] ?? ['pill-zinc', s];
	const columns: Col<BackupSet>[] = [
		{ key: 'date', label: t('Date'), sort: (s) => s.started_at },
		{ key: 'status', label: t('Status'), sort: (s) => s.status },
		{ key: 'size', label: t('Size'), sort: (s) => s.total_size },
		{ key: 'items', label: t('Items'), sort: (s) => s.items_ok - s.items_failed * 1000 },
		{ key: 'uploads', label: t('Off-site'), sort: (s) => (s.uploaded ?? []).filter((u) => u.ok).length },
		{ key: 'verified', label: t('Verified'), sort: (s) => s.verified_at },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<BackupSet>[] = [
		{
			key: 'status',
			label: t('Status'),
			options: (['ok', 'partial', 'error'] as BackupSetStatus[]).map((x) => ({ value: x, label: t(x), test: (s: BackupSet) => s.status === x }))
		},
		{
			key: 'upload',
			label: t('Off-site'),
			options: [
				{ value: 'up', label: t('uploaded'), test: (s) => (s.uploaded ?? []).some((u) => u.ok) },
				{ value: 'fail', label: t('upload failed'), test: (s) => (s.uploaded ?? []).some((u) => !u.ok) },
				{ value: 'none', label: t('local only'), test: (s) => !(s.uploaded ?? []).length },
				{ value: 'remote', label: t('off-site only'), test: (s) => !!s.remote_only }
			]
		}
	];
	const bulk: BulkAction<BackupSet>[] = [
		{
			label: t('Verify'),
			icon: ShieldCheck,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Verify'), name: (s) => s.id, run: (s) => runJob(orRunning(() => api.backupFull.verify(s.id)), t('Verify {id}', { id: s.id })) });
				load();
			}
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (s) => s.id, confirm: true, check: t('Also delete the off-site copies'), run: (s, remote) => api.backupFull.removeSet(s.id, !!remote) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t('Full backup · Cockpit')}</title></svelte:head>

<PageHeader title={t('Full backup')} subtitle={t('Whole server: websites, databases, Docker, mail and configuration')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" title={t('Refresh')} onclick={() => load()}><RefreshCw size={15} /></button>
		{#if !unsupported}
			{#if config?.running}<button class="btn" onclick={showProgress}><RefreshCw size={15} class="animate-spin" /> {t('Running…')}</button>{/if}
			<button class="btn" disabled={session.readOnly || !sets?.length} onclick={() => verify()}><ShieldCheck size={15} /> {t('Verify')}</button>
			<button class="btn btn-primary" disabled={session.readOnly || running || !!config?.running} onclick={runNow}><Play size={15} /> {t('Run now')}</button>
		{/if}
	{/snippet}
</PageHeader>

{#if unsupported}
	<div class="card"><Empty icon={Archive} title={t('Full backup is not available on this server yet')} text={t('Update Cockpit on the server to use full backups.')} /></div>
{:else if !config || !sets}
	<Loading />
{:else}
	<div class="card">
		<div class="tabs px-2">
			{#each [['overview', t('Overview')], ['settings', t('Settings')], ['destinations', t('Destinations')], ['recovery', t('Disaster recovery')]] as [k, l] (k)}
				<button class="tab {tab === k ? 'tab-active' : ''}" onclick={() => setTab(k as Tab)}>{l}{#if k === 'destinations' && config.destinations?.length} ({config.destinations.length}){/if}</button>
			{/each}
		</div>

		{#snippet checkTool()}
			<button class="btn btn-sm" disabled={checking || !config?.destinations?.length} title={t('List the sets kept on the destinations too')} onclick={checkRemote}><CloudUpload size={13} /> {checking ? t('Checking…') : t('Check destinations')}</button>
		{/snippet}
		{#if tab === 'overview'}
			<div class="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-4">
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-1 flex items-center gap-1.5 text-xs muted"><Archive size={13} /> {t('Last backup')}</div>
					{#if last}
						<div class="flex items-center gap-2">
							{#if last.status === 'ok'}<CircleCheck size={18} class="text-emerald-500" />{:else if last.status === 'partial'}<CircleAlert size={18} class="text-amber-500" />{:else if last.status === 'error'}<CircleX size={18} class="text-red-500" />{:else}<RefreshCw size={18} class="animate-spin text-blue-500" />{/if}
							<span class="text-lg font-semibold">{ago(last.started_at)}</span>
						</div>
						<div class="mt-1 text-xs muted">{bytes(last.total_size)} · {t('{ok} ok, {failed} failed', { ok: last.items_ok, failed: last.items_failed })}{#if last.finished_at} · {duration(last.finished_at - last.started_at)}{/if}</div>
					{:else}
						<div class="text-lg font-semibold">—</div>
						<div class="mt-1 text-xs muted">{t('No backup yet')}</div>
					{/if}
				</div>
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-1 flex items-center gap-1.5 text-xs muted"><CalendarClock size={13} /> {t('Next run')}</div>
					{#if config.enabled && nextRun}
						<div class="text-lg font-semibold">{date(nextRun)}</div>
						<div class="mt-1 text-xs muted">{describeCron(config.schedule) ?? config.schedule} · {config.timezone}</div>
					{:else}
						<div class="text-lg font-semibold">{t('Off')}</div>
						<button class="mt-1 text-xs link" onclick={() => setTab('settings')}>{t('Turn on the schedule')}</button>
					{/if}
				</div>
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-1 flex items-center gap-1.5 text-xs muted"><HardDrive size={13} /> {t('Free disk')}</div>
					<div class="text-lg font-semibold {diskLow ? 'text-red-600 dark:text-red-400' : ''}">{free !== null ? bytes(free) : '—'}</div>
					<div class="mt-1 text-xs {diskLow ? 'text-red-600 dark:text-red-400' : 'muted'}">
						{#if diskLow}<TriangleAlert size={11} class="inline" /> {t('Less than twice the last backup ({size})', { size: bytes(est) })}{:else if est !== null}{t('last set {size}', { size: bytes(est) })}{:else}{t('no estimate yet')}{/if}
					</div>
				</div>
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-1 flex items-center gap-1.5 text-xs muted"><CloudUpload size={13} /> {t('Off-site')}</div>
					{#if config.destinations?.filter((d) => d.enabled).length}
						<div class="text-lg font-semibold">{config.destinations.filter((d) => d.enabled).map((d) => d.label).join(', ')}</div>
						<div class="mt-1 flex items-center gap-1 text-xs muted">{#if config.encryption}<Lock size={11} /> {t('encrypted (age)')}{:else}{t('not encrypted')}{/if}</div>
					{:else}
						<div class="text-lg font-semibold text-amber-600 dark:text-amber-400">{t('Local only')}</div>
						<button class="mt-1 text-xs link" onclick={() => setTab('destinations')}>{t('Add a destination')}</button>
					{/if}
				</div>
			</div>
			{#if trend.length > 1}
				<div class="px-4 pb-2">
					<div class="mb-1 text-xs muted">{t('Size of the last sets')}</div>
					<BarChart height={110} labels={trend.map((s) => new Date(s.started_at * 1000).toLocaleDateString(undefined, { day: '2-digit', month: 'short' }))} stacks={[{ label: t('Size'), color: 'var(--color-accent-500, #f97316)', values: trend.map((s) => s.total_size) }]} format={(v) => bytes(v)} />
				</div>
			{/if}
			<DataTable
				key="backup-sets"
				rows={sorted}
				rowId={(s) => s.id}
				{columns}
				{filters}
				{bulk}
				search={(s) => [s.id, s.status]}
				placeholder={t('Search set')}
				toolbar={checkTool}
				emptyTitle={t('No backup sets yet')}
				emptyText={t('Run the first full backup now, or turn on the schedule in Settings.')}
				emptyIcon={Archive}
				bare
			>
				{#snippet row(s)}
					<td data-label={t('Date')}>
						<a class="link font-medium" href="/backups/full/{encodeURIComponent(s.id)}">{date(s.started_at)}</a>
						<div class="mono text-[11px] muted">{s.id}{#if s.trigger && s.trigger !== 'schedule'} · {t(s.trigger)}{/if}</div>
						{#if s.remote_only}<span class="pill pill-violet mt-0.5" title={t('Only on a destination: it is downloaded before browsing or restoring.')}>{t('off-site only')}</span>{/if}
					</td>
					<td data-label={t('Status')}><span class="pill pill-dot {statusPill(s.status)[0]}">{t(statusPill(s.status)[1])}</span></td>
					<td data-label={t('Size')}>{bytes(s.total_size)}</td>
					<td data-label={t('Items')}>{s.items_ok}{#if s.items_failed}<span class="text-red-600 dark:text-red-400"> / {t('{n} failed', { n: s.items_failed })}</span>{/if}</td>
					<td data-label={t('Off-site')}>
						<span class="flex flex-wrap gap-1">
							{#each s.uploaded ?? [] as u (u.destination_id)}
								<span class="pill {u.ok ? 'pill-green' : 'pill-red'}" title={u.error ?? (u.at ? date(u.at) : '')}>{destName(u.destination_id)}</span>
							{:else}<span class="muted text-xs">{t('local only')}</span>{/each}
						</span>
					</td>
					<td data-label={t('Verified')}>
						{#if s.verified_at}<span class={s.verify_ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'} title={date(s.verified_at)}>{s.verify_ok ? '✓' : '✗'} {ago(s.verified_at)}</span>{:else}<span class="muted">—</span>{/if}
					</td>
					<td class="cell-actions text-right whitespace-nowrap">
						<a class="btn btn-ghost btn-sm" href="/backups/full/{encodeURIComponent(s.id)}">{t('Details')}</a>
						<button class="btn btn-ghost btn-icon btn-sm" title={t('Verify')} disabled={session.readOnly || s.status === 'running'} onclick={() => verify(s)}><ShieldCheck size={14} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} disabled={session.readOnly || s.status === 'running'} onclick={() => removeSet(s)}><Trash2 size={14} /></button>
					</td>
				{/snippet}
			</DataTable>
		{:else if tab === 'settings'}
			<FullBackupSettings {config} onsaved={(c) => (config = c)} />
		{:else if tab === 'destinations'}
			<Destinations {config} onsaved={(c) => (config = c)} />
		{:else}
			<RecoveryCard {config} />
		{/if}
	</div>
{/if}
