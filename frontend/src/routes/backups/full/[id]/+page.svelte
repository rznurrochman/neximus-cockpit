<script lang="ts">
	// One full backup set: its items (archives) with download, browse/extract and restore.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { BackupSetDetail, BackupItem, FullBackupConfig } from '#lib/types.ts';
	import { bytes, date, duration } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import RestoreDialog from '#lib/components/backup/RestoreDialog.svelte';
	import BrowseDialog from '#lib/components/backup/BrowseDialog.svelte';
	import { orRunning } from '#lib/components/backup/busy.ts';
	import { Globe, Database, Layers, HardDrive, Container, Mail, Settings, Users, Download, FolderTree, RotateCcw, ShieldCheck, Trash2, TriangleAlert, Lock, FileArchive } from '@lucide/svelte';

	const id = $derived(page.params.id ?? '');
	let d = $state<BackupSetDetail | null>(null);
	// the manifest (items, host); null while the set is only on a destination
	const m = $derived(d?.manifest ?? null);
	const items = $derived(m?.items ?? []);
	let config = $state<FullBackupConfig | null>(null);
	let restoreOpen = $state(false);
	let browseOpen = $state(false);
	let current = $state<BackupItem | null>(null);

	async function load() {
		try {
			d = await api.backupFull.set(id);
		} catch (e) {
			toasts.error(e);
			goto('/backups/full');
		}
	}
	onMount(() => {
		load();
		api.backupFull.config().then((c) => (config = c)).catch(() => {});
	});

	const KINDS: Record<string, [typeof Globe, string]> = {
		site: [Globe, t('Website')],
		database: [Database, t('Database')],
		'db-globals': [Users, t('Database users')],
		stack: [Layers, t('Docker stack')],
		volume: [HardDrive, t('Docker volume')],
		'container-db': [Container, t('Container database')],
		mail: [Mail, t('Mail')],
		'mail-vmail': [Mail, t('Mailboxes')],
		'mail-db': [Mail, t('Mail accounts')],
		'mail-config': [Mail, t('Mail configuration')],
		config: [Settings, t('Configuration')]
	};
	const kindOf = (k: string): [typeof Globe, string] => KINDS[k] ?? [FileArchive, k];
	const destName = (d: number | string) => config?.destinations?.find((x) => String(x.id) === String(d))?.label ?? `#${d}`;
	const browsable = (i: BackupItem) => i.ok && !d?.remote_only && /\.tar(\.zst|\.gz)?(\.age)?$/.test(i.file);

	function restore(i: BackupItem) {
		current = i;
		restoreOpen = true;
	}
	function browse(i: BackupItem) {
		current = i;
		browseOpen = true;
	}
	function dl(i: BackupItem) {
		api.backupFull.download(id, i.file).catch((e) => toasts.error(e));
	}
	async function fetchSet() {
		await runJob(orRunning(() => api.backupFull.fetch(id)), t('Fetch {id} from the destination', { id }));
		load();
	}
	async function verify() {
		await runJob(orRunning(() => api.backupFull.verify(id)), t('Verify {id}', { id }));
		load();
	}
	async function remove() {
		const r = await dialogs.confirmCheck({ title: t('Delete backup set {id}?', { id }), body: t('The local copy is deleted.'), check: t('Also delete the off-site copies'), confirm: t('Delete'), danger: true });
		if (!r.ok) return;
		try {
			await api.backupFull.removeSet(id, r.checked);
			toasts.ok(t('Backup set deleted'));
			goto('/backups/full');
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<BackupItem>[] = [
		{ key: 'kind', label: t('Kind'), sort: (i) => i.kind },
		{ key: 'name', label: t('Name'), sort: (i) => i.name },
		{ key: 'file', label: t('File'), sort: (i) => i.file },
		{ key: 'size', label: t('Size'), sort: (i) => i.size },
		{ key: 'state', label: t('Status'), sort: (i) => (i.ok ? (i.consistent ? 0 : 1) : 2) },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<BackupItem>[] = $derived([
		{
			key: 'kind',
			label: t('Kind'),
			options: Array.from(new Set(items.map((i) => i.kind))).map((k) => ({ value: k, label: kindOf(k)[1], test: (i: BackupItem) => i.kind === k }))
		},
		{
			key: 'state',
			label: t('Status'),
			options: [
				{ value: 'ok', label: t('ok'), test: (i) => i.ok },
				{ value: 'failed', label: t('failed'), test: (i) => !i.ok },
				{ value: 'live', label: t('taken live'), test: (i) => i.ok && !i.consistent }
			]
		}
	]);
	const bulk: BulkAction<BackupItem>[] = [
		{
			label: t('Download'),
			icon: Download,
			run: async (rows) => {
				await runBulk(
					rows.filter((i) => i.ok),
					{ label: t('Download'), name: (i) => i.file, run: (i) => api.backupFull.download(id, i.file) }
				);
			}
		}
	];
</script>

<svelte:head><title>{t('Backup set {id}', { id })} {t('· Cockpit')}</title></svelte:head>

{#if !d}
	<Loading />
{:else}
	<PageHeader title={t('Backup set {id}', { id: d.id })} subtitle={date(d.started_at)} back="/backups/full">
		{#snippet actions()}
			<button class="btn" disabled={session.readOnly} onclick={verify}><ShieldCheck size={15} /> {t('Verify')}</button>
			<button class="btn text-red-600 dark:text-red-400" disabled={session.readOnly} onclick={remove}><Trash2 size={15} /> {t('Delete')}</button>
		{/snippet}
	</PageHeader>

	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<span class="pill pill-dot {d.status === 'ok' ? 'pill-green' : d.status === 'partial' ? 'pill-amber' : d.status === 'error' ? 'pill-red' : 'pill-blue'}">{t(d.status)}</span>
		<span>{bytes(d.total_size)}</span>
		{#if d.finished_at}<span class="muted">· {duration(d.finished_at - d.started_at)}</span>{/if}
		{#if m?.hostname}<span class="muted">· {m.hostname}{m.public_ipv4 ? ` (${m.public_ipv4})` : ''}</span>{/if}
		{#if m?.cockpit_version}<span class="muted">· Cockpit {m.cockpit_version}</span>{/if}
		{#if m?.encrypted}<span class="pill pill-violet"><Lock size={10} /> {t('off-site copies encrypted')}</span>{/if}
		{#each d.uploaded ?? [] as u (u.destination_id)}
			<span class="pill {u.ok ? 'pill-green' : 'pill-red'}" title={u.error ?? (u.at ? date(u.at) : '')}>{destName(u.destination_id)} {u.ok ? '✓' : '✗'}</span>
		{/each}
		{#if d.verified_at}<span class="pill {d.verify_ok ? 'pill-green' : 'pill-red'}">{d.verify_ok ? t('verified') : t('verification failed')} · {date(d.verified_at)}</span>{/if}
	</div>

	{#if d.remote_only}
		<div class="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-violet-500/40 bg-violet-500/10 p-3 text-[13px]">
			<span>{t('This set is only on a destination. Restoring or extracting downloads it first; to browse its files, fetch it now.')}</span>
			<button class="btn btn-sm ml-auto" disabled={session.readOnly} onclick={fetchSet}><Download size={13} /> {t('Fetch to this server')}</button>
		</div>
	{/if}

	<div class="card">
		<DataTable
			key="backup-set-items"
			rows={items}
			rowId={(i) => i.file}
			{columns}
			{filters}
			{bulk}
			search={(i) => [i.name, i.file, i.kind]}
			placeholder={t('Search item')}
			emptyTitle={t('This set has no items')}
		>
			{#snippet row(i)}
				{@const [Icon, label] = kindOf(i.kind)}
				<td data-label={t('Kind')}><span class="inline-flex items-center gap-1.5 text-[13px]"><Icon size={14} class="text-zinc-400" />{label}</span></td>
				<td data-label={t('Name')} class="font-medium">{i.name}</td>
				<td data-label={t('File')} class="mono max-w-[260px] truncate text-[12px]" title={i.file}>{i.file}</td>
				<td data-label={t('Size')}>{bytes(i.size)}</td>
				<td data-label={t('Status')}>
					{#if !i.ok}<span class="pill pill-red" title={i.error ?? ''}>{t('failed')}</span><div class="mt-0.5 max-w-[280px] text-[11px] text-red-600 dark:text-red-400">{i.error}</div>
					{:else if !i.consistent}<span class="pill pill-amber" title={t('Archived while running: may be inconsistent; use the database dump of this set for databases.')}><TriangleAlert size={10} /> {t('taken live')}</span>
					{:else}<span class="pill pill-green">{t('ok')}</span>{/if}
				</td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if i.ok}
						<button class="btn btn-ghost btn-icon btn-sm" title={t('Download')} onclick={() => dl(i)}><Download size={14} /></button>
						{#if browsable(i)}<button class="btn btn-ghost btn-icon btn-sm" title={t('Browse files')} onclick={() => browse(i)}><FolderTree size={14} /></button>{/if}
						<button class="btn btn-ghost btn-icon btn-sm" title={t('Restore')} disabled={session.readOnly} onclick={() => restore(i)}><RotateCcw size={14} /></button>
					{/if}
				</td>
			{/snippet}
		</DataTable>
	</div>

	<RestoreDialog bind:open={restoreOpen} setId={id} item={current} ondone={load} />
	<BrowseDialog bind:open={browseOpen} setId={id} item={current} />
{/if}
