<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Backup, BackupSchedule } from '#lib/types.ts';
	import { bytes, date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import State from '#lib/components/State.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import { allowed } from '#lib/access.ts';
	import { Plus, Archive, Download, RotateCcw, Trash2, CalendarClock, RefreshCw } from '@lucide/svelte';

	type Kind = 'site' | 'database' | 'stack';
	let tab = $state<'backups' | 'schedules'>('backups');
	let list = $state<Backup[] | null>(null);
	let schedules = $state<BackupSchedule[] | null>(null);
	let targets = $state<Record<Kind, { id: number; name: string }[]>>({ site: [], database: [], stack: [] });
	let open = $state(false);
	let schedOpen = $state(false);
	let f = $state({ kind: 'site' as Kind, target_id: 0 });
	let s = $state({ kind: 'site' as Kind, target_id: 0, schedule: '0 3 * * *', keep: 7 });

	async function load() {
		try {
			[list, schedules] = await Promise.all([api.backups.list(), api.backups.schedules()]);
		} catch (e) {
			toasts.error(e);
			list ??= [];
			schedules ??= [];
		}
	}
	onMount(async () => {
		load();
		const [w, d, st] = await Promise.all([
			session.can('can_manage_web_hosting') ? api.websites.list().catch(() => []) : [],
			session.can('can_manage_dbms') ? api.databases.list().catch(() => []) : [],
			session.can('can_manage_docker') ? api.docker.stacks().catch(() => []) : []
		]);
		targets = {
			site: w.map((x) => ({ id: x.id, name: x.name })),
			database: d.map((x) => ({ id: x.id, name: `${x.name} (${x.engine})` })),
			stack: st.filter((x) => !x.external).map((x) => ({ id: x.id, name: x.name }))
		};
	});

	const kinds: [Kind, string][] = [['site', t('Website files')], ['database', t('Database')], ['stack', t('Docker stack')]];

	async function create(e: SubmitEvent) {
		e.preventDefault();
		open = false;
		await runJob(() => api.backups.create(f.kind, Number(f.target_id)), t('Backup'));
		load();
	}
	async function restore(b: Backup) {
		if (!(await dialogs.confirm({ title: t("Restore {target_name}?", { target_name: b.target_name }), body: t("{file_name}\nCurrent data of {target_name} is overwritten.", { file_name: b.file_name, target_name: b.target_name }), confirm: t('Restore'), danger: true }))) return;
		await runJob(() => api.backups.restore(b.id), t("Restore {target_name}", { target_name: b.target_name }));
	}
	async function remove(b: Backup) {
		if (!(await dialogs.confirm({ title: t('Delete backup?'), body: b.file_name, confirm: t('Delete'), danger: true }))) return;
		try {
			await api.backups.remove(b.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function addSchedule(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.backups.addSchedule({ ...s, target_id: Number(s.target_id), keep: Number(s.keep) });
			schedOpen = false;
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function removeSchedule(x: BackupSchedule) {
		if (!(await dialogs.confirm({ title: t('Delete schedule?'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.backups.removeSchedule(x.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	const targetName = (k: Kind, id: number) => targets[k]?.find((x) => x.id === id)?.name ?? `#${id}`;

	const kindFilter = <X extends { kind: string }>(): Filter<X> => ({
		key: 'kind',
		label: t('Kind'),
		options: kinds.map(([k, l]) => ({ value: k, label: l, test: (x: X) => x.kind === k }))
	});
	const columns: Col<Backup>[] = [
		{ key: 'target', label: t('Target'), sort: (b) => b.target_name },
		{ key: 'kind', label: t('Kind'), sort: (b) => b.kind },
		{ key: 'file', label: t('File'), sort: (b) => b.file_name },
		{ key: 'size', label: t('Size'), sort: (b) => b.size },
		{ key: 'status', label: t('Status'), sort: (b) => b.status },
		{ key: 'created', label: t('Created'), sort: (b) => b.created_at },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Backup>[] = [
		kindFilter<Backup>(),
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'done', label: t('done'), test: (b) => b.status === 'done' },
				{ value: 'error', label: t('error'), test: (b) => b.status === 'error' },
				{ value: 'running', label: t('running'), test: (b) => b.status === 'running' }
			]
		}
	];
	const bulk: BulkAction<Backup>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (b) => b.file_name, confirm: true, skip: (b) => (allowed(b, 'owner') ? null : t('your role does not allow this')), run: (b) => api.backups.remove(b.id) });
				load();
			}
		}
	];
	const schedColumns: Col<BackupSchedule>[] = [
		{ key: 'target', label: t('Target'), sort: (x) => x.target_name ?? targetName(x.kind, x.target_id) },
		{ key: 'kind', label: t('Kind'), sort: (x) => x.kind },
		{ key: 'schedule', label: t('Schedule'), sort: (x) => x.schedule },
		{ key: 'keep', label: t('Keep'), sort: (x) => x.keep },
		{ key: 'last', label: t('Last run'), sort: (x) => x.last_run_at },
		{ key: 'actions', label: '' }
	];
	const schedFilters: Filter<BackupSchedule>[] = [kindFilter<BackupSchedule>()];
	const schedBulk: BulkAction<BackupSchedule>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (x) => x.target_name ?? targetName(x.kind, x.target_id), confirm: true, run: (x) => api.backups.removeSchedule(x.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Backups · Cockpit")}</title></svelte:head>

<PageHeader title={t("Backups")} subtitle={t("Website files, databases and stacks")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load}><RefreshCw size={15} /></button>
		<button class="btn" onclick={() => (schedOpen = true)}><CalendarClock size={15} /> {t("Schedule")}</button>
		<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Back up now")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<div class="tabs px-2">
		<button class="tab {tab === 'backups' ? 'tab-active' : ''}" onclick={() => (tab = 'backups')}>{t("Backups")}</button>
		<button class="tab {tab === 'schedules' ? 'tab-active' : ''}" onclick={() => (tab = 'schedules')}>{t("Schedules")} {schedules ? `(${schedules.length})` : ''}</button>
	</div>
	{#if tab === 'backups'}
		<DataTable
			key="backups"
			rows={list}
			rowId={(b) => b.id}
			{columns}
			{filters}
			{bulk}
			search={(b) => [b.target_name, b.file_name, b.kind, b.owner]}
			placeholder={t("Search target or file")}
			emptyTitle={t("No backups yet")}
			emptyIcon={Archive}
		>
			{#snippet row(b)}
				<td data-label={t("Target")} class="font-medium">{b.target_name}<RoleBadge item={b} owner={b.owner} compact /></td>
				<td data-label={t("Kind")}><span class="pill pill-zinc">{b.kind}</span></td>
				<td data-label={t("File")} class="mono max-w-[240px] truncate text-[12px]" title={b.file_name}>{b.file_name}</td>
				<td data-label={t("Size")}>{bytes(b.size)}</td>
				<td data-label={t("Status")}><span title={b.error ?? ''}><State value={b.status} /></span></td>
				<td data-label={t("Created")} class="muted">{date(b.created_at)}</td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if b.status === 'done'}
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Download")} onclick={() => api.backups.download(b).catch(toasts.error.bind(toasts))}><Download size={14} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Restore")} onclick={() => restore(b)}><RotateCcw size={14} /></button>
					{/if}
					{#if allowed(b, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(b)}><Trash2 size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
	{:else}
		<DataTable
			key="backup-schedules"
			rows={schedules}
			rowId={(x) => x.id}
			columns={schedColumns}
			filters={schedFilters}
			bulk={schedBulk}
			search={(x) => [x.target_name ?? targetName(x.kind, x.target_id), x.kind, x.schedule]}
			placeholder={t("Search target")}
			emptyTitle={t("No schedules")}
			emptyText={t("Back up a website, database or stack automatically and keep the last N copies.")}
			emptyIcon={CalendarClock}
		>
			{#snippet row(x)}
				<td data-label={t("Target")} class="font-medium">{x.target_name ?? targetName(x.kind, x.target_id)}</td>
				<td data-label={t("Kind")}><span class="pill pill-zinc">{x.kind}</span></td>
				<td data-label={t("Schedule")}><span class="code">{x.schedule}</span></td>
				<td data-label={t("Keep")}>{x.keep}</td>
				<td data-label={t("Last run")} class="muted">{date(x.last_run_at)}</td>
				<td class="cell-actions text-right"><button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => removeSchedule(x)}><Trash2 size={14} /></button></td>
			{/snippet}
		</DataTable>
	{/if}
</div>

{#snippet targetFields(v: { kind: Kind; target_id: number })}
	<div class="grid grid-cols-2 gap-3">
		<div><label class="label" for="bk">{t("What")}</label><select id="bk" class="select" bind:value={v.kind} onchange={() => (v.target_id = 0)}>{#each kinds as [k, l] (k)}<option value={k}>{l}</option>{/each}</select></div>
		<div><label class="label" for="bt">{t("Which")}</label>
			<select id="bt" class="select" bind:value={v.target_id} required>
				<option value={0} disabled>{t("Choose…")}</option>
				{#each targets[v.kind] as tg (tg.id)}<option value={tg.id}>{tg.name}</option>{/each}
			</select>
		</div>
	</div>
{/snippet}

<Modal bind:open title={t("Back up now")}>
	<form id="bf" class="space-y-4" onsubmit={create}>{@render targetFields(f)}</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="bf" disabled={!f.target_id}>{t("Start backup")}</button>
	{/snippet}
</Modal>

<Modal bind:open={schedOpen} title={t("New backup schedule")}>
	<form id="sf" class="space-y-4" onsubmit={addSchedule}>
		{@render targetFields(s)}
		<div class="grid grid-cols-2 gap-3">
			<div><label class="label" for="ss">{t("Schedule (cron)")}</label><input id="ss" class="input mono" bind:value={s.schedule} required /></div>
			<div><label class="label" for="sk">{t("Keep last")}</label><input id="sk" class="input" type="number" min="1" max="365" bind:value={s.keep} /></div>
		</div>
		<div class="flex flex-wrap gap-1">{#each [[t('Daily 03:00'), '0 3 * * *'], [t('Every 6 h'), '0 */6 * * *'], [t('Weekly'), '0 3 * * 0']] as [l, v] (v)}<button type="button" class="btn btn-sm" onclick={() => (s.schedule = v)}>{l}</button>{/each}</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (schedOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="sf" disabled={!s.target_id}>{t("Save")}</button>
	{/snippet}
</Modal>
