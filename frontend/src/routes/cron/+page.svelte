<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk, jobStep } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { CronJob } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import { Plus, Clock, Play, Pencil, Trash2, Power, PowerOff } from '@lucide/svelte';

	let list = $state<CronJob[] | null>(null);
	let open = $state(false);
	let editing = $state<CronJob | null>(null);
	let f = $state({ name: '', schedule: '*/5 * * * *', command: '', enabled: true, owner_id: undefined as number | undefined });

	const presets = [
		[t('Every minute'), '* * * * *'],
		[t('Every 5 minutes'), '*/5 * * * *'],
		[t('Every 15 minutes'), '*/15 * * * *'],
		[t('Hourly'), '0 * * * *'],
		[t('Daily 02:00'), '0 2 * * *'],
		[t('Weekly (Sun 03:00)'), '0 3 * * 0'],
		[t('Monthly (1st 04:00)'), '0 4 1 * *'],
		[t('At reboot'), '@reboot']
	];

	async function load() {
		try {
			list = await api.cron.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	function start(j: CronJob | null) {
		editing = j;
		f = { name: j?.name ?? '', schedule: j?.schedule ?? '*/5 * * * *', command: j?.command ?? '', enabled: j?.enabled ?? true, owner_id: undefined };
		open = true;
	}
	async function save(e: SubmitEvent) {
		e.preventDefault();
		try {
			if (editing) await api.cron.update(editing.id, { name: f.name, schedule: f.schedule.trim(), command: f.command, enabled: f.enabled });
			else await api.cron.create({ name: f.name, schedule: f.schedule.trim(), command: f.command, enabled: f.enabled, owner_id: f.owner_id });
			open = false;
			toasts.ok(t('Cron job saved'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function toggle(j: CronJob) {
		try {
			await api.cron.update(j.id, { enabled: !j.enabled });
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(j: CronJob) {
		if (!(await dialogs.confirm({ title: t("Delete {name}?", { name: j.name }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.cron.remove(j.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function describe(s: string): string {
		return presets.find((p) => p[1] === s)?.[0] ?? s;
	}

	const columns: Col<CronJob>[] = [
		{ key: 'name', label: t('Name'), sort: (j) => j.name },
		{ key: 'schedule', label: t('Schedule'), sort: (j) => j.schedule },
		{ key: 'command', label: t('Command'), sort: (j) => j.command },
		{ key: 'next', label: t('Next run'), sort: (j) => (j.enabled ? j.next_runs?.[0] : null) },
		{ key: 'enabled', label: t('Enabled'), sort: (j) => j.enabled },
		{ key: 'owner', label: t('Owner'), sort: (j) => j.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<CronJob>[] = [
		{
			key: 'enabled',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Enabled'), test: (j) => j.enabled },
				{ value: 'off', label: t('Disabled'), test: (j) => !j.enabled }
			]
		}
	];
	const setEnabled = (on: boolean): BulkAction<CronJob> => ({
		label: on ? t('Enable') : t('Disable'),
		icon: on ? Power : PowerOff,
		danger: !on,
		run: async (rows) => {
			await runBulk(rows, { label: on ? t('Enable') : t('Disable'), name: (j) => j.name, confirm: !on, run: (j) => api.cron.update(j.id, { enabled: on }) });
			load();
		}
	});
	const bulk: BulkAction<CronJob>[] = [
		setEnabled(true),
		setEnabled(false),
		{ label: t('Run now'), icon: Play, run: (rows) => runBulk(rows, { label: t('Run now'), name: (j) => j.name, run: (j) => jobStep(() => api.cron.run(j.id), t('Run {name}', { name: j.name })) }) },
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (j) => j.name, confirm: true, run: (j) => api.cron.remove(j.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Cron · Cockpit")}</title></svelte:head>

<PageHeader title={t("Cron jobs")} subtitle={t("Scheduled commands, run as your user")}>
	{#snippet actions()}<button class="btn btn-primary" onclick={() => start(null)}><Plus size={15} /> {t("New job")}</button>{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="cron"
		rows={list}
		rowId={(j) => j.id}
		{columns}
		{filters}
		{bulk}
		search={(j) => [j.name, j.command, j.schedule, j.owner]}
		placeholder={t("Search name, command")}
	>
		{#snippet empty()}
			<Empty icon={Clock} title={t("No cron jobs")}><button class="btn btn-primary" onclick={() => start(null)}><Plus size={15} /> {t("New job")}</button></Empty>
		{/snippet}
		{#snippet row(j)}
			<td data-label={t("Name")} class="font-medium">{j.name}</td>
			<td data-label={t("Schedule")}><span class="code" title={j.schedule}>{describe(j.schedule)}</span></td>
			<td data-label={t("Command")} class="mono max-w-xs truncate text-[12px]" title={j.command}>{j.command}</td>
			<td data-label={t("Next run")} class="muted">{j.enabled ? date(j.next_runs?.[0]) : '—'}</td>
			<td data-label={t("Enabled")}><Toggle checked={j.enabled} onchange={() => toggle(j)} /></td>
			<td data-label={t("Owner")} class="muted">{j.owner}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Run now")} onclick={() => runJob(() => api.cron.run(j.id), t("Run {name}", { name: j.name }))}><Play size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => start(j)}><Pencil size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(j)}><Trash2 size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={editing ? t('Edit cron job') : t('New cron job')}>
	<form id="cj" class="space-y-4" onsubmit={save}>
		<div><label class="label" for="jn">{t("Name")}</label><input id="jn" class="input" bind:value={f.name} required /></div>
		<div>
			<label class="label" for="js">{t("Schedule")}</label>
			<input id="js" class="input mono" bind:value={f.schedule} placeholder={t("m h dom mon dow")} required />
			<div class="mt-2 flex flex-wrap gap-1">{#each presets as [l, s] (s)}<button type="button" class="btn btn-sm {f.schedule === s ? 'btn-primary' : ''}" onclick={() => (f.schedule = s)}>{l}</button>{/each}</div>
			<p class="hint">{t("minute hour day-of-month month day-of-week (server time).")}</p>
		</div>
		<div><label class="label" for="jc">{t("Command")}</label><textarea id="jc" class="textarea mono" rows="3" bind:value={f.command} placeholder={t("php ~/sites/my-site/public_html/artisan schedule:run")} required></textarea></div>
		<Toggle bind:checked={f.enabled} label={t("Enabled")} />
		{#if !editing}<OwnerSelect bind:value={f.owner_id} />{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="cj">{t("Save")}</button>
	{/snippet}
</Modal>
