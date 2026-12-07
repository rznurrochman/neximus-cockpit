<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { DockerVolume } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { Plus, HardDrive, Trash2, Eraser, RefreshCw } from '@lucide/svelte';

	let list = $state<DockerVolume[] | null>(null);
	async function load() {
		try {
			list = await api.docker.volumes();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	async function create() {
		const n = await dialogs.prompt({ title: t('New volume'), label: t('Name'), confirm: t('Create') });
		if (!n) return;
		try {
			await api.docker.createVolume(n.trim());
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(v: DockerVolume) {
		if (!(await dialogs.confirm({ title: t("Delete volume {name}?", { name: v.name }), body: t('Its data is lost.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.docker.removeVolume(v.name);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function prune() {
		if (!(await dialogs.confirm({ title: t('Remove unused volumes?'), body: t('Volumes no container uses are deleted with their data.'), confirm: t('Prune'), danger: true }))) return;
		try {
			const r = await api.docker.pruneVolumes();
			toasts.ok(t("Reclaimed {v}", { v: bytes(r?.reclaimed ?? 0) }));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<DockerVolume>[] = [
		{ key: 'name', label: t('Name'), sort: (v) => v.name },
		{ key: 'driver', label: t('Driver'), sort: (v) => v.driver },
		{ key: 'in_use', label: t('In use'), sort: (v) => v.in_use },
		{ key: 'size', label: t('Size'), sort: (v) => v.size },
		{ key: 'owner', label: t('Owner'), sort: (v) => v.owner },
		{ key: 'mount', label: t('Mountpoint'), sort: (v) => v.mountpoint },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<DockerVolume>[] = [
		{
			key: 'use',
			label: t('Use'),
			options: [
				{ value: 'used', label: t('in use'), test: (v) => v.in_use === true },
				{ value: 'unused', label: t('unused'), test: (v) => v.in_use === false }
			]
		}
	];
	const bulk: BulkAction<DockerVolume>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (v) => v.name, confirm: true, run: (v) => api.docker.removeVolume(v.name) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Volumes · Cockpit")}</title></svelte:head>

<PageHeader title={t("Volumes")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load}><RefreshCw size={15} /></button>
		<button class="btn" onclick={prune}><Eraser size={15} /> {t("Prune")}</button>
		<button class="btn btn-primary" onclick={create}><Plus size={15} /> {t("New volume")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="docker-volumes"
		rows={list}
		rowId={(v) => v.name}
		{columns}
		{filters}
		{bulk}
		search={(v) => [v.name, v.driver, v.owner, v.mountpoint]}
		placeholder={t("Search name, owner, path")}
		emptyTitle={t("No volumes")}
		emptyIcon={HardDrive}
	>
		{#snippet row(v)}
			<td data-label={t("Name")} class="mono max-w-[260px] truncate text-[12px]" title={v.name}>{v.name}</td>
			<td data-label={t("Driver")}>{v.driver}</td>
			<td data-label={t("In use")}>{#if v.in_use === undefined}—{:else}<span class="pill {v.in_use ? 'pill-green' : 'pill-zinc'}">{v.in_use ? t('yes') : t('no')}</span>{/if}</td>
			<td data-label={t("Size")}>{v.size != null ? bytes(v.size) : '—'}</td>
			<td data-label={t("Owner")} class="muted">{v.owner ?? '—'}</td>
			<td data-label={t("Mountpoint")} class="mono max-w-[260px] truncate text-[12px] muted" title={v.mountpoint}>{v.mountpoint}</td>
			<td class="cell-actions text-right"><button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(v)}><Trash2 size={14} /></button></td>
		{/snippet}
	</DataTable>
</div>
