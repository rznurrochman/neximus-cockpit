<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { DockerNetwork } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { Plus, Network, Trash2, RefreshCw } from '@lucide/svelte';

	let list = $state<DockerNetwork[] | null>(null);
	let open = $state(false);
	let f = $state({ name: '', driver: 'bridge' });
	const builtin = ['bridge', 'host', 'none'];

	async function load() {
		try {
			list = await api.docker.networks();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.docker.createNetwork(f.name.trim(), f.driver);
			open = false;
			f = { name: '', driver: 'bridge' };
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function remove(n: DockerNetwork) {
		if (!(await dialogs.confirm({ title: t("Delete network {name}?", { name: n.name }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.docker.removeNetwork(n.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<DockerNetwork>[] = [
		{ key: 'name', label: t('Name'), sort: (n) => n.name },
		{ key: 'driver', label: t('Driver'), sort: (n) => n.driver },
		{ key: 'scope', label: t('Scope'), sort: (n) => n.scope },
		{ key: 'subnet', label: t('Subnet'), sort: (n) => n.subnet },
		{ key: 'containers', label: t('Containers'), sort: (n) => n.containers },
		{ key: 'owner', label: t('Owner'), sort: (n) => n.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<DockerNetwork>[] = [
		{
			key: 'driver',
			label: t('Driver'),
			options: ['bridge', 'host', 'overlay', 'macvlan', 'null'].map((d) => ({ value: d, label: d, test: (n: DockerNetwork) => n.driver === d }))
		}
	];
	const bulk: BulkAction<DockerNetwork>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (n) => n.name, confirm: true, run: (n) => api.docker.removeNetwork(n.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Networks · Cockpit")}</title></svelte:head>

<PageHeader title={t("Networks")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("New network")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="docker-networks"
		rows={list}
		rowId={(n) => n.id}
		{columns}
		{filters}
		{bulk}
		selectable={(n) => !builtin.includes(n.name)}
		search={(n) => [n.name, n.driver, n.subnet, n.owner]}
		placeholder={t("Search name, subnet, owner")}
		emptyTitle={t("No networks")}
		emptyIcon={Network}
	>
		{#snippet row(n)}
			<td data-label={t("Name")} class="mono text-[12px]">{n.name}{#if n.internal}<span class="pill pill-zinc ml-1">{t("internal")}</span>{/if}</td>
			<td data-label={t("Driver")}>{n.driver}</td>
			<td data-label={t("Scope")} class="muted">{n.scope}</td>
			<td data-label={t("Subnet")} class="mono text-[12px]">{n.subnet ?? '—'}</td>
			<td data-label={t("Containers")}>{n.containers ?? '—'}</td>
			<td data-label={t("Owner")} class="muted">{n.owner ?? '—'}</td>
			<td class="cell-actions text-right">{#if !builtin.includes(n.name)}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(n)}><Trash2 size={14} /></button>{/if}</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={t("New network")} size="sm">
	<form id="nf" class="space-y-3" onsubmit={create}>
		<div><label class="label" for="nn">{t("Name")}</label><input id="nn" class="input mono" bind:value={f.name} required /></div>
		<div><label class="label" for="nd">{t("Driver")}</label><select id="nd" class="select" bind:value={f.driver}><option>bridge</option><option>overlay</option><option>macvlan</option></select></div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="nf">{t("Create")}</button>
	{/snippet}
</Modal>
