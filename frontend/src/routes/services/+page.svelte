<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, platformInfo } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { Service, SystemInfo } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import State from '#lib/components/State.svelte';
	import PackagesCard from '#lib/components/PackagesCard.svelte';
	import WebEnginesCard from '#lib/components/WebEnginesCard.svelte';
	import { Play, Square, RotateCw, RefreshCw, Download } from '@lucide/svelte';

	let list = $state<Service[] | null>(null);
	let info = $state<SystemInfo | null>(null);
	let busy = $state<string | null>(null);
	// the package manager of this server (texts of the update buttons); apt until known
	let pkg = $state<'apt' | 'dnf' | 'pacman'>('apt');

	async function load() {
		try {
			list = await api.system.services();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		load();
		api.system.info().then((i) => (info = i)).catch(() => {});
		platformInfo().then((p) => (pkg = p.pkg)).catch(() => {});
	});

	async function act(s: Service, a: 'start' | 'stop' | 'restart' | 'enable' | 'disable') {
		if (a === 'stop' && !(await dialogs.confirm({ title: t("Stop {v}?", { v: s.label || s.name }), confirm: t('Stop'), danger: true }))) return;
		busy = s.name;
		try {
			await api.system.service(s.name, a);
			toasts.ok(`${s.name}: ${a}`);
			await load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = null;
		}
	}
	async function update(upgrade: boolean) {
		const body = { apt: t('Runs apt upgrade. Services may restart.'), dnf: t('Runs dnf upgrade. Services may restart.'), pacman: t('Runs pacman -Syu (a full system upgrade). Read the Arch Linux news first; reboot afterwards if the kernel changed.') }[pkg];
		if (upgrade && !(await dialogs.confirm({ title: t('Upgrade all packages?'), body, confirm: t('Upgrade') }))) return;
		await runJob(() => api.system.update(upgrade), upgrade ? t('System upgrade') : t('Package lists update'));
	}
	const refreshLabel = $derived({ apt: t('apt update'), dnf: t('dnf makecache'), pacman: t('Check for updates') }[pkg]);
	// the logical name is the unit on Debian; elsewhere the agent reports the real unit (crond, firewalld, valkey…)
	const unitOf = (s: Service) => s.unit || s.name;
	const columns: Col<Service>[] = [
		{ key: 'service', label: t('Service'), sort: (s) => s.label || s.name },
		{ key: 'unit', label: t('Unit'), sort: (s) => unitOf(s) },
		{ key: 'state', label: t('State'), sort: (s) => s.active },
		{ key: 'boot', label: t('On boot'), sort: (s) => (s.active === 'missing' ? null : s.enabled) },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Service>[] = [
		{
			key: 'state',
			label: t('State'),
			options: [
				{ value: 'active', label: t('active'), test: (s) => s.active === 'active' },
				{ value: 'down', label: t('not running'), test: (s) => s.active !== 'active' && s.active !== 'missing' },
				{ value: 'missing', label: t('not installed'), test: (s) => s.active === 'missing' }
			]
		}
	];
	const svcAct = (a: 'start' | 'stop' | 'restart', label: string, icon: typeof Play, confirm = false): BulkAction<Service> => ({
		label,
		icon,
		danger: confirm,
		run: async (rows) => {
			await runBulk(rows, { label, name: (s) => s.label || s.name, confirm, run: (s) => api.system.service(s.name, a) });
			load();
		}
	});
	const bulk: BulkAction<Service>[] = [svcAct('start', t('Start'), Play), svcAct('restart', t('Restart'), RotateCw), svcAct('stop', t('Stop'), Square, true)];
</script>

<svelte:head><title>{t("Services · Cockpit")}</title></svelte:head>

<PageHeader title={t("Services")} subtitle={info ? `${info.os} · ${info.kernel}` : ''}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load}><RefreshCw size={15} /></button>
		<button class="btn" onclick={() => update(false)}><RefreshCw size={15} /> {refreshLabel}</button>
		<button class="btn" onclick={() => update(true)}><Download size={15} /> {t("Upgrade system")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="services"
		rows={list}
		rowId={(s) => s.name}
		{columns}
		{filters}
		{bulk}
		selectable={(s) => s.controllable && s.active !== 'missing'}
		search={(s) => [s.label, s.name, s.unit]}
		placeholder={t("Search service")}
	>
		{#snippet row(s)}
			<td data-label={t("Service")} class="font-medium">{s.label || s.name}</td>
			<td data-label={t("Unit")} class="mono text-[12px] muted">{unitOf(s)}</td>
			<td data-label={t("State")}><State value={s.active} /></td>
			<td data-label={t("On boot")}>
				{#if s.active !== 'missing' && s.controllable}
					<button class="btn btn-sm" disabled={busy === s.name} onclick={() => act(s, s.enabled ? 'disable' : 'enable')}>{s.enabled ? t('Enabled') : t('Disabled')}</button>
				{:else}—{/if}
			</td>
			<td class="cell-actions text-right whitespace-nowrap">
				{#if s.controllable && s.active !== 'missing'}
					{#if s.active === 'active'}
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Restart")} disabled={busy === s.name} onclick={() => act(s, 'restart')}><RotateCw size={14} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Stop")} disabled={busy === s.name} onclick={() => act(s, 'stop')}><Square size={14} /></button>
					{:else}
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Start")} disabled={busy === s.name} onclick={() => act(s, 'start')}><Play size={14} /></button>
					{/if}
				{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

<div class="mt-4">
	<WebEnginesCard />
</div>

<div class="mt-4">
	<PackagesCard onchange={load} />
</div>
