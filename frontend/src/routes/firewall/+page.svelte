<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { Firewall, FirewallRule } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import State from '#lib/components/State.svelte';
	import { Plus, BrickWall, Trash2, Power } from '@lucide/svelte';

	let fw = $state<Firewall | null>(null);
	let open = $state(false);
	let f = $state({ action: 'allow' as 'allow' | 'deny' | 'limit', port: '', proto: 'tcp' as 'tcp' | 'udp' | 'any', from: '', comment: '' });

	async function load() {
		try {
			fw = await api.firewall.get();
		} catch (e) {
			toasts.error(e);
			fw = { installed: false, active: false, rules: [] };
		}
	}
	onMount(load);

	async function add(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.firewall.add({ action: f.action, port: f.port.trim(), proto: f.proto, from: f.from.trim() || undefined, comment: f.comment.trim() || undefined });
			open = false;
			f = { ...f, port: '', from: '', comment: '' };
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function remove(n: number) {
		if (!(await dialogs.confirm({ title: t("Delete rule {n}?", { n }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.firewall.remove(n);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function toggle() {
		if (!fw) return;
		const enabling = !fw.active;
		if (!(await dialogs.confirm({ title: enabling ? t('Enable the firewall?') : t('Disable the firewall?'), body: enabling ? t('Make sure SSH (22) and the panel port are allowed, or you lock yourself out.') : t('All ports become reachable.'), confirm: enabling ? t('Enable') : t('Disable'), danger: !enabling }))) return;
		try {
			await api.firewall.enable(enabling);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<FirewallRule>[] = [
		{ key: 'number', label: '#', sort: (r) => r.number },
		{ key: 'to', label: t('To'), sort: (r) => r.to },
		{ key: 'action', label: t('Action'), sort: (r) => r.action },
		{ key: 'from', label: t('From'), sort: (r) => r.from },
		{ key: 'comment', label: t('Comment'), sort: (r) => r.comment },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<FirewallRule>[] = [
		{
			key: 'action',
			label: t('Action'),
			options: ['allow', 'deny', 'reject', 'limit'].map((a) => ({ value: a, label: a.toUpperCase(), test: (r: FirewallRule) => r.action.toLowerCase().startsWith(a) }))
		},
		{
			key: 'ipv6',
			label: t('IP version'),
			options: [
				{ value: 'v4', label: 'IPv4', test: (r) => !r.to.includes('(v6)') },
				{ value: 'v6', label: 'IPv6', test: (r) => r.to.includes('(v6)') }
			]
		}
	];
	const bulk: BulkAction<FirewallRule>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				// highest number first, so the numbers of the remaining rules do not shift
				const ordered = [...rows].sort((a, b) => b.number - a.number);
				await runBulk(ordered, { label: t('Delete'), name: (r) => `#${r.number} ${r.to} ${r.action}`, confirm: true, run: (r) => api.firewall.remove(r.number) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Firewall · Cockpit")}</title></svelte:head>

<PageHeader title={t("Firewall")} subtitle={t("ufw rules")}>
	{#snippet actions()}
		{#if fw?.installed}
			<button class="btn" onclick={toggle}><Power size={15} /> {fw.active ? t('Disable') : t('Enable')}</button>
			<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Add rule")}</button>
		{/if}
	{/snippet}
</PageHeader>

{#if fw?.installed}<div class="mb-3"><State value={fw.active ? 'active' : 'inactive'} label={fw.active ? t('Firewall active') : t('Firewall inactive')} /></div>{/if}

<div class="card">
	{#if fw === null}
		<Loading />
	{:else if !fw.installed}
		<Empty icon={BrickWall} title={t("ufw is not installed")} text={t("Install it from Services → Packages.")} />
	{:else}
		<DataTable
			key="firewall"
			rows={fw.rules}
			rowId={(r) => r.number}
			{columns}
			{filters}
			{bulk}
			search={(r) => [r.to, r.from, r.action, r.comment]}
			placeholder={t("Search port, address, comment")}
			emptyTitle={t("No rules")}
			emptyIcon={BrickWall}
		>
			{#snippet row(r)}
				<td data-label="#" class="muted">{r.number}</td>
				<td data-label={t("To")} class="mono">{r.to}</td>
				<td data-label={t("Action")}><State value={r.action.toLowerCase().split(' ')[0]} label={r.action} /></td>
				<td data-label={t("From")} class="mono">{r.from}</td>
				<td data-label={t("Comment")} class="muted">{r.comment ?? ''}</td>
				<td class="cell-actions text-right"><button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(r.number)}><Trash2 size={14} /></button></td>
			{/snippet}
		</DataTable>
	{/if}
</div>

<Modal bind:open title={t("Add firewall rule")}>
	<form id="fr" class="space-y-4" onsubmit={add}>
		<div class="grid grid-cols-3 gap-3">
			<div><label class="label" for="fa">{t("Action")}</label><select id="fa" class="select" bind:value={f.action}><option value="allow">{t("Allow")}</option><option value="deny">{t("Deny")}</option><option value="limit">{t("Limit")}</option></select></div>
			<div><label class="label" for="fp">{t("Port")}</label><input id="fp" class="input mono" bind:value={f.port} placeholder="80, 8000:8100" required /></div>
			<div><label class="label" for="fpr">{t("Protocol")}</label><select id="fpr" class="select" bind:value={f.proto}><option value="tcp">{t("TCP")}</option><option value="udp">{t("UDP")}</option><option value="any">{t("Any")}</option></select></div>
		</div>
		<div><label class="label" for="ffr">{t("From (optional)")}</label><input id="ffr" class="input mono" bind:value={f.from} placeholder="203.0.113.0/24" /></div>
		<div><label class="label" for="fc">{t("Comment")}</label><input id="fc" class="input" bind:value={f.comment} maxlength="80" /></div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="fr">{t("Add")}</button>
	{/snippet}
</Modal>
