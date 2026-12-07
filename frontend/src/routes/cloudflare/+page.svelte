<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { CloudflareConfig } from '#lib/types.ts';
	import { day } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { Plus, Cloud, Trash2, ChevronRight } from '@lucide/svelte';

	let list = $state<CloudflareConfig[] | null>(null);
	let open = $state(false);
	let busy = $state(false);
	let f = $state({ label: '', token: '' });

	async function load() {
		try {
			list = await api.cloudflare.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	async function add(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api.cloudflare.add(f.label, f.token.trim());
			open = false;
			f = { label: '', token: '' };
			toasts.ok(t('Token verified and saved'));
			load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function remove(c: CloudflareConfig) {
		if (!(await dialogs.confirm({ title: t("Remove {label}?", { label: c.label }), body: t('The token is deleted from Cockpit. DNS records stay in Cloudflare.'), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.cloudflare.remove(c.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<CloudflareConfig>[] = [
		{ key: 'label', label: t('Label'), sort: (c) => c.label },
		{ key: 'token', label: t('Token') },
		{ key: 'owner', label: t('Owner'), sort: (c) => c.owner },
		{ key: 'created', label: t('Added'), sort: (c) => c.created_at },
		{ key: 'actions', label: '' }
	];
	const bulk: BulkAction<CloudflareConfig>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (c) => c.label, confirm: true, run: (c) => api.cloudflare.remove(c.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Cloudflare · Cockpit")}</title></svelte:head>

<PageHeader title={t("Cloudflare DNS")} subtitle={t("API tokens (stored encrypted), zones and DNS records")}>
	{#snippet actions()}
		<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Add token")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="cloudflare"
		rows={list}
		rowId={(c) => c.id}
		{columns}
		{bulk}
		search={(c) => [c.label, c.owner, c.token_hint]}
		placeholder={t("Search label or owner")}
	>
		{#snippet empty()}
			<Empty icon={Cloud} title={t("No Cloudflare token")} text={t("Add an API token with Zone:Read and DNS:Edit permissions to manage DNS records and issue wildcard certificates.")}>
				<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Add token")}</button>
			</Empty>
		{/snippet}
		{#snippet row(c)}
			<td data-label={t("Label")}>
				<a href="/cloudflare/{c.id}" class="flex items-center gap-2 font-medium link"><span class="rounded-md bg-orange-500/10 p-1.5"><Cloud size={14} class="text-orange-500" /></span>{c.label}</a>
			</td>
			<td data-label={t("Token")} class="mono text-[12px] muted">{c.token_hint}</td>
			<td data-label={t("Owner")} class="muted">{c.owner}</td>
			<td data-label={t("Added")} class="muted">{day(c.created_at)}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Remove")} onclick={() => remove(c)}><Trash2 size={14} /></button>
				<a href="/cloudflare/{c.id}" class="btn btn-ghost btn-icon btn-sm" title={t("Open")}><ChevronRight size={16} /></a>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={t("Add a Cloudflare API token")}>
	<form id="cf" class="space-y-4" onsubmit={add}>
		<div>
			<label class="label" for="l">{t("Label")}</label>
			<input id="l" class="input" bind:value={f.label} placeholder={t("Main account")} required />
		</div>
		<div>
			<label class="label" for="t">{t("API token")}</label>
			<input id="t" class="input mono" type="password" bind:value={f.token} autocomplete="off" required />
			<p class="hint">{t("Cloudflare dashboard → My Profile → API Tokens → “Edit zone DNS” template (Zone:Read, DNS:Edit). Encrypted with AES-256-GCM.")}</p>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="cf" disabled={busy}>{t("Verify and save")}</button>
	{/snippet}
</Modal>
