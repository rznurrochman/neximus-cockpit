<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { AuditEntry } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import { ScrollText, Search } from '@lucide/svelte';

	let list = $state<AuditEntry[] | null>(null);
	let action = $state('');
	let more = $state(true);
	const LIMIT = 100;

	async function load(reset = true) {
		try {
			const before = reset ? undefined : list?.at(-1)?.created_at;
			const r = await api.admin.audit({ limit: LIMIT, before, action: action.trim() || undefined });
			list = reset ? r : [...(list ?? []), ...r];
			more = r.length === LIMIT;
		} catch (e) {
			toasts.error(e);
			list ??= [];
		}
	}
	onMount(() => load());
	const tone = (a: string) => (/fail|denied|error/.test(a) ? 'pill-red' : /delete|remove/.test(a) ? 'pill-amber' : /login/.test(a) ? 'pill-blue' : 'pill-zinc');

	const columns: Col<AuditEntry>[] = [
		{ key: 'time', label: t('Time'), sort: (e) => e.created_at },
		{ key: 'user', label: t('User'), sort: (e) => e.username },
		{ key: 'action', label: t('Action'), sort: (e) => e.action },
		{ key: 'target', label: t('Target'), sort: (e) => e.target },
		{ key: 'detail', label: t('Detail'), sort: (e) => e.detail },
		{ key: 'ip', label: t('IP'), sort: (e) => e.ip }
	];
	const filters: Filter<AuditEntry>[] = $derived([
		{
			key: 'kind',
			label: t('Kind'),
			options: [
				{ value: 'fail', label: t('failures'), test: (e) => /fail|denied|error/.test(e.action) },
				{ value: 'delete', label: t('deletions'), test: (e) => /delete|remove/.test(e.action) },
				{ value: 'login', label: t('logins'), test: (e) => /login/.test(e.action) }
			]
		},
		{
			key: 'user',
			label: t('User'),
			options: [...new Set((list ?? []).map((e) => e.username ?? '—'))].sort().map((u) => ({ value: u, label: u, test: (e: AuditEntry) => (e.username ?? '—') === u }))
		}
	]);
</script>

<svelte:head><title>{t("Audit log · Cockpit")}</title></svelte:head>

<PageHeader title={t("Audit log")} subtitle={t("Who did what, from where")} />

<div class="card">
	<form class="flex gap-2 border-b border-zinc-200 p-2 dark:border-zinc-800" onsubmit={(e) => { e.preventDefault(); load(); }}>
		<div class="relative w-full max-w-xs"><Search size={14} class="absolute top-2 left-2.5 text-zinc-400" /><input class="input pl-8" placeholder={t("Filter action (e.g. auth.)")} bind:value={action} /></div>
		<button class="btn">{t("Filter")}</button>
	</form>
	<DataTable
		key="audit"
		rows={list}
		rowId={(e) => e.id}
		{columns}
		{filters}
		search={(e) => [e.username, e.action, e.target, e.detail, e.ip]}
		placeholder={t("Search loaded entries")}
		emptyTitle={t("Nothing logged")}
		emptyIcon={ScrollText}
		loadingRows={10}
	>
		{#snippet row(e)}
			<td data-label={t("Time")} class="whitespace-nowrap muted">{date(e.created_at)}</td>
			<td data-label={t("User")}>{e.username ?? '—'}</td>
			<td data-label={t("Action")}><span class="pill {tone(e.action)} mono">{e.action}</span></td>
			<td data-label={t("Target")} class="mono text-[12px]">{e.target ?? ''}</td>
			<td data-label={t("Detail")} class="max-w-xs truncate text-[12px] muted" title={e.detail ?? ''}>{e.detail ?? ''}</td>
			<td data-label={t("IP")} class="mono text-[12px] muted">{e.ip ?? ''}</td>
		{/snippet}
	</DataTable>
	{#if list?.length}
		{#if more}<div class="border-t border-zinc-200 p-2 text-center dark:border-zinc-800"><button class="btn btn-sm" onclick={() => load(false)}>{t("Load more")}</button></div>{/if}
	{/if}
</div>
