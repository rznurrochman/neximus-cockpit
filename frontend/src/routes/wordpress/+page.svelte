<script lang="ts">
	// Every WordPress site the caller can see (GET /api/wordpress) + bulk update (backup first, rollback per site).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, runJob, jobs } from '#lib/ui.svelte.ts';
	import type { WpSite, WpBulkResult } from '#lib/types.ts';
	import { allowed, isShared, sharedFilter } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import DataTable, { type Col, type BulkAction, type Filter } from '#lib/components/DataTable.svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import { RefreshCw, ArrowUpCircle, Download, ExternalLink, Blocks } from '@lucide/svelte';

	let list = $state<WpSite[] | null>(null);
	let cli = $state<{ installed: boolean; version: string | null } | null>(null);
	let busy = $state(false);

	async function load() {
		try {
			list = await api.wordpress.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
		if (session.isAdmin) api.wordpress.cli().then((c) => (cli = c)).catch(() => (cli = null));
	}
	onMount(load);

	// ---- bulk update
	let open = $state(false);
	let targets = $state<WpSite[]>([]);
	let core = $state<'none' | 'minor' | 'latest'>('minor');
	let plugins = $state(true);
	let themes = $state(false);
	let result = $state<(WpBulkResult & { error: string | null }) | null>(null);

	function startBulk(rows: WpSite[]) {
		targets = rows.filter((r) => allowed(r, 'manager'));
		if (!targets.length) return toasts.push('error', t('Your role does not allow updating these sites.'));
		open = true;
	}
	async function run() {
		open = false;
		busy = true;
		const j = await runJob(
			() => api.wordpress.bulkUpdate({ website_ids: targets.map((x) => x.website_id), core, plugins: plugins ? ['*'] : [], themes: themes ? ['*'] : [] }),
			t('WordPress update of {n} sites', { n: targets.length })
		);
		busy = false;
		if (j) {
			jobs.close();
			result = { ...((j.result ?? { sites: [] }) as WpBulkResult), error: j.error };
		}
		load();
	}

	async function installCli() {
		busy = true;
		await runJob(() => api.wordpress.installCli(), t('Install WP-CLI'));
		busy = false;
		load();
	}

	const nameOf = (id: number) => list?.find((x) => x.website_id === id)?.name ?? `#${id}`;
	const columns: Col<WpSite>[] = [
		{ key: 'name', label: t('Website'), sort: (w) => w.name },
		{ key: 'domains', label: t('Domains'), sort: (w) => w.domains[0] },
		{ key: 'version', label: t('WordPress'), sort: (w) => w.version },
		{ key: 'owner', label: t('Owner'), sort: (w) => w.owner },
		{ key: 'status', label: t('Status'), sort: (w) => w.enabled !== false }
	];
	const filters: Filter<WpSite>[] = $derived([
		...((list ?? []).some((w) => isShared(w)) ? [sharedFilter<WpSite>()] : []),
		{
			key: 'staging',
			label: t('Staging'),
			options: [
				{ value: 'prod', label: t('Production'), test: (w) => !w.staging_of },
				{ value: 'staging', label: t('Staging copies'), test: (w) => !!w.staging_of }
			]
		}
	]);
	const bulk: BulkAction<WpSite>[] = [{ label: t('Update'), icon: ArrowUpCircle, mutating: true, run: (rows: WpSite[]) => startBulk(rows) }];
</script>

<svelte:head><title>{t('WordPress · Cockpit')}</title></svelte:head>

<PageHeader title={t('WordPress')} subtitle={t('Every WordPress site, its version and updates')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t('Refresh')}><RefreshCw size={15} /></button>
	{/snippet}
</PageHeader>

{#if session.isAdmin && cli && !cli.installed}
	<div class="mb-4 flex flex-wrap items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-[13px] text-amber-800 dark:text-amber-200">
		<span>{t('WP-CLI is not installed: versions are shown, but plugin lists, updates and login links need it.')}</span>
		{#if !session.readOnly}<button class="btn btn-sm btn-primary ml-auto" disabled={busy} onclick={installCli}><Download size={14} /> {t('Install WP-CLI')}</button>{/if}
	</div>
{:else if session.isAdmin && cli?.installed}
	<p class="mb-3 text-xs muted">WP-CLI {cli.version}</p>
{/if}

<div class="card">
	<DataTable key="wordpress" rows={list} rowId={(w) => w.website_id} {columns} {filters} {bulk} search={(w) => [w.name, ...w.domains, w.owner, w.version]} placeholder={t('Search name or domain')}>
		{#snippet empty()}
			<Empty icon={Blocks} title={t('No WordPress sites')} text={t('Sites with wp-includes/version.php and wp-config.php in their web root appear here.')} />
		{/snippet}
		{#snippet row(w)}
			<td data-label={t('Website')}>
				<a class="font-medium link" href="/websites/{w.website_id}?tab=wordpress">{w.name}</a>
				{#if w.staging_of}<span class="pill pill-violet ml-1">{t('staging')}</span>{/if}
				<RoleBadge item={w} owner={w.owner} compact />
			</td>
			<td data-label={t('Domains')}>
				{#if w.domains[0]}<a class="inline-flex items-center gap-1 hover:underline" href="https://{w.domains[0]}" target="_blank" rel="noreferrer">{w.domains[0]} <ExternalLink size={11} class="text-zinc-400" /></a>{/if}
				{#if w.domains.length > 1}<span class="text-xs muted">+{w.domains.length - 1}</span>{/if}
			</td>
			<td data-label={t('WordPress')}><span class="pill pill-blue mono">{w.version}</span></td>
			<td data-label={t('Owner')} class="muted">{w.owner}</td>
			<td data-label={t('Status')}><span class="pill pill-dot {w.enabled === false ? 'pill-zinc' : 'pill-green'}">{w.enabled === false ? t('Disabled') : t('Enabled')}</span></td>
		{/snippet}
	</DataTable>
</div>
<p class="hint mt-2">{t('Open a site for its plugin and theme updates; select several sites to update them one after another.')}</p>

<Modal bind:open title={t('Update {n} WordPress sites', { n: targets.length })} size="lg">
	<div class="space-y-3 text-[13px]">
		<div class="rounded-md border border-sky-500/30 bg-sky-500/10 p-2.5 text-sky-800 dark:text-sky-200">
			{t('Sites are updated one after another. Each gets a backup (files and database) first and is restored automatically when it answers worse afterwards.')}
		</div>
		<div class="flex flex-wrap gap-1">{#each targets as w (w.website_id)}<span class="pill pill-zinc">{w.name}</span>{/each}</div>
		<div>
			<label class="label" for="bu-core">{t('Core')}</label>
			<select id="bu-core" class="select" bind:value={core}>
				<option value="none">{t('Leave as it is')}</option>
				<option value="minor">{t('Minor update only')}</option>
				<option value="latest">{t('Latest version')}</option>
			</select>
		</div>
		<Toggle bind:checked={plugins} label={t('All plugins with an update')} />
		<Toggle bind:checked={themes} label={t('All themes with an update')} />
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" disabled={busy || (core === 'none' && !plugins && !themes)} onclick={run}>{t('Back up and update')}</button>
	{/snippet}
</Modal>

<Modal open={!!result} title={t('Update result')} onclose={() => (result = null)} size="lg">
	{#if result}
		{#if result.error}<p class="mb-2 text-[13px] text-red-600 dark:text-red-400">{result.error}</p>{/if}
		<table class="w-full text-[13px]">
			<thead><tr class="text-left text-xs muted"><th class="py-1">{t('Website')}</th><th>{t('Result')}</th></tr></thead>
			<tbody>
				{#each result.sites as s (s.website_id)}
					<tr class="border-t border-zinc-200 dark:border-zinc-800">
						<td class="py-1">{nameOf(s.website_id)}</td>
						<td>
							{#if s.ok}<span class="pill pill-green">{t('updated')}</span>{:else if s.rolled_back}<span class="pill pill-amber">{t('restored from backup')}</span>{:else}<span class="pill pill-red">{t('failed')}</span>{/if}
							{#if s.error}<span class="ml-1 text-xs muted">{s.error}</span>{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="2" class="py-2 muted">{t('No site was updated.')}</td></tr>
				{/each}
			</tbody>
		</table>
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (result = null)}>{t('Close')}</button>{/snippet}
</Modal>
