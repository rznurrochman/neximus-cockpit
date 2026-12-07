<script lang="ts">
	// Logs system (phase 11): logs explorer, panel audit and (admin) pattern alerts.
	import { t } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { LogSource } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import LogExplorer from '#lib/components/logs/LogExplorer.svelte';
	import Loading from '#lib/components/Loading.svelte';

	type Tab = 'logs' | 'audit' | 'alerts';
	const tabs = $derived<[Tab, string][]>([['logs', t('Logs')], ['audit', t('Audit')], ...(session.isAdmin ? ([['alerts', t('Alerts')]] as [Tab, string][]) : [])]);
	const tab = $derived<Tab>(((): Tab => {
		const v = page.url.searchParams.get('tab');
		return v === 'audit' || (v === 'alerts' && session.isAdmin) ? v : 'logs';
	})());

	// the alerts editor needs the source list too
	let sources = $state<LogSource[] | null>(null);
	onMount(() => {
		if (session.isAdmin) api.logs.sources().then((s) => (sources = s)).catch(() => (sources = []));
	});

	function setTab(k: Tab) {
		const p = new URLSearchParams(k === 'logs' ? page.url.search : '');
		if (k === 'logs') p.delete('tab');
		else p.set('tab', k);
		const qs = p.toString();
		goto(`/logs${qs ? '?' + qs : ''}`, { replaceState: true });
	}
	// heavy tabs load on demand
	const audit = () => import('#lib/components/logs/AuditTab.svelte');
	const alerts = () => import('#lib/components/logs/AlertsTab.svelte');
</script>

<svelte:head><title>{t('Logs · Cockpit')}</title></svelte:head>

<PageHeader title={t('Logs')} subtitle={session.isAdmin ? t('Services, system files, websites, containers and the panel audit in one place') : t('Logs of your websites and containers')} />

<div class="tabs mb-4" role="tablist">
	{#each tabs as [k, l] (k)}
		<button class="tab {tab === k ? 'tab-active' : ''}" role="tab" aria-selected={tab === k} onclick={() => setTab(k)}>{l}</button>
	{/each}
</div>

{#if tab === 'logs'}
	<LogExplorer />
{:else if tab === 'audit'}
	{#await audit()}<Loading />{:then m}<m.default />{/await}
{:else if tab === 'alerts'}
	{#await alerts()}<Loading />{:then m}<m.default {sources} />{/await}
{/if}
