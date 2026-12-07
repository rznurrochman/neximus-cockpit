<script lang="ts">
	// Detail of one reverse proxy: traffic analytics (F13), per-site protection (F6) and uptime. Settings stay in the list's edit dialog.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { ProxyHost } from '#lib/types.ts';
	import { allowed } from '#lib/access.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import AnalyticsPanel from '#lib/components/analytics/AnalyticsPanel.svelte';
	import ProtectionEditor from '#lib/components/security/ProtectionEditor.svelte';
	import ResourceUptime from '#lib/components/uptime/ResourceUptime.svelte';
	import { ExternalLink } from '@lucide/svelte';

	type Tab = 'analytics' | 'protection' | 'uptime';
	const id = $derived(Number(page.params.id));
	let p = $state<ProxyHost | null>(null);
	let tab = $state<Tab>((['analytics', 'protection', 'uptime'] as Tab[]).includes(page.url.searchParams.get('tab') as Tab) ? (page.url.searchParams.get('tab') as Tab) : 'analytics');

	onMount(async () => {
		try {
			p = await api.proxies.get(id);
		} catch (e) {
			toasts.error(e);
			goto('/proxies');
		}
	});
	function setTab(v: Tab) {
		tab = v;
		const u = new URL(page.url.href);
		u.searchParams.set('tab', v);
		goto(u.pathname + u.search, { replaceState: true }).catch(() => {});
	}
	const target = $derived(p ? (p.target_kind === 'container' ? `${p.container_name}:${p.container_port}` : `${p.scheme}://${p.upstream_host}:${p.upstream_port}`) : '');
</script>

<svelte:head><title>{p?.domains[0] ?? t('Reverse proxy')} · Cockpit</title></svelte:head>

{#if !p}
	<Loading />
{:else}
	<PageHeader title={p.domains[0] ?? p.name} subtitle={`→ ${target}`} back="/proxies">
		{#snippet actions()}
			<a class="btn" href="{p!.cert_id ? 'https' : 'http'}://{p!.domains[0]}" target="_blank" rel="noreferrer"><ExternalLink size={15} /> {t('Open')}</a>
		{/snippet}
	</PageHeader>
	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<span class="pill pill-dot {p.enabled ? 'pill-green' : 'pill-zinc'}">{p.enabled ? t('Enabled') : t('Disabled')}</span>
		{#if p.cert_id}<span class="pill pill-green">HTTPS · {p.cert_name}</span>{:else}<span class="pill pill-amber">{t('HTTP only')}</span>{/if}
		{#each p.domains.slice(1) as d (d)}<span class="pill pill-zinc">{d}</span>{/each}
		<span class="text-xs muted">{t('owner')} {p.owner}</span>
		<RoleBadge item={p} owner={p.owner} />
	</div>
	<div class="card">
		<div class="tabs px-2">
			{#each [['analytics', t('Analytics')], ['protection', t('Protection')], ['uptime', t('Uptime')]] as [k, l] (k)}
				<button class="tab {tab === k ? 'tab-active' : ''}" onclick={() => setTab(k as Tab)}>{l}</button>
			{/each}
		</div>
		<div class="p-4">
			{#if tab === 'analytics'}
				<AnalyticsPanel kind="proxy" id={p.id} name={p.name} />
			{:else if tab === 'protection'}
				<ProtectionEditor kind="proxy" id={p.id} site={p.name} canEdit={allowed(p, 'manager')} />
			{:else}
				<ResourceUptime type="proxy" id={p.id} />
			{/if}
		</div>
	</div>
{/if}
