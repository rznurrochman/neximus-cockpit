<script lang="ts">
	// Phase 12 F6 (admin): the DB-IP Lite country database used by country rules and analytics.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { GeoStatus } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { Globe, RefreshCw } from '@lucide/svelte';

	let geo = $state<GeoStatus | null>(null);
	let err = $state('');
	let busy = $state(false);

	async function load() {
		try {
			geo = await api.protection.geo();
			err = '';
		} catch (e) {
			err = String((e as Error)?.message ?? e);
		}
	}
	onMount(load);

	async function update() {
		busy = true;
		await runJob(() => api.protection.geoUpdate(), t('Update country data'));
		busy = false;
		load();
	}
	const n = (v: number | undefined) => (v ?? 0).toLocaleString();
</script>

<div class="card">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><Globe size={15} class="muted" />{t('Geo data')}</span>
		{#if geo}<span class="pill ml-auto {geo.available ? 'pill-green' : 'pill-amber'}">{geo.available ? t('Ready') : t('Not downloaded')}</span>{/if}
	</div>
	<div class="space-y-3 p-4 text-[13px]">
		<p class="muted">{t('IP address → country, for country rules on sites and for traffic analytics. Downloaded monthly by itself.')}</p>
		{#if err}<p class="text-[var(--red)]">{err}</p>
		{:else if geo}
			<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12.5px]">
				<dt class="muted">{t('Updated')}</dt><dd>{geo.updated_at ? `${ago(geo.updated_at)} (${date(geo.updated_at)})` : '—'}</dd>
				<dt class="muted">{t('Edition')}</dt><dd class="font-mono">{geo.source_month ?? '—'}</dd>
				<dt class="muted">{t('Ranges')}</dt><dd class="font-mono">IPv4 {n(geo.ranges_v4)} · IPv6 {n(geo.ranges_v6)}</dd>
				<dt class="muted">{t('Countries used by sites')}</dt><dd class="font-mono">{geo.countries_in_use?.length ? geo.countries_in_use.join(' ') : '—'}</dd>
				<dt class="muted">{t('Search engine lists')}</dt><dd>{geo.search_ranges ? t('{n} networks, {when}', { n: n(geo.search_ranges.prefixes), when: ago(geo.search_ranges.updated_at) }) : t('not downloaded')}</dd>
			</dl>
			<div class="flex flex-wrap items-center gap-2">
				<button class="btn" onclick={update} disabled={busy || session.readOnly}><RefreshCw size={14} /> {t('Update now')}</button>
				<span class="text-[11.5px] muted"><a class="link" href={geo.attribution?.url ?? 'https://db-ip.com'} target="_blank" rel="noreferrer">{geo.attribution?.text ?? 'IP Geolocation by DB-IP'}</a> · CC-BY 4.0</span>
			</div>
		{:else}<p class="muted">{t('Loading…')}</p>{/if}
	</div>
</div>
