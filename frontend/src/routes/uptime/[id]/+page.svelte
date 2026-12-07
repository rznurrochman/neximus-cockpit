<script lang="ts">
	// Phase 12 F2: one monitor — state, last checks, uptime/latency history and its incidents.
	import { t } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { Incident, UptimeMonitor } from '#lib/types.ts';
	import { ago, date, duration } from '#lib/format.ts';
	import { allowed, deniedHint } from '#lib/access.ts';
	import { statusLabel, statusPill, causeLabel, kindLabel, uptimeText, uptimeTone } from '#lib/uptime.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import Ticks from '#lib/components/uptime/Ticks.svelte';
	import HistoryChart from '#lib/components/uptime/HistoryChart.svelte';
	import MonitorDialog from '#lib/components/uptime/MonitorDialog.svelte';
	import { Pause, Play, Zap, Pencil, Trash2, ExternalLink } from '@lucide/svelte';

	const id = $derived(Number(page.params.id));
	let m = $state<UptimeMonitor | null>(null);
	let incidents = $state<Incident[] | null>(null);
	let dlg = $state(false);
	let busy = $state(false);

	async function load() {
		try {
			m = await api.uptime.get(id);
		} catch (e) {
			toasts.error(e);
			goto('/uptime');
		}
		try {
			incidents = await api.uptime.incidents({ monitor_id: id, limit: 50 });
		} catch {
			incidents = [];
		}
	}
	$effect(() => {
		void id;
		load();
	});

	const canEdit = $derived(!!m && allowed(m, m.auto ? 'manager' : 'owner'));
	const canOperate = $derived(!!m && allowed(m, m.auto ? 'operator' : 'owner'));
	const resourceHref = $derived(m?.resource_type === 'website' ? `/websites/${m.resource_id}` : m?.resource_type === 'proxy' ? `/proxies?q=${encodeURIComponent(m.resource_name ?? '')}` : null);

	async function act(fn: () => Promise<unknown>) {
		busy = true;
		try {
			await fn();
			await load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	async function pause() {
		const v = await dialogs.prompt({ title: t('Pause {name}', { name: m!.name }), label: t('Minutes (empty = until resumed)'), confirm: t('Pause') });
		if (v === null) return;
		act(() => api.uptime.pause(id, v.trim() ? Number(v) : undefined));
	}
	async function check() {
		try {
			const r = await api.uptime.check(id);
			if (r.ok) toasts.ok(t('{name}: OK in {ms} ms', { name: m!.name, ms: r.latency_ms ?? '—' }));
			else toasts.push('error', `${causeLabel(r.cause) || t('failed')}${r.error ? ' — ' + r.error : ''}`);
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove() {
		if (!(await dialogs.confirm({ title: t('Delete {name}?', { name: m!.name }), body: t('Its history and incidents are deleted too.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.uptime.remove(id);
			goto('/uptime');
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<svelte:head><title>{m?.name ?? t('Monitor')} · {t('Uptime')}</title></svelte:head>

{#if !m}
	<Loading />
{:else}
	<PageHeader title={m.name} subtitle={m.auto ? t('Automatic monitor') : kindLabel(m.kind)} back="/uptime">
		{#snippet actions()}
			<button class="btn" onclick={check} disabled={!canOperate} title={deniedHint(m, m!.auto ? 'operator' : 'owner')}><Zap size={15} /> {t('Check now')}</button>
			{#if m!.status === 'paused'}
				<button class="btn" disabled={busy || !canOperate} onclick={() => act(() => api.uptime.resume(id))}><Play size={15} /> {t('Resume')}</button>
			{:else}
				<button class="btn" disabled={busy || !canOperate || m!.status === 'disabled'} onclick={pause}><Pause size={15} /> {t('Pause')}</button>
			{/if}
			<button class="btn" disabled={!canEdit} title={deniedHint(m, m!.auto ? 'manager' : 'owner')} onclick={() => (dlg = true)}><Pencil size={15} /> {t('Edit')}</button>
			{#if !m!.auto}<button class="btn btn-danger" disabled={!canEdit} onclick={remove}><Trash2 size={15} /> {t('Delete')}</button>{/if}
		{/snippet}
	</PageHeader>

	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<span class="pill pill-dot {statusPill(m.status)}">{statusLabel(m.status)}</span>
		{#if m.status === 'down' && m.last_cause}<span class="text-[var(--red)]">{causeLabel(m.last_cause)}</span>{/if}
		<span class="font-mono muted break-all">{m.target}{m.port && m.kind !== 'http' ? `:${m.port}` : ''}</span>
		{#if m.kind === 'http'}<a class="link inline-flex items-center gap-1" href={m.target} target="_blank" rel="noreferrer noopener">{t('Open')} <ExternalLink size={11} /></a>{/if}
		{#if resourceHref}<a class="link" href={resourceHref}>{m.resource_type === 'website' ? t('Website') : t('Reverse proxy')}: {m.resource_name}</a>{/if}
		{#if m.paused_until}<span class="pill pill-amber">{t('Paused until {d}', { d: date(m.paused_until) })}</span>{/if}
	</div>

	<div class="grid grid-cols-1 gap-3 lg:grid-cols-3">
		<div class="card space-y-3 p-4 lg:col-span-2">
			<div class="card-title">{t('History')}</div>
			<HistoryChart {id} />
		</div>
		<div class="card space-y-3 p-4">
			<div class="card-title">{t('Now')}</div>
			<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
				<dt class="muted">{t('24 h')}</dt><dd class="font-mono {uptimeTone(m.uptime_24h)}">{uptimeText(m.uptime_24h)}</dd>
				<dt class="muted">{t('30 days')}</dt><dd class="font-mono {uptimeTone(m.uptime_30d)}">{uptimeText(m.uptime_30d)}</dd>
				<dt class="muted">{t('Response')}</dt><dd class="font-mono">{m.last_latency_ms != null ? `${m.last_latency_ms} ms` : '—'}</dd>
				<dt class="muted">{m.kind === 'cert' ? t('Days left') : t('HTTP status')}</dt><dd class="font-mono">{m.last_status ?? '—'}</dd>
				<dt class="muted">{t('Last check')}</dt><dd title={date(m.last_check_at)}>{m.last_check_at ? ago(m.last_check_at) : '—'}</dd>
				<dt class="muted">{t('Interval')}</dt><dd>{duration(m.interval_s)}</dd>
				{#if m.kind === 'http'}<dt class="muted">{t('Expected status')}</dt><dd class="font-mono">{m.expect_status ?? '—'}</dd>{/if}
				{#if m.keyword}<dt class="muted">{t('Keyword')}</dt><dd class="break-all">{m.keyword}</dd>{/if}
				<dt class="muted">{t('Owner')}</dt><dd>{m.owner}</dd>
			</dl>
			{#if m.last_error}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 font-mono text-[12px] break-all">{m.last_error}</div>{/if}
			<div>
				<div class="mb-1 text-[12px] muted">{t('Last checks')}</div>
				<Ticks recent={m.recent} />
			</div>
			<Toggle checked={m.enabled} disabled={!canEdit || busy} label={m.auto ? t('Monitor this site') : t('Enabled')} hint={m.auto ? t('Off = no checks and no alerts for this site.') : ''} onchange={(v: boolean) => act(() => api.uptime.update(id, { enabled: v }))} />
			<Toggle checked={m.notify} disabled={!canEdit || busy} label={t('Telegram notifications')} onchange={(v: boolean) => act(() => api.uptime.update(id, { notify: v }))} />
		</div>
	</div>

	<div class="card mt-3">
		<div class="card-head"><span class="card-title">{t('Incidents')}</span></div>
		<ul class="divide-y" style="border-color: var(--border)">
			{#each incidents ?? [] as i (i.id)}
				<li class="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-[13px]">
					{#if i.ended_at}<span class="pill pill-green">{t('Resolved')}</span>{:else}<span class="pill pill-dot pill-red">{t('Ongoing')}</span>{/if}
					<span class="muted">{date(i.started_at)}</span>
					<span class="font-mono">{duration(i.duration_s ?? Math.max(0, Math.floor(Date.now() / 1000) - i.started_at))}</span>
					<span title={i.error ?? ''}>{causeLabel(i.cause)}</span>
				</li>
			{:else}
				<li class="px-4 py-3 text-[13px] muted">{incidents ? t('No incidents') : '…'}</li>
			{/each}
		</ul>
	</div>

	<MonitorDialog bind:open={dlg} monitor={m} onsaved={() => load()} />
{/if}
