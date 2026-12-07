<script lang="ts">
	// Uptime of one website/proxy: its automatic monitor (opt-out, notifications) and any manual monitors linked to it.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { UptimeMonitor } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { allowed, deniedHint } from '#lib/access.ts';
	import { statusLabel, statusPill, causeLabel, uptimeText, uptimeTone } from '#lib/uptime.ts';
	import Toggle from '#lib/components/Toggle.svelte';
	import Ticks from './Ticks.svelte';
	import HistoryChart from './HistoryChart.svelte';
	import { ArrowRight } from '@lucide/svelte';

	let { type, id }: { type: 'website' | 'proxy'; id: number } = $props();
	let list = $state<UptimeMonitor[] | null>(null);
	let busy = $state(false);

	async function load() {
		try {
			list = await api.uptime.list({ resource_type: type, resource_id: id });
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	$effect(() => {
		void type;
		void id;
		load();
	});
	const auto = $derived(list?.find((m) => m.auto) ?? null);
	const manual = $derived(list?.filter((m) => !m.auto) ?? []);

	async function set(m: UptimeMonitor, b: { enabled?: boolean; notify?: boolean }) {
		busy = true;
		try {
			await api.uptime.update(m.id, b);
			await load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
</script>

{#if !list}
	<div class="skeleton h-32"></div>
{:else if !auto && !manual.length}
	<p class="text-[13px] muted">{t('No monitor yet: enabled sites get one automatically within a minute.')}</p>
{:else}
	<div class="space-y-4">
		{#if auto}
			<div class="flex flex-wrap items-center gap-2 text-[13px]">
				<span class="pill pill-dot {statusPill(auto.status)}">{statusLabel(auto.status)}</span>
				{#if auto.status === 'down'}<span class="text-[var(--red)]">{causeLabel(auto.last_cause)}</span>{/if}
				<span class="font-mono muted break-all">{auto.target}</span>
				<span class="muted">· 24 h <span class="font-mono {uptimeTone(auto.uptime_24h)}">{uptimeText(auto.uptime_24h)}</span> · 30 d <span class="font-mono {uptimeTone(auto.uptime_30d)}">{uptimeText(auto.uptime_30d)}</span></span>
				{#if auto.last_check_at}<span class="muted" title={date(auto.last_check_at)}>· {ago(auto.last_check_at)}</span>{/if}
				<a class="link ml-auto inline-flex items-center gap-1" href="/uptime/{auto.id}">{t('Details')} <ArrowRight size={12} /></a>
			</div>
			<Ticks recent={auto.recent} />
			<div class="grid gap-3 sm:grid-cols-2">
				<Toggle checked={auto.enabled} disabled={busy || !allowed(auto, 'manager')} label={t('Monitor this site')} hint={allowed(auto, 'manager') ? t('Off = no checks and no alerts for this site.') : deniedHint(auto, 'manager')} onchange={(v: boolean) => set(auto!, { enabled: v })} />
				<Toggle checked={auto.notify} disabled={busy || !allowed(auto, 'manager')} label={t('Telegram notifications')} hint={t('A message when it goes down and when it recovers.')} onchange={(v: boolean) => set(auto!, { notify: v })} />
			</div>
			{#if auto.enabled}<HistoryChart id={auto.id} />{/if}
		{/if}
		{#if manual.length}
			<div>
				<div class="mb-1 text-[12px] muted">{t('Other monitors for this site')}</div>
				<ul class="space-y-1">
					{#each manual as m (m.id)}
						<li class="flex items-center gap-2 text-[13px]"><span class="pill pill-dot {statusPill(m.status)}">{statusLabel(m.status)}</span><a class="link" href="/uptime/{m.id}">{m.name}</a><span class="font-mono muted">{uptimeText(m.uptime_24h)}</span></li>
					{/each}
				</ul>
			</div>
		{/if}
	</div>
{/if}
