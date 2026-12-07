<script lang="ts">
	// Compact uptime state of an (auto) monitor, linking to its detail page. Used in the Websites/Proxies lists.
	import { t } from '#lib/i18n.svelte.ts';
	import type { UptimeMonitor } from '#lib/types.ts';
	import { statusLabel, causeLabel, uptimeText } from '#lib/uptime.ts';
	let { m }: { m: UptimeMonitor | null | undefined } = $props();
	const tone = $derived(!m ? '' : m.status === 'up' ? 'pill-green' : m.status === 'down' ? 'pill-red' : m.status === 'paused' ? 'pill-amber' : 'pill-zinc');
	const title = $derived(
		!m ? '' : [t('Uptime') + ': ' + statusLabel(m.status), m.uptime_24h !== null ? `24 h ${uptimeText(m.uptime_24h)}` : '', m.status === 'down' ? causeLabel(m.last_cause) : ''].filter(Boolean).join(' · ')
	);
</script>

{#if m && !m.enabled}
	<a href="/uptime/{m.id}" class="pill pill-zinc ml-1 text-[10.5px]" title={t('Uptime monitoring is off for this item')}>{t('uptime off')}</a>
{:else if m && m.status !== 'disabled'}
	<a href="/uptime/{m.id}" class="pill pill-dot {tone} ml-1 font-mono text-[10.5px]" {title} aria-label={title}>
		{m.status === 'up' || m.status === 'down' ? uptimeText(m.uptime_24h) : statusLabel(m.status)}
	</a>
{/if}
