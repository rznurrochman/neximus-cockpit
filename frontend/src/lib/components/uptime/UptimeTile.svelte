<script lang="ts">
	// Dashboard bento tile: monitors up/down and open incidents (what the caller can see).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, onDestroy } from 'svelte';
	import { api } from '#lib/api.ts';
	import type { UptimeSummary } from '#lib/types.ts';
	import { duration } from '#lib/format.ts';
	import { causeLabel } from '#lib/uptime.ts';
	import { HeartPulse, ArrowRight, CircleAlert } from '@lucide/svelte';

	let s = $state<UptimeSummary | null>(null);
	let failed = $state(false);
	let timer: ReturnType<typeof setInterval> | undefined;
	async function load() {
		try {
			s = await api.uptime.summary();
		} catch {
			failed = true;
		}
	}
	onMount(() => {
		load();
		timer = setInterval(() => document.visibilityState === 'visible' && load(), 60_000);
	});
	onDestroy(() => clearInterval(timer));
	const now = () => Math.floor(Date.now() / 1000);
</script>

{#if !failed}
	<section class="card t-uptime" aria-label={t('Uptime')}>
		<div class="th">
			<h2><HeartPulse size={15} class="muted" />{t('Uptime')}</h2>
			{#if s}<span class="pill {s.down ? 'pill-red' : 'pill-green'}">{s.down ? t('{n} down', { n: s.down }) : t('all up')}</span>{/if}
		</div>
		<div class="tb">
			{#if !s}
				<div class="skeleton h-16"></div>
			{:else}
				<div class="grid grid-cols-3 gap-2.5">
					<div class="st"><div class="n text-[var(--green)]">{s.up}</div><div class="l">{t('up')}</div></div>
					<div class="st"><div class="n {s.down ? 'text-[var(--red)]' : ''}">{s.down}</div><div class="l">{t('down')}</div></div>
					<div class="st"><div class="n">{s.paused + s.disabled + s.pending}</div><div class="l">{t('paused / off')}</div></div>
				</div>
				{#if s.open_incidents.length}
					<ul class="mt-3 space-y-1.5">
						{#each s.open_incidents.slice(0, 4) as i (i.id)}
							<li class="flex items-center gap-2 text-[12.5px]">
								<CircleAlert size={13} class="shrink-0 text-[var(--red)]" />
								<a class="min-w-0 truncate link" href="/uptime/{i.monitor_id}">{i.monitor_name}</a>
								<span class="ml-auto shrink-0 font-mono text-[11.5px] text-[var(--red)]" title={causeLabel(i.cause)}>{duration(Math.max(0, now() - i.started_at))}</span>
							</li>
						{/each}
					</ul>
				{:else}
					<p class="mt-3 text-[13px] muted">{s.total ? t('No open incidents.') : t('Monitors appear here once your sites are checked.')}</p>
				{/if}
				<a href="/uptime" class="mt-2 inline-flex items-center gap-1 text-xs link">{t('Open uptime')} <ArrowRight size={12} /></a>
			{/if}
		</div>
	</section>
{/if}

<style>
	.th {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 10px;
		padding: 14px 16px 0;
	}
	.th h2 {
		display: flex;
		align-items: center;
		gap: 8px;
		margin: 0;
		font-size: 13px;
		font-weight: 600;
	}
	.tb {
		padding: 14px 16px 16px;
	}
	.st {
		padding: 10px 12px;
		border-radius: 12px;
		background: var(--surface-2);
		border: 1px solid var(--border);
		min-width: 0;
	}
	.st .n {
		font: 700 17px var(--font-mono);
	}
	.st .l {
		font-size: 12px;
		color: var(--muted);
	}
</style>
