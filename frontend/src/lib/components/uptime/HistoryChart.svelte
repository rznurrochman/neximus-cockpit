<script lang="ts">
	// Uptime strip + latency chart of one monitor for 24 h / 7 d / 30 d / 90 d.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import type { MonitorHistory, MonitorRange } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import LineChart from '#lib/components/LineChart.svelte';
	import { uptimeText, uptimeTone } from '#lib/uptime.ts';

	let { id }: { id: number } = $props();
	let range = $state<MonitorRange>('24h');
	let h = $state<MonitorHistory | null>(null);
	let err = $state('');

	$effect(() => {
		const r = range;
		const i = id;
		h = null;
		err = '';
		api.uptime
			.history(i, r)
			.then((x) => (h = x))
			.catch((e) => (err = e instanceof Error ? e.message : String(e)));
	});

	const pts = $derived(h?.points ?? []);
	const total = $derived.by(() => {
		let c = 0,
			ok = 0;
		for (const p of pts) {
			c += p.checks;
			ok += p.ok;
		}
		return c ? (ok / c) * 100 : null;
	});
	// at most ~120 bars in the strip
	const strip = $derived.by(() => {
		const n = Math.max(1, Math.ceil(pts.length / 120));
		const out: { t: number; uptime: number | null }[] = [];
		for (let i = 0; i < pts.length; i += n) {
			const g = pts.slice(i, i + n);
			const c = g.reduce((a, p) => a + p.checks, 0);
			const ok = g.reduce((a, p) => a + p.ok, 0);
			out.push({ t: g[0].t, uptime: c ? (ok / c) * 100 : null });
		}
		return out;
	});
	const color = (u: number | null) => (u === null ? 'var(--border)' : u >= 99.9 ? 'var(--green)' : u >= 95 ? 'var(--amber)' : 'var(--red)');
</script>

<div class="space-y-3">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="text-[13px]">
			{t('Uptime')}: <span class="font-mono font-semibold {uptimeTone(total)}">{uptimeText(total)}</span>
		</div>
		<div class="inline-flex rounded-md border p-0.5" style="border-color: var(--border)" role="group" aria-label={t('Range')}>
			{#each ['24h', '7d', '30d', '90d'] as r (r)}
				<button type="button" class="rounded px-2 py-0.5 font-mono text-[12px] {range === r ? 'chip-on' : 'muted'}" aria-pressed={range === r} onclick={() => (range = r as MonitorRange)}>{r}</button>
			{/each}
		</div>
	</div>
	{#if err}
		<p class="text-[13px] text-[var(--red)]">{err}</p>
	{:else if !h}
		<div class="skeleton h-40"></div>
	{:else if !pts.length}
		<p class="text-[13px] muted">{t('No checks in this period yet.')}</p>
	{:else}
		<div class="flex h-7 items-stretch gap-px" role="img" aria-label={t('Uptime per period')}>
			{#each strip as s (s.t)}
				<span class="min-w-[2px] flex-1 rounded-[1px]" style="background: {color(s.uptime)}" title="{date(s.t)} · {uptimeText(s.uptime)}"></span>
			{/each}
		</div>
		<div>
			<div class="mb-1 text-[12px] muted">{t('Response time (ms)')}</div>
			<LineChart times={pts.map((p) => p.t)} lines={[{ label: t('Response time'), color: 'var(--accent)', values: pts.map((p) => p.avg_ms ?? 0), fill: true }]} height={150} format={(v) => `${Math.round(v)} ms`} />
		</div>
	{/if}
</div>
