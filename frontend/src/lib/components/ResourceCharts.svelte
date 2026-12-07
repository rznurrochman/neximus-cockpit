<script lang="ts">
	// Resource history of one container or a whole stack: CPU, RAM (with its limit), disk I/O, network.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import type { Range, ResourcePoint } from '#lib/types.ts';
	import { bytes, rate } from '#lib/format.ts';
	import LineChart from './LineChart.svelte';
	import RangeSelect from './RangeSelect.svelte';

	let { kind = 'container', name }: { kind?: 'container' | 'stack'; name: string } = $props();
	let range = $state<Range>('6h');
	let pts = $state<ResourcePoint[] | null>(null);
	$effect(() => {
		const r = range;
		const n = name;
		pts = null;
		(kind === 'stack' ? api.metrics.stack(n, r) : api.metrics.container(n, r))
			.then((d) => (pts = d.points ?? []))
			.catch(() => (pts = []));
	});
	const times = $derived(pts?.map((p) => p.t) ?? []);
	const num = (v: number | null | undefined) => (typeof v === 'number' && isFinite(v) ? v : 0);
	const hasLimit = $derived((pts ?? []).some((p) => num(p.mem_limit) > 0));
	const hasNet = $derived((pts ?? []).some((p) => p.net_rx !== null && p.net_rx !== undefined));
</script>

<div class="mb-3 flex flex-wrap items-center justify-between gap-2">
	<div class="text-[13px] font-medium">{kind === 'stack' ? t('Stack resources') : t('Resources')}</div>
	<RangeSelect bind:value={range} />
</div>
{#if pts && pts.length > 1}
	<div class="grid gap-4 md:grid-cols-2">
		<div class="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
			<div class="mb-1 text-xs muted">{t('CPU')} <span class="text-[10px]">(100 % = 1 core)</span></div>
			<LineChart {times} format={(v) => `${v.toFixed(1)}%`} lines={[{ label: t('CPU'), color: 'var(--accent)', values: pts.map((p) => num(p.cpu)), fill: true }]} />
		</div>
		<div class="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
			<div class="mb-1 flex gap-3 text-xs muted"><span>{t('RAM')}</span>{#if hasLimit}<span class="text-zinc-400">— {t('limit')}</span>{/if}</div>
			<LineChart
				{times}
				format={(v) => bytes(v)}
				lines={[
					{ label: t('RAM'), color: 'var(--violet)', values: pts.map((p) => num(p.mem)), fill: true },
					...(hasLimit ? [{ label: t('Limit'), color: 'var(--faint)', values: pts.map((p) => num(p.mem_limit)) }] : [])
				]}
			/>
		</div>
		<div class="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
			<div class="mb-1 flex gap-3 text-xs muted"><span class="text-sky-500">{t('read')}</span><span class="text-emerald-500">{t('write')}</span> · {t('Disk I/O')}</div>
			<LineChart
				{times}
				format={(v) => rate(v)}
				lines={[
					{ label: t('read'), color: 'var(--cyan)', values: pts.map((p) => num(p.disk_read)) },
					{ label: t('write'), color: 'var(--green)', values: pts.map((p) => num(p.disk_write)) }
				]}
			/>
		</div>
		<div class="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
			<div class="mb-1 flex gap-3 text-xs muted"><span class="text-cyan-500">↓ rx</span><span class="text-orange-400">↑ tx</span> · {t('Network')}</div>
			{#if hasNet}
				<LineChart
					{times}
					format={(v) => rate(v)}
					lines={[
						{ label: 'rx', color: 'var(--cyan)', values: pts.map((p) => num(p.net_rx)) },
						{ label: 'tx', color: 'var(--accent)', values: pts.map((p) => num(p.net_tx)) }
					]}
				/>
			{:else}<p class="py-10 text-center text-[13px] muted">{t('No per-container network data (host network).')}</p>{/if}
		</div>
	</div>
{:else}
	<p class="text-[13px] muted">{pts === null ? t('Loading…') : t('History is recorded every minute; charts appear after a few minutes.')}</p>
{/if}
