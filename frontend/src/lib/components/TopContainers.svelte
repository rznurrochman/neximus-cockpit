<script lang="ts">
	// Dashboard: the 5 containers using the most CPU or RAM right now (refreshed every 5 s).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import type { MonContainer } from '#lib/types.ts';
	import { bytes, pct } from '#lib/format.ts';
	import { liveMonitor, level } from '#lib/monitor.ts';

	let rows = $state<MonContainer[] | null>(null);
	let cores = $state(1);
	let by = $state<'cpu' | 'mem'>('cpu');
	let unavailable = $state<string | null>(null);
	onMount(() =>
		liveMonitor(
			(m) => {
				rows = m.containers ?? [];
				cores = m.host?.cores || 1;
				unavailable = m.metrics_unavailable || null;
			},
			() => (rows ??= [])
		)
	);
	const top = $derived(
		[...(rows ?? [])]
			.filter((c) => c.state === 'running')
			.sort((a, b) => (by === 'cpu' ? (b.cpu_pct ?? 0) - (a.cpu_pct ?? 0) : (b.mem_bytes ?? 0) - (a.mem_bytes ?? 0)))
			.slice(0, 5)
	);
	const maxVal = $derived(Math.max(1e-9, ...top.map((c) => (by === 'cpu' ? (c.cpu_pct ?? 0) : (c.mem_bytes ?? 0)))));
</script>

<div class="card">
	<div class="card-head">
		<span class="card-title">{t('Top 5 containers')}</span>
		<div class="flex items-center gap-2">
			<div class="inline-flex rounded-md border border-zinc-200 p-0.5 text-[11px] dark:border-zinc-700">
				<button class="rounded px-2 py-0.5 {by === 'cpu' ? 'bg-orange-500/15 text-orange-600 dark:text-orange-300' : 'muted'}" onclick={() => (by = 'cpu')}>CPU</button>
				<button class="rounded px-2 py-0.5 {by === 'mem' ? 'bg-orange-500/15 text-orange-600 dark:text-orange-300' : 'muted'}" onclick={() => (by = 'mem')}>RAM</button>
			</div>
			<a href="/docker/monitor" class="text-xs link">{t('Monitor')}</a>
		</div>
	</div>
	{#if rows === null}
		<div class="p-4 text-[13px] muted">{t('Loading…')}</div>
	{:else if unavailable}
		<div class="p-4 text-[13px]">
			<div class="font-medium text-amber-700 dark:text-amber-300">{t('Container metrics unavailable')}</div>
			<div class="muted">{t(unavailable)}</div>
		</div>
	{:else if !top.length}
		<div class="p-4 text-[13px] muted">{t('No running containers.')}</div>
	{:else}
		<ul class="space-y-2.5 p-4">
			{#each top as c (c.id)}
				{@const v = by === 'cpu' ? (c.cpu_pct ?? 0) : (c.mem_bytes ?? 0)}
				<li>
					<div class="mb-1 flex items-center justify-between gap-2 text-[13px]">
						<a class="truncate link" href="/docker/containers/{encodeURIComponent(c.id)}">{c.name}</a>
						<span class="font-mono text-xs tabular-nums {by === 'cpu' ? level((c.cpu_pct ?? 0) / ((c.cpu_limit_cores || cores) * 100) * 100) : level(c.mem_pct)}">
							{by === 'cpu' ? pct(c.cpu_pct) : bytes(c.mem_bytes)}
						</span>
					</div>
					<div class="h-1.5 overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
						<div class="h-full rounded-full {by === 'cpu' ? 'bg-orange-500' : 'bg-violet-500'}" style="width: {(v / maxVal) * 100}%"></div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
