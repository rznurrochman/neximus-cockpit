<script lang="ts">
	// Time-series lines (SVG, no library): shared x axis, auto y scale, hover crosshair with values.
	import { i18n } from '#lib/i18n.svelte.ts';

	export type Line = { label: string; color: string; values: number[]; fill?: boolean };
	let {
		times,
		lines,
		height = 160,
		max = 0,
		format = (v: number) => v.toFixed(1)
	}: { times: number[]; lines: Line[]; height?: number; max?: number; format?: (v: number) => string } = $props();

	const W = 600;
	const PAD = { l: 4, r: 4, t: 8, b: 18 };
	let hover = $state<number | null>(null);
	let svg: SVGSVGElement | undefined = $state();

	const n = $derived(times.length);
	const top = $derived(max || Math.max(1e-9, ...lines.flatMap((l) => l.values)) * 1.1);
	const x = (i: number) => PAD.l + (n > 1 ? (i / (n - 1)) * (W - PAD.l - PAD.r) : 0);
	const y = (v: number) => PAD.t + (1 - Math.min(v, top) / top) * (height - PAD.t - PAD.b);
	const paths = $derived(
		lines.map((l) => {
			if (n < 2) return { ...l, d: '', area: '' };
			const d = l.values.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v || 0).toFixed(1)}`).join(' ');
			const area = `${d} L${x(n - 1).toFixed(1)},${height - PAD.b} L${x(0).toFixed(1)},${height - PAD.b} Z`;
			return { ...l, d, area };
		})
	);
	const span = $derived(n > 1 ? times[n - 1] - times[0] : 0);
	const tick = (ts: number) =>
		new Date(ts * 1000).toLocaleString(i18n.locale, span > 2 * 86400 ? { month: 'short', day: 'numeric' } : { hour: '2-digit', minute: '2-digit' });
	// distinct indexes: with 2 points the middle equals the first (keyed each needs unique keys)
	const ticks = $derived(n > 1 ? [...new Set([0, Math.floor((n - 1) / 2), n - 1])] : []);

	function move(e: PointerEvent) {
		if (!svg || n < 2) return;
		const r = svg.getBoundingClientRect();
		const px = ((e.clientX - r.left) / r.width) * W;
		hover = Math.max(0, Math.min(n - 1, Math.round(((px - PAD.l) / (W - PAD.l - PAD.r)) * (n - 1))));
	}
</script>

<div class="relative">
	<svg bind:this={svg} viewBox="0 0 {W} {height}" preserveAspectRatio="none" class="w-full" style="height: {height}px" role="img" aria-label={lines.map((l) => l.label).join(', ')} onpointermove={move} onpointerleave={() => (hover = null)}>
		{#each [0.25, 0.5, 0.75] as g (g)}
			<line x1={PAD.l} x2={W - PAD.r} y1={PAD.t + g * (height - PAD.t - PAD.b)} y2={PAD.t + g * (height - PAD.t - PAD.b)} class="stroke-zinc-200 dark:stroke-zinc-800" stroke-width="1" vector-effect="non-scaling-stroke" />
		{/each}
		{#each paths as p (p.label)}
			{#if p.fill}<path d={p.area} style="fill: {p.color}" fill-opacity="0.12" />{/if}
			<path d={p.d} fill="none" style="stroke: {p.color}" stroke-width="1.6" vector-effect="non-scaling-stroke" stroke-linejoin="round" />
		{/each}
		{#if hover !== null}
			<line x1={x(hover)} x2={x(hover)} y1={PAD.t} y2={height - PAD.b} class="stroke-zinc-400 dark:stroke-zinc-500" stroke-width="1" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" />
		{/if}
	</svg>
	<div class="pointer-events-none absolute inset-x-0 bottom-0 flex justify-between px-1 text-[10px] muted">
		{#each ticks as i (i)}<span>{tick(times[i])}</span>{/each}
	</div>
	<div class="pointer-events-none absolute top-1 right-1 text-[10px] muted">{format(top / 1.1)}</div>
	{#if hover !== null && n}
		<div class="pointer-events-none absolute top-1 left-1 rounded border border-zinc-200 bg-white/95 px-2 py-1 text-[11px] shadow-sm dark:border-zinc-700 dark:bg-zinc-900/95">
			<div class="muted">{new Date(times[hover] * 1000).toLocaleString(i18n.locale, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</div>
			{#each lines as l (l.label)}
				<div class="flex items-center gap-1.5"><span class="h-2 w-2 rounded-full" style="background: {l.color}"></span>{l.label}: <b class="tabular-nums">{format(l.values[hover] ?? 0)}</b></div>
			{/each}
		</div>
	{/if}
</div>
<div class="mt-1 flex flex-wrap gap-3 text-[11px] muted">
	{#each lines as l (l.label)}<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-full" style="background: {l.color}"></span>{l.label}</span>{/each}
</div>
