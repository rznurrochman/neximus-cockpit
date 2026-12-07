<script lang="ts">
	// Stacked bars over time or categories (SVG, no library), with a hover readout.
	export type Stack = { label: string; color: string; values: number[] };
	let {
		labels,
		stacks,
		height = 140,
		format = (v: number) => String(Math.round(v))
	}: { labels: string[]; stacks: Stack[]; height?: number; format?: (v: number) => string } = $props();

	const W = 600;
	const B = 16;
	let hover = $state<number | null>(null);
	const n = $derived(labels.length);
	const totals = $derived(labels.map((_, i) => stacks.reduce((s, st) => s + (st.values[i] || 0), 0)));
	const top = $derived(Math.max(1, ...totals));
	const bw = $derived(n ? W / n : W);
	const bars = $derived(
		labels.map((_, i) => {
			let acc = 0;
			return stacks.map((st) => {
				const v = st.values[i] || 0;
				const h = (v / top) * (height - B - 4);
				const y = height - B - acc - h;
				acc += h;
				return { color: st.color, y, h };
			});
		})
	);
	const every = $derived(Math.max(1, Math.ceil(n / 8)));
</script>

<div class="relative">
	<svg viewBox="0 0 {W} {height}" preserveAspectRatio="none" class="w-full" style="height: {height}px" role="img" aria-label={stacks.map((s) => s.label).join(', ')} onpointerleave={() => (hover = null)}>
		{#each bars as segs, i (i)}
			<g role="presentation" onpointerenter={() => (hover = i)}>
				<rect x={i * bw} y="0" width={bw} height={height - B} fill="transparent" />
				{#each segs as s, k (k)}
					{#if s.h > 0}<rect x={i * bw + bw * 0.15} y={s.y} width={bw * 0.7} height={s.h} style="fill: {s.color}" rx="1" opacity={hover === null || hover === i ? 1 : 0.55} />{/if}
				{/each}
			</g>
		{/each}
	</svg>
	<div class="pointer-events-none absolute inset-x-0 bottom-0 flex text-[10px] muted">
		{#each labels as l, i (i)}<span class="flex-1 truncate text-center">{i % every === 0 ? l : ''}</span>{/each}
	</div>
	{#if hover !== null}
		<div class="pointer-events-none absolute top-1 left-1 rounded border border-zinc-200 bg-white/95 px-2 py-1 text-[11px] shadow-sm dark:border-zinc-700 dark:bg-zinc-900/95">
			<div class="muted">{labels[hover]}</div>
			{#each stacks as s (s.label)}
				<div class="flex items-center gap-1.5"><span class="h-2 w-2 rounded-sm" style="background: {s.color}"></span>{s.label}: <b class="tabular-nums">{format(s.values[hover] || 0)}</b></div>
			{/each}
		</div>
	{/if}
</div>
{#if stacks.length > 1}
	<div class="mt-1 flex flex-wrap gap-3 text-[11px] muted">
		{#each stacks as s (s.label)}<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-sm" style="background: {s.color}"></span>{s.label}</span>{/each}
	</div>
{/if}
