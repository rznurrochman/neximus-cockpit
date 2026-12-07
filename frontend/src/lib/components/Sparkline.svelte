<script lang="ts">
	// Tiny SVG area chart; values scaled to max (or the given max).
	let { values, max = 0, height = 36, color = 'currentColor' }: { values: number[]; max?: number; height?: number; color?: string } = $props();
	const W = 120;
	const path = $derived.by(() => {
		if (values.length < 2) return { line: '', area: '' };
		const m = max || Math.max(...values, 1);
		const step = W / (values.length - 1);
		const pts = values.map((v, i) => [i * step, height - (Math.min(v, m) / m) * (height - 2) - 1]);
		const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
		return { line, area: `${line} L${W},${height} L0,${height} Z` };
	});
</script>

<svg viewBox="0 0 {W} {height}" preserveAspectRatio="none" class="h-full w-full" style="color: {color}" aria-hidden="true">
	{#if path.line}
		<path d={path.area} fill="currentColor" fill-opacity="0.12" />
		<path d={path.line} fill="none" stroke="currentColor" stroke-width="1.5" vector-effect="non-scaling-stroke" stroke-linejoin="round" />
	{/if}
</svg>
