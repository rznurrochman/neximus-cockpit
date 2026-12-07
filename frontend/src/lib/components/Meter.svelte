<script lang="ts">
	let { pct }: { pct: number } = $props();
	const color = $derived(pct >= 90 ? 'bg-red-500' : pct >= 75 ? 'bg-amber-500' : 'bg-gradient-to-r from-orange-500 to-amber-400');
</script>

<div class="h-1.5 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
	<div class="h-full rounded-full {color} transition-[width] duration-500" style="width: {Math.min(100, Math.max(0, pct))}%"></div>
</div>
