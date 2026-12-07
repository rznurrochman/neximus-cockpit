<script lang="ts">
	import type { Range } from '#lib/types.ts';
	let { value = $bindable<Range>('24h'), options = ['1h', '6h', '24h', '7d', '30d'] as Range[] }: { value?: Range; options?: Range[] } = $props();
</script>

<div class="inline-flex rounded-md border border-zinc-200 p-0.5 dark:border-zinc-700" role="group">
	{#each options as o (o)}
		<button
			type="button"
			class="rounded px-2 py-0.5 text-[12px] tabular-nums {value === o ? 'bg-accent-500/15 font-medium text-accent-700 dark:text-accent-300' : 'muted hover:text-zinc-900 dark:hover:text-zinc-100'}"
			onclick={() => (value = o)}>{o}</button
		>
	{/each}
</div>
