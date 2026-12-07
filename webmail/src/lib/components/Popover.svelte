<script lang="ts">
	// Small anchored menu: closes on outside click / Escape. `align` picks the edge it hugs.
	import type { Snippet } from 'svelte';
	let {
		open = $bindable(false),
		align = 'left',
		up = false,
		children,
		cls = ''
	}: { open: boolean; align?: 'left' | 'right'; up?: boolean; children: Snippet; cls?: string } = $props();
	let el: HTMLDivElement | undefined = $state();

	$effect(() => {
		if (!open) return;
		const down = (e: PointerEvent) => {
			const host = el?.parentElement;
			if (host && !host.contains(e.target as Node)) open = false;
		};
		const key = (e: KeyboardEvent) => e.key === 'Escape' && ((open = false), e.stopPropagation());
		setTimeout(() => document.addEventListener('pointerdown', down), 0);
		document.addEventListener('keydown', key, true);
		return () => {
			document.removeEventListener('pointerdown', down);
			document.removeEventListener('keydown', key, true);
		};
	});
</script>

{#if open}
	<div bind:this={el} class="menu {align === 'right' ? 'right-0' : 'left-0'} {up ? 'bottom-full mb-1' : 'top-full mt-1'} {cls}" role="menu" tabindex="-1">
		{@render children()}
	</div>
{/if}
