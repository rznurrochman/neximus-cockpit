<script lang="ts">
	// Brand glyph (docs/mockups/icons/monochrome.svg): "N" inside a cockpit dial, live dot at the end of the dial.
	// tile=true draws the lime tile with dark ink (rail, login); otherwise the glyph uses currentColor.
	let { size = 38, tile = false, class: cls = '' }: { size?: number; tile?: boolean; class?: string } = $props();
</script>

{#if tile}
	<span class="logo-tile {cls}" style="width: {size}px; height: {size}px; border-radius: {Math.round(size * 0.29)}px" aria-hidden="true">
		<svg viewBox="0 0 512 512" width={Math.round(size * 0.78)} height={Math.round(size * 0.78)}>
			<path d="M96 236a160 160 0 0 1 320 0" fill="none" stroke="currentColor" stroke-opacity=".28" stroke-width="22" stroke-linecap="round" />
			<path d="M168 400V184l176 216V184" fill="none" stroke="currentColor" stroke-width="58" stroke-linecap="round" stroke-linejoin="round" />
			<circle cx="416" cy="236" r="32" fill="currentColor" />
		</svg>
	</span>
{:else}
	<svg class={cls} viewBox="0 0 512 512" width={size} height={size} aria-hidden="true">
		<path d="M96 236a160 160 0 0 1 320 0" fill="none" stroke="currentColor" stroke-opacity=".28" stroke-width="22" stroke-linecap="round" />
		<path d="M168 400V184l176 216V184" fill="none" stroke="currentColor" stroke-width="58" stroke-linecap="round" stroke-linejoin="round" />
		<circle cx="416" cy="236" r="32" fill="currentColor" />
	</svg>
{/if}

<style>
	.logo-tile {
		display: inline-grid;
		place-items: center;
		flex: none;
		background: #a3e635;
		color: #0c1204;
		box-shadow: 0 0 0 4px var(--accent-soft);
	}
</style>
