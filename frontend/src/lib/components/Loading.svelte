<script lang="ts">
	let { rows = 5 }: { rows?: number } = $props();
</script>

<div class="space-y-2 p-4">
	{#each Array(rows) as _, i (i)}
		<div class="flex items-center gap-3">
			<div class="skeleton h-4 w-1/4"></div>
			<div class="skeleton h-4 flex-1"></div>
			<div class="skeleton h-4 w-16"></div>
		</div>
	{/each}
</div>
