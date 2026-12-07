<script lang="ts">
	let {
		checked = $bindable(false),
		label = '',
		hint = '',
		disabled = false,
		onchange
	}: { checked?: boolean; label?: string; hint?: string; disabled?: boolean; onchange?: (v: boolean) => void } = $props();
</script>

<label class="flex cursor-pointer items-start gap-2.5 select-none {disabled ? 'opacity-60' : ''}">
	<span class="relative mt-0.5 inline-flex shrink-0">
		<input
			type="checkbox"
			class="peer sr-only"
			bind:checked
			{disabled}
			onchange={() => onchange?.(checked)}
		/>
		<span class="h-[18px] w-8 rounded-full bg-zinc-300 transition-colors peer-checked:bg-accent-600 peer-focus-visible:ring-2 peer-focus-visible:ring-accent-500/40 dark:bg-zinc-700"></span>
		<span class="absolute top-[2px] left-[2px] h-[14px] w-[14px] rounded-full bg-white shadow transition-transform peer-checked:translate-x-[14px]"></span>
	</span>
	{#if label || hint}
		<span class="min-w-0">
			{#if label}<span class="block text-[13px]">{label}</span>{/if}
			{#if hint}<span class="block text-xs muted">{hint}</span>{/if}
		</span>
	{/if}
</label>
