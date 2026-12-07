<script lang="ts">
	// Light code editor: textarea with line numbers, Tab inserts spaces. No dependency.
	let {
		value = $bindable(''),
		readonly = false,
		height = '360px',
		placeholder = '',
		wrap = false
	}: { value?: string; readonly?: boolean; height?: string; placeholder?: string; wrap?: boolean } = $props();

	let ta: HTMLTextAreaElement | undefined = $state();
	let gutter: HTMLDivElement | undefined = $state();
	const lines = $derived(Math.max(1, value.split('\n').length));

	function key(e: KeyboardEvent) {
		if (readonly || !ta) return;
		if (e.key === 'Tab') {
			e.preventDefault();
			const s = ta.selectionStart;
			const end = ta.selectionEnd;
			value = value.slice(0, s) + '  ' + value.slice(end);
			requestAnimationFrame(() => ta && (ta.selectionStart = ta.selectionEnd = s + 2));
		}
	}
	function scroll() {
		if (gutter && ta) gutter.scrollTop = ta.scrollTop;
	}
</script>

<div class="flex overflow-hidden rounded-md border border-zinc-300 bg-white dark:border-zinc-700 dark:bg-zinc-950" style="height: {height}">
	{#if !wrap}
		<div bind:this={gutter} class="mono shrink-0 overflow-hidden border-r border-zinc-200 bg-zinc-50 py-2 pr-2 pl-3 text-right text-[12px] leading-[1.6] text-zinc-400 select-none dark:border-zinc-800 dark:bg-zinc-900">
			{#each Array(lines) as _, i (i)}<div>{i + 1}</div>{/each}
		</div>
	{/if}
	<textarea
		bind:this={ta}
		bind:value
		{readonly}
		{placeholder}
		spellcheck="false"
		autocapitalize="off"
		autocomplete="off"
		onkeydown={key}
		onscroll={scroll}
		class="mono min-w-0 flex-1 resize-none bg-transparent px-3 py-2 text-[12px] leading-[1.6] outline-none {wrap ? 'whitespace-pre-wrap' : 'whitespace-pre'}"
	></textarea>
</div>
