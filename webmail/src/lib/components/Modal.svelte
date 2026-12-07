<script lang="ts">
	import type { Snippet } from 'svelte';
	import { X } from '@lucide/svelte';
	import { t } from '../i18n.svelte';

	let {
		title,
		onclose,
		children,
		footer,
		wide = false
	}: { title: string; onclose: () => void; children: Snippet; footer?: Snippet; wide?: boolean } = $props();

	let box: HTMLDivElement | undefined = $state();
	const id = 'm' + Math.random().toString(36).slice(2);

	$effect(() => {
		const prev = document.activeElement as HTMLElement | null;
		const first = box?.querySelector<HTMLElement>('input,select,textarea,button:not([data-close])');
		first?.focus();
		return () => prev?.focus?.();
	});

	function key(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			e.stopPropagation();
			onclose();
		}
		if (e.key === 'Tab' && box) {
			const f = [...box.querySelectorAll<HTMLElement>('a[href],button:not(:disabled),input,select,textarea,[tabindex]:not([tabindex="-1"])')];
			if (!f.length) return;
			const a = f[0];
			const z = f[f.length - 1];
			if (e.shiftKey && document.activeElement === a) (z.focus(), e.preventDefault());
			else if (!e.shiftKey && document.activeElement === z) (a.focus(), e.preventDefault());
		}
	}
</script>

<div class="fixed inset-0 z-[60] flex items-end justify-center bg-black/40 backdrop-blur-[2px] sm:items-center sm:p-4" role="presentation" onclick={(e) => e.target === e.currentTarget && onclose()} onkeydown={key}>
	<div bind:this={box} class="card flex max-h-[92dvh] w-full flex-col rounded-b-none sm:rounded-b-xl {wide ? 'sm:max-w-2xl' : 'sm:max-w-md'} dark:bg-obsidian-900" role="dialog" aria-modal="true" aria-labelledby={id}>
		<div class="card-head">
			<h2 id={id} class="card-title">{title}</h2>
			<button class="icon-btn" data-close onclick={onclose} aria-label={t('Close')}><X size={16} /></button>
		</div>
		<div class="min-h-0 flex-1 overflow-y-auto p-4">{@render children()}</div>
		{#if footer}<div class="flex justify-end gap-2 border-t border-zinc-200 px-4 py-3 dark:border-zinc-800/80">{@render footer()}</div>{/if}
	</div>
</div>
