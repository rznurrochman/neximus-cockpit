<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import type { Snippet } from 'svelte';
	import { X } from '@lucide/svelte';

	let {
		open = $bindable(false),
		title = '',
		size = 'md',
		onclose,
		children,
		footer
	}: {
		open?: boolean;
		title?: string;
		size?: 'sm' | 'md' | 'lg' | 'xl' | 'full';
		onclose?: () => void;
		children?: Snippet;
		footer?: Snippet;
	} = $props();

	const widths = { sm: 'max-w-sm', md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-4xl', full: 'max-w-6xl' };

	function close() {
		open = false;
		onclose?.();
	}
	function key(e: KeyboardEvent) {
		if (open && e.key === 'Escape') close();
	}
</script>

<svelte:window onkeydown={key} />

{#if open}
	<div class="fixed inset-0 z-50 flex items-end justify-center sm:items-center sm:p-4" role="presentation">
		<button class="absolute inset-0 bg-black/75 backdrop-blur-sm" aria-label={t("Close")} onclick={close}></button>
		<div
			class="relative flex max-h-[92dvh] w-full {widths[size]} flex-col overflow-hidden rounded-t-2xl border border-zinc-200 bg-white shadow-2xl sm:rounded-2xl dark:border-zinc-700/80 dark:bg-obsidian-850"
			role="dialog"
			aria-modal="true"
			aria-label={title}
		>
			<div class="flex items-center justify-between gap-2 border-b border-zinc-200 px-5 py-4 dark:border-zinc-800/80">
				<h2 class="truncate text-[15px] font-semibold text-zinc-900 dark:text-white">{title}</h2>
				<button class="btn btn-ghost btn-icon btn-sm" onclick={close} aria-label={t("Close")}><X size={16} /></button>
			</div>
			<div class="min-h-0 flex-1 overflow-y-auto p-5">
				{@render children?.()}
			</div>
			{#if footer}
				<div class="flex flex-wrap items-center justify-end gap-2 border-t border-zinc-200 bg-zinc-50 px-5 py-3.5 dark:border-zinc-800/80 dark:bg-zinc-900/40">
					{@render footer()}
				</div>
			{/if}
		</div>
	</div>
{/if}
