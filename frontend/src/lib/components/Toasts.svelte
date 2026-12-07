<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { CircleCheck, CircleAlert, Info, X } from '@lucide/svelte';
</script>

<div class="pointer-events-none fixed right-0 bottom-0 z-[60] flex w-full flex-col items-end gap-2 p-4 sm:right-2 sm:bottom-2 sm:max-w-sm">
	{#each toasts.items as toast (toast.id)}
		<div
			class="pointer-events-auto flex w-full items-start gap-2.5 rounded-xl border bg-white/95 px-3.5 py-3 text-[13px] shadow-2xl backdrop-blur-md dark:bg-obsidian-850/95
			{toast.kind === 'error' ? 'border-red-500/40' : toast.kind === 'ok' ? 'border-emerald-500/40' : 'border-orange-500/30'}"
			role="status"
		>
			{#if toast.kind === 'ok'}<CircleCheck size={16} class="mt-0.5 shrink-0 text-emerald-500" />
			{:else if toast.kind === 'error'}<CircleAlert size={16} class="mt-0.5 shrink-0 text-red-500" />
			{:else}<Info size={16} class="mt-0.5 shrink-0 text-orange-500" />{/if}
			<div class="min-w-0 flex-1 break-words">{toast.text}</div>
			<button class="text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200" onclick={() => toasts.dismiss(toast.id)} aria-label={t("Dismiss")}><X size={14} /></button>
		</div>
	{/each}
</div>
