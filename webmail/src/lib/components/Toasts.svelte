<script lang="ts">
	import { X } from '@lucide/svelte';
	import { ui } from '../ui.svelte';
	import { t } from '../i18n.svelte';
</script>

<div class="pointer-events-none fixed inset-x-0 bottom-20 z-[70] flex flex-col items-center gap-2 px-4 md:bottom-6" aria-live="polite">
	{#each ui.toasts as x (x.id)}
		<div
			class="pointer-events-auto flex max-w-md items-center gap-3 rounded-xl px-4 py-2.5 text-[13px] shadow-xl {x.kind === 'error'
				? 'bg-red-600 text-white'
				: 'bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900'}"
			role={x.kind === 'error' ? 'alert' : 'status'}
		>
			<span class="min-w-0 flex-1">{x.text}</span>
			{#if x.action}
				<button class="font-semibold text-orange-400 hover:underline dark:text-orange-600" onclick={() => (x.action!.run(), ui.dismiss(x.id))}>{x.action.label}</button>
			{/if}
			<button class="opacity-70 hover:opacity-100" onclick={() => ui.dismiss(x.id)} aria-label={t('Close')}><X size={14} /></button>
		</div>
	{/each}
</div>
