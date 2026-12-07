<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import type { Snippet } from 'svelte';
	let { title, subtitle = '', actions, back }: { title: string; subtitle?: string; actions?: Snippet; back?: string } = $props();
</script>

<div class="mb-5 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
	<div class="min-w-0">
		{#if back}<a href={back} class="mb-1 inline-block text-xs text-zinc-500 hover:text-orange-500">{t("← Back")}</a>{/if}
		<h1 class="truncate text-xl font-bold tracking-tight text-zinc-900 sm:text-2xl dark:text-white">{title}</h1>
		{#if subtitle}<p class="mt-0.5 text-xs text-zinc-500 sm:text-sm dark:text-zinc-400">{subtitle}</p>{/if}
	</div>
	{#if actions}<div class="flex flex-wrap items-center gap-2 self-start sm:self-auto">{@render actions()}</div>{/if}
</div>
