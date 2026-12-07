<script lang="ts">
	import type { Snippet, Component } from 'svelte';
	let { icon: Icon, title, text = '', children }: { icon?: Component<{ size?: number; class?: string }>; title: string; text?: string; children?: Snippet } = $props();
</script>

<div class="flex flex-col items-center justify-center px-6 py-12 text-center">
	{#if Icon}<div class="mb-3 rounded-xl border border-zinc-200 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-900"><Icon size={22} class="text-orange-500/80" /></div>{/if}
	<div class="text-sm font-semibold text-zinc-900 dark:text-white">{title}</div>
	{#if text}<p class="mt-1 max-w-sm text-[13px] muted">{text}</p>{/if}
	{#if children}<div class="mt-4">{@render children()}</div>{/if}
</div>
