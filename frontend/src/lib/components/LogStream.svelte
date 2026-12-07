<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	// Read-only stream of {t:"out",d} messages from a WebSocket (container logs).
	import { onMount } from 'svelte';
	import { wsUrl } from '#lib/api.ts';

	let { path, query = {}, height = '60dvh' }: { path: string; query?: Record<string, string | number | boolean | undefined>; height?: string } = $props();
	let text = $state('');
	let box: HTMLPreElement | undefined = $state();
	let follow = $state(true);
	let live = $state(false);
	const MAX = 400_000;

	onMount(() => {
		const ws = new WebSocket(wsUrl(path, query));
		ws.onopen = () => (live = true);
		ws.onclose = () => (live = false);
		ws.onmessage = (ev) => {
			let d = '';
			try {
				const m = JSON.parse(ev.data);
				d = m.d ?? '';
			} catch {
				d = String(ev.data);
			}
			text += d;
			if (text.length > MAX) text = text.slice(-MAX);
			if (follow) requestAnimationFrame(() => box && (box.scrollTop = box.scrollHeight));
		};
		return () => ws.close();
	});
	// strip ANSI colour codes for plain display
	const plain = $derived(text.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, ''));
</script>

<div class="overflow-hidden rounded-lg border border-zinc-200 dark:border-zinc-800">
	<div class="flex items-center justify-between gap-2 border-b border-zinc-200 bg-zinc-50 px-3 py-1.5 text-xs dark:border-zinc-800 dark:bg-zinc-900">
		<span class="flex items-center gap-1.5 muted"><span class="h-2 w-2 rounded-full {live ? 'bg-emerald-500' : 'bg-zinc-500'}"></span>{live ? 'Live' : t('Closed')}</span>
		<div class="flex items-center gap-3">
			<label class="flex items-center gap-1.5"><input type="checkbox" class="checkbox" bind:checked={follow} /> {t("Follow")}</label>
			<button class="link" onclick={() => (text = '')}>{t("Clear")}</button>
		</div>
	</div>
	<pre bind:this={box} class="mono overflow-auto bg-zinc-950 p-3 text-[12px] leading-relaxed whitespace-pre-wrap text-zinc-200" style="height: {height}">{plain}</pre>
</div>
