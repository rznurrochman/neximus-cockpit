<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { jobs } from '#lib/ui.svelte.ts';
	import Modal from './Modal.svelte';
	import { LoaderCircle } from '@lucide/svelte';

	let box: HTMLPreElement | undefined = $state();
	let open = $state(false);
	$effect(() => {
		open = jobs.open;
	});
	$effect(() => {
		void jobs.lines.length;
		if (box) box.scrollTop = box.scrollHeight;
	});
</script>

<Modal bind:open title={jobs.title} size="lg" onclose={() => jobs.close()}>
	<div class="mb-2 flex items-center gap-2 text-[13px]">
		{#if !jobs.job || jobs.job.status === 'running'}
			<LoaderCircle size={14} class="animate-spin text-accent-500" /> <span class="muted">{t("Running…")}</span>
		{:else if jobs.job.status === 'done'}
			<span class="pill pill-green pill-dot">{t("Done")}</span>
		{:else}
			<span class="pill pill-red pill-dot">{t("Failed")}</span>
			<span class="text-red-600 dark:text-red-400">{jobs.job.error}</span>
		{/if}
	</div>
	<pre bind:this={box} class="mono h-[50dvh] overflow-auto rounded-xl border border-zinc-800 bg-obsidian-950 p-3 text-[12px] leading-relaxed whitespace-pre-wrap text-zinc-200">{jobs.lines.join('\n') || ' '}</pre>
	{#snippet footer()}
		<button class="btn" onclick={() => jobs.close()}>{jobs.job && jobs.job.status !== 'running' ? t('Close') : t('Hide')}</button>
	{/snippet}
</Modal>
