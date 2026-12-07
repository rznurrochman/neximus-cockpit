<script lang="ts">
	// Staging relations of a website: "staging copy of X" (+ push) and its own staging copies.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { ago } from '#lib/format.ts';
	import type { StagingInfo, Website } from '#lib/types.ts';
	import PushDialog from './PushDialog.svelte';
	import { GitBranch, Upload } from '@lucide/svelte';

	let { site, canOwn = false }: { site: Website; canOwn?: boolean } = $props();
	let info = $state<StagingInfo | null>(null);
	let pushOpen = $state(false);

	async function load() {
		info = await api.websites.staging(site.id).catch(() => null);
	}
	$effect(() => {
		void site.id;
		void site.staging_of;
		load();
	});
</script>

{#if info && (info.staging_of || info.stagings.length)}
	<div class="mb-4 rounded-md border border-violet-500/30 bg-violet-500/5 p-3 text-[13px]">
		{#if info.staging_of}
			<div class="flex flex-wrap items-center gap-2">
				<GitBranch size={15} class="text-violet-500" />
				<span>{t('Staging copy of')} <a class="link font-medium" href="/websites/{info.staging_of.id}">{info.staging_of.name}</a></span>
				<span class="mono muted">{info.staging_of.domains[0] ?? ''}</span>
				<span class="flex-1"></span>
				{#if canOwn}<button class="btn btn-sm btn-primary" onclick={() => (pushOpen = true)}><Upload size={14} /> {t('Push to production')}</button>{/if}
			</div>
		{/if}
		{#if info.stagings.length}
			<div class="flex flex-wrap items-center gap-2 {info.staging_of ? 'mt-2' : ''}">
				<GitBranch size={15} class="text-violet-500" />
				<span>{t('Staging copies:')}</span>
				{#each info.stagings as s (s.id)}
					<a class="pill pill-violet" href="/websites/{s.id}" title={`${s.domains.join(', ')} · ${ago(s.created_at)}`}>{s.name}</a>
				{/each}
			</div>
		{/if}
	</div>
	{#if info.staging_of}
		<PushDialog bind:open={pushOpen} {site} target={info.staging_of} ondone={load} />
	{/if}
{/if}
