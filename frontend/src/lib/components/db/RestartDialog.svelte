<script lang="ts">
	// Asks how to apply a database configuration change: settings MariaDB/PostgreSQL can change while running are
	// applied at once; the rest need a restart (sites lose the database for ~5–10 s) now, at 01:00 WIB, or later.
	import { t } from '#lib/i18n.svelte.ts';
	import type { DbRestartWhen } from '#lib/types.ts';
	import Modal from '../Modal.svelte';
	import { Zap, RotateCw, Clock, Hourglass } from '@lucide/svelte';

	let {
		open = $bindable(false),
		title = '',
		live = [],
		restart = [],
		unknown = false,
		onchoose
	}: {
		open?: boolean;
		title?: string;
		/** keys applied without restart */
		live?: string[];
		/** keys that need a restart */
		restart?: string[];
		/** the change could need a restart but we cannot tell (raw editor) */
		unknown?: boolean;
		onchoose: (w: DbRestartWhen) => void;
	} = $props();

	function choose(w: DbRestartWhen) {
		open = false;
		onchoose(w);
	}
	const needsRestart = $derived(unknown || restart.length > 0);
</script>

<Modal bind:open title={title || t('Apply database settings')} size="md">
	<div class="space-y-4 text-[13px]">
		{#if live.length}
			<div>
				<div class="mb-1 flex items-center gap-1.5 font-medium"><Zap size={14} class="text-emerald-500" /> {t('Applied immediately (no restart)')}</div>
				<div class="flex flex-wrap gap-1">{#each live as k (k)}<span class="pill pill-green mono">{k}</span>{/each}</div>
			</div>
		{/if}
		{#if restart.length}
			<div>
				<div class="mb-1 flex items-center gap-1.5 font-medium"><RotateCw size={14} class="text-amber-500" /> {t('Needs a restart to take effect')}</div>
				<div class="flex flex-wrap gap-1">{#each restart as k (k)}<span class="pill pill-amber mono">{k}</span>{/each}</div>
			</div>
		{/if}
		{#if needsRestart}
			<p class="muted">
				{unknown ? t('Settings in this file may need a restart.') : ''}
				{t('A restart disconnects websites and apps from the database for about 5–10 seconds. If the server does not come back, the previous configuration is restored automatically.')}
			</p>
		{:else}
			<p class="muted">{t('No restart needed.')}</p>
		{/if}
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		{#if needsRestart}
			<button class="btn" onclick={() => choose('none')} title={t('Save only; restart later yourself')}><Hourglass size={14} /> {t('Later')}</button>
			<button class="btn" onclick={() => choose('schedule')}><Clock size={14} /> {t('Schedule 01:00 WIB')}</button>
			<button class="btn btn-primary" onclick={() => choose('now')}><RotateCw size={14} /> {t('Restart now')}</button>
		{:else}
			<button class="btn btn-primary" onclick={() => choose('none')}><Zap size={14} /> {t('Apply')}</button>
		{/if}
	{/snippet}
</Modal>
