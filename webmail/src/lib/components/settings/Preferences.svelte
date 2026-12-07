<script lang="ts">
	import { app } from '../../app.svelte';
	import { ui } from '../../ui.svelte';
	import { t } from '../../i18n.svelte';
	import type { Settings } from '../../types';
	import type { Snippet } from 'svelte';

	let { section }: { section: 'general' | 'appearance' } = $props();
	let s = $state<Settings>({ ...app.settings });
	let saving = $state(false);
	const dirty = $derived(JSON.stringify(s) !== JSON.stringify(app.settings));

	async function save(e: SubmitEvent) {
		e.preventDefault();
		saving = true;
		try {
			if (s.notifications && typeof Notification !== 'undefined' && Notification.permission === 'default') await Notification.requestPermission();
			await app.saveSettings($state.snapshot(s) as Settings);
			ui.toast(t('Settings saved'), 'success');
		} catch (err) {
			ui.error(err);
		} finally {
			saving = false;
		}
	}
	function preview() {
		app.previewTheme(s);
	}
	$effect(() => () => app.previewTheme(app.settings)); // undo an unsaved preview when leaving
</script>

{#snippet row(label: string, hint: string, id: string, control: Snippet)}
	<div class="flex flex-col gap-2 py-4 sm:flex-row sm:items-center sm:justify-between">
		<div class="min-w-0">
			<label class="text-[13.5px] font-medium" for={id}>{label}</label>
			{#if hint}<p class="hint">{hint}</p>{/if}
		</div>
		<div class="sm:w-64 sm:shrink-0">{@render control()}</div>
	</div>
{/snippet}

<form onsubmit={save}>
	<h2 class="text-lg font-semibold">{section === 'general' ? t('General') : t('Appearance')}</h2>
	<div class="divide-y divide-zinc-100 dark:divide-zinc-800">
		{#if section === 'general'}
			{#snippet lang()}<select id="p-lang" class="select" bind:value={s.language}><option value="id">Bahasa Indonesia</option><option value="en">English</option></select>{/snippet}
			{@render row(t('Language'), '', 'p-lang', lang)}
			{#snippet size()}<select id="p-size" class="select" bind:value={s.page_size}><option value={25}>25</option><option value={50}>50</option><option value={100}>100</option></select>{/snippet}
			{@render row(t('Messages per page'), t('Loaded in batches while you scroll.'), 'p-size', size)}
			{#snippet threads()}<label class="flex items-center gap-2 text-[13px]"><input id="p-thr" type="checkbox" class="checkbox" bind:checked={s.threads} />{t('Group by conversation')}</label>{/snippet}
			{@render row(t('Conversations'), t('Show replies of the same thread as one row.'), 'p-thr', threads)}
			{#snippet mark()}<select id="p-mark" class="select" bind:value={s.mark_read_after_s}><option value={0}>{t('Immediately')}</option><option value={2}>{t('After {n} seconds', { n: 2 })}</option><option value={5}>{t('After {n} seconds', { n: 5 })}</option><option value={-1}>{t('Never (manually)')}</option></select>{/snippet}
			{@render row(t('Mark as read'), t('When an opened message is marked as read.'), 'p-mark', mark)}
			{#snippet imgs()}<select id="p-img" class="select" bind:value={s.remote_images}><option value="ask">{t('Ask every time')}</option><option value="contacts">{t('From my contacts')}</option><option value="always">{t('Always (less private)')}</option></select>{/snippet}
			{@render row(t('Remote images'), t('Remote images can tell the sender that you opened the message.'), 'p-img', imgs)}
			{#snippet fmt()}<select id="p-fmt" class="select" bind:value={s.compose_format}><option value="html">{t('Rich text (HTML)')}</option><option value="text">{t('Plain text')}</option></select>{/snippet}
			{@render row(t('Compose format'), '', 'p-fmt', fmt)}
			{#snippet undo()}<select id="p-undo" class="select" bind:value={s.undo_send_s}><option value={0}>{t('Off')}</option><option value={5}>{t('{n} seconds', { n: 5 })}</option><option value={10}>{t('{n} seconds', { n: 10 })}</option></select>{/snippet}
			{@render row(t('Undo send'), t('Time to cancel a message after pressing Send.'), 'p-undo', undo)}
			{#snippet sig()}<label class="flex items-center gap-2 text-[13px]"><input id="p-sig" type="checkbox" class="checkbox" bind:checked={s.signature_on_reply} />{t('Add signature to replies')}</label>{/snippet}
			{@render row(t('Signature'), '', 'p-sig', sig)}
			{#snippet notif()}<label class="flex items-center gap-2 text-[13px]"><input id="p-not" type="checkbox" class="checkbox" bind:checked={s.notifications} />{t('Desktop notifications')}</label>{/snippet}
			{@render row(t('New mail'), t('Show a notification when mail arrives while this tab is in the background.'), 'p-not', notif)}
		{:else}
			{#snippet theme()}
				<div id="p-theme" class="grid grid-cols-3 gap-1 rounded-lg border border-zinc-200 p-1 dark:border-zinc-800" role="radiogroup" aria-label={t('Theme')}>
					{#each [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']] as const as [k, l] (k)}
						<button type="button" role="radio" aria-checked={s.theme === k} class="rounded-md py-1.5 text-[13px] {s.theme === k ? 'bg-orange-500 text-white' : 'hover:bg-zinc-100 dark:hover:bg-zinc-800'}" onclick={() => ((s.theme = k), preview())}>{t(l)}</button>
					{/each}
				</div>
			{/snippet}
			{@render row(t('Theme'), '', 'p-theme', theme)}
			{#snippet density()}<select id="p-den" class="select" bind:value={s.density} onchange={preview}><option value="comfortable">{t('Comfortable')}</option><option value="compact">{t('Compact')}</option></select>{/snippet}
			{@render row(t('Density'), t('Row spacing of the message list.'), 'p-den', density)}
			{#snippet pane()}<select id="p-pane" class="select" bind:value={s.reading_pane}><option value="right">{t('Right of the list')}</option><option value="bottom">{t('Below the list')}</option><option value="off">{t('Off (full page)')}</option></select>{/snippet}
			{@render row(t('Reading pane'), t('On phones messages always open full screen.'), 'p-pane', pane)}
		{/if}
	</div>
	<div class="sticky bottom-0 mt-4 flex gap-2 border-t border-zinc-200 bg-white/95 py-3 backdrop-blur dark:border-zinc-800 dark:bg-obsidian-900/95">
		<button class="btn btn-primary" disabled={!dirty || saving}>{t('Save')}</button>
		{#if dirty}<button type="button" class="btn" onclick={() => ((s = { ...app.settings }), preview())}>{t('Reset')}</button>{/if}
	</div>
</form>
