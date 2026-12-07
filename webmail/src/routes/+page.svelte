<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { pushState } from '$app/navigation';
	import { page } from '$app/state';
	import { MailOpen } from '@lucide/svelte';
	import { app } from '#lib/app.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import Shell from '#lib/components/Shell.svelte';
	import MessageList from '#lib/components/MessageList.svelte';
	import Reader from '#lib/components/Reader.svelte';

	let wide = $state(true);
	onMount(() => {
		const mq = matchMedia('(min-width: 1024px)');
		const set = () => (wide = mq.matches);
		set();
		mq.addEventListener('change', set);
		if (app.session && !app.items.length && !app.loading) app.loadList(true);
		return () => mq.removeEventListener('change', set);
	});

	// Phones: opening a message adds a history entry so the browser/OS Back button returns to the list.
	let pushed = false;
	$effect(() => {
		const open = app.openUid !== null;
		const narrow = !wide;
		untrack(() => {
			if (!narrow) return;
			if (open && !pushed) {
				pushState('', { reading: true });
				pushed = true;
			} else if (!open && pushed) {
				pushed = false;
				history.back();
			}
		});
	});
	$effect(() => {
		const r = page.state.reading;
		untrack(() => {
			if (!r && pushed) {
				pushed = false;
				app.closeMessage();
			}
		});
	});

	const pane = $derived(wide ? app.settings.reading_pane : 'off');
	const reading = $derived(app.openUid !== null);
	const unread = $derived(app.folders.find((f) => f.special === 'inbox')?.unread ?? 0);
</script>

<svelte:head><title>{unread ? `(${unread}) ` : ''}{app.folderLabel(app.currentFolder)} · Webmail</title></svelte:head>

<Shell hideTopOnMobile={reading}>
	{#if pane === 'right'}
		<div class="flex min-w-0 flex-1">
			<div class="w-[24rem] shrink-0 border-r border-zinc-200 bg-white xl:w-[28rem] dark:border-zinc-800/80 dark:bg-obsidian-900"><MessageList /></div>
			<div class="min-w-0 flex-1">
				{#if reading}
					<Reader />
				{:else}
					<div class="flex h-full flex-col items-center justify-center gap-3 bg-zinc-50 text-zinc-400 dark:bg-obsidian-950">
						<MailOpen size={56} strokeWidth={1} aria-hidden="true" />
						<p class="text-sm">{t('Select a message to read it')}</p>
						<p class="text-xs">{t('Press ? for keyboard shortcuts')}</p>
					</div>
				{/if}
			</div>
		</div>
	{:else if pane === 'bottom'}
		<div class="flex min-w-0 flex-1 flex-col">
			<div class="h-[42%] min-h-48 shrink-0 border-b border-zinc-200 bg-white dark:border-zinc-800/80 dark:bg-obsidian-900"><MessageList /></div>
			<div class="min-h-0 flex-1">
				{#if reading}<Reader />{:else}<div class="grid h-full place-items-center bg-zinc-50 text-sm text-zinc-400 dark:bg-obsidian-950">{t('Select a message to read it')}</div>{/if}
			</div>
		</div>
	{:else}
		<div class="min-w-0 flex-1 bg-white dark:bg-obsidian-900">
			{#if reading}<Reader />{:else}<MessageList />{/if}
		</div>
	{/if}
</Shell>
