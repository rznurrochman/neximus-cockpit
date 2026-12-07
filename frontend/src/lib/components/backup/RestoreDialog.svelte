<script lang="ts">
	// Restore one item of a full backup set: to where it came from (the current data is kept aside first) or as
	// a new website / database / volume to check before switching. Confirm by typing the item name.
	import { t } from '#lib/i18n.svelte.ts';
	import { untrack } from 'svelte';
	import { api } from '#lib/api.ts';
	import { runJob } from '#lib/ui.svelte.ts';
	import type { BackupItem } from '#lib/types.ts';
	import Modal from '../Modal.svelte';
	import { TriangleAlert } from '@lucide/svelte';

	let { open = $bindable(false), setId, item, ondone }: { open?: boolean; setId: string; item: BackupItem | null; ondone?: () => void } = $props();

	let mode = $state<'original' | 'new'>('original');
	let newName = $state('');
	let mailbox = $state('');
	let confirm = $state('');
	let busy = $state(false);
	let doneSite = $state<string | null>(null);

	$effect(() => {
		if (open && item) {
			const i = item;
			untrack(() => {
				doneSite = null;
				mode = 'original';
				newName = suggest(i);
				mailbox = '';
				confirm = '';
			});
		}
	});

	const kind = $derived(item?.kind ?? '');
	// configuration is restored by the disaster recovery script only; mail accounts, database accounts and
	// mailboxes go back in place only
	const restorable = $derived(kind !== 'config' && kind !== 'mail-config');
	const supportsNew = $derived(['site', 'database', 'stack', 'volume'].includes(kind));
	const mailboxes = $derived(Array.isArray(item?.meta?.mailboxes) ? (item?.meta?.mailboxes as string[]) : []);
	const isMailData = $derived(kind === 'mail-vmail' || (kind === 'mail' && /vmail/.test(item?.file ?? '')));

	function suggest(i: BackupItem) {
		const d = new Date();
		const stamp = `${d.getMonth() + 1}${String(d.getDate()).padStart(2, '0')}`;
		return `${i.name}-restore-${stamp}`.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').slice(0, 48);
	}

	const what = $derived.by(() => {
		if (mode === 'new') {
			if (kind === 'site') return t('The files are restored into the folder sites/{name}. No website is created: create a website named "{name}" afterwards to serve them. The current site is not touched.', { name: newName });
			if (kind === 'stack') return t('The compose folder is restored as stack "{name}"; it is not started. The current stack is not touched.', { name: newName });
			if (kind === 'database') return t('A new database "{name}" with the same owner is created and the dump is imported into it. The current database is not touched.', { name: newName });
			if (kind === 'volume') return t('A new volume "{name}" is created with the backed-up contents. Containers keep using the current volume.', { name: newName });
		}
		switch (kind) {
			case 'site':
				return t('The current site folder is moved aside (<folder>.before-restore-<time>) and the backed-up files take its place.');
			case 'database':
				return t('The current database is first dumped to a safety file, then dropped, re-created and the backup is imported.');
			case 'stack':
				return t('The stack folder (compose files) is replaced; the old folder is kept aside. Volumes are restored separately.');
			case 'volume':
				return t('The stack using the volume is stopped, the current contents are moved aside, the backup is restored and the stack is started again.');
			case 'container-db':
				return t('The dump is imported into the running database container. Existing data with the same names is overwritten.');
			case 'mail':
			case 'mail-vmail':
				return mailbox
					? t('Messages missing from mailbox {m} are added back; nothing is deleted or overwritten. dovecot re-indexes it.', { m: mailbox })
					: t('Messages missing from the mailboxes are added back; nothing is deleted or overwritten. dovecot re-indexes them.');
			case 'mail-db':
				return t('The mail accounts database (domains, mailboxes, aliases, passwords) is replaced; the current one is kept aside.');
			case 'db-globals':
				return t('Database users and their privileges are re-created from the backup (in place).');
			default:
				return '';
		}
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!item || confirm.trim() !== item.name) return;
		busy = true;
		const j = await runJob(
			() =>
				api.backupFull.restore({
					set_id: setId,
					file: item!.file,
					mode,
					new_name: mode === 'new' ? newName.trim() : undefined,
					mailbox: isMailData && mailbox ? mailbox.trim() : undefined,
					confirm: confirm.trim()
				}),
			t('Restore {name}', { name: item.name })
		);
		busy = false;
		if (j) {
			if (j.status === 'done') {
				ondone?.();
				// a site copy is only files: offer to create the website for it
				if (kind === 'site' && mode === 'new') {
					doneSite = newName.trim();
					return;
				}
			}
			open = false;
		}
	}
</script>

<Modal bind:open title={item ? t('Restore {name}', { name: item.name }) : ''} size="lg">
	{#if item}
		{#if doneSite}
			<div class="space-y-3 text-[13px]">
				<p>{t('The files are in sites/{name}. Create a website with that name to serve them (pick the same domains later, or a test domain first).', { name: doneSite })}</p>
				<a class="btn btn-primary" href="/websites?create=1&name={encodeURIComponent(doneSite)}" onclick={() => (open = false)}>{t('Create website {name}', { name: doneSite })}</a>
			</div>
		{:else if !restorable}
			<div class="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-[13px] text-amber-800 dark:text-amber-300">
				<TriangleAlert size={16} class="mt-0.5 shrink-0" />
				<span>{t('Server configuration cannot be restored in place from the panel (it would overwrite the running panel). Download it, browse single files, or use the disaster recovery script on a new server.')}</span>
			</div>
		{:else}
			<form id="restore-form" class="space-y-4" onsubmit={submit}>
				<div class="grid gap-2 sm:grid-cols-2">
					<button type="button" class="rounded-md border p-3 text-left {mode === 'original' ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 dark:border-zinc-700'}" onclick={() => (mode = 'original')}>
						<div class="text-[13px] font-medium">{t('Replace the current one')}</div>
						<div class="text-xs muted">{t('back to where it came from')}</div>
					</button>
					<button type="button" disabled={!supportsNew} class="rounded-md border p-3 text-left disabled:opacity-50 {mode === 'new' ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 dark:border-zinc-700'}" onclick={() => (mode = 'new')}>
						<div class="text-[13px] font-medium">{t('Restore as a new copy')}</div>
						<div class="text-xs muted">{supportsNew ? t('check it before switching') : t('in place only for this item')}</div>
					</button>
				</div>
				{#if mode === 'new'}
					<div><label class="label" for="rs-name">{t('New name')}</label><input id="rs-name" class="input mono" bind:value={newName} required pattern="[a-z0-9_\-]+" /></div>
				{/if}
				{#if isMailData}
					<div>
						<label class="label" for="rs-mb">{t('Mailbox (empty = all mailboxes)')}</label>
						<input id="rs-mb" class="input mono" list="rs-mbs" bind:value={mailbox} placeholder="user@example.com" />
						<datalist id="rs-mbs">{#each mailboxes as m (m)}<option value={m}></option>{/each}</datalist>
					</div>
				{/if}
				<p class="rounded-md bg-zinc-100 p-3 text-[13px] dark:bg-zinc-900">{what}</p>
				{#if !item.consistent}<p class="text-xs text-amber-700 dark:text-amber-300">{t('This archive was taken while the service was running (not crash-consistent). Prefer the database dump of the same set when there is one.')}</p>{/if}
				<div>
					<label class="label" for="rs-confirm">{t('Type "{name}" to confirm', { name: item.name })}</label>
					<input id="rs-confirm" class="input mono" bind:value={confirm} autocomplete="off" placeholder={item.name} />
				</div>
			</form>
		{/if}
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		{#if restorable && !doneSite}<button class="btn btn-primary" form="restore-form" disabled={busy || !item || confirm.trim() !== item.name || (mode === 'new' && !newName.trim())}>{t('Restore')}</button>{/if}
	{/snippet}
</Modal>
