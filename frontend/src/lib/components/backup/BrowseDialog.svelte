<script lang="ts">
	// File tree of one archive in a backup set (folders load on demand). Selected files and folders are extracted
	// as a download, back to their original place, or into a folder.
	import { t } from '#lib/i18n.svelte.ts';
	import { untrack } from 'svelte';
	import { api, download } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, runJob } from '#lib/ui.svelte.ts';
	import type { BackupItem, BackupTreeEntry } from '#lib/types.ts';
	import { bytes, date } from '#lib/format.ts';
	import Modal from '../Modal.svelte';
	import Loading from '../Loading.svelte';
	import { Folder, FolderOpen, File, Link2, ChevronRight, ChevronDown, Download, RotateCcw } from '@lucide/svelte';

	let { open = $bindable(false), setId, item }: { open?: boolean; setId: string; item: BackupItem | null } = $props();

	let children = $state<Record<string, BackupTreeEntry[] | 'loading' | 'error'>>({});
	let expanded = $state<Record<string, boolean>>({});
	let selected = $state<Record<string, boolean>>({});
	let to = $state<'download' | 'original' | 'folder'>('download');
	let folder = $state('');
	let busy = $state(false);

	$effect(() => {
		if (open && item) {
			untrack(() => {
				children = {};
				expanded = {};
				selected = {};
				to = 'download';
				folder = '';
				load('');
			});
		}
	});

	async function load(path: string) {
		if (!item) return;
		children[path] = 'loading';
		try {
			children[path] = await api.backupFull.tree(setId, item.file, path);
		} catch (e) {
			children[path] = 'error';
			toasts.error(e);
		}
	}
	function toggle(e: BackupTreeEntry) {
		expanded[e.path] = !expanded[e.path];
		if (expanded[e.path] && !children[e.path]) load(e.path);
	}
	const picked = $derived(Object.keys(selected).filter((k) => selected[k]));
	// a selected folder covers what is inside it: don't send both
	const effective = $derived(picked.filter((p) => !picked.some((o) => o !== p && p.startsWith(o.replace(/\/?$/, '/')))));
	const originalOk = $derived(item?.kind === 'site' || item?.kind === 'mail');

	async function extract() {
		if (!item || !effective.length) return;
		busy = true;
		const j = await runJob(
			() => api.backupFull.extract(setId, item!.file, { paths: effective, to, folder: to === 'folder' ? folder.trim() : undefined }),
			t('Extract {n} item(s) from {name}', { n: effective.length, name: item.name })
		);
		busy = false;
		const url = (j?.result as { download_url?: string } | null)?.download_url;
		if (j?.status === 'done' && to === 'download' && url) {
			const u = new URL(url, location.origin);
			const q: Record<string, string> = {};
			u.searchParams.forEach((v, k) => k !== 'token' && (q[k] = v));
			download(u.pathname, q, u.pathname.split('/').pop() || 'restore.tar.zst').catch((e) => toasts.error(e));
		}
		if (j?.status === 'done') open = false;
	}
</script>

{#snippet level(path: string, depth: number)}
	{@const list = children[path]}
	{#if list === 'loading' || list === undefined}
		<div class="py-1 text-xs muted" style="padding-left:{depth * 16 + 28}px">{t('Loading…')}</div>
	{:else if list === 'error'}
		<div class="py-1 text-xs text-red-600" style="padding-left:{depth * 16 + 28}px">{t('Could not read this folder.')}</div>
	{:else if !list.length}
		<div class="py-1 text-xs muted" style="padding-left:{depth * 16 + 28}px">{t('empty')}</div>
	{:else}
		{#each list as e (e.path)}
			<div class="flex items-center gap-1.5 rounded px-1 py-0.5 text-[13px] hover:bg-zinc-100 dark:hover:bg-zinc-800/60" style="padding-left:{depth * 16 + 4}px">
				{#if e.type === 'dir'}
					<button class="btn btn-ghost btn-icon h-5 w-5 p-0" onclick={() => toggle(e)} aria-label={expanded[e.path] ? t('Collapse') : t('Expand')}>
						{#if expanded[e.path]}<ChevronDown size={13} />{:else}<ChevronRight size={13} />{/if}
					</button>
				{:else}<span class="w-5"></span>{/if}
				<input type="checkbox" class="checkbox" bind:checked={selected[e.path]} aria-label={e.name} />
				{#if e.type === 'dir'}{#if expanded[e.path]}<FolderOpen size={14} class="text-amber-500" />{:else}<Folder size={14} class="text-amber-500" />{/if}
				{:else if e.type === 'link'}<Link2 size={14} class="text-zinc-400" />{:else}<File size={14} class="text-zinc-400" />{/if}
				<button class="min-w-0 flex-1 truncate text-left" onclick={() => (e.type === 'dir' ? toggle(e) : (selected[e.path] = !selected[e.path]))}>{e.name}</button>
				<span class="hidden w-20 text-right text-xs muted sm:inline">{e.type === 'file' ? bytes(e.size) : ''}</span>
				<span class="hidden w-36 text-right text-xs muted md:inline">{date(e.mtime)}</span>
			</div>
			{#if e.type === 'dir' && expanded[e.path]}{@render level(e.path, depth + 1)}{/if}
		{/each}
	{/if}
{/snippet}

<Modal bind:open title={item ? t('Browse {name}', { name: item.file }) : ''} size="xl">
	{#if item}
		{#if children[''] === undefined}
			<Loading />
		{:else}
			<div class="max-h-[50dvh] overflow-auto rounded-md border border-zinc-200 p-1 dark:border-zinc-800">{@render level('', 0)}</div>
		{/if}
		<div class="mt-3 flex flex-wrap items-end gap-2">
			<div>
				<label class="label" for="br-to">{t('Extract to')}</label>
				<select id="br-to" class="select w-56" bind:value={to}>
					<option value="download">{t('Download (archive)')}</option>
					<option value="original" disabled={!originalOk}>{t('Original place (overwrite)')}</option>
					<option value="folder">{t('A folder on the server')}</option>
				</select>
			</div>
			{#if to === 'folder'}
				<div class="min-w-56 flex-1"><label class="label" for="br-folder">{t('Folder')}</label><input id="br-folder" class="input mono" bind:value={folder} placeholder="/var/www/users/admin/restore" /></div>
			{/if}
			<span class="text-xs muted">{t('{n} selected', { n: effective.length })}</span>
		</div>
		{#if to === 'original'}<p class="hint">{t('Selected files overwrite the current ones; other files are left as they are.')}</p>{/if}
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Close')}</button>
		<button class="btn btn-primary" disabled={busy || !effective.length || session.readOnly || (to === 'folder' && !folder.trim())} onclick={extract}>
			{#if to === 'download'}<Download size={14} />{:else}<RotateCcw size={14} />{/if}
			{to === 'download' ? t('Prepare download') : t('Extract')}
		</button>
	{/snippet}
</Modal>
