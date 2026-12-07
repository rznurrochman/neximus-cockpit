<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import {
		Inbox,
		Send,
		File,
		ShieldAlert,
		Trash2,
		Archive,
		Folder as FolderIcon,
		FolderPlus,
		ChevronRight,
		Star,
		PenSquare,
		Users,
		Settings,
		EllipsisVertical,
		Mail
	} from '@lucide/svelte';
	import { app } from '../app.svelte';
	import { api } from '../api';
	import { ui } from '../ui.svelte';
	import { t } from '../i18n.svelte';
	import { bytes } from '../format';
	import type { Folder } from '../types';
	import Popover from './Popover.svelte';

	const icons = { inbox: Inbox, sent: Send, drafts: File, junk: ShieldAlert, trash: Trash2, archive: Archive };
	let collapsed = $state<Record<string, boolean>>({});
	let menuFor = $state<string | null>(null);
	let dropOn = $state<string | null>(null);

	const onMail = $derived(page.url.pathname === '/');
	const tops = $derived(app.orderedFolders.filter((f) => !f.parent || !app.folders.some((p) => p.path === f.parent)));
	const childrenOf = (p: string) => app.folders.filter((f) => f.parent === p).sort((a, b) => a.name.localeCompare(b.name));
	const favs = $derived(app.favourites.map((p) => app.folders.find((f) => f.path === p)).filter((f): f is Folder => !!f && f.selectable !== false));

	function openFolder(path: string) {
		if (!onMail) goto('/');
		app.selectFolder(path);
	}

	async function newFolder(parent: string | null = null) {
		menuFor = null;
		const name = await ui.prompt({ title: parent ? t('New subfolder') : t('New folder'), placeholder: t('Folder name'), ok: t('Create') });
		if (!name) return;
		if (/[/\\%*]/.test(name)) return ui.toast(t('Invalid folder name'), 'error');
		try {
			await api.createFolder(name, parent);
			await app.loadFolders();
		} catch (e) {
			ui.error(e);
		}
	}
	async function rename(f: Folder) {
		menuFor = null;
		const name = await ui.prompt({ title: t('Rename folder'), value: f.name, ok: t('Rename') });
		if (!name || name === f.name) return;
		try {
			await api.renameFolder(f.path, name, f.parent);
			const wasOpen = app.folder === f.path;
			await app.loadFolders();
			if (wasOpen) app.selectFolder(f.parent ? `${f.parent}${f.delimiter}${name}` : name);
		} catch (e) {
			ui.error(e);
		}
	}
	async function remove(f: Folder) {
		menuFor = null;
		const ok = await ui.confirm({ title: t('Delete folder "{name}"?', { name: f.name }), message: t('The folder and all messages in it will be deleted.'), ok: t('Delete'), danger: true });
		if (!ok) return;
		try {
			await api.deleteFolder(f.path);
			if (app.folder === f.path) app.selectFolder('INBOX');
			await app.loadFolders();
		} catch (e) {
			ui.error(e);
		}
	}
	async function empty(f: Folder) {
		menuFor = null;
		const ok = await ui.confirm({ title: t('Empty {name}?', { name: app.folderLabel(f) }), message: t('All messages will be deleted forever.'), ok: t('Empty'), danger: true });
		if (!ok) return;
		try {
			await api.emptyFolder(f.path);
			await app.loadFolders();
			if (app.folder === f.path) app.loadList(true);
		} catch (e) {
			ui.error(e);
		}
	}
	async function markAllRead(f: Folder) {
		menuFor = null;
		if (app.folder === f.path) {
			const uids = app.items.filter((m) => !m.seen).flatMap((m) => m.thread_uids ?? [m.uid]);
			if (uids.length) await app.setFlag(uids, 'seen', true);
		}
	}

	function dragOver(e: DragEvent, f: Folder) {
		if (f.selectable === false || !e.dataTransfer?.types.includes('application/x-webmail-uids') || f.path === app.folder) return;
		e.preventDefault();
		e.dataTransfer.dropEffect = 'move';
		dropOn = f.path;
	}
	function drop(e: DragEvent, f: Folder) {
		e.preventDefault();
		if (f.selectable === false) return;
		dropOn = null;
		const raw = e.dataTransfer?.getData('application/x-webmail-uids');
		if (!raw) return;
		const uids = JSON.parse(raw) as number[];
		if (f.special === 'junk') app.spam(true, uids);
		else app.move(f.path, uids);
	}
</script>

{#snippet row(f: Folder, depth: number, fav = false)}
	{@const Icon = f.special ? icons[f.special] : FolderIcon}
	{@const kids = fav ? [] : childrenOf(f.path)}
	<li class="group relative">
		<div
			class="rail-item pr-1 {onMail && app.folder === f.path ? 'rail-item-active' : ''} {dropOn === f.path ? 'drop-target' : ''}"
			style:padding-left={`${0.625 + depth * 0.9}rem`}
			role="presentation"
			ondragover={(e) => dragOver(e, f)}
			ondragleave={() => dropOn === f.path && (dropOn = null)}
			ondrop={(e) => drop(e, f)}
		>
			{#if kids.length}
				<button class="-ml-1 rounded p-0.5 hover:bg-zinc-300/60 dark:hover:bg-zinc-700" onclick={() => (collapsed[f.path] = !collapsed[f.path])} aria-label={collapsed[f.path] ? t('Expand') : t('Collapse')} aria-expanded={!collapsed[f.path]}>
					<ChevronRight size={13} class="transition-transform {collapsed[f.path] ? '' : 'rotate-90'}" />
				</button>
			{/if}
			{#if f.selectable === false}
				<!-- container folder (\\Noselect): a tree header only -->
				<span class="flex min-w-0 flex-1 items-center gap-2.5 text-zinc-500 dark:text-zinc-400">
					<Icon size={16} class="shrink-0 opacity-60" aria-hidden="true" />
					<span class="truncate text-[12.5px] font-medium">{f.name}</span>
				</span>
			{:else}
				<button class="flex min-w-0 flex-1 items-center gap-2.5 text-left" onclick={() => openFolder(f.path)} aria-current={onMail && app.folder === f.path ? 'page' : undefined}>
					<Icon size={16} class="shrink-0 opacity-80" aria-hidden="true" />
					<span class="truncate">{app.folderLabel(f)}</span>
				</button>
			{/if}
			{#if f.selectable !== false && f.unread > 0 && f.special !== 'sent' && f.special !== 'trash'}
				<span class="ml-auto rounded-full px-1.5 font-mono text-[11px] font-semibold {f.special === 'inbox' ? 'bg-orange-500 text-white' : 'text-orange-600 dark:text-orange-400'}">{f.unread > 999 ? '999+' : f.unread}</span>
			{/if}
			{#if f.special === 'drafts' && f.total > 0}
				<span class="ml-auto font-mono text-[11px] text-zinc-500">{f.total}</span>
			{/if}
			<div class="relative">
				<button class="icon-btn h-6 w-6 opacity-0 group-hover:opacity-100 focus:opacity-100 {menuFor === f.path + fav ? 'opacity-100' : ''}" onclick={() => (menuFor = menuFor === f.path + fav ? null : f.path + fav)} aria-label={t('Folder actions')} aria-haspopup="menu">
					<EllipsisVertical size={14} />
				</button>
				<Popover open={menuFor === f.path + fav} align="right" cls="w-52">
					{#if f.selectable !== false}
						<button class="menu-item" role="menuitem" onclick={() => ((menuFor = null), app.toggleFavourite(f.path))}>
							<Star size={14} />{app.favourites.includes(f.path) ? t('Remove from favourites') : t('Add to favourites')}
						</button>
					{/if}
					{#if app.folder === f.path && f.unread}
						<button class="menu-item" role="menuitem" onclick={() => markAllRead(f)}><Mail size={14} />{t('Mark all as read')}</button>
					{/if}
					{#if !fav}
						<button class="menu-item" role="menuitem" onclick={() => newFolder(f.path)}><FolderPlus size={14} />{t('New subfolder')}</button>
					{/if}
					{#if f.special === 'trash' || f.special === 'junk'}
						<button class="menu-item text-red-600 dark:text-red-400" role="menuitem" onclick={() => empty(f)}><Trash2 size={14} />{t('Empty folder')}</button>
					{/if}
					{#if !f.special && f.path !== 'INBOX'}
						<button class="menu-item" role="menuitem" onclick={() => rename(f)}><PenSquare size={14} />{t('Rename')}</button>
						<button class="menu-item text-red-600 dark:text-red-400" role="menuitem" onclick={() => remove(f)}><Trash2 size={14} />{t('Delete')}</button>
					{/if}
				</Popover>
			</div>
		</div>
		{#if kids.length && !collapsed[f.path]}
			<ul>
				{#each kids as k (k.path)}{@render row(k, depth + 1)}{/each}
			</ul>
		{/if}
	</li>
{/snippet}

<nav class="flex h-full flex-col" aria-label={t('Folders')}>
	<div class="p-3">
		<button class="btn btn-primary h-10 w-full justify-start gap-2 rounded-xl px-4 text-sm" onclick={() => app.compose()}>
			<PenSquare size={16} aria-hidden="true" />{t('New message')}
		</button>
	</div>
	<div class="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
		{#if favs.length}
			<p class="px-2.5 pt-1 pb-1 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{t('Favourites')}</p>
			<ul class="mb-2">
				{#each favs as f (f.path)}{@render row(f, 0, true)}{/each}
			</ul>
		{/if}
		<div class="flex items-center justify-between px-2.5 pt-1 pb-1">
			<p class="text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{t('Folders')}</p>
			<button class="icon-btn h-6 w-6" onclick={() => newFolder(null)} aria-label={t('New folder')} title={t('New folder')}><FolderPlus size={14} /></button>
		</div>
		{#if !app.folders.length}
			<div class="space-y-2 px-2.5 py-1">
				{#each Array(6) as _, i (i)}<div class="skeleton h-6"></div>{/each}
			</div>
		{:else}
			<ul>
				{#each tops as f (f.path)}{@render row(f, 0)}{/each}
			</ul>
		{/if}
	</div>
	<div class="border-t border-zinc-200 p-2 dark:border-zinc-800/80">
		<a href="/contacts" class="rail-item {page.url.pathname.startsWith('/contacts') ? 'rail-item-active' : ''}" onclick={() => (app.railOpen = false)}><Users size={16} aria-hidden="true" />{t('Contacts')}</a>
		<a href="/settings" class="rail-item {page.url.pathname.startsWith('/settings') ? 'rail-item-active' : ''}" onclick={() => (app.railOpen = false)}><Settings size={16} aria-hidden="true" />{t('Settings')}</a>
		{#if app.session?.quota}
			{@const q = app.session.quota}
			{@const pct = q.limit_kb ? Math.min(100, Math.round((q.used_kb / q.limit_kb) * 100)) : 0}
			<div class="px-2.5 pt-2 pb-1">
				<div class="mb-1 flex justify-between text-[11px] text-zinc-500">
					<span>{t('Storage')}</span><span class="font-mono">{bytes(q.used_kb * 1024)} / {bytes(q.limit_kb * 1024)}</span>
				</div>
				<div class="h-1.5 overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={t('Storage')}>
					<div class="h-full rounded-full {pct > 90 ? 'bg-red-500' : pct > 75 ? 'bg-amber-500' : 'bg-orange-500'}" style:width={`${pct}%`}></div>
				</div>
			</div>
		{/if}
	</div>
</nav>
