<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { FileEntry } from '#lib/types.ts';
	import { bytes, ago, joinPath, parentPath } from '#lib/format.ts';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import ContextMenu, { type MenuItem } from '#lib/components/ContextMenu.svelte';
	import {
		Folder, File as FileIcon, FileCode, FileArchive, Link2, Upload, FolderPlus, FilePlus, Download, Trash2, Pencil, Lock,
		Archive, PackageOpen, RefreshCw, House, ChevronRight, Copy, ArrowUp, FolderOpen, ClipboardCopy, FolderInput, SquareTerminal
	} from '@lucide/svelte';

	// site: a website shared with me (phase 9), file manager limited to that site's folder (scope website:<id>)
	let scope = $state<'home' | 'server' | 'site'>('home');
	let siteId = $state<number | null>(null);
	let siteName = $state('');
	let path = $state('');
	let entries = $state<FileEntry[] | null>(null);
	let compressNames = $state<string[]>([]);
	let uploading = $state<number | null>(null);
	let dragging = $state(false);
	let fileInput: HTMLInputElement | undefined = $state();

	let editOpen = $state(false);
	let editPath = $state('');
	let editText = $state('');
	let editBusy = $state(false);

	let chmodOpen = $state(false);
	let chmod = $state({ path: '', mode: '644', recursive: false });

	let menu: ContextMenu | undefined = $state();

	let compressOpen = $state(false);
	let compress = $state({ dest: 'archive.zip', format: 'zip' as 'zip' | 'tar_gz' | 'tar_zst' });

	const sc = $derived(scope === 'server' ? 'server' : scope === 'site' && siteId ? `website:${siteId}` : undefined);
	const home = $derived(`/var/www/users/${session.user?.username}/`);

	function fromQuery() {
		let p = page.url.searchParams.get('path') ?? '';
		const s = page.url.searchParams.get('scope');
		const site = Number(page.url.searchParams.get('site'));
		if (site > 0) {
			scope = 'site';
			siteId = site;
			api.websites.get(site).then((w) => (siteName = w.name)).catch(() => {});
			path = p.replace(/^\/+/, '').replace(/\/+$/, '');
			return;
		}
		if (p.startsWith('/')) {
			if (p.startsWith(home)) p = p.slice(home.length);
			else if (session.isAdmin) {
				scope = 'server';
				p = p.slice(1);
			} else p = '';
		} else if (s === 'server' && session.isAdmin) scope = 'server';
		path = p.replace(/\/+$/, '');
	}

	// the last folder (per panel user, in this browser): /files without ?path= opens it again
	const lastKey = () => `neximus.files.last.${session.user?.username ?? ''}`;
	let restoring = false;
	function remember() {
		if (scope === 'site') return;
		try {
			localStorage.setItem(lastKey(), JSON.stringify({ scope, path }));
		} catch {
			/* private mode */
		}
	}
	function restore(): boolean {
		try {
			const v = JSON.parse(localStorage.getItem(lastKey()) ?? 'null') as { scope?: string; path?: string } | null;
			if (!v || typeof v.path !== 'string') return false;
			if (v.scope === 'server' && !session.isAdmin) return false;
			scope = v.scope === 'server' ? 'server' : 'home';
			path = v.path.replace(/^\/+/, '').replace(/\/+$/, '');
			return true;
		} catch {
			return false;
		}
	}

	async function load() {
		entries = null;
		try {
			const r = await api.files.list(path, sc);
			entries = r.entries.sort((a, b) => (a.kind === 'dir') === (b.kind === 'dir') ? a.name.localeCompare(b.name) : a.kind === 'dir' ? -1 : 1);
			restoring = false;
		} catch (e) {
			// the remembered folder is gone (or no longer allowed): start at the top instead
			if (restoring && path) {
				restoring = false;
				go('');
				return;
			}
			restoring = false;
			toasts.error(e);
			entries = [];
		}
	}

	function go(p: string) {
		path = p;
		const q = new URLSearchParams();
		if (p) q.set('path', p);
		if (scope === 'server') q.set('scope', 'server');
		if (scope === 'site' && siteId) q.set('site', String(siteId));
		goto(`/files${q.size ? '?' + q : ''}`, { replace: true, shallow: true });
		remember();
		load();
	}

	onMount(() => {
		if (!page.url.search && restore()) {
			restoring = true;
			go(path);
			return;
		}
		fromQuery();
		remember();
		load();
	});

	// a shell in this folder (Terminal page, ?cwd=): the user's own shell from ~, root's from / in the server view
	const canTerminal = $derived(session.can('can_use_terminal') && !session.readOnly && scope !== 'site');
	function openTerminal(rel: string) {
		const q = new URLSearchParams();
		if (rel) q.set('cwd', rel);
		if (scope === 'server') q.set('scope', 'server');
		goto(`/terminal${q.size ? '?' + q : ''}`);
	}

	const crumbs = $derived(path ? path.split('/').map((name, i, a) => ({ name, path: a.slice(0, i + 1).join('/') })) : []);
	// what the server can extract (agent: files.rs archive_kind)
	const isArchive = (n: string) => /\.(zip|7z|tar|tar\.gz|tgz|tar\.zst|tar\.xz|tar\.bz2)$/i.test(n);
	const isText = (e: FileEntry) => e.kind === 'file' && e.size < 5 * 1024 * 1024 && !/\.(png|jpe?g|gif|webp|avif|ico|pdf|zip|gz|tgz|zst|xz|bz2|rar|7z|mp[34]|webm|woff2?|ttf|otf|eot|so|bin|exe|iso|img|sqlite|db)$/i.test(e.name);

	function open(e: FileEntry) {
		const p = joinPath(path, e.name);
		if (e.kind === 'dir') go(p);
		else if (isText(e)) edit(p);
		else api.files.download(p, sc).catch(toasts.error.bind(toasts));
	}

	async function edit(p: string) {
		try {
			const r = await api.files.read(p, sc);
			if (r.binary) {
				toasts.info(t('Binary file: downloading instead.'));
				return api.files.download(p, sc);
			}
			editPath = p;
			editText = r.content;
			editOpen = true;
		} catch (e) {
			toasts.error(e);
		}
	}
	async function saveEdit() {
		editBusy = true;
		try {
			await api.files.write(editPath, editText, sc);
			toasts.ok(t('Saved'));
			editOpen = false;
			load();
		} catch (e) {
			toasts.error(e);
		} finally {
			editBusy = false;
		}
	}

	async function upload(files: File[]) {
		if (!files.length) return;
		uploading = 0;
		try {
			await api.files.upload(path, files, (p) => (uploading = p), sc);
			toasts.ok(t("{length} file{v} uploaded", { length: files.length, v: files.length > 1 ? 's' : '' }));
			load();
		} catch (e) {
			toasts.error(e);
		} finally {
			uploading = null;
		}
	}
	function drop(e: DragEvent) {
		e.preventDefault();
		dragging = false;
		upload(Array.from(e.dataTransfer?.files ?? []));
	}

	async function mkdir() {
		const n = await dialogs.prompt({ title: t('New folder'), label: t('Name'), confirm: t('Create') });
		if (!n) return;
		try {
			await api.files.mkdir(joinPath(path, n), sc);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function newFile() {
		const n = await dialogs.prompt({ title: t('New file'), label: t('Name'), placeholder: 'index.html', confirm: t('Create') });
		if (!n) return;
		try {
			await api.files.write(joinPath(path, n), '', sc);
			await load();
			edit(joinPath(path, n));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function rename(e: FileEntry) {
		const n = await dialogs.prompt({ title: t("Rename {name}", { name: e.name }), label: t('New name or path'), value: e.name, confirm: t('Rename') });
		if (!n || n === e.name) return;
		try {
			await api.files.rename(joinPath(path, e.name), n.includes('/') ? n.replace(/^\//, '') : joinPath(path, n), sc);
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function copy(e: FileEntry) {
		const n = await dialogs.prompt({ title: t("Copy {name}", { name: e.name }), label: t('Copy to (path from the root)'), value: joinPath(path, `copy-of-${e.name}`), confirm: t('Copy') });
		if (!n) return;
		try {
			await api.files.copy(joinPath(path, e.name), n.replace(/^\//, ''), sc);
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function removeSelected(names: string[]) {
		if (!names.length) return;
		if (!(await dialogs.confirm({ title: t("Delete {length} item{v}?", { length: names.length, v: names.length > 1 ? 's' : '' }), body: names.slice(0, 8).join('\n') + (names.length > 8 ? '\n…' : ''), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.files.remove(names.map((n) => joinPath(path, n)), sc);
			toasts.ok(t('Deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function startChmod(e: FileEntry) {
		chmod = { path: joinPath(path, e.name), mode: e.mode.replace(/^0(?=\d{3}$)/, ''), recursive: false };
		chmodOpen = true;
	}
	async function doChmod(ev: SubmitEvent) {
		ev.preventDefault();
		try {
			await api.files.chmod(chmod.path, chmod.mode, chmod.recursive, sc);
			chmodOpen = false;
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function extract(e: FileEntry, here = false) {
		const dest = here ? path : await dialogs.prompt({ title: t("Extract {name}", { name: e.name }), label: t('Into folder'), value: path, confirm: t('Extract') });
		if (dest === null) return;
		try {
			toasts.info(t('Extracting…'));
			await api.files.extract(joinPath(path, e.name), dest.replace(/^\//, ''), sc);
			toasts.ok(t('Extracted'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function doCompress(ev: SubmitEvent) {
		ev.preventDefault();
		try {
			toasts.info(t('Compressing…'));
			await api.files.compress(compressNames.map((n) => joinPath(path, n)), joinPath(path, compress.dest), compress.format, sc);
			compressOpen = false;
			toasts.ok(t('Archive created'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	$effect(() => {
		const ext = { zip: '.zip', tar_gz: '.tar.gz', tar_zst: '.tar.zst' }[compress.format];
		const base = compress.dest.replace(/\.(zip|tar\.gz|tar\.zst)$/, '');
		if (!compress.dest.endsWith(ext)) compress.dest = base + ext;
	});
	function startCompress(rows: FileEntry[]) {
		compressNames = rows.map((e) => e.name);
		compress.dest = rows.length === 1 ? rows[0].name + '.zip' : 'archive.zip';
		compressOpen = true;
	}
	// the path as the user knows it: from / (server), from ~ (home), from the site's folder (shared site)
	function fullPath(name: string) {
		const p = joinPath(path, name);
		return scope === 'server' ? '/' + p : scope === 'site' ? p : home + p;
	}
	async function copyPath(name: string) {
		try {
			await navigator.clipboard.writeText(fullPath(name));
			toasts.ok(t('Path copied'));
		} catch {
			toasts.error(t('The browser did not allow copying'));
		}
	}

	// right-click / long-press on a row: the row's actions (or, with several selected, what works on all of them)
	function rowMenu(e: FileEntry, rows: FileEntry[], at: { x: number; y: number }) {
		const ro = session.readOnly;
		let items: MenuItem[];
		if (rows.length > 1) {
			items = [
				{ label: t('Compress {n} items', { n: rows.length }), icon: Archive, disabled: ro, run: () => startCompress(rows) },
				'separator',
				{ label: t('Delete {n} items', { n: rows.length }), icon: Trash2, danger: true, disabled: ro, run: () => removeSelected(rows.map((r) => r.name)) }
			];
		} else {
			const file = e.kind === 'file';
			items = [
				e.kind === 'dir' ? { label: t('Open'), icon: FolderOpen, run: () => go(joinPath(path, e.name)) } : 'separator',
				...(e.kind === 'dir' && canTerminal ? [{ label: t('Open terminal here'), icon: SquareTerminal, run: () => openTerminal(joinPath(path, e.name)) }] : []),
				...(file && isText(e) ? [{ label: t('Edit'), icon: Pencil, disabled: ro, run: () => edit(joinPath(path, e.name)) }] : []),
				...(file ? [{ label: t('Download'), icon: Download, run: () => api.files.download(joinPath(path, e.name), sc).catch(toasts.error.bind(toasts)) }] : []),
				...(file && isArchive(e.name)
					? [
							'separator' as const,
							{ label: t('Extract here'), icon: PackageOpen, disabled: ro, run: () => extract(e, true) },
							{ label: t('Extract to…'), icon: FolderInput, disabled: ro, run: () => extract(e) }
						]
					: []),
				'separator',
				{ label: t('Rename / move'), icon: FileIcon, disabled: ro, run: () => rename(e) },
				{ label: t('Copy'), icon: Copy, disabled: ro, run: () => copy(e) },
				{ label: t('Compress'), icon: Archive, disabled: ro, run: () => startCompress([e]) },
				{ label: t('Permissions'), icon: Lock, disabled: ro, run: () => startChmod(e) },
				{ label: t('Copy path'), icon: ClipboardCopy, run: () => copyPath(e.name) },
				'separator',
				{ label: t('Delete'), icon: Trash2, danger: true, disabled: ro, run: () => removeSelected([e.name]) }
			];
		}
		menu?.show(at.x, at.y, items);
	}
	// right-click on the empty part of the list / the folder bar
	function folderMenu(ev: MouseEvent) {
		const tgt = ev.target as HTMLElement;
		if (tgt.closest('tbody tr, input, textarea, select, .ctxmenu')) return;
		ev.preventDefault();
		const ro = session.readOnly;
		menu?.show(ev.clientX, ev.clientY, [
			{ label: t('New folder'), icon: FolderPlus, disabled: ro, run: mkdir },
			{ label: t('New file'), icon: FilePlus, disabled: ro, run: newFile },
			{ label: t('Upload'), icon: Upload, disabled: ro, run: () => fileInput?.click() },
			'separator',
			...(path ? [{ label: t('Parent folder'), icon: ArrowUp, run: () => go(parentPath(path)) }] : []),
			{ label: t('Refresh'), icon: RefreshCw, run: load },
			...(canTerminal ? [{ label: t('Open terminal here'), icon: SquareTerminal, run: () => openTerminal(path) }] : []),
			{ label: t('Copy path'), icon: ClipboardCopy, run: () => copyPath('') }
		]);
	}

	function iconFor(e: FileEntry) {
		if (e.kind === 'dir') return Folder;
		if (e.kind === 'link') return Link2;
		if (isArchive(e.name)) return FileArchive;
		if (/\.(php|js|ts|css|html?|json|ya?ml|conf|env|sh|py|sql|md|xml|ini|toml)$/i.test(e.name)) return FileCode;
		return FileIcon;
	}
	function switchScope(s: 'home' | 'server') {
		scope = s;
		go('');
	}

	const columns: Col<FileEntry>[] = [
		// folders first, then by name
		{ key: 'name', label: t('Name'), sort: (e) => `${e.kind === 'dir' ? 0 : 1}${e.name.toLowerCase()}` },
		{ key: 'size', label: t('Size'), sort: (e) => (e.kind === 'dir' ? null : e.size) },
		{ key: 'mode', label: t('Mode'), sort: (e) => e.mode },
		{ key: 'owner', label: t('Owner'), sort: (e) => e.owner },
		{ key: 'mtime', label: t('Modified'), sort: (e) => e.mtime },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<FileEntry>[] = [
		{
			key: 'kind',
			label: t('Kind'),
			options: [
				{ value: 'dir', label: t('folders'), test: (e) => e.kind === 'dir' },
				{ value: 'file', label: t('files'), test: (e) => e.kind !== 'dir' },
				{ value: 'archive', label: t('archives'), test: (e) => e.kind === 'file' && isArchive(e.name) }
			]
		}
	];
	const bulk: BulkAction<FileEntry>[] = [
		{
			label: t('Download'),
			icon: Download,
			mutating: false,
			show: (rows) => rows.length === 1 && rows[0].kind === 'file',
			run: (rows) => api.files.download(joinPath(path, rows[0].name), sc).catch(toasts.error.bind(toasts))
		},
		{ label: t('Compress'), icon: Archive, run: (rows) => startCompress(rows) },
		{ label: t('Delete'), icon: Trash2, danger: true, run: (rows) => removeSelected(rows.map((e) => e.name)) }
	];
</script>

<svelte:head><title>{t("Files · Cockpit")}</title></svelte:head>

<input type="file" multiple class="hidden" bind:this={fileInput} onchange={(e) => { const inp = e.target as HTMLInputElement; upload(Array.from(inp.files ?? [])); inp.value = ''; }} />

<PageHeader title={t("Files")} subtitle={scope === 'server' ? t('Whole server (root)') : scope === 'site' ? t('Website {name} (shared with you)', { name: siteName || '…' }) : t('Your home folder')} back={scope === 'site' && siteId ? `/websites/${siteId}` : undefined}>
	{#snippet actions()}
		{#if session.isAdmin && scope !== 'site'}
			<select class="select w-auto" value={scope} onchange={(e) => switchScope((e.target as HTMLSelectElement).value as 'home' | 'server')}>
				<option value="home">{t("My home")}</option><option value="server">{t("Server /")}</option>
			</select>
		{/if}
		<button class="btn" onclick={mkdir}><FolderPlus size={15} /> {t("Folder")}</button>
		<button class="btn" onclick={newFile}><FilePlus size={15} /> {t("File")}</button>
		<button class="btn btn-primary" onclick={() => fileInput?.click()}><Upload size={15} /> {t("Upload")}</button>
	{/snippet}
</PageHeader>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div
	class="card relative {dragging ? 'ring-2 ring-accent-500' : ''}"
	oncontextmenu={folderMenu}
	ondragover={(e) => { e.preventDefault(); dragging = true; }}
	ondragleave={() => (dragging = false)}
	ondrop={drop}
>
	<div class="flex flex-wrap items-center gap-1 border-b border-zinc-200 px-2 py-1.5 dark:border-zinc-800">
		<button class="btn btn-ghost btn-sm" onclick={() => go('')}><House size={14} /> {scope === 'server' ? '/' : scope === 'site' ? siteName || t('site') : '~'}</button>
		{#each crumbs as c (c.path)}
			<ChevronRight size={13} class="text-zinc-400" />
			<button class="btn btn-ghost btn-sm mono" onclick={() => go(c.path)}>{c.name}</button>
		{/each}
		<div class="ml-auto flex items-center gap-1">
			{#if path}<button class="btn btn-ghost btn-sm" onclick={() => go(parentPath(path))} title={t("Parent folder")}><ArrowUp size={13} /> ..</button>{/if}
			{#if canTerminal}<button class="btn btn-ghost btn-icon btn-sm" onclick={() => openTerminal(path)} title={t("Open terminal here")}><SquareTerminal size={13} /></button>{/if}
			<button class="btn btn-ghost btn-icon btn-sm" onclick={load} title={t("Refresh")}><RefreshCw size={13} /></button>
		</div>
	</div>

	{#if uploading !== null}
		<div class="border-b border-zinc-200 px-3 py-2 dark:border-zinc-800">
			<div class="mb-1 text-xs muted">{t("Uploading…")} {uploading}%</div>
			<div class="h-1.5 overflow-hidden rounded bg-zinc-200 dark:bg-zinc-800"><div class="h-full bg-accent-500 transition-[width]" style="width: {uploading}%"></div></div>
		</div>
	{/if}

	{#key `${scope}:${path}`}
		<DataTable
			key="files"
			rows={entries}
			rowId={(e) => e.name}
			{columns}
			{filters}
			{bulk}
			defaultSort={{ key: 'name', dir: 'asc' }}
			search={(e) => [e.name, e.owner, e.target]}
			placeholder={t("Filter this folder")}
			loadingRows={8}
			oncontextrow={rowMenu}
			bare
		>
			{#snippet empty()}<Empty icon={Folder} title={t("Empty folder")} text={t("Drop files here or use Upload.")} />{/snippet}
			{#snippet row(e)}
				{@const Icon = iconFor(e)}
				<td data-label={t("Name")}>
					<button class="flex min-w-0 items-center gap-2 text-left hover:underline" onclick={() => open(e)}>
						<Icon size={15} class="shrink-0 {e.kind === 'dir' ? 'text-amber-500' : 'text-zinc-400'}" />
						<span class="truncate">{e.name}</span>
						{#if e.target}<span class="truncate text-xs muted">→ {e.target}</span>{/if}
					</button>
				</td>
				<td data-label={t("Size")} class="muted tabular-nums">{e.kind === 'dir' ? '—' : bytes(e.size)}</td>
				<td data-label={t("Mode")}><button class="mono text-[12px] hover:underline" onclick={() => startChmod(e)}>{e.mode}</button></td>
				<td data-label={t("Owner")} class="muted">{e.owner}</td>
				<td data-label={t("Modified")} class="muted">{ago(e.mtime)}</td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if e.kind === 'file'}
						{#if isText(e)}<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => edit(joinPath(path, e.name))}><Pencil size={13} /></button>{/if}
						{#if isArchive(e.name)}<button class="btn btn-ghost btn-icon btn-sm" title={t("Extract")} onclick={() => extract(e)}><PackageOpen size={13} /></button>{/if}
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Download")} onclick={() => api.files.download(joinPath(path, e.name), sc).catch(toasts.error.bind(toasts))}><Download size={13} /></button>
					{/if}
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Rename / move")} onclick={() => rename(e)}><FileIcon size={13} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Copy")} onclick={() => copy(e)}><Copy size={13} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Permissions")} onclick={() => startChmod(e)}><Lock size={13} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => removeSelected([e.name])}><Trash2 size={13} /></button>
				</td>
			{/snippet}
		</DataTable>
	{/key}
	{#if dragging}
		<div class="pointer-events-none absolute inset-0 flex items-center justify-center rounded-lg bg-accent-500/10 text-sm font-medium text-accent-600">{t("Drop to upload")}</div>
	{/if}
</div>

<ContextMenu bind:this={menu} />

<Modal bind:open={editOpen} title={editPath} size="full">
	<CodeEditor bind:value={editText} height="65dvh" />
	{#snippet footer()}
		<button class="btn" onclick={() => (editOpen = false)}>{t("Close")}</button>
		<button class="btn btn-primary" onclick={saveEdit} disabled={editBusy}>{t("Save")}</button>
	{/snippet}
</Modal>

<Modal bind:open={chmodOpen} title={t("Permissions")} size="sm">
	<form id="cm" class="space-y-3" onsubmit={doChmod}>
		<div class="mono text-xs break-all muted">{chmod.path}</div>
		<div><label class="label" for="md">{t("Mode")}</label><input id="md" class="input mono" bind:value={chmod.mode} pattern="[0-7]{'{3,4}'}" required /></div>
		<div class="flex flex-wrap gap-1">{#each ['644', '664', '600', '755', '775', '700'] as m (m)}<button type="button" class="btn btn-sm" onclick={() => (chmod.mode = m)}>{m}</button>{/each}</div>
		<label class="flex items-center gap-2 text-[13px]"><input type="checkbox" class="checkbox" bind:checked={chmod.recursive} /> {t("Apply to everything inside")}</label>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (chmodOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="cm">{t("Apply")}</button>
	{/snippet}
</Modal>

<Modal bind:open={compressOpen} title={t("Compress {n} item(s)", { n: compressNames.length })} size="sm">
	<form id="cp" class="space-y-3" onsubmit={doCompress}>
		<div><label class="label" for="cf">{t("Format")}</label><select id="cf" class="select" bind:value={compress.format}><option value="zip">{t("zip")}</option><option value="tar_gz">{t("tar.gz")}</option><option value="tar_zst">{t("tar.zst")}</option></select></div>
		<div><label class="label" for="cd">{t("Archive name")}</label><input id="cd" class="input mono" bind:value={compress.dest} required /></div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (compressOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="cp">{t("Compress")}</button>
	{/snippet}
</Modal>
