<script lang="ts">
	// Container file manager (phase 11): browse the whole container filesystem (running or stopped), edit text files,
	// upload, download, rename and delete. Writes outside a volume/bind mount are lost when the container is recreated.
	import { t } from '#lib/i18n.svelte.ts';
	import DataTable, { type Col, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { CDir, CFile, CMount } from '#lib/types.ts';
	import { bytes, ago } from '#lib/format.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import ContextMenu, { type MenuItem } from '#lib/components/ContextMenu.svelte';
	import {
		Folder,
		File as FileIcon,
		FileText,
		FileSymlink,
		FileArchive,
		HardDrive,
		House,
		ChevronRight,
		ArrowUp,
		RefreshCw,
		FolderPlus,
		FilePlus,
		Upload,
		Download,
		Pencil,
		Trash2,
		TextCursorInput,
		TriangleAlert,
		CircleStop,
		Lock,
		FolderOpen,
		PackageOpen,
		FolderInput,
		ClipboardCopy
	} from '@lucide/svelte';

	let {
		id,
		canWrite,
		writeHint = '',
		ready = true
	}: {
		/** container id or name */
		id: string;
		/** owner, admin or manager (operators only read and download) */
		canWrite: boolean;
		writeHint?: string;
		/** my access is known (until then writes stay off without a "denied" note) */
		ready?: boolean;
	} = $props();

	const MAX_EDIT = 2 * 1024 * 1024;
	// the last folder of this container (in this browser): coming back to the tab opens it again
	const lastKey = () => `neximus.cfiles.last.${id}`;
	function savedPath(): string {
		try {
			const v = localStorage.getItem(lastKey());
			return v && v.startsWith('/') && v.length < 4096 ? v : '/';
		} catch {
			return '/';
		}
	}
	const startPath = savedPath();
	let path = $state(startPath);
	let pathInput = $state(startPath);
	let restored = startPath !== '/';
	let dir = $state<CDir | null>(null);
	let rows = $state<CFile[] | null>(null);
	let error = $state<string | null>(null);
	let uploading = $state<number | null>(null);
	let dragging = $state(false);
	let fileInput: HTMLInputElement | undefined = $state();
	let menu: ContextMenu | undefined = $state();

	const mount = $derived<CMount | null>(dir?.mount ?? null);
	const roMount = $derived(mount?.rw === false);
	const write = $derived(canWrite && !session.readOnly && !roMount);
	const denied = $derived(
		session.readOnly ? t('Read-only view') : roMount ? t('This folder is a read-only mount in the container') : writeHint || t('Only the owner or a manager can change files')
	);
	// delete/rename need `docker exec`, or a volume/bind mount when the container is stopped (writes, uploads and mkdir work anywhere)
	const structural = $derived(write && !!dir && (dir.running || mount?.kind === 'volume' || mount?.kind === 'bind'));
	const structuralHint = $derived(!write ? denied : t('The container is stopped: delete and rename work only inside volumes and bind mounts'));

	const join = (d: string, n: string) => (d === '/' ? `/${n}` : `${d.replace(/\/+$/, '')}/${n}`);
	const parent = (p: string) => (p === '/' ? '/' : p.replace(/\/[^/]+\/?$/, '') || '/');
	const crumbs = $derived(
		path
			.split('/')
			.filter(Boolean)
			.map((name, i, a) => ({ name, path: '/' + a.slice(0, i + 1).join('/') }))
	);

	function normalize(p: string): string | null {
		let v = p.trim();
		if (!v.startsWith('/')) v = '/' + v;
		if (v.includes('\0')) return null;
		const parts: string[] = [];
		for (const seg of v.split('/')) {
			if (!seg || seg === '.') continue;
			if (seg === '..') parts.pop();
			else parts.push(seg);
		}
		return '/' + parts.join('/');
	}

	let seq = 0;
	async function load() {
		const my = ++seq;
		error = null;
		rows = null;
		try {
			const d = await api.cfiles.list(id, path);
			if (my !== seq) return;
			dir = d;
			rows = d.entries ?? [];
			if (d.path && d.path !== path) path = d.path;
			pathInput = path;
			restored = false;
			try {
				localStorage.setItem(lastKey(), path);
			} catch {
				/* private mode */
			}
		} catch (e) {
			if (my !== seq) return;
			// the remembered folder is gone (container recreated): start at /
			if (restored && path !== '/') {
				restored = false;
				path = '/';
				return;
			}
			error = e instanceof Error ? e.message : String(e);
			rows = [];
		}
	}
	$effect(() => {
		void path;
		void id;
		load();
	});

	function go(p: string) {
		const n = normalize(p);
		if (!n) return;
		path = n;
	}

	// ---- editor
	let editOpen = $state(false);
	let editPath = $state('');
	let editText = $state('');
	let editOrig = $state('');
	let editBusy = $state(false);
	let editMount = $state<CMount | null>(null);
	let editNew = $state(false);
	let editResolved = $state<string | null>(null);
	const LANG: Record<string, string> = {
		conf: 'config', ini: 'ini', env: 'env', yml: 'yaml', yaml: 'yaml', json: 'json', js: 'javascript', ts: 'typescript', mjs: 'javascript',
		py: 'python', php: 'php', sh: 'shell', bash: 'shell', sql: 'sql', html: 'html', htm: 'html', css: 'css', xml: 'xml', md: 'markdown',
		toml: 'toml', rb: 'ruby', go: 'go', rs: 'rust', txt: 'text', log: 'log', service: 'systemd', dockerfile: 'dockerfile'
	};
	const lang = (p: string) => {
		const n = p.split('/').pop()?.toLowerCase() ?? '';
		if (n === 'dockerfile') return 'dockerfile';
		if (n.startsWith('.env')) return 'env';
		if (n === 'nginx.conf' || p.includes('/nginx/')) return 'nginx';
		return LANG[n.split('.').pop() ?? ''] ?? 'text';
	};

	async function edit(f: CFile) {
		const p = join(path, f.name);
		if (f.size > MAX_EDIT) {
			toasts.push('info', t('{name} is larger than 2 MB: download it instead.', { name: f.name }));
			return;
		}
		try {
			const r = await api.cfiles.read(id, p).catch(async (e) => {
				if (e instanceof ApiError && e.status === 413) {
					if (await dialogs.confirm({ title: t('{name} is too large to edit', { name: f.name }), body: e.message, confirm: t('Download') })) download(f);
					return null;
				}
				throw e;
			});
			if (!r) return;
			if (r.encoding === 'base64') {
				toasts.push('info', t('{name} is a binary file: download it instead.', { name: f.name }));
				return;
			}
			editPath = p;
			editText = editOrig = r.content;
			editMount = r.mount ?? mount;
			editResolved = r.resolved ?? null;
			editNew = false;
			editOpen = true;
		} catch (e) {
			toasts.error(e);
		}
	}
	async function newFile() {
		const n = await dialogs.prompt({ title: t('New file'), label: t('Name'), placeholder: 'config.yml', confirm: t('Create') });
		const name = n?.trim();
		if (!name) return;
		if (name.includes('/')) return toasts.push('error', t('A name cannot contain "/".'));
		if ((rows ?? []).some((r) => r.name === name)) return toasts.push('error', t('{name} already exists.', { name }));
		editPath = join(path, name);
		editText = editOrig = '';
		editMount = mount;
		editResolved = null;
		editNew = true;
		editOpen = true;
	}
	async function saveEdit() {
		if (!write) return;
		const persistent = editMount?.persistent ?? true;
		const ok = await dialogs.confirm({
			title: t('Save {path}?', { path: editPath }),
			body: persistent ? t('The file in the container is replaced.') : t('This path is not in a volume: the change is lost when the container is recreated.'),
			confirm: t('Save')
		});
		if (!ok) return;
		editBusy = true;
		try {
			await api.cfiles.write(id, { path: editPath, content: editText, encoding: 'utf8', create: editNew || undefined });
			toasts.ok(t('Saved {path}', { path: editPath }));
			editOrig = editText;
			editNew = false;
			editOpen = false;
			load();
		} catch (e) {
			toasts.error(e);
		} finally {
			editBusy = false;
		}
	}
	async function closeEdit() {
		if (editText !== editOrig && !(await dialogs.confirm({ title: t('Discard your changes?'), confirm: t('Discard'), danger: true }))) {
			editOpen = true;
			return;
		}
		editOpen = false;
	}

	// ---- structure changes
	async function mkdir() {
		const n = (await dialogs.prompt({ title: t('New folder'), label: t('Name'), confirm: t('Create') }))?.trim();
		if (!n) return;
		if (n.includes('/')) return toasts.push('error', t('A name cannot contain "/".'));
		try {
			await api.cfiles.mkdir(id, join(path, n));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function rename(f: CFile) {
		const from = join(path, f.name);
		const to = (await dialogs.prompt({ title: t('Rename / move {name}', { name: f.name }), label: t('New path'), value: from, confirm: t('Rename') }))?.trim();
		if (!to || to === from) return;
		const n = normalize(to);
		if (!n || n === '/') return;
		try {
			await api.cfiles.rename(id, from, n);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	const PROTECTED = ['/', '/proc', '/sys', '/dev'];
	async function remove(list: CFile[]) {
		const items = list.filter((f) => !PROTECTED.includes(join(path, f.name)));
		if (!items.length) return;
		const dirs = items.filter((f) => f.type === 'dir');
		if (dirs.length) {
			const ok = await dialogs.confirm({
				title: t('Delete {n} item(s)?', { n: items.length }),
				body: t('Folders are deleted with all their contents: {list}', { list: dirs.map((d) => d.name).slice(0, 8).join(', ') + (dirs.length > 8 ? '…' : '') }),
				confirm: t('Delete'),
				danger: true
			});
			if (!ok) return;
		}
		await runBulk(items, {
			label: t('Delete'),
			name: (f) => join(path, f.name),
			confirm: !dirs.length,
			danger: true,
			run: (f) => api.cfiles.remove(id, join(path, f.name), f.type === 'dir')
		});
		load();
	}
	function download(f: CFile) {
		const p = join(path, f.name);
		api.cfiles.download(id, p, f.type === 'dir' ? `${f.name}.tar.gz` : f.name).catch((e) => toasts.error(e));
	}

	// ---- upload
	async function upload(files: File[]) {
		if (!files.length) return;
		if (!write) return toasts.push('error', denied);
		const clash = files.filter((x) => (rows ?? []).some((r) => r.name === x.name));
		let overwrite = false;
		if (clash.length) {
			overwrite = await dialogs.confirm({
				title: t('Replace {n} existing file(s)?', { n: clash.length }),
				body: clash.map((c) => c.name).slice(0, 8).join(', ') + (clash.length > 8 ? '…' : ''),
				confirm: t('Replace'),
				danger: true
			});
			if (!overwrite) files = files.filter((x) => !clash.includes(x));
			if (!files.length) return;
		}
		uploading = 0;
		try {
			try {
				await api.cfiles.upload(id, path, files, overwrite, (p) => (uploading = p));
			} catch (e) {
				// someone created one of the names meanwhile: ask, then send again with overwrite=1
				if (!(e instanceof ApiError && e.status === 409) || overwrite) throw e;
				if (!(await dialogs.confirm({ title: t('Replace existing files?'), body: e.message, confirm: t('Replace'), danger: true }))) return;
				uploading = 0;
				await api.cfiles.upload(id, path, files, true, (p) => (uploading = p));
			}
			toasts.ok(t('Uploaded {n} file(s)', { n: files.length }));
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

	const fmtMode = (m: string | number) => (typeof m === 'number' ? (m & 0o7777).toString(8).padStart(4, '0') : m);
	const isArchive = (n: string) => /\.(tar|tgz|gz|zip|zst|bz2|xz|7z)$/i.test(n);
	// what the server can unpack (proto/src/archive.rs)
	const canExtract = (n: string) => /\.(zip|7z|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|tar\.zst)$/i.test(n);

	// ---- extract (the agent copies the archive out, checks and unpacks it on the host, copies the files back)
	let extracting = $state(false);
	async function extract(f: CFile, here = false) {
		const archive = join(path, f.name);
		const dest = here ? path : (await dialogs.prompt({ title: t('Extract {name}', { name: f.name }), label: t('Into folder (path in the container)'), value: path, confirm: t('Extract') }))?.trim();
		if (!dest) return;
		const n = normalize(dest);
		if (!n) return;
		extracting = true;
		try {
			toasts.push('info', t('Extracting…'));
			const r = await api.cfiles.extract(id, archive, n);
			toasts.ok(t('Extracted {n} file(s) into {path}', { n: r.files, path: r.dest }));
			if (n === path) load();
			else go(n);
		} catch (e) {
			toasts.error(e);
		} finally {
			extracting = false;
		}
	}
	async function copyPath(p: string) {
		try {
			await navigator.clipboard.writeText(p);
			toasts.ok(t('Path copied'));
		} catch {
			toasts.push('error', t('The browser did not allow copying'));
		}
	}

	// right-click / long-press on a row
	function rowMenu(f: CFile, sel: CFile[], at: { x: number; y: number }) {
		let items: MenuItem[];
		if (sel.length > 1) {
			items = [
				{ label: t('Download'), icon: Download, run: () => sel.forEach(download) },
				'separator',
				{ label: t('Delete {n} items', { n: sel.length }), icon: Trash2, danger: true, disabled: !structural, run: () => remove(sel) }
			];
		} else {
			const p = join(path, f.name);
			items = [
				f.type === 'dir' ? { label: t('Open'), icon: FolderOpen, run: () => go(p) } : 'separator',
				...(f.type === 'link' && f.link_target ? [{ label: t('Open link target'), icon: FolderOpen, run: () => go(f.link_target!.startsWith('/') ? f.link_target! : join(path, f.link_target!)) }] : []),
				...(f.type === 'file' ? [{ label: write ? t('Edit') : t('View'), icon: Pencil, disabled: f.size > MAX_EDIT, run: () => edit(f) }] : []),
				{ label: f.type === 'dir' ? t('Download as .tar.gz') : t('Download'), icon: Download, run: () => download(f) },
				...(f.type === 'file' && canExtract(f.name)
					? [
							'separator' as const,
							{ label: t('Extract here'), icon: PackageOpen, disabled: !write || extracting, run: () => extract(f, true) },
							{ label: t('Extract to…'), icon: FolderInput, disabled: !write || extracting, run: () => extract(f) }
						]
					: []),
				'separator',
				{ label: t('Rename / move'), icon: TextCursorInput, disabled: !structural, run: () => rename(f) },
				{ label: t('Copy path'), icon: ClipboardCopy, run: () => copyPath(p) },
				'separator',
				{ label: t('Delete'), icon: Trash2, danger: true, disabled: !structural, run: () => remove([f]) }
			];
		}
		menu?.show(at.x, at.y, items);
	}
	// right-click outside the rows (folder bar, path field area, empty list)
	function folderMenu(ev: MouseEvent) {
		if ((ev.target as HTMLElement).closest('tbody tr, input, textarea, select, .ctxmenu')) return;
		ev.preventDefault();
		menu?.show(ev.clientX, ev.clientY, [
			{ label: t('New folder'), icon: FolderPlus, disabled: !write, run: mkdir },
			{ label: t('New file'), icon: FilePlus, disabled: !write, run: newFile },
			{ label: t('Upload'), icon: Upload, disabled: !write, run: () => fileInput?.click() },
			'separator',
			...(path !== '/' ? [{ label: t('Parent folder'), icon: ArrowUp, run: () => go(parent(path)) }] : []),
			{ label: t('Refresh'), icon: RefreshCw, run: load },
			{ label: t('Copy path'), icon: ClipboardCopy, run: () => copyPath(path) }
		]);
	}
	function iconFor(f: CFile) {
		if (f.type === 'dir') return Folder;
		if (f.type === 'link') return FileSymlink;
		if (isArchive(f.name)) return FileArchive;
		if (/\.(conf|ini|ya?ml|json|env|txt|md|sh|php|py|js|ts|html?|css|xml|toml|sql|log)$/i.test(f.name) || f.name.startsWith('.')) return FileText;
		return FileIcon;
	}
	const mountTone: Record<string, string> = { volume: 'pill-green', bind: 'pill-blue', tmpfs: 'pill-violet', image: 'pill-amber' };
	const mountLabel = (m: CMount) => ({ volume: t('volume'), bind: t('bind mount'), tmpfs: 'tmpfs', image: t('image layer') })[m.kind] + (m.name ? ` · ${m.name}` : '');

	const columns: Col<CFile>[] = [
		{ key: 'name', label: t('Name'), sort: (f) => `${f.type === 'dir' ? 0 : 1}${f.name.toLowerCase()}` },
		{ key: 'size', label: t('Size'), sort: (f) => (f.type === 'dir' ? -1 : f.size) },
		{ key: 'mtime', label: t('Modified'), sort: (f) => f.mtime },
		{ key: 'mode', label: t('Mode'), sort: (f) => String(fmtMode(f.mode)) },
		{ key: 'owner', label: t('Owner'), sort: (f) => f.uid },
		{ key: 'actions', label: '' }
	];
	const bulk: BulkAction<CFile>[] = $derived([
		{ label: t('Download'), icon: Download, mutating: false, run: (r) => r.forEach(download) },
		...(structural ? [{ label: t('Delete'), icon: Trash2, danger: true, run: (r: CFile[]) => remove(r) }] : [])
	]);
</script>

<input type="file" multiple class="hidden" bind:this={fileInput} onchange={(e) => { const inp = e.target as HTMLInputElement; upload(Array.from(inp.files ?? [])); inp.value = ''; }} />

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div
	class="relative rounded-lg border border-zinc-200 dark:border-zinc-800 {dragging ? 'ring-2 ring-accent-500' : ''}"
	oncontextmenu={folderMenu}
	ondragover={(e) => { if (write) { e.preventDefault(); dragging = true; } }}
	ondragleave={() => (dragging = false)}
	ondrop={drop}
>
	<div class="flex flex-wrap items-center gap-2 border-b border-zinc-200 px-2 py-2 dark:border-zinc-800">
		<nav class="flex min-w-0 flex-1 flex-wrap items-center gap-0.5" aria-label={t('Path')}>
			<button class="btn btn-ghost btn-sm" onclick={() => go('/')} title="/"><House size={14} /></button>
			{#each crumbs as c (c.path)}
				<ChevronRight size={13} class="text-zinc-400" />
				<button class="btn btn-ghost btn-sm mono max-w-[16ch] truncate" onclick={() => go(c.path)}>{c.name}</button>
			{/each}
		</nav>
		<div class="flex flex-wrap items-center gap-1">
			{#if path !== '/'}<button class="btn btn-ghost btn-sm" onclick={() => go(parent(path))} title={t('Parent folder')}><ArrowUp size={13} /> ..</button>{/if}
			<button class="btn btn-ghost btn-icon btn-sm" onclick={load} title={t('Refresh')}><RefreshCw size={13} /></button>
			<button class="btn btn-sm" disabled={!write} title={write ? t('New folder') : denied} onclick={mkdir}><FolderPlus size={13} /><span class="hidden sm:inline">{t('Folder')}</span></button>
			<button class="btn btn-sm" disabled={!write} title={write ? t('New file') : denied} onclick={newFile}><FilePlus size={13} /><span class="hidden sm:inline">{t('File')}</span></button>
			<button class="btn btn-primary btn-sm" disabled={!write} title={write ? t('Upload') : denied} onclick={() => fileInput?.click()}><Upload size={13} /><span class="hidden sm:inline">{t('Upload')}</span></button>
		</div>
	</div>

	<form class="flex items-center gap-2 border-b border-zinc-200 px-2 py-1.5 dark:border-zinc-800" onsubmit={(e) => { e.preventDefault(); go(pathInput); }}>
		<input class="input mono h-7 min-w-0 flex-1 text-[12px]" bind:value={pathInput} aria-label={t('Go to path')} spellcheck="false" autocapitalize="off" />
		<button class="btn btn-sm h-7" type="submit">{t('Go')}</button>
		{#if mount}<span class="pill {mountTone[mount.kind] ?? 'pill-zinc'} hidden whitespace-nowrap sm:inline-flex" title={mount.persistent ? t('Kept when the container is recreated') : t('Lost when the container is recreated')}><HardDrive size={11} /> {mountLabel(mount)}</span>{/if}
		{#if roMount}<span class="pill pill-red whitespace-nowrap"><Lock size={11} /> {t('read-only mount')}</span>{/if}
		{#if dir}<span class="pill pill-dot {dir.running ? 'pill-green' : 'pill-zinc'} whitespace-nowrap">{dir.running ? t('running') : t('stopped')}</span>{/if}
	</form>
	{#if dir?.resolved}
		<div class="border-b border-zinc-200 px-3 py-1.5 text-xs muted dark:border-zinc-800">{t('Symbolic link to')} <button class="mono link" onclick={() => go(dir!.resolved!)}>{dir.resolved}</button></div>
	{/if}
	{#if dir?.truncated}
		<div class="border-b border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs">{t('Very large folder: showing the first {n} entries only.', { n: dir.entries.length })}</div>
	{/if}

	{#if mount && !mount.persistent && write}
		<div class="flex items-start gap-2 border-b border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12.5px]">
			<TriangleAlert size={14} class="mt-0.5 shrink-0 text-amber-500" />
			<span>{t('This folder is part of the container image, not a volume: changes are lost when the container is recreated (update, redeploy, compose up).')}</span>
		</div>
	{/if}
	{#if dir && !dir.running}
		<div class="flex items-start gap-2 border-b border-zinc-200 px-3 py-2 text-[12.5px] muted dark:border-zinc-800">
			<CircleStop size={14} class="mt-0.5 shrink-0" />
			<span>{t('The container is stopped: you can read, download, edit, upload and create folders; delete and rename work only inside volumes and bind mounts.')}</span>
		</div>
	{/if}
	{#if !write && ready}
		<div class="flex items-center gap-2 border-b border-zinc-200 px-3 py-1.5 text-xs muted dark:border-zinc-800"><Lock size={12} /> {denied}</div>
	{/if}

	{#if uploading !== null}
		<div class="border-b border-zinc-200 px-3 py-2 dark:border-zinc-800">
			<div class="mb-1 text-xs muted">{t('Uploading…')} {uploading}%</div>
			<div class="h-1.5 overflow-hidden rounded bg-zinc-200 dark:bg-zinc-800"><div class="h-full bg-accent-500 transition-[width]" style="width: {uploading}%"></div></div>
		</div>
	{/if}

	{#if error}
		<Empty icon={TriangleAlert} title={t('Cannot open {path}', { path })} text={error}>
			{#if path !== '/'}<button class="btn btn-sm" onclick={() => go(parent(path))}><ArrowUp size={13} /> {t('Parent folder')}</button>{/if}
		</Empty>
	{:else}
		{#key path}
			<DataTable
				key="container-files"
				{rows}
				rowId={(f) => f.name}
				{columns}
				{bulk}
				defaultSort={{ key: 'name', dir: 'asc' }}
				search={(f) => [f.name, f.link_target]}
				placeholder={t('Filter this folder')}
				loadingRows={8}
				oncontextrow={rowMenu}
				bare
			>
				{#snippet empty()}<Empty icon={Folder} title={t('Empty folder')} text={write ? t('Drop files here or use Upload.') : ''} />{/snippet}
				{#snippet row(f)}
					{@const Icon = iconFor(f)}
					<td data-label={t('Name')}>
						<button
							class="flex min-w-0 items-center gap-2 text-left hover:underline"
							onclick={() => (f.type === 'dir' ? go(join(path, f.name)) : f.type === 'link' && f.link_target ? go(f.link_target.startsWith('/') ? f.link_target : join(path, f.link_target)) : edit(f))}
						>
							<Icon size={15} class="shrink-0 {f.type === 'dir' ? 'text-amber-500' : f.type === 'link' ? 'text-sky-500' : 'text-zinc-400'}" />
							<span class="truncate">{f.name}</span>
							{#if f.link_target}<span class="mono truncate text-xs muted">→ {f.link_target}</span>{/if}
						</button>
					</td>
					<td data-label={t('Size')} class="muted tabular-nums">{f.type === 'dir' ? '—' : bytes(f.size)}</td>
					<td data-label={t('Modified')} class="muted whitespace-nowrap">{f.mtime ? ago(f.mtime) : '—'}</td>
					<td data-label={t('Mode')} class="mono text-[12px]">{fmtMode(f.mode)}</td>
					<td data-label={t('Owner')} class="mono text-[12px] muted">{f.uid}:{f.gid}</td>
					<td class="cell-actions text-right whitespace-nowrap">
						{#if f.type === 'file'}
							<button class="btn btn-ghost btn-icon btn-sm" title={f.size > MAX_EDIT ? t('Larger than 2 MB: download only') : write ? t('Edit') : t('View')} disabled={f.size > MAX_EDIT} onclick={() => edit(f)}><Pencil size={13} /></button>
							{#if canExtract(f.name)}<button class="btn btn-ghost btn-icon btn-sm" title={write ? t('Extract') : denied} disabled={!write || extracting} onclick={() => extract(f)}><PackageOpen size={13} /></button>{/if}
						{/if}
						<button class="btn btn-ghost btn-icon btn-sm" title={f.type === 'dir' ? t('Download as .tar.gz') : t('Download')} onclick={() => download(f)}><Download size={13} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={structural ? t('Rename / move') : structuralHint} disabled={!structural} onclick={() => rename(f)}><TextCursorInput size={13} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={structural ? t('Delete') : structuralHint} disabled={!structural} onclick={() => remove([f])}><Trash2 size={13} /></button>
					</td>
				{/snippet}
			</DataTable>
		{/key}
	{/if}
	{#if dragging}
		<div class="pointer-events-none absolute inset-0 flex items-center justify-center rounded-lg bg-accent-500/10 text-sm font-medium text-accent-600">{t('Drop to upload to {path}', { path })}</div>
	{/if}
</div>

<ContextMenu bind:this={menu} />

<Modal bind:open={editOpen} title={editPath} size="full" onclose={closeEdit}>
	<div class="mb-2 flex flex-wrap items-center gap-2 text-xs">
		<span class="pill pill-zinc mono">{lang(editPath)}</span>
		{#if editMount}<span class="pill {mountTone[editMount.kind] ?? 'pill-zinc'}">{mountLabel(editMount)}</span>{/if}
		{#if editResolved}<span class="mono muted">→ {editResolved}</span>{/if}
		{#if editText !== editOrig}<span class="pill pill-amber">{t('unsaved')}</span>{/if}
		{#if !write}<span class="muted"><Lock size={11} class="inline" /> {t('read only')}</span>{/if}
	</div>
	{#if editMount && !editMount.persistent && write}
		<p class="mb-2 text-xs text-amber-600 dark:text-amber-400">{t('Not in a volume: this change is lost when the container is recreated.')}</p>
	{/if}
	<CodeEditor bind:value={editText} readonly={!write} height="min(65dvh, 720px)" />
	{#snippet footer()}
		<button class="btn" onclick={closeEdit}>{t('Close')}</button>
		{#if write}<button class="btn btn-primary" onclick={saveEdit} disabled={editBusy || (editText === editOrig && !editNew)}>{t('Save')}</button>{/if}
	{/snippet}
</Modal>
