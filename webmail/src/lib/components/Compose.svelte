<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import {
		X,
		Minus,
		Maximize2,
		Minimize2,
		Send,
		Paperclip,
		Trash2,
		EllipsisVertical,
		Type,
		LoaderCircle,
		FileText,
		Check,
		ArrowLeft
	} from '@lucide/svelte';
	import { app, type ComposeWin } from '../app.svelte';
	import { api } from '../api';
	import { ui } from '../ui.svelte';
	import { t } from '../i18n.svelte';
	import { bytes, htmlToText, textToHtml, EMAIL_RE } from '../format';
	import type { Addr, Compose, Identity, KeptAttachment } from '../types';
	import AddressInput from './AddressInput.svelte';
	import RichEditor from './RichEditor.svelte';
	import Popover from './Popover.svelte';
	import { identities } from './identities.svelte';

	let { win }: { win: ComposeWin } = $props();
	// the initial content is read once; the window object itself stays reactive
	const init = untrack(() => win.init);
	const MAX_MB = 25;

	let to = $state<Addr[]>(init.to ?? []);
	let cc = $state<Addr[]>(init.cc ?? []);
	let bcc = $state<Addr[]>(init.bcc ?? []);
	let showCc = $state((init.cc?.length ?? 0) > 0);
	let showBcc = $state((init.bcc?.length ?? 0) > 0);
	let subject = $state(init.subject ?? '');
	let html = $state(init.html ?? '');
	let plain = $state(app.settings.compose_format === 'text' && init.mode !== 'draft' && !init.quote_html);
	let text = $state('');
	let identityId = $state<number | undefined>(init.identity_id);
	let priority = $state<'high' | 'normal' | 'low'>(init.priority ?? 'normal');
	let receipt = $state(init.read_receipt ?? false);
	let draftUid = $state<number | undefined>(init.draft_uid);
	let uploads = $state<{ key: string; name: string; size: number; pct: number; id?: string; error?: string }[]>([]);
	// attachments kept from the source message (forward) or from the draft being edited
	let fwd = $state<KeptAttachment[]>(init.forward_files ?? []);
	let dirty = $state(false);
	let saving = $state(false);
	let savedAt = $state<number | null>(null);
	let sending = $state(false);
	let hidden = $state(false); // during undo-send countdown
	let moreOpen = $state(false);
	let dragging = $state(false);
	let editor: ReturnType<typeof RichEditor> | undefined = $state();
	let fileInput: HTMLInputElement | undefined = $state();

	const title = $derived(subject.trim() || t('New message'));
	const busyUploads = $derived(uploads.some((u) => !u.id && !u.error));

	// Body layout: <div>first paragraph</div><div class="wm-signature">…</div><div class="wm-quote">…</div>
	const SIG = '.wm-signature';
	function signatureHtml(i: Identity | undefined) {
		return i?.signature_html ? `<div class="wm-signature"><br>${i.signature_html}</div>` : '';
	}

	onMount(async () => {
		await identities.load();
		const def = identities.list.find((i) => i.is_default) ?? identities.list[0];
		if (identityId === undefined) identityId = def?.id;
		if (init.mode !== 'draft' && !init.html) {
			const ident = identities.list.find((i) => i.id === identityId);
			const sig = init.mode === 'new' || init.mode === undefined || app.settings.signature_on_reply ? signatureHtml(ident) : '';
			const body = `<div><br></div>${sig}${init.quote_html ? `<div class="wm-quote">${init.quote_html}</div>` : ''}`;
			html = body;
			if (plain) text = htmlToText(body);
			else editor?.setHtml(body);
		} else if (plain) text = htmlToText(html);
		setTimeout(() => {
			if (!to.length) document.getElementById(`to-${win.id}`)?.focus();
			else if (plain) document.getElementById(`body-${win.id}`)?.focus();
			else editor?.focusStart();
		}, 50);
	});

	function changeIdentity(id: number) {
		const prev = identities.list.find((i) => i.id === identityId);
		identityId = id;
		const next = identities.list.find((i) => i.id === id);
		dirty = true;
		if (plain) return;
		const root = editor?.element();
		if (!root) return;
		const old = root.querySelector(SIG);
		const sig = signatureHtml(next);
		if (old) {
			if (sig) old.outerHTML = sig;
			else old.remove();
		} else if (sig && prev !== next) {
			const quote = root.querySelector('.wm-quote');
			if (quote) quote.insertAdjacentHTML('beforebegin', sig);
			else root.insertAdjacentHTML('beforeend', sig);
		}
		html = root.innerHTML;
	}

	function togglePlain() {
		if (!plain) {
			text = htmlToText(html);
			plain = true;
		} else {
			html = textToHtml(text);
			plain = false;
			setTimeout(() => editor?.setHtml(html), 0);
		}
		moreOpen = false;
	}

	function payload(): Compose {
		const body = plain ? textToHtml(text) : html;
		return {
			identity_id: identityId,
			to: $state.snapshot(to),
			cc: $state.snapshot(cc),
			bcc: $state.snapshot(bcc),
			subject,
			html: body,
			text: plain ? text : htmlToText(body),
			attachments: uploads.filter((u) => u.id).map((u) => u.id!),
			forward_attachments: fwd.map((a) => ({ folder: a.folder, uid: a.uid, part: a.part })),
			in_reply_to: init.in_reply_to,
			forward_of: init.forward_of,
			draft_uid: draftUid,
			priority,
			read_receipt: receipt
		};
	}

	async function saveDraft(quiet = true) {
		if (saving || sending) return;
		saving = true;
		try {
			const prev = draftUid;
			const r = await api.saveDraft(payload());
			draftUid = r.uid;
			await remapDraftAttachments(prev, r.uid);
			dirty = false;
			savedAt = Date.now();
			if (!quiet) ui.toast(t('Draft saved'), 'success');
			const d = app.folderBySpecial('drafts');
			if (d && app.folder === d.path) app.loadList(true);
		} catch (e) {
			if (!quiet) ui.error(e);
		} finally {
			saving = false;
		}
	}

	// Re-saving replaces the draft (new UID, old one deleted): attachments that were taken from the old draft now live
	// in the new one, possibly under other part numbers — match them by name and size.
	async function remapDraftAttachments(oldUid: number | undefined, newUid: number) {
		const drafts = app.folderBySpecial('drafts')?.path;
		if (!drafts || oldUid === undefined || oldUid === newUid || !fwd.some((a) => a.folder === drafts && a.uid === oldUid)) return;
		try {
			const m = await api.message(drafts, newUid, true);
			const pool = m.attachments.filter((a) => !a.inline);
			fwd = fwd.map((a) => {
				if (a.folder !== drafts || a.uid !== oldUid) return a;
				const i = pool.findIndex((x) => x.filename === a.filename && Math.abs(x.size - a.size) <= Math.max(64, a.size * 0.05));
				if (i < 0) return a;
				const [hit] = pool.splice(i, 1);
				return { ...hit, folder: drafts, uid: newUid };
			});
		} catch {
			/* keep the old references; the next save retries */
		}
	}

	// autosave every 30 s while there are unsaved changes
	$effect(() => {
		const timer = setInterval(() => dirty && !hidden && saveDraft(true), 30_000);
		return () => clearInterval(timer);
	});

	function addFiles(files: FileList | File[] | null | undefined) {
		if (!files) return;
		let total = uploads.reduce((s, u) => s + u.size, 0) + fwd.reduce((s, a) => s + a.size, 0);
		for (const f of files) {
			if (total + f.size > MAX_MB * 1024 * 1024) {
				ui.toast(t('Attachments are limited to {n} MB in total.', { n: MAX_MB }), 'error');
				break;
			}
			total += f.size;
			const key = Math.random().toString(36).slice(2);
			uploads = [...uploads, { key, name: f.name, size: f.size, pct: 0 }];
			dirty = true;
			api
				.upload(f, (pct) => (uploads = uploads.map((u) => (u.key === key ? { ...u, pct } : u))))
				.then((r) => (uploads = uploads.map((u) => (u.key === key ? { ...u, id: r.id, pct: 100 } : u))))
				.catch((e) => (uploads = uploads.map((u) => (u.key === key ? { ...u, error: e instanceof Error ? e.message : String(e) } : u))));
		}
	}

	function validate(): string | null {
		const all = [...to, ...cc, ...bcc];
		if (!all.length) return t('Add at least one recipient.');
		const bad = all.find((a) => !EMAIL_RE.test(a.email));
		if (bad) return t('"{addr}" is not a valid email address.', { addr: bad.email });
		if (busyUploads) return t('Wait until the attachments finish uploading.');
		return null;
	}

	async function send() {
		const err = validate();
		if (err) return ui.toast(err, 'error');
		if (!subject.trim() && !(await ui.confirm({ title: t('Send without a subject?'), ok: t('Send') }))) return;
		const delay = app.settings.undo_send_s;
		const body = payload();
		hidden = true;
		let undone = false;
		if (delay > 0) {
			await new Promise<void>((resolve) => {
				ui.toast(t('Sending…'), 'info', { label: t('Undo'), run: () => ((undone = true), resolve()) }, delay * 1000);
				setTimeout(resolve, delay * 1000);
			});
		}
		if (undone) {
			hidden = false;
			return;
		}
		sending = true;
		try {
			const r = await api.send(body);
			if (r?.saved === false) ui.toast(t('Message sent, but the copy could not be saved to Sent.'), 'info', undefined, 8000);
			else ui.toast(t('Message sent'), 'success');
			app.closeCompose(win.id);
			if (init.in_reply_to || init.forward_of) {
				const row = app.items.find((m) => m.uid === (init.in_reply_to ?? init.forward_of)!.uid);
				if (row) {
					if (init.in_reply_to) row.answered = true;
					else row.forwarded = true;
				}
			}
			const sent = app.folderBySpecial('sent');
			if (sent && app.folder === sent.path) app.loadList(true);
			app.loadFolders();
		} catch (e) {
			hidden = false;
			ui.error(e);
		} finally {
			sending = false;
		}
	}

	async function discard() {
		if (dirty || draftUid) {
			const ok = await ui.confirm({ title: t('Discard this message?'), message: draftUid ? t('The saved draft will be deleted too.') : undefined, ok: t('Discard'), danger: true });
			if (!ok) return;
		}
		if (draftUid) {
			const d = app.folderBySpecial('drafts');
			if (d) {
				try {
					await api.remove(d.path, [draftUid]);
					if (app.folder === d.path) app.loadList(true);
				} catch {
					/* ignore */
				}
			}
		}
		app.closeCompose(win.id);
	}

	async function close() {
		if (dirty) await saveDraft(false);
		app.closeCompose(win.id);
	}

	function keydown(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
			e.preventDefault();
			send();
		} else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
			e.preventDefault();
			saveDraft(false);
		} else if (e.key === 'Escape' && !win.maximized) {
			e.stopPropagation();
			win.minimized = true;
		}
	}

	function setMax(v: boolean) {
		win.maximized = v;
		win.minimized = false;
	}
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<section
	data-compose
	class="pointer-events-auto flex flex-col overflow-hidden border-zinc-300 bg-white shadow-2xl dark:border-zinc-700 dark:bg-obsidian-900
		{hidden ? 'hidden' : ''}
		{win.maximized
		? 'fixed inset-0 z-50 md:inset-[4vh_8vw] md:rounded-xl md:border'
		: win.minimized
			? 'w-64 rounded-t-xl border border-b-0'
			: 'h-[min(560px,80dvh)] w-[min(560px,calc(100vw-2rem))] rounded-t-xl border border-b-0'}"
	aria-label={title}
	onkeydown={keydown}
	ondragover={(e) => {
		if (e.dataTransfer?.types.includes('Files')) {
			e.preventDefault();
			dragging = true;
		}
	}}
	ondragleave={(e) => e.currentTarget === e.target && (dragging = false)}
	ondrop={(e) => {
		if (!e.dataTransfer?.files.length) return;
		e.preventDefault();
		dragging = false;
		addFiles(e.dataTransfer.files);
	}}
>
	<!-- title bar -->
	<header class="flex h-10 shrink-0 items-center gap-1 bg-zinc-800 pr-1 pl-3 text-white dark:bg-zinc-950">
		<button class="icon-btn h-8 w-8 text-white hover:bg-white/10 md:hidden" onclick={close} aria-label={t('Close')}><ArrowLeft size={16} /></button>
		<button class="min-w-0 flex-1 truncate text-left text-[13px] font-medium" onclick={() => (win.minimized = !win.minimized)} aria-expanded={!win.minimized}>{title}</button>
		<button class="icon-btn hidden h-7 w-7 text-zinc-300 hover:bg-white/10 hover:text-white md:inline-flex" onclick={() => (win.minimized = !win.minimized)} aria-label={win.minimized ? t('Restore') : t('Minimize')}><Minus size={15} /></button>
		<button class="icon-btn hidden h-7 w-7 text-zinc-300 hover:bg-white/10 hover:text-white md:inline-flex" onclick={() => setMax(!win.maximized)} aria-label={win.maximized ? t('Exit full screen') : t('Full screen')}>
			{#if win.maximized}<Minimize2 size={14} />{:else}<Maximize2 size={14} />{/if}
		</button>
		<button class="icon-btn hidden h-7 w-7 text-zinc-300 hover:bg-white/10 hover:text-white md:inline-flex" onclick={close} aria-label={t('Save and close')}><X size={16} /></button>
	</header>

	{#if !win.minimized}
		<div class="relative flex min-h-0 flex-1 flex-col">
			{#if identities.list.length > 1}
				<div class="flex items-center gap-2 border-b border-zinc-200 px-3 py-1 dark:border-zinc-800">
					<label for="from-{win.id}" class="w-10 shrink-0 text-[13px] text-zinc-500">{t('From')}</label>
					<select id="from-{win.id}" class="h-8 min-w-0 flex-1 bg-transparent text-[13.5px] outline-none" value={identityId} onchange={(e) => changeIdentity(Number(e.currentTarget.value))}>
						{#each identities.list as i (i.id)}<option value={i.id}>{i.name ? `${i.name} <${i.email}>` : i.email}</option>{/each}
					</select>
				</div>
			{/if}
			<div class="relative">
				<AddressInput id="to-{win.id}" label={t('To')} bind:value={to} onchange={() => (dirty = true)} />
				<div class="absolute top-2 right-2 flex gap-1 text-xs">
					{#if !showCc}<button class="link" onclick={() => (showCc = true)}>Cc</button>{/if}
					{#if !showBcc}<button class="link" onclick={() => (showBcc = true)}>Bcc</button>{/if}
				</div>
			</div>
			{#if showCc}<AddressInput id="cc-{win.id}" label="Cc" bind:value={cc} onchange={() => (dirty = true)} />{/if}
			{#if showBcc}<AddressInput id="bcc-{win.id}" label="Bcc" bind:value={bcc} onchange={() => (dirty = true)} />{/if}
			<div class="flex items-center border-b border-zinc-200 px-3 dark:border-zinc-800">
				<label for="subj-{win.id}" class="sr-only">{t('Subject')}</label>
				<input id="subj-{win.id}" class="h-10 min-w-0 flex-1 bg-transparent text-[14px] font-medium outline-none" placeholder={t('Subject')} bind:value={subject} oninput={() => (dirty = true)} />
				{#if priority === 'high'}<span class="pill pill-red">{t('High priority')}</span>{/if}
			</div>

			{#if plain}
				<label for="body-{win.id}" class="sr-only">{t('Message body')}</label>
				<textarea id="body-{win.id}" class="min-h-0 flex-1 resize-none bg-transparent px-4 py-3 font-mono text-[13.5px] leading-relaxed outline-none" bind:value={text} oninput={() => (dirty = true)}></textarea>
			{:else}
				<RichEditor bind:this={editor} bind:html placeholder={t('Write your message…')} onchange={() => (dirty = true)} />
			{/if}

			{#if uploads.length || fwd.length}
				<div class="flex max-h-28 shrink-0 flex-wrap gap-1.5 overflow-y-auto border-t border-zinc-200 px-3 py-2 dark:border-zinc-800">
					{#each fwd as a (a.folder + a.uid + a.part)}
						<span class="inline-flex max-w-56 items-center gap-1.5 rounded-lg border border-zinc-200 bg-zinc-50 py-1 pr-1 pl-2 text-xs dark:border-zinc-700 dark:bg-zinc-900">
							<FileText size={13} class="shrink-0 text-orange-500" /><span class="truncate">{a.filename}</span><span class="shrink-0 font-mono text-[10px] text-zinc-500">{bytes(a.size)}</span>
							<button class="rounded p-0.5 hover:bg-zinc-200 dark:hover:bg-zinc-800" onclick={() => ((fwd = fwd.filter((x) => x !== a)), (dirty = true))} aria-label={t('Remove {who}', { who: a.filename })}><X size={12} /></button>
						</span>
					{/each}
					{#each uploads as u (u.key)}
						<span class="relative inline-flex max-w-56 items-center gap-1.5 overflow-hidden rounded-lg border py-1 pr-1 pl-2 text-xs {u.error ? 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300' : 'border-zinc-200 bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900'}" title={u.error ?? u.name}>
							{#if !u.id && !u.error}
								<span class="absolute inset-y-0 left-0 bg-orange-500/15" style:width={`${u.pct}%`}></span>
								<LoaderCircle size={13} class="relative shrink-0 animate-spin text-orange-500" />
							{:else}
								<Paperclip size={13} class="shrink-0 text-orange-500" />
							{/if}
							<span class="relative truncate">{u.name}</span>
							<span class="relative shrink-0 font-mono text-[10px] text-zinc-500">{u.error ? t('failed') : u.id ? bytes(u.size) : `${u.pct}%`}</span>
							<button class="relative rounded p-0.5 hover:bg-zinc-200 dark:hover:bg-zinc-800" onclick={() => ((uploads = uploads.filter((x) => x.key !== u.key)), (dirty = true))} aria-label={t('Remove {who}', { who: u.name })}><X size={12} /></button>
						</span>
					{/each}
				</div>
			{/if}

			<footer class="safe-bottom flex shrink-0 items-center gap-1 border-t border-zinc-200 px-2 py-2 dark:border-zinc-800">
				<button class="btn btn-primary h-9 rounded-full px-5" onclick={send} disabled={sending}>
					{#if sending}<LoaderCircle size={15} class="animate-spin" />{:else}<Send size={15} />{/if}{t('Send')}
				</button>
				<input bind:this={fileInput} type="file" multiple class="hidden" onchange={(e) => (addFiles(e.currentTarget.files), (e.currentTarget.value = ''))} />
				<button class="icon-btn" onclick={() => fileInput?.click()} title={t('Attach files')} aria-label={t('Attach files')}><Paperclip size={17} /></button>
				<button class="icon-btn" onclick={togglePlain} title={plain ? t('Switch to rich text') : t('Switch to plain text')} aria-label={plain ? t('Switch to rich text') : t('Switch to plain text')} aria-pressed={plain}><Type size={17} /></button>
				<div class="relative">
					<button class="icon-btn" onclick={() => (moreOpen = !moreOpen)} aria-label={t('More options')} aria-haspopup="menu"><EllipsisVertical size={17} /></button>
					<Popover bind:open={moreOpen} up cls="w-56">
						<button class="menu-item" role="menuitemcheckbox" aria-checked={priority === 'high'} onclick={() => ((priority = priority === 'high' ? 'normal' : 'high'), (moreOpen = false))}>
							<Check size={14} class={priority === 'high' ? '' : 'invisible'} />{t('High priority')}
						</button>
						<button class="menu-item" role="menuitemcheckbox" aria-checked={receipt} onclick={() => ((receipt = !receipt), (moreOpen = false))}>
							<Check size={14} class={receipt ? '' : 'invisible'} />{t('Request read receipt')}
						</button>
						<button class="menu-item" role="menuitem" onclick={() => ((moreOpen = false), saveDraft(false))}>{t('Save draft')}</button>
					</Popover>
				</div>
				<span class="ml-auto truncate pr-1 text-[11px] text-zinc-500" aria-live="polite">
					{#if saving}{t('Saving…')}{:else if savedAt}{t('Draft saved')}{/if}
				</span>
				<button class="icon-btn hover:text-red-600" onclick={discard} title={t('Discard')} aria-label={t('Discard')}><Trash2 size={16} /></button>
			</footer>
			{#if dragging}
				<div class="pointer-events-none absolute inset-0 grid place-items-center border-2 border-dashed border-orange-500 bg-orange-500/10 text-sm font-semibold text-orange-700 dark:text-orange-300">{t('Drop files to attach')}</div>
			{/if}
		</div>
	{/if}
</section>
