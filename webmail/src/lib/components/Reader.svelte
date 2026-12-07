<script lang="ts">
	import {
		ArrowLeft,
		Reply,
		ReplyAll,
		Forward,
		Trash2,
		Archive,
		ShieldAlert,
		ShieldCheck,
		Flag,
		Mail,
		EllipsisVertical,
		Download,
		ChevronUp,
		ChevronDown,
		ImageOff,
		Paperclip,
		FileText,
		Image as ImageIcon,
		File as FileIcon,
		X,
		MailMinus,
		ChevronRight,
		Printer
	} from '@lucide/svelte';
	import { app } from '../app.svelte';
	import { api } from '../api';
	import { ui } from '../ui.svelte';
	import { t } from '../i18n.svelte';
	import { longDate, addrName, addrFull, bytes, shortDate } from '../format';
	import { replyInit, forwardInit } from '../compose';
	import type { Attachment, Message, MessageSummary } from '../types';
	import Avatar from './Avatar.svelte';
	import MessageFrame from './MessageFrame.svelte';
	import MoveMenu from './MoveMenu.svelte';
	import Popover from './Popover.svelte';
	import Modal from './Modal.svelte';

	let moreOpen = $state(false);
	let showDetails = $state(false);
	let loadingImages = $state(false);
	let preview = $state<{ a: Attachment; folder: string; uid: number } | null>(null);
	let expanded = $state<Record<number, Message | 'loading'>>({});

	const m = $derived(app.message);
	const special = $derived(app.currentFolder?.special ?? null);
	const me = $derived(app.session?.email ?? '');
	const allowImages = $derived(!!m && m.images_allowed);
	const thread = $derived(m ? [...m.thread].sort((a, b) => a.date - b.date) : []);

	$effect(() => {
		// reset per-message UI state
		void app.openUid;
		showDetails = false;
		expanded = {};
		moreOpen = false;
	});

	function reply(all: boolean, msg: Message | null = m) {
		if (msg) app.compose(replyInit(msg, me, all));
	}
	function forward(msg: Message | null = m) {
		if (msg) app.compose(forwardInit(msg));
	}

	/** Re-fetch the open message with remote images kept (`images=1`: this view only). */
	async function showImages() {
		if (!m) return;
		const uid = m.uid;
		loadingImages = true;
		try {
			const full = await api.message(m.folder, uid, true, true);
			if (app.openUid === uid) app.message = { ...full, seen: true };
		} catch (e) {
			ui.error(e);
		} finally {
			loadingImages = false;
		}
	}
	async function allowSender() {
		if (!m?.from) return;
		try {
			await api.allowImages(m.from.email);
			ui.toast(t('Images from {who} will always be shown.', { who: m.from.email }), 'success');
			await showImages();
		} catch (e) {
			ui.error(e);
		}
	}

	function unsubscribe() {
		const u = m?.list_unsubscribe;
		if (!u) return;
		const mail = u.match(/mailto:([^?>,\s]+)/i);
		const http = u.match(/https?:\/\/[^>,\s]+/i);
		if (http) window.open(http[0], '_blank', 'noopener,noreferrer');
		else if (mail) app.compose({ to: [{ name: null, email: decodeURIComponent(mail[1]) }], subject: 'unsubscribe' });
	}

	async function toggleThreadItem(s: MessageSummary) {
		if (expanded[s.uid]) {
			const { [s.uid]: _, ...rest } = expanded;
			expanded = rest;
			return;
		}
		expanded = { ...expanded, [s.uid]: 'loading' };
		try {
			const full = await api.message(s.folder, s.uid, true);
			expanded = { ...expanded, [s.uid]: full };
		} catch (e) {
			ui.error(e);
			const { [s.uid]: _, ...rest } = expanded;
			expanded = rest;
		}
	}

	function authPill(v: string | null) {
		if (!v) return 'pill-zinc';
		if (/pass/i.test(v)) return 'pill-green';
		if (/fail|reject/i.test(v)) return 'pill-red';
		return 'pill-amber';
	}

	function attIcon(a: Attachment) {
		if (a.mime.startsWith('image/')) return ImageIcon;
		if (a.mime === 'application/pdf' || a.mime.startsWith('text/')) return FileText;
		return FileIcon;
	}
	const previewable = (a: Attachment) => a.mime.startsWith('image/') || a.mime === 'application/pdf';

	function print() {
		const f = document.querySelector<HTMLIFrameElement>('#reader-body iframe');
		f?.contentWindow?.print();
	}
</script>

{#snippet attachments(msg: Message)}
	{@const list = msg.attachments.filter((a) => !a.inline || !a.cid)}
	{#if list.length}
		<div class="mt-4">
			<p class="mb-2 flex items-center gap-1.5 text-xs font-medium text-zinc-500"><Paperclip size={13} aria-hidden="true" />{t('{n} attachment(s)', { n: list.length })}</p>
			<div class="flex flex-wrap gap-2">
				{#each list as a (a.part)}
					{@const Icon = attIcon(a)}
					<div class="group flex max-w-64 items-center gap-2 rounded-lg border border-zinc-200 bg-zinc-50 py-1.5 pr-1 pl-2 dark:border-zinc-800 dark:bg-zinc-900">
						<Icon size={18} class="shrink-0 text-orange-500" aria-hidden="true" />
						{#if previewable(a)}
							<button class="min-w-0 flex-1 text-left" onclick={() => (preview = { a, folder: msg.folder, uid: msg.uid })} title={t('Preview')}>
								<span class="block truncate text-[12.5px] font-medium">{a.filename}</span>
								<span class="block font-mono text-[10.5px] text-zinc-500">{bytes(a.size)}</span>
							</button>
						{:else}
							<div class="min-w-0 flex-1">
								<span class="block truncate text-[12.5px] font-medium">{a.filename}</span>
								<span class="block font-mono text-[10.5px] text-zinc-500">{bytes(a.size)}</span>
							</div>
						{/if}
						<a class="icon-btn h-7 w-7" href={api.attachmentUrl(msg.folder, msg.uid, a.part)} download={a.filename} aria-label={t('Download {name}', { name: a.filename })}><Download size={14} /></a>
					</div>
				{/each}
			</div>
		</div>
	{/if}
{/snippet}

<article class="flex h-full min-w-0 flex-col bg-white dark:bg-obsidian-900" aria-label={t('Message')}>
	<!-- toolbar -->
	<div class="flex h-12 shrink-0 items-center gap-0.5 border-b border-zinc-200 px-2 dark:border-zinc-800/80">
		<button class="icon-btn" onclick={() => app.closeMessage()} aria-label={t('Back')} title={t('Back')}><ArrowLeft size={18} class="lg:hidden" /><X size={16} class="hidden lg:block" /></button>
		{#if m}
			<button class="btn btn-ghost btn-sm hidden sm:inline-flex" onclick={() => reply(false)}><Reply size={15} />{t('Reply')}</button>
			<button class="icon-btn sm:hidden" onclick={() => reply(false)} aria-label={t('Reply')}><Reply size={16} /></button>
			<button class="btn btn-ghost btn-sm hidden md:inline-flex" onclick={() => reply(true)}><ReplyAll size={15} />{t('Reply all')}</button>
			<button class="icon-btn md:hidden" onclick={() => reply(true)} aria-label={t('Reply all')}><ReplyAll size={16} /></button>
			<button class="btn btn-ghost btn-sm hidden md:inline-flex" onclick={() => forward()}><Forward size={15} />{t('Forward')}</button>
			<button class="icon-btn md:hidden" onclick={() => forward()} aria-label={t('Forward')}><Forward size={16} /></button>
			<div class="mx-1 h-5 w-px bg-zinc-200 dark:bg-zinc-800"></div>
			{#if app.folderBySpecial('archive') && special !== 'archive'}
				<button class="icon-btn" onclick={() => app.archive([m.uid])} title={t('Archive')} aria-label={t('Archive')}><Archive size={16} /></button>
			{/if}
			<button class="icon-btn hover:text-red-600" onclick={() => app.remove([m.uid])} title={t('Delete')} aria-label={t('Delete')}><Trash2 size={16} /></button>
			{#if special === 'junk'}
				<button class="icon-btn" onclick={() => app.spam(false, [m.uid])} title={t('Not spam')} aria-label={t('Not spam')}><ShieldCheck size={16} /></button>
			{:else}
				<button class="icon-btn" onclick={() => app.spam(true, [m.uid])} title={t('Spam')} aria-label={t('Spam')}><ShieldAlert size={16} /></button>
			{/if}
			<MoveMenu label={false} onpick={(p) => app.move(p, [m.uid])} />
			<div class="ml-auto flex items-center">
				<button class="icon-btn hidden sm:inline-flex" onclick={() => app.step(-1)} title={t('Previous')} aria-label={t('Previous')}><ChevronUp size={16} /></button>
				<button class="icon-btn hidden sm:inline-flex" onclick={() => app.step(1)} title={t('Next')} aria-label={t('Next')}><ChevronDown size={16} /></button>
				<div class="relative">
					<button class="icon-btn" onclick={() => (moreOpen = !moreOpen)} aria-label={t('More actions')} aria-haspopup="menu"><EllipsisVertical size={16} /></button>
					<Popover bind:open={moreOpen} align="right" cls="w-56">
						<button class="menu-item" role="menuitem" onclick={() => ((moreOpen = false), app.setFlag([m.uid], 'seen', false), app.closeMessage())}><Mail size={14} />{t('Mark as unread')}</button>
						<button class="menu-item" role="menuitem" onclick={() => ((moreOpen = false), app.setFlag([m.uid], 'flagged', !m.flagged))}><Flag size={14} />{m.flagged ? t('Unflag') : t('Flag')}</button>
						<button class="menu-item" role="menuitem" onclick={() => ((moreOpen = false), print())}><Printer size={14} />{t('Print')}</button>
						<a class="menu-item" role="menuitem" href={api.rawUrl(m.folder, m.uid)} download="message.eml" onclick={() => (moreOpen = false)}><Download size={14} />{t('Download (.eml)')}</a>
						{#if m.list_unsubscribe}
							<button class="menu-item" role="menuitem" onclick={() => ((moreOpen = false), unsubscribe())}><MailMinus size={14} />{t('Unsubscribe')}</button>
						{/if}
					</Popover>
				</div>
			</div>
		{/if}
	</div>

	<div class="min-h-0 flex-1 overflow-y-auto">
		{#if app.messageLoading && !m}
			<div class="space-y-3 p-6">
				<div class="skeleton h-6 w-2/3"></div>
				<div class="flex gap-3"><div class="skeleton h-10 w-10 rounded-full"></div><div class="flex-1 space-y-2"><div class="skeleton h-3 w-1/3"></div><div class="skeleton h-3 w-1/4"></div></div></div>
				<div class="skeleton h-40"></div>
			</div>
		{:else if m}
			<div class="mx-auto max-w-4xl px-4 py-4 sm:px-6">
				<h1 class="text-lg leading-snug font-semibold break-words text-zinc-900 sm:text-xl dark:text-white">{m.subject || t('(no subject)')}</h1>
				{#if m.flagged || m.spam_score !== null}
					<div class="mt-1.5 flex flex-wrap gap-1.5">
						{#if m.flagged}<span class="pill pill-red"><Flag size={11} fill="currentColor" />{t('Flagged')}</span>{/if}
						{#if m.spam_score !== null && m.spam_score >= 5}<span class="pill pill-amber" title={t('Spam score')}>{t('Spam score')} {m.spam_score.toFixed(1)}</span>{/if}
					</div>
				{/if}

				<!-- sender block -->
				<div class="mt-4 flex gap-3">
					<Avatar addr={m.from} size={40} />
					<div class="min-w-0 flex-1">
						<div class="flex flex-wrap items-baseline gap-x-2">
							<span class="font-semibold text-zinc-900 dark:text-white">{addrName(m.from) || t('(unknown sender)')}</span>
							{#if m.from?.name}<span class="truncate text-[12.5px] text-zinc-500">&lt;{m.from.email}&gt;</span>{/if}
							<time class="ml-auto shrink-0 text-xs text-zinc-500" datetime={new Date(m.date * 1000).toISOString()}>{longDate(m.date)}</time>
						</div>
						<button class="mt-0.5 flex max-w-full items-center gap-1 text-left text-[12.5px] text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-300" onclick={() => (showDetails = !showDetails)} aria-expanded={showDetails}>
							<span class="truncate">{t('To')}: {m.to.map(addrName).join(', ') || '—'}{m.cc.length ? `, ${t('Cc')}: ${m.cc.map(addrName).join(', ')}` : ''}</span>
							<ChevronRight size={13} class="shrink-0 transition-transform {showDetails ? 'rotate-90' : ''}" />
						</button>
						{#if showDetails}
							<dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-lg bg-zinc-50 p-3 text-[12.5px] dark:bg-zinc-900">
								<dt class="text-zinc-500">{t('From')}</dt><dd class="break-all">{m.from ? addrFull(m.from) : '—'}</dd>
								<dt class="text-zinc-500">{t('To')}</dt><dd class="break-all">{m.to.map(addrFull).join(', ') || '—'}</dd>
								{#if m.cc.length}<dt class="text-zinc-500">{t('Cc')}</dt><dd class="break-all">{m.cc.map(addrFull).join(', ')}</dd>{/if}
								{#if m.reply_to.length}<dt class="text-zinc-500">{t('Reply-To')}</dt><dd class="break-all">{m.reply_to.map(addrFull).join(', ')}</dd>{/if}
								<dt class="text-zinc-500">{t('Date')}</dt><dd>{longDate(m.date)}</dd>
								<dt class="text-zinc-500">{t('Size')}</dt><dd>{bytes(m.size)}</dd>
								<dt class="text-zinc-500">{t('Security')}</dt>
								<dd class="flex flex-wrap gap-1">
									<span class="pill {authPill(m.auth.spf)}">SPF {m.auth.spf ?? '—'}</span>
									<span class="pill {authPill(m.auth.dkim)}">DKIM {m.auth.dkim ?? '—'}</span>
									<span class="pill {authPill(m.auth.dmarc)}">DMARC {m.auth.dmarc ?? '—'}</span>
									{#if m.spam_score !== null}<span class="pill {m.spam_score >= 5 ? 'pill-amber' : 'pill-zinc'}">{t('Spam score')} {m.spam_score.toFixed(1)}</span>{/if}
								</dd>
							</dl>
						{:else if m.auth.dmarc && /fail/i.test(m.auth.dmarc)}
							<p class="mt-2 flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-[12.5px] text-amber-800 dark:text-amber-300">
								<ShieldAlert size={14} class="shrink-0" />{t('This sender could not be verified (DMARC failed). Be careful with links and attachments.')}
							</p>
						{/if}
					</div>
				</div>

				{#if m.remote_images > 0 && !allowImages}
					<div class="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-zinc-200 bg-zinc-50 px-3 py-2 text-[12.5px] dark:border-zinc-800 dark:bg-zinc-900">
						<ImageOff size={15} class="text-zinc-500" aria-hidden="true" />
						<span class="flex-1">{t('{n} remote image(s) were blocked to protect your privacy.', { n: m.remote_images })}</span>
						<button class="btn btn-sm" onclick={showImages} disabled={loadingImages}>{t('Show images')}</button>
						{#if m.from}<button class="btn btn-sm btn-ghost" onclick={allowSender}>{t('Always for this sender')}</button>{/if}
					</div>
				{/if}
				{#if m.list_unsubscribe}
					<div class="mt-3 flex items-center gap-2 text-[12.5px] text-zinc-500">
						<MailMinus size={14} aria-hidden="true" />{t('This is a mailing list.')}
						<button class="link" onclick={unsubscribe}>{t('Unsubscribe')}</button>
					</div>
				{/if}

				<div id="reader-body" class="mt-4 rounded-xl border border-zinc-200 bg-white p-3 sm:p-4 dark:border-zinc-800">
					{#key m.uid + ':' + allowImages}
						<MessageFrame html={m.html} text={m.text} allowImages={allowImages} title={m.subject} />
					{/key}
				</div>
				{@render attachments(m)}

				{#if thread.length}
					<section class="mt-6" aria-label={t('Conversation')}>
						<h2 class="mb-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase">{t('Conversation')} · {thread.length + 1}</h2>
						<ul class="space-y-2">
							{#each thread as s (s.folder + s.uid)}
								{@const ex = expanded[s.uid]}
								<li class="rounded-xl border border-zinc-200 dark:border-zinc-800">
									<button class="flex w-full items-center gap-3 px-3 py-2 text-left" onclick={() => toggleThreadItem(s)} aria-expanded={!!ex}>
										<Avatar addr={s.from} size={28} />
										<span class="min-w-0 flex-1">
											<span class="block truncate text-[13px] {s.seen ? '' : 'font-semibold'}">{addrName(s.from)}</span>
											{#if !ex}<span class="block truncate text-xs text-zinc-500">{s.preview}</span>{/if}
										</span>
										<span class="shrink-0 text-[11px] text-zinc-500">{shortDate(s.date)}</span>
									</button>
									{#if ex === 'loading'}
										<div class="px-3 pb-3"><div class="skeleton h-20"></div></div>
									{:else if ex}
										<div class="border-t border-zinc-200 p-3 dark:border-zinc-800">
											<MessageFrame html={ex.html} text={ex.text} allowImages={ex.images_allowed} title={ex.subject} />
											{@render attachments(ex)}
											<div class="mt-3 flex gap-2">
												<button class="btn btn-sm" onclick={() => reply(false, ex)}><Reply size={14} />{t('Reply')}</button>
												<button class="btn btn-sm" onclick={() => forward(ex)}><Forward size={14} />{t('Forward')}</button>
											</div>
										</div>
									{/if}
								</li>
							{/each}
						</ul>
					</section>
				{/if}

				<div class="mt-6 flex flex-wrap gap-2 pb-8">
					<button class="btn" onclick={() => reply(false)}><Reply size={15} />{t('Reply')}</button>
					<button class="btn" onclick={() => reply(true)}><ReplyAll size={15} />{t('Reply all')}</button>
					<button class="btn" onclick={() => forward()}><Forward size={15} />{t('Forward')}</button>
				</div>
			</div>
		{/if}
	</div>
</article>

{#if preview}
	{@const p = preview}
	<Modal title={p.a.filename} wide onclose={() => (preview = null)}>
		{#if p.a.mime.startsWith('image/')}
			<img class="mx-auto max-h-[70dvh] rounded" src={api.attachmentUrl(p.folder, p.uid, p.a.part, true)} alt={p.a.filename} />
		{:else}
			<iframe class="h-[70dvh] w-full rounded border-0" title={p.a.filename} src={api.attachmentUrl(p.folder, p.uid, p.a.part, true)}></iframe>
		{/if}
		{#snippet footer()}
			<a class="btn btn-primary" href={api.attachmentUrl(p.folder, p.uid, p.a.part)} download={p.a.filename}><Download size={14} />{t('Download')}</a>
		{/snippet}
	</Modal>
{/if}
