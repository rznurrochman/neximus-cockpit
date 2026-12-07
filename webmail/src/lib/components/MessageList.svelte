<script lang="ts">
	import {
		RefreshCw,
		MailOpen,
		Mail,
		Flag,
		Trash2,
		ShieldAlert,
		ShieldCheck,
		Archive,
		Paperclip,
		ArrowDownUp,
		Reply,
		Forward,
		Menu,
		Inbox,
		Check,
		Layers,
		LoaderCircle
	} from '@lucide/svelte';
	import { app } from '../app.svelte';
	import { t } from '../i18n.svelte';
	import { shortDate, dayGroup, addrName, longDate } from '../format';
	import type { MessageSummary } from '../types';
	import Avatar from './Avatar.svelte';
	import MoveMenu from './MoveMenu.svelte';
	import Popover from './Popover.svelte';

	let sortOpen = $state(false);
	let scroller: HTMLDivElement | undefined = $state();
	let sentinel: HTMLDivElement | undefined = $state();

	const special = $derived(app.currentFolder?.special ?? null);
	const showTo = $derived(special === 'sent' || special === 'drafts');
	const selecting = $derived(app.selected.size > 0);
	const allSelected = $derived(app.items.length > 0 && app.selected.size === app.items.length);
	const grouped = $derived(app.query.sort === 'date' && app.query.order === 'desc');

	$effect(() => {
		if (!sentinel || !scroller) return;
		const io = new IntersectionObserver((es) => es.some((e) => e.isIntersecting) && app.loadMore(), { root: scroller, rootMargin: '400px' });
		io.observe(sentinel);
		return () => io.disconnect();
	});

	// keep the open row visible when stepping with j/k
	$effect(() => {
		const u = app.openUid;
		if (u === null || !scroller) return;
		scroller.querySelector(`[data-uid="${u}"]`)?.scrollIntoView({ block: 'nearest' });
	});

	function rowClick(e: MouseEvent, m: MessageSummary) {
		if (e.shiftKey || e.ctrlKey || e.metaKey) {
			e.preventDefault();
			app.toggleSelect(m.uid, { shiftKey: e.shiftKey });
			return;
		}
		if (special === 'drafts') {
			openDraft(m);
			return;
		}
		app.open(m.uid);
	}

	async function openDraft(m: MessageSummary) {
		const { api } = await import('../api');
		try {
			const full = await api.message(app.folder, m.uid, true);
			app.compose({
				mode: 'draft',
				draft_uid: m.uid,
				to: full.to,
				cc: full.cc,
				bcc: full.bcc,
				subject: full.subject,
				html: full.html ?? (full.text ? full.text.replace(/\n/g, '<br>') : ''),
				// the draft's own attachments are re-sent from the Drafts copy when it is saved again or sent
				forward_files: full.attachments.filter((a) => !a.inline).map((a) => ({ ...a, folder: app.folder, uid: m.uid }))
			});
		} catch (e) {
			(await import('../ui.svelte')).ui.error(e);
		}
	}

	function dragStart(e: DragEvent, m: MessageSummary) {
		const uids = app.selected.has(m.uid) ? [...app.selected] : [m.uid];
		const all = app.targetUids(uids);
		e.dataTransfer?.setData('application/x-webmail-uids', JSON.stringify(all));
		e.dataTransfer!.effectAllowed = 'move';
		const ghost = document.createElement('div');
		ghost.textContent = t('{n} message(s)', { n: all.length });
		ghost.className = 'fixed -top-20 rounded-lg bg-orange-500 px-3 py-1.5 text-xs font-semibold text-white';
		document.body.appendChild(ghost);
		e.dataTransfer?.setDragImage(ghost, 10, 10);
		setTimeout(() => ghost.remove(), 0);
	}

	// ---- touch swipe: left = delete, right = archive (or toggle read when there is no Archive folder) ----
	let swipe = $state<{ uid: number; x0: number; y0: number; dx: number; active: boolean } | null>(null);
	let longPress: ReturnType<typeof setTimeout> | null = null;
	function pDown(e: PointerEvent, m: MessageSummary) {
		if (e.pointerType !== 'touch') return;
		swipe = { uid: m.uid, x0: e.clientX, y0: e.clientY, dx: 0, active: false };
		longPress = setTimeout(() => {
			if (swipe && !swipe.active) {
				app.toggleSelect(m.uid);
				navigator.vibrate?.(15);
				swipe = null;
			}
		}, 500);
	}
	function pMove(e: PointerEvent) {
		if (!swipe) return;
		const dx = e.clientX - swipe.x0;
		const dy = e.clientY - swipe.y0;
		if (!swipe.active && Math.abs(dy) > 12) {
			swipe = null;
			if (longPress) clearTimeout(longPress);
			return;
		}
		if (Math.abs(dx) > 10) {
			swipe.active = true;
			if (longPress) clearTimeout(longPress);
		}
		swipe.dx = Math.max(-160, Math.min(160, dx));
	}
	function pUp(m: MessageSummary) {
		if (longPress) clearTimeout(longPress);
		if (!swipe) return;
		const { dx, active } = swipe;
		swipe = null;
		if (!active) return;
		if (dx < -90) app.remove([m.uid]);
		else if (dx > 90) {
			if (app.folderBySpecial('archive') && special !== 'archive') app.archive([m.uid]);
			else app.setFlag([m.uid], 'seen', !m.seen);
		}
	}
	const rightAction = $derived(app.folderBySpecial('archive') && special !== 'archive' ? 'archive' : 'read');

	async function toggleThreads() {
		const next = { ...app.settings, threads: !app.settings.threads };
		app.settings = next;
		app.loadList(true);
		try {
			await app.saveSettings(next);
		} catch {
			/* keep the local choice */
		}
	}

	const sorts = [
		['date', 'Date'],
		['from', 'Sender'],
		['subject', 'Subject'],
		['size', 'Size']
	] as const;
	const filters = [
		['', 'All'],
		['unread', 'Unread'],
		['flagged', 'Flagged'],
		['attachments', 'Attachments']
	] as const;
</script>

<section class="flex h-full min-w-0 flex-col" aria-label={t('Message list')}>
	<!-- header -->
	<div class="flex h-12 shrink-0 items-center gap-1 border-b border-zinc-200 px-2 dark:border-zinc-800/80">
		<button class="icon-btn lg:hidden" onclick={() => (app.railOpen = true)} aria-label={t('Folders')}><Menu size={18} /></button>
		<input
			type="checkbox"
			class="checkbox mx-1.5"
			checked={allSelected}
			indeterminate={selecting && !allSelected}
			onchange={(e) => app.selectAll(e.currentTarget.checked)}
			aria-label={t('Select all')}
			disabled={!app.items.length}
		/>
		{#if selecting}
			<span class="mr-1 text-[13px] font-semibold whitespace-nowrap">{t('{n} selected', { n: app.selected.size })}</span>
			<div class="ml-auto flex items-center gap-0.5">
				<button class="icon-btn" onclick={() => app.setFlag([...app.selected], 'seen', true)} title={t('Mark as read')} aria-label={t('Mark as read')}><MailOpen size={16} /></button>
				<button class="icon-btn" onclick={() => app.setFlag([...app.selected], 'seen', false)} title={t('Mark as unread')} aria-label={t('Mark as unread')}><Mail size={16} /></button>
				<button class="icon-btn" onclick={() => app.setFlag([...app.selected], 'flagged', !app.items.filter((m) => app.selected.has(m.uid)).every((m) => m.flagged))} title={t('Flag')} aria-label={t('Flag')}><Flag size={16} /></button>
				<MoveMenu label={false} align="right" onpick={(p) => app.move(p, [...app.selected])} />
				{#if app.folderBySpecial('archive') && special !== 'archive'}
					<button class="icon-btn" onclick={() => app.archive([...app.selected])} title={t('Archive')} aria-label={t('Archive')}><Archive size={16} /></button>
				{/if}
				{#if special === 'junk'}
					<button class="icon-btn" onclick={() => app.spam(false, [...app.selected])} title={t('Not spam')} aria-label={t('Not spam')}><ShieldCheck size={16} /></button>
				{:else}
					<button class="icon-btn" onclick={() => app.spam(true, [...app.selected])} title={t('Spam')} aria-label={t('Spam')}><ShieldAlert size={16} /></button>
				{/if}
				<button class="icon-btn text-red-600 dark:text-red-400" onclick={() => app.remove([...app.selected])} title={t('Delete')} aria-label={t('Delete')}><Trash2 size={16} /></button>
			</div>
		{:else}
			<h1 class="min-w-0 truncate text-[15px] font-semibold">
				{app.query.q ? t('Search results') : app.folderLabel(app.currentFolder)}
			</h1>
			{#if app.currentFolder && !app.query.q}
				<span class="ml-1 font-mono text-[11px] text-zinc-500">{app.currentFolder.unread ? t('{n} unread', { n: app.currentFolder.unread }) : ''}</span>
			{/if}
			<div class="ml-auto flex items-center gap-0.5">
				<button class="icon-btn" onclick={toggleThreads} title={t('Conversations')} aria-label={t('Conversations')} aria-pressed={app.settings.threads}>
					<Layers size={16} class={app.settings.threads ? 'text-orange-500' : ''} />
				</button>
				<div class="relative">
					<button class="icon-btn" onclick={() => (sortOpen = !sortOpen)} title={t('Sort')} aria-label={t('Sort')} aria-haspopup="menu"><ArrowDownUp size={16} /></button>
					<Popover bind:open={sortOpen} align="right" cls="w-48">
						{#each sorts as [k, l] (k)}
							<button class="menu-item" role="menuitemradio" aria-checked={app.query.sort === k} onclick={() => ((sortOpen = false), app.setQuery({ sort: k }))}>
								<Check size={14} class={app.query.sort === k ? '' : 'invisible'} />{t(l)}
							</button>
						{/each}
						<div class="my-1 border-t border-zinc-200 dark:border-zinc-800"></div>
						<button class="menu-item" role="menuitemradio" aria-checked={app.query.order === 'desc'} onclick={() => ((sortOpen = false), app.setQuery({ order: 'desc' }))}>
							<Check size={14} class={app.query.order === 'desc' ? '' : 'invisible'} />{t('Newest first')}
						</button>
						<button class="menu-item" role="menuitemradio" aria-checked={app.query.order === 'asc'} onclick={() => ((sortOpen = false), app.setQuery({ order: 'asc' }))}>
							<Check size={14} class={app.query.order === 'asc' ? '' : 'invisible'} />{t('Oldest first')}
						</button>
					</Popover>
				</div>
				<button class="icon-btn" onclick={() => (app.loadList(true), app.loadFolders())} title={t('Refresh')} aria-label={t('Refresh')}>
					<RefreshCw size={16} class={app.loading ? 'animate-spin' : ''} />
				</button>
			</div>
		{/if}
	</div>
	<!-- filter chips -->
	<div class="no-scrollbar flex shrink-0 gap-1.5 overflow-x-auto border-b border-zinc-200 px-3 py-2 dark:border-zinc-800/80" role="toolbar" aria-label={t('Filter')}>
		{#each filters as [k, l] (k)}
			<button class="chip {app.query.filter === k ? 'chip-on' : ''}" aria-pressed={app.query.filter === k} onclick={() => app.setQuery({ filter: k })}>{t(l)}</button>
		{/each}
	</div>

	<!-- rows -->
	<div bind:this={scroller} class="min-h-0 flex-1 overflow-y-auto overscroll-contain" role="listbox" aria-multiselectable="true" aria-label={t('Messages')} tabindex="-1">
		{#if app.loading && !app.items.length}
			{#each Array(8) as _, i (i)}
				<div class="flex gap-3 border-b border-zinc-100 px-4 py-3 dark:border-zinc-800/50">
					<div class="skeleton h-9 w-9 rounded-full"></div>
					<div class="flex-1 space-y-2"><div class="skeleton h-3 w-1/3"></div><div class="skeleton h-3 w-2/3"></div><div class="skeleton h-3 w-1/2"></div></div>
				</div>
			{/each}
		{:else if app.listError}
			<div class="p-8 text-center">
				<p class="text-sm text-red-600 dark:text-red-400">{app.listError}</p>
				<button class="btn mt-3" onclick={() => app.loadList(true)}>{t('Try again')}</button>
			</div>
		{:else if !app.items.length}
			<div class="flex flex-col items-center gap-2 p-10 text-center text-zinc-500">
				<Inbox size={40} strokeWidth={1.2} aria-hidden="true" />
				<p class="text-sm">{app.query.q ? t('No messages match your search.') : app.query.filter ? t('Nothing here with this filter.') : t('This folder is empty.')}</p>
			</div>
		{:else}
			{#each app.items as m, i (m.uid)}
				{@const g = grouped ? dayGroup(m.date) : ''}
				{#if grouped && (i === 0 || dayGroup(app.items[i - 1].date) !== g)}
					<div class="sticky top-0 z-[1] bg-zinc-50/95 px-4 py-1 text-[11px] font-semibold tracking-wide text-zinc-500 uppercase backdrop-blur dark:bg-obsidian-925/95">{t(g)}</div>
				{/if}
				{@const who = showTo ? m.to.map((a) => addrName(a)).join(', ') || t('(no recipient)') : addrName(m.from) || t('(unknown sender)')}
				{@const sel = app.selected.has(m.uid)}
				{@const isOpen = app.openUid === m.uid}
				{@const dx = swipe?.uid === m.uid ? swipe.dx : 0}
				<div class="relative overflow-hidden [contain-intrinsic-size:auto_76px] [content-visibility:auto]">
					{#if dx !== 0}
						<div class="absolute inset-0 flex items-center justify-between px-6 text-white {dx > 0 ? (rightAction === 'archive' ? 'bg-emerald-600' : 'bg-sky-600') : 'bg-red-600'}" aria-hidden="true">
							<span class="flex items-center gap-2">{#if dx > 0}{#if rightAction === 'archive'}<Archive size={18} />{t('Archive')}{:else}<MailOpen size={18} />{m.seen ? t('Unread') : t('Read')}{/if}{/if}</span>
							<span class="flex items-center gap-2">{#if dx < 0}{t('Delete')}<Trash2 size={18} />{/if}</span>
						</div>
					{/if}
					<div
						data-uid={m.uid}
						class="group row-pad relative flex cursor-pointer gap-3 border-b border-l-[3px] border-zinc-100 px-3 py-2.5 transition-colors select-none dark:border-b-zinc-800/50
							{isOpen ? 'border-l-orange-500 bg-orange-50 dark:bg-orange-500/10' : sel ? 'border-l-transparent bg-orange-50/60 dark:bg-orange-500/5' : 'border-l-transparent bg-white hover:bg-zinc-50 dark:bg-obsidian-900 dark:hover:bg-zinc-900/70'}"
						style:transform={dx ? `translateX(${dx}px)` : undefined}
						role="option"
						aria-selected={isOpen || sel}
						tabindex="0"
						draggable="true"
						ondragstart={(e) => dragStart(e, m)}
						onclick={(e) => rowClick(e, m)}
						onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget && (e.preventDefault(), e.key === ' ' ? app.toggleSelect(m.uid) : app.open(m.uid))}
						onpointerdown={(e) => pDown(e, m)}
						onpointermove={pMove}
						onpointerup={() => pUp(m)}
						onpointercancel={() => (swipe = null)}
					>
						<!-- avatar / checkbox -->
						<div class="relative mt-0.5 h-9 w-9 shrink-0">
							<div class={sel || selecting ? 'invisible' : 'group-hover:invisible'}><Avatar addr={showTo ? m.to[0] : m.from} /></div>
							<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
							<label class="absolute inset-0 grid place-items-center {sel || selecting ? '' : 'invisible group-hover:visible'}" onclick={(e) => e.stopPropagation()}>
								<input type="checkbox" class="checkbox h-[18px] w-[18px]" checked={sel} onclick={(e) => (e.stopPropagation(), app.toggleSelect(m.uid, e))} aria-label={t('Select message')} />
							</label>
						</div>
						<div class="min-w-0 flex-1">
							<div class="flex items-baseline gap-2">
								<span class="min-w-0 flex-1 truncate text-[13.5px] {m.seen ? 'text-zinc-700 dark:text-zinc-300' : 'font-semibold text-zinc-900 dark:text-white'}">{who}</span>
								{#if m.thread_count && m.thread_count > 1}<span class="rounded bg-zinc-200 px-1 font-mono text-[10px] text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">{m.thread_count}</span>{/if}
								<time class="shrink-0 font-mono text-[11px] {m.seen ? 'text-zinc-500' : 'font-semibold text-orange-600 dark:text-orange-400'}" datetime={new Date(m.date * 1000).toISOString()} title={longDate(m.date)}>{shortDate(m.date)}</time>
							</div>
							<div class="flex items-center gap-1.5">
								{#if !m.seen}<span class="h-2 w-2 shrink-0 rounded-full bg-orange-500" aria-label={t('Unread')}></span>{/if}
								{#if m.answered}<Reply size={12} class="shrink-0 text-zinc-400" aria-label={t('Replied')} />{/if}
								{#if m.forwarded}<Forward size={12} class="shrink-0 text-zinc-400" aria-label={t('Forwarded')} />{/if}
								<span class="min-w-0 flex-1 truncate text-[13px] {m.seen ? 'text-zinc-600 dark:text-zinc-400' : 'font-medium text-zinc-800 dark:text-zinc-200'}">{m.subject || t('(no subject)')}</span>
								{#if m.has_attachments}<Paperclip size={13} class="shrink-0 text-zinc-400" aria-label={t('Has attachments')} />{/if}
								<button
									class="shrink-0 rounded p-0.5 {m.flagged ? 'text-red-500' : 'text-zinc-300 opacity-0 group-hover:opacity-100 focus:opacity-100 dark:text-zinc-600'}"
									onclick={(e) => (e.stopPropagation(), app.setFlag([m.uid], 'flagged', !m.flagged))}
									aria-label={m.flagged ? t('Unflag') : t('Flag')}
									aria-pressed={m.flagged}
								>
									<Flag size={13} fill={m.flagged ? 'currentColor' : 'none'} />
								</button>
							</div>
							<p class="truncate text-[12.5px] text-zinc-500 dark:text-zinc-500">{m.preview}</p>
						</div>
						<!-- hover quick actions (desktop) -->
						<div class="absolute top-1/2 right-2 hidden -translate-y-1/2 gap-0.5 rounded-lg border border-zinc-200 bg-white p-0.5 shadow-sm group-hover:md:flex dark:border-zinc-700 dark:bg-zinc-900">
							<button class="icon-btn h-7 w-7" onclick={(e) => (e.stopPropagation(), app.setFlag([m.uid], 'seen', !m.seen))} title={m.seen ? t('Mark as unread') : t('Mark as read')} aria-label={m.seen ? t('Mark as unread') : t('Mark as read')}>
								{#if m.seen}<Mail size={14} />{:else}<MailOpen size={14} />{/if}
							</button>
							{#if app.folderBySpecial('archive') && special !== 'archive'}
								<button class="icon-btn h-7 w-7" onclick={(e) => (e.stopPropagation(), app.archive([m.uid]))} title={t('Archive')} aria-label={t('Archive')}><Archive size={14} /></button>
							{/if}
							<button class="icon-btn h-7 w-7 hover:text-red-600" onclick={(e) => (e.stopPropagation(), app.remove([m.uid]))} title={t('Delete')} aria-label={t('Delete')}><Trash2 size={14} /></button>
						</div>
					</div>
				</div>
			{/each}
			<div bind:this={sentinel} class="h-1"></div>
			{#if app.loadingMore}
				<div class="flex justify-center p-4"><LoaderCircle size={18} class="animate-spin text-zinc-400" aria-label={t('Loading')} /></div>
			{:else if !app.hasMore && app.items.length > 20}
				<p class="p-4 text-center text-xs text-zinc-400">{t('{n} messages', { n: app.total })}</p>
			{/if}
		{/if}
	</div>
</section>
