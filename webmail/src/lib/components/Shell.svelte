<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { Search, X, Sun, Moon, Monitor, LogOut, Languages, Keyboard, Settings, Mail, PenSquare, SlidersHorizontal } from '@lucide/svelte';
	import { app } from '../app.svelte';
	import { i18n, t } from '../i18n.svelte';
	import { ui } from '../ui.svelte';
	import { replyInit, forwardInit } from '../compose';
	import Rail from './Rail.svelte';
	import Avatar from './Avatar.svelte';
	import Popover from './Popover.svelte';
	import ComposeHost from './ComposeHost.svelte';
	import Modal from './Modal.svelte';

	let { children, hideTopOnMobile = false }: { children: Snippet; hideTopOnMobile?: boolean } = $props();
	let userOpen = $state(false);
	let scopeOpen = $state(false);
	let search = $state(app.query.q);
	let searchEl: HTMLInputElement | undefined = $state();

	onMount(() => {
		if (!app.session) return;
		if (!app.folders.length) app.loadFolders();
		app.startEvents();
	});

	function runSearch(e?: SubmitEvent) {
		e?.preventDefault();
		if (page.url.pathname !== '/') goto('/');
		app.closeMessage();
		app.setQuery({ q: search.trim() });
		searchEl?.blur();
	}
	function clearSearch() {
		search = '';
		if (app.query.q) app.setQuery({ q: '' });
	}

	async function setTheme(theme: 'system' | 'light' | 'dark') {
		userOpen = false;
		try {
			await app.saveSettings({ ...app.settings, theme });
		} catch (e) {
			ui.error(e);
		}
	}
	async function toggleLang() {
		userOpen = false;
		const language = i18n.lang === 'id' ? 'en' : 'id';
		try {
			await app.saveSettings({ ...app.settings, language });
		} catch {
			await i18n.set(language);
		}
	}

	// ---- keyboard shortcuts ----
	let gPending = false;
	function onkey(e: KeyboardEvent) {
		const el = e.target as HTMLElement;
		if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
		if (el.closest('input,textarea,select,[contenteditable="true"],[data-compose],[role="dialog"]') || ui.dialog) return;
		const k = e.key;
		const onMail = page.url.pathname === '/';
		const m = app.message;
		if (gPending) {
			gPending = false;
			if (k === 'i') (goto('/'), app.selectFolder('INBOX'));
			else if (k === 's') { const f = app.folderBySpecial('sent'); if (f) (goto('/'), app.selectFolder(f.path)); }
			else if (k === 'd') { const f = app.folderBySpecial('drafts'); if (f) (goto('/'), app.selectFolder(f.path)); }
			else if (k === 'c') goto('/contacts');
			return;
		}
		const handled = (() => {
			switch (k) {
				case '?': ui.shortcutsOpen = true; return true;
				case 'c': app.compose(); return true;
				case '/': searchEl?.focus(); return true;
				case 'g': gPending = true; setTimeout(() => (gPending = false), 1200); return true;
			}
			if (!onMail) return false;
			switch (k) {
				case 'j': case 'ArrowDown': app.step(1); return true;
				case 'k': case 'ArrowUp': app.step(-1); return true;
				case 'Escape': if (app.openUid !== null) { app.closeMessage(); return true; } if (app.selected.size) { app.selectAll(false); return true; } return false;
				case 'x': if (app.openUid !== null) { app.toggleSelect(app.openUid); return true; } return false;
				case 'r': if (m) { app.compose(replyInit(m, app.session?.email ?? '', false)); return true; } return false;
				case 'a': if (m) { app.compose(replyInit(m, app.session?.email ?? '', true)); return true; } return false;
				case 'f': if (m) { app.compose(forwardInit(m)); return true; } return false;
				case 'e': app.archive(); return true;
				case '#': case 'Delete': app.remove(); return true;
				case 's': if (m) { app.setFlag([m.uid], 'flagged', !m.flagged); return true; } return false;
				case 'I': app.setFlag(app.targetUids(), 'seen', true); return true;
				case 'U': app.setFlag(app.targetUids(), 'seen', false); return true;
				case '!': app.spam(true); return true;
			}
			return false;
		})();
		if (handled) e.preventDefault();
	}

	const shortcuts: [string, string][] = [
		['c', 'New message'],
		['r', 'Reply'],
		['a', 'Reply all'],
		['f', 'Forward'],
		['e', 'Archive'],
		['# / Del', 'Delete'],
		['!', 'Report spam'],
		['s', 'Flag / unflag'],
		['Shift + I', 'Mark as read'],
		['Shift + U', 'Mark as unread'],
		['j / k', 'Next / previous message'],
		['x', 'Select message'],
		['Esc', 'Close message / clear selection'],
		['/', 'Search'],
		['g then i', 'Go to Inbox'],
		['g then s', 'Go to Sent'],
		['g then d', 'Go to Drafts'],
		['g then c', 'Go to Contacts'],
		['Ctrl + Enter', 'Send (in compose)'],
		['Ctrl + S', 'Save draft (in compose)'],
		['?', 'Show shortcuts']
	];
	const scopes = [
		['all', 'Everywhere'],
		['subject', 'Subject'],
		['from', 'From'],
		['to', 'To'],
		['body', 'Body']
	] as const;
</script>

<svelte:window onkeydown={onkey} />

<div class="flex h-dvh flex-col">
	<!-- top bar -->
	<header class="z-20 h-14 shrink-0 items-center gap-3 border-b border-zinc-200 bg-white px-3 dark:border-zinc-800/80 dark:bg-obsidian-925 {hideTopOnMobile ? 'hidden lg:flex' : 'flex'}">
		<a href="/" class="hidden items-center gap-2 pr-2 lg:flex lg:w-[13.5rem]" onclick={() => app.query.q && clearSearch()}>
			<span class="grid h-8 w-8 place-items-center rounded-lg bg-orange-500 text-white"><Mail size={17} aria-hidden="true" /></span>
			<span class="font-semibold">Webmail</span>
		</a>
		<form class="relative mx-auto flex w-full max-w-2xl min-w-0 flex-1" role="search" onsubmit={runSearch}>
			<Search size={16} class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-zinc-400" aria-hidden="true" />
			<input
				bind:this={searchEl}
				class="h-10 w-full rounded-full border border-transparent bg-zinc-100 pr-20 pl-9 text-[14px] outline-none placeholder:text-zinc-500 focus:border-orange-500 focus:bg-white focus:ring-2 focus:ring-orange-500/20 dark:bg-zinc-900 dark:focus:bg-zinc-900"
				type="search"
				placeholder={t('Search mail')}
				aria-label={t('Search mail')}
				bind:value={search}
				onkeydown={(e) => e.key === 'Escape' && (clearSearch(), searchEl?.blur())}
			/>
			<div class="absolute top-1/2 right-1.5 flex -translate-y-1/2 items-center">
				{#if search || app.query.q}
					<button type="button" class="icon-btn h-7 w-7" onclick={clearSearch} aria-label={t('Clear search')}><X size={15} /></button>
				{/if}
				<div class="relative">
					<button type="button" class="icon-btn h-7 w-7 {app.query.scope !== 'all' ? 'text-orange-500' : ''}" onclick={() => (scopeOpen = !scopeOpen)} aria-label={t('Search in')} title={t('Search in')} aria-haspopup="menu"><SlidersHorizontal size={15} /></button>
					<Popover bind:open={scopeOpen} align="right" cls="w-44">
						<p class="px-3 pt-1 pb-1 text-[11px] font-semibold text-zinc-500 uppercase">{t('Search in')}</p>
						{#each scopes as [k, l] (k)}
							<button type="button" class="menu-item {app.query.scope === k ? 'font-semibold text-orange-600 dark:text-orange-400' : ''}" role="menuitemradio" aria-checked={app.query.scope === k} onclick={() => ((scopeOpen = false), (app.query.scope = k), app.query.q && app.loadList(true))}>{t(l)}</button>
						{/each}
					</Popover>
				</div>
			</div>
		</form>
		<div class="relative">
			<button class="flex items-center gap-2 rounded-full p-0.5 hover:ring-2 hover:ring-zinc-200 dark:hover:ring-zinc-800" onclick={() => (userOpen = !userOpen)} aria-label={t('Account')} aria-haspopup="menu" aria-expanded={userOpen}>
				<Avatar addr={app.session ? { name: app.session.name, email: app.session.email } : null} size={36} />
			</button>
			<Popover bind:open={userOpen} align="right" cls="w-64">
				<div class="border-b border-zinc-200 px-3 pt-1 pb-2 dark:border-zinc-800">
					<p class="truncate text-[13px] font-semibold">{app.session?.name || app.session?.email}</p>
					<p class="truncate text-xs text-zinc-500">{app.session?.email}</p>
				</div>
				<div class="flex gap-1 px-2 py-2" role="group" aria-label={t('Theme')}>
					{#each [['system', Monitor, 'System'], ['light', Sun, 'Light'], ['dark', Moon, 'Dark']] as const as [k, Icon, l] (k)}
						<button class="flex flex-1 flex-col items-center gap-1 rounded-lg py-1.5 text-[11px] {app.settings.theme === k ? 'bg-orange-500/10 text-orange-700 dark:text-orange-300' : 'hover:bg-zinc-100 dark:hover:bg-zinc-800'}" aria-pressed={app.settings.theme === k} onclick={() => setTheme(k)}><Icon size={15} />{t(l)}</button>
					{/each}
				</div>
				<button class="menu-item" role="menuitem" onclick={toggleLang}><Languages size={14} />{i18n.lang === 'id' ? 'English' : 'Bahasa Indonesia'}</button>
				<a class="menu-item" role="menuitem" href="/settings" onclick={() => (userOpen = false)}><Settings size={14} />{t('Settings')}</a>
				<button class="menu-item" role="menuitem" onclick={() => ((userOpen = false), (ui.shortcutsOpen = true))}><Keyboard size={14} />{t('Keyboard shortcuts')}</button>
				<div class="my-1 border-t border-zinc-200 dark:border-zinc-800"></div>
				<button class="menu-item" role="menuitem" onclick={() => app.logout()}><LogOut size={14} />{t('Sign out')}</button>
			</Popover>
		</div>
	</header>

	<div class="flex min-h-0 flex-1">
		<aside class="hidden w-60 shrink-0 border-r border-zinc-200 bg-zinc-50 lg:block dark:border-zinc-800/80 dark:bg-obsidian-925">
			<Rail />
		</aside>
		{#if app.railOpen}
			<div class="fixed inset-0 z-50 lg:hidden" role="presentation">
				<button class="absolute inset-0 bg-black/40" onclick={() => (app.railOpen = false)} aria-label={t('Close')}></button>
				<aside class="absolute inset-y-0 left-0 w-72 max-w-[85vw] bg-zinc-50 shadow-2xl dark:bg-obsidian-925">
					<Rail />
				</aside>
			</div>
		{/if}
		<main class="flex min-h-0 min-w-0 flex-1">
			{@render children()}
		</main>
	</div>

	<!-- phone: floating compose button -->
	{#if !app.composers.some((c) => !c.minimized) && !(hideTopOnMobile && app.openUid !== null)}
		<button class="btn btn-primary safe-bottom fixed right-4 bottom-5 z-30 h-14 w-14 rounded-2xl shadow-xl lg:hidden" onclick={() => app.compose()} aria-label={t('New message')}>
			<PenSquare size={22} />
		</button>
	{/if}
	<ComposeHost />
</div>

{#if ui.shortcutsOpen}
	<Modal title={t('Keyboard shortcuts')} onclose={() => (ui.shortcutsOpen = false)} wide>
		<dl class="grid gap-x-6 gap-y-2 sm:grid-cols-2">
			{#each shortcuts as [k, l] (k)}
				<div class="flex items-center justify-between gap-3 text-[13px]">
					<dt class="text-zinc-600 dark:text-zinc-300">{t(l)}</dt>
					<dd><kbd class="kbd">{k}</kbd></dd>
				</div>
			{/each}
		</dl>
	</Modal>
{/if}
