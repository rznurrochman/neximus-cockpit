<script lang="ts">
	// Command palette (⌘K / Ctrl+K): pages, actions and live search (GET /api/search) in one list.
	// ↑ ↓ choose, Enter runs, Esc closes (or leaves a sub-list), Backspace on an empty sub-list goes back.
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { api, platformInfo } from '#lib/api.ts';
	import type { PlatformFamily } from '#lib/types.ts';
	import { modules, extraPages } from '#lib/nav.ts';
	import { session } from '#lib/session.svelte.ts';
	import { palette, theme, toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { SearchHit } from '#lib/types.ts';
	import {
		Search,
		Globe,
		Waypoints,
		ShieldCheck,
		Database,
		FolderUp,
		Clock,
		Mail,
		Layers,
		Box,
		UserRound,
		LoaderCircle,
		Plus,
		RotateCw,
		RefreshCcw,
		ArchiveRestore,
		SquareTerminal,
		SunMoon,
		Languages,
		LogOut,
		History,
		CornerDownLeft,
		ChevronLeft,
		ArrowRight,
		Logs,
		Radio,
		Send,
		PackageCheck,
		Bug,
		Inbox,
		MailCheck,
		ShieldAlert
	} from '@lucide/svelte';
	import type { Component } from 'svelte';

	type Icon = Component<{ size?: number; class?: string }>;
	type Item = { id: string; group: string; label: string; sub?: string; icon: Icon; keywords?: string; href?: string; run?: () => void | Promise<void> };
	type Recent = { label: string; sub?: string; href: string; type: string };

	const TYPE_ICON: Record<string, Icon> = {
		website: Globe,
		proxy: Waypoints,
		certificate: ShieldCheck,
		database: Database,
		ftp: FolderUp,
		cron: Clock,
		mail: Mail,
		stack: Layers,
		container: Box,
		user: UserRound,
		page: ArrowRight
	};
	const TYPE_GROUP: Record<string, string> = {
		website: 'Websites',
		proxy: 'Reverse Proxy',
		certificate: 'SSL',
		database: 'Databases',
		ftp: 'FTP',
		cron: 'Cron',
		mail: 'Mail',
		stack: 'Stacks',
		container: 'Containers',
		user: 'Users'
	};
	const RECENT_KEY = 'cockpit.palette.recent';

	let q = $state('');
	let sel = $state(0);
	let hits = $state<SearchHit[]>([]);
	let busy = $state(false);
	let input: HTMLInputElement | undefined = $state();
	let list: HTMLElement | undefined = $state();
	let opener: Element | null = null;
	/** a second step (choose a container, a certificate…) */
	let sub = $state<{ title: string; placeholder: string; items: Item[] | null } | null>(null);
	let recent = $state<Recent[]>([]);
	let timer: ReturnType<typeof setTimeout> | undefined;
	let seq = 0;

	function loadRecent() {
		try {
			const r = JSON.parse(localStorage.getItem(RECENT_KEY) ?? '[]');
			recent = Array.isArray(r) ? r.slice(0, 6) : [];
		} catch {
			recent = [];
		}
	}
	function remember(r: Recent) {
		const next = [r, ...recent.filter((x) => x.href !== r.href)].slice(0, 6);
		recent = next;
		try {
			localStorage.setItem(RECENT_KEY, JSON.stringify(next));
		} catch {
			/* private mode */
		}
	}

	// the server's family: log links differ on Arch (its "syslog" source is the whole journal)
	let family = $state<PlatformFamily | null>(null);

	// ---- open / close
	$effect(() => {
		if (palette.open) {
			opener = document.activeElement;
			q = '';
			sub = null;
			hits = [];
			sel = 0;
			loadRecent();
			if (session.isAdmin && !family) platformInfo().then((p) => (family = p.family)).catch(() => {});
			tick().then(() => input?.focus());
		}
	});
	function close() {
		palette.hide();
		clearTimeout(timer);
		if (opener instanceof HTMLElement) opener.focus();
	}

	// ---- static entries
	const pages = $derived.by<Item[]>(() => {
		const out: Item[] = [];
		for (const m of modules) {
			for (const tb of m.tabs) {
				if (!(session.can(tb.perm) || session.hasShare(tb.share))) continue;
				const label = m.tabs.length > 1 || m.label !== tb.label ? `${t(m.label)} › ${t(tb.label)}` : t(tb.label);
				out.push({ id: 'p:' + tb.href, group: 'Pages', label, sub: tb.href, icon: tb.icon, keywords: `${m.label} ${tb.label}`, href: tb.href });
			}
		}
		for (const p of extraPages) out.push({ id: 'p:' + p.href, group: 'Pages', label: t(p.label), sub: p.href, icon: p.icon, href: p.href });
		return out;
	});

	async function logout() {
		try {
			await api.auth.logout();
		} catch {
			/* ignore */
		}
		session.clear();
		goto('/login');
	}

	async function chooseContainer() {
		sub = { title: t('Restart container…'), placeholder: t('Choose a container'), items: null };
		try {
			const cs = await api.docker.containers();
			if (!sub) return;
			sub.items = cs
				.filter((c) => !c.access || ['admin', 'owner', 'manager', 'operator'].includes(c.access))
				.map((c) => ({
					id: 'c:' + c.id,
					group: 'Containers',
					label: c.name,
					sub: `${c.state} · ${c.image}`,
					icon: Box,
					run: async () => {
						const ok = await dialogs.confirm({ title: t('Restart {name}?', { name: c.name }), body: t('The container stops and starts again.'), confirm: t('Restart') });
						if (!ok) return;
						try {
							await api.docker.action(c.id, 'restart');
							toasts.ok(t('{name} restarted', { name: c.name }));
						} catch (e) {
							toasts.error(e);
						}
					}
				}));
		} catch (e) {
			toasts.error(e);
			sub = null;
		}
		sel = 0;
	}

	async function chooseCertificate() {
		sub = { title: t('Recreate certificate…'), placeholder: t('Choose a certificate'), items: null };
		try {
			const cs = await api.certs.list();
			if (!sub) return;
			sub.items = cs.map((c) => ({
				id: 'cert:' + c.id,
				group: 'SSL',
				label: c.domains?.[0] ?? c.name,
				sub: c.name,
				icon: ShieldCheck,
				href: `/ssl?recreate=${c.id}`
			}));
		} catch (e) {
			toasts.error(e);
			sub = null;
		}
		sel = 0;
	}

	const actions = $derived.by<Item[]>(() => {
		const ro = session.readOnly;
		const a: Item[] = [];
		if (!ro && session.can('can_manage_web_hosting'))
			a.push({ id: 'a:new-site', group: 'Actions', label: t('New website'), icon: Plus, keywords: 'create site domain', href: '/websites?create=1' });
		if (!ro && (session.can('can_manage_docker') || session.hasShare(['container', 'stack'])))
			a.push({ id: 'a:restart', group: 'Actions', label: t('Restart container…'), icon: RotateCw, keywords: 'docker restart', run: chooseContainer });
		if (!ro && session.can('can_manage_proxy_ssl'))
			a.push({ id: 'a:recreate', group: 'Actions', label: t('Recreate certificate…'), icon: RefreshCcw, keywords: "ssl let's encrypt", run: chooseCertificate });
		if (!ro && session.isAdmin)
			a.push({
				id: 'a:backup',
				group: 'Actions',
				label: t('Run full backup'),
				icon: ArchiveRestore,
				keywords: 'backup snapshot',
				run: async () => {
					const ok = await dialogs.confirm({ title: t('Run a full backup now?'), body: t('Sites, databases, Docker volumes, mail and configuration are archived on this server.'), confirm: t('Run backup') });
					if (ok) runJob(() => api.backupFull.run(), t('Full backup'));
				}
			});
		if (session.isAdmin) {
			a.push({ id: 'a:logs-nginx', group: 'Actions', label: t('Open logs for nginx'), icon: Logs, keywords: 'log journal web server error', href: '/logs?sources=journal:nginx,file:nginx-error' });
			a.push({ id: 'a:logs-mail', group: 'Actions', label: t('Follow mail logs'), icon: Radio, keywords: 'log postfix dovecot rspamd live tail', href: '/logs?sources=journal:postfix,journal:dovecot,journal:rspamd&live=1' });
			a.push({ id: 'a:logs-auth', group: 'Actions', label: t('SSH login log'), icon: Logs, keywords: 'log auth ssh login security', href: '/logs?sources=file:auth' });
			// Arch writes no syslog file: its "syslog" source is the whole journal, which already holds the others
			const errors = family === 'arch' ? 'file:syslog' : 'file:syslog,journal:kernel,journal:nginx,journal:mariadb';
			a.push({ id: 'a:logs-errors', group: 'Actions', label: t('Errors of the last hour'), icon: Logs, keywords: 'log error syslog kernel', href: `/logs?sources=${errors}&level=error` });
		}
		if (!ro) a.push({ id: 'a:telegram', group: 'Actions', label: t('Connect Telegram'), icon: Send, keywords: 'telegram bot pair qr hubungkan notifikasi', href: '/account#telegram' });
		if (session.can('can_manage_docker') || session.hasShare(['container', 'stack'])) {
			a.push({ id: 'a:img-updates', group: 'Actions', label: t('Check image updates'), icon: PackageCheck, keywords: 'docker image update registry pull', href: '/docker/updates' });
			a.push({ id: 'a:img-vulns', group: 'Actions', label: t('Image vulnerabilities'), icon: ShieldAlert, keywords: 'docker trivy cve scan security', href: '/docker/updates?view=security' });
		}
		if (!ro && session.can('can_manage_web_hosting')) {
			a.push({ id: 'a:new-app', group: 'Actions', label: t('New app site (Node.js/Python/Go)'), icon: Plus, keywords: 'app node python go runtime create', href: '/websites?create=1&kind=app' });
			a.push({ id: 'a:wp-updates', group: 'Actions', label: t('WordPress updates'), icon: PackageCheck, keywords: 'wordpress wp plugin theme update', href: '/wordpress' });
		}
		// phase 12: F5 malware, F12 mail operations, F7 DNS
		if (session.can('can_manage_web_hosting') || session.hasShare(['website'])) a.push({ id: 'a:malware', group: 'Actions', label: t('Scan for malware'), icon: Bug, keywords: 'malware virus clamav webshell scan security', href: '/security/malware' });
		if (session.can('can_manage_mail') || session.hasShare(['mail_domain'])) {
			a.push({ id: 'a:mail-queue', group: 'Actions', label: t('Mail queue'), icon: Inbox, keywords: 'mail queue postfix deferred stuck', href: '/mail/ops?tab=queue' });
			a.push({ id: 'a:mail-delivery', group: 'Actions', label: t('Find a delivery in the mail log'), icon: Mail, keywords: 'mail log delivery sent bounced address', href: '/mail/ops?tab=delivery' });
		}
		if (session.isAdmin) a.push({ id: 'a:mail-deliv', group: 'Actions', label: t('Check mail deliverability'), icon: MailCheck, keywords: 'mail blacklist dnsbl spamhaus ptr deliverability', href: '/mail/ops?tab=deliverability' });
		if (session.can('can_use_terminal')) a.push({ id: 'a:term', group: 'Actions', label: t('Open terminal'), icon: SquareTerminal, href: '/terminal' });
		a.push({ id: 'a:theme', group: 'Actions', label: t('Toggle theme'), icon: SunMoon, keywords: 'dark light', run: () => theme.toggle() });
		a.push({
			id: 'a:lang',
			group: 'Actions',
			label: i18n.lang === 'id' ? 'Switch to English' : 'Ganti ke Bahasa Indonesia',
			icon: Languages,
			keywords: 'language bahasa',
			run: () => i18n.set(i18n.lang === 'id' ? 'en' : 'id')
		});
		a.push({ id: 'a:logout', group: 'Actions', label: t('Log out'), icon: LogOut, run: logout });
		return a;
	});

	// ---- filtering
	function score(it: Item, term: string): number {
		const l = it.label.toLowerCase();
		if (l.startsWith(term)) return 3;
		if (l.includes(term)) return 2;
		if ((it.sub ?? '').toLowerCase().includes(term) || (it.keywords ?? '').toLowerCase().includes(term)) return 1;
		return 0;
	}

	const items = $derived.by<Item[]>(() => {
		const term = q.trim().toLowerCase();
		if (sub) {
			const src = sub.items ?? [];
			return term ? src.filter((x) => score(x, term) > 0) : src;
		}
		if (!term) {
			const rec: Item[] = recent.map((r, i) => ({ id: 'r:' + i, group: 'Recent', label: r.label, sub: r.sub, icon: TYPE_ICON[r.type] ?? History, href: r.href }));
			return [...rec, ...actions.slice(0, 6), ...pages.slice(0, 8)];
		}
		const rank = (arr: Item[]) =>
			arr
				.map((x) => ({ x, s: score(x, term) }))
				.filter((y) => y.s > 0)
				.sort((a, b) => b.s - a.s)
				.map((y) => y.x);
		const found: Item[] = hits.map((h, i) => ({ id: 's:' + i, group: TYPE_GROUP[h.type] ?? h.type, label: h.label, sub: h.sub, icon: TYPE_ICON[h.type] ?? Search, href: h.href, keywords: h.type }));
		return [...rank(actions), ...found, ...rank(pages).slice(0, 10)];
	});

	// grouped for display, flat index kept for the keyboard
	const groups = $derived.by(() => {
		const out: { name: string; rows: { it: Item; i: number }[] }[] = [];
		items.forEach((it, i) => {
			let g = out.find((x) => x.name === it.group);
			if (!g) out.push((g = { name: it.group, rows: [] }));
			g.rows.push({ it, i });
		});
		return out;
	});

	function onInput() {
		sel = 0;
		if (sub) return;
		clearTimeout(timer);
		const term = q.trim();
		if (term.length < 2) {
			hits = [];
			busy = false;
			return;
		}
		busy = true;
		timer = setTimeout(async () => {
			const mine = ++seq;
			try {
				const r = await api.search(term);
				if (mine === seq) hits = Array.isArray(r) ? r : [];
			} catch {
				if (mine === seq) hits = [];
			} finally {
				if (mine === seq) busy = false;
			}
		}, 200);
	}

	async function choose(it: Item | undefined) {
		if (!it) return;
		if (it.run && (it.id === 'a:restart' || it.id === 'a:recreate')) {
			q = '';
			await it.run();
			tick().then(() => input?.focus());
			return;
		}
		close();
		if (it.href) {
			const type = it.id.startsWith('s:') ? (it.keywords ?? 'page') : it.id.startsWith('r:') ? (recent[Number(it.id.slice(2))]?.type ?? 'page') : 'page';
			if (!it.id.startsWith('a:')) remember({ label: it.label, sub: it.sub, href: it.href, type });
			goto(it.href);
		} else if (it.run) await it.run();
	}

	function onKey(e: KeyboardEvent) {
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			sel = items.length ? (sel + 1) % items.length : 0;
			scrollSel();
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			sel = items.length ? (sel - 1 + items.length) % items.length : 0;
			scrollSel();
		} else if (e.key === 'Enter') {
			e.preventDefault();
			choose(items[sel]);
		} else if (e.key === 'Escape') {
			e.preventDefault();
			if (sub) back();
			else close();
		} else if (e.key === 'Backspace' && sub && !q) {
			e.preventDefault();
			back();
		} else if (e.key === 'Tab') {
			e.preventDefault();
		}
	}
	function back() {
		sub = null;
		q = '';
		sel = 0;
	}
	function scrollSel() {
		tick().then(() => list?.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: 'nearest' }));
	}

	/** label with the typed text highlighted */
	function parts(label: string): [string, string, string] {
		const term = q.trim().toLowerCase();
		const i = term ? label.toLowerCase().indexOf(term) : -1;
		if (i < 0) return [label, '', ''];
		return [label.slice(0, i), label.slice(i, i + term.length), label.slice(i + term.length)];
	}
	const activeId = $derived(items[sel] ? `cp-opt-${sel}` : undefined);
</script>

{#if palette.open}
	<div class="fixed inset-0 z-[70] flex items-start justify-center sm:px-4 sm:pt-[12vh]">
		<button class="absolute inset-0 cursor-default bg-black/55 backdrop-blur-[2px]" aria-label={t('Close')} onclick={close} tabindex="-1"></button>
		<div class="cp" role="dialog" aria-modal="true" aria-label={t('Command palette')}>
			<div class="cp-head">
				{#if sub}
					<button class="btn btn-ghost btn-icon btn-sm" onclick={back} aria-label={t('Back')}><ChevronLeft size={16} /></button>
				{:else if busy}<LoaderCircle size={18} class="shrink-0 animate-spin muted" />{:else}<Search size={18} class="shrink-0 muted" />{/if}
				<input
					bind:this={input}
					bind:value={q}
					oninput={onInput}
					onkeydown={onKey}
					type="text"
					role="combobox"
					aria-expanded="true"
					aria-controls="cp-list"
					aria-activedescendant={activeId}
					aria-autocomplete="list"
					autocomplete="off"
					spellcheck="false"
					placeholder={sub ? sub.placeholder : t('Search sites, containers, or run a command…')}
					class="min-w-0 flex-1 bg-transparent text-[15px] outline-none"
				/>
				<button class="kbd" onclick={close}>Esc</button>
			</div>
			{#if sub}<div class="cp-crumb">{sub.title}</div>{/if}
			<div class="cp-list" id="cp-list" role="listbox" bind:this={list} aria-label={t('Results')}>
				{#if sub && sub.items === null}
					<div class="cp-empty"><LoaderCircle size={16} class="animate-spin" /> {t('Loading…')}</div>
				{:else if !items.length}
					<div class="cp-empty">{busy ? t('Searching...') : t('No results')}</div>
				{:else}
					{#each groups as g (g.name)}
						<div class="cp-group" role="presentation">{t(g.name)}</div>
						{#each g.rows as { it, i } (it.id)}
							{@const [a, m, b] = parts(it.label)}
							<button
								type="button"
								id="cp-opt-{i}"
								data-i={i}
								role="option"
								aria-selected={i === sel}
								tabindex="-1"
								class="cp-row {i === sel ? 'cp-on' : ''}"
								onmousemove={() => (sel = i)}
								onclick={() => choose(it)}
							>
								<span class="cp-ico"><it.icon size={15} /></span>
								<span class="min-w-0 flex-1 text-left">
									<span class="block truncate text-[13.5px]">{a}<mark>{m}</mark>{b}</span>
									{#if it.sub}<span class="block truncate font-mono text-[11px] faint">{it.sub}</span>{/if}
								</span>
								{#if i === sel}<CornerDownLeft size={14} class="shrink-0 muted" />{/if}
							</button>
						{/each}
					{/each}
				{/if}
			</div>
			<div class="cp-foot">
				<span><span class="kbd">↑</span> <span class="kbd">↓</span> {t('choose')}</span>
				<span><span class="kbd">↵</span> {t('open')}</span>
				<span class="hidden sm:inline"><span class="kbd">Esc</span> {t('close')}</span>
			</div>
		</div>
	</div>
{/if}

<style>
	.cp {
		position: relative;
		display: flex;
		flex-direction: column;
		width: 100%;
		max-width: 640px;
		max-height: 72vh;
		background: var(--surface);
		border: 1px solid var(--border-2);
		border-radius: 16px;
		box-shadow: 0 24px 80px rgba(0, 0, 0, 0.5);
		overflow: hidden;
	}
	@media (max-width: 639px) {
		.cp {
			max-width: none;
			height: 100dvh;
			max-height: none;
			border-radius: 0;
			border: 0;
		}
	}
	.cp-head {
		display: flex;
		align-items: center;
		gap: 10px;
		padding: 14px 14px 14px 16px;
		border-bottom: 1px solid var(--border);
		color: var(--text);
	}
	.cp-head input::placeholder {
		color: var(--faint);
	}
	.cp-crumb {
		padding: 8px 16px;
		font-size: 12px;
		color: var(--accent);
		border-bottom: 1px solid var(--border);
	}
	.cp-list {
		overflow-y: auto;
		padding: 6px;
		flex: 1;
		overscroll-behavior: contain;
	}
	.cp-group {
		padding: 10px 10px 4px;
		font-size: 10.5px;
		font-weight: 600;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: var(--faint);
	}
	.cp-row {
		display: flex;
		align-items: center;
		gap: 10px;
		width: 100%;
		padding: 8px 10px;
		border-radius: 10px;
		color: var(--text);
	}
	.cp-on {
		background: var(--accent-soft);
		box-shadow: inset 0 0 0 1px var(--accent-line);
	}
	.cp-ico {
		display: grid;
		place-items: center;
		width: 28px;
		height: 28px;
		flex: none;
		border-radius: 8px;
		background: var(--surface-2);
		border: 1px solid var(--border);
		color: var(--muted);
	}
	.cp-on .cp-ico {
		color: var(--accent);
		border-color: var(--accent-line);
	}
	mark {
		background: transparent;
		color: var(--accent);
		font-weight: 700;
	}
	.cp-empty {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 18px 12px;
		color: var(--muted);
		font-size: 13px;
	}
	.cp-foot {
		display: flex;
		gap: 16px;
		padding: 9px 14px;
		border-top: 1px solid var(--border);
		font-size: 11.5px;
		color: var(--faint);
	}
</style>
