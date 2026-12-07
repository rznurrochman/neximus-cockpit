<script lang="ts">
	// App shell of the "Command Center" design: slim icon rail with fly-out module menus, a header whose main control is
	// the ⌘K command palette, and on phones a bottom tab bar + floating ⌘K button (modules open in a bottom sheet).
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto, afterNavigate } from '$app/navigation';
	import { modules, locate, type Module } from '#lib/nav.ts';
	import { session } from '#lib/session.svelte.ts';
	import { theme, layout, palette } from '#lib/ui.svelte.ts';
	import { api } from '#lib/api.ts';
	import type { Dashboard, SystemInfo } from '#lib/types.ts';
	import { daysLeft } from '#lib/format.ts';
	import { viewAs, exitView, loadTenants } from '#lib/viewas.ts';
	import Logo from './shell/Logo.svelte';
	import { Moon, Sun, LogOut, UserRound, X, Languages, Eye, Search, Bell, LayoutDashboard, Globe, Box, Database, Ellipsis, Command, TriangleAlert, ShieldCheck, Server } from '@lucide/svelte';

	// Global search opens list pages as `?q=<name>`: bring the matching row into view and highlight it once the
	// page has loaded its data (generic: works for every table without each page reading `q`).
	afterNavigate(() => {
		const q = page.url.searchParams.get('q')?.trim().toLowerCase();
		if (!q) return;
		let tries = 0;
		const find = () => {
			const rows = [...document.querySelectorAll<HTMLElement>('main tbody tr, main [data-row]')];
			const hit = rows.find((r) => r.innerText.toLowerCase().includes(q));
			if (hit) {
				hit.scrollIntoView({ block: 'center', behavior: 'smooth' });
				hit.classList.add('search-hit');
				setTimeout(() => hit.classList.remove('search-hit'), 3500);
			} else if (++tries < 20) setTimeout(find, 250);
		};
		setTimeout(find, 150);
	});

	let { children }: { children: Snippet } = $props();

	// ---- modules the user may open (a module shows when at least one of its tabs is allowed)
	const visible = $derived(
		modules.map((m) => ({ ...m, tabs: m.tabs.filter((tb) => session.can(tb.perm) || session.hasShare(tb.share)) })).filter((m) => m.tabs.length)
	);
	const path = $derived(page.url.pathname);
	const here = $derived(locate(path));
	const activeModule = $derived(visible.find((m) => m.id === here.module?.id) ?? null);
	const switchLang = () => i18n.set(i18n.lang === 'id' ? 'en' : 'id');

	// ---- server pill (GET /api/system/info, refreshed every minute)
	let info = $state<SystemInfo | null>(null);
	let infoFailed = $state(false);
	async function loadInfo() {
		try {
			info = await api.system.info();
			infoFailed = false;
		} catch {
			infoFailed = true;
		}
	}
	const agentOk = $derived(!infoFailed && info?.panel?.agent_ok !== false);

	// ---- quota of a tenant (admins are unlimited)
	const quota = $derived.by(() => {
		const u = session.usage;
		const p = session.user?.permissions;
		if (session.isAdmin || !u || !p) return null;
		const parts: { label: string; used: number; max: number }[] = [
			{ label: t('sites'), used: u.websites, max: p.max_websites },
			{ label: t('DBs'), used: u.databases, max: p.max_databases },
			{ label: t('MB disk'), used: u.disk_mb, max: p.disk_quota_mb }
		].filter((x) => x.max > 0);
		if (!parts.length) return null;
		const pct = Math.min(100, Math.max(...parts.map((x) => (x.used / x.max) * 100)));
		const text = parts.slice(0, 2).map((x) => `${x.used}/${x.max} ${x.label}`).join(' • ');
		return { pct, text };
	});

	// ---- notifications: expiring certificates, stopped services, agent down (from /api/dashboard)
	let dash = $state<Dashboard | null>(null);
	async function loadDash() {
		try {
			dash = await api.system.dashboard();
		} catch {
			/* the bell just stays empty */
		}
	}
	type Alert = { tone: 'red' | 'amber'; text: string; href?: string; icon: typeof Bell };
	const alerts = $derived.by<Alert[]>(() => {
		const out: Alert[] = [];
		if (infoFailed) out.push({ tone: 'red', text: t('API down'), icon: TriangleAlert });
		else if (!agentOk) out.push({ tone: 'red', text: t('Agent down'), icon: TriangleAlert });
		for (const s of dash?.services ?? []) if (s.active !== 'active' && s.active !== 'missing') out.push({ tone: 'red', text: t('{name} is {state}', { name: s.label || s.name, state: s.active }), href: '/services', icon: Server });
		for (const c of dash?.expiring_certs ?? []) {
			const d = daysLeft(c.expires_at);
			out.push({
				tone: d !== null && d < 7 ? 'red' : 'amber',
				text: d !== null && d < 0 ? t('{name}: certificate expired', { name: c.domains?.[0] ?? c.name }) : t('{name}: certificate expires in {n} days', { name: c.domains?.[0] ?? c.name, n: d ?? '?' }),
				href: '/ssl',
				icon: ShieldCheck
			});
		}
		return out;
	});

	// ---- view as (admins; also while viewing as a tenant)
	let tenants = $state<{ id: number; username: string }[]>([]);
	function onRole(e: Event) {
		const v = (e.currentTarget as HTMLSelectElement).value;
		if (v === 'me') {
			if (session.viewAs) exitView();
		} else viewAs(Number(v));
	}
	const roleValue = $derived(session.viewAs ? String(tenants.find((x) => x.username === session.viewAs?.username)?.id ?? 'viewing') : 'me');

	let menu = $state(false);
	let bell = $state(false);

	async function logout() {
		try {
			await api.auth.logout();
		} catch {
			/* ignore */
		}
		session.clear();
		goto('/login');
	}

	// ---- rail fly-outs: one fixed panel next to the hovered/focused item (fixed, so a scrolling rail never clips it)
	let fly = $state<{ m: Module; top: number } | null>(null);
	let flyTimer: ReturnType<typeof setTimeout> | undefined;
	function openFly(m: Module, el: HTMLElement) {
		clearTimeout(flyTimer);
		const r = el.getBoundingClientRect();
		const h = 44 + m.tabs.length * 34;
		fly = { m, top: Math.max(8, Math.min(r.top - 6, window.innerHeight - h - 8)) };
	}
	function closeFly(now = false) {
		clearTimeout(flyTimer);
		if (now) fly = null;
		else flyTimer = setTimeout(() => (fly = null), 140);
	}

	// ---- phone bottom bar: Dashboard, Web, Docker, Databases, More
	const BOTTOM: { id: string; label: string; icon: typeof Globe }[] = [
		{ id: 'overview', label: 'Dashboard', icon: LayoutDashboard },
		{ id: 'hosting', label: 'Web', icon: Globe },
		{ id: 'docker', label: 'Docker', icon: Box },
		{ id: 'dbms', label: 'Databases', icon: Database }
	];
	const bottom = $derived(BOTTOM.map((b) => ({ ...b, m: visible.find((m) => m.id === b.id) })).filter((b) => b.m));
	const moreActive = $derived(!!activeModule && !bottom.some((b) => b.m?.id === activeModule.id));

	function onGlobalKey(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			if (palette.open) palette.hide();
			else palette.show();
		}
	}
	const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

	onMount(() => {
		loadInfo();
		loadDash();
		const a = setInterval(loadInfo, 60000);
		const b = setInterval(loadDash, 300000);
		return () => {
			clearInterval(a);
			clearInterval(b);
		};
	});

	$effect(() => {
		if (session.isAdmin || session.viewAs) loadTenants().then((l) => (tenants = l));
	});

	$effect(() => {
		document.body.classList.toggle('view-only', session.readOnly);
	});

	$effect(() => {
		void path;
		layout.drawer = false;
		menu = false;
		bell = false;
		fly = null;
	});
</script>

<svelte:window onkeydown={onGlobalKey} />

<div class="app">
	<!-- icon rail (tablet / desktop) -->
	<nav class="rail" aria-label={t('Modules')}>
		<a href="/" class="mb-2.5 shrink-0" aria-label="Neximus Cockpit"><Logo tile size={38} /></a>
		<div class="rail-scroll">
			{#each visible as m (m.id)}
				{@const on = activeModule?.id === m.id}
				<a
					href={m.tabs[0].href}
					class="rail-item {on ? 'on' : ''}"
					aria-label={t(m.label)}
					aria-current={on ? 'page' : undefined}
					onmouseenter={(e) => openFly(m, e.currentTarget)}
					onmouseleave={() => closeFly()}
					onfocus={(e) => openFly(m, e.currentTarget)}
					onblur={() => closeFly()}
				>
					<m.icon size={19} />
				</a>
			{/each}
		</div>
		<div class="mt-auto flex shrink-0 flex-col items-center gap-1 pt-2">
			<a href="/account" class="rail-item {path.startsWith('/account') ? 'on' : ''}" aria-label={t('Account')} title={t('Account')}><UserRound size={19} /></a>
		</div>
	</nav>

	{#if fly}
		<div class="flyout" style="top: {fly.top}px" role="menu" tabindex="-1" aria-label={t(fly.m.label)} onmouseenter={() => clearTimeout(flyTimer)} onmouseleave={() => closeFly()}>
			<h6>{t(fly.m.label)}</h6>
			{#each fly.m.tabs as tb (tb.href)}
				<a href={tb.href} role="menuitem" class={here.tab?.href === tb.href ? 'on' : ''} onclick={() => closeFly(true)}>
					<span class="flex items-center gap-2"><tb.icon size={14} />{t(tb.label)}</span>
				</a>
			{/each}
		</div>
	{/if}

	<div class="flex min-w-0 flex-col">
		{#if session.viewAs}
			<div class="viewas">
				<span class="inline-flex items-center gap-1.5"><Eye size={15} /> {t('Viewing as {user} (read-only)', { user: session.viewAs.username })}</span>
				<button class="rounded-md bg-black/15 px-2 py-0.5 text-xs font-semibold hover:bg-black/25" onclick={exitView}>{t('Exit')}</button>
			</div>
		{/if}

		<header class="top {session.viewAs ? 'top-8' : 'top-0'}">
			<a href="/" class="md:hidden" aria-label="Neximus Cockpit"><Logo tile size={32} /></a>
			<a href="/" class="brand hidden xl:block">
				Neximus Cockpit
				<small>{info?.panel_version ? `v${info.panel_version}` : 'v—'} · command center</small>
			</a>

			<button type="button" class="cmdk" onclick={() => palette.show()} aria-label={t('Open command palette')}>
				<Search size={17} class="shrink-0" />
				<span class="ph">{t('Search sites, containers, or run a command…')}</span>
				<span class="kbd hidden md:inline">{isMac ? '⌘K' : 'Ctrl K'}</span>
			</button>

			<div class="ml-auto flex shrink-0 items-center gap-2">
				<span class="srv hidden lg:flex" title={agentOk ? t('API OK') : infoFailed ? t('API down') : t('Agent down')}>
					<span class="live {agentOk ? '' : 'live-red'}"></span>
					<span class="max-w-36 truncate">{info?.hostname ?? (infoFailed ? t('offline') : '…')}</span>
					{#if info?.public_ipv4}<span class="hidden font-mono text-[11.5px] faint 2xl:inline">{info.public_ipv4}</span>{/if}
				</span>

				{#if quota}
					<span class="srv hidden xl:flex" title={t('Resource Quota')}>
						<span class="font-mono text-[11.5px]">{quota.text}</span>
						<span class="h-1.5 w-14 overflow-hidden rounded-full" style="background: var(--surface-3)"><span class="block h-full rounded-full" style="width: {Math.max(quota.pct, 3)}%; background: {quota.pct >= 90 ? 'var(--red)' : 'var(--accent)'}"></span></span>
					</span>
				{/if}

				{#if (session.isAdmin || session.viewAs) && tenants.length}
					<label class="srv hidden cursor-pointer md:flex" title={t('View as')}>
						<Eye size={14} class="muted" />
						<select class="max-w-32 cursor-pointer bg-transparent text-[12.5px] outline-none" value={roleValue} onchange={onRole} aria-label={t('View as')}>
							<option value="me">{session.viewAs ? session.viewAs.adminName : session.user?.username} ({t('me')})</option>
							{#if session.viewAs && !tenants.some((x) => x.username === session.viewAs?.username)}<option value="viewing" disabled>{session.viewAs.username}</option>{/if}
							{#each tenants as tn (tn.id)}<option value={String(tn.id)}>{tn.username}</option>{/each}
						</select>
					</label>
				{/if}

				<span class="hidden sm:inline-flex">
					<button class="iconbtn lang" onclick={switchLang} title={t('Language')} aria-label={t('Language')}><Languages size={15} />{i18n.lang}</button>
				</span>
				<div class="relative">
					<button class="iconbtn relative" onclick={() => ((bell = !bell), (menu = false))} aria-label={t('Notifications')} aria-expanded={bell}>
						<Bell size={16} />
						{#if alerts.length}<span class="dotbadge {alerts.some((a) => a.tone === 'red') ? 'bg-[var(--red)]' : 'bg-[var(--amber)]'}"></span>{/if}
					</button>
					{#if bell}
						<button class="fixed inset-0 z-40 cursor-default" aria-label={t('Close')} onclick={() => (bell = false)}></button>
						<div class="pop w-80">
							<div class="px-2.5 pt-1.5 pb-2 text-[11px] font-semibold tracking-wider uppercase faint">{t('Notifications')}</div>
							{#each alerts as a, i (i)}
								<a href={a.href ?? '/'} class="pop-row" onclick={() => (bell = false)}>
									<a.icon size={15} class="mt-0.5 shrink-0 {a.tone === 'red' ? 'text-[var(--red)]' : 'text-[var(--amber)]'}" />
									<span class="text-[13px]">{a.text}</span>
								</a>
							{:else}
								<p class="px-2.5 pb-2 text-[13px] muted">{t('All clear. Nothing needs attention.')}</p>
							{/each}
						</div>
					{/if}
				</div>
				<button class="iconbtn" onclick={() => theme.toggle()} aria-label={t('Toggle theme')} title={t('Toggle theme')}>
					{#if theme.dark}<Sun size={16} />{:else}<Moon size={16} />{/if}
				</button>
				<div class="relative">
					<button class="avatar" onclick={() => ((menu = !menu), (bell = false))} aria-label={t('Account menu')} aria-expanded={menu}>{session.user?.username?.slice(0, 2).toUpperCase() ?? '?'}</button>
					{#if menu}
						<button class="fixed inset-0 z-40 cursor-default" aria-label={t('Close')} onclick={() => (menu = false)}></button>
						<div class="pop w-60">
							<div class="px-2.5 pt-1 pb-2">
								<div class="truncate font-mono text-[13px]">{session.user?.username}</div>
								<div class="text-[11.5px] faint">{session.isAdmin ? t('Super Admin') : t('Tenant')}</div>
								{#if quota}
									<div class="mt-2 text-[11.5px] muted">{t('Resource Quota')}: <span class="font-mono">{quota.text}</span></div>
									<div class="mt-1 h-1.5 overflow-hidden rounded-full" style="background: var(--surface-3)"><div class="h-full rounded-full" style="width: {Math.max(quota.pct, 3)}%; background: {quota.pct >= 90 ? 'var(--red)' : 'var(--accent)'}"></div></div>
								{/if}
							</div>
							<a href="/account" class="pop-row" onclick={() => (menu = false)}><UserRound size={15} /> {t('Account')}</a>
							<button class="pop-row w-full sm:hidden" onclick={() => ((menu = false), switchLang())}><Languages size={15} /> {i18n.lang === 'id' ? 'English' : 'Bahasa Indonesia'}</button>
							{#if session.viewAs}
								<button class="pop-row w-full" onclick={() => ((menu = false), exitView())}><Eye size={15} /> {t('Exit view')}</button>
							{/if}
							<button class="pop-row w-full text-[var(--red)]" onclick={logout}><LogOut size={15} /> {t('Log out')}</button>
						</div>
					{/if}
				</div>
			</div>
		</header>

		<main class="mx-auto w-full max-w-[1440px] flex-1 px-4 pt-5 pb-28 sm:px-6 md:pb-10 lg:px-8">
			{#if activeModule && activeModule.tabs.length > 1}
				<div class="mtabs mb-5" role="tablist">
					{#each activeModule.tabs as tb (tb.href)}
						{@const on = here.tab?.href === tb.href}
						<a href={tb.href} class="mtab {on ? 'mtab-active' : ''}" role="tab" aria-selected={on}>
							<tb.icon size={14} />
							{t(tb.label)}
						</a>
					{/each}
				</div>
			{/if}
			{@render children()}
		</main>
	</div>
</div>

<!-- phones: bottom tab bar, floating ⌘K, module sheet -->
<nav class="bottombar" aria-label={t('Modules')}>
	{#each bottom as b (b.id)}
		{@const on = activeModule?.id === b.id}
		<a href={b.m?.tabs[0].href} class={on ? 'on' : ''} aria-current={on ? 'page' : undefined}><b.icon size={19} /><span>{t(b.label)}</span></a>
	{/each}
	<button type="button" class={moreActive || layout.drawer ? 'on' : ''} onclick={() => (layout.drawer = true)} aria-expanded={layout.drawer}><Ellipsis size={19} /><span>{t('More')}</span></button>
</nav>
<button type="button" class="fab" onclick={() => palette.show()} aria-label={t('Open command palette')}><Command size={20} /></button>

{#if layout.drawer}
	<div class="fixed inset-0 z-[60] md:hidden">
		<button class="absolute inset-0 cursor-default bg-black/60 backdrop-blur-[2px]" aria-label={t('Close menu')} onclick={() => (layout.drawer = false)}></button>
		<div class="sheet" role="dialog" aria-modal="true" aria-label={t('Modules')}>
			<div class="mx-auto mb-3 h-1 w-10 rounded-full" style="background: var(--border-2)"></div>
			<div class="mb-2 flex items-center justify-between">
				<span class="text-[15px] font-semibold">{t('Modules')}</span>
				<button class="iconbtn" onclick={() => (layout.drawer = false)} aria-label={t('Close menu')}><X size={16} /></button>
			</div>
			<div class="space-y-3 overflow-y-auto pb-2">
				{#each visible as m (m.id)}
					<div>
						<div class="mb-1.5 flex items-center gap-2 text-[11px] font-semibold tracking-wider uppercase faint"><m.icon size={13} />{t(m.label)}</div>
						<div class="grid grid-cols-2 gap-1.5">
							{#each m.tabs as tb (tb.href)}
								<a href={tb.href} class="sheet-link {here.tab?.href === tb.href ? 'on' : ''}"><tb.icon size={15} /><span class="truncate">{t(tb.label)}</span></a>
							{/each}
						</div>
					</div>
				{/each}
			</div>
		</div>
	</div>
{/if}

{#if palette.used}
	{#await import('./shell/CommandPalette.svelte') then P}<P.default />{/await}
{/if}

<style>
	.app {
		display: grid;
		grid-template-columns: 1fr;
		min-height: 100dvh;
	}
	@media (min-width: 768px) {
		.app {
			grid-template-columns: 64px minmax(0, 1fr);
		}
	}
	.rail {
		display: none;
	}
	@media (min-width: 768px) {
		.rail {
			position: sticky;
			top: 0;
			height: 100dvh;
			display: flex;
			flex-direction: column;
			align-items: center;
			padding: 12px 0;
			background: var(--surface);
			border-right: 1px solid var(--border);
			z-index: 30;
		}
	}
	.rail-scroll {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 4px;
		overflow-y: auto;
		scrollbar-width: none;
		padding: 0 11px;
		min-height: 0;
	}
	.rail-item {
		position: relative;
		display: grid;
		place-items: center;
		width: 42px;
		height: 42px;
		flex: none;
		border-radius: 11px;
		color: var(--muted);
		transition:
			background 0.15s,
			color 0.15s;
	}
	.rail-item:hover {
		background: var(--surface-3);
		color: var(--text);
	}
	.rail-item.on {
		background: var(--accent-soft);
		color: var(--accent);
	}
	.rail-item.on::before {
		content: '';
		position: absolute;
		left: -11px;
		top: 11px;
		width: 3px;
		height: 20px;
		border-radius: 3px;
		background: var(--accent);
	}
	.flyout {
		position: fixed;
		left: 58px;
		z-index: 45;
		min-width: 210px;
		padding: 6px;
		background: var(--surface-2);
		border: 1px solid var(--border-2);
		border-radius: 12px;
		box-shadow: var(--shadow);
	}
	.flyout h6 {
		margin: 4px 8px 6px;
		font-size: 11px;
		font-weight: 600;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: var(--faint);
	}
	.flyout a {
		display: flex;
		justify-content: space-between;
		padding: 7px 9px;
		border-radius: 8px;
		font-size: 13px;
		color: var(--text);
	}
	.flyout a:hover,
	.flyout a.on {
		background: var(--surface-3);
	}
	.flyout a.on {
		color: var(--accent);
	}
	.top {
		position: sticky;
		z-index: 30;
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 10px 16px;
		background: color-mix(in srgb, var(--bg) 82%, transparent);
		backdrop-filter: blur(12px);
		border-bottom: 1px solid var(--border);
	}
	@media (min-width: 1024px) {
		.top {
			padding: 12px 24px;
		}
	}
	.brand {
		font-weight: 700;
		letter-spacing: -0.01em;
		white-space: nowrap;
		color: var(--text);
	}
	.brand small {
		display: block;
		font: 500 11px var(--font-mono);
		color: var(--faint);
		letter-spacing: 0;
	}
	.cmdk {
		flex: 1;
		min-width: 0;
		max-width: 620px;
		margin: 0 auto;
		display: flex;
		align-items: center;
		gap: 10px;
		height: 40px;
		padding: 0 10px 0 14px;
		border-radius: 12px;
		border: 1px solid var(--border-2);
		background: var(--surface);
		color: var(--muted);
		text-align: left;
		transition:
			border-color 0.15s,
			box-shadow 0.15s,
			color 0.15s;
	}
	.cmdk:hover {
		border-color: var(--accent-line);
		box-shadow: 0 0 0 4px var(--accent-soft);
		color: var(--text);
	}
	.cmdk .ph {
		flex: 1;
		overflow: hidden;
		white-space: nowrap;
		text-overflow: ellipsis;
		font-size: 13.5px;
	}
	@media (max-width: 639px) {
		.cmdk {
			flex: 0 0 auto;
			width: 36px;
			height: 36px;
			padding: 0;
			justify-content: center;
			margin: 0 0 0 auto;
			border-radius: 10px;
		}
		.cmdk .ph {
			display: none;
		}
	}
	.srv {
		align-items: center;
		gap: 8px;
		height: 34px;
		padding: 0 12px;
		border-radius: 999px;
		border: 1px solid var(--border);
		background: var(--surface);
		font-size: 12.5px;
		white-space: nowrap;
		color: var(--text);
	}
	.iconbtn {
		display: inline-grid;
		place-items: center;
		width: 36px;
		height: 36px;
		border-radius: 10px;
		border: 1px solid var(--border);
		background: var(--surface);
		color: var(--muted);
	}
	.iconbtn:hover {
		color: var(--text);
		border-color: var(--border-2);
	}
	.iconbtn.lang {
		display: inline-flex;
		align-items: center;
		gap: 4px;
		width: auto;
		padding: 0 8px;
		font: 600 11px var(--font-mono);
		text-transform: uppercase;
	}
	.dotbadge {
		position: absolute;
		top: 7px;
		right: 7px;
		width: 8px;
		height: 8px;
		border-radius: 50%;
		box-shadow: 0 0 0 2px var(--surface);
	}
	.avatar {
		width: 34px;
		height: 34px;
		border-radius: 10px;
		background: linear-gradient(135deg, #a3e635, var(--cyan));
		color: #06100a;
		font: 700 12px/34px var(--font-sans);
		text-align: center;
		flex: none;
	}
	.pop {
		position: absolute;
		right: 0;
		z-index: 50;
		margin-top: 6px;
		padding: 6px;
		max-width: calc(100vw - 24px);
		background: var(--surface-2);
		border: 1px solid var(--border-2);
		border-radius: 12px;
		box-shadow: 0 18px 50px rgba(0, 0, 0, 0.35);
	}
	.pop-row {
		display: flex;
		align-items: flex-start;
		gap: 8px;
		padding: 7px 10px;
		border-radius: 8px;
		font-size: 13px;
		text-align: left;
		color: var(--text);
	}
	.pop-row:hover {
		background: var(--surface-3);
	}
	.viewas {
		position: sticky;
		top: 0;
		z-index: 40;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: center;
		gap: 4px 12px;
		padding: 6px 16px;
		background: var(--accent);
		color: var(--accent-ink);
		font-size: 13px;
		font-weight: 600;
		text-align: center;
	}
	.bottombar,
	.fab {
		display: none !important;
	}
	@media (max-width: 767px) {
		.bottombar {
			display: flex !important;
		}
		.fab {
			display: grid !important;
		}
	}
	.bottombar {
		position: fixed;
		left: 0;
		right: 0;
		bottom: 0;
		z-index: 40;
		padding: 6px 6px calc(6px + env(safe-area-inset-bottom));
		background: color-mix(in srgb, var(--surface) 92%, transparent);
		backdrop-filter: blur(12px);
		border-top: 1px solid var(--border);
	}
	.bottombar > * {
		flex: 1;
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 3px;
		padding: 6px 2px;
		border-radius: 10px;
		font-size: 10.5px;
		font-weight: 500;
		color: var(--muted);
		min-width: 0;
	}
	.bottombar > * span {
		max-width: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.bottombar .on {
		color: var(--accent);
		background: var(--accent-soft);
	}
	.fab {
		position: fixed;
		right: 16px;
		bottom: calc(76px + env(safe-area-inset-bottom));
		z-index: 41;
		place-items: center;
		width: 52px;
		height: 52px;
		border-radius: 16px;
		background: var(--accent);
		color: var(--accent-ink);
		box-shadow:
			0 0 0 4px var(--accent-soft),
			0 12px 30px rgba(0, 0, 0, 0.35);
	}
	.sheet {
		position: absolute;
		left: 0;
		right: 0;
		bottom: 0;
		display: flex;
		flex-direction: column;
		max-height: 82dvh;
		padding: 10px 16px calc(16px + env(safe-area-inset-bottom));
		background: var(--surface);
		border-top: 1px solid var(--border-2);
		border-radius: 20px 20px 0 0;
	}
	.sheet-link {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
		padding: 9px 10px;
		border-radius: 10px;
		border: 1px solid var(--border);
		background: var(--surface-2);
		font-size: 13px;
		color: var(--text);
	}
	.sheet-link.on {
		color: var(--accent);
		border-color: var(--accent-line);
		background: var(--accent-soft);
	}
</style>
