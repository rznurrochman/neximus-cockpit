<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, refresh, setAuthLostHandler } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { theme } from '#lib/ui.svelte.ts';
	import { i18n } from '#lib/i18n.svelte.ts';
	import { canOpen } from '#lib/nav.ts';
	import Shell from '#lib/components/Shell.svelte';
	import Toasts from '#lib/components/Toasts.svelte';
	import Dialogs from '#lib/components/Dialogs.svelte';
	import JobLog from '#lib/components/JobLog.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { Lock, LoaderCircle } from '@lucide/svelte';

	let { children } = $props();
	const isLogin = $derived(page.url.pathname === '/login');

	function toLogin() {
		const here = page.url.pathname + page.url.search;
		if (page.url.pathname !== '/login') goto(`/login${here && here !== '/' ? `?next=${encodeURIComponent(here)}` : ''}`);
	}

	async function loadMe() {
		const me = await api.auth.me();
		session.user = me.user;
		session.usage = me.usage;
		if (!me.view_as && session.viewAs) session.forgetView();
		// resources shared with me open their module even without its feature permission (admins see everything)
		if (me.user.role !== 'admin') api.shares.mine().then((s) => (session.shared = Array.isArray(s) ? s : [])).catch(() => (session.shared = []));
		else session.shared = [];
	}

	onMount(async () => {
		theme.init();
		await i18n.init();
		setAuthLostHandler(toLogin);
		try {
			if (!session.token) await refresh();
			if (session.token) await loadMe();
		} catch {
			session.clear();
		}
		session.ready = true;
		if (!session.user && !isLogin) toLogin();
	});

	const allowed = $derived(
		canOpen(page.url.pathname, (p) => session.can(p), (s) => session.hasShare(s)) ||
			// the file manager of a website shared with me (/files?site=<id>)
			(page.url.pathname === '/files' && !!page.url.searchParams.get('site') && session.hasShare(['website']))
	);
</script>

<!-- a language change re-creates every page, so texts computed once at start follow it -->
{#key i18n.lang}
{#if !i18n.ready}
	<div class="flex min-h-dvh items-center justify-center"><LoaderCircle class="animate-spin text-zinc-400" size={22} /></div>
{:else if isLogin}
	{@render children()}
{:else if !session.ready || !session.user}
	<div class="flex min-h-dvh items-center justify-center"><LoaderCircle class="animate-spin text-zinc-400" size={22} /></div>
{:else}
	<Shell>
		{#if allowed}
			{@render children()}
		{:else}
			<div class="card"><Empty icon={Lock} title={t("No access")} text={t("Your account does not have access to this section. Ask an administrator.")} /></div>
		{/if}
	</Shell>
{/if}

{/key}

<Toasts />
<Dialogs />
<JobLog />
