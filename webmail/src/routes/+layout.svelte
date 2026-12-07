<script lang="ts">
	import '../app.css';
	import { goto, replaceState } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { app } from '#lib/app.svelte.ts';
	import { i18n, detectLang } from '#lib/i18n.svelte.ts';
	import { setUnauthorizedHandler } from '#lib/api.ts';
	import Dialogs from '#lib/components/Dialogs.svelte';
	import Toasts from '#lib/components/Toasts.svelte';

	let { children } = $props();
	let ready = $state(false);

	onMount(async () => {
		await i18n.set(detectLang(), false);
		setUnauthorizedHandler(() => {
			if (page.url.pathname !== '/login') {
				app.reset();
				goto('/login');
			}
		});
		await app.boot();
		ready = true;
		// Panel links arrive as /?login=<mailbox>: keep the hint for the login page, drop it everywhere else.
		const hint = page.url.searchParams.get('login');
		if (!app.session && page.url.pathname !== '/login') goto(hint ? `/login?login=${encodeURIComponent(hint)}` : '/login', { replace: true });
		else if (app.session && page.url.pathname === '/login') goto('/', { replace: true });
		else if (hint !== null) {
			const u = new URL(location.href);
			u.searchParams.delete('login');
			replaceState(u.pathname + u.search + u.hash, {});
		}
		// Follow the OS theme while "system" is chosen.
		matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => app.previewTheme(app.settings));
	});
</script>

{#if ready}
	{@render children()}
{:else}
	<div class="grid h-dvh place-items-center" aria-busy="true">
		<div class="h-8 w-8 animate-spin rounded-full border-2 border-orange-500 border-t-transparent" role="status" aria-label="Loading"></div>
	</div>
{/if}
<Dialogs />
<Toasts />
