<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
	import { session } from '#lib/session.svelte.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Terminal from '#lib/components/Terminal.svelte';

	// ?cwd= (the file manager's "Open terminal here"): relative to ~, or to / with ?scope=server
	let scope = $state<'home' | 'server'>(page.url.searchParams.get('scope') === 'server' && session.isAdmin ? 'server' : 'home');
	let cwd = $state((page.url.searchParams.get('cwd') ?? '').replace(/^\/+/, '').replace(/\/+$/, ''));
	let key = $state(0);
	const where = $derived(cwd ? (scope === 'server' ? '/' : '~/') + cwd : '');

	function changeScope() {
		// the folder belonged to the other view
		cwd = '';
		key++;
	}
</script>

<svelte:head><title>{t("Terminal · Cockpit")}</title></svelte:head>

<PageHeader
	title={t("Terminal")}
	subtitle={(scope === 'server' ? t('Root shell on the server') : t("Shell as {username}", { username: session.user?.username })) + (where ? ` · ${where}` : '')}
>
	{#snippet actions()}
		{#if session.isAdmin}
			<select class="select w-auto" bind:value={scope} onchange={changeScope}>
				<option value="home">{t("My user")}</option>
				<option value="server">{t("Server (root)")}</option>
			</select>
		{/if}
	{/snippet}
</PageHeader>

{#key key}
	<Terminal path="/api/ws/terminal" query={{ scope: scope === 'server' ? 'server' : undefined, cwd: cwd || undefined }} height="calc(100dvh - 210px)" />
{/key}
