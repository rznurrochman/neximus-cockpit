<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Terminal from '#lib/components/Terminal.svelte';

	let scope = $state<'home' | 'server'>('home');
	let key = $state(0);
</script>

<svelte:head><title>{t("Terminal · Cockpit")}</title></svelte:head>

<PageHeader title={t("Terminal")} subtitle={scope === 'server' ? t('Root shell on the server') : t("Shell as {username}", { username: session.user?.username })}>
	{#snippet actions()}
		{#if session.isAdmin}
			<select class="select w-auto" bind:value={scope} onchange={() => key++}>
				<option value="home">{t("My user")}</option>
				<option value="server">{t("Server (root)")}</option>
			</select>
		{/if}
	{/snippet}
</PageHeader>

{#key key}
	<Terminal path="/api/ws/terminal" query={{ scope: scope === 'server' ? 'server' : undefined }} height="calc(100dvh - 210px)" />
{/key}
