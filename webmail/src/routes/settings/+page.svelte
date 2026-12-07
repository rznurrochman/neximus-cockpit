<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { SlidersHorizontal, Palette, IdCard, Filter, Plane, ShieldCheck } from '@lucide/svelte';
	import { app } from '#lib/app.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import Shell from '#lib/components/Shell.svelte';
	import Preferences from '#lib/components/settings/Preferences.svelte';
	import Identities from '#lib/components/settings/Identities.svelte';
	import Filters from '#lib/components/settings/Filters.svelte';
	import Vacation from '#lib/components/settings/Vacation.svelte';
	import Security from '#lib/components/settings/Security.svelte';

	const tabs = $derived([
		{ id: 'general', label: t('General'), icon: SlidersHorizontal },
		{ id: 'appearance', label: t('Appearance'), icon: Palette },
		{ id: 'identities', label: t('Identities & signatures'), icon: IdCard },
		...(app.session?.capabilities.sieve !== false ? [{ id: 'filters', label: t('Filters'), icon: Filter }, { id: 'vacation', label: t('Auto-reply'), icon: Plane }] : []),
		{ id: 'security', label: t('Security'), icon: ShieldCheck }
	]);
	const tab = $derived(tabs.some((x) => x.id === page.url.searchParams.get('tab')) ? page.url.searchParams.get('tab')! : 'general');
	const go = (id: string) => goto(`/settings?tab=${id}`, { replace: true });
</script>

<svelte:head><title>{t('Settings')} · Webmail</title></svelte:head>

<Shell>
	<div class="flex min-w-0 flex-1 flex-col bg-white md:flex-row dark:bg-obsidian-900">
		<nav class="no-scrollbar flex shrink-0 gap-1 overflow-x-auto border-b border-zinc-200 p-2 md:w-56 md:flex-col md:border-r md:border-b-0 dark:border-zinc-800/80" aria-label={t('Settings')}>
			<h1 class="hidden px-2.5 pt-1 pb-2 text-[15px] font-semibold md:block">{t('Settings')}</h1>
			{#each tabs as x (x.id)}
				<button class="rail-item w-auto shrink-0 whitespace-nowrap md:w-full {tab === x.id ? 'rail-item-active' : ''}" aria-current={tab === x.id ? 'page' : undefined} onclick={() => go(x.id)}>
					<x.icon size={16} aria-hidden="true" />{x.label}
				</button>
			{/each}
		</nav>
		<div class="min-h-0 min-w-0 flex-1 overflow-y-auto">
			<div class="mx-auto max-w-3xl p-4 pb-24 sm:p-6">
				{#if tab === 'general' || tab === 'appearance'}
					{#key tab}<Preferences section={tab} />{/key}
				{:else if tab === 'identities'}
					<Identities />
				{:else if tab === 'filters'}
					<Filters />
				{:else if tab === 'vacation'}
					<Vacation />
				{:else}
					<Security />
				{/if}
			</div>
		</div>
	</div>
</Shell>
