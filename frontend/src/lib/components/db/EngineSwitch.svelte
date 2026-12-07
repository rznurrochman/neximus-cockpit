<script lang="ts">
	// MariaDB / PostgreSQL switch for the database pages. Only installed engines are offered; the choice is kept in
	// the URL (?engine=) so links and reloads land on the same engine.
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import type { DbEngine, DbEngineInfo } from '#lib/types.ts';

	let { engine = $bindable('mariadb'), engines = $bindable([]) }: { engine?: DbEngine; engines?: DbEngineInfo[] } = $props();

	const fromUrl = () => {
		const e = page.url.searchParams.get('engine');
		return e === 'postgres' || e === 'mariadb' ? e : null;
	};
	const installed = $derived(engines.filter((e) => e.installed));

	onMount(() => {
		const u = fromUrl();
		if (u) engine = u;
		api.databases
			.engines()
			.then((list) => {
				engines = list;
				const ok = list.filter((e) => e.installed);
				if (ok.length && !ok.some((e) => e.engine === engine)) engine = ok[0].engine;
			})
			.catch(() => {});
	});

	function pick(e: DbEngine) {
		engine = e;
		const q = new URLSearchParams(page.url.search);
		q.set('engine', e);
		goto(`${page.url.pathname}?${q}`, { replaceState: true });
	}
	const label = (e: DbEngine) => (e === 'mariadb' ? 'MariaDB' : t('PostgreSQL'));
</script>

{#if installed.length > 1}
	<div class="mtabs w-fit">
		{#each installed as e (e.engine)}
			<button class="mtab {engine === e.engine ? 'mtab-active' : ''}" onclick={() => pick(e.engine)}>{label(e.engine)}</button>
		{/each}
	</div>
{:else if installed.length === 1}
	<span class="pill {installed[0].running ? 'pill-green' : 'pill-amber'} pill-dot">{label(installed[0].engine)} {installed[0].version ?? ''}</span>
{/if}
