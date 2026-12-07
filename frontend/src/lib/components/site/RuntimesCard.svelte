<script lang="ts">
	// Admin: Node.js / Python runtimes for app sites (GET/POST /api/apps/runtimes). Missing ones are also installed on demand
	// when the first app needs them.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { runJob, errorText } from '#lib/ui.svelte.ts';
	import type { AppRuntimes } from '#lib/types.ts';
	import { session } from '#lib/session.svelte.ts';
	import Loading from '#lib/components/Loading.svelte';
	import { Download, RefreshCw, Check } from '@lucide/svelte';

	let rt = $state<AppRuntimes | null>(null);
	let err = $state('');
	let busy = $state(false);
	async function load() {
		try {
			rt = await api.appRuntimes.list();
			err = '';
		} catch (e) {
			err = errorText(e);
		}
	}
	onMount(load);
	async function install(runtime: 'node' | 'python', version: string) {
		busy = true;
		await runJob(() => api.appRuntimes.install(runtime, version), runtime === 'node' ? t('Install Node.js {v}', { v: version }) : t('Install Python {v} venv', { v: version }));
		busy = false;
		load();
	}
	const canInstall = $derived(session.isAdmin && !session.readOnly);
</script>

<div class="card p-4">
	<div class="mb-3 flex items-center gap-2">
		<div class="text-[14px] font-medium">{t('Runtimes for app sites')}</div>
		{#if rt}<span class="pill pill-zinc mono">{rt.arch}</span>{/if}
		<span class="flex-1"></span>
		<button class="btn btn-ghost btn-icon btn-sm" title={t('Refresh')} onclick={load}><RefreshCw size={14} /></button>
	</div>
	{#if err}
		<p class="text-[13px] text-red-600 dark:text-red-400">{err}</p>
	{:else if !rt}
		<Loading />
	{:else}
		<div class="grid gap-4 md:grid-cols-2">
			<div>
				<div class="mb-1.5 text-[13px] font-medium">Node.js</div>
				<div class="divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
					{#each rt.node_available as v (v)}
						{@const ok = rt.node.includes(v)}
						<div class="flex flex-wrap items-center gap-2 px-3 py-2 text-[13px]">
							<span class="mono w-24">Node.js {v}</span>
							{#if ok}<span class="pill pill-green"><Check size={12} /> {t('installed')}</span>{:else}<span class="pill pill-zinc">{t('not installed')}</span>{/if}
							<span class="flex-1"></span>
							{#if !ok && canInstall}<button class="btn btn-sm" disabled={busy} onclick={() => install('node', v)}><Download size={13} /> {t('Install')}</button>{/if}
						</div>
					{/each}
				</div>
				<p class="hint [overflow-wrap:anywhere]">{t('Official nodejs.org Linux build, checked against SHASUMS256.txt, in /opt/cockpit/runtimes/node/<version>.')}</p>
			</div>
			<div>
				<div class="mb-1.5 text-[13px] font-medium">Python</div>
				<div class="divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
					{#each rt.python as p (p.version)}
						<div class="flex flex-wrap items-center gap-2 px-3 py-2 text-[13px]">
							<span class="mono w-24">Python {p.version}</span>
							{#if p.venv}<span class="pill pill-green"><Check size={12} /> venv</span>{:else}<span class="pill pill-amber">{t('venv missing')}</span>{/if}
							<span class="flex-1"></span>
							{#if !p.venv && canInstall}<button class="btn btn-sm" disabled={busy} onclick={() => install('python', p.version)}><Download size={13} /> {t('Install venv')}</button>{/if}
						</div>
					{:else}
						<div class="px-3 py-2 text-[13px] muted">{t('No Python found on the server.')}</div>
					{/each}
				</div>
				<p class="hint">{t('The server\'s own python3.X; each app gets its own .venv.')}</p>
			</div>
		</div>
		<p class="hint mt-3">{t('Go and other binaries need no runtime: the app runs the built executable.')}</p>
	{/if}
</div>
