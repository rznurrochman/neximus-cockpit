<script lang="ts">
	// nginx always serves 80/443; Apache and OpenLiteSpeed run on loopback behind it for the sites that choose them.
	// One tile per engine: installed/running, version, listen address, number of sites and live worker numbers.
	// OpenLiteSpeed is hidden where the platform has no packages for it (Arch), unless it is installed anyway; the
	// systemd unit is shown where it is not the Debian name (httpd on RHEL / Arch).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, platformInfo } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { WebEngine } from '#lib/types.ts';
	import { ENGINE_LABEL } from '#lib/engines.ts';
	import { RotateCw, RefreshCw, Server } from '@lucide/svelte';

	let list = $state<WebEngine[] | null>(null);
	let unsupported = $state(false);
	let busy = $state<string | null>(null);
	let olsOffered = $state(true);
	let units = $state<Record<string, string>>({});
	const LOGICAL: Record<string, string> = { apache: 'apache2', ols: 'lshttpd' };
	const shown = $derived((list ?? []).filter((e) => e.engine !== 'ols' || olsOffered || e.installed));
	const unitOf = (e: WebEngine) => {
		const l = LOGICAL[e.engine];
		const u = l ? units[l] : undefined;
		return u && u !== l ? u : null;
	};

	async function loadPlatform() {
		try {
			const p = await platformInfo();
			olsOffered = p.features.openlitespeed ?? true;
			units = p.units ?? {};
		} catch {
			// unknown platform: show everything, as before
		}
	}

	async function load() {
		try {
			list = await api.webEngines.list();
			unsupported = false;
		} catch (e) {
			const st = (e as { status?: number }).status;
			if (st === 404) unsupported = true;
			else toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		loadPlatform();
		load();
	});

	async function restart(e: WebEngine) {
		const name = ENGINE_LABEL[e.engine] ?? e.engine;
		if (!(await dialogs.confirm({ title: t('Restart {name}?', { name }), body: t('{n} sites use it; they are unavailable for a few seconds.', { n: e.sites ?? 0 }), confirm: t('Restart') }))) return;
		busy = e.engine;
		try {
			await api.webEngines.restart(e.engine);
			toasts.ok(t('{name} restarted', { name }));
			await load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = null;
		}
	}
	const num = (v: number | null | undefined, digits = 0) => (v === null || v === undefined ? '—' : Number(v).toFixed(digits));
</script>

{#if !unsupported}
	<div class="card">
		<div class="card-head">
			<span class="card-title">{t('Web engines')}</span>
			<span class="hidden text-xs muted sm:inline"
				>{olsOffered ? t('nginx serves ports 80/443; Apache and OpenLiteSpeed listen on 127.0.0.1 behind it.') : t('nginx serves ports 80/443; Apache listens on 127.0.0.1 behind it.')}</span
			>
			<button class="btn btn-ghost btn-icon btn-sm ml-auto" title={t('Refresh')} onclick={load}><RefreshCw size={14} /></button>
		</div>
		<div class="grid gap-3 p-3 {list !== null && shown.length === 2 ? 'sm:grid-cols-2' : 'sm:grid-cols-3'}">
			{#if list === null}
				{#each [0, 1, 2] as i (i)}<div class="h-28 animate-pulse rounded-md bg-zinc-100 dark:bg-zinc-800/60"></div>{/each}
			{:else}
				{#each shown as e (e.engine)}
					<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
						<div class="flex items-center gap-2">
							<Server size={15} class="text-zinc-400" />
							<span class="font-medium">{ENGINE_LABEL[e.engine] ?? e.engine}</span>
							{#if !e.installed}
								<span class="pill pill-zinc ml-auto">{t('Not installed')}</span>
							{:else}
								<span class="pill pill-dot ml-auto {e.running ? 'pill-green' : 'pill-red'}">{e.running ? t('running') : t('stopped')}</span>
							{/if}
						</div>
						{#if e.installed}
							<dl class="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[12px]">
								<dt class="muted">{t('Version')}</dt><dd class="mono truncate" title={e.version ?? ''}>{e.version ?? '—'}</dd>
								<dt class="muted">{t('Listen')}</dt><dd class="mono truncate">{e.listen ?? '—'}</dd>
								{#if unitOf(e)}
									<dt class="muted">{t('Service')}</dt><dd class="mono truncate">{unitOf(e)}</dd>
								{/if}
								<dt class="muted">{t('Sites')}</dt><dd>{e.sites ?? 0}</dd>
								{#if e.status}
									<dt class="muted">{t('Workers busy / idle')}</dt><dd class="mono">{num(e.status.workers_busy)} / {num(e.status.workers_idle)}</dd>
									<dt class="muted">{t('Requests/s')}</dt><dd class="mono">{num(e.status.requests_per_sec, 1)}</dd>
									<dt class="muted">{t('Connections')}</dt><dd class="mono">{num(e.status.connections)}</dd>
								{/if}
							</dl>
							{#if session.isAdmin}
								<button class="btn btn-sm mt-2" disabled={session.readOnly || busy === e.engine} onclick={() => restart(e)}><RotateCw size={13} /> {t('Restart')}</button>
							{/if}
						{:else}
							<p class="mt-2 text-[12px] muted">{t('Install it from Install software below to use it for websites.')}</p>
						{/if}
					</div>
				{/each}
			{/if}
		</div>
	</div>
{/if}
