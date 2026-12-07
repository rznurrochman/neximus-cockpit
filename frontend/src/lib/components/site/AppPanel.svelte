<script lang="ts">
	// Website detail → App tab (kind "app"): live status, start/stop/restart (Operator), build + settings (Manager).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob, jobs, errorText } from '#lib/ui.svelte.ts';
	import { bytes, ago, date } from '#lib/format.ts';
	import type { AppInfo, AppRuntimes, Website } from '#lib/types.ts';
	import { appFromSettings, appBody, appErrors, portProblem, liveState, runtimeLabel, appSocketPath, type AppForm as AppFormT } from '#lib/apps.ts';
	import { deniedHint } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import AppForm from './AppForm.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { Play, Square, RotateCw, Hammer, Save, ScrollText, TriangleAlert, RefreshCw, Undo2 } from '@lucide/svelte';

	let { site, canOperate = false, canManage = false }: { site: Website; canOperate?: boolean; canManage?: boolean } = $props();

	let info = $state<AppInfo | null>(null);
	let loadError = $state('');
	let runtimes = $state<AppRuntimes | null>(null);
	let form = $state<AppFormT | null>(null);
	let saved = $state('');
	let busy = $state(false);
	let lastLog = $state('');
	let actError = $state('');

	async function load(resetForm = false) {
		try {
			info = await api.websites.app(site.id);
			loadError = '';
			if (resetForm || !form) {
				form = appFromSettings(info.app);
				saved = JSON.stringify(appBody(form));
			}
		} catch (e) {
			loadError = errorText(e);
		}
	}
	onMount(() => {
		load(true);
		api.appRuntimes.list().then((r) => (runtimes = r)).catch(() => {});
		const iv = setInterval(() => {
			if (document.visibilityState === 'visible' && !busy) load();
		}, 10_000);
		return () => clearInterval(iv);
	});

	const st = $derived(info?.status);
	const live = $derived(liveState(st));
	const socketMode = $derived(info?.app.listen === 'socket');
	// a Unix socket cannot be squatted: the port banner only applies to port mode
	const problem = $derived(socketMode ? null : portProblem(st?.port_owner, info?.app.port_conflict));
	const dirty = $derived(!!form && JSON.stringify(appBody(form)) !== saved);
	const errors = $derived(form ? appErrors(form) : []);

	async function act(action: 'start' | 'stop' | 'restart') {
		if (action === 'stop' && !(await dialogs.confirm({ title: t('Stop {name}?', { name: site.name }), body: t('Visitors get an error page until the app is started again.'), confirm: t('Stop'), danger: true }))) return;
		busy = true;
		lastLog = '';
		actError = '';
		try {
			const r = await api.websites.appAction(site.id, action);
			if (r.log && !r.active && action !== 'stop') {
				lastLog = r.log;
				toasts.push('error', t('The app did not stay up; see its last log lines below.'));
			} else toasts.ok({ start: t('Started'), stop: t('Stopped'), restart: t('Restarted') }[action]);
		} catch (e) {
			// 409: this app holds another app's port; or the listener after the start was not the app's own unit
			actError = errorText(e);
			toasts.error(e);
		} finally {
			busy = false;
			load();
		}
	}

	async function build() {
		if (!(await dialogs.confirm({ title: t('Build {name}?', { name: site.name }), body: t('Runs the build command as the site owner with the build limits, then restarts the app.'), confirm: t('Build') }))) return;
		busy = true;
		await runJob(() => api.websites.appBuild(site.id), t('Build {name}', { name: site.name }));
		busy = false;
		load();
	}

	async function save() {
		if (!form || errors.length) return;
		busy = true;
		try {
			const r = await api.websites.updateApp(site.id, appBody($state.snapshot(form) as AppFormT));
			if (r.job_id) await jobs.watch(r.job_id, t('Install runtime for {name}', { name: site.name }));
			toasts.ok(t('Saved; the app was restarted'));
			await load(true);
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
</script>

{#if !info && !loadError}
	<Loading />
{:else if !info}
	<div class="rounded-md border border-red-500/40 bg-red-500/10 p-3 text-[13px] text-red-700 dark:text-red-300">{loadError}</div>
	<button class="btn mt-2" onclick={() => load(true)}><RefreshCw size={14} /> {t('Retry')}</button>
{:else}
	{#if problem}
		<div class="mb-4 flex gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-[13px] text-red-700 dark:text-red-300">
			<TriangleAlert size={16} class="mt-0.5 shrink-0" />
			<div>
				<div class="font-medium">{t('Port conflict on 127.0.0.1:{port}', { port: info.app.port })}</div>
				<div>{problem} {t('nginx sends this site\'s visitors to whatever listens there. Stop the other process (an app must listen on $PORT only).')}</div>
			</div>
		</div>
	{/if}
	{#if !info.enabled}
		<div class="mb-4 rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-[13px] text-amber-800 dark:text-amber-200">{t('The website is disabled: enable it before starting the app.')}</div>
	{/if}

	<div class="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
		<div class="space-y-4">
			<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<div class="mb-3 flex flex-wrap items-center gap-2">
					<span class="pill pill-dot {live.pill}">{live.label}</span>
					<span class="pill pill-blue">{runtimeLabel(info.app.runtime)}{info.app.version ? ` ${info.app.version}` : ''}</span>
					<span class="flex-1"></span>
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Refresh')} onclick={() => load()}><RefreshCw size={14} /></button>
				</div>
				<dl class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
					{#if socketMode}
						<dt class="muted">{t('Socket')}</dt>
						<dd class="mono [overflow-wrap:anywhere]">{appSocketPath(site.name)} <span class="pill pill-violet ml-1">{t('Unix socket')}</span></dd>
					{:else}
						<dt class="muted">{t('Port')}</dt>
						<dd class="mono">127.0.0.1:{info.app.port} {#if st?.listening}<span class="pill pill-green ml-1">{t('listening')}</span>{:else}<span class="pill pill-zinc ml-1">{t('not listening')}</span>{/if}</dd>
					{/if}
					<dt class="muted">{t('PID')}</dt><dd class="mono">{st?.pid ?? '—'}</dd>
					<dt class="muted">{t('Memory')}</dt><dd>{st?.memory != null ? bytes(st.memory) : '—'} <span class="muted">/ {info.app.memory_max_mb} MB</span></dd>
					<dt class="muted">{t('Restarts')}</dt><dd>{st?.restarts ?? 0}</dd>
					<dt class="muted">{t('Since')}</dt><dd>{st?.since ?? '—'}</dd>
					{#if info.app.health_path}<dt class="muted">{t('Health')}</dt><dd class="mono">{info.app.health_path} → <span class={st?.health && st.health < 400 ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}>{st?.health ?? t('no answer')}</span></dd>{/if}
					{#if st?.exit_status}<dt class="muted">{t('Exit status')}</dt><dd class="mono">{st.exit_status}</dd>{/if}
					<dt class="muted">{t('Unit')}</dt><dd class="mono truncate" title={info.app.unit}>{info.app.unit ?? '—'}</dd>
					<dt class="muted">{t('Last build')}</dt>
					<dd>
						{#if info.app.last_build_at}<span class="pill {info.app.last_build_ok ? 'pill-green' : 'pill-red'}">{info.app.last_build_ok ? t('ok') : t('failed')}</span> <span class="muted" title={date(info.app.last_build_at)}>{ago(info.app.last_build_at)}</span>{:else}<span class="muted">{t('never')}</span>{/if}
					</dd>
				</dl>
				{#if st?.error}<p class="hint text-red-600 dark:text-red-400">{st.error}</p>{/if}
				<div class="mt-3 flex flex-wrap gap-2">
					<button class="btn btn-sm" disabled={busy || !canOperate || !!st?.active} title={deniedHint(site, 'operator')} onclick={() => act('start')}><Play size={14} /> {t('Start')}</button>
					<button class="btn btn-sm" disabled={busy || !canOperate} title={deniedHint(site, 'operator')} onclick={() => act('restart')}><RotateCw size={14} /> {t('Restart')}</button>
					<button class="btn btn-sm" disabled={busy || !canOperate || !st?.active} title={deniedHint(site, 'operator')} onclick={() => act('stop')}><Square size={14} /> {t('Stop')}</button>
					<button class="btn btn-sm" disabled={busy || !canManage || !info.app.build} title={!info.app.build ? t('No build command set') : deniedHint(site, 'manager')} onclick={build}><Hammer size={14} /> {t('Build')}</button>
					<a class="btn btn-sm" href="/logs?sources={encodeURIComponent(info.logs_source)}"><ScrollText size={14} /> {t('Logs')}</a>
				</div>
				{#if actError}<div class="mt-3 rounded-md border border-red-500/40 bg-red-500/10 p-2 text-[13px] text-red-700 dark:text-red-300">{actError}</div>{/if}
				{#if lastLog}<pre class="mono mt-3 max-h-56 overflow-auto rounded-md bg-zinc-950 p-2 text-[12px] whitespace-pre-wrap text-zinc-200">{lastLog}</pre>{/if}
			</div>
			<p class="text-xs muted">{t('nginx serves the domains (TLS, WAF, protection) and forwards every request, WebSockets included, to the app on its port or Unix socket. The app runs as the site owner in a sandbox: other sites\' files are invisible to it.')}</p>
		</div>

		<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
			<div class="mb-3 text-[13px] font-medium">{t('Settings')}</div>
			{#if form}
				<AppForm bind:value={form} {runtimes} disabled={!canManage || busy || session.readOnly} idp="appx" />
				{#if canManage}
					<div class="mt-4 flex flex-wrap items-center gap-2">
						<button class="btn btn-primary" disabled={busy || !dirty || errors.length > 0} onclick={save}><Save size={14} /> {t('Save and restart')}</button>
						<button class="btn" disabled={busy || !dirty} onclick={() => info && (form = appFromSettings(info.app))}><Undo2 size={14} /> {t('Discard')}</button>
					</div>
					<p class="hint">{t('Saving rewrites the unit and restarts the app; if that fails the previous settings are restored.')}</p>
				{/if}
			{/if}
		</div>
	</div>
{/if}
