<script lang="ts">
	// Database tuning (admin): profiles from the server's RAM/CPU, a form of the important settings (running vs
	// configured vs recommended), the raw Cockpit drop-in, and how a change is applied (live / restart now / 01:00).
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
	import { tick } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import type { DbEngine, DbProfile, DbRestartWhen, DbSetting, DbTuning } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { DatabaseZap } from '@lucide/svelte';
	import Modal from '#lib/components/Modal.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import EngineSwitch from '#lib/components/db/EngineSwitch.svelte';
	import RestartDialog from '#lib/components/db/RestartDialog.svelte';
	import SettingInput from '#lib/components/db/SettingInput.svelte';
	import { pretty, invalid } from '#lib/components/db/units.ts';
	import { RefreshCw, Save, Undo2, RotateCcw, Zap, RotateCw, Clock, X, Cpu, MemoryStick, Sparkles, Star, SlidersHorizontal, FileText, Server } from '@lucide/svelte';

	let engine = $state<DbEngine>('mariadb');
	let tun = $state<DbTuning | null>(null);
	let sub = $state<'form' | 'raw'>('form');
	/** key → new value, or null = remove from the drop-in (back to default); absent = unchanged */
	let edits = $state<Record<string, string | null>>({});
	let busy = $state(false);
	let loadError = $state('');
	let error = $state('');
	let rawContent = $state<string | null>(null);
	let rawOriginal = $state('');
	let rawPath = $state('');

	let restartOpen = $state(false);
	let restartLive = $state<string[]>([]);
	let restartNeed = $state<string[]>([]);
	let restartUnknown = $state(false);
	let restartAction: ((w: DbRestartWhen) => void) | null = null;

	let profileOpen = $state(false);
	let profile = $state<DbProfile | null>(null);

	const name = $derived(engine === 'mariadb' ? 'MariaDB' : 'PostgreSQL');

	async function load(e: DbEngine) {
		tun = null;
		edits = {};
		error = '';
		loadError = '';
		try {
			const r = await api.databases.tuning(e);
			const str = (v: unknown) => (v === null || v === undefined ? null : String(v));
			r.settings = (r.settings ?? []).map((x) => ({ ...x, value: str(x.value), configured: str(x.configured), default: str(x.default), recommended: str(x.recommended) }));
			r.restart_pending ??= [];
			r.profiles ??= [];
			tun = r;
		} catch (err) {
			loadError = errorText(err);
		}
		const key = page.url.searchParams.get('key');
		if (key) {
			await tick();
			const el = document.getElementById(`set-${key}`);
			el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
			el?.classList.add('search-hit');
		}
	}
	async function loadRaw(e: DbEngine) {
		rawContent = null;
		try {
			const r = await api.databases.tuningRaw(e);
			rawContent = r.content ?? '';
			rawOriginal = rawContent;
			rawPath = r.path ?? tun?.dropin_path ?? '';
		} catch (err) {
			toasts.error(err);
			rawContent = '';
		}
	}
	$effect(() => {
		load(engine);
	});
	$effect(() => {
		if (sub === 'raw') loadRaw(engine);
	});

	const ORDER = ['memory', 'innodb', 'connections', 'query', 'logging', 'network', 'wal', 'autovacuum', 'replication'];
	const groupLabel = (g: string): string =>
		({
			memory: t('Memory'),
			innodb: 'InnoDB',
			connections: t('Connections'),
			query: t('Queries'),
			logging: t('Logging'),
			network: t('Network'),
			wal: 'WAL',
			autovacuum: 'Autovacuum',
			replication: t('Replication')
		})[g] ?? g;
	const groups = $derived.by(() => {
		const m = new Map<string, DbSetting[]>();
		for (const s of tun?.settings ?? []) m.set(s.group, [...(m.get(s.group) ?? []), s]);
		const rank = (g: string) => (ORDER.includes(g) ? ORDER.indexOf(g) : 99);
		return [...m.entries()].sort((a, b) => rank(a[0]) - rank(b[0]));
	});
	const byKey = $derived(new Map((tun?.settings ?? []).map((s) => [s.key, s])));

	/** value shown: the edit, else the drop-in value, else the running value */
	function shown(s: DbSetting): string {
		if (s.key in edits) return edits[s.key] ?? s.default ?? s.value ?? '';
		return s.configured ?? s.value ?? '';
	}
	const inDropin = (s: DbSetting) => (s.key in edits ? edits[s.key] !== null : s.configured !== null);
	const dirty = $derived(Object.keys(edits).length > 0);
	/** validation problems of the edited values (null = remove from the drop-in, always fine) */
	const problems = $derived.by(() => {
		const out: Record<string, string> = {};
		for (const [k, v] of Object.entries(edits)) {
			const s = byKey.get(k);
			if (!s || v === null) continue;
			const p = invalid(s, v, t);
			if (p) out[k] = p;
		}
		return out;
	});
	const hasProblems = $derived(Object.keys(problems).length > 0);
	function set(s: DbSetting, v: string) {
		const base = s.configured ?? s.value ?? '';
		if (v === base && s.configured !== null) {
			const { [s.key]: _, ...rest } = edits;
			edits = rest;
		} else edits = { ...edits, [s.key]: v };
	}
	function reset(s: DbSetting) {
		if (s.configured === null) {
			const { [s.key]: _, ...rest } = edits;
			edits = rest;
		} else edits = { ...edits, [s.key]: null };
	}

	function askRestart(live: string[], need: string[], unknown: boolean, action: (w: DbRestartWhen) => void) {
		restartLive = live;
		restartNeed = need;
		restartUnknown = unknown;
		restartAction = action;
		restartOpen = true;
	}
	function report(r: { applied_live?: string[]; needs_restart?: string[]; restarted?: boolean; scheduled_at?: number | null }, when: DbRestartWhen) {
		if (r.restarted) toasts.ok(t('{engine} restarted with the new settings', { engine: name }));
		else if (r.scheduled_at) toasts.ok(t('Saved. Restart scheduled at {at}', { at: new Date(r.scheduled_at * 1000).toLocaleString(i18n.locale) }));
		else if ((r.needs_restart?.length ?? 0) > 0 && when === 'none') toasts.info(t('Saved. {n} settings wait for a restart.', { n: r.needs_restart?.length ?? 0 }));
		else toasts.ok(t('Settings applied'));
	}

	function save() {
		const keys = Object.keys(edits);
		const live = keys.filter((k) => byKey.get(k)?.dynamic);
		const need = keys.filter((k) => !byKey.get(k)?.dynamic);
		askRestart(live, need, false, async (when) => {
			busy = true;
			error = '';
			try {
				const r = await api.databases.saveTuning(engine, $state.snapshot(edits), when);
				report(r, when);
				await load(engine);
			} catch (e) {
				error = errorText(e);
			} finally {
				busy = false;
			}
		});
	}
	function saveRaw() {
		if (rawContent === null) return;
		askRestart([], [], true, async (when) => {
			busy = true;
			error = '';
			try {
				const r = await api.databases.saveTuningRaw(engine, rawContent ?? '', when);
				report({ restarted: r.restarted, scheduled_at: r.scheduled_at, needs_restart: r.restart_pending ?? [] }, when);
				if (typeof r.content === 'string') rawContent = r.content;
				rawOriginal = rawContent ?? '';
				load(engine);
			} catch (e) {
				error = errorText(e);
			} finally {
				busy = false;
			}
		});
	}

	async function restartNow(when: 'now' | 'schedule') {
		if (when === 'now' && !(await dialogs.confirm({ title: t('Restart {engine} now?', { engine: name }), body: t('Websites and apps lose the database for about 5–10 seconds.'), confirm: t('Restart now') }))) return;
		busy = true;
		try {
			const r = await api.databases.restart(engine, when);
			report({ restarted: when === 'now' ? (r.restarted ?? true) : false, scheduled_at: r.scheduled_at ?? null }, when);
			load(engine);
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	async function cancelRestart() {
		try {
			await api.databases.cancelRestart(engine);
			toasts.ok(t('Scheduled restart cancelled'));
			load(engine);
		} catch (e) {
			toasts.error(e);
		}
	}

	// profiles: preview what changes, then fill the form (saving stays a separate step)
	const profileDiff = $derived.by(() => {
		if (!profile) return [];
		return Object.entries(profile.values)
			.map(([k, v]) => ({ k, s: byKey.get(k), from: byKey.get(k) ? shown(byKey.get(k) as DbSetting) : null, to: v }))
			.filter((x) => x.s && pretty(x.from, x.s.type) !== pretty(x.to, x.s.type));
	});
	function previewProfile(p: DbProfile) {
		profile = p;
		profileOpen = true;
	}
	function applyProfile() {
		const next = { ...edits };
		for (const d of profileDiff) next[d.k] = d.to;
		edits = next;
		profileOpen = false;
		sub = 'form';
		toasts.info(t('Profile filled in. Review and press Save.'));
	}
</script>

<svelte:head><title>{t('Database tuning · Cockpit')}</title></svelte:head>

<PageHeader title={t('Tuning')} subtitle={t('Server settings of MariaDB / PostgreSQL')}>
	{#snippet actions()}
		<EngineSwitch bind:engine />
		<button class="btn btn-ghost btn-icon" onclick={() => load(engine)} title={t('Refresh')}><RefreshCw size={15} /></button>
	{/snippet}
</PageHeader>

{#if !tun && loadError}
	<div class="card"><Empty icon={DatabaseZap} title={t('Database server not reachable')} text={loadError} /></div>
{:else if !tun}
	<div class="card"><Loading /></div>
{:else}
	{#if tun.scheduled_restart}
		<div class="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-blue-500/30 bg-blue-500/10 p-3 text-[13px]">
			<div class="flex items-center gap-2"><Clock size={16} class="text-blue-500" /> {t('{engine} restarts at {at}.', { engine: name, at: new Date(tun.scheduled_restart * 1000).toLocaleString(i18n.locale) })}</div>
			<button class="btn btn-sm" disabled={session.readOnly} onclick={cancelRestart}><X size={13} /> {t('Cancel restart')}</button>
		</div>
	{:else if tun.restart_pending.length}
		<div class="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[13px]">
			<div class="min-w-0">
				<div class="flex items-center gap-2"><RotateCw size={16} class="text-amber-500" /> {t('These settings are saved but wait for a restart:')}</div>
				<div class="mt-1 flex flex-wrap gap-1">{#each tun.restart_pending as k (k)}<span class="pill pill-amber mono">{k}</span>{/each}</div>
			</div>
			<div class="flex gap-2">
				<button class="btn btn-sm" disabled={busy || session.readOnly} onclick={() => restartNow('schedule')}><Clock size={13} /> {t('Schedule 01:00 WIB')}</button>
				<button class="btn btn-sm btn-primary" disabled={busy || session.readOnly} onclick={() => restartNow('now')}><RotateCw size={13} /> {t('Restart now')}</button>
			</div>
		</div>
	{/if}

	<div class="mb-4 grid gap-3 lg:grid-cols-[minmax(0,16rem)_minmax(0,1fr)]">
		<div class="card space-y-2 p-4 text-[13px]">
			<div class="flex items-center gap-2 font-medium"><Server size={14} /> {name} {tun.version ?? ''}</div>
			<span class="pill pill-dot {tun.running ? 'pill-green' : 'pill-red'}">{tun.running ? t('running') : t('stopped')}</span>
			<div class="flex items-center gap-2 muted"><MemoryStick size={14} /> {t('{n} GB RAM', { n: (tun.server.ram_mb / 1024).toFixed(1) })}</div>
			<div class="flex items-center gap-2 muted"><Cpu size={14} /> {t('{n} CPU cores', { n: tun.server.cpus })}</div>
			<div class="mono truncate text-[11px] muted" title={tun.dropin_path}>{tun.dropin_path}</div>
		</div>
		<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
			{#each tun.profiles as p (p.id)}
				<div class="card flex flex-col justify-between gap-2 p-4 {tun.recommended === p.id ? 'ring-1 ring-emerald-500/50' : ''}">
					<div>
						<div class="flex items-center justify-between gap-2">
							<span class="font-medium">{p.label}</span>
							{#if tun.recommended === p.id}<span class="pill pill-green"><Star size={10} /> {t('Recommended')}</span>{/if}
						</div>
						<p class="mt-1 text-xs muted">{p.description}</p>
					</div>
					<button class="btn btn-sm" disabled={session.readOnly} onclick={() => previewProfile(p)}><Sparkles size={13} /> {t('Apply profile')}</button>
				</div>
			{/each}
		</div>
	</div>

	<div class="card">
		<div class="tabs px-2">
			<button class="tab {sub === 'form' ? 'tab-active' : ''}" onclick={() => (sub = 'form')}><SlidersHorizontal size={14} class="inline" /> {t('Settings')}</button>
			<button class="tab {sub === 'raw' ? 'tab-active' : ''}" onclick={() => (sub = 'raw')}><FileText size={14} class="inline" /> {t('Advanced')}</button>
		</div>

		{#if sub === 'form'}
			<div class="space-y-5 p-4">
				<p class="flex flex-wrap items-center gap-3 text-xs muted">
					<span class="flex items-center gap-1"><Zap size={12} class="text-emerald-500" /> {t('applied live')}</span>
					<span class="flex items-center gap-1"><RotateCw size={12} class="text-amber-500" /> {t('needs restart')}</span>
					<span>{t('Changes go to the Cockpit drop-in only; other configuration files are never edited.')}</span>
				</p>
				{#each groups as [g, list] (g)}
					<section>
						<h3 class="mb-2 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{groupLabel(g)}</h3>
						<div class="divide-y divide-zinc-200 rounded-lg border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
							{#each list as s (s.key)}
								<div id="set-{s.key}" class="grid gap-2 px-3 py-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,18rem)] sm:items-center {error && error.includes(s.key) ? 'bg-red-500/5' : ''}">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="mono text-[13px] font-medium">{s.key}</span>
											{#if s.dynamic}<span title={t('applied live')}><Zap size={12} class="text-emerald-500" /></span>{:else}<span title={t('needs restart')}><RotateCw size={12} class="text-amber-500" /></span>{/if}
											{#if inDropin(s)}<span class="pill pill-amber">{t('Cockpit')}</span>{/if}
											{#if s.key in edits}<span class="pill pill-blue">{t('changed')}</span>{/if}
											{#if tun.restart_pending.includes(s.key)}<span class="pill pill-amber">{t('pending restart')}</span>{/if}
										</div>
										<p class="text-xs muted">{s.description}</p>
										<p class="flex flex-wrap gap-x-3 text-[11px] muted">
											<span>{t('Running:')} <span class="mono">{pretty(s.value, s.type)}</span></span>
											{#if s.default !== null}<span>{t('Default:')} <span class="mono">{pretty(s.default, s.type)}</span></span>{/if}
											{#if s.recommended !== null && pretty(s.recommended, s.type) !== pretty(shown(s), s.type)}
												<button class="link" disabled={session.readOnly} onclick={() => s.recommended !== null && set(s, s.recommended)}>{t('Recommended:')} <span class="mono">{pretty(s.recommended, s.type)}</span></button>
											{/if}
										</p>
									</div>
									<div class="flex items-center gap-2">
										<div class="min-w-0 flex-1">
											<SettingInput {s} value={shown(s)} {engine} disabled={session.readOnly} onchange={(v) => set(s, v)} />
											{#if problems[s.key]}<p class="mt-1 text-[11px] text-red-600 dark:text-red-400">{problems[s.key]}</p>{/if}
										</div>
										<button class="btn btn-ghost btn-icon btn-sm" title={t('Reset to default')} disabled={session.readOnly || !inDropin(s)} onclick={() => reset(s)}><RotateCcw size={13} /></button>
									</div>
								</div>
							{/each}
						</div>
					</section>
				{/each}
				{#if error}<pre class="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs whitespace-pre-wrap text-red-600 dark:text-red-400">{error}</pre>{/if}
			</div>
			<div class="sticky bottom-0 flex items-center justify-end gap-2 border-t border-zinc-200 bg-white/90 px-4 py-3 backdrop-blur dark:border-zinc-800 dark:bg-zinc-950/90">
				{#if hasProblems}<span class="mr-auto text-xs text-red-600 dark:text-red-400">{t('Fix {n} invalid values first', { n: Object.keys(problems).length })}</span>
				{:else if dirty}<span class="mr-auto text-xs muted">{t('{n} unsaved changes', { n: Object.keys(edits).length })}</span>{/if}
				<button class="btn" disabled={!dirty || busy} onclick={() => (edits = {})}><Undo2 size={14} /> {t('Discard')}</button>
				<button class="btn btn-primary" disabled={!dirty || busy || hasProblems || session.readOnly} onclick={save}><Save size={14} /> {t('Save')}</button>
			</div>
		{:else}
			<div class="space-y-3 p-4">
				<p class="text-xs muted">{t('The Cockpit drop-in as text, for settings not in the form. It is validated before it is used; if the server fails to start the previous file is restored.')} <span class="mono">{rawPath}</span></p>
				{#if rawContent === null}
					<Loading />
				{:else}
					<CodeEditor bind:value={rawContent} height="460px" readonly={session.readOnly} />
					{#if error}<pre class="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs whitespace-pre-wrap text-red-600 dark:text-red-400">{error}</pre>{/if}
					<div class="flex justify-end gap-2">
						<button class="btn" disabled={busy} onclick={() => loadRaw(engine)}><RefreshCw size={14} /> {t('Reload')}</button>
						<button class="btn btn-primary" disabled={busy || session.readOnly || rawContent === rawOriginal} onclick={saveRaw}><Save size={14} /> {t('Save')}</button>
					</div>
				{/if}
			</div>
		{/if}
	</div>
{/if}

<RestartDialog bind:open={restartOpen} live={restartLive} restart={restartNeed} unknown={restartUnknown} onchoose={(w) => restartAction?.(w)} />

<Modal bind:open={profileOpen} title={profile ? t('Profile: {name}', { name: profile.label }) : ''} size="lg">
	{#if profile}
		<p class="mb-3 text-[13px] muted">{profile.description}</p>
		{#if profileDiff.length}
			<div class="overflow-x-auto">
				<table class="tbl text-[13px]">
					<thead><tr><th>{t('Setting')}</th><th>{t('Now')}</th><th>{t('Profile')}</th><th></th></tr></thead>
					<tbody>
						{#each profileDiff as d (d.k)}
							<tr>
								<td class="mono">{d.k}</td>
								<td class="mono muted">{pretty(d.from, d.s?.type ?? 'string')}</td>
								<td class="mono font-medium">{pretty(d.to, d.s?.type ?? 'string')}</td>
								<td>{#if d.s?.dynamic}<Zap size={12} class="text-emerald-500" />{:else}<RotateCw size={12} class="text-amber-500" />{/if}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{:else}
			<p class="text-[13px]">{t('The current settings already match this profile.')}</p>
		{/if}
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (profileOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" disabled={!profileDiff.length} onclick={applyProfile}><Sparkles size={14} /> {t('Fill in the form')}</button>
	{/snippet}
</Modal>
