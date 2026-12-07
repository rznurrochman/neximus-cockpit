<script lang="ts">
	// Log pattern alerts (admin): presets + custom rules, sent to Telegram as event `log_alert`.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import DataTable, { type Col, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { LogAlert, LogAlertIn, LogSource, LogEntry } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import { regexError, fmtTs, sourceColor, shortSource } from '#lib/logs.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import SourcePicker from './SourcePicker.svelte';
	import { Siren, Plus, Pencil, Trash2, FlaskConical, BellRing, LoaderCircle, Power, PowerOff } from '@lucide/svelte';

	let { sources }: { sources: LogSource[] | null } = $props();

	let rows = $state<LogAlert[] | null>(null);
	async function load() {
		try {
			rows = await api.logs.alerts();
		} catch (e) {
			toasts.error(e);
			rows ??= [];
		}
	}
	onMount(load);
	const labels = $derived(new Map((sources ?? []).map((s) => [s.id, s.label])));

	// ---- editor
	let open = $state(false);
	let editing = $state<LogAlert | null>(null);
	let form = $state<LogAlertIn>(blank());
	let windowUnit = $state<60 | 1>(60);
	let busy = $state(false);
	function blank(): LogAlertIn {
		return { name: '', sources: [], pattern: '', level: null, threshold: { count: 1, window_s: 300 }, cooldown_s: 3600, enabled: true };
	}
	function edit(a: LogAlert | null) {
		editing = a;
		form = a ? { name: a.name, sources: [...a.sources], pattern: a.pattern, level: a.level, threshold: { ...a.threshold }, cooldown_s: a.cooldown_s, enabled: a.enabled } : blank();
		windowUnit = form.threshold.window_s % 60 === 0 ? 60 : 1;
		preview = null;
		open = true;
	}
	const reErr = $derived(regexError(form.pattern));
	const valid = $derived(!!form.name.trim() && form.sources.length > 0 && !!form.pattern.trim() && !reErr && form.threshold.count >= 1 && form.threshold.window_s >= 1);

	async function save() {
		if (!valid) return;
		busy = true;
		try {
			const body = $state.snapshot(form) as LogAlertIn;
			body.name = body.name.trim();
			if (editing) await api.logs.updateAlert(editing.id, body);
			else await api.logs.createAlert(body);
			toasts.ok(t('Alert saved'));
			open = false;
			load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	// live preview: the last 24 h of the chosen sources matched against the pattern
	let preview = $state<{ lines: LogEntry[]; error: string | null } | null>(null);
	let previewing = $state(false);
	let pTimer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => {
		const key = JSON.stringify([form.sources, form.pattern, form.level]);
		void key;
		clearTimeout(pTimer);
		if (!open || !form.sources.length || !form.pattern.trim() || reErr) {
			preview = null;
			return;
		}
		pTimer = setTimeout(async () => {
			previewing = true;
			try {
				const r = await api.logs.query({
					sources: form.sources.join(','),
					since: Date.now() - 86_400_000,
					q: form.pattern.replace(/^\(\?i\)/, ''),
					regex: 1,
					case: form.pattern.startsWith('(?i)') ? undefined : 1,
					level: form.level ?? undefined,
					limit: 20
				});
				preview = { lines: r.entries, error: null };
			} catch (e) {
				preview = { lines: [], error: e instanceof Error ? e.message : String(e) };
			} finally {
				previewing = false;
			}
		}, 600);
		return () => clearTimeout(pTimer);
	});

	async function toggle(a: LogAlert, on: boolean) {
		try {
			await api.logs.updateAlert(a.id, { enabled: on });
			a.enabled = on;
		} catch (e) {
			toasts.error(e);
			load();
		}
	}
	async function test(a: LogAlert) {
		try {
			const r = await api.logs.testAlert(a.id);
			toasts.push(
				r.would_fire_now ? 'error' : 'ok',
				t('{count} matching lines in the window ({scanned} scanned){fire}', {
					count: r.count,
					scanned: r.scanned,
					fire: r.would_fire_now ? ' · ' + t('it would fire now') : ''
				})
			);
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(a: LogAlert) {
		if (!(await dialogs.confirm({ title: t('Delete alert {name}?', { name: a.name }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.logs.removeAlert(a.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const human = (s: number) => (s % 3600 === 0 ? `${s / 3600} ${t('h')}` : s % 60 === 0 ? `${s / 60} ${t('min')}` : `${s} ${t('s')}`);
	const columns: Col<LogAlert>[] = [
		{ key: 'on', label: '' },
		{ key: 'name', label: t('Name'), sort: (a) => a.name },
		{ key: 'sources', label: t('Sources') },
		{ key: 'pattern', label: t('Pattern'), sort: (a) => a.pattern },
		{ key: 'threshold', label: t('Threshold'), sort: (a) => a.threshold.count },
		{ key: 'cooldown', label: t('Cooldown'), sort: (a) => a.cooldown_s },
		{ key: 'fired', label: t('Last fired'), sort: (a) => a.last_fired_at ?? 0 },
		{ key: 'actions', label: '' }
	];
	const bulk: BulkAction<LogAlert>[] = [
		{ label: t('Enable'), icon: Power, run: async (r) => { await runBulk(r, { label: t('Enable'), name: (a) => a.name, run: (a) => api.logs.updateAlert(a.id, { enabled: true }) }); load(); } },
		{ label: t('Disable'), icon: PowerOff, run: async (r) => { await runBulk(r, { label: t('Disable'), name: (a) => a.name, run: (a) => api.logs.updateAlert(a.id, { enabled: false }) }); load(); } },
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (r) => {
				await runBulk(r, { label: t('Delete'), name: (a) => a.name, confirm: true, danger: true, skip: (a) => (a.preset ? t('built-in') : null), run: (a) => api.logs.removeAlert(a.id) });
				load();
			}
		}
	];
</script>

<div class="mb-3 flex flex-wrap items-start justify-between gap-3 rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-[13px]">
	<div class="flex items-start gap-2">
		<BellRing size={15} class="mt-0.5 shrink-0 text-sky-500" />
		<div>
			<div class="font-medium">{t('Alerts are sent through Telegram')}</div>
			<div class="text-xs muted">{t('Configure the bot and enable the event "log_alert" in Notifications; without it alerts are only recorded here.')}</div>
		</div>
	</div>
	<a class="btn btn-sm" href="/admin/notifications">{t('Notifications')}</a>
</div>

<div class="card">
	<DataTable
		key="logs-alerts"
		{rows}
		rowId={(a) => a.id}
		{columns}
		{bulk}
		search={(a) => [a.name, a.pattern, ...a.sources]}
		placeholder={t('Search alerts')}
		emptyTitle={t('No alerts yet')}
		emptyIcon={Siren}
	>
		{#snippet toolbar()}<button class="btn btn-primary btn-sm" disabled={session.readOnly} onclick={() => edit(null)}><Plus size={13} /> {t('New alert')}</button>{/snippet}
		{#snippet row(a)}
			<td data-label={t('Enabled')} class="w-12"><Toggle checked={a.enabled} disabled={session.readOnly} onchange={(v) => toggle(a, v)} /></td>
			<td data-label={t('Name')}>
				<div class="font-medium">{a.name}</div>
				{#if a.preset}<span class="pill pill-violet">{t('built-in')}</span>{/if}
			</td>
			<td data-label={t('Sources')}>
				<div class="flex max-w-[240px] flex-wrap gap-1">
					{#each a.sources.slice(0, 3) as s (s)}<span class="pill pill-zinc mono" style="color: {sourceColor(s)}">{shortSource(s, labels)}</span>{/each}
					{#if a.sources.length > 3}<span class="pill pill-zinc">+{a.sources.length - 3}</span>{/if}
				</div>
			</td>
			<td data-label={t('Pattern')} class="mono max-w-[260px] truncate text-[12px]" title={a.pattern}>{a.pattern}</td>
			<td data-label={t('Threshold')} class="whitespace-nowrap tabular-nums">{a.threshold.count}× / {human(a.threshold.window_s)}{#if a.level}<span class="ml-1 pill pill-zinc">{a.level}</span>{/if}</td>
			<td data-label={t('Cooldown')} class="tabular-nums muted">{human(a.cooldown_s)}</td>
			<td data-label={t('Last fired')} class="muted">{a.last_fired_at ? ago(a.last_fired_at) : t('never')}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Send a test')} onclick={() => test(a)}><FlaskConical size={13} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Edit')} disabled={session.readOnly} onclick={() => edit(a)}><Pencil size={13} /></button>
				{#if !a.preset}<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} disabled={session.readOnly} onclick={() => remove(a)}><Trash2 size={13} /></button>{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={editing ? t('Edit alert') : t('New alert')} size="xl">
	<div class="grid gap-4 md:grid-cols-[minmax(0,1fr)_260px]">
		<div class="space-y-3">
			<label class="block"><span class="label">{t('Name')}</span><input class="input" bind:value={form.name} maxlength="80" placeholder={t('e.g. Out of memory')} /></label>
			<label class="block">
				<span class="label">{t('Pattern (regular expression)')}</span>
				<input class="input mono text-[12px] {reErr ? 'border-rose-500' : ''}" bind:value={form.pattern} maxlength="200" placeholder="Out of memory|oom-kill" aria-invalid={!!reErr} />
				{#if reErr}<span class="mt-1 block text-xs text-rose-500">{reErr}</span>{/if}
			</label>
			<label class="flex items-center gap-2 text-[13px]">
				<input type="checkbox" class="checkbox" checked={form.pattern.startsWith('(?i)')} onchange={(e) => (form.pattern = (e.target as HTMLInputElement).checked ? '(?i)' + form.pattern : form.pattern.replace(/^\(\?i\)/, ''))} />
				{t('Ignore upper/lower case')} <span class="text-xs muted">{t('(adds (?i) in front; patterns are case-sensitive otherwise)')}</span>
			</label>
			<div class="grid gap-3 sm:grid-cols-3">
				<label class="block"><span class="label">{t('Level')}</span>
					<select class="select" bind:value={form.level}>
						<option value={null}>{t('any')}</option>
						<option value="error">error</option><option value="warn">warn</option><option value="info">info</option>
					</select>
				</label>
				<label class="block"><span class="label">{t('Matches')}</span><input class="input" type="number" min="1" max="10000" bind:value={form.threshold.count} /></label>
				<label class="block"><span class="label">{t('Within')}</span>
					<div class="flex gap-1">
						<input class="input min-w-0" type="number" min="1" value={form.threshold.window_s / windowUnit} oninput={(e) => (form.threshold.window_s = Math.max(1, Math.round(Number((e.target as HTMLInputElement).value) || 1) * windowUnit))} />
						<select class="select w-auto" value={windowUnit} onchange={(e) => { const u = Number((e.target as HTMLSelectElement).value) as 60 | 1; form.threshold.window_s = Math.round((form.threshold.window_s / windowUnit) * u); windowUnit = u; }}>
							<option value={60}>{t('min')}</option><option value={1}>{t('s')}</option>
						</select>
					</div>
				</label>
			</div>
			<label class="block"><span class="label">{t('Cooldown after an alert (minutes)')}</span>
				<input class="input" type="number" min="60" max="10080" value={Math.round(form.cooldown_s / 60)} oninput={(e) => (form.cooldown_s = Math.max(60, Math.round(Number((e.target as HTMLInputElement).value) || 60)) * 60)} />
				<span class="mt-1 block text-xs muted">{t('At least 60 minutes: Telegram drops the same alert title within an hour anyway.')}</span>
			</label>
			<Toggle bind:checked={form.enabled} label={t('Enabled')} />

			<div>
				<div class="mb-1 flex items-center gap-2 text-xs font-semibold tracking-wide uppercase muted">
					{t('Test against the last 24 hours')}
					{#if previewing}<LoaderCircle size={12} class="animate-spin" />{/if}
				</div>
				{#if !preview}
					<p class="text-xs muted">{t('Choose sources and a pattern to see matching lines.')}</p>
				{:else if preview.error}
					<p class="text-xs text-rose-500">{preview.error}</p>
				{:else if !preview.lines.length}
					<p class="text-xs muted">{t('No line matched in the last 24 hours.')}</p>
				{:else}
					<p class="mb-1 text-xs muted">{t('{n} recent matching lines (up to 20):', { n: preview.lines.length })}</p>
					<div class="mono max-h-48 overflow-auto rounded-md bg-zinc-50 p-2 text-[11.5px] dark:bg-zinc-950">
						{#each preview.lines as l, i (i)}<div class="truncate" title={l.message}><span class="faint">{fmtTs(l.ts).slice(5, 19)}</span> {l.message}</div>{/each}
					</div>
				{/if}
			</div>
		</div>
		<div class="min-h-0">
			<span class="label">{t('Sources')}</span>
			<div class="rounded-lg border border-zinc-200 p-2 dark:border-zinc-800"><SourcePicker {sources} bind:selected={form.sources} compact /></div>
		</div>
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" disabled={!valid || busy || session.readOnly} onclick={save}>{t('Save')}</button>
	{/snippet}
</Modal>
