<script lang="ts">
	// Logs tab: source picker + filter bar + virtualized result list, live tail over WebSocket, download and
	// permalinks. Filters live in the URL (shallow replaceState) so a link reopens the same view.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, untrack } from 'svelte';
	import { page } from '$app/state';
	import { replaceState } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, errorText } from '#lib/ui.svelte.ts';
	import type { LogEntry, LogLevel, LogSource } from '#lib/types.ts';
	import {
		LEVELS,
		RANGES,
		type LogFilters,
		fromParams,
		toParams,
		toQuery,
		regexError,
		toLocalInput,
		fromLocalInput,
		MAX_SOURCES
	} from '#lib/logs.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import SourcePicker from './SourcePicker.svelte';
	import LogView from './LogView.svelte';
	import { Search, Regex, CaseSensitive, Radio, Pause, Play, Download, Link2, RefreshCw, ListFilter, ScrollText, TriangleAlert, LoaderCircle } from '@lucide/svelte';

	const MAX_KEEP = 20000;
	const PAGE = 500;

	let f = $state<LogFilters>(fromParams(page.url.searchParams));
	let sources = $state<LogSource[] | null>(null);
	let entries = $state<LogEntry[]>([]);
	let cursor = $state<string | null>(null);
	let truncated = $state(false);
	let loading = $state(false);
	let loadingOlder = $state(false);
	let error = $state<string | null>(null);
	let follow = $state(true);
	let pickerOpen = $state(false);
	let qInput = $state(f.q);
	let paused = $state(false);
	let buffered = $state<LogEntry[]>([]);
	let dropped = $state(0);
	let gaps = $state(0);
	let liveState = $state<'off' | 'connecting' | 'live' | 'closed'>('off');
	let view: LogView | undefined = $state();

	const labels = $derived(new Map((sources ?? []).map((s) => [s.id, s.label])));
	const reErr = $derived(f.regex ? regexError(qInput) : null);

	onMount(async () => {
		try {
			sources = await api.logs.sources();
		} catch (e) {
			sources = [];
			error = errorText(e);
			return;
		}
		// a link made on another server (another distribution) may name system sources this one does not have
		const known = new Set(sources.map((s) => s.id));
		const kept = f.sources.filter((id) => known.has(id) || !(id.startsWith('journal:') || id.startsWith('file:')));
		if (kept.length !== f.sources.length) f.sources = kept;
		if (!f.sources.length) {
			// something useful on the first visit
			const avail = sources.filter((s) => s.available);
			const want = session.isAdmin ? ['journal:nginx', 'file:syslog'] : [];
			let pick = avail.filter((s) => want.includes(s.id)).map((s) => s.id);
			if (!pick.length) pick = avail.slice(0, 1).map((s) => s.id);
			f.sources = pick;
		}
	});

	// search text: debounce typing
	let qTimer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => {
		const v = qInput;
		clearTimeout(qTimer);
		qTimer = setTimeout(() => {
			if (untrack(() => f.q) !== v) f.q = v;
		}, 400);
		return () => clearTimeout(qTimer);
	});

	// the URL follows the filters (no navigation, no history entry)
	$effect(() => {
		const p = toParams(f, true);
		const tab = page.url.searchParams.get('tab');
		if (tab) p.set('tab', tab);
		const qs = p.toString();
		const url = `${page.url.pathname}${qs ? '?' + qs : ''}`;
		untrack(() => {
			if (url !== page.url.pathname + page.url.search) {
				try {
					replaceState(url, {});
				} catch {
					/* router not ready yet */
				}
			}
		});
	});

	// query key: everything except the live switch
	const qkey = $derived(JSON.stringify([f.sources, f.levels, f.range, f.since, f.until, f.q, f.regex, f.caseSensitive, f.at]));
	let seq = 0;
	async function load() {
		if (!f.sources.length) {
			entries = [];
			cursor = null;
			return;
		}
		if (f.regex && regexError(f.q)) return;
		const my = ++seq;
		loading = true;
		error = null;
		try {
			const r = await api.logs.query(toQuery(f, { limit: PAGE }));
			if (my !== seq) return;
			entries = [...r.entries].reverse();
			cursor = r.cursor;
			truncated = r.truncated;
			if (!f.at) follow = true;
		} catch (e) {
			if (my !== seq) return;
			error = errorText(e);
			entries = [];
			cursor = null;
		} finally {
			if (my === seq) loading = false;
		}
	}
	$effect(() => {
		void qkey;
		untrack(load);
	});

	async function older() {
		if (!cursor || loadingOlder) return;
		loadingOlder = true;
		try {
			const r = await api.logs.query(toQuery(f, { limit: PAGE, before: cursor }));
			entries = [...[...r.entries].reverse(), ...entries].slice(0, MAX_KEEP);
			cursor = r.cursor;
		} catch (e) {
			toasts.error(e);
		} finally {
			loadingOlder = false;
		}
	}

	// live tail
	$effect(() => {
		if (!f.live || !f.sources.length || (f.regex && regexError(f.q))) {
			liveState = 'off';
			return;
		}
		const q = toQuery(f);
		const url = api.logs.streamUrl({ sources: q.sources, since: undefined, level: q.level, q: q.q, regex: q.regex, case: q.case });
		let ws: WebSocket | null = null;
		let stop = false;
		let retry: ReturnType<typeof setTimeout> | undefined;
		const open = () => {
			liveState = 'connecting';
			ws = new WebSocket(url);
			ws.onopen = () => (liveState = 'live');
			ws.onclose = () => {
				if (stop) return;
				liveState = 'closed';
				retry = setTimeout(open, 3000);
			};
			ws.onmessage = (ev) => {
				let m: { type?: string; entry?: LogEntry; count?: number };
				try {
					m = JSON.parse(ev.data);
				} catch {
					return;
				}
				if (m.type === 'entry' && m.entry) {
					if (paused) {
						buffered.push(m.entry);
						if (buffered.length > 5000) buffered.shift();
					} else push([m.entry]);
				} else if (m.type === 'dropped') dropped += m.count ?? 0;
				else if (m.type === 'gap') gaps++;
			};
		};
		untrack(open);
		return () => {
			stop = true;
			clearTimeout(retry);
			ws?.close();
		};
	});
	function push(list: LogEntry[]) {
		const next = entries.concat(list);
		entries = next.length > MAX_KEEP ? next.slice(next.length - MAX_KEEP) : next;
	}
	function togglePause() {
		paused = !paused;
		if (!paused && buffered.length) {
			push(buffered);
			buffered = [];
			view?.toBottom();
		}
	}

	function toggleLevel(l: LogLevel) {
		f.levels = f.levels.includes(l) ? f.levels.filter((x) => x !== l) : [...f.levels, l];
	}
	function setRange(r: (typeof RANGES)[number]) {
		f.at = null;
		if (r === 'custom' && !f.since) {
			f.since = Math.floor(Date.now() / 1000) - 3600;
			f.until = null;
		}
		f.range = r;
	}

	async function copyLink(e?: LogEntry) {
		const p = toParams({ ...f, live: false, at: e ? e.ts : null }, true);
		const tab = page.url.searchParams.get('tab');
		if (tab) p.set('tab', tab);
		const url = `${location.origin}${page.url.pathname}?${p.toString()}`;
		try {
			await navigator.clipboard.writeText(url);
			toasts.ok(t('Link copied'));
		} catch {
			toasts.push('info', url);
		}
	}
	function dl(format: 'log' | 'gz') {
		const q = toQuery(f);
		api.logs.download({ sources: q.sources, since: q.since, until: q.until, level: q.level, q: q.q, regex: q.regex, case: q.case, format }).catch((e) => toasts.error(e));
	}
	const rangeLabel = (r: string) => (r === 'custom' ? t('Custom') : r);
	const levelPill = (l: string) => (l === 'error' ? 'lv-e' : l === 'warn' ? 'lv-w' : l === 'debug' ? 'lv-d' : 'lv-i');
</script>

<div class="grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
	<aside class="card hidden max-h-[calc(100dvh-180px)] flex-col p-3 lg:sticky lg:top-[76px] lg:flex" aria-label={t('Log sources')}>
		<SourcePicker {sources} bind:selected={f.sources} />
	</aside>

	<section class="min-w-0">
		<div class="card mb-3 space-y-2 p-2.5">
			<div class="flex flex-wrap items-center gap-2">
				<button class="btn btn-sm lg:hidden" onclick={() => (pickerOpen = true)}><ListFilter size={13} /> {t('Sources ({n})', { n: f.sources.length })}</button>
				<div class="relative min-w-0 flex-1 basis-56">
					<Search size={14} class="absolute top-2 left-2.5 faint" />
					<input
						class="input h-8 pr-16 pl-8 {f.regex ? 'mono text-[12px]' : ''} {reErr ? 'border-rose-500' : ''}"
						type="search"
						placeholder={f.regex ? t('Regular expression') : t('Search the lines')}
						bind:value={qInput}
						aria-label={t('Search the lines')}
						aria-invalid={!!reErr}
					/>
					<div class="absolute top-1 right-1 flex gap-0.5">
						<button class="btn btn-ghost btn-icon btn-sm h-6 w-6 {f.regex ? 'text-[var(--accent)]' : ''}" aria-pressed={f.regex} title={t('Regular expression')} onclick={() => (f.regex = !f.regex)}><Regex size={13} /></button>
						<button class="btn btn-ghost btn-icon btn-sm h-6 w-6 {f.caseSensitive ? 'text-[var(--accent)]' : ''}" aria-pressed={f.caseSensitive} title={t('Match case')} onclick={() => (f.caseSensitive = !f.caseSensitive)}><CaseSensitive size={13} /></button>
					</div>
				</div>
				<button
					class="btn btn-sm {f.live ? 'btn-primary' : ''}"
					aria-pressed={f.live}
					onclick={() => {
						f.live = !f.live;
						f.at = null;
						paused = false;
						buffered = [];
					}}
					title={t('Follow new lines as they are written')}
				>
					<Radio size={13} class={liveState === 'live' ? 'motion-safe:animate-pulse' : ''} /> {t('Live tail')}
				</button>
				{#if f.live}
					<button class="btn btn-sm" onclick={togglePause}>
						{#if paused}<Play size={13} /> {t('Resume')}{#if buffered.length}<span class="pill pill-blue">+{buffered.length}</span>{/if}{:else}<Pause size={13} /> {t('Pause')}{/if}
					</button>
				{/if}
				<div class="ml-auto flex items-center gap-1">
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Refresh')} onclick={load} disabled={loading}><RefreshCw size={13} class={loading ? 'animate-spin' : ''} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Copy link to this view')} onclick={() => copyLink()}><Link2 size={13} /></button>
					<button class="btn btn-ghost btn-sm" title={t('Download the filtered lines')} onclick={() => dl('log')} disabled={!f.sources.length}><Download size={13} /> .log</button>
					<button class="btn btn-ghost btn-sm" title={t('Download compressed')} onclick={() => dl('gz')} disabled={!f.sources.length}>.gz</button>
				</div>
			</div>
			{#if reErr}<p class="flex items-center gap-1 px-1 text-xs text-rose-500"><TriangleAlert size={12} /> {reErr}</p>{/if}
			<div class="flex flex-wrap items-center gap-1.5">
				{#each LEVELS as l (l)}
					<button class="chip {levelPill(l)} {f.levels.includes(l) ? 'chip-on' : ''}" aria-pressed={f.levels.includes(l)} onclick={() => toggleLevel(l)}>{l}</button>
				{/each}
				<span class="mx-1 hidden h-5 w-px bg-zinc-200 sm:block dark:bg-zinc-800"></span>
				<div class="flex flex-wrap items-center gap-1" role="group" aria-label={t('Time range')}>
					{#each RANGES as r (r)}
						<button class="chip {f.range === r && !f.at ? 'chip-on' : ''}" aria-pressed={f.range === r && !f.at} onclick={() => setRange(r)}>{rangeLabel(r)}</button>
					{/each}
				</div>
				{#if f.range === 'custom' && !f.at}
					<div class="flex flex-wrap items-center gap-1 text-xs">
						<input class="input h-[30px] w-auto text-xs" type="datetime-local" aria-label={t('From')} value={toLocalInput(f.since)} onchange={(e) => (f.since = fromLocalInput((e.target as HTMLInputElement).value))} />
						<span class="muted">–</span>
						<input class="input h-[30px] w-auto text-xs" type="datetime-local" aria-label={t('Until')} value={toLocalInput(f.until)} onchange={(e) => (f.until = fromLocalInput((e.target as HTMLInputElement).value))} />
					</div>
				{/if}
				{#if f.at}<button class="chip chip-on" onclick={() => (f.at = null)} title={t('Back to the time range')}>{t('Around a linked line')} ✕</button>{/if}
			</div>
		</div>

		<div class="mb-1.5 flex flex-wrap items-center gap-2 px-1 text-xs muted">
			{#if loading}<span class="flex items-center gap-1"><LoaderCircle size={12} class="animate-spin" /> {t('Loading…')}</span>
			{:else}<span class="tabular-nums">{t('{n} lines', { n: entries.length })}</span>{/if}
			{#if truncated}<span class="pill pill-amber" title={t('A source hit the 200 MB scan limit before the page was full.')}>{t('Scan limit reached: narrow the time range or load older lines')}</span>{/if}
			{#if gaps}<span class="pill pill-amber" title={t('The server could not keep up or a source was unreachable for a moment.')}>{t('Some live lines may be missing')}</span>{/if}
			{#if f.live}
				<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-full {liveState === 'live' ? 'bg-emerald-500' : liveState === 'connecting' ? 'bg-amber-500' : 'bg-zinc-500'}"></span>{liveState === 'live' ? t('Live') : liveState === 'connecting' ? t('Connecting…') : t('Reconnecting…')}</span>
			{/if}
			{#if dropped}<span class="pill pill-amber">{t('{n} lines skipped (too fast)', { n: dropped })}</span>{/if}
		</div>

		{#if error}
			<div class="card"><Empty icon={TriangleAlert} title={t('Could not read the logs')} text={error} /></div>
		{:else if !f.sources.length}
			<div class="card"><Empty icon={ScrollText} title={t('Choose log sources')} text={t('Pick one or more services, files, websites or containers (up to {max}).', { max: MAX_SOURCES })}>
				<button class="btn btn-sm lg:hidden" onclick={() => (pickerOpen = true)}><ListFilter size={13} /> {t('Choose sources')}</button>
			</Empty></div>
		{:else if !loading && !entries.length && !f.live}
			<div class="card"><Empty icon={Search} title={t('No lines')} text={t('Nothing matches in this time range. Widen the range, change the level or the search.')} /></div>
		{:else}
			<LogView bind:this={view} {entries} {labels} q={f.q} regex={f.regex} caseSensitive={f.caseSensitive} bind:follow hasOlder={!!cursor} {loadingOlder} focusTs={f.at} onolder={older} onlink={copyLink} />
		{/if}
	</section>
</div>

<Modal bind:open={pickerOpen} title={t('Log sources')}>
	<SourcePicker {sources} bind:selected={f.sources} compact />
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (pickerOpen = false)}>{t('Done')}</button>{/snippet}
</Modal>

<style>
	.lv-e.chip-on {
		color: var(--red);
		border-color: color-mix(in srgb, var(--red) 45%, transparent);
		background: color-mix(in srgb, var(--red) 12%, transparent);
	}
	.lv-w.chip-on {
		color: var(--amber);
		border-color: color-mix(in srgb, var(--amber) 45%, transparent);
		background: color-mix(in srgb, var(--amber) 12%, transparent);
	}
</style>
