<script lang="ts">
	// Virtualized log list: fixed-height rows (only the visible window is rendered), oldest at the top, newest at the
	// bottom like `tail`. Clicking a line opens it in full below the list (wrapped, with copy buttons).
	import { t } from '#lib/i18n.svelte.ts';
	import type { LogEntry } from '#lib/types.ts';
	import { highlight, sourceColor, shortSource, fmtTs } from '#lib/logs.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { Copy, Link2, X, ChevronsDown, ArrowUpToLine, LoaderCircle } from '@lucide/svelte';

	let {
		entries,
		labels,
		q = '',
		regex = false,
		caseSensitive = false,
		follow = $bindable(true),
		hasOlder = false,
		loadingOlder = false,
		focusTs = null,
		height = '62dvh',
		onolder,
		onlink
	}: {
		entries: LogEntry[];
		labels: Map<string, string>;
		q?: string;
		regex?: boolean;
		caseSensitive?: boolean;
		follow?: boolean;
		hasOlder?: boolean;
		loadingOlder?: boolean;
		focusTs?: number | null;
		height?: string;
		onolder?: () => void;
		onlink?: (e: LogEntry) => void;
	} = $props();

	const ROW = 22;
	const OVERSCAN = 20;
	let box: HTMLDivElement | undefined = $state();
	let scrollTop = $state(0);
	let viewH = $state(600);
	let selected = $state<LogEntry | null>(null);

	const total = $derived(entries.length);
	const start = $derived(Math.max(0, Math.floor(scrollTop / ROW) - OVERSCAN));
	const end = $derived(Math.min(total, Math.ceil((scrollTop + viewH) / ROW) + OVERSCAN));
	const slice = $derived(entries.slice(start, end));

	function onscroll() {
		if (!box) return;
		scrollTop = box.scrollTop;
		// scrolling up stops following; reaching the bottom again resumes it
		const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < ROW * 2;
		if (follow !== atBottom) follow = atBottom;
		if (box.scrollTop < ROW * 3 && hasOlder && !loadingOlder) onolder?.();
	}

	export function toBottom() {
		follow = true;
		requestAnimationFrame(() => box && (box.scrollTop = box.scrollHeight));
	}

	// keep the view where it was when older lines are added above it
	let prevFirst: number | null = null;
	let prevTotal = 0;
	$effect(() => {
		const first = entries[0]?.ts ?? null;
		const n = entries.length;
		if (box && prevFirst !== null && first !== null && first < prevFirst && n > prevTotal && !follow) {
			const added = entries.findIndex((e) => e.ts >= prevFirst!);
			if (added > 0) box.scrollTop += added * ROW;
		}
		prevFirst = first;
		prevTotal = n;
		if (follow && box) requestAnimationFrame(() => box && (box.scrollTop = box.scrollHeight));
	});

	// permalink: scroll to and open the line closest to `focusTs`
	let focused: number | null = null;
	$effect(() => {
		if (!focusTs || !box || !entries.length || focused === focusTs) return;
		let best = 0;
		for (let i = 0; i < entries.length; i++) if (Math.abs(entries[i].ts - focusTs) < Math.abs(entries[best].ts - focusTs)) best = i;
		focused = focusTs;
		follow = false;
		selected = entries[best];
		const target = Math.max(0, best * ROW - viewH / 2);
		requestAnimationFrame(() => box && (box.scrollTop = target));
	});

	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			toasts.ok(t('Copied'));
		} catch {
			toasts.push('error', t('Copy failed'));
		}
	}
	const lineText = (e: LogEntry) => `${fmtTs(e.ts)} [${e.level}] ${shortSource(e.source, labels)}${e.unit ? ' ' + e.unit : ''}: ${e.message}`;
	const levelClass = (l: string) => (l === 'error' ? 'lv-error' : l === 'warn' ? 'lv-warn' : l === 'debug' ? 'lv-debug' : 'lv-info');
	const key = (e: LogEntry, i: number) => `${start + i}:${e.ts}:${e.source}`;
</script>

<div class="logview relative overflow-hidden rounded-lg border border-zinc-200 dark:border-zinc-800">
	<div
		bind:this={box}
		bind:clientHeight={viewH}
		{onscroll}
		class="mono overflow-auto text-[12px]"
		style="height: {height}"
		role="region"
		aria-label={t('Log lines')}
		tabindex="-1"
	>
		{#if hasOlder || loadingOlder}
			<div class="sticky top-0 z-10 flex justify-center py-1">
				<button class="btn btn-sm" disabled={loadingOlder} onclick={() => onolder?.()}>
					{#if loadingOlder}<LoaderCircle size={12} class="animate-spin" />{:else}<ArrowUpToLine size={12} />{/if}
					{t('Load older')}
				</button>
			</div>
		{/if}
		<div style="height: {total * ROW}px; position: relative">
			<div style="transform: translateY({start * ROW}px)">
				{#each slice as e, i (key(e, i))}
					{@const tsx = fmtTs(e.ts)}
					<button
						type="button"
						class="row {levelClass(e.level)} {selected === e ? 'row-sel' : ''} {focusTs && e.ts === focusTs ? 'row-focus' : ''}"
						style="height: {ROW}px"
						onclick={() => (selected = selected === e ? null : e)}
						title={t('Show the whole line')}
					>
						<span class="ts"><span class="ts-d">{tsx.slice(5, 10)} </span>{tsx.slice(11)}</span>
						<span class="lv">{e.level}</span>
						<span class="src" style="color: {sourceColor(e.source)}">{shortSource(e.source, labels)}</span>
						<span class="msg">{#each highlight(e.message, q, regex, caseSensitive) as [txt, hit], j (j)}{#if hit}<mark>{txt}</mark>{:else}{txt}{/if}{/each}</span>
					</button>
				{/each}
			</div>
		</div>
	</div>
	{#if !follow && total > 0}
		<button class="btn btn-sm btn-primary absolute right-4 bottom-3 z-10 shadow-lg" onclick={toBottom}><ChevronsDown size={13} /> {t('Jump to latest')}</button>
	{/if}
</div>

{#if selected}
	{@const e = selected}
	<div class="mt-2 rounded-lg border border-zinc-200 p-3 text-[13px] dark:border-zinc-800">
		<div class="mb-2 flex flex-wrap items-center gap-2 text-xs">
			<span class="pill {e.level === 'error' ? 'pill-red' : e.level === 'warn' ? 'pill-amber' : 'pill-zinc'}">{e.level}</span>
			<span class="mono" style="color: {sourceColor(e.source)}">{shortSource(e.source, labels)}</span>
			{#if e.unit}<span class="mono muted">{e.unit}</span>{/if}
			<span class="mono muted">{fmtTs(e.ts)}</span>
			<div class="ml-auto flex items-center gap-1">
				<button class="btn btn-ghost btn-sm" onclick={() => copy(lineText(e))}><Copy size={12} /> {t('Copy line')}</button>
				{#if onlink}<button class="btn btn-ghost btn-sm" onclick={() => onlink?.(e)}><Link2 size={12} /> {t('Copy link')}</button>{/if}
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Close')} onclick={() => (selected = null)}><X size={13} /></button>
			</div>
		</div>
		<pre class="mono max-h-64 overflow-auto rounded bg-zinc-50 p-2 text-[12px] break-all whitespace-pre-wrap dark:bg-zinc-950">{e.message}</pre>
	</div>
{/if}

<style>
	.logview {
		background: var(--surface);
	}
	.row {
		display: flex;
		width: 100%;
		align-items: center;
		gap: 10px;
		padding: 0 10px;
		text-align: left;
		white-space: nowrap;
		border-left: 2px solid transparent;
		line-height: 22px;
	}
	.row:hover {
		background: var(--surface-2);
	}
	.row-sel {
		background: var(--accent-soft) !important;
	}
	.row-focus {
		border-left-color: var(--accent);
	}
	.ts {
		flex: none;
		color: var(--faint);
		width: 19ch;
	}
	.lv {
		flex: none;
		width: 6ch;
		text-transform: uppercase;
		font-size: 10.5px;
		letter-spacing: 0.04em;
	}
	.src {
		flex: none;
		max-width: 16ch;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.msg {
		min-width: 0;
		flex: 1;
		overflow: hidden;
		text-overflow: ellipsis;
		color: var(--text);
	}
	.lv-error {
		border-left-color: var(--red);
	}
	.lv-error .lv,
	.lv-error .msg {
		color: var(--red);
	}
	.lv-warn .lv {
		color: var(--amber);
	}
	.lv-warn {
		border-left-color: color-mix(in srgb, var(--amber) 60%, transparent);
	}
	.lv-info .lv {
		color: var(--muted);
	}
	.lv-debug .lv,
	.lv-debug .msg {
		color: var(--faint);
	}
	mark {
		background: color-mix(in srgb, var(--accent) 35%, transparent);
		color: inherit;
		border-radius: 2px;
	}
	@media (max-width: 640px) {
		.ts {
			width: 12ch;
		}
		.ts-d {
			display: none;
		}
		.lv {
			display: none;
		}
		.src {
			max-width: 9ch;
		}
		.row {
			gap: 6px;
			padding: 0 6px;
		}
	}
</style>
