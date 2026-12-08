<script lang="ts" module>
	import type { Component, Snippet } from 'svelte';
	type IconC = Component<{ size?: number; class?: string }>;
	export type Col<T> = {
		key: string;
		label: string;
		/** value used for sorting (numbers, sizes and dates as numbers); no sort = not sortable */
		sort?: (r: T) => string | number | boolean | null | undefined;
		class?: string;
	};
	export type FilterOption<T> = { value: string; label: string; test: (r: T) => boolean };
	export type Filter<T> = { key: string; label: string; options: FilterOption<T>[] };
	export type BulkAction<T> = {
		label: string;
		icon?: IconC;
		danger?: boolean;
		/** changes something: disabled in the read-only "view as" mode */
		mutating?: boolean;
		/** only offered when this says so (e.g. "Download" for one file) */
		show?: (rows: T[]) => boolean;
		run: (rows: T[]) => unknown;
	};
</script>

<script lang="ts" generics="T">
	// One table for every list: header sorting (asc → desc → off, type-aware), search over the row's main fields,
	// quick filters, row selection (checkboxes, select-all of the filtered rows, shift-click ranges) and a sticky
	// bulk-action bar. Sort and filters are remembered per table in localStorage.
	import { t } from '#lib/i18n.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import Empty from './Empty.svelte';
	import Loading from './Loading.svelte';
	import { Search, ArrowUp, ArrowDown, ArrowUpDown, X, Inbox } from '@lucide/svelte';

	let {
		key,
		rows,
		rowId,
		columns,
		row,
		search,
		placeholder = '',
		filters = [],
		bulk = [],
		selectable,
		toolbar,
		emptyTitle = '',
		emptyText = '',
		emptyIcon = Inbox,
		empty,
		loadingRows = 5,
		rowClass,
		defaultSort,
		bare = false,
		oncontextrow
	}: {
		key: string;
		rows: T[] | null;
		rowId: (r: T) => string | number;
		columns: Col<T>[];
		row: Snippet<[T]>;
		search?: (r: T) => (string | number | null | undefined)[];
		placeholder?: string;
		filters?: Filter<T>[];
		bulk?: BulkAction<T>[];
		selectable?: (r: T) => boolean;
		toolbar?: Snippet;
		emptyTitle?: string;
		emptyText?: string;
		emptyIcon?: IconC;
		empty?: Snippet;
		loadingRows?: number;
		rowClass?: (r: T) => string;
		defaultSort?: { key: string; dir: 'asc' | 'desc' };
		/** no toolbar border/padding (tables inside cards that have their own header) */
		bare?: boolean;
		/** right-click (or long-press on touch, or the context-menu key) on a row: `rows` is the current selection when
		 *  the row is part of it, otherwise just that row */
		oncontextrow?: (r: T, rows: T[], at: { x: number; y: number }) => void;
	} = $props();

	// long-press on touch screens opens the same menu as a right-click
	let press: { t: ReturnType<typeof setTimeout>; x: number; y: number } | null = null;
	function rowsFor(r: T): T[] {
		return selected.has(rowId(r)) ? selRows : [r];
	}
	function contextRow(r: T, e: MouseEvent) {
		if (!oncontextrow) return;
		// a real right-click inside an editable field keeps the browser menu (copy/paste)
		const tgt = e.target as HTMLElement | null;
		if (tgt?.closest('input, textarea, select, [contenteditable="true"]')) return;
		e.preventDefault();
		let { clientX: x, clientY: y } = e;
		if (e.button === 0 && x === 0 && y === 0) {
			// keyboard (ContextMenu key / Shift+F10): open next to the focused row
			const b = (tgt?.closest('tr') ?? tgt)?.getBoundingClientRect();
			if (b) ({ x, y } = { x: b.left + 24, y: b.bottom });
		}
		oncontextrow(r, rowsFor(r), { x, y });
	}
	function pressStart(r: T, e: PointerEvent) {
		if (!oncontextrow || e.pointerType !== 'touch') return;
		const { clientX: x, clientY: y } = e;
		press = { x, y, t: setTimeout(() => { press = null; navigator.vibrate?.(10); oncontextrow?.(r, rowsFor(r), { x, y }); }, 500) };
	}
	function pressMove(e: PointerEvent) {
		if (press && Math.hypot(e.clientX - press.x, e.clientY - press.y) > 10) pressEnd();
	}
	function pressEnd() {
		if (press) clearTimeout(press.t);
		press = null;
	}

	type Saved = { sort?: { key: string; dir: 'asc' | 'desc' } | null; filters?: Record<string, string> };
	const storeKey = $derived(`cockpit.table.${key}`);
	function loadSaved(): Saved {
		try {
			return JSON.parse(localStorage.getItem(`cockpit.table.${key}`) || '{}') as Saved;
		} catch {
			return {};
		}
	}
	const saved = loadSaved();
	// the default only seeds the first visit; later the saved choice wins
	const initialSort = (() => (saved.sort === undefined ? (defaultSort ?? null) : saved.sort))();
	let sort = $state<{ key: string; dir: 'asc' | 'desc' } | null>(initialSort);
	let fsel = $state<Record<string, string>>(saved.filters ?? {});
	let q = $state('');
	let selected = $state<Set<string | number>>(new Set());
	let lastIndex = $state<number | null>(null);

	$effect(() => {
		const v = JSON.stringify({ sort, filters: fsel });
		try {
			localStorage.setItem(storeKey, v);
		} catch {
			/* private mode */
		}
	});

	const canSelect = $derived(bulk.length > 0);
	const selectableRow = (r: T) => (selectable ? selectable(r) : true);

	function cmp(a: unknown, b: unknown): number {
		const na = a === null || a === undefined || a === '';
		const nb = b === null || b === undefined || b === '';
		if (na && nb) return 0;
		if (na) return 1; // empty values last, whatever the direction
		if (nb) return -1;
		if (typeof a === 'number' && typeof b === 'number') return a - b;
		if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b);
		return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
	}

	const visible = $derived.by(() => {
		let list = rows ?? [];
		for (const f of filters) {
			const v = fsel[f.key];
			const opt = v ? f.options.find((o) => o.value === v) : undefined;
			if (opt) list = list.filter(opt.test);
		}
		const s = q.trim().toLowerCase();
		if (s && search) list = list.filter((r) => search(r).some((x) => x !== null && x !== undefined && String(x).toLowerCase().includes(s)));
		const col = sort ? columns.find((c) => c.key === sort!.key && c.sort) : undefined;
		if (col?.sort) {
			const dir = sort!.dir === 'asc' ? 1 : -1;
			const get = col.sort;
			list = [...list].sort((a, b) => {
				const va = get(a);
				const vb = get(b);
				const c = cmp(va, vb);
				// keep empties last in both directions
				if (va === null || va === undefined || va === '' || vb === null || vb === undefined || vb === '') return c;
				return c * dir;
			});
		}
		return list;
	});

	// only rows that are visible count as selected (a filter change drops the hidden ones from the action)
	const selRows = $derived(visible.filter((r) => selected.has(rowId(r))));
	const selectableVisible = $derived(visible.filter(selectableRow));
	const allChecked = $derived(selectableVisible.length > 0 && selectableVisible.every((r) => selected.has(rowId(r))));
	const someChecked = $derived(!allChecked && selectableVisible.some((r) => selected.has(rowId(r))));

	function toggleSort(c: Col<T>) {
		if (!c.sort) return;
		if (!sort || sort.key !== c.key) sort = { key: c.key, dir: 'asc' };
		else if (sort.dir === 'asc') sort = { key: c.key, dir: 'desc' };
		else sort = null;
	}

	function toggleAll() {
		const next = new Set(selected);
		if (allChecked) selectableVisible.forEach((r) => next.delete(rowId(r)));
		else selectableVisible.forEach((r) => next.add(rowId(r)));
		selected = next;
	}

	function toggleRow(r: T, i: number, e: MouseEvent) {
		const id = rowId(r);
		const next = new Set(selected);
		const on = !next.has(id);
		if (e.shiftKey && lastIndex !== null) {
			const [a, b] = lastIndex < i ? [lastIndex, i] : [i, lastIndex];
			for (const x of visible.slice(a, b + 1)) if (selectableRow(x)) on ? next.add(rowId(x)) : next.delete(rowId(x));
		} else if (on) next.add(id);
		else next.delete(id);
		lastIndex = i;
		selected = next;
	}

	let running = $state(false);
	async function runBulk(a: BulkAction<T>) {
		running = true;
		try {
			await a.run(selRows);
			selected = new Set();
			lastIndex = null;
		} finally {
			running = false;
		}
	}

	const activeFilters = $derived(filters.filter((f) => fsel[f.key]).length);
	function clearFilters() {
		fsel = {};
		q = '';
	}
</script>

{#if search || filters.length || toolbar || canSelect}
	<div class="flex flex-wrap items-center gap-2 {bare ? 'pb-2' : 'border-b border-zinc-200 p-2 dark:border-zinc-800/80'}">
		{#if search}
			<div class="relative w-full sm:w-64">
				<Search size={14} class="absolute top-2.5 left-2.5 faint" />
				<input class="input h-8 pl-8" type="search" placeholder={placeholder || t('Search…')} bind:value={q} aria-label={t('Search')} />
			</div>
		{/if}
		{#each filters as f (f.key)}
			<select class="select h-8 w-auto text-[13px]" aria-label={f.label} bind:value={fsel[f.key]}>
				<option value={undefined}>{f.label}: {t('All')}</option>
				{#each f.options as o (o.value)}<option value={o.value}>{f.label}: {o.label}</option>{/each}
			</select>
		{/each}
		{#if activeFilters || q}
			<button class="btn btn-ghost btn-sm" onclick={clearFilters}><X size={13} /> {t('Clear')}</button>
		{/if}
		{#if rows && (q || activeFilters)}<span class="text-xs muted tabular-nums">{t('{shown} of {total}', { shown: visible.length, total: rows.length })}</span>{/if}
		{#if canSelect && visible.length}
			<!-- the header checkbox is hidden on phones (stacked cards) -->
			<label class="flex items-center gap-1.5 text-xs muted md:hidden">
				<input type="checkbox" class="checkbox" checked={allChecked} indeterminate={someChecked} onchange={toggleAll} />
				{t('Select all')}
			</label>
		{/if}
		{#if toolbar}<div class="ml-auto flex flex-wrap items-center gap-2">{@render toolbar()}</div>{/if}
	</div>
{/if}

{#if canSelect && selRows.length}
	<div class="bulkbar sticky top-[61px] z-20 flex flex-wrap items-center gap-2 px-3 py-2 text-[13px] backdrop-blur">
		<span class="font-medium tabular-nums">{t('{n} selected', { n: selRows.length })}</span>
		<div class="flex flex-wrap gap-1.5">
			{#each bulk.filter((a) => !a.show || a.show(selRows)) as a (a.label)}
				{@const Icon = a.icon}
				<button
					class="btn btn-sm {a.danger ? 'btn-danger' : ''}"
					disabled={running || ((a.mutating ?? true) && session.readOnly)}
					title={(a.mutating ?? true) && session.readOnly ? t('Read-only view') : a.label}
					onclick={() => runBulk(a)}>{#if Icon}<Icon size={13} />{/if} {a.label}</button
				>
			{/each}
		</div>
		<button class="btn btn-ghost btn-sm ml-auto" onclick={() => (selected = new Set())}><X size={13} /> {t('Clear selection')}</button>
	</div>
{/if}

{#if rows === null}
	<Loading rows={loadingRows} />
{:else if !rows.length}
	{#if empty}{@render empty()}{:else}<Empty icon={emptyIcon} title={emptyTitle || t('Nothing here yet')} text={emptyText} />{/if}
{:else if !visible.length}
	<Empty icon={Search} title={t('No match')} text={t('Change the search or the filters.')} />
{:else}
	<div class="overflow-x-auto">
		<table class="tbl">
			<thead>
				<tr>
					{#if canSelect}
						<th class="w-8">
							<input type="checkbox" class="checkbox" checked={allChecked} indeterminate={someChecked} onchange={toggleAll} aria-label={t('Select all')} />
						</th>
					{/if}
					{#each columns as c (c.key)}
						<th class={c.class ?? ''} aria-sort={sort?.key === c.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
							{#if c.sort && c.label}
								<button type="button" class="inline-flex items-center gap-1 uppercase hover:text-zinc-900 dark:hover:text-zinc-100 {sort?.key === c.key ? 'text-orange-600 dark:text-orange-400' : ''}" onclick={() => toggleSort(c)}>
									{c.label}
									{#if sort?.key === c.key}{#if sort.dir === 'asc'}<ArrowUp size={11} />{:else}<ArrowDown size={11} />{/if}{:else}<ArrowUpDown size={11} class="opacity-40" />{/if}
								</button>
							{:else}{c.label}{/if}
						</th>
					{/each}
				</tr>
			</thead>
			<tbody>
				{#each visible as r, i (rowId(r))}
					{@const id = rowId(r)}
					<tr
						data-row
						class="{selected.has(id) ? 'row-selected' : ''} {rowClass ? rowClass(r) : ''}"
						oncontextmenu={oncontextrow ? (e) => contextRow(r, e) : undefined}
						onpointerdown={oncontextrow ? (e) => pressStart(r, e) : undefined}
						onpointermove={oncontextrow ? pressMove : undefined}
						onpointerup={oncontextrow ? pressEnd : undefined}
						onpointercancel={oncontextrow ? pressEnd : undefined}
					>
						{#if canSelect}
							<td class="cell-check w-8">
								<input
									type="checkbox"
									class="checkbox"
									checked={selected.has(id)}
									disabled={!selectableRow(r)}
									onclick={(e) => toggleRow(r, i, e)}
									aria-label={t('Select')}
								/>
							</td>
						{/if}
						{@render row(r)}
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}

<style>
	.bulkbar {
		border-bottom: 1px solid var(--accent-line);
		background: color-mix(in srgb, var(--surface-2) 92%, transparent);
		box-shadow: inset 3px 0 0 var(--accent);
	}
	:global(.tbl tbody tr.row-selected) {
		background: var(--accent-soft);
	}
</style>
