<script lang="ts">
	// Panel audit log (GET /api/audit): server-side filters and paging, CSV export.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import DataTable, { type Col } from '#lib/components/DataTable.svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { AuditRow } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import { toLocalInput, fromLocalInput } from '#lib/logs.ts';
	import { ScrollText, Download, ChevronLeft, ChevronRight, X } from '@lucide/svelte';

	let rows = $state<AuditRow[] | null>(null);
	let total = $state(0);
	let pageNo = $state(1);
	const size = 100; // the API caps at 200
	let flt = $state({ user: '', action: '', target: '', q: '', since: null as number | null, until: null as number | null });

	const query = () => ({
		user: flt.user.trim() || undefined,
		action: flt.action.trim() || undefined,
		target: flt.target.trim() || undefined,
		q: flt.q.trim() || undefined,
		// the API takes milliseconds
		since: flt.since ? flt.since * 1000 : undefined,
		until: flt.until ? flt.until * 1000 : undefined
	});

	let seq = 0;
	async function load() {
		const my = ++seq;
		try {
			const r = await api.audit.list({ ...query(), page: pageNo, size });
			if (my !== seq) return;
			rows = r.items ?? [];
			total = r.total ?? rows.length;
		} catch (e) {
			if (my !== seq) return;
			toasts.error(e);
			rows ??= [];
		}
	}
	onMount(load);

	let timer: ReturnType<typeof setTimeout> | undefined;
	function changed() {
		clearTimeout(timer);
		timer = setTimeout(() => {
			pageNo = 1;
			load();
		}, 350);
	}
	function clear() {
		flt = { user: '', action: '', target: '', q: '', since: null, until: null };
		changed();
	}
	const pages = $derived(Math.max(1, Math.ceil(total / size)));
	function go(n: number) {
		pageNo = Math.min(pages, Math.max(1, n));
		load();
	}
	const tone = (a: string) => (/fail|denied|error/.test(a) ? 'pill-red' : /delete|remove/.test(a) ? 'pill-amber' : /login/.test(a) ? 'pill-blue' : 'pill-zinc');
	const columns: Col<AuditRow>[] = [
		{ key: 'ts', label: t('Time'), sort: (e) => e.ts },
		{ key: 'user', label: t('User'), sort: (e) => e.username },
		{ key: 'action', label: t('Action'), sort: (e) => e.action },
		{ key: 'target', label: t('Target'), sort: (e) => e.target },
		{ key: 'detail', label: t('Detail') },
		{ key: 'ip', label: t('IP'), sort: (e) => e.ip }
	];
	const anyFilter = $derived(!!(flt.user || flt.action || flt.target || flt.q || flt.since || flt.until));
</script>

<div class="card">
	<div class="grid gap-2 border-b border-zinc-200 p-2.5 sm:grid-cols-2 lg:grid-cols-[repeat(4,minmax(0,1fr))_auto_auto] dark:border-zinc-800/80">
		<input class="input h-8" placeholder={t('User')} aria-label={t('User')} bind:value={flt.user} oninput={changed} />
		<input class="input h-8" placeholder={t('Action (e.g. website.delete)')} aria-label={t('Action')} bind:value={flt.action} oninput={changed} />
		<input class="input h-8" placeholder={t('Target')} aria-label={t('Target')} bind:value={flt.target} oninput={changed} />
		<input class="input h-8" type="search" placeholder={t('Search detail')} aria-label={t('Search')} bind:value={flt.q} oninput={changed} />
		<div class="grid min-w-0 grid-cols-1 gap-1 sm:col-span-2 sm:grid-cols-2 lg:col-span-1">
			<input class="input h-8 w-full min-w-0 text-xs" type="datetime-local" aria-label={t('From')} value={toLocalInput(flt.since)} onchange={(e) => { flt.since = fromLocalInput((e.target as HTMLInputElement).value); changed(); }} />
			<input class="input h-8 w-full min-w-0 text-xs" type="datetime-local" aria-label={t('Until')} value={toLocalInput(flt.until)} onchange={(e) => { flt.until = fromLocalInput((e.target as HTMLInputElement).value); changed(); }} />
		</div>
		<div class="flex items-center gap-1">
			{#if anyFilter}<button class="btn btn-ghost btn-sm" onclick={clear}><X size={13} /> {t('Clear')}</button>{/if}
			<button class="btn btn-sm" onclick={() => api.audit.export(query()).catch((e) => toasts.error(e))}><Download size={13} /> CSV</button>
		</div>
	</div>
	<DataTable key="logs-audit" {rows} rowId={(e) => e.id} {columns} defaultSort={{ key: 'ts', dir: 'desc' }} emptyTitle={t('No audit entries')} emptyIcon={ScrollText} loadingRows={8} bare>
		{#snippet row(e)}
			<td data-label={t('Time')} class="whitespace-nowrap muted tabular-nums">{date(Math.floor(e.ts / 1000))}</td>
			<td data-label={t('User')}>{e.username ?? '—'}</td>
			<td data-label={t('Action')}><span class="pill {tone(e.action)} mono">{e.action}</span></td>
			<td data-label={t('Target')} class="mono max-w-[220px] truncate text-[12px]" title={e.target ?? ''}>{e.target ?? '—'}</td>
			<td data-label={t('Detail')} class="max-w-[320px] truncate text-[12px] muted" title={e.detail ?? ''}>{e.detail || '—'}</td>
			<td data-label={t('IP')} class="mono text-[12px] muted">{e.ip ?? '—'}</td>
		{/snippet}
	</DataTable>
	{#if rows && total > size}
		<div class="flex items-center justify-between gap-2 border-t border-zinc-200 px-3 py-2 text-xs dark:border-zinc-800">
			<span class="muted tabular-nums">{t('{from}–{to} of {total}', { from: (pageNo - 1) * size + 1, to: Math.min(total, pageNo * size), total })}</span>
			<div class="flex items-center gap-1">
				<button class="btn btn-sm" disabled={pageNo <= 1} onclick={() => go(pageNo - 1)} aria-label={t('Previous page')}><ChevronLeft size={13} /></button>
				<span class="tabular-nums">{pageNo} / {pages}</span>
				<button class="btn btn-sm" disabled={pageNo >= pages} onclick={() => go(pageNo + 1)} aria-label={t('Next page')}><ChevronRight size={13} /></button>
			</div>
		</div>
	{/if}
</div>
