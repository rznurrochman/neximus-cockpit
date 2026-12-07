<script lang="ts">
	// Cloudflare zones of one account: full record editor, conflicts, bulk edits, BIND import/export, history (phase 12, F7).
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { date } from '#lib/format.ts';
	import { CF_RECORD_TYPES, type CfZone, type CfRecordFull, type CfConflict, type CfHistoryEntry, type CfBulkOp } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import RecordDialog from '#lib/components/dns/RecordDialog.svelte';
	import ImportDialog from '#lib/components/dns/ImportDialog.svelte';
	import { Plus, Globe, Pencil, Trash2, RefreshCw, Download, Upload, TriangleAlert, CloudOff, Cloud, Timer, History, CircleAlert } from '@lucide/svelte';

	const id = $derived(Number(page.params.id));
	let zones = $state<CfZone[] | null>(null);
	let zone = $state<CfZone | null>(null);
	let records = $state<CfRecordFull[] | null>(null);
	let conflicts = $state<CfConflict[]>([]);
	let history = $state<CfHistoryEntry[] | null>(null);
	let tab = $state<'records' | 'history'>('records');
	let recOpen = $state(false);
	let editing = $state<CfRecordFull | null>(null);
	let importOpen = $state(false);
	let zoneOpen = $state(false);
	let newZone = $state('');
	const ro = $derived(session.readOnly);

	async function loadZones() {
		try {
			zones = await api.cloudflare.zones(id);
			if (!zone && zones.length) {
				const want = page.url.searchParams.get('zone');
				selectZone(zones.find((z) => z.name === want || z.id === want) ?? zones[0]);
			}
		} catch (e) {
			toasts.error(e);
			zones = [];
		}
	}
	async function loadRecords() {
		const z = zone;
		if (!z) return;
		try {
			const [r, c] = await Promise.all([api.cloudflare.recordsFull(id, z.id), api.cloudflare.conflicts(id, z.id).catch(() => [] as CfConflict[])]);
			if (zone?.id !== z.id) return;
			records = r;
			conflicts = c;
		} catch (e) {
			toasts.error(e);
			records = [];
		}
	}
	async function loadHistory() {
		const z = zone;
		if (!z) return;
		history = null;
		try {
			history = await api.cloudflare.history(id, z.id);
		} catch (e) {
			toasts.error(e);
			history = [];
		}
	}
	function selectZone(z: CfZone) {
		zone = z;
		records = null;
		conflicts = [];
		history = null;
		loadRecords();
		if (tab === 'history') loadHistory();
	}
	onMount(loadZones);
	$effect(() => {
		if (tab === 'history' && zone && history === null) loadHistory();
	});

	function edit(rec: CfRecordFull | null) {
		editing = rec;
		recOpen = true;
	}
	async function remove(rec: CfRecordFull) {
		if (!zone || !(await dialogs.confirm({ title: t('Delete {type} {name}?', { type: rec.type, name: rec.name }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.cloudflare.removeRecord(id, zone.id, rec.id);
			loadRecords();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function addZone(e: SubmitEvent) {
		e.preventDefault();
		try {
			const z = await api.cloudflare.addZone(id, newZone.trim());
			zoneOpen = false;
			newZone = '';
			toasts.ok(t('Zone added. Set the nameservers at your registrar: {v}', { v: z.name_servers?.join(', ') }));
			await loadZones();
			selectZone(z);
		} catch (err) {
			toasts.error(err);
		}
	}
	async function exportZone() {
		if (!zone) return;
		try {
			const text = await api.cloudflare.exportZone(id, zone.id);
			const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
			const a = document.createElement('a');
			a.href = url;
			a.download = `${zone.name}.zone`;
			document.body.appendChild(a);
			a.click();
			a.remove();
			setTimeout(() => URL.revokeObjectURL(url), 1000);
		} catch (e) {
			toasts.error(e);
		}
	}

	/** apply bulk ops in chunks of 200 (API limit) and report */
	async function runOps(ops: CfBulkOp[], label: string) {
		const z = zone;
		if (!z || !ops.length) return;
		let applied = 0;
		let failed = 0;
		const errs: string[] = [];
		try {
			for (let i = 0; i < ops.length; i += 200) {
				const r = await api.cloudflare.bulk(id, z.id, ops.slice(i, i + 200));
				applied += r.applied;
				failed += r.failed;
				for (const x of r.results) if (!x.ok && x.error) errs.push(x.error);
			}
			if (failed) toasts.push('error', t('{label}: {applied} done, {failed} failed — {err}', { label, applied, failed, err: errs[0] ?? '' }));
			else toasts.ok(t('{label}: {n} records', { label, n: applied }));
		} catch (e) {
			toasts.error(e);
		}
		loadRecords();
	}

	const PROXIABLE = ['A', 'AAAA', 'CNAME'];
	const proxiable = (r: CfRecordFull) => PROXIABLE.includes(r.type);
	const ttlText = (n: number) => (n === 1 ? t('Auto') : n >= 86400 && n % 86400 === 0 ? `${n / 86400}d` : n >= 3600 && n % 3600 === 0 ? `${n / 3600}h` : n >= 60 && n % 60 === 0 ? `${n / 60}m` : `${n}s`);
	const recWarn = (r: CfRecordFull) => [...(r.warnings ?? []), ...conflicts.filter((c) => c.ids.includes(r.id)).map((c) => c.message)].filter((v, i, a) => a.indexOf(v) === i);
	const hasError = (r: CfRecordFull) => conflicts.some((c) => c.level === 'error' && c.ids.includes(r.id));
	const shortName = (n: string) => (zone && n === zone.name ? '@' : zone && n.endsWith('.' + zone.name) ? n.slice(0, -zone.name.length - 1) : n);
	const contentText = (r: CfRecordFull) => (r.priority != null && (r.type === 'MX' || r.type === 'SRV') ? `${r.priority} ${r.content}` : r.content);

	const columns: Col<CfRecordFull>[] = [
		{ key: 'type', label: t('Type'), sort: (x) => x.type },
		{ key: 'name', label: t('Name'), sort: (x) => x.name },
		{ key: 'content', label: t('Content'), sort: (x) => x.content },
		{ key: 'proxied', label: t('Proxy'), sort: (x) => (proxiable(x) ? x.proxied : null) },
		{ key: 'ttl', label: t('TTL'), sort: (x) => x.ttl },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<CfRecordFull>[] = [
		{ key: 'type', label: t('Type'), options: CF_RECORD_TYPES.map((ty) => ({ value: ty, label: ty, test: (x: CfRecordFull) => x.type === ty })) },
		{
			key: 'proxied',
			label: t('Proxy'),
			options: [
				{ value: 'on', label: t('Proxied'), test: (x) => !!x.proxied },
				{ value: 'off', label: t('DNS only'), test: (x) => !x.proxied }
			]
		},
		{ key: 'warn', label: t('Warnings'), options: [{ value: 'yes', label: t('with warnings'), test: (x) => recWarn(x).length > 0 }] }
	];
	const bulk: BulkAction<CfRecordFull>[] = [
		{
			label: t('Proxy on'),
			icon: Cloud,
			show: (rows) => rows.some(proxiable),
			run: (rows) => runOps(rows.filter((r) => proxiable(r) && !r.proxied).map((r) => ({ op: 'patch', id: r.id, proxied: true })), t('Proxy on'))
		},
		{
			label: t('Proxy off'),
			icon: CloudOff,
			show: (rows) => rows.some(proxiable),
			run: (rows) => runOps(rows.filter((r) => proxiable(r) && r.proxied).map((r) => ({ op: 'patch', id: r.id, proxied: false })), t('Proxy off'))
		},
		{
			label: t('Set TTL'),
			icon: Timer,
			run: async (rows) => {
				const v = await dialogs.prompt({ title: t('TTL for {n} records', { n: rows.length }), label: t('Seconds (1 = automatic, 30–86400)'), value: '1', type: 'number' });
				if (v === null) return;
				const ttl = Number(v);
				if (!(ttl === 1 || (ttl >= 30 && ttl <= 86400))) {
					toasts.push('error', t('TTL: automatic or 30–86400 seconds.'));
					return;
				}
				// proxied records keep the automatic TTL
				await runOps(rows.filter((r) => !r.proxied).map((r) => ({ op: 'patch', id: r.id, ttl })), t('Set TTL'));
			}
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				if (!(await dialogs.confirm({ title: t('Delete {n} records?', { n: rows.length }), body: rows.slice(0, 8).map((r) => `${r.type} ${r.name}`).join('\n') + (rows.length > 8 ? '\n…' : ''), confirm: t('Delete'), danger: true }))) return;
				await runOps(rows.map((r) => ({ op: 'delete', id: r.id })), t('Delete'));
			}
		}
	];
</script>

<svelte:head><title>{t('DNS · Cockpit')}</title></svelte:head>

<PageHeader title={t('DNS zones')} subtitle={t('Cloudflare')} back="/cloudflare">
	{#snippet actions()}
		<button class="btn" onclick={() => (zoneOpen = true)} disabled={ro}><Plus size={15} /> {t('Add zone')}</button>
		<button class="btn btn-primary" onclick={() => edit(null)} disabled={!zone || ro}><Plus size={15} /> {t('Add record')}</button>
	{/snippet}
</PageHeader>

<div class="grid gap-3 lg:grid-cols-[240px_1fr]">
	<div class="card h-fit">
		<div class="card-head"><span class="card-title">{t('Zones')}</span><button class="btn btn-ghost btn-icon btn-sm" onclick={loadZones} title={t('Refresh')}><RefreshCw size={13} /></button></div>
		{#if zones === null}
			<Loading rows={3} />
		{:else}
			<ul class="max-h-[60dvh] overflow-y-auto p-1">
				{#each zones as z (z.id)}
					<li>
						<button class="flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px] {zone?.id === z.id ? 'bg-accent-500/10 font-medium text-accent-700 dark:text-accent-300' : 'hover:bg-zinc-100 dark:hover:bg-zinc-800'}" onclick={() => selectZone(z)}>
							<span class="truncate">{z.name}</span>
							{#if z.status !== 'active'}<span class="pill pill-amber">{z.status}</span>{/if}
						</button>
					</li>
				{:else}
					<li class="p-3 text-[13px] muted">{t('No zones on this account.')}</li>
				{/each}
			</ul>
		{/if}
	</div>

	<div class="card min-w-0">
		{#if !zone}
			<Empty icon={Globe} title={t('Select a zone')} />
		{:else}
			<div class="flex flex-wrap items-center gap-2 border-b border-zinc-200 px-2 dark:border-zinc-800/80">
				<div class="tabs flex-1">
					<button class="tab {tab === 'records' ? 'tab-active' : ''}" onclick={() => (tab = 'records')}>{t('Records')}{#if records}<span class="ml-1 muted tabular-nums">{records.length}</span>{/if}</button>
					<button class="tab {tab === 'history' ? 'tab-active' : ''}" onclick={() => (tab = 'history')}><History size={13} class="mr-1 inline" />{t('History')}</button>
				</div>
				<div class="flex gap-1.5 py-1.5">
					<button class="btn btn-sm" onclick={exportZone} title={t('Download the zone as a BIND file')}><Download size={13} /> {t('Export')}</button>
					<button class="btn btn-sm" onclick={() => (importOpen = true)} disabled={ro}><Upload size={13} /> {t('Import')}</button>
				</div>
			</div>
			{#if tab === 'records'}
				{#if conflicts.length}
					<div class="space-y-1 border-b border-zinc-200 p-3 dark:border-zinc-800/80">
						{#each conflicts as c, i (i)}
							<div class="flex items-start gap-2 text-[12.5px] {c.level === 'error' ? 'text-red-700 dark:text-red-300' : 'text-amber-700 dark:text-amber-300'}">
								{#if c.level === 'error'}<CircleAlert size={14} class="mt-0.5 shrink-0" />{:else}<TriangleAlert size={14} class="mt-0.5 shrink-0" />{/if}
								<span class="min-w-0 break-words"><span class="mono">{c.name}</span> — {c.message}</span>
							</div>
						{/each}
					</div>
				{/if}
				{#key zone.id}
					<DataTable
						key="cf-records"
						rows={records}
						rowId={(rec) => rec.id}
						{columns}
						{filters}
						bulk={ro ? [] : bulk}
						search={(rec) => [rec.name, rec.content, rec.type, rec.comment]}
						placeholder={t('Search name or content')}
						emptyTitle={t('No records')}
						emptyIcon={Globe}
						rowClass={(r) => (hasError(r) ? 'bg-red-500/5' : '')}
					>
						{#snippet toolbar()}
							<div class="font-medium">{zone?.name}</div>
							{#if zone && zone.status !== 'active'}<span class="text-xs muted">{t('Nameservers:')} {zone.name_servers.join(', ')}</span>{/if}
						{/snippet}
						{#snippet row(rec)}
							{@const w = recWarn(rec)}
							<td data-label={t('Type')}><span class="pill pill-zinc">{rec.type}</span></td>
							<td data-label={t('Name')} class="mono text-[12px] break-all">
								{shortName(rec.name)}
								{#if w.length}<span class="ml-1 inline-flex align-middle {hasError(rec) ? 'text-red-500' : 'text-amber-500'}" title={w.join('\n')}><TriangleAlert size={13} /></span>{/if}
								{#if rec.comment}<div class="font-sans text-[11px] muted">{rec.comment}</div>{/if}
							</td>
							<td data-label={t('Content')} class="mono max-w-xs text-[12px] break-all" title={rec.content}>{contentText(rec)}</td>
							<td data-label={t('Proxy')}>{#if proxiable(rec)}<span class="pill {rec.proxied ? 'pill-amber' : 'pill-zinc'}">{rec.proxied ? t('Proxied') : t('DNS only')}</span>{/if}</td>
							<td data-label={t('TTL')} class="muted tabular-nums">{ttlText(rec.ttl)}</td>
							<td class="cell-actions text-right whitespace-nowrap">
								{#if !ro}
									<button class="btn btn-ghost btn-icon btn-sm" title={t('Edit')} onclick={() => edit(rec)}><Pencil size={14} /></button>
									<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} onclick={() => remove(rec)}><Trash2 size={14} /></button>
								{/if}
							</td>
						{/snippet}
					</DataTable>
				{/key}
			{:else}
				{#if history === null}
					<Loading />
				{:else if !history.length}
					<Empty icon={History} title={t('No changes recorded')} text={t('Changes made through the panel appear here.')} />
				{:else}
					<div class="overflow-x-auto">
						<table class="tbl">
							<thead><tr><th>{t('Time')}</th><th>{t('User')}</th><th>{t('Action')}</th><th>{t('Record')}</th><th>{t('Detail')}</th></tr></thead>
							<tbody>
								{#each history as h, i (i)}
									<tr>
										<td data-label={t('Time')} class="whitespace-nowrap muted">{date(h.created_at)}</td>
										<td data-label={t('User')}>{h.username ?? '—'}</td>
										<td data-label={t('Action')}><span class="pill pill-zinc">{h.action}</span></td>
										<td data-label={t('Record')} class="mono text-[12px] break-all">{h.target}</td>
										<td data-label={t('Detail')} class="mono text-[12px] break-all muted">{h.detail}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		{/if}
	</div>
</div>

{#if zone}
	<RecordDialog bind:open={recOpen} cfId={id} zone={zone.id} zoneName={zone.name} record={editing} onsaved={loadRecords} />
	<ImportDialog bind:open={importOpen} cfId={id} zone={zone.id} zoneName={zone.name} ondone={loadRecords} />
{/if}

<Modal bind:open={zoneOpen} title={t('Add a zone to Cloudflare')} size="sm">
	<form id="zf" onsubmit={addZone}>
		<label class="label" for="zn">{t('Domain')}</label>
		<input id="zn" class="input mono" bind:value={newZone} placeholder={t('example.com')} required />
		<p class="hint">{t('Cloudflare gives two nameservers to set at your registrar.')}</p>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (zoneOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="zf">{t('Add zone')}</button>
	{/snippet}
</Modal>
