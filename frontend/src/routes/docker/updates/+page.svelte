<script lang="ts">
	// Phase 12 F11: image update checks (daily), manual updates with automatic rollback, update history, Trivy scans, registries.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DockerUpdateSettings, ImageUpdate, Stack, TrivyStatus, UpdateRun } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { statusLabel, statusPill, statusHint, sevPill, shortDigest, canUpdate, canScan, vulnTotal, targetsOf, atLeast, WEEKDAYS } from '#lib/imgupd.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import UpdateDialog from '#lib/components/docker/UpdateDialog.svelte';
	import VulnDialog from '#lib/components/docker/VulnDialog.svelte';
	import RollbacksDialog from '#lib/components/docker/RollbacksDialog.svelte';
	import TrivyCard from '#lib/components/docker/TrivyCard.svelte';
	import RegistriesCard from '#lib/components/docker/RegistriesCard.svelte';
	import { RefreshCw, Download, ScanSearch, History, PackageCheck, Box, Layers, Save, ShieldAlert } from '@lucide/svelte';

	type View = 'images' | 'runs' | 'security' | 'settings';
	const views: View[] = ['images', 'runs', 'security', 'settings'];
	let view = $state<View>(views.includes(page.url.searchParams.get('view') as View) ? (page.url.searchParams.get('view') as View) : 'images');

	let list = $state<ImageUpdate[] | null>(null);
	let stacks = $state<Stack[]>([]);
	let runs = $state<UpdateRun[] | null>(null);
	let trivy = $state<TrivyStatus | null>(null);
	let settings = $state<DockerUpdateSettings | null>(null);
	let checking = $state(false);
	let savingSettings = $state(false);

	let updOpen = $state(false);
	let updItems = $state<ImageUpdate[]>([]);
	let vulnOpen = $state(false);
	let vulnFor = $state<ImageUpdate | null>(null);
	let rbOpen = $state(false);
	let rb = $state<{ kind: 'container' | 'stack'; target: string; stackId: number; can: boolean }>({ kind: 'container', target: '', stackId: 0, can: false });

	async function load() {
		try {
			const [l, s] = await Promise.all([api.dockerUpdates.list(), api.docker.stacks().catch(() => [] as Stack[])]);
			list = l;
			stacks = s;
		} catch (e) {
			toasts.error(e);
			list ??= [];
		}
	}
	async function loadRuns() {
		try {
			runs = await api.dockerUpdates.runs();
		} catch (e) {
			toasts.error(e);
			runs = [];
		}
	}
	async function loadTrivy() {
		try {
			trivy = await api.dockerUpdates.trivy();
		} catch {
			trivy = null;
		}
	}
	async function loadSettings() {
		if (!session.isAdmin) return;
		try {
			settings = await api.dockerUpdates.settings();
		} catch (e) {
			toasts.error(e);
		}
	}
	onMount(() => {
		load();
		loadRuns();
		loadTrivy();
		loadSettings();
	});

	function setView(v: View) {
		view = v;
		const u = new URL(page.url.href);
		if (v === 'images') u.searchParams.delete('view');
		else u.searchParams.set('view', v);
		goto(u.pathname + u.search, { replaceState: true }).catch(() => {});
	}

	async function check(images?: string[]) {
		checking = true;
		await runJob(() => api.dockerUpdates.check(images), t('Check image updates'));
		checking = false;
		load();
	}
	function update(items: ImageUpdate[]) {
		updItems = items;
		updOpen = true;
	}
	function vulns(it: ImageUpdate) {
		vulnFor = it;
		vulnOpen = true;
	}
	function rollbacks(kind: 'container' | 'stack', target: string, stackId = 0, can = false) {
		rb = { kind, target, stackId, can };
		rbOpen = true;
	}
	function rollbacksOf(it: ImageUpdate) {
		const tg = targetsOf([it], stacks)[0];
		if (!tg) return;
		rollbacks(tg.kind, tg.name, tg.kind === 'stack' ? tg.id : 0, atLeast(tg.access, 'manager'));
	}
	async function saveSettings() {
		if (!settings) return;
		savingSettings = true;
		try {
			settings = await api.dockerUpdates.saveSettings($state.snapshot(settings));
			toasts.ok(t('Saved'));
		} catch (e) {
			toasts.error(e);
		} finally {
			savingSettings = false;
		}
	}

	const counts = $derived({
		updates: (list ?? []).filter((i) => i.status === 'update_available').length,
		local: (list ?? []).filter((i) => i.status === 'local_build').length,
		errors: (list ?? []).filter((i) => i.status === 'error' || i.status === 'rate_limited').length,
		critical: (list ?? []).reduce((n, i) => n + (i.scan?.critical ?? 0), 0)
	});
	const lastChecked = $derived(Math.max(0, ...(list ?? []).map((i) => i.checked_at ?? 0)));
	const ORDER = ['update_available', 'error', 'rate_limited', 'unchecked', 'up_to_date', 'pinned', 'local_build'];

	const columns: Col<ImageUpdate>[] = [
		{ key: 'image', label: t('Image'), sort: (i) => i.display },
		{ key: 'status', label: t('Status'), sort: (i) => ORDER.indexOf(i.status) },
		{ key: 'used', label: t('Used by'), sort: (i) => i.containers.length },
		{ key: 'vulns', label: t('Vulnerabilities'), sort: (i) => (i.scan ? i.scan.critical * 1e6 + i.scan.high * 1e3 + i.scan.medium : -1) },
		{ key: 'checked', label: t('Last check'), sort: (i) => i.checked_at ?? 0 },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<ImageUpdate>[] = [
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'update', label: t('Update available'), test: (i) => i.status === 'update_available' },
				{ value: 'ok', label: t('Up to date'), test: (i) => i.status === 'up_to_date' },
				{ value: 'local', label: t('Built locally'), test: (i) => i.status === 'local_build' || i.status === 'pinned' },
				{ value: 'error', label: t('Problems'), test: (i) => i.status === 'error' || i.status === 'rate_limited' }
			]
		},
		{
			key: 'vuln',
			label: t('Vulnerabilities'),
			options: [
				{ value: 'crit', label: t('Critical'), test: (i) => (i.scan?.critical ?? 0) > 0 },
				{ value: 'high', label: t('Critical or high'), test: (i) => (i.scan?.critical ?? 0) + (i.scan?.high ?? 0) > 0 },
				{ value: 'none', label: t('Not scanned'), test: (i) => !i.scan }
			]
		}
	];
	const bulk: BulkAction<ImageUpdate>[] = [
		{ label: t('Check now'), icon: RefreshCw, run: (rows) => check(rows.map((r) => r.image)) },
		{
			label: t('Update'),
			icon: Download,
			mutating: true,
			show: (rows) => rows.some((r) => r.status === 'update_available'),
			run: (rows) => {
				const ok = rows.filter(canUpdate);
				if (!ok.length) return toasts.push('error', t('None of the selected images has an update you may install.'));
				update(ok);
			}
		},
		{
			label: t('Scan'),
			icon: ScanSearch,
			mutating: true,
			run: async (rows) => {
				if (!trivy?.installed) return toasts.push('error', t('Install Trivy first (Security tab).'));
				await runBulk(rows, {
					label: t('Scan'),
					name: (r) => r.display,
					skip: (r) => (canScan(r) ? null : t('needs Operator access')),
					run: async (r) => {
						const { job_id } = await api.dockerUpdates.scan(r.image);
						return job_id;
					}
				});
				setTimeout(load, 4000);
			}
		}
	];

	const runCols: Col<UpdateRun>[] = [
		{ key: 'started', label: t('Started'), sort: (r) => r.started_at },
		{ key: 'target', label: t('Container / stack'), sort: (r) => r.target },
		{ key: 'action', label: t('Action'), sort: (r) => r.action ?? '' },
		{ key: 'status', label: t('Result'), sort: (r) => r.status },
		{ key: 'images', label: t('Image') },
		{ key: 'user', label: t('By'), sort: (r) => r.username ?? '' }
	];
	const runPill = (s: UpdateRun['status']) => ({ ok: 'pill-green', rolled_back: 'pill-amber', failed: 'pill-red', running: 'pill-blue pill-dot' })[s] ?? 'pill-zinc';
	const runLabel = (s: UpdateRun['status']) => ({ ok: t('Done'), rolled_back: t('Rolled back'), failed: t('Failed'), running: t('Running') })[s] ?? s;

	const stackHref = (name: string) => {
		const st = stacks.find((s) => s.name === name);
		return st ? `/docker/stacks/${st.id}` : '/docker/stacks';
	};
	const scanned = $derived((list ?? []).filter((i) => i.scan));
</script>

<svelte:head><title>{t('Image updates · Cockpit')}</title></svelte:head>

<PageHeader title={t('Image updates')} subtitle={t('Daily registry check, manual updates with automatic rollback, weekly vulnerability scan')}>
	{#snippet actions()}
		<button class="btn" onclick={() => (load(), loadRuns(), loadTrivy())} aria-label={t('Refresh')} title={t('Refresh')}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={() => check()} disabled={checking}><PackageCheck size={15} /> {t('Check now')}</button>
	{/snippet}
</PageHeader>

<div class="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
	{#each [[t('Updates available'), counts.updates, counts.updates ? 'text-[var(--amber)]' : ''], [t('Built locally'), counts.local, ''], [t('Check problems'), counts.errors, counts.errors ? 'text-[var(--red)]' : ''], [t('Critical CVEs'), counts.critical, counts.critical ? 'text-[var(--red)]' : '']] as [l, n, c] (l)}
		<div class="card px-4 py-3">
			<div class="font-mono text-[22px] font-bold {c}">{list ? n : '—'}</div>
			<div class="text-[12px] muted">{l}</div>
		</div>
	{/each}
</div>

<div class="tabs mb-3">
	<button class="tab {view === 'images' ? 'tab-active' : ''}" onclick={() => setView('images')}>{t('Images')}</button>
	<button class="tab {view === 'runs' ? 'tab-active' : ''}" onclick={() => setView('runs')}>{t('History')}</button>
	<button class="tab {view === 'security' ? 'tab-active' : ''}" onclick={() => setView('security')}>{t('Security')}</button>
	<button class="tab {view === 'settings' ? 'tab-active' : ''}" onclick={() => setView('settings')}>{t('Settings')}</button>
</div>

{#if view === 'images'}
	<div class="card">
		<DataTable key="img-updates" rows={list} rowId={(i) => i.image} {columns} {filters} {bulk} defaultSort={{ key: 'status', dir: 'asc' }} search={(i) => [i.display, i.image, ...i.containers.map((c) => c.name), ...i.containers.map((c) => c.stack)]} placeholder={t('Search image or container')}>
			{#snippet toolbar()}<span class="text-xs muted">{lastChecked ? t('Last check {when}', { when: ago(lastChecked) }) : t('Not checked yet')}</span>{/snippet}
			{#snippet empty()}<Empty icon={PackageCheck} title={t('No images in use')} text={t('Images of your containers appear here after the first check.')} />{/snippet}
			{#snippet row(i)}
				<td data-label={t('Image')} class="max-w-[22rem]">
					<div class="truncate font-mono text-[12.5px] font-medium" title={i.image}>{i.display}</div>
					<div class="font-mono text-[11px] muted">{shortDigest(i.local_digest ?? i.local_id)}{#if i.status === 'update_available'} → {shortDigest(i.remote_digest)}{/if}</div>
				</td>
				<td data-label={t('Status')}>
					<span class="pill {statusPill(i.status)}" title={i.error ?? statusHint(i.status)}>{statusLabel(i.status)}</span>
					{#if i.error}<div class="mt-0.5 max-w-[16rem] truncate text-[11px] text-[var(--red)]" title={i.error}>{i.error}</div>{/if}
				</td>
				<td data-label={t('Used by')}>
					<div class="flex max-w-[18rem] flex-wrap gap-1">
						{#each i.containers.slice(0, 4) as c (c.name)}
							<a class="pill pill-zinc inline-flex items-center gap-1" href={c.stack ? stackHref(c.stack) : `/docker/containers/${encodeURIComponent(c.name)}`} title={c.owner ?? ''}>
								{#if c.stack}<Layers size={11} />{c.stack}{c.service ? '/' + c.service : ''}{:else}<Box size={11} />{c.name}{/if}
							</a>
						{/each}
						{#if i.containers.length > 4}<span class="text-xs muted">+{i.containers.length - 4}</span>{/if}
					</div>
				</td>
				<td data-label={t('Vulnerabilities')}>
					{#if i.scan}
						<button class="flex flex-wrap items-center gap-1" onclick={() => vulns(i)} title={t('Scanned {when}', { when: date(i.scan.scanned_at) })}>
							{#if vulnTotal(i.scan) === 0}<span class="pill pill-green">{t('None')}</span>{/if}
							{#if i.scan.critical}<span class="pill {sevPill('CRITICAL')}">C {i.scan.critical}</span>{/if}
							{#if i.scan.high}<span class="pill {sevPill('HIGH')}">H {i.scan.high}</span>{/if}
							{#if i.scan.medium}<span class="pill {sevPill('MEDIUM')}">M {i.scan.medium}</span>{/if}
							{#if i.scan.low}<span class="pill {sevPill('LOW')}">L {i.scan.low}</span>{/if}
						</button>
					{:else}<button class="text-xs muted hover:underline" onclick={() => vulns(i)}>{t('Not scanned')}</button>{/if}
				</td>
				<td data-label={t('Last check')} class="whitespace-nowrap muted">{i.checked_at ? ago(i.checked_at) : '—'}</td>
				<td class="cell-actions whitespace-nowrap text-right">
					{#if i.status === 'update_available'}<button class="btn btn-sm btn-primary" onclick={() => update([i])} disabled={!canUpdate(i)} title={canUpdate(i) ? '' : t('Updating needs Manager access.')}><Download size={13} /> {t('Update')}</button>{/if}
					<button class="btn btn-ghost btn-icon btn-sm" onclick={() => vulns(i)} title={t('Vulnerabilities')} aria-label={t('Vulnerabilities')}><ShieldAlert size={14} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" onclick={() => rollbacksOf(i)} title={t('Previous versions')} aria-label={t('Previous versions')}><History size={14} /></button>
				</td>
			{/snippet}
		</DataTable>
	</div>
	<p class="hint mt-2">{t('Images built on this server have no registry to compare with. Updates are always started by hand; the daily check only notifies.')}</p>
{:else if view === 'runs'}
	<div class="card">
		<DataTable key="img-runs" rows={runs} rowId={(r) => r.id} columns={runCols} search={(r) => [r.target, r.username, r.error, r.old_image, r.new_image]} placeholder={t('Search container or stack')} defaultSort={{ key: 'started', dir: 'desc' }}
			filters={[{ key: 'st', label: t('Result'), options: (['ok', 'rolled_back', 'failed', 'running'] as const).map((s) => ({ value: s, label: runLabel(s), test: (r: UpdateRun) => r.status === s })) }]}>
			{#snippet toolbar()}<button class="btn btn-ghost btn-icon btn-sm" onclick={loadRuns} aria-label={t('Refresh')}><RefreshCw size={14} /></button>{/snippet}
			{#snippet empty()}<Empty icon={History} title={t('No updates yet')} text={t('Updates and rollbacks started here or from a container page are listed with their result.')} />{/snippet}
			{#snippet row(r)}
				<td data-label={t('Started')} class="whitespace-nowrap" title={date(r.started_at)}>{ago(r.started_at)}{#if r.finished_at}<div class="text-[11px] muted">{Math.max(0, r.finished_at - r.started_at)} s</div>{/if}</td>
				<td data-label={t('Container / stack')}>
					<span class="inline-flex items-center gap-1 font-medium">{#if r.kind === 'stack'}<Layers size={12} class="muted" />{:else}<Box size={12} class="muted" />{/if}{r.target}</span>
				</td>
				<td data-label={t('Action')}>{r.action === 'rollback' ? t('Rollback') : t('Update')}</td>
				<td data-label={t('Result')}>
					<span class="pill {runPill(r.status)}">{runLabel(r.status)}</span>
					{#if r.error}<div class="mt-0.5 max-w-[22rem] text-[11.5px] text-[var(--red)]">{r.error}</div>{/if}
				</td>
				<td data-label={t('Image')} class="font-mono text-[11.5px] muted">{shortDigest(r.old_image)} → {shortDigest(r.new_image)}{#if r.rollback_tag}<div class="truncate" title={r.rollback_tag}>{t('saved as {tag}', { tag: r.rollback_tag })}</div>{/if}</td>
				<td data-label={t('By')} class="muted">{r.username ?? '—'}</td>
			{/snippet}
		</DataTable>
	</div>
{:else if view === 'security'}
	<div class="grid gap-3 lg:grid-cols-[360px_1fr]">
		<TrivyCard status={trivy} onchange={() => (loadTrivy(), load())} />
		<div class="card">
			<div class="card-head"><span class="card-title">{t('Scanned images')}</span></div>
			{#if !scanned.length}
				<p class="p-4 text-[13px] muted">{trivy?.installed ? t('No image scanned yet. Scan from the Images tab or wait for the weekly scan.') : t('Install Trivy to scan images.')}</p>
			{:else}
				<ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
					{#each [...scanned].sort((a, b) => (b.scan?.critical ?? 0) - (a.scan?.critical ?? 0) || (b.scan?.high ?? 0) - (a.scan?.high ?? 0)) as i (i.image)}
						<li>
							<button class="flex w-full flex-wrap items-center gap-2 px-4 py-2.5 text-left text-[13px] hover:bg-zinc-50 dark:hover:bg-white/[.03]" onclick={() => vulns(i)}>
								<span class="min-w-0 flex-1 truncate font-mono">{i.display}</span>
								{#each [['CRITICAL', i.scan?.critical], ['HIGH', i.scan?.high], ['MEDIUM', i.scan?.medium], ['LOW', i.scan?.low]] as [s, n] (s)}
									<span class="pill {n ? sevPill(String(s)) : 'pill-zinc'} font-mono">{String(s)[0]} {n ?? 0}</span>
								{/each}
								<span class="text-xs muted">{ago(i.scan?.scanned_at)}</span>
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</div>
{:else}
	<div class="grid gap-3 lg:grid-cols-2">
		{#if session.isAdmin}
			<div class="card">
				<div class="card-head"><span class="card-title">{t('Schedule')}</span></div>
				{#if settings}
					<div class="space-y-4 p-4">
						<div class="flex flex-wrap items-end gap-3">
							<Toggle bind:checked={settings.check_enabled} label={t('Daily update check')} hint={t('Compares every image in use with its registry (no download).')} />
							<div>
								<label class="label" for="ct">{t('Time (WIB)')}</label>
								<input id="ct" class="input w-28" type="time" bind:value={settings.check_time} disabled={!settings.check_enabled} />
							</div>
						</div>
						<div class="flex flex-wrap items-end gap-3">
							<Toggle bind:checked={settings.scan_enabled} label={t('Weekly vulnerability scan')} hint={t('Updates the Trivy database, then scans every image in use, one at a time.')} />
							<div>
								<label class="label" for="sw">{t('Day')}</label>
								<select id="sw" class="select w-36" bind:value={settings.scan_weekday} disabled={!settings.scan_enabled}>
									{#each WEEKDAYS() as d, n (n)}<option value={n}>{d}</option>{/each}
								</select>
							</div>
							<div>
								<label class="label" for="st">{t('Time (WIB)')}</label>
								<input id="st" class="input w-28" type="time" bind:value={settings.scan_time} disabled={!settings.scan_enabled} />
							</div>
						</div>
						<Toggle bind:checked={settings.notify} label={t('Telegram notifications')} hint={t('One message per daily check listing new updates, and one per weekly scan when critical vulnerabilities appear.')} />
						<div class="flex justify-end"><button class="btn btn-primary" onclick={saveSettings} disabled={savingSettings || session.readOnly}><Save size={15} /> {t('Save')}</button></div>
					</div>
				{:else}<p class="p-4 text-[13px] muted">{t('Loading…')}</p>{/if}
			</div>
		{/if}
		<RegistriesCard />
	</div>
{/if}

<UpdateDialog bind:open={updOpen} items={updItems} {stacks} ondone={() => (load(), loadRuns())} />
{#if vulnFor}<VulnDialog bind:open={vulnOpen} image={vulnFor.image} label={vulnFor.display} canScan={canScan(vulnFor)} trivyInstalled={!!trivy?.installed} onscanned={load} />{/if}
<RollbacksDialog bind:open={rbOpen} kind={rb.kind} target={rb.target} stackId={rb.stackId} canRollback={rb.can} ondone={() => (load(), loadRuns())} />
