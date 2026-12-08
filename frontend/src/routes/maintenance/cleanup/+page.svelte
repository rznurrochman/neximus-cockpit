<script lang="ts">
	// Phase 12 F14-A: disk cleanup assistant (admin). Scan → choose categories/items (each shows the exact command) → run.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, platformInfo } from '#lib/api.ts';
	import { toasts, dialogs, runJob, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { CleanupScan, CleanupSchedule } from '#lib/types.ts';
	import { bytes, date, ago } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { RefreshCw, Trash2, ChevronDown, ChevronRight, ShieldAlert, HardDrive, CalendarClock } from '@lucide/svelte';

	let scan = $state<CleanupScan | null>(null);
	let scanning = $state(false);
	let loadErr = $state('');
	let sel = $state<Set<string>>(new Set());
	let open = $state<Set<string>>(new Set());
	let sched = $state<CleanupSchedule | null>(null);
	const SAFE = ['journal', 'apt_cache', 'docker_dangling', 'rotated_logs'];
	// "apt_cache" is the package cache of this server's package manager (dnf, pacman on RHEL / Arch)
	let pkg = $state<'apt' | 'dnf' | 'pacman'>('apt');
	const fallbackLabel = (k: string) => (k === 'apt_cache' ? t('Package cache ({p})', { p: pkg }) : k);

	async function load() {
		scanning = true;
		loadErr = '';
		try {
			scan = await api.maintenance.cleanupScan();
			const s = new Set<string>();
			for (const c of scan.categories) if (c.default_selected) for (const i of c.items) s.add(i.id);
			sel = s;
		} catch (e) {
			loadErr = errorText(e);
		} finally {
			scanning = false;
		}
	}
	onMount(() => {
		load();
		api.maintenance.cleanupSchedule().then((s) => (sched = s)).catch(() => {});
		platformInfo().then((p) => (pkg = p.pkg)).catch(() => {});
	});

	const selectedBytes = $derived((scan?.categories ?? []).flatMap((c) => c.items).filter((i) => sel.has(i.id)).reduce((a, i) => a + i.bytes, 0));
	const risky = $derived((scan?.categories ?? []).filter((c) => !c.safe && c.items.some((i) => sel.has(i.id))));

	function toggleCat(id: string, on: boolean) {
		const c = scan!.categories.find((x) => x.id === id)!;
		const s = new Set(sel);
		for (const i of c.items) on ? s.add(i.id) : s.delete(i.id);
		sel = s;
	}
	function toggleItem(id: string) {
		const s = new Set(sel);
		s.has(id) ? s.delete(id) : s.add(id);
		sel = s;
	}
	function toggleOpen(id: string) {
		const s = new Set(open);
		s.has(id) ? s.delete(id) : s.add(id);
		open = s;
	}

	async function run() {
		if (!sel.size) return;
		const body = risky.length
			? t('This deletes {size}. These cannot be undone: {list}. Continue?', { size: bytes(selectedBytes), list: risky.map((c) => c.label).join(', ') })
			: t('This deletes {size}. Continue?', { size: bytes(selectedBytes) });
		if (!(await dialogs.confirm({ title: t('Clean up {n} items?', { n: sel.size }), body, confirm: t('Clean up'), danger: true }))) return;
		const job = await runJob(() => api.maintenance.cleanupRun([...sel]), t('Disk cleanup'));
		const r = job?.result as { freed_bytes?: number; failed?: { id: string; error: string }[] } | undefined;
		if (r?.freed_bytes != null) toasts.ok(t('Freed {size}', { size: bytes(r.freed_bytes) }));
		load();
	}
	async function saveSched() {
		if (!sched) return;
		try {
			sched = await api.maintenance.setCleanupSchedule(sched);
			toasts.ok(t('Schedule saved'));
		} catch (e) {
			toasts.push('error', errorText(e));
		}
	}
</script>

<svelte:head><title>{t('Disk cleanup · Cockpit')}</title></svelte:head>

<PageHeader title={t('Disk cleanup')} subtitle={t('Find what takes space and remove it safely')}>
	{#snippet actions()}<button class="btn" onclick={load} disabled={scanning}><RefreshCw size={15} class={scanning ? 'animate-spin' : ''} /> {t('Scan again')}</button>{/snippet}
</PageHeader>

<div class="grid grid-cols-1 gap-3 lg:grid-cols-3">
	<div class="space-y-3 lg:col-span-2">
		{#if !scan && loadErr}
			<div class="card p-4 text-[13px]" role="alert"><div class="font-medium">{t('The scan could not run')}</div><div class="muted break-words">{loadErr}</div></div>
		{:else if !scan}
			<div class="card p-4"><div class="skeleton h-48"></div></div>
		{:else}
			<div class="card flex flex-wrap items-center gap-3 p-4">
				<HardDrive size={18} class="muted" />
				<div class="text-[13px]">{t('Can be freed')}: <span class="font-mono font-semibold">{bytes(scan.total_bytes)}</span> · {t('selected')}: <span class="font-mono font-semibold">{bytes(selectedBytes)}</span></div>
				<span class="text-[12px] faint">{t('scanned {d}', { d: ago(scan.generated_at) })}</span>
				<button class="btn btn-danger ml-auto" onclick={run} disabled={!sel.size || session.readOnly}><Trash2 size={15} /> {t('Clean up selected')}</button>
			</div>
			{#each scan.categories as c (c.id)}
				{@const n = c.items.filter((i) => sel.has(i.id)).length}
				<div class="card">
					<div class="flex items-start gap-3 px-4 py-3">
						<input type="checkbox" class="checkbox mt-0.5" checked={c.items.length > 0 && n === c.items.length} indeterminate={n > 0 && n < c.items.length} disabled={!c.items.length} onchange={(e) => toggleCat(c.id, e.currentTarget.checked)} aria-label={c.label} />
						<button class="min-w-0 flex-1 text-left" onclick={() => toggleOpen(c.id)} aria-expanded={open.has(c.id)}>
							<div class="flex flex-wrap items-center gap-2 text-[13px] font-medium">
								{#if open.has(c.id)}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
								{c.label}
								{#if !c.safe}<span class="pill pill-amber" title={t('Cannot be undone')}><ShieldAlert size={11} /> {t('check first')}</span>{/if}
								{#if c.refuse_token}<span class="pill pill-zinc" title={t('Only from a signed-in session, not with an API token')}>{t('session only')}</span>{/if}
							</div>
							<div class="text-[12.5px] muted">{c.description}</div>
						</button>
						<span class="shrink-0 font-mono text-[13px]">{bytes(c.bytes)}</span>
					</div>
					{#if open.has(c.id)}
						<ul class="divide-y border-t" style="border-color: var(--border)">
							{#each c.items as i (i.id)}
								<li class="flex items-start gap-3 px-4 py-2 text-[12.5px]">
									<input type="checkbox" class="checkbox mt-0.5" checked={sel.has(i.id)} onchange={() => toggleItem(i.id)} aria-label={i.label} />
									<div class="min-w-0 flex-1">
										<div class="break-all">{i.label}</div>
										<code class="block break-all text-[11.5px] faint">{i.command}</code>
									</div>
									<span class="shrink-0 font-mono">{bytes(i.bytes)}</span>
								</li>
							{:else}
								<li class="px-4 py-2 text-[12.5px] muted">{t('Nothing to clean here.')}</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/each}
		{/if}
	</div>

	<div class="space-y-3">
		{#if sched}
			<div class="card space-y-3 p-4">
				<div class="card-title flex items-center gap-1.5"><CalendarClock size={15} class="muted" />{t('Automatic cleanup')}</div>
				<Toggle bind:checked={sched.enabled} label={t('Every day')} hint={t('Only safe categories; Telegram reports the freed space.')} disabled={session.readOnly} />
				<div>
					<label class="label" for="cst">{t('At (WIB)')}</label>
					<input id="cst" class="input h-8 w-28 font-mono" type="time" bind:value={sched.time} disabled={session.readOnly} />
				</div>
				<div class="flex flex-wrap gap-1.5">
					{#each SAFE as k (k)}
						{@const label = scan?.categories.find((c) => c.id === k)?.label ?? fallbackLabel(k)}
						<button type="button" class="chip {sched.items.includes(k) ? 'chip-on' : ''}" aria-pressed={sched.items.includes(k)} onclick={() => (sched!.items = sched!.items.includes(k) ? sched!.items.filter((x) => x !== k) : [...sched!.items, k])}>{label}</button>
					{/each}
				</div>
				<div class="flex justify-end"><button class="btn btn-primary btn-sm" onclick={saveSched} disabled={session.readOnly}>{t('Save')}</button></div>
			</div>
		{/if}
		{#if scan}
			<div class="card">
				<div class="card-head"><span class="card-title">{t('Largest files')}</span></div>
				<ul class="max-h-[360px] divide-y overflow-auto" style="border-color: var(--border)">
					{#each scan.largest_files.slice(0, 50) as f (f.path)}
						<li class="flex items-center gap-2 px-4 py-1.5 text-[12px]"><span class="min-w-0 flex-1 truncate font-mono" title="{f.path} · {date(f.mtime)}">{f.path}</span><span class="shrink-0 font-mono">{bytes(f.bytes)}</span></li>
					{:else}
						<li class="px-4 py-2 text-[12.5px] muted">—</li>
					{/each}
				</ul>
			</div>
			<div class="card space-y-2 p-4 text-[13px]">
				<div class="card-title">{t('Usage')}</div>
				<dl class="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1">
					<dt class="muted">{t('Docker images')}</dt><dd class="font-mono">{bytes(scan.docker.images_bytes)}</dd>
					<dt class="muted">{t('Docker build cache')}</dt><dd class="font-mono">{bytes(scan.docker.build_cache_bytes)}</dd>
					<dt class="muted">{t('Docker volumes')}</dt><dd class="font-mono">{bytes(scan.docker.volumes_bytes)}</dd>
					{#each scan.tenants as u (u.username)}<dt class="muted">{u.username}</dt><dd class="font-mono">{bytes(u.bytes)}</dd>{/each}
				</dl>
			</div>
		{/if}
	</div>
</div>
