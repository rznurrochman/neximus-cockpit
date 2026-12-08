<script lang="ts">
	// Phase 12 F1: health center (admin) — what is not right on this server and how to fix it, OS security updates,
	// reboots (automatic at 03:00 WIB when one is needed) and the Redis migration.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Health, HealthCheck, HealthUpdates, RebootState } from '#lib/types.ts';
	import { ago, date, duration, wibTime } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import RedisMigrationCard from '#lib/components/health/RedisMigrationCard.svelte';
	import { RefreshCw, CircleCheck, CircleAlert, TriangleAlert, ArrowRight, Download, Power, X, Plus, Trash2, RotateCcw, ShieldCheck } from '@lucide/svelte';

	// RHEL / Arch port: the update mechanism of this server (unattended-upgrades, dnf-automatic, or check + notify only)
	type Mechanism = 'unattended' | 'dnf_automatic' | 'notify_only';
	type Updates = HealthUpdates & {
		mechanism?: Mechanism;
		pkg?: 'apt' | 'dnf' | 'pacman';
		family?: 'debian' | 'rhel' | 'arch';
		pattern_syntax?: 'regex' | 'glob';
		checked_at?: number | null;
		unattended: HealthUpdates['unattended'] & { missing?: string[] };
	};
	let h = $state<Health | null>(null);
	let upd = $state<Updates | null>(null);
	let rb = $state<RebootState | null>(null);
	let bl = $state<string[]>([]);
	let unattended = $state(true);
	let loading = $state(false);
	let saveErr = $state('');
	let loadErr = $state('');

	async function load() {
		loading = true;
		loadErr = '';
		try {
			const [a, u] = await Promise.all([api.health.get(), api.health.updates()]);
			h = a;
			upd = u as Updates;
			rb = u.reboot;
			bl = [...u.unattended.blacklist];
			unattended = u.unattended.enabled;
		} catch (e) {
			loadErr = errorText(e);
		} finally {
			loading = false;
		}
	}
	onMount(load);

	const GROUPS: [HealthCheck['group'], string][] = [
		['security', t('Security')],
		['reliability', t('Reliability')],
		['updates', t('Updates')],
		['setup', t('Setup')]
	];
	const order = { error: 0, warn: 1, ok: 2 } as const;
	const grouped = $derived(GROUPS.map(([g, l]) => [l, (h?.checks ?? []).filter((c) => c.group === g).sort((a, b) => order[a.level] - order[b.level])] as const).filter(([, c]) => c.length));
	const scoreColor = $derived(!h ? 'var(--muted)' : h.score >= 85 ? 'var(--green)' : h.score >= 70 ? 'var(--amber)' : 'var(--red)');
	const counts = $derived({ error: h?.checks.filter((c) => c.level === 'error').length ?? 0, warn: h?.checks.filter((c) => c.level === 'warn').length ?? 0 });

	async function fix(c: HealthCheck) {
		if (!c.fix) return;
		if ('href' in c.fix) return void (location.href = c.fix.href);
		if (c.fix.action === 'updates_run') return installNow();
		if (c.fix.action === 'reboot') return rebootNow();
		if (c.fix.action === 'redis_migrate') document.getElementById('redis')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
	}

	async function installNow() {
		const ok = await dialogs.confirm({
			title: t('Install security updates now?'),
			body:
				mech === 'dnf_automatic'
					? t('Runs dnf upgrade --security with the exclusions below. Mail, Redis and Docker are never restarted by package scripts.')
					: t('Runs unattended-upgrade with the exclusions below. Mail, Redis and Docker are never restarted by package scripts.'),
			confirm: t('Install')
		});
		if (!ok) return;
		await runJob(() => api.health.runUpdates(), t('Security updates'));
		load();
	}
	async function saveUpdates() {
		saveErr = '';
		try {
			upd = (await api.health.setUpdates({ enabled: unattended, blacklist: bl.map((x) => x.trim()).filter(Boolean) })) as Updates;
			bl = [...upd.unattended.blacklist];
			toasts.ok(t('Update policy saved'));
		} catch (e) {
			saveErr = errorText(e);
		}
	}
	async function saveReboot(patch: Partial<RebootState>) {
		if (!rb) return;
		try {
			rb = await api.health.setReboot({ auto_enabled: patch.auto_enabled ?? rb.auto_enabled, time: patch.time ?? rb.time });
			toasts.ok(t('Reboot settings saved'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function rebootNow() {
		const v = await dialogs.prompt({
			title: t('Reboot the server'),
			label: t('Type "reboot" to confirm. Every website, mail and container stops for 1–2 minutes; it starts in 5 minutes and can be cancelled until then.'),
			placeholder: 'reboot',
			confirm: t('Reboot in 5 minutes')
		});
		if (v === null) return;
		if (v.trim() !== 'reboot') return toasts.push('error', t('Not confirmed: type reboot exactly.'));
		try {
			const r = await api.health.rebootNow(5);
			toasts.ok(t('Reboot scheduled for {d}', { d: wibTime(r.scheduled_at) }));
			rb = await api.health.reboot();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function cancelReboot() {
		try {
			await api.health.cancelReboot();
			toasts.ok(t('Reboot cancelled'));
			rb = await api.health.reboot();
		} catch (e) {
			toasts.error(e);
		}
	}
	const mech = $derived<Mechanism>(upd?.mechanism ?? 'unattended');
	const notifyOnly = $derived(mech === 'notify_only');
	const busyText = $derived({ apt: t('apt is busy right now'), dnf: t('dnf is busy right now'), pacman: t('pacman is busy right now') }[upd?.pkg ?? 'apt']);
	async function installChecker() {
		saveErr = '';
		try {
			upd = (await api.health.setUpdates({ enabled: true, blacklist: [] })) as Updates;
			toasts.ok(t('Update check installed'));
		} catch (e) {
			saveErr = errorText(e);
		}
	}
	const lastLabel = (s: string) => ({ done: t('done'), failed: t('failed'), postponed: t('postponed'), skipped: t('skipped') })[s] ?? s;
</script>

<svelte:head><title>{t('Health · Cockpit')}</title></svelte:head>

<PageHeader title={t('Health center')} subtitle={t('What needs attention on this server')}>
	{#snippet actions()}<button class="btn" onclick={load} disabled={loading}><RefreshCw size={15} class={loading ? 'animate-spin' : ''} /> {t('Check again')}</button>{/snippet}
</PageHeader>

{#if loadErr && !h}
	<div class="card mb-3 flex items-start gap-2 p-4 text-[13px]" role="alert"><CircleAlert size={16} class="mt-0.5 shrink-0 text-[var(--red)]" /><div><div class="font-medium">{t('The health check could not run')}</div><div class="muted break-words">{loadErr}</div></div></div>
{/if}

<div class="grid grid-cols-1 gap-3 lg:grid-cols-3">
	<div class="card flex items-center gap-4 p-4">
		<div class="score" style="--c: {scoreColor}; --p: {h?.score ?? 0}" role="img" aria-label={t('Health score {n} of 100', { n: h?.score ?? 0 })}>
			<span class="font-mono text-[26px] font-bold">{h?.score ?? '—'}</span>
		</div>
		<div class="min-w-0 space-y-1 text-[13px]">
			<div class="font-semibold">{t('Health score')}</div>
			{#if h}
				<div class="flex flex-wrap gap-1.5">
					{#if counts.error}<span class="pill pill-red">{t('{n} problems', { n: counts.error })}</span>{/if}
					{#if counts.warn}<span class="pill pill-amber">{t('{n} warnings', { n: counts.warn })}</span>{/if}
					{#if !counts.error && !counts.warn}<span class="pill pill-green">{t('All good')}</span>{/if}
				</div>
				<div class="muted">{t('Uptime {d}', { d: duration(h.server.uptime_s) })} · {t('checked {d}', { d: ago(h.generated_at) })}</div>
			{:else if loading}
				<div class="skeleton h-10 w-40"></div>
			{/if}
		</div>
	</div>

	<div class="card space-y-2 p-4 lg:col-span-2" aria-label={t('Reboot')}>
		<div class="flex items-center justify-between gap-2">
			<div class="card-title flex items-center gap-1.5"><Power size={15} class="muted" />{t('Reboot')}</div>
			{#if rb}<span class="pill {rb.required ? 'pill-amber' : 'pill-green'}">{rb.required ? t('reboot needed') : t('not needed')}</span>{/if}
		</div>
		{#if rb}
			{#if rb.required}<p class="text-[13px]">{t('Updated packages wait for a reboot')}: <span class="font-mono text-[12px]">{rb.packages.join(', ') || '—'}</span></p>{/if}
			{#if rb.scheduled_at}
				<div class="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[13px]" role="status">
					<span>{t('Reboot scheduled for {d}', { d: wibTime(rb.scheduled_at) })}</span>
					<button class="btn btn-sm ml-auto" onclick={cancelReboot} disabled={session.readOnly}><X size={14} /> {t('Cancel')}</button>
				</div>
			{/if}
			<div class="flex flex-wrap items-end gap-3">
				<Toggle checked={rb.auto_enabled} label={t('Automatic reboot when needed')} hint={upd?.pkg && upd.pkg !== 'apt' ? t('Only when a reboot is required; postponed while a backup, restore or package job runs. Telegram before and after.') : t('Only when a reboot is required; postponed while a backup, restore, Redis migration or apt runs. Telegram before and after.')} disabled={session.readOnly} onchange={(v: boolean) => saveReboot({ auto_enabled: v })} />
				<div>
					<label class="label" for="rbt">{t('At (WIB)')}</label>
					<input id="rbt" class="input h-8 w-28 font-mono" type="time" value={rb.time} disabled={session.readOnly || !rb.auto_enabled} onchange={(e) => saveReboot({ time: e.currentTarget.value })} />
				</div>
				<button class="btn btn-sm ml-auto" onclick={rebootNow} disabled={session.readOnly || !!rb.scheduled_at}><Power size={14} /> {t('Reboot now…')}</button>
			</div>
			{#if rb.last}<p class="hint">{t('Last automatic reboot: {s} · {d}', { s: lastLabel(rb.last.status), d: date(rb.last.at) })}{rb.last.detail ? ` · ${rb.last.detail}` : ''}</p>{/if}
		{:else if loading}
			<div class="skeleton h-20"></div>
		{:else}
			<p class="text-[13px] muted">—</p>
		{/if}
	</div>
</div>

<div class="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
	{#each grouped as [label, checks] (label)}
		<div class="card">
			<div class="card-head"><span class="card-title">{label}</span></div>
			<ul class="divide-y" style="border-color: var(--border)">
				{#each checks as c (c.id)}
					<li class="flex items-start gap-3 px-4 py-2.5 text-[13px]">
						{#if c.level === 'ok'}<CircleCheck size={16} class="mt-0.5 shrink-0 text-[var(--green)]" />{:else if c.level === 'warn'}<TriangleAlert size={16} class="mt-0.5 shrink-0 text-[var(--amber)]" />{:else}<CircleAlert size={16} class="mt-0.5 shrink-0 text-[var(--red)]" />{/if}
						<div class="min-w-0 flex-1">
							<div class="font-medium">{c.title}</div>
							{#if c.detail}<div class="text-[12.5px] muted break-words">{c.detail}</div>{/if}
						</div>
						{#if c.fix && c.level !== 'ok'}
							<button class="btn btn-sm shrink-0" onclick={() => fix(c)} disabled={session.readOnly && !('href' in c.fix)}>{t('Fix')} <ArrowRight size={13} /></button>
						{/if}
					</li>
				{/each}
			</ul>
		</div>
	{:else}
		{#if !h && loading}<div class="card p-4 lg:col-span-2"><div class="skeleton h-40"></div></div>{/if}
	{/each}
</div>

<div class="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
	<div class="card space-y-3 p-4">
		<div class="flex items-center justify-between gap-2">
			<div class="card-title flex items-center gap-1.5"><ShieldCheck size={15} class="muted" />{t('Security updates')}</div>
			{#if upd}<span class="pill {upd.pending.filter((p) => p.security).length ? 'pill-amber' : 'pill-green'}">{t('{n} pending', { n: upd.pending.filter((p) => p.security).length })}</span>{/if}
		</div>
		{#if upd}
			{#if notifyOnly}
				<p class="text-[13px]">
					{upd.family === 'arch'
						? t('Arch Linux is a rolling release: updates are checked every few hours and reported (security fixes first), never installed automatically. Upgrade the whole system from Services when convenient.')
						: t('CentOS Stream publishes no security errata: updates are checked and reported, never installed automatically. Upgrade from Services → Packages.')}
				</p>
				{#if upd.checked_at}<p class="hint">{t('Last check {d}', { d: ago(upd.checked_at) })}</p>{/if}
				{#if upd.unattended.missing?.length}
					<p class="text-[13px] text-[var(--amber)]">{t('The update check needs: {p}', { p: upd.unattended.missing.join(', ') })}</p>
					{#if saveErr}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{saveErr}</div>{/if}
					<div class="flex justify-end">
						<button class="btn btn-primary" onclick={installChecker} disabled={session.readOnly || upd.apt_busy} title={upd.family === 'arch' ? t('Installed with pacman -Syu (a full system upgrade).') : ''}><Download size={15} /> {t('Install the update check')}</button>
					</div>
				{/if}
			{:else}
				{#if !upd.unattended.installed}<p class="text-[13px] text-[var(--amber)]">{mech === 'dnf_automatic' ? t('dnf-automatic is not installed: switching the automatic updates on installs it.') : t('unattended-upgrades is not installed.')}</p>{/if}
				<Toggle bind:checked={unattended} label={t('Install security updates automatically')} hint={t('Every day; the packages matching the exclusions below are left for a manual update.')} disabled={session.readOnly} />
				<div>
					<span class="label">{upd.pattern_syntax === 'glob' ? t('Excluded packages (dnf patterns, e.g. nginx*)') : t('Excluded packages (regular expressions)')}</span>
					<ul class="space-y-1">
						{#each bl as _, i (i)}
							<li class="flex gap-1.5">
								<input class="input h-8 min-w-0 flex-1 font-mono text-[12px]" bind:value={bl[i]} aria-label={t('Pattern')} maxlength="100" />
								<button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label={t('Remove')} onclick={() => (bl = bl.filter((__, j) => j !== i))}><Trash2 size={14} /></button>
							</li>
						{/each}
					</ul>
					<div class="mt-2 flex flex-wrap gap-2">
						<button type="button" class="btn btn-sm" onclick={() => (bl = [...bl, ''])}><Plus size={14} /> {t('Add')}</button>
						<button type="button" class="btn btn-sm" onclick={() => (bl = [...upd!.unattended.default_blacklist])}><RotateCcw size={14} /> {t('Default (docker, mariadb, mail, nginx, redis)')}</button>
					</div>
				</div>
				{#if saveErr}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{saveErr}</div>{/if}
				<div class="flex flex-wrap justify-end gap-2">
					<button class="btn" onclick={installNow} disabled={session.readOnly || upd.apt_busy} title={upd.apt_busy ? busyText : ''}><Download size={15} /> {t('Install security updates now')}</button>
					<button class="btn btn-primary" onclick={saveUpdates} disabled={session.readOnly}>{t('Save')}</button>
				</div>
			{/if}
		{:else if loading}
			<div class="skeleton h-40"></div>
		{:else}
			<p class="text-[13px] muted">—</p>
		{/if}
	</div>

	<div class="card">
		<div class="card-head"><span class="card-title">{t('Pending updates')}</span></div>
		<div class="max-h-[420px] overflow-auto">
			<table class="tbl">
				<thead><tr><th>{t('Package')}</th><th>{t('Version')}</th><th>{t('Type')}</th></tr></thead>
				<tbody>
					{#each upd?.pending ?? [] as p (p.package)}
						<tr>
							<td data-label={t('Package')} class="font-mono text-[12px]">{p.package}</td>
							<td data-label={t('Version')} class="font-mono text-[12px]">{p.version}</td>
							<td data-label={t('Type')}>
								{#if p.held}<span class="pill pill-amber" title={t('Excluded from automatic updates: update it by hand when convenient.')}>{t('manual')}</span>{:else if p.security}<span class="pill pill-red">{t('security')}</span>{:else}<span class="pill pill-zinc">{t('regular')}</span>{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="3" class="muted">{upd ? t('Everything is up to date.') : loading ? '…' : '—'}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</div>
</div>

<div class="mt-3"><RedisMigrationCard /></div>

<style>
	.score {
		flex: none;
		display: grid;
		place-items: center;
		width: 92px;
		height: 92px;
		border-radius: 50%;
		background:
			radial-gradient(closest-side, var(--surface) 78%, transparent 79% 100%),
			conic-gradient(var(--c) calc(var(--p) * 1%), var(--border) 0);
	}
</style>
