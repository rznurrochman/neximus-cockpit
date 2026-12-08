<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk, keyed } from '#lib/bulk.svelte.ts';
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api, platformInfo } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { WafOverview, WafGlobal, WafEvent, ModsecStatus, PlatformFamily } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import ListEditor from '#lib/components/ListEditor.svelte';
	import BarChart from '#lib/components/BarChart.svelte';
	import TopList from '#lib/components/TopList.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import GeoCard from '#lib/components/security/GeoCard.svelte';
	import { Save, RefreshCw, Download, Ban, Shield } from '@lucide/svelte';

	let ov = $state<WafOverview | null>(null);
	let g = $state<WafGlobal | null>(null);
	let busy = $state(false);
	let events = $state<WafEvent[] | null>(null);
	let siteFilter = $state(page.url.searchParams.get('site') ?? '');
	// RHEL/Arch answers (agent security.rs): where the module comes from, nginx version lock, not available (EL10)
	type ModsecPlatform = ModsecStatus & { source?: 'build' | 'package'; held?: boolean; available?: boolean; unavailable_reason?: string };
	let family = $state<PlatformFamily>('debian');
	const ms = $derived(ov?.modsecurity as ModsecPlatform | undefined);

	async function load() {
		try {
			ov = await api.security.waf();
			g = $state.snapshot(ov.global);
		} catch (e) {
			toasts.error(e);
		}
	}
	async function loadEvents() {
		try {
			events = await api.security.events({ site: siteFilter.trim() || undefined, lines: 500 });
		} catch (e) {
			events = [];
			toasts.error(e);
		}
	}
	onMount(() => {
		load();
		loadEvents();
		platformInfo()
			.then((p) => (family = p.family))
			.catch(() => {});
		const timer = setInterval(loadEvents, 15000);
		return () => clearInterval(timer);
	});

	async function save() {
		if (!g) return;
		busy = true;
		try {
			ov = await api.security.saveWaf($state.snapshot(g));
			g = $state.snapshot(ov.global);
			toasts.ok(t('WAF settings applied'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function installModsec() {
		const ok = await dialogs.confirm({
			title: t('Install ModSecurity?'),
			body:
				family === 'arch'
					? t('Installs nginx-mod-modsecurity from the Arch repositories (pacman upgrades the whole system, as always on Arch) and downloads the OWASP Core Rule Set. nginx is tested before reload.')
					: family === 'rhel'
						? t('Builds the ModSecurity module for the installed nginx (libmodsecurity from EPEL) and downloads the OWASP Core Rule Set. nginx is then version-locked (dnf versionlock) until you rebuild. Takes a few minutes; nginx is tested before reload.')
						: t('Builds the ModSecurity module for the installed nginx and downloads the OWASP Core Rule Set. Takes a few minutes; nginx is tested before reload.'),
			confirm: t('Install')
		});
		if (!ok) return;
		await runJob(() => api.security.installModsec(), t('Install ModSecurity'));
		load();
	}

	async function ban(ip: string) {
		if (!(await dialogs.confirm({ title: t('Ban {ip}?', { ip }), body: t('Fail2ban blocks this address on every port (jail neximus-waf).'), confirm: t('Ban'), danger: true }))) return;
		try {
			await api.security.ban('neximus-waf', ip);
			toasts.ok(t('{ip} banned', { ip }));
		} catch (e) {
			toasts.error(e);
		}
	}

	const reasons = $derived([...new Set((events ?? []).map((e) => e.reason))].sort());
	type BoolKey = 'block_sqli' | 'block_xss' | 'block_traversal' | 'block_sensitive_files' | 'block_scanners' | 'block_rce';
	const groups: [BoolKey, string, string][] = [
		['block_sqli', t('SQL injection'), t('UNION SELECT, sleep(), stacked queries in the URL')],
		['block_xss', t('Cross-site scripting (XSS)'), t('<script>, javascript:, event handlers in the URL')],
		['block_traversal', t('Path traversal'), t('../ and encoded variants, /etc/passwd')],
		['block_sensitive_files', t('Sensitive files'), t('.env, .git, backups, database dumps, config copies')],
		['block_scanners', t('Scanners and bad bots'), t('sqlmap, nikto, masscan, zgrab and similar')],
		['block_rce', t('Remote code execution'), t('PHP in upload folders, shell commands and eval payloads')]
	];

	type Ev = WafEvent & { _k: string };
	const evRows = $derived(keyed(events ? events.slice(0, 500) : null, (e) => `${e.time}|${e.ip}|${e.method} ${e.uri}`));
	const evColumns: Col<Ev>[] = [
		{ key: 'time', label: t('Time'), sort: (e) => e.time },
		{ key: 'ip', label: 'IP', sort: (e) => e.ip },
		{ key: 'site', label: t('Site'), sort: (e) => e.site || e.host },
		{ key: 'request', label: t('Request'), sort: (e) => e.uri },
		{ key: 'reason', label: t('Reason'), sort: (e) => e.reason },
		{ key: 'status', label: t('Status'), sort: (e) => e.status },
		{ key: 'actions', label: '' }
	];
	const evFilters: Filter<Ev>[] = $derived([{ key: 'reason', label: t('Reason'), options: reasons.map((r) => ({ value: r, label: r, test: (e: Ev) => e.reason === r })) }]);
	const evBulk: BulkAction<Ev>[] = [
		{
			label: t('Ban IPs'),
			icon: Ban,
			danger: true,
			run: (rows) => {
				const ips = [...new Set(rows.map((e) => e.ip))];
				return runBulk(ips, { label: t('Ban'), name: (ip) => ip, confirm: true, run: (ip) => api.security.ban('neximus-waf', ip) });
			}
		}
	];
</script>

<svelte:head><title>WAF · Cockpit</title></svelte:head>

<PageHeader title="WAF" subtitle={t('Web application firewall for every website and proxy')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t('Refresh')}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={save} disabled={busy || !g}><Save size={15} /> {t('Save')}</button>
	{/snippet}
</PageHeader>

{#if !ov || !g}
	<Loading />
{:else}
	<div class="mb-3 grid gap-3 md:grid-cols-3">
		<div class="card p-4">
			<div class="text-xs muted">{t('Blocked today')}</div>
			<div class="text-2xl font-semibold tabular-nums">{ov.today.blocked.toLocaleString(i18n.locale)}</div>
			<div class="mt-2 h-24">
				<BarChart
					height={90}
					labels={ov.last_7_days.map((d) => new Date(d.day).toLocaleDateString(i18n.locale, { weekday: 'short' }))}
					stacks={[{ label: t('Blocked'), color: 'var(--red)', values: ov.last_7_days.map((d) => d.blocked) }]}
				/>
			</div>
		</div>
		<TopList title={t('Top reasons today')} items={ov.today.by_reason.map((r) => ({ key: r.reason, count: r.count }))} limit={6} />
		<TopList title={t('Top sites today')} items={ov.today.by_site.map((r) => ({ key: r.site, count: r.count }))} limit={6} />
	</div>

	<div class="mb-3 grid gap-3 lg:grid-cols-2">
		<div class="card">
			<div class="card-head"><span class="card-title">{t('Rule groups of the light WAF')}</span></div>
			<div class="space-y-3 p-4">
				{#each groups as [key, label, hint] (key)}
					<div class="flex items-start justify-between gap-3">
						<div><div class="text-[13px] font-medium">{label}</div><div class="text-xs muted">{hint}</div></div>
						<Toggle checked={g[key]} onchange={(v) => g && (g[key] = v)} />
					</div>
				{/each}
				<p class="hint">{t('Each website and proxy chooses Off, Log only or Block in its WAF tab.')}</p>
			</div>
		</div>
		<div class="card">
			<div class="card-head"><span class="card-title">{t('IP lists (all sites)')}</span></div>
			<div class="grid gap-3 p-4 sm:grid-cols-2">
				<div>
					<label class="label" for="bl">{t('Blacklist')}</label>
					<ListEditor id="bl" bind:value={g.blacklist} rows={8} placeholder={'198.51.100.7\n203.0.113.0/24'} />
					<p class="hint">{t('Refused on every website and proxy.')}</p>
				</div>
				<div>
					<label class="label" for="wl">{t('Whitelist')}</label>
					<ListEditor id="wl" bind:value={g.whitelist} rows={8} placeholder="192.0.2.10" />
					<p class="hint">{t('Never blocked by the WAF or rate limits (your office, monitoring).')}</p>
				</div>
			</div>
		</div>
	</div>

	<div class="mb-3"><GeoCard /></div>

	<div class="card mb-3">
		<div class="card-head"><span class="card-title">ModSecurity + OWASP CRS</span></div>
		<div class="flex flex-wrap items-center gap-3 p-4 text-[13px]">
			{#if ms?.available === false}
				<span class="pill pill-zinc">{t('Not available')}</span>
				<span class="muted">{ms.unavailable_reason ?? t('ModSecurity is not available on this system.')}</span>
			{:else if ov.modsecurity.installed}
				<span class="pill pill-dot {ov.modsecurity.module_loaded ? 'pill-green' : 'pill-amber'}">{ov.modsecurity.module_loaded ? t('Module loaded') : t('Installed, module not loaded')}</span>
				{#if ov.modsecurity.crs_version}<span class="muted">CRS {ov.modsecurity.crs_version}</span>{/if}
				{#if ov.modsecurity.nginx_version}<span class="muted">nginx {ov.modsecurity.nginx_version}</span>{/if}
				{#if ms?.source === 'package'}<span class="muted">{t('distribution package (follows nginx upgrades)')}</span>{/if}
				{#if ms?.held}<span class="pill pill-zinc" title={t('nginx upgrades wait until the module is rebuilt for the new version')}>{t('nginx version-locked')}</span>{/if}
				<button class="btn btn-sm" onclick={installModsec}><Download size={13} /> {ms?.source === 'package' ? t('Reinstall / update rules') : t('Rebuild / update')}</button>
			{:else}
				<span class="pill pill-zinc">{t('Not installed')}</span>
				<span class="muted">{t('Optional, per site. Heavier than the light WAF; use it for the most exposed sites.')}</span>
				<button class="btn btn-sm btn-primary" onclick={installModsec}><Download size={13} /> {t('Install')}</button>
			{/if}
		</div>
	</div>

	<div class="card">
		<div class="card-head flex-wrap gap-2">
			<span class="card-title">{t('Blocked requests')}</span>
			<div class="ml-auto flex flex-wrap items-center gap-2">
				<input class="input w-36" placeholder={t('Site')} bind:value={siteFilter} onchange={loadEvents} />
				<button class="btn btn-ghost btn-icon btn-sm" onclick={loadEvents} title={t('Refresh')}><RefreshCw size={14} /></button>
			</div>
		</div>
		<DataTable
			key="waf-events"
			rows={evRows}
			rowId={(e) => e._k}
			columns={evColumns}
			filters={evFilters}
			bulk={evBulk}
			search={(e) => [e.ip, e.site, e.host, e.uri, e.reason, e.ua]}
			placeholder={t('Search IP, URL, reason')}
			emptyTitle={t('Nothing blocked')}
			emptyText={t('Blocked requests appear here (refreshed every 15 seconds).')}
			emptyIcon={Shield}
		>
			{#snippet row(e)}
				<td data-label={t('Time')} class="whitespace-nowrap">{date(e.time)}</td>
				<td data-label="IP" class="mono text-[12px]">{e.ip}</td>
				<td data-label={t('Site')} class="text-[12.5px]">{e.site || e.host}</td>
				<td data-label={t('Request')} class="mono max-w-[26rem] truncate text-[12px]" title="{e.method} {e.uri}&#10;{e.ua}">{e.method} {e.uri}</td>
				<td data-label={t('Reason')}><span class="pill pill-red">{e.reason}</span></td>
				<td data-label={t('Status')} class="tabular-nums">{e.status}</td>
				<td class="cell-actions text-right"><button class="btn btn-ghost btn-icon btn-sm" title={t('Ban this IP')} onclick={() => ban(e.ip)}><Ban size={14} /></button></td>
			{/snippet}
		</DataTable>
	</div>
{/if}
