<script lang="ts">
	// Dashboard of the "Command Center" design: a bento grid of live tiles (server health, traffic pipeline,
	// top containers, audit stream, certificates, full backup, mail, quick actions). Tiles reflow to one column on phones;
	// tenants only get the tiles their permissions allow.
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { api, wsUrl } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob, palette } from '#lib/ui.svelte.ts';
	import type { Activity, AuditEntry, BackupSet, Dashboard, FullBackupConfig, MailDomain, Stats, SystemInfo, TrafficSite, WafOverview, WebEngine, EngineTraffic } from '#lib/types.ts';
	import { bytes, rate, duration, inDays, daysLeft, ago } from '#lib/format.ts';
	import Sparkline from '#lib/components/Sparkline.svelte';
	import Gauge from '#lib/components/Gauge.svelte';
	import Meter from '#lib/components/Meter.svelte';
	import DashExtras from '#lib/components/DashExtras.svelte';
	import TopContainers from '#lib/components/TopContainers.svelte';
	import SharedWithMe from '#lib/components/share/SharedWithMe.svelte';
	import UptimeTile from '#lib/components/uptime/UptimeTile.svelte';
	import HealthTile from '#lib/components/health/HealthTile.svelte';
	import {
		Activity as ActivityIcon,
		Globe,
		Database,
		ArchiveRestore,
		ShieldCheck,
		SquareTerminal,
		Mail,
		Zap,
		Plus,
		Layers,
		RefreshCcw,
		Users,
		Command,
		ArrowRight,
		BarChart3,
		Gauge as GaugeIcon
	} from '@lucide/svelte';

	let dash = $state<Dashboard | null>(null);
	let info = $state<SystemInfo | null>(null);
	let stats = $state<Stats | null>(null);
	let traffic = $state<TrafficSite[] | null>(null);
	let waf = $state<WafOverview | null>(null);
	let engines = $state<WebEngine[] | null>(null);
	// phase 12 F13: requests / 5xx / p95 per engine (24 h); falls back to site counts on older servers
	let pipe = $state<EngineTraffic[] | null>(null);
	let audit = $state<(AuditEntry | Activity)[] | null>(null);
	let backup = $state<{ cfg: FullBackupConfig; last: BackupSet | null } | null>(null);
	let mail = $state<MailDomain[] | null>(null);
	let netHist = $state<number[]>([]);
	const N = 60;
	let cpuHist = $state<number[]>([]);

	function push(s: Stats) {
		if (!s) return;
		stats = s;
		cpuHist.push(Number.isFinite(s.cpu?.pct) ? s.cpu.pct : 0);
		if (cpuHist.length > N) cpuHist.shift();
	}

	async function loadAudit() {
		try {
			audit = session.isAdmin ? await api.admin.audit({ limit: 8 }) : (await api.account.activity()).slice(0, 8);
		} catch {
			audit ??= [];
		}
	}

	onMount(() => {
		api.system
			.dashboard()
			.then((d) => {
				dash = d;
				if (!stats && d.stats) push(d.stats);
			})
			.catch(toasts.error.bind(toasts));
		api.system.info().then((i) => (info = i)).catch(() => {});
		api.metrics
			.traffic('24h')
			.then((d) => (traffic = d?.sites ?? []))
			.catch(() => (traffic = []));
		api.analytics.engines('24h').then((d) => (pipe = d?.engines ?? [])).catch(() => (pipe = []));
		if (session.can('can_manage_web_hosting')) api.webEngines.list().then((e) => (engines = Array.isArray(e) ? e : [])).catch(() => (engines = []));
		if (session.can('can_manage_mail')) api.mail.overview().then((m) => (mail = m?.domains ?? [])).catch(() => (mail = []));
		if (session.isAdmin) {
			api.security.waf().then((w) => (waf = w)).catch(() => {});
			api.metrics
				.host('24h')
				.then((d) => (netHist = (d.points ?? []).map((p) => (p.net_rx || 0) + (p.net_tx || 0))))
				.catch(() => {});
			Promise.all([api.backupFull.config(), api.backupFull.sets().catch(() => [] as BackupSet[])])
				.then(([cfg, sets]) => (backup = { cfg, last: [...sets].sort((a, b) => b.started_at - a.started_at)[0] ?? null }))
				.catch(() => {});
		}
		loadAudit();
		const auditTimer = setInterval(loadAudit, 15000);

		let ws: WebSocket | null = null;
		let timer: ReturnType<typeof setTimeout>;
		let stop = false;
		const connect = () => {
			ws = new WebSocket(wsUrl('/api/ws/stats'));
			ws.onmessage = (e) => {
				try {
					push(JSON.parse(e.data));
				} catch {
					/* ignore */
				}
			};
			ws.onclose = () => {
				if (!stop) timer = setTimeout(connect, 5000);
			};
		};
		connect();
		return () => {
			stop = true;
			clearTimeout(timer);
			clearInterval(auditTimer);
			ws?.close();
		};
	});

	const disks = $derived(stats?.disks ?? []);
	const root = $derived(disks.find((d) => d.mount === '/') ?? disks[0]);
	const counts = $derived(dash?.counts);
	const expiring = $derived(dash?.expiring_certs ?? []);
	const services = $derived((dash?.services ?? []).filter((s) => s.active !== 'missing'));
	const servicesUp = $derived(services.filter((s) => s.active === 'active').length);
	// phase 12: the analytics engine totals when the server has them (same 24 h window), else the older traffic list
	const requests = $derived(pipe?.length ? pipe.reduce((a, e) => a + (e.requests || 0), 0) : (traffic ?? []).reduce((a, s) => a + (s.requests || 0), 0));
	const errors5xx = $derived(pipe?.length ? pipe.reduce((a, e) => a + (e.s5xx || 0), 0) : (traffic ?? []).reduce((a, s) => a + (s.s5xx || 0), 0));
	const trafficBytes = $derived((traffic ?? []).reduce((a, s) => a + (s.bytes || 0), 0));
	const domains = $derived((counts?.websites ?? 0) + (counts?.proxies ?? 0));
	const num = (n: number) => Math.round(n).toLocaleString(i18n.locale);
	const engineSites = (e: string) => engines?.find((x) => x.engine === e)?.sites ?? 0;
	const pipeOf = (...e: string[]) => {
		const rows = (pipe ?? []).filter((x) => e.includes(x.engine));
		if (!rows.length) return null;
		const req = rows.reduce((a, x) => a + x.requests, 0);
		// request-weighted p95 of the engines in the row (an approximation, like the server's own)
		const w = rows.filter((x) => x.p95_ms != null && x.requests);
		const p95 = w.length ? w.reduce((a, x) => a + (x.p95_ms ?? 0) * x.requests, 0) / w.reduce((a, x) => a + x.requests, 0) : null;
		return { req, p95, s5xx: rows.reduce((a, x) => a + x.s5xx, 0), sites: rows.reduce((a, x) => a + x.sites, 0) };
	};
	const pipeRows = $derived([
		{ label: 'nginx + PHP-FPM', r: pipeOf('nginx') },
		{ label: t('Proxy → container'), r: pipeOf('proxy') },
		{ label: 'Apache · OLS', r: pipeOf('apache', 'ols') }
	]);
	const pipeP95 = $derived.by(() => {
		const all = pipeOf('nginx', 'apache', 'ols', 'proxy');
		return all?.p95 ?? null;
	});
	const greeting = $derived.by(() => {
		const h = new Date().getHours();
		return h < 11 ? t('Good morning') : h < 15 ? t('Good afternoon') : h < 19 ? t('Good evening') : t('Good night');
	});
	const mailBoxes = $derived((mail ?? []).reduce((a, d) => a + (d.mailboxes || 0), 0));
	const mailAliases = $derived((mail ?? []).reduce((a, d) => a + (d.aliases || 0), 0));
	const nextBackup = $derived(backup?.cfg.next_runs?.[0] ?? null);
	const wib = (ts: number) =>
		new Date(ts * 1000).toLocaleString(i18n.locale, { timeZone: 'Asia/Jakarta', hour: '2-digit', minute: '2-digit', weekday: 'short' }) + ' WIB';
	const showHealth = $derived(session.isAdmin || !!stats);
	const canDocker = $derived(session.can('can_manage_docker'));

	type Quick = { label: string; icon: typeof Globe; run: () => void };
	const quick = $derived.by<Quick[]>(() => {
		const ro = session.readOnly;
		const q: Quick[] = [];
		if (!ro && session.can('can_manage_web_hosting')) q.push({ label: t('New website'), icon: Globe, run: () => goto('/websites?create=1') });
		if (session.can('can_manage_docker')) q.push({ label: t('Deploy stack'), icon: Layers, run: () => goto('/docker/stacks') });
		if (session.can('can_manage_dbms')) q.push({ label: t('New database'), icon: Database, run: () => goto('/databases') });
		if (!ro && session.isAdmin)
			q.push({
				label: t('Backup now'),
				icon: ArchiveRestore,
				run: async () => {
					if (await dialogs.confirm({ title: t('Run a full backup now?'), body: t('Sites, databases, Docker volumes, mail and configuration are archived on this server.'), confirm: t('Run backup') }))
						runJob(() => api.backupFull.run(), t('Full backup'));
				}
			});
		if (session.can('can_manage_proxy_ssl')) q.push({ label: t('Recreate SSL'), icon: RefreshCcw, run: () => goto('/ssl') });
		if (session.can('can_use_terminal')) q.push({ label: t('Terminal'), icon: SquareTerminal, run: () => goto('/terminal') });
		if (session.isAdmin) q.push({ label: t('Users'), icon: Users, run: () => goto('/admin/users') });
		return q.slice(0, 6);
	});

	const backupTone = $derived(!backup?.last ? 'pill-zinc' : backup.last.status === 'ok' ? 'pill-green' : backup.last.status === 'partial' ? 'pill-amber' : 'pill-red');
</script>

<svelte:head><title>{t('Overview · Cockpit')}</title></svelte:head>

<div class="space-y-4">
	<!-- greeting -->
	<div class="flex flex-wrap items-end justify-between gap-4">
		<div class="min-w-0">
			<h1 class="text-[22px] font-bold tracking-tight">{greeting}, <span class="font-mono" style="color: var(--accent)">{session.user?.username}</span></h1>
			<p class="mt-1 text-[13px] muted">
				{#if session.isAdmin && services.length}{servicesUp === services.length ? t('All services running') : t('{n} services need attention', { n: services.length - servicesUp })} ·{/if}
				{t('{n} domains', { n: domains })}
				{#if canDocker && counts} · {t('{n} containers', { n: counts.containers_total })}{/if}
				{#if backup?.cfg.last_success_at} · {t('last backup {when}', { when: ago(backup.cfg.last_success_at) })}{/if}
			</p>
		</div>
		<div class="flex gap-2">
			<button class="btn" onclick={() => palette.show()}><Command size={15} />{t('Command')}</button>
			{#if !session.readOnly && session.can('can_manage_web_hosting')}<a class="btn btn-primary" href="/websites?create=1"><Plus size={15} />{t('New website')}</a>{/if}
		</div>
	</div>

	<div class="bento">
		<!-- server health -->
		{#if showHealth}
			<section class="card t-health flex flex-col" aria-label={t('Server health')}>
				<div class="tile-h">
					<h2><ActivityIcon size={15} class="muted" />{t('Server health')}</h2>
					<span class="pill pill-green"><span class="live"></span>live</span>
				</div>
				<div class="tile-b flex flex-1 flex-col gap-3">
					<div class="grid grid-cols-3 gap-2.5">
						<Gauge value={stats?.cpu.pct ?? null} label="CPU" sub={info ? `${info.cores} vCPU` : ''} />
						<Gauge value={stats?.mem.pct ?? null} label="RAM" sub={stats ? `${bytes(stats.mem.used)} / ${bytes(stats.mem.total)}` : ''} color="var(--cyan)" />
						<Gauge value={root?.pct ?? null} label="Disk" sub={root ? `${bytes(root.used)} / ${bytes(root.total)}` : ''} color="var(--violet)" />
					</div>
					<div class="grid grid-cols-3 gap-2.5">
						<div class="stat"><div class="n">{stats?.load ? stats.load[0].toFixed(2) : '—'}</div><div class="l">{t('load 1m')}</div></div>
						<div class="stat"><div class="n">{info ? duration(info.uptime).split(' ')[0] : '—'}</div><div class="l">{t('uptime')}</div></div>
						<div class="stat">
							{#if session.isAdmin}<div class="n">{servicesUp}/{services.length}</div><div class="l">{t('services up')}</div>
							{:else}<div class="n">{stats ? rate(stats.net.rx_rate + stats.net.tx_rate) : '—'}</div><div class="l">{t('network')}</div>{/if}
						</div>
					</div>
					<div class="flex min-h-20 flex-1 flex-col">
						<div class="mb-1 flex justify-between text-xs muted"><span>{t('CPU last 60 s')}</span><span class="font-mono">{stats ? `${stats.cpu.pct.toFixed(0)}%` : ''}</span></div>
						<div class="min-h-12 flex-1"><Sparkline values={cpuHist} max={100} height={48} color="var(--accent)" /></div>
					</div>
					{#if session.isAdmin && services.length}
						<div class="flex flex-wrap gap-1.5">
							{#each services as s (s.name)}
								<a href="/services" class="pill {s.active === 'active' ? 'pill-green' : s.active === 'failed' ? 'pill-red' : 'pill-amber'}" title={s.active}>{s.label || s.name}</a>
							{/each}
						</div>
					{/if}
					<div class="flex justify-between font-mono text-[11px] faint">
						<span>{stats ? t('In {i} • Out {o}', { i: rate(stats.net.rx_rate), o: rate(stats.net.tx_rate) }) : ''}</span>
						<span>{stats ? t('Read {r} • Write {w}', { r: rate(stats.disk_io.read_rate), w: rate(stats.disk_io.write_rate) }) : ''}</span>
					</div>
				</div>
			</section>
		{:else if session.usage && session.user}
			{@const p = session.user.permissions}
			{@const u = session.usage}
			<section class="card t-health">
				<div class="tile-h"><h2><GaugeIcon size={15} class="muted" />{t('Your quota')}</h2></div>
				<div class="tile-b space-y-3 text-[13px]">
					{#each [[t('Websites'), u.websites, p.max_websites], [t('Databases'), u.databases, p.max_databases], [t('FTP accounts'), u.ftp_accounts, p.max_ftp_accounts], [t('Containers'), u.containers, p.max_containers], [t('Disk (MB)'), u.disk_mb, p.disk_quota_mb]] as [l, used, max] (l)}
						<div>
							<div class="mb-1 flex justify-between"><span>{l}</span><span class="font-mono text-xs muted">{used} / {Number(max) > 0 ? max : '∞'}</span></div>
							<Meter pct={Number(max) > 0 ? (Number(used) / Number(max)) * 100 : 0} />
						</div>
					{/each}
				</div>
			</section>
		{/if}

		<!-- traffic pipeline -->
		<section class="card t-pipe" aria-label={t('Traffic pipeline')}>
			<div class="tile-h">
				<h2><Globe size={15} class="muted" />{t('Traffic pipeline')}</h2>
				<span class="font-mono text-[11.5px] faint">24h</span>
			</div>
			<div class="tile-b">
				<div class="pipe">
					<div class="node">
						<div class="big">{traffic === null ? '…' : num(requests)}</div>
						<div class="small">{t('requests in')}</div>
					</div>
					<span class="wire" aria-hidden="true"></span>
					<div class="node">
						<div class="big">nginx</div>
						<div class="small">
							{#if waf}{t('WAF blocked')} <b style="color: var(--red)">{num(waf.today.blocked)}</b>{:else}{info?.versions?.nginx ? info.versions.nginx.split('-')[0] : 'TLS · WAF'}{/if}
						</div>
					</div>
					<span class="wire" aria-hidden="true"></span>
					<div class="engines">
						{#if pipe?.length}
							{#each pipeRows as { label, r } (label)}
								{#if r}<div class="erow" title={t('{n} sites · 5xx {e} · p95 {p}', { n: r.sites, e: num(r.s5xx), p: r.p95 == null ? '—' : `${Math.round(r.p95)} ms` })}><span>{label}</span><b>{num(r.req)}</b></div>{/if}
							{/each}
						{:else}
							<div class="erow"><span>nginx + PHP-FPM</span><b>{engines ? engineSites('nginx') : (counts?.websites ?? 0)}</b></div>
							<div class="erow"><span>{t('Proxy → container')}</span><b>{counts?.proxies ?? 0}</b></div>
							<div class="erow"><span>Apache · OLS</span><b>{engineSites('apache') + engineSites('ols')}</b></div>
						{/if}
					</div>
					<span class="wire" aria-hidden="true"></span>
					<div class="node">
						<div class="big">{requests ? ((errors5xx / requests) * 100).toFixed(2) : '0'}<small class="text-[11px]">%</small></div>
						<div class="small">5xx · {pipeP95 != null ? `p95 ${Math.round(pipeP95)} ms` : bytes(trafficBytes)}</div>
					</div>
				</div>
				{#if netHist.length > 1}
					<div class="mt-3">
						<div class="mb-1 text-xs muted">{t('Network, last 24 h')}</div>
						<div class="h-16"><Sparkline values={netHist} height={64} color="var(--cyan)" /></div>
					</div>
				{:else}
					<p class="mt-3 text-xs muted">{t('{n} domains routed', { n: domains })} · {t('{r} requests / 24h', { r: num(requests) })}</p>
				{/if}
			</div>
		</section>

		<!-- top containers -->
		{#if canDocker}
			<div class="t-top [&>.card]:h-full"><TopContainers /></div>
		{/if}

		<!-- audit stream -->
		<section class="card t-audit" aria-label={session.isAdmin ? t('Live audit') : t('Your recent activity')}>
			<div class="tile-h">
				<h2><Users size={15} class="muted" />{session.isAdmin ? t('Live audit') : t('Your recent activity')}</h2>
				<span class="flex items-center gap-2"><span class="live"></span>{#if session.isAdmin}<a href="/admin/audit" class="text-xs link">{t('All')}</a>{/if}</span>
			</div>
			<ul class="tile-b max-h-[300px] space-y-0 overflow-y-auto pt-1" aria-live="polite">
				{#if audit === null}
					{#each [1, 2, 3, 4] as i (i)}<li class="skeleton my-2 h-8"></li>{/each}
				{:else if !audit.length}
					<li class="py-2 text-xs muted">{t('No activity yet.')}</li>
				{:else}
					{#each audit as a (a.id)}
						<li class="audit-row">
							<span class="font-mono text-[11px] faint">{ago(a.created_at)}</span>
							<span class="min-w-0 text-[12.5px]">
								<b>{'username' in a && a.username ? a.username : session.user?.username}</b>
								<span class="font-mono text-[11.5px] muted"> {a.action}</span>
								{#if a.target}<span class="break-all"> {a.target}</span>{/if}
							</span>
						</li>
					{/each}
				{/if}
			</ul>
		</section>

		<!-- certificates -->
		<section class="card t-cert" aria-label={t('Certificates')}>
			<div class="tile-h">
				<h2><ShieldCheck size={15} class="muted" />{t('Certificates')}</h2>
				<span class="pill {expiring.some((c) => (daysLeft(c.expires_at) ?? 1) < 0) ? 'pill-red' : expiring.length ? 'pill-amber' : 'pill-green'}">{t('{n} total', { n: counts?.certificates ?? 0 })}</span>
			</div>
			<div class="tile-b">
				{#if expiring.length}
					<ul class="space-y-2">
						{#each expiring.slice(0, 5) as c (c.id)}
							{@const left = daysLeft(c.expires_at)}
							<li class="flex items-center justify-between gap-2 text-[13px]">
								<span class="min-w-0 truncate">{c.domains?.[0] ?? c.name}</span>
								<span class="shrink-0 font-mono text-[11.5px] {left !== null && left < 7 ? 'text-[var(--red)]' : 'text-[var(--amber)]'}">{inDays(c.expires_at)}</span>
							</li>
						{/each}
					</ul>
				{:else}
					<p class="text-[13px] muted">{t('Nothing expires in the next 21 days.')}</p>
				{/if}
				<div class="note mt-3"><RefreshCcw size={13} />{t("Let's Encrypt auto-renew is on")}</div>
				{#if session.can('can_manage_proxy_ssl')}<a href="/ssl" class="mt-2 inline-flex items-center gap-1 text-xs link">{t('Open SSL')} <ArrowRight size={12} /></a>{/if}
			</div>
		</section>

		<!-- health (phase 12 F1, admin) + uptime (F2) -->
		{#if session.isAdmin}<HealthTile />{/if}
		<UptimeTile />

		<!-- full backup (admin) -->
		{#if session.isAdmin}
			<section class="card t-backup" aria-label={t('Full backup')}>
				<div class="tile-h">
					<h2><ArchiveRestore size={15} class="muted" />{t('Full backup')}</h2>
					{#if backup?.last}<span class="pill {backupTone}">{backup.last.status.toUpperCase()}</span>{/if}
				</div>
				<div class="tile-b">
					{#if !backup}
						<div class="skeleton h-16"></div>
					{:else if backup.last}
						<div class="font-mono text-[26px] font-bold">{bytes(backup.last.total_size)}</div>
						<div class="font-mono text-[11.5px] faint">set {backup.last.id} · {t('{n} items', { n: backup.last.items_ok })} · {t('{n} failed', { n: backup.last.items_failed })}</div>
					{:else}
						<p class="text-[13px] muted">{t('No backup yet.')}</p>
					{/if}
					{#if backup}
						<dl class="kv mt-3">
							<dt>{t('Next')}</dt><dd>{backup.cfg.enabled && nextBackup ? wib(nextBackup) : t('off')}</dd>
							<dt>{t('Retention')}</dt><dd>{backup.cfg.retention.daily}d / {backup.cfg.retention.weekly}w / {backup.cfg.retention.monthly}m</dd>
							<dt>{t('Off-site')}</dt><dd class={backup.cfg.destinations.length ? '' : 'text-[var(--amber)]'}>{backup.cfg.destinations.length ? backup.cfg.destinations.map((d) => d.label || d.kind).join(', ') : t('none yet')}</dd>
						</dl>
						<a href="/backups/full" class="btn btn-sm mt-3 w-full">{backup.cfg.destinations.length ? t('Open full backup') : t('Add R2 / SFTP destination')}</a>
					{/if}
				</div>
			</section>
		{/if}

		<!-- mail -->
		{#if mail}
			<section class="card t-mail" aria-label={t('Mail')}>
				<div class="tile-h">
					<h2><Mail size={15} class="muted" />{t('Mail')}</h2>
					<a href="/mail" class="text-xs link">{t('Open')}</a>
				</div>
				<div class="tile-b">
					<div class="grid grid-cols-3 gap-2.5">
						<div class="stat"><div class="n">{mail.length}</div><div class="l">{t('domains')}</div></div>
						<div class="stat"><div class="n">{mailBoxes}</div><div class="l">{t('mailboxes')}</div></div>
						<div class="stat"><div class="n">{mailAliases}</div><div class="l">{t('aliases')}</div></div>
					</div>
					<ul class="mt-3 space-y-1.5">
						{#each mail.slice(0, 3) as d (d.domain)}
							<li class="flex items-center justify-between gap-2 text-[12.5px]">
								<span class="min-w-0 truncate font-mono">{d.domain}</span>
								{#if d.dns}<span class="flex gap-1">{#each [['MX', d.dns.mx], ['SPF', d.dns.spf], ['DKIM', d.dns.dkim]] as [k, ok] (k)}<span class="pill {ok ? 'pill-green' : 'pill-amber'} h-[18px] px-1.5 text-[10px]">{k}</span>{/each}</span>{/if}
							</li>
						{/each}
					</ul>
				</div>
			</section>
		{/if}

		<!-- shared with me (tenants) -->
		{#if !session.isAdmin && session.shared?.length}
			<div class="t-quick [&>.card]:h-full"><SharedWithMe /></div>
		{/if}

		<!-- quick actions -->
		{#if quick.length}
			<section class="card t-quick" aria-label={t('Quick actions')}>
				<div class="tile-h">
					<h2><Zap size={15} class="muted" />{t('Quick actions')}</h2>
					<button class="kbd" onclick={() => palette.show()} aria-label={t('Open command palette')}>⌘K</button>
				</div>
				<div class="tile-b grid grid-cols-2 gap-2">
					{#each quick as q (q.label)}
						<button class="qa" onclick={q.run}><q.icon size={15} />{q.label}</button>
					{/each}
				</div>
			</section>
		{/if}

		{#if !canDocker && !session.isAdmin && traffic && traffic.length}
			<section class="card t-top">
				<div class="tile-h"><h2><BarChart3 size={15} class="muted" />{t('Busiest sites (24 h)')}</h2></div>
				<ul class="tile-b space-y-1.5">
					{#each [...traffic].sort((a, b) => b.requests - a.requests).slice(0, 5) as s (s.kind + s.id)}
						<li class="flex justify-between gap-2 text-[13px]"><span class="truncate">{s.site}</span><span class="font-mono">{num(s.requests)}</span></li>
					{/each}
				</ul>
			</section>
		{/if}
	</div>

	<DashExtras />
</div>

<style>
	.bento {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 14px;
	}
	@media (min-width: 768px) {
		.bento {
			grid-template-columns: repeat(6, minmax(0, 1fr));
		}
		.bento > :global(*) {
			grid-column: span 3;
		}
		.bento > :global(.t-health),
		.bento > :global(.t-pipe),
		.bento > :global(.t-top) {
			grid-column: span 6;
		}
	}
	@media (min-width: 1200px) {
		.bento {
			grid-template-columns: repeat(12, minmax(0, 1fr));
		}
		.bento > :global(*) {
			grid-column: span 4;
		}
		.bento > :global(.t-health) {
			grid-column: span 5;
			grid-row: span 2;
		}
		.bento > :global(.t-pipe),
		.bento > :global(.t-top) {
			grid-column: span 7;
		}
	}
	.tile-h {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 10px;
		padding: 14px 16px 0;
	}
	.tile-h h2 {
		display: flex;
		align-items: center;
		gap: 8px;
		margin: 0;
		font-size: 13px;
		font-weight: 600;
	}
	.tile-b {
		padding: 14px 16px 16px;
	}
	.stat {
		padding: 10px 12px;
		border-radius: 12px;
		background: var(--surface-2);
		border: 1px solid var(--border);
		min-width: 0;
	}
	.stat .n {
		font: 700 17px var(--font-mono);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.stat .l {
		font-size: 12px;
		color: var(--muted);
	}
	.pipe {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 8px;
		align-items: center;
	}
	@media (min-width: 640px) {
		.pipe {
			grid-template-columns: minmax(0, 1fr) 18px minmax(0, 1fr) 18px minmax(0, 1.35fr) 18px minmax(0, 1fr);
			gap: 6px;
		}
	}
	.node,
	.engines {
		padding: 10px 12px;
		border-radius: 12px;
		background: var(--surface-2);
		border: 1px solid var(--border);
		min-width: 0;
	}
	.node .big {
		font: 700 17px var(--font-mono);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.node .small {
		font-size: 11.5px;
		color: var(--muted);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.engines {
		display: grid;
		gap: 4px;
		padding: 6px;
	}
	.erow {
		display: flex;
		justify-content: space-between;
		gap: 8px;
		padding: 5px 8px;
		border-radius: 8px;
		background: var(--surface);
		font-size: 12px;
		min-width: 0;
	}
	.erow span {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.erow b {
		font: 600 12px var(--font-mono);
	}
	.wire {
		display: none;
	}
	@media (min-width: 640px) {
		.wire {
			display: block;
			height: 0;
			border-top: 2px dashed color-mix(in srgb, var(--accent) 45%, transparent);
		}
	}
	.audit-row {
		display: grid;
		grid-template-columns: 54px minmax(0, 1fr);
		gap: 8px;
		padding: 7px 0;
		border-bottom: 1px solid var(--border);
	}
	.audit-row:last-child {
		border-bottom: 0;
	}
	.note {
		display: flex;
		align-items: center;
		gap: 8px;
		padding: 8px 10px;
		border-radius: 10px;
		border: 1px solid var(--border);
		background: var(--surface-2);
		font-size: 12px;
		color: var(--muted);
	}
	.kv {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr);
		gap: 6px 14px;
		font-size: 13px;
	}
	.kv dt {
		color: var(--muted);
	}
	.kv dd {
		margin: 0;
		text-align: right;
		font-family: var(--font-mono);
		font-size: 12.5px;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.qa {
		display: flex;
		align-items: center;
		gap: 8px;
		min-width: 0;
		padding: 10px 12px;
		border-radius: 10px;
		border: 1px solid var(--border);
		background: var(--surface-2);
		font-size: 13px;
		text-align: left;
		color: var(--text);
		transition: border-color 0.15s;
	}
	.qa:hover {
		border-color: var(--accent-line);
	}
</style>
