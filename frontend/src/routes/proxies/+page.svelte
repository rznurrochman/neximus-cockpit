<script lang="ts">
	import { sourceLabel } from '#lib/format.ts';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import UptimeBadge from '#lib/components/uptime/UptimeBadge.svelte';
	import { autoMonitors } from '#lib/uptime.ts';
	import type { UptimeMonitor } from '#lib/types.ts';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, jobs } from '#lib/ui.svelte.ts';
	import { defaultWaf, type ProxyHost, type ProxyTarget, type Certificate, type WafSite } from '#lib/types.ts';
	import WafEditor from '#lib/components/WafEditor.svelte';
	import { domainList, inDays } from '#lib/format.ts';
	import { defaultSsl, defaultDns, sslDnsBody } from '#lib/forms.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import SslDns from '#lib/components/SslDns.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, isShared, sharedFilter } from '#lib/access.ts';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import { session } from '#lib/session.svelte.ts';
	import { Plus, Waypoints, Lock, LockOpen, Pencil, Trash2, RefreshCw, Box, ArrowRight, ExternalLink, Cloud, ChartColumn, Power, PowerOff, Users, ArrowRightLeft, ShieldHalf } from '@lucide/svelte';

	let list = $state<ProxyHost[] | null>(null);
	// phase 9: collaborators and transfer
	let accessFor = $state<ProxyHost | null>(null);
	let accessOpen = $state(false);
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);
	const noRole = (need: 'operator' | 'owner') => (p: ProxyHost) => (allowed(p, need) ? null : t('your role does not allow this'));
	let targets = $state<ProxyTarget[]>([]);
	let certs = $state<Certificate[]>([]);
	let open = $state(false);
	let busy = $state(false);
	let editing = $state<ProxyHost | null>(null);
	let mtab = $state<'general' | 'waf'>('general');
	let waf = $state<WafSite>(defaultWaf());

	function blank() {
		return {
			name: '',
			domains: '',
			target_kind: 'port' as 'port' | 'container',
			scheme: 'http' as 'http' | 'https',
			upstream_host: '127.0.0.1',
			upstream_port: 3000 as number,
			container_name: '',
			container_port: 80 as number,
			websocket: true,
			block_exploits: true,
			streaming: false,
			read_timeout: null as number | null,
			force_https: true,
			http2: true,
			hsts: false,
			client_max_body_mb: null as number | null,
			cert_id: null as number | null,
			owner_id: undefined as number | undefined,
			ssl: defaultSsl(),
			dns: defaultDns()
		};
	}
	let f = $state(blank());
	const domains = $derived(domainList(f.domains));
	const target = $derived(targets.find((x) => x.container === f.container_name));
	// one option per container port: Docker lists a port published on IPv4 and IPv6 twice (older servers send both)
	const targetPorts = $derived((target?.ports ?? []).filter((p, i, a) => a.findIndex((q) => q.private === p.private) === i));

	let mons = $state<Map<string, UptimeMonitor>>(new Map());
	async function load() {
		autoMonitors().then((m) => (mons = m));
		try {
			list = await api.proxies.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		load();
		api.proxies.targets().then((x) => (targets = x)).catch(() => {});
		api.certs.list().then((c) => (certs = c)).catch(() => {});
	});

	function startCreate() {
		editing = null;
		f = blank();
		open = true;
	}
	function startEdit(p: ProxyHost) {
		editing = p;
		mtab = 'general';
		waf = { ...defaultWaf(), ...(p.waf ?? {}) };
		f = {
			...blank(),
			name: p.name,
			domains: p.domains.join('\n'),
			target_kind: p.target_kind,
			scheme: p.scheme,
			upstream_host: p.upstream_host,
			upstream_port: p.upstream_port,
			container_name: p.container_name ?? '',
			container_port: p.container_port ?? 80,
			websocket: p.websocket,
			block_exploits: p.block_exploits,
			streaming: p.streaming ?? false,
			read_timeout: p.read_timeout ?? null,
			force_https: p.force_https,
			http2: p.http2,
			hsts: p.hsts,
			client_max_body_mb: p.client_max_body_mb,
			cert_id: p.cert_id,
			ssl: { ...defaultSsl(), issue: false }
		};
		open = true;
	}

	function pickContainer(name: string) {
		f.container_name = name;
		const tg = targets.find((x) => x.container === name);
		if (tg?.ports.length) f.container_port = tg.ports[0].private;
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		const body: Record<string, unknown> = {
			name: f.name.trim() || (domains[0] ?? '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50),
			domains,
			target_kind: f.target_kind,
			scheme: f.scheme,
			websocket: f.websocket,
			block_exploits: f.block_exploits,
			streaming: f.streaming,
			read_timeout: f.read_timeout || null,
			force_https: f.force_https,
			http2: f.http2,
			hsts: f.hsts,
			client_max_body_mb: f.client_max_body_mb || null,
			...sslDnsBody(f.ssl, f.dns)
		};
		if (f.target_kind === 'port') {
			body.upstream_host = f.upstream_host;
			body.upstream_port = Number(f.upstream_port);
		} else {
			body.container_name = f.container_name;
			body.container_port = Number(f.container_port);
		}
		try {
			let p: ProxyHost;
			if (editing) {
				body.cert_id = f.cert_id;
				body.waf = $state.snapshot(waf);
				p = await api.proxies.update(editing.id, body);
			} else {
				body.owner_id = f.owner_id;
				p = await api.proxies.create(body);
			}
			open = false;
			toasts.ok(editing ? t('Proxy host saved') : t('Proxy host created'));
			if (p.job_id) jobs.watch(p.job_id, t("Certificate for {domains}", { domains: p.domains[0] })).then(load);
			load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}

	async function remove(p: ProxyHost) {
		if (!(await dialogs.confirm({ title: t("Delete {name}?", { name: p.name }), body: t("{v} stops being served.", { v: p.domains.join(', ') }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.proxies.remove(p.id);
			toasts.ok(t('Deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const targetText = (p: ProxyHost) => (p.target_kind === 'container' ? `${p.container_name}:${p.container_port}` : `${p.scheme}://${p.upstream_host}:${p.upstream_port}`);
	const columns: Col<ProxyHost>[] = [
		{ key: 'domain', label: t('Domain'), sort: (p) => p.domains[0] },
		{ key: 'target', label: t('Target'), sort: targetText },
		{ key: 'https', label: t('HTTPS'), sort: (p) => !!p.cert_id },
		{ key: 'enabled', label: t('Status'), sort: (p) => p.enabled },
		{ key: 'owner', label: t('Owner'), sort: (p) => p.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<ProxyHost>[] = $derived([
		...((list ?? []).some((p) => isShared(p)) ? [sharedFilter<ProxyHost>()] : []),
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Enabled'), test: (p) => p.enabled },
				{ value: 'off', label: t('Disabled'), test: (p) => !p.enabled }
			]
		},
		{
			key: 'target',
			label: t('Target'),
			options: [
				{ value: 'container', label: t('container'), test: (p) => p.target_kind === 'container' },
				{ value: 'url', label: t('address'), test: (p) => p.target_kind !== 'container' }
			]
		},
		{
			key: 'https',
			label: t('HTTPS'),
			options: [
				{ value: 'yes', label: t('with certificate'), test: (p) => !!p.cert_id },
				{ value: 'no', label: t('without certificate'), test: (p) => !p.cert_id }
			]
		}
	]);
	const setEnabled = (on: boolean): BulkAction<ProxyHost> => ({
		label: on ? t('Enable') : t('Disable'),
		icon: on ? Power : PowerOff,
		danger: !on,
		run: async (rows) => {
			await runBulk(rows, { label: on ? t('Enable') : t('Disable'), name: (p) => p.domains[0], confirm: !on, skip: noRole('operator'), run: (p) => (on ? api.proxies.enable(p.id) : api.proxies.disable(p.id)) });
			load();
		}
	});
	const bulk: BulkAction<ProxyHost>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: ProxyHost[]) => {
							transferItems = rows.map((p) => ({ type: 'proxy' as const, id: p.id, name: p.domains[0] ?? p.name, owner: p.owner, owner_id: p.owner_id }));
							transferOpen = true;
						}
					}
				]
			: []),
		setEnabled(true),
		setEnabled(false),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (p) => p.domains[0], confirm: true, skip: noRole('owner'), run: (p) => api.proxies.remove(p.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Reverse proxy · Cockpit")}</title></svelte:head>

<PageHeader title={t("Reverse proxy")} subtitle={t("Send a domain to a local port or a Docker container")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={startCreate}><Plus size={15} /> {t("New proxy host")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="proxies"
		rows={list}
		rowId={(p) => p.id}
		{columns}
		{filters}
		{bulk}
		search={(p) => [...p.domains, p.container_name, p.upstream_host, p.owner]}
		placeholder={t("Search domain or target")}
	>
		{#snippet empty()}
			<Empty icon={Waypoints} title={t("No proxy hosts")} text={t("Point a domain at an app running on this server, with HTTPS and optional Cloudflare DNS.")}>
				<button class="btn btn-primary" onclick={startCreate}><Plus size={15} /> {t("New proxy host")}</button>
			</Empty>
		{/snippet}
		{#snippet row(p)}
			<td data-label={t("Domain")}>
				<a class="inline-flex items-center gap-1 font-medium hover:underline" href="{p.cert_id ? 'https' : 'http'}://{p.domains[0]}" target="_blank" rel="noreferrer">{p.domains[0]} <ExternalLink size={11} class="text-zinc-400" /></a>
				{#if p.domains.length > 1}<span class="text-xs muted">+{p.domains.length - 1}</span>{/if}
				{#if p.cf_config_id}<span title={p.cf_proxied ? t('Cloudflare proxied') : t('Cloudflare DNS only')}><Cloud size={12} class="ml-1 inline {p.cf_proxied ? 'text-orange-500' : 'text-zinc-400'}" /></span>{/if}
				{#if sourceLabel(p.source)}<span class="pill pill-violet ml-1">{sourceLabel(p.source)}</span>{/if}
				<RoleBadge item={p} owner={p.owner} compact />
			</td>
			<td data-label={t("Target")} class="mono">
				<span class="inline-flex items-center gap-1">
					<ArrowRight size={12} class="text-zinc-400" />
					{#if p.target_kind === 'container'}<Box size={12} class="text-accent-500" />{p.container_name}:{p.container_port}
					{:else}{p.scheme}://{p.upstream_host}:{p.upstream_port}{/if}
				</span>
			</td>
			<td data-label={t("HTTPS")}>{#if p.cert_id}<Lock size={14} class="text-emerald-500" />{:else}<LockOpen size={14} class="text-zinc-400" />{/if}</td>
			<td data-label={t("Status")}><span class="pill pill-dot {p.enabled ? 'pill-green' : 'pill-zinc'}">{p.enabled ? t('Enabled') : t('Disabled')}</span><UptimeBadge m={mons.get(`proxy:${p.id}`)} /></td>
			<td data-label={t("Owner")} class="muted">{p.owner}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<a class="btn btn-ghost btn-icon btn-sm" title={t("Analytics")} aria-label={t("Analytics")} href="/proxies/{p.id}?tab=analytics"><ChartColumn size={14} /></a>
				<a class="btn btn-ghost btn-icon btn-sm" title={t("Protection")} aria-label={t("Protection")} href="/proxies/{p.id}?tab=protection"><ShieldHalf size={14} /></a>
				{#if allowed(p, 'manager')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => startEdit(p)}><Pencil size={14} /></button>
				{:else if allowed(p, 'operator')}<button class="btn btn-ghost btn-icon btn-sm" title={p.enabled ? t('Disable') : t('Enable')} onclick={() => (p.enabled ? api.proxies.disable(p.id) : api.proxies.enable(p.id)).then(load, toasts.error.bind(toasts))}>{#if p.enabled}<PowerOff size={14} />{:else}<Power size={14} />{/if}</button>{/if}
				{#if isShared(p)}<LeaveShare item={p} type="proxy" id={p.id} name={p.domains[0] ?? p.name} back="/proxies" onleft={load} />{/if}
				{#if allowed(p, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Access")} onclick={() => ((accessFor = p), (accessOpen = true))}><Users size={14} /></button>{/if}
				{#if session.isAdmin && !session.readOnly}<button class="btn btn-ghost btn-icon btn-sm" title={t("Transfer owner")} onclick={() => ((transferItems = [{ type: 'proxy', id: p.id, name: p.domains[0] ?? p.name, owner: p.owner, owner_id: p.owner_id }]), (transferOpen = true))}><ArrowRightLeft size={14} /></button>{/if}
				{#if allowed(p, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(p)}><Trash2 size={14} /></button>{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={editing ? t("Edit {name}", { name: editing.name }) : t('New proxy host')} size="lg">
	{#if editing}
		<div class="tabs -mx-1 mb-3">
			<button type="button" class="tab {mtab === 'general' ? 'tab-active' : ''}" onclick={() => (mtab = 'general')}>{t('General')}</button>
			<button type="button" class="tab {mtab === 'waf' ? 'tab-active' : ''}" onclick={() => (mtab = 'waf')}>{t("WAF")}</button>
		</div>
	{/if}
	<form id="pf" class="space-y-4" onsubmit={submit}>
		{#if editing && mtab === 'waf'}
			<WafEditor bind:value={waf} site={editing.name} />
		{/if}
		<div class="space-y-4 {editing && mtab === 'waf' ? 'hidden' : ''}">
		<div>
			<label class="label" for="pd">{t("Domains")}</label>
			<textarea id="pd" class="textarea mono" rows="2" bind:value={f.domains} placeholder={t("app.example.com")} required></textarea>
		</div>
		{#if !editing}
			<div class="grid gap-3 sm:grid-cols-2">
				<div>
					<label class="label" for="pn">{t("Name")}</label>
					<input id="pn" class="input" bind:value={f.name} placeholder={(domains[0] ?? 'my-app').replace(/[^a-z0-9]+/g, '-')} />
				</div>
				<OwnerSelect bind:value={f.owner_id} />
			</div>
		{/if}
		<div>
			<span class="label">{t("Forward to")}</span>
			<div class="mb-3 inline-flex rounded-md border border-zinc-300 p-0.5 dark:border-zinc-700">
				<button type="button" class="rounded px-3 py-1 text-[13px] {f.target_kind === 'port' ? 'bg-zinc-200 font-medium dark:bg-zinc-700' : 'muted'}" onclick={() => (f.target_kind = 'port')}>{t("Host / port")}</button>
				<button type="button" class="rounded px-3 py-1 text-[13px] {f.target_kind === 'container' ? 'bg-zinc-200 font-medium dark:bg-zinc-700' : 'muted'}" onclick={() => (f.target_kind = 'container')}>{t("Docker container")}</button>
			</div>
			{#if f.target_kind === 'port'}
				<div class="grid grid-cols-[90px_1fr_100px] gap-2">
					<select class="select" bind:value={f.scheme}><option>http</option><option>https</option></select>
					<input class="input mono" bind:value={f.upstream_host} placeholder="127.0.0.1" required />
					<input class="input mono" type="number" min="1" max="65535" bind:value={f.upstream_port} required />
				</div>
			{:else}
				<div class="grid grid-cols-[1fr_120px] gap-2">
					<select class="select" value={f.container_name} onchange={(e) => pickContainer((e.target as HTMLSelectElement).value)} required>
						<option value="" disabled>{t("Choose a container")}</option>
						{#each targets as tg (tg.container)}<option value={tg.container}>{tg.container}{tg.owner ? ` (${tg.owner})` : ''}</option>{/each}
					</select>
					<select class="select mono" bind:value={f.container_port}>
						{#each targetPorts as p (p.private)}<option value={p.private}>{p.private}{p.public ? ` → ${p.public}` : ''}</option>{/each}
						{#if !target?.ports.length}<option value={f.container_port}>{f.container_port}</option>{/if}
					</select>
				</div>
				<p class="hint">{t("Cockpit follows the container when its address changes (restart, recreate).")}</p>
			{/if}
		</div>
		<div class="grid gap-3 sm:grid-cols-2">
			<Toggle bind:checked={f.websocket} label={t("WebSocket support")} />
			<Toggle bind:checked={f.block_exploits} label={t("Block common exploits")} />
			<Toggle bind:checked={f.streaming} label={t("Streaming (no buffering: large uploads, live answers)")} />
			<div>
				<label class="label" for="rt">{t("Read timeout (seconds)")}</label>
				<input id="rt" class="input" type="number" min="1" max="86400" bind:value={f.read_timeout} placeholder={f.websocket ? '3600' : '600'} />
			</div>
			<Toggle bind:checked={f.force_https} label={t("Force HTTPS")} />
			<Toggle bind:checked={f.http2} label={t("HTTP/2")} />
			<Toggle bind:checked={f.hsts} label={t("HSTS")} />
			<div>
				<label class="label" for="mb">{t("Max body (MB)")}</label>
				<input id="mb" class="input" type="number" min="1" bind:value={f.client_max_body_mb} placeholder="100" />
			</div>
		</div>
		{#if editing}
			<div>
				<label class="label" for="pc">{t("Certificate")}</label>
				<select id="pc" class="select" bind:value={f.cert_id}>
					<option value={null}>{t("None (HTTP only)")}</option>
					{#each certs as c (c.id)}<option value={c.id}>{c.name} — {c.domains.join(', ')} ({inDays(c.expires_at)})</option>{/each}
				</select>
			</div>
		{/if}
		<SslDns bind:ssl={f.ssl} bind:dns={f.dns} wildcard={domains.some((d) => d.startsWith('*.'))} {domains} />
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="pf" disabled={busy || !domains.length}>{editing ? t('Save') : t('Create')}</button>
	{/snippet}
</Modal>


<Modal bind:open={accessOpen} title={accessFor ? t('Access · {name}', { name: accessFor.domains[0] ?? accessFor.name }) : ''} size="lg">
	{#if accessFor}<AccessPanel type="proxy" id={accessFor.id} name={accessFor.domains[0] ?? accessFor.name} owner={accessFor.owner} ownerId={accessFor.owner_id} canManage={allowed(accessFor, 'owner')} />{/if}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
