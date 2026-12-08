<script lang="ts">
	// Remote access of a database engine: is it listening publicly, TLS, the firewall rules derived from the users'
	// remote hosts, and a pending restart (the first remote host switches bind-address, which needs one).
	import DataTable, { type Col } from '#lib/components/DataTable.svelte';
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { DbEngine, DbRemote } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { errorText } from '#lib/ui.svelte.ts';
	import { DatabaseZap } from '@lucide/svelte';
	import EngineSwitch from '#lib/components/db/EngineSwitch.svelte';
	import { downloadCa } from '#lib/components/db/ca.ts';
	import { RefreshCw, Download, RotateCw, Clock, ShieldCheck, ShieldAlert, Network, BrickWall, CircleCheck, CircleAlert } from '@lucide/svelte';

	let engine = $state<DbEngine>('mariadb');
	let r = $state<DbRemote | null>(null);
	let busy = $state(false);
	let loadError = $state('');

	async function load(e: DbEngine) {
		r = null;
		loadError = '';
		try {
			r = await api.databases.remote(e);
		} catch (err) {
			loadError = errorText(err);
		}
	}
	$effect(() => {
		load(engine);
	});

	async function restart(when: 'now' | 'schedule') {
		if (when === 'now' && !(await dialogs.confirm({ title: t('Restart {engine} now?', { engine: name }), body: t('Websites and apps lose the database for about 5–10 seconds.'), confirm: t('Restart now') }))) return;
		busy = true;
		try {
			const x = await api.databases.restart(engine, when);
			toasts.ok(when === 'now' ? t('{engine} restarted', { engine: name }) : t('Restart scheduled at {at}', { at: x.scheduled_at ? new Date(x.scheduled_at * 1000).toLocaleString(i18n.locale) : '01:00 WIB' }));
			load(engine);
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	const name = $derived(engine === 'mariadb' ? 'MariaDB' : 'PostgreSQL');
	// ufw (Debian, Ubuntu, Arch) or firewalld (RHEL family); API answers before the port have no backend: ufw
	const firewallName = $derived(r?.firewall_backend ?? 'ufw');
	type Rule = DbRemote['rules'][number];
	const columns: Col<Rule>[] = [
		{ key: 'source', label: t('Source'), sort: (x) => x.source },
		{ key: 'users', label: t('Users'), sort: (x) => x.users.length },
		{ key: 'port', label: t('Port') }
	];
</script>

<svelte:head><title>{t('Database remote access · Cockpit')}</title></svelte:head>

<PageHeader title={t('Remote access')} subtitle={t('Database port opened only for whitelisted IPs, SSL required')}>
	{#snippet actions()}
		<EngineSwitch bind:engine />
		<button class="btn btn-ghost btn-icon" onclick={() => load(engine)} title={t('Refresh')}><RefreshCw size={15} /></button>
	{/snippet}
</PageHeader>

{#if !r && loadError}
	<div class="card"><Empty icon={DatabaseZap} title={t('Remote access status unavailable')} text={loadError} /></div>
{:else if !r}
	<div class="card"><Loading /></div>
{:else}
	{#if r.restart_required}
		<div class="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[13px]">
			<div class="flex items-center gap-2"><CircleAlert size={16} class="text-amber-500" /> {t('{engine} must restart before remote connections work (listen address changed).', { engine: name })}</div>
			{#if session.isAdmin}
				<div class="flex gap-2">
					<button class="btn btn-sm" disabled={busy || session.readOnly} onclick={() => restart('schedule')}><Clock size={13} /> {t('Schedule 01:00 WIB')}</button>
					<button class="btn btn-sm btn-primary" disabled={busy || session.readOnly} onclick={() => restart('now')}><RotateCw size={13} /> {t('Restart now')}</button>
				</div>
			{:else}
				<span class="text-xs muted">{t('The administrator applies the restart.')}</span>
			{/if}
		</div>
	{/if}

	{#if r.firewall_active === false}
		<div class="mb-3 flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-[13px]">
			<CircleAlert size={16} class="shrink-0 text-red-500" />
			<span>{t('The firewall ({backend}) is not active, so remote hosts cannot be added: the database port would be open to everyone. Enable it under Security → Firewall.', { backend: firewallName })}</span>
		</div>
	{/if}

	<div class="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
		<div class="card p-4">
			<div class="flex items-center gap-2 text-xs muted"><Network size={14} /> {t('Listening')}</div>
			<div class="mt-1 text-lg font-semibold">{r.listening_public ? t('Public') : t('Local only')}</div>
			<div class="mono text-xs muted">{r.bind_address ?? '—'}:{r.port}</div>
		</div>
		<div class="card p-4">
			<div class="flex items-center gap-2 text-xs muted">{#if r.tls.enabled}<ShieldCheck size={14} class="text-emerald-500" />{:else}<ShieldAlert size={14} class="text-amber-500" />{/if} TLS</div>
			<div class="mt-1 text-lg font-semibold">{r.tls.enabled ? t('Enabled') : t('Not set up yet')}</div>
			{#if r.tls.ca_fingerprint}<div class="mono truncate text-[11px] muted" title={r.tls.ca_fingerprint}>{r.tls.ca_fingerprint}</div>{/if}
		</div>
		<div class="card p-4">
			<div class="flex items-center gap-2 text-xs muted"><BrickWall size={14} /> {t('Firewall')}</div>
			<div class="mt-1 flex items-center gap-1.5 text-lg font-semibold">
				{#if r.firewall_ok}<CircleCheck size={16} class="text-emerald-500" /> {t('In sync')}{:else}<CircleAlert size={16} class="text-amber-500" /> {t('Out of sync')}{/if}
			</div>
			<div class="text-xs muted">{t('{n} allowed sources', { n: r.rules.length })}</div>
		</div>
		<div class="card flex flex-col justify-between gap-2 p-4">
			<div class="text-xs muted">{t('Clients verify the server with the CA certificate.')}</div>
			<button class="btn btn-sm" disabled={!r.tls.enabled} onclick={() => downloadCa(engine)}><Download size={13} /> {t('Download CA')}</button>
		</div>
	</div>

	<div class="card">
		<div class="border-b border-zinc-200 px-4 py-3 text-[13px] dark:border-zinc-800">
			<div class="font-medium">{t('Allowed sources')}</div>
			<p class="text-xs muted">{t('Derived from the remote hosts of database users; add or remove them on the Users tab. No sources = port closed.')}</p>
		</div>
		<DataTable
			key="db-remote-rules"
			rows={r.rules}
			rowId={(x) => x.source}
			{columns}
			search={(x) => [x.source, ...x.users]}
			placeholder={t('Search IP or user')}
			emptyTitle={t('No remote access')}
			emptyText={t('The database port is closed to the internet.')}
			emptyIcon={ShieldCheck}
			bare
		>
			{#snippet row(x)}
				<td data-label={t('Source')} class="mono font-medium">{x.source}</td>
				<td data-label={t('Users')}><span class="flex flex-wrap gap-1">{#each x.users as u (u)}<a class="pill pill-blue mono" href="/databases/users?q={encodeURIComponent(u)}">{u}</a>{/each}</span></td>
				<td data-label={t('Port')} class="mono muted">{r?.port}/tcp</td>
			{/snippet}
		</DataTable>
	</div>
{/if}
