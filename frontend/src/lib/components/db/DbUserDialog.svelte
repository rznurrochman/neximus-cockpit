<script lang="ts">
	// Create / edit one database user: password, grants per database (template or custom privileges), resource
	// limits, lock, remote hosts (IP whitelist) and how to connect remotely.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { Database, DbEngine, DbLimits, DbPrivilegeDef, DbPrivileges, DbUser } from '#lib/types.ts';
	import Modal from '../Modal.svelte';
	import Toggle from '../Toggle.svelte';
	import OwnerSelect from '../OwnerSelect.svelte';
	import RemoteHosts from './RemoteHosts.svelte';
	import ConnectionInfo from './ConnectionInfo.svelte';
	import { Eye, EyeOff, Wand2, Lock } from '@lucide/svelte';

	let {
		open = $bindable(false),
		user = null,
		dbs = [],
		users = [],
		onsaved
	}: {
		open?: boolean;
		user?: DbUser | null;
		dbs?: Database[];
		/** all visible users (remote host quota) */
		users?: DbUser[];
		onsaved: (r: { user: DbUser; password?: string; created: boolean }) => void;
	} = $props();

	type GrantForm = { privileges: DbPrivileges | ''; custom: string[] };
	const zeroLimits = (): DbLimits => ({ max_user_connections: 0, max_queries_per_hour: 0, max_updates_per_hour: 0, max_connections_per_hour: 0 });

	let tab = $state<'access' | 'limits' | 'remote'>('access');
	let engine = $state<DbEngine>('mariadb');
	let username = $state('');
	let password = $state('');
	let showPw = $state(false);
	let locked = $state(false);
	let owner = $state<number | undefined>(undefined);
	let grants = $state<Record<number, GrantForm>>({});
	let limits = $state<DbLimits>(zeroLimits());
	let hosts = $state<{ host: string; note: string | null; created_at?: number }[]>([]);
	let privs = $state<DbPrivilegeDef[]>([]);
	let privsFor = '';
	let busy = $state(false);
	let current = $state<DbUser | null>(null);

	// reset the form each time the dialog opens
	let wasOpen = false;
	$effect(() => {
		if (open && !wasOpen) init();
		wasOpen = open;
	});
	function init() {
		const u = user;
		current = u;
		tab = 'access';
		engine = u?.engine ?? 'mariadb';
		username = u?.username ?? '';
		password = '';
		showPw = false;
		locked = !!u?.locked;
		owner = undefined;
		grants = Object.fromEntries((u?.grants ?? []).map((g) => [g.database_id, { privileges: g.privileges, custom: [...(g.custom ?? [])] }]));
		limits = { ...zeroLimits(), ...(u?.limits ?? {}) };
		hosts = (u?.remote_hosts ?? []).map((h) => ({ ...h }));
	}
	$effect(() => {
		const e = engine;
		if (!open || privsFor === e) return;
		privsFor = e;
		api.databases.privileges(e).then((p) => (privs = p)).catch(() => (privs = []));
	});

	const sameEngine = $derived(dbs.filter((d) => d.engine === engine));
	const canRemote = $derived(session.can('can_db_remote'));
	const remoteUsed = $derived(users.filter((u) => u.id !== current?.id).reduce((n, u) => n + (u.remote_hosts?.length ?? 0), 0));
	const privGroups = $derived(
		(['data', 'structure', 'admin'] as const).map((g) => ({ g, items: privs.filter((p) => p.group === g) })).filter((x) => x.items.length)
	);
	const groupLabel = (g: string) => (g === 'data' ? t('Data') : g === 'structure' ? t('Structure') : t('Administration'));

	function generate() {
		const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
		const r = crypto.getRandomValues(new Uint32Array(20));
		password = Array.from(r, (x) => abc[x % abc.length]).join('');
		showPw = true;
	}
	function setTemplate(id: number, p: DbPrivileges | '') {
		const g = grants[id] ?? { privileges: '', custom: [] };
		grants = { ...grants, [id]: { privileges: p, custom: p === 'custom' && !g.custom.length ? ['SELECT'] : g.custom } };
	}
	function togglePriv(id: number, name: string, on: boolean) {
		const g = grants[id];
		if (!g) return;
		const set = new Set(g.custom);
		if (on) set.add(name);
		else set.delete(name);
		grants = { ...grants, [id]: { ...g, custom: [...set] } };
	}

	function grantList() {
		return Object.entries($state.snapshot(grants))
			.filter(([, g]) => g.privileges)
			.map(([id, g]) => ({
				database_id: Number(id),
				privileges: g.privileges as DbPrivileges,
				custom: g.privileges === 'custom' ? g.custom : undefined
			}));
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		for (const g of grantList()) {
			if (g.privileges === 'custom' && !g.custom?.length) {
				toasts.error(t('Pick at least one privilege for {db}', { db: dbs.find((d) => d.id === g.database_id)?.name ?? '' }));
				tab = 'access';
				return;
			}
		}
		const lim = $state.snapshot(limits);
		for (const k of Object.keys(lim) as (keyof DbLimits)[]) lim[k] = Math.max(0, Math.floor(Number(lim[k]) || 0));
		busy = true;
		try {
			if (current) {
				const u = await api.databases.updateUser(current.id, { password: password || undefined, grants: grantList(), locked, limits: lim });
				onsaved({ user: u, password: password || undefined, created: false });
			} else {
				const r = await api.databases.createUser({
					engine,
					username: username.trim(),
					password: password || undefined,
					grants: grantList(),
					locked,
					limits: lim,
					remote_hosts: canRemote && hosts.length ? hosts.map((h) => ({ host: h.host, note: h.note })) : undefined,
					owner_id: owner
				});
				onsaved({ user: r, password: r.password ?? (password || undefined), created: true });
			}
			open = false;
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	const firstDb = $derived(current?.grants?.[0]?.database ?? '');
</script>

<Modal bind:open title={current ? t('Edit {username}', { username: current.username }) : t('New database user')} size="lg">
	<form id="dbuf" class="space-y-4" onsubmit={save}>
		<div class="grid gap-3 sm:grid-cols-2">
			{#if !current}
				<div>
					<label class="label" for="ue">{t('Engine')}</label>
					<select id="ue" class="select" bind:value={engine}><option value="mariadb">MariaDB</option><option value="postgres">{t('PostgreSQL')}</option></select>
				</div>
				<div><label class="label" for="un">{t('Username')}</label><input id="un" class="input mono" bind:value={username} pattern="[A-Za-z][A-Za-z0-9_]*" maxlength="32" required /></div>
			{/if}
			<div class="sm:col-span-2">
				<label class="label" for="up">{current ? t('New password (leave empty to keep)') : t('Password')}</label>
				<div class="flex gap-2">
					<input id="up" class="input mono min-w-0 flex-1" type={showPw ? 'text' : 'password'} bind:value={password} placeholder={current ? '' : t('generate')} autocomplete="new-password" />
					<button type="button" class="btn btn-icon" title={showPw ? t('Hide') : t('Show')} onclick={() => (showPw = !showPw)}>{#if showPw}<EyeOff size={14} />{:else}<Eye size={14} />{/if}</button>
					<button type="button" class="btn" onclick={generate}><Wand2 size={14} /> {t('Generate')}</button>
				</div>
			</div>
		</div>
		<div class="flex flex-wrap items-center gap-4">
			<Toggle bind:checked={locked} label={t('Locked')} hint={t('A locked user cannot log in; existing grants stay')} />
			{#if !current}<OwnerSelect bind:value={owner} />{/if}
		</div>

		<div class="tabs">
			<button type="button" class="tab {tab === 'access' ? 'tab-active' : ''}" onclick={() => (tab = 'access')}>{t('Access')}</button>
			<button type="button" class="tab {tab === 'limits' ? 'tab-active' : ''}" onclick={() => (tab = 'limits')}>{t('Limits')}</button>
			{#if canRemote}<button type="button" class="tab {tab === 'remote' ? 'tab-active' : ''}" onclick={() => (tab = 'remote')}>{t('Remote access')} {hosts.length ? `(${hosts.length})` : ''}</button>{/if}
		</div>

		{#if tab === 'access'}
			<div class="max-h-[22rem] space-y-1 overflow-y-auto rounded-md border border-zinc-200 p-2 dark:border-zinc-800">
				{#each sameEngine as d (d.id)}
					{@const g = grants[d.id]}
					<div class="rounded px-1 py-1 text-[13px]">
						<div class="flex items-center justify-between gap-2">
							<span class="mono truncate">{d.name}</span>
							<select class="select h-7 w-40" value={g?.privileges ?? ''} onchange={(e) => setTemplate(d.id, e.currentTarget.value as DbPrivileges | '')}>
								<option value="">{t('No access')}</option>
								<option value="all">{t('Owner (all)')}</option>
								<option value="readwrite">{t('Read / write')}</option>
								<option value="readonly">{t('Read only')}</option>
								<option value="custom">{t('Custom…')}</option>
							</select>
						</div>
						{#if g?.privileges === 'custom'}
							<div class="mt-2 space-y-2 rounded-md bg-zinc-50 p-2 dark:bg-zinc-900">
								{#each privGroups as pg (pg.g)}
									<div>
										<div class="mb-1 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{groupLabel(pg.g)}</div>
										<div class="flex flex-wrap gap-x-3 gap-y-1">
											{#each pg.items as p (p.name)}
												<label class="flex items-center gap-1.5 text-xs" title={p.description}>
													<input type="checkbox" class="checkbox" checked={g.custom.includes(p.name)} onchange={(e) => togglePriv(d.id, p.name, e.currentTarget.checked)} />
													<span class="mono">{p.name}</span>
												</label>
											{/each}
										</div>
									</div>
								{:else}
									<p class="text-xs muted">{t('Loading privileges…')}</p>
								{/each}
							</div>
						{/if}
					</div>
				{:else}
					<div class="text-[13px] muted">{t('No {engine} databases yet.', { engine: engine === 'mariadb' ? 'MariaDB' : 'PostgreSQL' })}</div>
				{/each}
			</div>
		{:else if tab === 'limits'}
			<p class="text-xs muted">{t('Stops one application from using up the server. 0 = unlimited.')}</p>
			<div class="grid gap-3 sm:grid-cols-2">
				<div><label class="label" for="l1">{t('Max simultaneous connections')}</label><input id="l1" class="input" type="number" min="0" bind:value={limits.max_user_connections} /></div>
				{#if engine === 'mariadb'}
					<div><label class="label" for="l2">{t('Queries per hour')}</label><input id="l2" class="input" type="number" min="0" bind:value={limits.max_queries_per_hour} /></div>
					<div><label class="label" for="l3">{t('Updates per hour')}</label><input id="l3" class="input" type="number" min="0" bind:value={limits.max_updates_per_hour} /></div>
					<div><label class="label" for="l4">{t('Connections per hour')}</label><input id="l4" class="input" type="number" min="0" bind:value={limits.max_connections_per_hour} /></div>
				{:else}
					<p class="text-xs muted sm:col-span-2">{t('PostgreSQL only supports a connection limit per user.')}</p>
				{/if}
			</div>
		{:else if tab === 'remote' && canRemote}
			<div class="space-y-3">
				<p class="text-xs muted"><Lock size={11} class="inline" /> {t('Only the addresses below can reach the database port, and only over SSL. The firewall opens the port for these addresses only.')}</p>
				<RemoteHosts user={current} bind:hosts used={remoteUsed} onchange={(u) => (current = u)} />
				{#if hosts.length && (current || username)}
					<ConnectionInfo user={{ username: current?.username ?? username, connection: current?.connection ?? null }} {engine} database={firstDb} />
				{/if}
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="dbuf" disabled={busy || session.readOnly}>{t('Save')}</button>
	{/snippet}
</Modal>
