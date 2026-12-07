<script lang="ts">
	// Database users: lock state, remote (IP whitelisted) hosts, resource limits and grants per database.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { Database, DbUser, DbEngine, DbLimits } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import DbUserDialog from '#lib/components/db/DbUserDialog.svelte';
	import RemoteRestart from '#lib/components/db/RemoteRestart.svelte';
	import { Plus, Trash2, KeyRound, Pencil, Users, RefreshCw, Lock, LockOpen, Globe } from '@lucide/svelte';

	let dbs = $state<Database[]>([]);
	let users = $state<DbUser[] | null>(null);
	let editing = $state<DbUser | null>(null);
	let dlgOpen = $state(false);
	let secret = $state<{ title: string; user: string; password: string } | null>(null);
	let secretOpen = $state(false);
	let restartPrompt: RemoteRestart | undefined = $state();

	async function load() {
		try {
			[dbs, users] = await Promise.all([api.databases.list(), api.databases.users()]);
		} catch (e) {
			toasts.error(e);
			users ??= [];
		}
	}
	onMount(load);

	const label = (e: DbEngine) => (e === 'mariadb' ? 'MariaDB' : t('PostgreSQL'));
	const privLabel = (p: string) => ({ all: t('owner'), readwrite: t('read/write'), readonly: t('read only'), custom: t('custom') })[p] ?? p;
	function limitsText(l: DbLimits | undefined): string {
		if (!l) return '—';
		const parts: string[] = [];
		if (l.max_user_connections) parts.push(t('{n} conn', { n: l.max_user_connections }));
		if (l.max_queries_per_hour) parts.push(t('{n} q/h', { n: l.max_queries_per_hour }));
		if (l.max_updates_per_hour) parts.push(t('{n} upd/h', { n: l.max_updates_per_hour }));
		if (l.max_connections_per_hour) parts.push(t('{n} conn/h', { n: l.max_connections_per_hour }));
		return parts.join(' · ') || t('unlimited');
	}

	function edit(u: DbUser | null) {
		editing = u;
		dlgOpen = true;
	}
	function saved(r: { user: DbUser; password?: string; created: boolean }) {
		toasts.ok(r.created ? t('Database user created') : t('User saved'));
		if (r.created && r.password) {
			secret = { title: t('Database user created'), user: r.user.username, password: r.password };
			secretOpen = true;
		}
		if (r.created) restartPrompt?.ask(r.user.engine, r.user.restart_required);
		load();
	}
	async function showPassword(u: DbUser) {
		try {
			const r = await api.databases.userPassword(u.id);
			secret = { title: t('Database user'), user: u.username, password: r.password };
			secretOpen = true;
		} catch (e) {
			toasts.error(e);
		}
	}
	async function setLock(u: DbUser, locked: boolean) {
		try {
			await api.databases.updateUser(u.id, { locked });
			toasts.ok(locked ? t('{user} locked', { user: u.username }) : t('{user} unlocked', { user: u.username }));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(u: DbUser) {
		if (!(await dialogs.confirm({ title: t('Delete user {username}?', { username: u.username }), body: t('Its remote hosts and firewall rules are removed too.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.databases.removeUser(u.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<DbUser>[] = [
		{ key: 'user', label: t('User'), sort: (u) => u.username },
		{ key: 'engine', label: t('Engine'), sort: (u) => u.engine },
		{ key: 'status', label: t('Status'), sort: (u) => !!u.locked },
		{ key: 'remote', label: t('Remote'), sort: (u) => u.remote_hosts?.length ?? 0 },
		{ key: 'limits', label: t('Limits'), sort: (u) => u.limits?.max_user_connections ?? 0 },
		{ key: 'access', label: t('Access'), sort: (u) => u.grants.length },
		{ key: 'owner', label: t('Owner'), sort: (u) => u.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<DbUser>[] = [
		{
			key: 'engine',
			label: t('Engine'),
			options: [
				{ value: 'mariadb', label: 'MariaDB', test: (u) => u.engine === 'mariadb' },
				{ value: 'postgres', label: t('PostgreSQL'), test: (u) => u.engine === 'postgres' }
			]
		},
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'active', label: t('Active'), test: (u) => !u.locked },
				{ value: 'locked', label: t('Locked'), test: (u) => !!u.locked }
			]
		},
		{
			key: 'remote',
			label: t('Remote'),
			options: [
				{ value: 'yes', label: t('With remote hosts'), test: (u) => (u.remote_hosts?.length ?? 0) > 0 },
				{ value: 'no', label: t('Local only'), test: (u) => !u.remote_hosts?.length }
			]
		}
	];
	const bulk: BulkAction<DbUser>[] = [
		{
			label: t('Lock'),
			icon: Lock,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Lock'), name: (u) => u.username, run: (u) => api.databases.updateUser(u.id, { locked: true }) });
				load();
			}
		},
		{
			label: t('Unlock'),
			icon: LockOpen,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Unlock'), name: (u) => u.username, run: (u) => api.databases.updateUser(u.id, { locked: false }) });
				load();
			}
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (u) => u.username, confirm: true, run: (u) => api.databases.removeUser(u.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t('Database users · Cockpit')}</title></svelte:head>

<PageHeader title={t('Database users')} subtitle={t('Accounts, privileges, limits and remote access')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t('Refresh')}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" disabled={session.readOnly} onclick={() => edit(null)}><Plus size={15} /> {t('New user')}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="database-users"
		rows={users}
		rowId={(u) => u.id}
		{columns}
		{filters}
		{bulk}
		search={(u) => [u.username, u.host, u.owner, ...u.grants.map((g) => g.database), ...(u.remote_hosts ?? []).map((h) => h.host)]}
		placeholder={t('Search user, database, IP, owner')}
		emptyTitle={t('No database users')}
		emptyIcon={Users}
	>
		{#snippet row(u)}
			<td data-label={t('User')} class="mono font-medium">{u.username}</td>
			<td data-label={t('Engine')}><span class="pill {u.engine === 'mariadb' ? 'pill-blue' : 'pill-violet'}">{label(u.engine)}</span></td>
			<td data-label={t('Status')}>
				{#if u.locked}<span class="pill pill-red"><Lock size={10} /> {t('Locked')}</span>{:else}<span class="pill pill-green pill-dot">{t('Active')}</span>{/if}
			</td>
			<td data-label={t('Remote')}>
				{#if u.remote_hosts?.length}
					<span class="pill pill-amber" title={u.remote_hosts.map((h) => h.host).join(', ')}><Globe size={10} /> {u.remote_hosts.length}</span>
				{:else}<span class="muted text-xs">{t('local')}</span>{/if}
			</td>
			<td data-label={t('Limits')} class="text-xs muted">{limitsText(u.limits)}</td>
			<td data-label={t('Access')} class="text-xs">{u.grants.map((g) => `${g.database} (${privLabel(g.privileges)})`).join(', ') || '—'}</td>
			<td data-label={t('Owner')} class="muted">{u.owner}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Show password')} onclick={() => showPassword(u)}><KeyRound size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={u.locked ? t('Unlock') : t('Lock')} disabled={session.readOnly} onclick={() => setLock(u, !u.locked)}>{#if u.locked}<LockOpen size={14} />{:else}<Lock size={14} />{/if}</button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Edit')} onclick={() => edit(u)}><Pencil size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} disabled={session.readOnly} onclick={() => remove(u)}><Trash2 size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>

<DbUserDialog bind:open={dlgOpen} user={editing} {dbs} users={users ?? []} onsaved={saved} />

<Modal bind:open={secretOpen} title={secret?.title ?? ''} size="sm">
	{#if secret}
		<div class="space-y-3 text-[13px]">
			<div><div class="label">{t('Username')}</div><div class="flex items-center gap-1"><span class="code">{secret.user}</span><CopyButton text={secret.user} /></div></div>
			<div><div class="label">{t('Password')}</div><div class="flex items-center gap-1"><span class="code break-all">{secret.password}</span><CopyButton text={secret.password} /></div></div>
			<p class="text-xs muted">{t('Host: localhost (127.0.0.1)')}</p>
		</div>
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (secretOpen = false)}>{t('Done')}</button>{/snippet}
</Modal>

<RemoteRestart bind:this={restartPrompt} />
