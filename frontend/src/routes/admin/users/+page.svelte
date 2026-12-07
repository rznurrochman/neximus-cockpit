<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { User, Usage, Permissions } from '#lib/types.ts';
	import { ago, day } from '#lib/format.ts';
	import { defaultPermissions } from '#lib/permissions.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import PermissionsEditor from '#lib/components/PermissionsEditor.svelte';
	import UserShares from '#lib/components/share/UserShares.svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Plus, KeyRound, SlidersHorizontal, Trash2, UserX, UserCheck, ShieldCheck, Eye, Share2 } from '@lucide/svelte';
	import { viewAs } from '#lib/viewas.ts';

	type Row = User & { usage: Usage };
	let list = $state<Row[] | null>(null);
	let createOpen = $state(false);
	let permOpen = $state(false);
	let editing = $state<Row | null>(null);
	let perms = $state<Permissions>(defaultPermissions());
	// user dialog tab: permissions & quotas / shared resources (phase 9)
	let utab = $state<'perms' | 'shares'>('perms');
	let c = $state({ username: '', email: '', password: '', role: 'user' as 'admin' | 'user', perms: defaultPermissions() });

	async function load() {
		try {
			list = await api.admin.users();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(async () => {
		await load();
		// /admin/users?edit=<id>[&tab=shares] (links from the Access tab of a resource)
		const edit = Number(page.url.searchParams.get('edit'));
		const u = edit ? list?.find((x) => x.id === edit) : null;
		if (u) startPerms(u, page.url.searchParams.get('tab') === 'shares' ? 'shares' : 'perms');
		if (edit) goto('/admin/users', { replaceState: true });
	});

	function genPassword() {
		const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
		c.password = Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => set[x % set.length]).join('');
	}
	function startCreate() {
		c = { username: '', email: '', password: '', role: 'user', perms: defaultPermissions() };
		genPassword();
		createOpen = true;
	}
	async function create(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.admin.createUser({ username: c.username.trim(), email: c.email.trim() || undefined, password: c.password, role: c.role, permissions: c.role === 'user' ? c.perms : undefined });
			createOpen = false;
			toasts.ok(t("User {username} created", { username: c.username }));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	function startPerms(u: Row, tabName: 'perms' | 'shares' = 'perms') {
		editing = u;
		utab = u.role === 'admin' ? 'shares' : tabName;
		perms = { ...defaultPermissions(), ...u.permissions };
		permOpen = true;
	}
	async function savePerms() {
		if (!editing) return;
		try {
			await api.admin.permissions(editing.id, perms);
			permOpen = false;
			toasts.ok(t('Permissions saved'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function resetPassword(u: Row) {
		const p = await dialogs.prompt({ title: t("New password for {username}", { username: u.username }), label: t('Password (8+ characters)'), type: 'text', confirm: t('Set password') });
		if (!p) return;
		try {
			await api.admin.password(u.id, p);
			toasts.ok(t('Password changed'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function setActive(u: Row, active: boolean) {
		try {
			await api.admin.updateUser(u.id, { active });
			toasts.ok(active ? t('Account enabled') : t('Account suspended'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function setRole(u: Row) {
		const role = u.role === 'admin' ? 'user' : 'admin';
		if (!(await dialogs.confirm({ title: t("Make {username} {v}?", { username: u.username, v: role === 'admin' ? 'an administrator' : 'a regular user' }), confirm: t('Change role') }))) return;
		try {
			await api.admin.updateUser(u.id, { role });
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(u: Row) {
		const r = await dialogs.confirmCheck({ title: t("Delete {username}?", { username: u.username }), body: t('Their websites, databases, FTP accounts and containers are removed from the panel.'), check: t('Also delete their files (/var/www/users/') + u.username + ')', confirm: t('Delete user'), danger: true });
		if (!r.ok) return;
		try {
			await api.admin.deleteUser(u.id, r.checked);
			toasts.ok(t('User deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	const q = (used: number, max: number) => `${used}/${max > 0 ? max : '∞'}`;

	const columns: Col<Row>[] = [
		{ key: 'user', label: t('User'), sort: (u) => u.username },
		{ key: 'role', label: t('Role'), sort: (u) => u.role },
		{ key: 'active', label: t('Status'), sort: (u) => u.active },
		{ key: 'sites', label: t('Sites'), sort: (u) => u.usage?.websites ?? 0 },
		{ key: 'dbs', label: t('DBs'), sort: (u) => u.usage?.databases ?? 0 },
		{ key: 'containers', label: t('Containers'), sort: (u) => u.usage?.containers ?? 0 },
		{ key: 'disk', label: t('Disk MB'), sort: (u) => u.usage?.disk_mb ?? 0 },
		{ key: 'login', label: t('Last login'), sort: (u) => u.last_login_at },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Row>[] = [
		{
			key: 'role',
			label: t('Role'),
			options: [
				{ value: 'admin', label: 'admin', test: (u) => u.role === 'admin' },
				{ value: 'user', label: 'user', test: (u) => u.role === 'user' }
			]
		},
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Active'), test: (u) => u.active },
				{ value: 'off', label: t('Suspended'), test: (u) => !u.active }
			]
		}
	];
	// never act on yourself, even if a stale selection says so
	const notMe = (u: Row) => (u.id === session.user?.id ? t('your own account') : null);
	const setActiveBulk = (on: boolean): BulkAction<Row> => ({
		label: on ? t('Enable') : t('Suspend'),
		icon: on ? UserCheck : UserX,
		danger: !on,
		run: async (rows) => {
			await runBulk(rows, { label: on ? t('Enable') : t('Suspend'), name: (u) => u.username, confirm: !on, skip: notMe, run: (u) => api.admin.updateUser(u.id, { active: on }) });
			load();
		}
	});
	const bulk: BulkAction<Row>[] = [
		setActiveBulk(true),
		setActiveBulk(false),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, {
					label: t('Delete'),
					name: (u) => u.username,
					confirm: true,
					skip: notMe,
					check: t('Also delete their files (/var/www/users/…)'),
					run: (u, files) => api.admin.deleteUser(u.id, files)
				});
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Users · Cockpit")}</title></svelte:head>

<PageHeader title={t("Users")} subtitle={t("Tenants, feature access and quotas")}>
	{#snippet actions()}<button class="btn btn-primary" onclick={startCreate}><Plus size={15} /> {t("New user")}</button>{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="admin-users"
		rows={list}
		rowId={(u) => u.id}
		{columns}
		{filters}
		{bulk}
		selectable={(u) => u.id !== session.user?.id}
		search={(u) => [u.username, u.email, u.role]}
		placeholder={t("Search user or email")}
	>
		{#snippet row(u)}
			<td data-label={t("User")}><div class="font-medium">{u.username}{#if u.totp_enabled}<ShieldCheck size={12} class="ml-1 inline text-emerald-500" />{/if}</div><div class="text-xs muted">{u.email ?? ''}</div></td>
			<td data-label={t("Role")}><button onclick={() => setRole(u)} disabled={u.id === session.user?.id} class="pill {u.role === 'admin' ? 'pill-violet' : 'pill-zinc'}">{u.role}</button></td>
			<td data-label={t("Status")}><span class="pill pill-dot {u.active ? 'pill-green' : 'pill-red'}">{u.active ? t('Active') : t('Suspended')}</span></td>
			<td data-label={t("Sites")}>{u.role === 'admin' ? u.usage?.websites ?? 0 : q(u.usage?.websites ?? 0, u.permissions.max_websites)}</td>
			<td data-label={t("DBs")}>{u.role === 'admin' ? u.usage?.databases ?? 0 : q(u.usage?.databases ?? 0, u.permissions.max_databases)}</td>
			<td data-label={t("Containers")}>{u.role === 'admin' ? u.usage?.containers ?? 0 : q(u.usage?.containers ?? 0, u.permissions.max_containers)}</td>
			<td data-label={t("Disk MB")}>{u.role === 'admin' ? u.usage?.disk_mb ?? 0 : q(u.usage?.disk_mb ?? 0, u.permissions.disk_quota_mb)}</td>
			<td data-label={t("Last login")} class="muted" title={day(u.created_at)}>{ago(u.last_login_at)}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				{#if u.role === 'user' && u.active}<button class="btn btn-ghost btn-sm gap-1 text-orange-600 dark:text-orange-400" title={t("See the panel exactly as this user does (read-only)")} onclick={() => viewAs(u.id)}><Eye size={14} /><span class="hidden xl:inline">{t("View as")}</span></button>{/if}
				{#if u.role === 'user'}<button class="btn btn-ghost btn-icon btn-sm" title={t("Permissions & quotas")} onclick={() => startPerms(u)}><SlidersHorizontal size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Shared resources")} onclick={() => startPerms(u, 'shares')}><Share2 size={14} /></button>{/if}
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Reset password")} onclick={() => resetPassword(u)}><KeyRound size={14} /></button>
				{#if u.id !== session.user?.id}
					{#if u.active}<button class="btn btn-ghost btn-icon btn-sm" title={t("Suspend")} onclick={() => setActive(u, false)}><UserX size={14} /></button>
					{:else}<button class="btn btn-ghost btn-icon btn-sm" title={t("Enable")} onclick={() => setActive(u, true)}><UserCheck size={14} /></button>{/if}
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(u)}><Trash2 size={14} /></button>
				{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open={createOpen} title={t("New user")} size="lg">
	<form id="uc" class="space-y-4" onsubmit={create}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div><label class="label" for="un">{t("Username")}</label><input id="un" class="input mono" bind:value={c.username} pattern="[a-z][a-z0-9_]{'{2,30}'}" required /><p class="hint">{t("Linux user cp-")}{c.username || 'name'}{t(", home /var/www/users/")}{c.username || 'name'}</p></div>
			<div><label class="label" for="ue">{t("Email")}</label><input id="ue" class="input" type="email" bind:value={c.email} /></div>
			<div><label class="label" for="up">{t("Password")}</label><div class="flex gap-2"><input id="up" class="input mono" bind:value={c.password} minlength="8" required /><button type="button" class="btn" onclick={genPassword}>{t("Generate")}</button></div></div>
			<div><label class="label" for="ur">{t("Role")}</label><select id="ur" class="select" bind:value={c.role}><option value="user">{t("User (tenant)")}</option><option value="admin">{t("Administrator")}</option></select></div>
		</div>
		{#if c.role === 'user'}<PermissionsEditor bind:value={c.perms} />{:else}<p class="text-[13px] muted">{t("Administrators have every feature and no quotas.")}</p>{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (createOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="uc">{t("Create user")}</button>
	{/snippet}
</Modal>

<Modal bind:open={permOpen} title={editing?.username ?? ''} size="lg">
	<div class="tabs -mx-5 -mt-5 mb-4 px-3">
		{#if editing?.role !== 'admin'}<button class="tab {utab === 'perms' ? 'tab-active' : ''}" onclick={() => (utab = 'perms')}>{t("Permissions & quotas")}</button>{/if}
		<button class="tab {utab === 'shares' ? 'tab-active' : ''}" onclick={() => (utab = 'shares')}>{t("Shared resources")}</button>
	</div>
	{#if utab === 'perms'}
		<PermissionsEditor bind:value={perms} />
	{:else if editing}
		<UserShares userId={editing.id} username={editing.username} />
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (permOpen = false)}>{utab === 'perms' ? t("Cancel") : t("Close")}</button>
		{#if utab === 'perms'}<button class="btn btn-primary" onclick={savePerms}>{t("Save")}</button>{/if}
	{/snippet}
</Modal>
