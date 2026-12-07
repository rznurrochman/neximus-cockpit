<script lang="ts">
	// "Access" tab of a resource: its collaborators (viewer / operator / manager) for the owner and admins.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { ROLES, roleLabel, rolePill, roleAbilities, roleTooltip, typeLabel, FEATURE_OF } from '#lib/access.ts';
	import type { ResourceType, Share, ShareRole } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import Modal from '../Modal.svelte';
	import Loading from '../Loading.svelte';
	import { UserPlus, Trash2, Info, CircleAlert, Users } from '@lucide/svelte';

	let {
		type,
		id,
		name,
		owner = '',
		ownerId = undefined,
		canManage = true
	}: { type: ResourceType; id: number | string; name: string; owner?: string | null; ownerId?: number | null; canManage?: boolean } = $props();

	let shares = $state<Share[] | null>(null);
	let error = $state('');
	let addOpen = $state(false);
	let busy = $state(false);
	let users = $state<{ id: number; username: string; email: string | null; active: boolean; role: string; perm: boolean }[]>([]);
	let q = $state('');
	let pick = $state<number | null>(null);
	let pickName = $state('');
	let role = $state<ShareRole>('viewer');

	const sid = (s: Share) => s.share_id ?? s.id ?? 0;
	const readOnly = $derived(session.readOnly || !canManage);

	async function load() {
		error = '';
		try {
			shares = await api.shares.list(type, id);
		} catch (e) {
			shares = [];
			error = e instanceof ApiError && e.status === 404 ? t('Sharing is not available on this server yet.') : errorText(e);
		}
	}
	onMount(load);

	async function openAdd() {
		q = '';
		pick = null;
		pickName = '';
		role = 'viewer';
		addOpen = true;
		if (session.isAdmin && !users.length) {
			try {
				const feature = FEATURE_OF[type];
				users = (await api.admin.users())
					.filter((u) => u.role !== 'admin' && u.active)
					.map((u) => ({ id: u.id, username: u.username, email: u.email, active: u.active, role: u.role, perm: !!u.permissions?.[feature] }));
			} catch (e) {
				toasts.error(e);
			}
		}
	}
	const taken = $derived(new Set((shares ?? []).map((s) => s.user_id)));
	const candidates = $derived(
		users
			.filter((u) => u.id !== ownerId && u.username !== owner && !taken.has(u.id))
			.filter((u) => !q.trim() || u.username.includes(q.trim().toLowerCase()) || (u.email ?? '').toLowerCase().includes(q.trim().toLowerCase()))
			.slice(0, 50)
	);

	async function add(e: SubmitEvent) {
		e.preventDefault();
		if (session.isAdmin && !pick) return;
		busy = true;
		try {
			const body = { resource_type: type, resource_id: id, user_id: pick ?? 0, role } as Parameters<typeof api.shares.add>[0] & { username?: string };
			// owners (owners_can_share) cannot list users: the server resolves the username
			if (!session.isAdmin) body.username = pickName.trim();
			await api.shares.add(body);
			addOpen = false;
			toasts.ok(t('Access granted'));
			load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function setRole(s: Share, r: ShareRole) {
		if (r === s.role) return;
		try {
			await api.shares.update(sid(s), r);
			toasts.ok(t('{user} is now {role}', { user: s.username, role: roleLabel(r) }));
			load();
		} catch (e) {
			toasts.error(e);
			load();
		}
	}
	async function remove(s: Share) {
		if (!(await dialogs.confirm({ title: t('Remove access of {user}?', { user: s.username }), body: t('{user} can no longer open {name}.', { user: s.username, name }), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.shares.remove(sid(s));
			toasts.ok(t('Access removed'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	const abilities = $derived(roleAbilities(type));
</script>

<div class="space-y-4">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<p class="max-w-2xl text-[13px] muted">
			{t('Collaborators work on this {type} without owning it: it stays in the files, quotas and backups of {owner}. Files they change are written as the owner.', { type: typeLabel(type).toLowerCase(), owner: owner || t('the owner') })}
		</p>
		{#if !readOnly}<button class="btn btn-primary" onclick={openAdd}><UserPlus size={15} /> {t('Add collaborator')}</button>{/if}
	</div>

	{#if error}<div class="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[13px] text-amber-700 dark:text-amber-300">{error}</div>{/if}

	{#if shares === null}
		<Loading />
	{:else if !shares.length}
		{#if !error}
			<div class="flex items-center gap-2 rounded-md border border-dashed border-zinc-300 p-4 text-[13px] muted dark:border-zinc-700"><Users size={16} /> {t('Only {owner} and administrators can open {name}.', { owner: owner || t('the owner'), name })}</div>
		{/if}
	{:else}
		<div class="overflow-x-auto">
			<table class="tbl">
				<thead><tr><th>{t('User')}</th><th>{t('Role')}</th><th>{t('Status')}</th><th>{t('Granted')}</th><th></th></tr></thead>
				<tbody>
					{#each shares as s (sid(s))}
						<tr>
							<td data-label={t('User')} class="font-medium">{s.username}</td>
							<td data-label={t('Role')}>
								{#if readOnly}
									<span class="pill {rolePill(s.role)}" title={roleTooltip(type, s.role)}>{roleLabel(s.role)}</span>
								{:else}
									<select class="select h-8 w-36" value={s.role} title={roleTooltip(type, s.role)} onchange={(e) => setRole(s, e.currentTarget.value as ShareRole)}>
										{#each ROLES as r (r)}<option value={r} title={roleTooltip(type, r)}>{roleLabel(r)}</option>{/each}
									</select>
								{/if}
							</td>
							<td data-label={t('Status')}>
								{#if s.active === false}
									<span class="pill pill-amber inline-flex items-center gap-1" title={s.inactive_reason ?? ''}><CircleAlert size={11} />{t('Inactive')}</span>
									<div class="mt-0.5 text-xs muted">
										{s.inactive_reason || t('The user lacks the permission for this module.')}
										{#if session.isAdmin}<a class="link" href="/admin/users?edit={s.user_id}">{t('Edit permissions')}</a>{/if}
									</div>
								{:else}
									<span class="pill pill-green pill-dot">{t('Active')}</span>
								{/if}
							</td>
							<td data-label={t('Granted')} class="text-xs muted">{s.granted_by ? t('by {user}', { user: s.granted_by }) : ''} {s.created_at ? ago(s.created_at) : ''}</td>
							<td class="cell-actions text-right">{#if !readOnly}<button class="btn btn-ghost btn-icon btn-sm" title={t('Remove access')} onclick={() => remove(s)}><Trash2 size={14} /></button>{/if}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	<div class="grid gap-2 sm:grid-cols-3">
		{#each ROLES as r (r)}
			<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<span class="pill {rolePill(r)}">{roleLabel(r)}</span>
				<p class="mt-1.5 text-xs muted">{abilities[r]}</p>
			</div>
		{/each}
	</div>
	<p class="flex items-center gap-1.5 text-xs muted"><Info size={12} /> {t('Delete, transfer and sharing stay with the owner and administrators. Shared resources do not count toward the collaborator’s quotas.')}</p>
</div>

<Modal bind:open={addOpen} title={t('Add collaborator to {name}', { name })}>
	<form id="share-add" class="space-y-4" onsubmit={add}>
		{#if session.isAdmin}
			<div>
				<label class="label" for="share-q">{t('User')}</label>
				<input id="share-q" class="input" bind:value={q} placeholder={t('Search user or email')} autocomplete="off" />
				<div class="mt-2 max-h-56 overflow-y-auto rounded-md border border-zinc-200 dark:border-zinc-800">
					{#each candidates as u (u.id)}
						<label class="flex cursor-pointer items-center gap-2 border-b border-zinc-100 px-3 py-2 text-[13px] last:border-b-0 hover:bg-zinc-50 dark:border-zinc-800 dark:hover:bg-zinc-800/40">
							<input type="radio" name="share-user" value={u.id} bind:group={pick} />
							<span class="font-medium">{u.username}</span>
							<span class="truncate text-xs muted">{u.email ?? ''}</span>
							{#if !u.perm}<span class="pill pill-amber ml-auto" title={t('The share stays inactive until the user gets this module’s permission.')}>{t('no module permission')}</span>{/if}
						</label>
					{:else}
						<p class="px-3 py-3 text-[13px] muted">{users.length ? t('No matching user.') : t('No other active user. Administrators already see everything.')}</p>
					{/each}
				</div>
			</div>
		{:else}
			<div>
				<label class="label" for="share-u">{t('Username')}</label>
				<input id="share-u" class="input mono" bind:value={pickName} required pattern="[a-z][a-z0-9_]{'{1,30}'}" autocomplete="off" />
			</div>
		{/if}
		<div>
			<span class="label">{t('Role')}</span>
			<div class="grid gap-2 sm:grid-cols-3">
				{#each ROLES as r (r)}
					<button type="button" class="rounded-md border p-2.5 text-left transition-colors {role === r ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 hover:border-zinc-400 dark:border-zinc-700'}" onclick={() => (role = r)}>
						<div class="text-[13px] font-medium">{roleLabel(r)}</div>
						<div class="mt-0.5 text-[11px] leading-snug muted">{abilities[r]}</div>
					</button>
				{/each}
			</div>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (addOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="share-add" disabled={busy || (session.isAdmin ? !pick : !pickName.trim())}><UserPlus size={14} /> {t('Grant access')}</button>
	{/snippet}
</Modal>
