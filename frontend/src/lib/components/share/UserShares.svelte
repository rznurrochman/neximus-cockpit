<script lang="ts">
	// Admin → user: everything shared with that user (GET /api/admin/users/{id}/shares), role edit and removal.
	import { t } from '#lib/i18n.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { ROLES, roleLabel, typeLabel, roleTooltip } from '#lib/access.ts';
	import type { ShareRole, UserShare } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import Loading from '../Loading.svelte';
	import { Trash2, Share2, CircleAlert } from '@lucide/svelte';

	let { userId, username }: { userId: number; username: string } = $props();
	let rows = $state<UserShare[] | null>(null);
	let error = $state('');
	const sid = (s: UserShare) => s.share_id ?? s.id ?? 0;

	async function load() {
		error = '';
		try {
			rows = await api.shares.ofUser(userId);
		} catch (e) {
			rows = [];
			error = e instanceof ApiError && e.status === 404 ? t('Sharing is not available on this server yet.') : errorText(e);
		}
	}
	$effect(() => {
		void userId;
		rows = null;
		load();
	});
	const href = (s: UserShare) =>
		s.href ??
		({ website: `/websites/${s.resource_id}`, proxy: '/proxies', stack: `/docker/stacks/${s.resource_id}`, container: `/docker/containers/${encodeURIComponent(String(s.resource_id))}`, database: `/databases/${s.resource_id}`, mail_domain: `/mail/${encodeURIComponent(String(s.resource_id))}` } as Record<string, string>)[s.resource_type];

	async function setRole(s: UserShare, r: ShareRole) {
		try {
			await api.shares.update(sid(s), r);
			toasts.ok(t('{user} is now {role}', { user: username, role: roleLabel(r) }));
			load();
		} catch (e) {
			toasts.error(e);
			load();
		}
	}
	async function remove(s: UserShare) {
		if (!(await dialogs.confirm({ title: t('Remove access of {user}?', { user: username }), body: t('{user} can no longer open {name}.', { user: username, name: s.name }), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.shares.remove(sid(s));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

{#if error}<div class="mb-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[13px] text-amber-700 dark:text-amber-300">{error}</div>{/if}
{#if rows === null}
	<Loading />
{:else if !rows.length}
	{#if !error}<p class="flex items-center gap-2 text-[13px] muted"><Share2 size={14} /> {t('Nothing is shared with {user}. Add collaborators from the Access tab of a website, stack, container, database, proxy or mail domain.', { user: username })}</p>{/if}
{:else}
	<div class="overflow-x-auto">
		<table class="tbl">
			<thead><tr><th>{t('Resource')}</th><th>{t('Owner')}</th><th>{t('Role')}</th><th>{t('Granted')}</th><th></th></tr></thead>
			<tbody>
				{#each rows as s (sid(s))}
					<tr>
						<td data-label={t('Resource')}><span class="pill pill-zinc">{typeLabel(s.resource_type)}</span> <a class="font-medium link" href={href(s)}>{s.name}</a>
							{#if s.active === false}<span class="pill pill-amber ml-1 inline-flex items-center gap-1" title={s.inactive_reason ?? ''}><CircleAlert size={11} />{t('Inactive')}</span>{/if}
						</td>
						<td data-label={t('Owner')} class="muted">{s.owner}</td>
						<td data-label={t('Role')}>
							<select class="select h-8 w-36" value={s.role} disabled={session.readOnly} title={roleTooltip(s.resource_type, s.role)} onchange={(e) => setRole(s, e.currentTarget.value as ShareRole)}>
								{#each ROLES as r (r)}<option value={r}>{roleLabel(r)}</option>{/each}
							</select>
						</td>
						<td data-label={t('Granted')} class="text-xs muted">{s.created_at ? ago(s.created_at) : ''}</td>
						<td class="cell-actions text-right">{#if !session.readOnly}<button class="btn btn-ghost btn-icon btn-sm" title={t('Remove access')} onclick={() => remove(s)}><Trash2 size={14} /></button>{/if}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}
