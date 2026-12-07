<script lang="ts">
	// Dashboard card for tenants: resources other users shared with me (GET /api/shares/mine).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { roleLabel, rolePill, typeLabel } from '#lib/access.ts';
	import type { SharedResource } from '#lib/types.ts';
	import { Share2, CircleAlert, LogOut } from '@lucide/svelte';

	let rows = $state<SharedResource[]>(session.shared);
	onMount(() => {
		api.shares
			.mine()
			.then((r) => {
				rows = Array.isArray(r) ? r : [];
				session.shared = rows;
			})
			.catch(() => {});
	});
	async function leave(s: SharedResource) {
		const id = s.share_id ?? s.id;
		if (!id || !(await dialogs.confirm({ title: t('Leave {name}?', { name: s.name }), body: t('You lose access until the owner or an administrator shares it again.'), confirm: t('Leave'), danger: true }))) return;
		try {
			await api.shares.remove(id);
			rows = rows.filter((x) => x !== s);
			session.shared = rows;
			toasts.ok(t('You left {name}', { name: s.name }));
		} catch (e) {
			toasts.error(e);
		}
	}
	const href = (s: SharedResource) =>
		s.href ??
		({ website: `/websites/${s.resource_id}`, proxy: '/proxies', stack: `/docker/stacks/${s.resource_id}`, container: `/docker/containers/${encodeURIComponent(String(s.resource_id))}`, database: `/databases/${s.resource_id}`, mail_domain: `/mail/${encodeURIComponent(String(s.resource_id))}` } as Record<string, string>)[s.resource_type];
</script>

{#if rows.length}
	<div class="card">
		<div class="card-head"><span class="card-title flex items-center gap-2"><Share2 size={14} /> {t('Shared with me')}</span><span class="text-xs muted">{rows.length}</span></div>
		<ul class="divide-y divide-zinc-100 dark:divide-zinc-800/60">
			{#each rows.slice(0, 8) as s (s.resource_type + ':' + s.resource_id)}
				<li class="flex items-center justify-between gap-2 px-4 py-2.5 text-[13px]">
					<div class="min-w-0">
						<a class="block truncate font-medium link" href={href(s)}>{s.name}</a>
						<div class="text-[11px] muted">{typeLabel(s.resource_type)} · {t('shared by {owner}', { owner: s.owner })}</div>
					</div>
					{#if s.active === false}<span class="pill pill-amber inline-flex items-center gap-1" title={s.inactive_reason ?? ''}><CircleAlert size={11} />{t('Inactive')}</span>
					{:else}<span class="pill {rolePill(s.role)}">{roleLabel(s.role)}</span>{/if}
					{#if !session.readOnly && (s.share_id ?? s.id)}<button class="btn btn-ghost btn-icon btn-sm" title={t('Leave')} onclick={() => leave(s)}><LogOut size={13} /></button>{/if}
				</li>
			{/each}
		</ul>
		{#if rows.length > 8}<div class="px-4 py-2 text-xs muted">{t(' and {n} more', { n: rows.length - 8 })}</div>{/if}
	</div>
{/if}
