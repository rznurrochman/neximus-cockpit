<script lang="ts">
	// Grants of the owner's database users on one database (GET/PUT /api/databases/{id}/grants), for managers.
	// The users themselves (create, password, delete) stay with the owner.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DbEngine, DbGrantRow, DbPrivilegeDef, DbPrivileges } from '#lib/types.ts';
	import Loading from '../Loading.svelte';
	import { Save } from '@lucide/svelte';

	let { dbId, engine, owner }: { dbId: number; engine: DbEngine; owner: string } = $props();
	let rows = $state<(DbGrantRow & { draft: DbPrivileges | ''; draftCustom: string[]; busy: boolean })[] | null>(null);
	let defs = $state<DbPrivilegeDef[]>([]);

	async function load() {
		try {
			rows = (await api.databases.grants(dbId)).map((r) => ({ ...r, custom: r.custom ?? [], draft: r.privileges ?? '', draftCustom: [...(r.custom ?? [])], busy: false }));
		} catch (e) {
			rows = [];
			toasts.error(e);
		}
	}
	onMount(() => {
		load();
		api.databases.privileges(engine).then((d) => (defs = d)).catch(() => {});
	});
	const changed = (r: NonNullable<typeof rows>[number]) => r.draft !== (r.privileges ?? '') || (r.draft === 'custom' && r.draftCustom.slice().sort().join() !== r.custom.slice().sort().join());
	async function save(r: NonNullable<typeof rows>[number]) {
		r.busy = true;
		try {
			await api.databases.setGrant(dbId, { db_user_id: r.db_user_id, privileges: r.draft || null, custom: r.draft === 'custom' ? $state.snapshot(r.draftCustom) : [] });
			toasts.ok(t('Grant of {user} saved', { user: r.username }));
			await load();
		} catch (e) {
			toasts.error(e);
			r.busy = false;
		}
	}
	function flip(r: NonNullable<typeof rows>[number], name: string, on: boolean) {
		r.draftCustom = on ? [...r.draftCustom, name] : r.draftCustom.filter((x) => x !== name);
	}
</script>

<p class="mb-3 text-[13px] muted">{t('Access of {owner}’s database users to this database. Users are created and deleted by the owner.', { owner })}</p>
{#if rows === null}
	<Loading />
{:else if !rows.length}
	<p class="text-[13px] muted">{t('The owner has no database user on this engine yet.')}</p>
{:else}
	<div class="space-y-2">
		{#each rows as r (r.db_user_id)}
			<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<div class="flex flex-wrap items-center gap-2">
					<span class="mono font-medium text-[13px]">{r.username}</span>
					<select class="select h-8 w-48" bind:value={r.draft} disabled={session.readOnly || r.busy}>
						<option value="">{t('No access')}</option>
						<option value="all">{t('All privileges')}</option>
						<option value="readwrite">{t('Read & write')}</option>
						<option value="readonly">{t('Read only')}</option>
						<option value="custom">{t('Custom')}</option>
					</select>
					<button class="btn btn-sm ml-auto" disabled={session.readOnly || r.busy || !changed(r)} onclick={() => save(r)}><Save size={13} /> {t('Save')}</button>
				</div>
				{#if r.draft === 'custom'}
					<div class="mt-2 flex flex-wrap gap-x-4 gap-y-1">
						{#each defs as d (d.name)}
							<label class="flex items-center gap-1.5 text-[12px]" title={d.description}><input type="checkbox" checked={r.draftCustom.includes(d.name)} onchange={(e) => flip(r, d.name, e.currentTarget.checked)} /> <span class="mono">{d.name}</span></label>
						{/each}
					</div>
				{/if}
			</div>
		{/each}
	</div>
{/if}
