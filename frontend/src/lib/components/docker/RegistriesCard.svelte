<script lang="ts">
	// Phase 12 F11: private registry credentials (used by update checks and update pulls; passwords are write-only).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { dialogs, toasts } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { DockerRegistry } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import Modal from '#lib/components/Modal.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import { KeySquare, Plus, Trash2 } from '@lucide/svelte';

	let list = $state<DockerRegistry[] | null>(null);
	let open = $state(false);
	let busy = $state(false);
	let f = $state({ registry: '', username: '', password: '', owner_id: undefined as number | undefined });

	async function load() {
		try {
			list = await api.dockerUpdates.registries();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	async function add(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api.dockerUpdates.addRegistry({ registry: f.registry.trim(), username: f.username.trim(), password: f.password, owner_id: f.owner_id });
			toasts.ok(t('Registry login saved'));
			open = false;
			f = { registry: '', username: '', password: '', owner_id: undefined };
			load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function remove(r: DockerRegistry) {
		if (!(await dialogs.confirm({ title: t('Remove the login for {registry}?', { registry: r.registry }), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.dockerUpdates.removeRegistry(r.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<div class="card">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><KeySquare size={15} class="muted" />{t('Private registries')}</span>
		<button class="btn btn-sm ml-auto" onclick={() => (open = true)} disabled={session.readOnly}><Plus size={13} /> {t('Add')}</button>
	</div>
	<div class="p-4 text-[13px]">
		<p class="mb-3 muted">{t('Logins for private registries (GHCR, Docker Hub private repos, Quay, your own). The password is stored encrypted and never shown again.')}</p>
		{#if list === null}
			<p class="muted">{t('Loading…')}</p>
		{:else if !list.length}
			<p class="muted">{t('No registry login. Public images need none.')}</p>
		{:else}
			<ul class="divide-y divide-zinc-100 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
				{#each list as r (r.id)}
					<li class="flex flex-wrap items-center gap-2 px-3 py-2">
						<span class="font-mono font-medium">{r.registry}</span>
						<span class="muted">{r.username}</span>
						{#if session.isAdmin}<span class="text-xs muted">· {r.owner}</span>{/if}
						<span class="text-xs muted">· {ago(r.created_at)}</span>
						<button class="btn btn-ghost btn-icon btn-sm ml-auto" onclick={() => remove(r)} title={t('Remove')} aria-label={t('Remove')} disabled={session.readOnly}><Trash2 size={14} /></button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</div>

<Modal bind:open title={t('Add registry login')}>
	<form id="regf" class="space-y-3" onsubmit={add}>
		<div>
			<label class="label" for="rg">{t('Registry')}</label>
			<input id="rg" class="input mono" bind:value={f.registry} placeholder="ghcr.io" required />
			<p class="hint">{t('Host name only: ghcr.io, docker.io, quay.io, registry.example.com')}</p>
		</div>
		<div>
			<label class="label" for="ru">{t('Username')}</label>
			<input id="ru" class="input" bind:value={f.username} autocomplete="off" required />
		</div>
		<div>
			<label class="label" for="rp">{t('Password or access token')}</label>
			<input id="rp" class="input" type="password" bind:value={f.password} autocomplete="new-password" required />
			<p class="hint">{t('Checked against the registry before it is saved.')}</p>
		</div>
		{#if session.isAdmin}<OwnerSelect bind:value={f.owner_id} />{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="regf" disabled={busy}>{t('Save')}</button>
	{/snippet}
</Modal>
