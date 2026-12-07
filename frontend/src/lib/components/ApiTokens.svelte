<script lang="ts">
	// Personal API tokens (CI / automation): create (shown once), list, revoke.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { ApiToken } from '#lib/types.ts';
	import { date, ago } from '#lib/format.ts';
	import Modal from './Modal.svelte';
	import CopyButton from './CopyButton.svelte';
	import { Plus, KeyRound, Trash2 } from '@lucide/svelte';

	let list = $state<ApiToken[]>([]);
	let open = $state(false);
	let name = $state('');
	let days = $state<number | null>(90);
	let created = $state<string | null>(null);

	async function load() {
		try {
			list = await api.account.tokens();
		} catch {
			/* optional */
		}
	}
	onMount(load);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		try {
			const r = await api.account.createToken(name.trim(), days);
			created = r.token;
			name = '';
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function revoke(tk: ApiToken) {
		if (!(await dialogs.confirm({ title: t('Revoke {name}?', { name: tk.name }), body: t('Scripts using this token stop working.'), confirm: t('Revoke'), danger: true }))) return;
		try {
			await api.account.revokeToken(tk.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function close() {
		open = false;
		created = null;
	}
	const curl = $derived(created ? `curl -H "X-Cockpit-Token: ${created}" ${location.origin}/api/websites` : '');
</script>

<div class="card lg:col-span-2">
	<div class="card-head">
		<span class="card-title">{t('API tokens')}</span>
		<button class="btn btn-sm ml-auto" onclick={() => ((open = true), (created = null))}><Plus size={14} /> {t('New token')}</button>
	</div>
	<p class="px-4 pt-3 text-[13px] muted">{t('For scripts and CI. A token acts as your account, except for account security and user management.')}</p>
	<ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
		{#each list as tk (tk.id)}
			<li class="flex items-center gap-3 px-4 py-2.5 text-[13px]">
				<KeyRound size={16} class="shrink-0 text-zinc-400" />
				<div class="min-w-0 flex-1">
					<div class="truncate font-medium">{tk.name} <span class="mono text-xs muted">ck_{tk.prefix}_…</span></div>
					<div class="text-xs muted">
						{t('Created {when}', { when: ago(tk.created_at) })} ·
						{tk.last_used_at ? t('last used {when}', { when: ago(tk.last_used_at) }) + (tk.last_used_ip ? ` (${tk.last_used_ip})` : '') : t('never used')} ·
						{tk.expires_at ? t('expires {when}', { when: date(tk.expires_at) }) : t('no expiry')}
					</div>
				</div>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Revoke')} onclick={() => revoke(tk)}><Trash2 size={14} /></button>
			</li>
		{:else}
			<li class="px-4 py-3 text-[13px] muted">{t('No tokens yet.')}</li>
		{/each}
	</ul>
</div>

<Modal {open} onclose={close} title={t('New API token')}>
	{#if created}
		<p class="mb-2 text-[13px] text-amber-600 dark:text-amber-400">{t('Copy the token now. It is shown only once.')}</p>
		<div class="flex items-center gap-2 rounded-md border border-zinc-200 p-2 dark:border-zinc-700"><code class="mono min-w-0 flex-1 text-[12px] break-all">{created}</code><CopyButton text={created} /></div>
		<div class="mt-3 text-xs muted">{t('Example')}</div>
		<div class="flex items-start gap-2"><code class="mono min-w-0 flex-1 text-[11.5px] break-all">{curl}</code><CopyButton text={curl} /></div>
	{:else}
		<form id="tf" class="space-y-3" onsubmit={create}>
			<div><label class="label" for="tn">{t('Name')}</label><input id="tn" class="input" bind:value={name} required maxlength="60" placeholder="github-actions" /></div>
			<div>
				<label class="label" for="te">{t('Expires after')}</label>
				<select id="te" class="select" bind:value={days}>
					<option value={30}>{t('30 days')}</option>
					<option value={90}>{t('90 days')}</option>
					<option value={365}>{t('1 year')}</option>
					<option value={null}>{t('Never')}</option>
				</select>
			</div>
		</form>
	{/if}
	{#snippet footer()}
		{#if created}<button class="btn btn-primary" onclick={close}>{t('Done')}</button>
		{:else}<button class="btn" onclick={close}>{t('Cancel')}</button><button class="btn btn-primary" form="tf">{t('Create')}</button>{/if}
	{/snippet}
</Modal>
