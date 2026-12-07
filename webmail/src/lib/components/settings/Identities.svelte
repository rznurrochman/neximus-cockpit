<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Pencil, Trash2, Star } from '@lucide/svelte';
	import { api } from '../../api';
	import { app } from '../../app.svelte';
	import { ui } from '../../ui.svelte';
	import { t } from '../../i18n.svelte';
	import { EMAIL_RE } from '../../format';
	import { identities } from '../identities.svelte';
	import type { Identity } from '../../types';
	import RichEditor from '../RichEditor.svelte';

	let edit = $state<Partial<Identity> | null>(null);
	let saving = $state(false);
	let sig = $state('');
	function open(i: Partial<Identity>) {
		sig = i.signature_html ?? '';
		edit = i;
	}
	onMount(() => identities.load(true));

	function startNew() {
		open({ name: app.session?.name ?? '', email: app.session?.email ?? '', reply_to: null, signature_html: '', is_default: !identities.list.length });
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!edit) return;
		if (edit.reply_to && !EMAIL_RE.test(edit.reply_to.trim())) return ui.toast(t('"{addr}" is not a valid email address.', { addr: edit.reply_to }), 'error');
		saving = true;
		try {
			const body = { ...$state.snapshot(edit), signature_html: sig, reply_to: edit.reply_to?.trim() || null };
			if (edit.id) await api.updateIdentity(edit.id, body);
			else await api.createIdentity(body);
			edit = null;
			await identities.load(true);
			ui.toast(t('Identity saved'), 'success');
		} catch (err) {
			ui.error(err);
		} finally {
			saving = false;
		}
	}
	async function remove(i: Identity) {
		if (!(await ui.confirm({ title: t('Delete identity "{name}"?', { name: i.name || i.email }), ok: t('Delete'), danger: true }))) return;
		try {
			await api.deleteIdentity(i.id);
			await identities.load(true);
		} catch (e) {
			ui.error(e);
		}
	}
	async function makeDefault(i: Identity) {
		try {
			await api.updateIdentity(i.id, { ...i, is_default: true });
			await identities.load(true);
		} catch (e) {
			ui.error(e);
		}
	}
</script>

<div class="flex items-center justify-between gap-2">
	<div>
		<h2 class="text-lg font-semibold">{t('Identities & signatures')}</h2>
		<p class="hint">{t('Identities change the display name, reply-to address and signature. Mail is always sent from {email}.', { email: app.session?.email ?? '' })}</p>
	</div>
	{#if !edit}<button class="btn btn-primary shrink-0" onclick={startNew}><Plus size={15} />{t('Add')}</button>{/if}
</div>

{#if edit}
	<form class="card mt-4 space-y-4 p-4" onsubmit={save}>
		<div class="grid gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="i-name">{t('Display name')}</label>
				<input id="i-name" class="input" bind:value={edit.name} />
			</div>
			<div>
				<label class="label" for="i-email">{t('Email address')}</label>
				<input id="i-email" class="input" value={app.session?.email} disabled />
			</div>
			<div class="sm:col-span-2">
				<label class="label" for="i-reply">{t('Reply-To (optional)')}</label>
				<input id="i-reply" class="input" type="email" value={edit.reply_to ?? ''} oninput={(e) => edit && (edit.reply_to = e.currentTarget.value)} />
			</div>
		</div>
		<div>
			<p class="label">{t('Signature')}</p>
			<div class="flex h-56 flex-col overflow-hidden rounded-lg border border-zinc-300 dark:border-zinc-700">
				<RichEditor bind:html={sig} placeholder={t('e.g. your name, position and phone number')} />
			</div>
		</div>
		<label class="flex items-center gap-2 text-[13px]"><input type="checkbox" class="checkbox" bind:checked={edit.is_default} />{t('Use by default')}</label>
		<div class="flex gap-2">
			<button class="btn btn-primary" disabled={saving}>{t('Save')}</button>
			<button type="button" class="btn" onclick={() => (edit = null)}>{t('Cancel')}</button>
		</div>
	</form>
{:else}
	<ul class="mt-4 space-y-2">
		{#each identities.list as i (i.id)}
			<li class="card flex items-start gap-3 p-4">
				<div class="min-w-0 flex-1">
					<p class="font-medium">{i.name || i.email} {#if i.is_default}<span class="pill pill-blue ml-1">{t('Default')}</span>{/if}</p>
					<p class="text-xs text-zinc-500">{i.email}{i.reply_to ? ` · ${t('Reply-To')}: ${i.reply_to}` : ''}</p>
					{#if i.signature_html}<p class="mt-2 line-clamp-2 text-xs text-zinc-500">{i.signature_html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()}</p>{/if}
				</div>
				{#if !i.is_default}<button class="icon-btn" onclick={() => makeDefault(i)} title={t('Make default')} aria-label={t('Make default')}><Star size={15} /></button>{/if}
				<button class="icon-btn" onclick={() => open({ ...i })} title={t('Edit')} aria-label={t('Edit')}><Pencil size={15} /></button>
				{#if identities.list.length > 1}<button class="icon-btn text-red-600" onclick={() => remove(i)} title={t('Delete')} aria-label={t('Delete')}><Trash2 size={15} /></button>{/if}
			</li>
		{:else}
			<li class="text-sm text-zinc-500">{t('No identities yet.')}</li>
		{/each}
	</ul>
{/if}
