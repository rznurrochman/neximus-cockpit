<script lang="ts">
	// Phase 12 F4: the account's passkeys (WebAuthn). Only on the panel's domain — browsers refuse WebAuthn on IP hosts.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { PasskeyList } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { createPasskey, isAbort, webauthnSupported } from '#lib/webauthn.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { errorText } from '#lib/ui.svelte.ts';
	import { KeyRound, Plus, Pencil, Trash2, Cloud, Info } from '@lucide/svelte';

	let data = $state<PasskeyList | null>(null);
	let busy = $state(false);

	async function load() {
		try {
			data = await api.account.passkeys();
		} catch (e) {
			toasts.error(e);
		}
	}
	onMount(load);

	function guessName(): string {
		const ua = navigator.userAgent;
		const os = /iPhone|iPad/.test(ua) ? 'iPhone/iPad' : /Android/.test(ua) ? 'Android' : /Mac/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : '';
		const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : '';
		return [br, os].filter(Boolean).join(' · ') || t('Passkey');
	}

	// adding a sign-in method needs proof of the account's secret right now (password or authenticator code)
	let addOpen = $state(false);
	let f = $state({ name: '', secret: '', useCode: false });
	let addErr = $state('');
	function add() {
		f = { name: guessName(), secret: '', useCode: false };
		addErr = '';
		addOpen = true;
	}
	async function register(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		addErr = '';
		try {
			const name = f.name.trim() || guessName();
			const s = await api.account.passkeyRegisterStart(f.useCode ? { name, totp: f.secret.trim() } : { name, password: f.secret });
			const cred = await createPasskey(s.options);
			await api.account.passkeyRegisterFinish(s.challenge_id, name, cred);
			addOpen = false;
			toasts.ok(t('Passkey added'));
			load();
		} catch (err) {
			if (!isAbort(err)) addErr = errorText(err);
		} finally {
			busy = false;
		}
	}
	async function rename(id: number, old: string) {
		const name = await dialogs.prompt({ title: t('Rename passkey'), label: t('Name'), value: old, confirm: t('Save') });
		if (!name?.trim()) return;
		try {
			await api.account.passkeyRename(id, name.trim());
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(id: number, name: string) {
		if (!(await dialogs.confirm({ title: t('Delete passkey {name}?', { name }), body: t('It can no longer be used to sign in. Also remove it from the device or password manager that stores it.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.account.passkeyRemove(id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<div class="card space-y-3 p-4">
	<div class="flex items-center justify-between gap-2">
		<div class="card-title flex items-center gap-1.5"><KeyRound size={15} class="muted" />{t('Passkeys')}</div>
		<button class="btn btn-sm btn-primary" onclick={add} disabled={busy || !data?.available || !webauthnSupported() || session.readOnly}><Plus size={14} /> {t('Add')}</button>
	</div>
	<p class="text-[13px] muted">{t('Sign in with your fingerprint, face or device PIN instead of a password. A passkey also works as the second step after the password.')}</p>
	{#if data && !data.available}
		<div class="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12.5px]"><Info size={14} class="mt-0.5 shrink-0" />{t(data.reason ?? 'Passkeys are not available here.')}</div>
	{:else if data && !webauthnSupported()}
		<div class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12.5px]">{t('This browser does not support passkeys.')}</div>
	{/if}
	<ul class="divide-y" style="border-color: var(--border)">
		{#each data?.items ?? [] as p (p.id)}
			<li class="flex items-center gap-3 py-2 text-[13px]">
				<KeyRound size={16} class="shrink-0 muted" />
				<div class="min-w-0 flex-1">
					<div class="flex flex-wrap items-center gap-1.5 font-medium">{p.name}{#if p.backed_up}<span class="pill pill-blue" title={t('Synced to the cloud (e.g. iCloud Keychain, Google Password Manager)')}><Cloud size={11} /> {t('synced')}</span>{/if}</div>
					<div class="text-xs muted">{p.rp_id} · {t('added {d}', { d: date(p.created_at) })} · {p.last_used_at ? t('last used {d}', { d: ago(p.last_used_at) }) : t('never used')}</div>
				</div>
				<button class="btn btn-ghost btn-icon btn-sm" aria-label={t('Rename')} title={t('Rename')} disabled={session.readOnly} onclick={() => rename(p.id, p.name)}><Pencil size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" aria-label={t('Delete')} title={t('Delete')} disabled={session.readOnly} onclick={() => remove(p.id, p.name)}><Trash2 size={14} /></button>
			</li>
		{:else}
			<li class="py-2 text-[13px] muted">{data ? t('No passkeys yet.') : '…'}</li>
		{/each}
	</ul>
</div>

<Modal bind:open={addOpen} title={t('Add a passkey')} size="sm">
	<form id="pk-form" class="space-y-3" onsubmit={register}>
		<div>
			<label class="label" for="pkn">{t('Name (to recognise it later)')}</label>
			<input id="pkn" class="input" bind:value={f.name} maxlength="60" />
		</div>
		<div>
			<label class="label" for="pks">{f.useCode ? t('Current 6-digit code') : t('Current password')}</label>
			{#if f.useCode}
				<input id="pks" class="input font-mono tracking-widest" inputmode="numeric" maxlength="8" bind:value={f.secret} autocomplete="one-time-code" required />
			{:else}
				<input id="pks" class="input" type="password" bind:value={f.secret} autocomplete="current-password" required />
			{/if}
			<p class="hint">{t('To add a sign-in method, confirm it is you.')}{#if session.user?.totp_enabled} <button type="button" class="link" onclick={() => ((f.useCode = !f.useCode), (f.secret = ''))}>{f.useCode ? t('Use my password instead') : t('Use an authenticator code instead')}</button>{/if}</p>
		</div>
		{#if addErr}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{addErr}</div>{/if}
	</form>
	{#snippet footer()}
		<button class="btn" type="button" onclick={() => (addOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="pk-form" disabled={busy}>{t('Continue')}</button>
	{/snippet}
</Modal>
