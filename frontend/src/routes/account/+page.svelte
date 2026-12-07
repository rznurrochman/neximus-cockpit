<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Session as Sess } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import ApiTokens from '#lib/components/ApiTokens.svelte';
	import Passkeys from '#lib/components/account/Passkeys.svelte';
	import LoginSecurity from '#lib/components/account/LoginSecurity.svelte';
	import TelegramConnect from '#lib/components/telegram/TelegramConnect.svelte';
	import { page } from '$app/state';
	import { i18n, type Lang } from '#lib/i18n.svelte.ts';
	import { ShieldCheck, ShieldOff, Monitor, Trash2, ShieldAlert } from '@lucide/svelte';

	// the policy requires 2FA and this account has none (login answered setup_2fa_required)
	const setup2fa = $derived(page.url.searchParams.get('setup2fa') === '1');

	let pw = $state({ current: '', next: '', confirm: '' });
	let totp = $state<{ secret: string; otpauth_url: string } | null>(null);
	let code = $state('');
	let sessions = $state<Sess[]>([]);

	async function loadSessions() {
		try {
			sessions = await api.account.sessions();
		} catch {
			/* optional */
		}
	}
	onMount(loadSessions);

	async function changePassword(e: SubmitEvent) {
		e.preventDefault();
		if (pw.next !== pw.confirm) return toasts.push('error', t('The new passwords differ.'));
		try {
			const r = await api.account.password(pw.current, pw.next);
			pw = { current: '', next: '', confirm: '' };
			toasts.ok(t('Password changed'));
			// passkeys keep working after a password change: remind the user to review them
			if (r?.passkeys?.length) toasts.push('info', t('Your {n} passkeys still work. Delete any you no longer trust in Passkeys below.', { n: r.passkeys.length }));
		} catch (err) {
			toasts.error(err);
		}
	}
	async function setup() {
		try {
			totp = await api.account.totpSetup();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function enable(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.account.totpEnable(code.trim());
			totp = null;
			code = '';
			if (session.user) session.user.totp_enabled = true;
			toasts.ok(t('Two-factor authentication is on'));
		} catch (err) {
			toasts.error(err);
		}
	}
	async function disable() {
		const c = await dialogs.prompt({ title: t('Turn off two-factor authentication'), label: t('Current 6-digit code'), confirm: t('Turn off') });
		if (!c) return;
		try {
			await api.account.totpDisable(c.trim());
			if (session.user) session.user.totp_enabled = false;
			toasts.ok(t('Two-factor authentication is off'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function revoke(s: Sess) {
		try {
			await api.account.revokeSession(s.id);
			loadSessions();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<svelte:head><title>{t("Account · Cockpit")}</title></svelte:head>

<PageHeader title={t("Account")} subtitle="{session.user?.username} · {session.user?.role}" />

{#if setup2fa}
	<div class="mb-3 flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[13px]" role="status">
		<ShieldAlert size={15} class="mt-0.5 shrink-0" />
		<span>{t('Your administrator requires two-factor authentication. Set up an authenticator app or add a passkey below; until then the rest of the panel stays locked.')}</span>
	</div>
{/if}

<div class="grid gap-3 lg:grid-cols-2">
	<div class="card space-y-3 p-4 lg:col-span-2">
		<div class="card-title">{t('Language')}</div>
		<div class="flex flex-wrap gap-2">
			{#each [['id', 'Bahasa Indonesia'], ['en', 'English']] as [code, label] (code)}
				<button class="btn {i18n.lang === code ? 'btn-primary' : ''}" onclick={() => i18n.set(code as Lang)}>{label}</button>
			{/each}
		</div>
	</div>
	<form class="card space-y-3 p-4" onsubmit={changePassword}>
		<div class="card-title">{t("Password")}</div>
		<div><label class="label" for="pc">{t("Current password")}</label><input id="pc" class="input" type="password" bind:value={pw.current} autocomplete="current-password" required /></div>
		<div><label class="label" for="pn">{t("New password")}</label><input id="pn" class="input" type="password" bind:value={pw.next} minlength="8" autocomplete="new-password" required /></div>
		<div><label class="label" for="pr">{t("Repeat new password")}</label><input id="pr" class="input" type="password" bind:value={pw.confirm} minlength="8" autocomplete="new-password" required /></div>
		<div class="flex justify-end"><button class="btn btn-primary">{t("Change password")}</button></div>
	</form>

	<div class="card space-y-3 p-4">
		<div class="flex items-center justify-between">
			<div class="card-title">{t("Two-factor authentication")}</div>
			{#if session.user?.totp_enabled}<span class="pill pill-green"><ShieldCheck size={12} /> {t("On")}</span>{:else}<span class="pill pill-zinc">{t("Off")}</span>{/if}
		</div>
		{#if session.user?.totp_enabled}
			<p class="text-[13px] muted">{t("A code from your authenticator app is required at every login.")}</p>
			<button class="btn" onclick={disable}><ShieldOff size={15} /> {t("Turn off")}</button>
		{:else if totp}
			<p class="text-[13px]">{t("Add this account to an authenticator app (Google Authenticator, Aegis, 1Password…): open the link on your phone, or type the secret.")}</p>
			<div class="space-y-2 rounded-md bg-zinc-50 p-3 dark:bg-zinc-950">
				<div class="flex items-center gap-1"><span class="text-xs muted">{t("Secret")}</span><span class="code break-all">{totp.secret}</span><CopyButton text={totp.secret} /></div>
				<div class="flex items-center gap-1"><a class="link truncate text-xs" href={totp.otpauth_url}>{totp.otpauth_url}</a><CopyButton text={totp.otpauth_url} /></div>
			</div>
			<form class="flex gap-2" onsubmit={enable}>
				<input class="input mono w-36 text-center tracking-widest" inputmode="numeric" maxlength="8" bind:value={code} placeholder="123456" required />
				<button class="btn btn-primary">{t("Verify and turn on")}</button>
			</form>
		{:else}
			<p class="text-[13px] muted">{t("Protect this panel with a time-based one-time code.")}</p>
			<button class="btn btn-primary" onclick={setup}><ShieldCheck size={15} /> {t("Set up")}</button>
		{/if}
	</div>

	<div class="lg:col-span-2"><Passkeys /></div>

	<TelegramConnect />

	<div class="card lg:col-span-2">
		<div class="card-head"><span class="card-title">{t("Signed-in sessions")}</span></div>
		<ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
			{#each sessions as s (s.id)}
				<li class="flex items-center gap-3 px-4 py-2.5 text-[13px]">
					<Monitor size={16} class="shrink-0 text-zinc-400" />
					<div class="min-w-0 flex-1">
						<div class="truncate">{s.user_agent ?? t('Unknown device')}</div>
						<div class="text-xs muted">{s.ip ?? ''} · {ago(s.created_at)}</div>
					</div>
					{#if s.current}<span class="pill pill-blue">{t("This device")}</span>{:else}<button class="btn btn-ghost btn-icon btn-sm" title={t("Sign out")} onclick={() => revoke(s)}><Trash2 size={14} /></button>{/if}
				</li>
			{:else}<li class="px-4 py-3 text-[13px] muted">—</li>{/each}
		</ul>
	</div>
	<LoginSecurity onrevoked={loadSessions} />
	<ApiTokens />
</div>
