<script lang="ts">
	import { onMount } from 'svelte';
	import { ShieldCheck, Monitor, Smartphone, LogOut } from '@lucide/svelte';
	import qrcode from 'qrcode-generator';
	import { api } from '../../api';
	import { ui } from '../../ui.svelte';
	import { t } from '../../i18n.svelte';
	import { longDate } from '../../format';
	import type { SessionRow } from '../../types';
	import CopyText from '../CopyText.svelte';

	let totp = $state<{ enabled: boolean } | null>(null);
	let setup = $state<{ secret: string; otpauth_url: string; qr: string } | null>(null);
	let code = $state('');
	let disabling = $state(false);
	let busy = $state(false);
	let sessions = $state<SessionRow[]>([]);

	async function load() {
		try {
			[totp, sessions] = await Promise.all([api.totp(), api.sessions()]);
		} catch (e) {
			ui.error(e);
		}
	}
	onMount(load);

	async function startSetup() {
		busy = true;
		try {
			const r = await api.totpSetup();
			const qr = qrcode(0, 'M');
			qr.addData(r.otpauth_url);
			qr.make();
			setup = { ...r, qr: qr.createDataURL(5, 2) };
			code = '';
		} catch (e) {
			ui.error(e);
		} finally {
			busy = false;
		}
	}
	async function enable(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api.totpEnable(code.trim());
			setup = null;
			code = '';
			ui.toast(t('Two-step verification is on'), 'success');
			await load();
		} catch (err) {
			ui.error(err);
		} finally {
			busy = false;
		}
	}
	async function disable(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api.totpDisable(code.trim());
			disabling = false;
			code = '';
			ui.toast(t('Two-step verification is off'), 'success');
			await load();
		} catch (err) {
			ui.error(err);
		} finally {
			busy = false;
		}
	}
	async function revoke(s: SessionRow) {
		if (!(await ui.confirm({ title: t('Sign out this device?'), message: `${s.ip} · ${s.user_agent}`, ok: t('Sign out'), danger: true }))) return;
		try {
			await api.revokeSession(s.id);
			sessions = sessions.filter((x) => x.id !== s.id);
		} catch (e) {
			ui.error(e);
		}
	}
	async function revokeOthers() {
		const others = sessions.filter((s) => !s.current);
		if (!others.length || !(await ui.confirm({ title: t('Sign out all other devices?'), ok: t('Sign out'), danger: true }))) return;
		for (const s of others) await api.revokeSession(s.id).catch(() => {});
		await load();
	}
	const mobile = (ua: string) => /mobile|iphone|android/i.test(ua);
	function device(ua: string) {
		const b = /edg\//i.test(ua) ? 'Edge' : /firefox/i.test(ua) ? 'Firefox' : /chrome|crios/i.test(ua) ? 'Chrome' : /safari/i.test(ua) ? 'Safari' : t('Browser');
		const o = /windows/i.test(ua) ? 'Windows' : /iphone|ipad/i.test(ua) ? 'iOS' : /android/i.test(ua) ? 'Android' : /mac os/i.test(ua) ? 'macOS' : /linux/i.test(ua) ? 'Linux' : '';
		return o ? `${b} · ${o}` : b;
	}
</script>

<h2 class="text-lg font-semibold">{t('Security')}</h2>

<section class="card mt-4 p-4" aria-labelledby="sec-2fa">
	<div class="flex items-start gap-3">
		<ShieldCheck size={22} class="mt-0.5 shrink-0 {totp?.enabled ? 'text-emerald-500' : 'text-zinc-400'}" aria-hidden="true" />
		<div class="min-w-0 flex-1">
			<h3 id="sec-2fa" class="font-medium">{t('Two-step verification')}</h3>
			<p class="hint">{t('Ask for a code from an authenticator app (Google Authenticator, Aegis, 1Password…) when signing in to webmail.')}</p>
			{#if totp}
				<p class="mt-2"><span class="pill {totp.enabled ? 'pill-green' : 'pill-zinc'} pill-dot">{totp.enabled ? t('On') : t('Off')}</span></p>
			{/if}
		</div>
	</div>
	{#if totp && !totp.enabled && !setup}
		<button class="btn btn-primary mt-4" onclick={startSetup} disabled={busy}>{t('Turn on')}</button>
	{:else if setup}
		<form class="mt-4 grid gap-4 sm:grid-cols-[auto_1fr]" onsubmit={enable}>
			<img src={setup.qr} alt={t('QR code for the authenticator app')} class="h-44 w-44 rounded-lg border border-zinc-200 bg-white p-1 dark:border-zinc-700" />
			<div class="space-y-3">
				<p class="text-[13px]">{t('1. Scan the QR code with your authenticator app, or enter this key:')}</p>
				<CopyText text={setup.secret} />
				<label class="block text-[13px]" for="totp-code">{t('2. Enter the 6-digit code it shows:')}</label>
				<input id="totp-code" class="input mono w-40 text-center tracking-[0.3em]" inputmode="numeric" maxlength="6" autocomplete="one-time-code" bind:value={code} required />
				<div class="flex gap-2">
					<button class="btn btn-primary" disabled={busy || code.trim().length !== 6}>{t('Verify and turn on')}</button>
					<button type="button" class="btn" onclick={() => (setup = null)}>{t('Cancel')}</button>
				</div>
			</div>
		</form>
	{:else if totp?.enabled}
		{#if disabling}
			<form class="mt-4 flex flex-wrap items-end gap-2" onsubmit={disable}>
				<div>
					<label class="label" for="totp-off">{t('Current code')}</label>
					<input id="totp-off" class="input mono w-40 text-center tracking-[0.3em]" inputmode="numeric" maxlength="6" bind:value={code} required />
				</div>
				<button class="btn btn-danger" disabled={busy}>{t('Turn off')}</button>
				<button type="button" class="btn" onclick={() => (disabling = false)}>{t('Cancel')}</button>
			</form>
		{:else}
			<button class="btn mt-4" onclick={() => ((disabling = true), (code = ''))}>{t('Turn off')}</button>
		{/if}
	{/if}
</section>

<section class="card mt-4" aria-labelledby="sec-sessions">
	<div class="card-head">
		<h3 id="sec-sessions" class="card-title">{t('Signed-in devices')}</h3>
		{#if sessions.filter((s) => !s.current).length}<button class="btn btn-sm" onclick={revokeOthers}><LogOut size={13} />{t('Sign out others')}</button>{/if}
	</div>
	<ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
		{#each sessions as s (s.id)}
			{@const Icon = mobile(s.user_agent) ? Smartphone : Monitor}
			<li class="flex items-center gap-3 px-4 py-3">
				<Icon size={18} class="shrink-0 text-zinc-400" aria-hidden="true" />
				<div class="min-w-0 flex-1">
					<p class="text-[13.5px] font-medium">{device(s.user_agent)} {#if s.current}<span class="pill pill-green ml-1">{t('This device')}</span>{/if}</p>
					<p class="truncate text-xs text-zinc-500">{s.ip} · {t('Last active {when}', { when: longDate(s.last_seen) })}</p>
				</div>
				{#if !s.current}<button class="btn btn-sm" onclick={() => revoke(s)}>{t('Sign out')}</button>{/if}
			</li>
		{:else}
			<li class="px-4 py-3 text-sm text-zinc-500">—</li>
		{/each}
	</ul>
</section>
