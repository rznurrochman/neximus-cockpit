<script lang="ts">
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { AuthMethods, LoginResult } from '#lib/types.ts';
	import { getPasskey, isAbort, webauthnSupported } from '#lib/webauthn.ts';
	import { LoaderCircle, ShieldCheck, KeyRound, Fingerprint, ShieldAlert, Info } from '@lucide/svelte';
	import Logo from '#lib/components/shell/Logo.svelte';

	let username = $state('');
	let password = $state('');
	let totp = $state('');
	// second factor step (phase 12 F4): methods offered by the server + single-use ticket
	let second = $state<{ methods: string[]; ticket: string | null } | null>(null);
	let busy = $state(false);
	let pkBusy = $state(false);
	let error = $state('');
	let denied = $state(false);
	let methods = $state<AuthMethods | null>(null);

	onMount(async () => {
		try {
			methods = await api.auth.methods();
		} catch {
			/* older server: password only */
		}
	});
	const passkeyOk = $derived(!!methods?.passkeys.available && webauthnSupported());

	async function finish(r: LoginResult) {
		session.setToken(r.access_token);
		session.user = r.user;
		try {
			const me = await api.auth.me();
			session.user = me.user;
			session.usage = me.usage;
		} catch {
			/* fine */
		}
		session.ready = true;
		if (r.setup_2fa_required) {
			goto('/account?setup2fa=1');
			return;
		}
		const next = page.url.searchParams.get('next');
		goto(next && next.startsWith('/') && !next.startsWith('//') ? next : '/');
	}

	function fail(err: unknown) {
		denied = err instanceof ApiError && !!err.data?.ip_denied;
		error = err instanceof Error ? err.message : String(err);
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		denied = false;
		try {
			await finish(await api.auth.login({ username: username.trim(), password, totp: second ? totp.trim() : undefined }));
		} catch (err) {
			if (err instanceof ApiError && (err.data?.second_factor_required || err.data?.totp_required)) {
				const was = second;
				const m = (err.data.methods as string[] | undefined) ?? ['totp'];
				second = { methods: m, ticket: (err.data.login_ticket as string | undefined) ?? null };
				// first time the step appears: no error; a wrong code afterwards: show it
				error = was && totp ? err.message : '';
			} else fail(err);
		} finally {
			busy = false;
		}
	}

	/** passkey: passwordless (no ticket) or as the second factor (ticket from the password step) */
	async function withPasskey(ticket?: string | null) {
		pkBusy = true;
		error = '';
		denied = false;
		try {
			const s = await api.auth.passkeyStart(ticket ?? undefined);
			const cred = await getPasskey(s.options);
			await finish(await api.auth.passkeyFinish(s.challenge_id, cred));
		} catch (err) {
			if (!isAbort(err)) fail(err);
		} finally {
			pkBusy = false;
		}
	}
	function back() {
		second = null;
		totp = '';
		error = '';
	}
</script>

<svelte:head><title>{t("Log in · Cockpit")}</title></svelte:head>

<div class="login relative flex min-h-dvh items-center justify-center overflow-hidden p-4">
	<div class="pointer-events-none absolute -top-48 left-1/2 h-96 w-[40rem] -translate-x-1/2 rounded-full blur-3xl" style="background: var(--accent-soft)"></div>
	<div class="absolute top-3 right-3 flex gap-1 text-[12px]">
		{#each [['id', 'ID'], ['en', 'EN']] as [code, label] (code)}
			<button class="chip h-7 font-mono {i18n.lang === code ? 'chip-on font-semibold' : ''}" onclick={() => i18n.set(code as 'id' | 'en')}>{label}</button>
		{/each}
	</div>
	<div class="relative w-full max-w-sm">
		<div class="mb-6 flex flex-col items-center gap-2">
			<Logo tile size={56} />
			<h1 class="mt-2 text-xl font-bold tracking-tight">Neximus Cockpit</h1>
			<p class="font-mono text-[11px] faint">command center</p>
			<p class="text-[13px] muted">{t("Sign in to manage your server")}</p>
		</div>
		<form class="card space-y-4 p-6" onsubmit={submit}>
			{#if !second}
				<div>
					<label class="label" for="u">{t("Username")}</label>
					<!-- svelte-ignore a11y_autofocus -->
					<input id="u" class="input h-9" bind:value={username} autocomplete="username webauthn" autocapitalize="off" required autofocus />
				</div>
				<div>
					<label class="label" for="p">{t("Password")}</label>
					<input id="p" class="input h-9" type="password" bind:value={password} autocomplete="current-password" required />
				</div>
			{:else}
				<div class="flex items-start gap-2 rounded-lg p-3 text-[13px]" style="background: var(--accent-soft); border: 1px solid var(--accent-line)">
					<ShieldCheck size={16} class="mt-0.5 shrink-0" style="color: var(--accent)" />
					<span>
						{#if second.methods.includes('totp') && second.methods.includes('passkey')}{t('Confirm it is you: enter the code from your authenticator app, or use a passkey.')}
						{:else if second.methods.includes('passkey')}{t('Confirm it is you with a passkey.')}
						{:else}{t("Enter the 6-digit code from your authenticator app.")}{/if}
					</span>
				</div>
				{#if second.methods.includes('totp')}
					<div>
						<label class="label" for="t">{t("Authentication code")}</label>
						<!-- svelte-ignore a11y_autofocus -->
						<input id="t" class="input h-9 text-center font-mono tracking-[0.4em]" inputmode="numeric" maxlength="8" bind:value={totp} autocomplete="one-time-code" required autofocus />
					</div>
				{/if}
			{/if}
			{#if error}
				<div class="flex gap-2 rounded-lg border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">
					{#if denied}<ShieldAlert size={15} class="mt-0.5 shrink-0" />{/if}
					<div>
						{error}
						{#if denied}<div class="mt-1 text-[12px] opacity-90">{t('This address is not on the panel allowlist. Ask an administrator, or reset it on the server with: cockpit admin --allow-ip-reset')}</div>{/if}
					</div>
				</div>
			{/if}
			{#if !second || second.methods.includes('totp')}
				<button class="btn btn-primary h-9 w-full" disabled={busy}>
					{#if busy}<LoaderCircle size={15} class="animate-spin" />{/if}
					{second ? t('Verify') : t('Log in')}
				</button>
			{/if}
			{#if second?.methods.includes('passkey')}
				<button type="button" class="btn h-9 w-full {second.methods.includes('totp') ? '' : 'btn-primary'}" disabled={pkBusy || !webauthnSupported()} onclick={() => withPasskey(second?.ticket)}>
					{#if pkBusy}<LoaderCircle size={15} class="animate-spin" />{:else}<Fingerprint size={15} />{/if}
					{t('Use a passkey')}
				</button>
			{/if}
			{#if second}
				<button type="button" class="w-full text-center text-xs muted hover:underline" onclick={back}>{t("Back")}</button>
			{/if}
		</form>
		{#if !second && methods}
			<div class="mt-3">
				{#if passkeyOk}
					<button class="btn h-9 w-full" disabled={pkBusy} onclick={() => withPasskey()}>
						{#if pkBusy}<LoaderCircle size={15} class="animate-spin" />{:else}<KeyRound size={15} />{/if}
						{t('Sign in with a passkey')}
					</button>
				{:else if methods.passkeys.reason}
					<p class="flex items-start gap-1.5 text-[11.5px] faint"><Info size={13} class="mt-0.5 shrink-0" />{t('Passkeys: {reason}', { reason: t(methods.passkeys.reason) })}</p>
				{/if}
			</div>
		{/if}
	</div>
</div>
