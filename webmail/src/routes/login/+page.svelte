<script lang="ts">
	import { goto, replaceState } from '$app/navigation';
	import { Mail, Lock, ShieldCheck, LoaderCircle, Languages } from '@lucide/svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { app } from '#lib/app.svelte.ts';
	import { i18n, t } from '#lib/i18n.svelte.ts';
	import { EMAIL_RE } from '#lib/format.ts';
	import { onMount } from 'svelte';

	let email = $state('');
	let password = $state('');
	let totp = $state('');
	let remember = $state(false);
	let needTotp = $state(false);
	let busy = $state(false);
	let error = $state<string | null>(null);

	const domain = typeof location !== 'undefined' ? location.hostname.replace(/^(webmail|mail)\./, '') : '';

	// "Open webmail" from the panel: /login?login=<mailbox> pre-fills the address, then the parameter is removed.
	onMount(() => {
		const u = new URL(location.href);
		const hint = u.searchParams.get('login');
		if (hint === null) return;
		if (EMAIL_RE.test(hint.trim()) && hint.length <= 254) {
			email = hint.trim();
			setTimeout(() => document.getElementById('password')?.focus(), 0);
		}
		u.searchParams.delete('login');
		replaceState(u.pathname + u.search + u.hash, {});
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = null;
		let addr = email.trim();
		if (addr && !addr.includes('@') && domain.includes('.')) addr = `${addr}@${domain}`;
		busy = true;
		try {
			const s = await api.login({ email: addr, password, totp: needTotp ? totp.trim() : undefined, remember });
			await app.setSession(s);
			goto('/', { replace: true });
		} catch (err) {
			if (err instanceof ApiError && err.status === 428) {
				needTotp = true;
				error = null;
			} else if (err instanceof ApiError && err.status === 429) error = t('Too many attempts. Try again in a few minutes.');
			else error = err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>{t('Sign in')} · Webmail</title></svelte:head>

<main class="flex h-dvh items-center justify-center overflow-y-auto bg-gradient-to-br from-zinc-100 via-white to-orange-50 p-4 dark:from-obsidian-950 dark:via-obsidian-925 dark:to-obsidian-900">
	<div class="w-full max-w-sm">
		<div class="mb-6 flex flex-col items-center gap-3 text-center">
			<div class="rust-glow grid h-12 w-12 place-items-center rounded-2xl bg-orange-500 text-white">
				<Mail size={24} aria-hidden="true" />
			</div>
			<div>
				<h1 class="text-xl font-semibold">Webmail</h1>
				<p class="muted text-sm">{domain && domain.includes('.') ? domain : t('Sign in to your mailbox')}</p>
			</div>
		</div>
		<form class="card space-y-4 p-6" onsubmit={submit} aria-describedby={error ? 'login-error' : undefined}>
			{#if !needTotp}
				<div>
					<label class="label" for="email">{t('Email address')}</label>
					<div class="relative">
						<Mail size={15} class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-zinc-400" aria-hidden="true" />
						<input id="email" class="input pl-9" type="text" inputmode="email" autocomplete="username" required bind:value={email} placeholder="nama@domain.com" />
					</div>
				</div>
				<div>
					<label class="label" for="password">{t('Password')}</label>
					<div class="relative">
						<Lock size={15} class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-zinc-400" aria-hidden="true" />
						<input id="password" class="input pl-9" type="password" autocomplete="current-password" required bind:value={password} />
					</div>
				</div>
				<label class="flex items-center gap-2 text-[13px]">
					<input type="checkbox" class="checkbox" bind:checked={remember} />
					{t('Keep me signed in')}
				</label>
			{:else}
				<div class="flex items-start gap-3 rounded-lg bg-orange-500/10 p-3 text-[13px] text-orange-800 dark:text-orange-200">
					<ShieldCheck size={18} class="mt-0.5 shrink-0" aria-hidden="true" />
					<p>{t('Enter the 6-digit code from your authenticator app.')}</p>
				</div>
				<div>
					<label class="label" for="totp">{t('Verification code')}</label>
					<!-- svelte-ignore a11y_autofocus -->
					<input id="totp" class="input mono text-center text-lg tracking-[0.4em]" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus bind:value={totp} />
				</div>
			{/if}
			{#if error}
				<p id="login-error" class="rounded-lg border border-red-500/25 bg-red-500/10 px-3 py-2 text-[13px] text-red-700 dark:text-red-300" role="alert">{error}</p>
			{/if}
			<button class="btn btn-primary h-10 w-full text-sm" disabled={busy}>
				{#if busy}<LoaderCircle size={16} class="animate-spin" aria-hidden="true" />{/if}
				{needTotp ? t('Verify') : t('Sign in')}
			</button>
			{#if needTotp}
				<button type="button" class="btn btn-ghost w-full" onclick={() => ((needTotp = false), (totp = ''))}>{t('Back')}</button>
			{/if}
		</form>
		<div class="mt-4 flex justify-center">
			<button class="btn btn-ghost btn-sm" onclick={() => i18n.set(i18n.lang === 'id' ? 'en' : 'id')}>
				<Languages size={14} aria-hidden="true" />
				{i18n.lang === 'id' ? 'English' : 'Bahasa Indonesia'}
			</button>
		</div>
	</div>
</main>
