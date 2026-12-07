<script lang="ts">
	// Phase 12 F3: link this account's Telegram chat to the bot — scan the QR (t.me deep link) or type /pair CODE.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, onDestroy } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { TelegramLink, TelegramPairing } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import qrcode from 'qrcode-generator';
	import { Send, Link2Off, RefreshCw, CircleCheck, X } from '@lucide/svelte';

	let links = $state<TelegramLink[] | null>(null);
	let pairing = $state<(TelegramPairing & { qr: string }) | null>(null);
	let linked = $state<{ tg_username: string | null; first_name: string | null } | null>(null);
	let unavailable = $state('');
	let busy = $state(false);
	let now = $state(Math.floor(Date.now() / 1000));
	let poll: ReturnType<typeof setInterval> | undefined;
	let tick: ReturnType<typeof setInterval> | undefined;

	const left = $derived(pairing ? Math.max(0, pairing.expires_at - now) : 0);
	const mmss = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

	async function loadLinks() {
		try {
			links = await api.telegram.links();
		} catch {
			links = [];
		}
	}
	onMount(loadLinks);
	onDestroy(stop);

	function stop() {
		clearInterval(poll);
		clearInterval(tick);
		poll = tick = undefined;
	}

	async function start() {
		busy = true;
		unavailable = '';
		linked = null;
		try {
			const p = await api.telegram.pair();
			const qr = qrcode(0, 'M');
			qr.addData(p.deep_link);
			qr.make();
			pairing = { ...p, qr: qr.createDataURL(5, 2) };
			now = Math.floor(Date.now() / 1000);
			stop();
			tick = setInterval(() => {
				now = Math.floor(Date.now() / 1000);
				if (pairing && now >= pairing.expires_at) {
					stop();
				}
			}, 1000);
			poll = setInterval(check, 2000);
		} catch (e) {
			if (e instanceof ApiError && e.status === 409) unavailable = errorText(e);
			else toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function check() {
		if (!pairing || document.visibilityState !== 'visible') return;
		try {
			const s = await api.telegram.pairing(pairing.id);
			if (s.status === 'linked') {
				stop();
				linked = { tg_username: s.link?.tg_username ?? null, first_name: s.link?.first_name ?? null };
				pairing = null;
				toasts.ok(t('Telegram linked'));
				loadLinks();
			} else if (s.status === 'expired') {
				stop();
				now = pairing.expires_at;
			}
		} catch {
			/* keep polling */
		}
	}

	function cancel() {
		stop();
		pairing = null;
	}

	async function unlink(l: TelegramLink) {
		if (!(await dialogs.confirm({ title: t('Unlink {name}?', { name: name(l) }), body: t('This chat stops receiving messages and can no longer run commands.'), confirm: t('Unlink'), danger: true }))) return;
		try {
			await api.telegram.unlink(l.id);
			loadLinks();
		} catch (e) {
			toasts.error(e);
		}
	}

	const name = (l: { tg_username: string | null; first_name: string | null }) =>
		[l.tg_username ? '@' + l.tg_username : '', l.first_name ?? ''].filter(Boolean).join(' · ') || t('Telegram chat');
</script>

<div class="card scroll-mt-20 lg:col-span-2" id="telegram">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><Send size={15} class="muted" />{t('Connect Telegram')}</span>
		<button class="btn btn-ghost btn-icon btn-sm ml-auto" onclick={loadLinks} title={t('Refresh')} aria-label={t('Refresh')}><RefreshCw size={14} /></button>
	</div>
	<div class="space-y-4 p-4">
		<p class="text-[13px] muted">{t('Receive alerts and run commands (status, restart a container, start a backup) from Telegram. Every action asks for confirmation and follows your permissions in the panel.')}</p>

		{#if linked}
			<div class="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[13px]" role="status">
				<CircleCheck size={15} class="text-[var(--green)]" />
				<span>{t('Linked as {name}. Not you? Unlink it below.', { name: name(linked) })}</span>
			</div>
		{/if}

		{#if unavailable}
			<div class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[13px]" role="alert">
				<div>{unavailable}</div>
				{#if session.isAdmin}<div class="mt-1"><a class="link" href="/admin/notifications">{t('Set up the bot in Notifications')}</a></div>{:else}<div class="mt-1 muted">{t('Ask an administrator to set up the Telegram bot.')}</div>{/if}
			</div>
		{/if}

		{#if pairing}
			<div class="grid gap-4 sm:grid-cols-[auto_1fr]">
				<img src={pairing.qr} alt={t('QR code to open the bot in Telegram')} class="mx-auto h-48 w-48 rounded-lg border border-zinc-200 bg-white p-1 dark:border-zinc-700 {left === 0 ? 'opacity-30' : ''}" />
				<div class="min-w-0 space-y-3 text-[13px]">
					<div>
						<div class="font-medium">{t('Method 1: scan the QR code')}</div>
						<p class="muted">{t('Scan it with your phone camera; Telegram opens the bot. Press Start.')}</p>
						<a class="link break-all text-xs" href={pairing.deep_link} target="_blank" rel="noreferrer">{pairing.deep_link}</a>
					</div>
					<div>
						<div class="font-medium">{t('Method 2: enter the key')}</div>
						<p class="muted">{t('Open {bot} in Telegram and send:', { bot: pairing.bot_username ? '@' + pairing.bot_username : t('the bot') })}</p>
						<div class="mt-1 flex flex-wrap items-center gap-2">
							<code class="rounded-md bg-zinc-100 px-3 py-1.5 font-mono text-[20px] font-bold tracking-widest dark:bg-zinc-800">{pairing.code}</code>
							<CopyButton text={`/pair ${pairing.code}`} />
						</div>
						<p class="mt-1 font-mono text-xs muted">/pair {pairing.code}</p>
					</div>
					<div class="flex flex-wrap items-center gap-2">
						{#if left > 0}
							<span class="pill pill-dot pill-amber" aria-live="polite">{t('Waiting for Telegram… {time}', { time: mmss(left) })}</span>
						{:else}
							<span class="pill pill-zinc">{t('The code expired')}</span>
							<button class="btn btn-sm" onclick={start} disabled={busy}>{t('New code')}</button>
						{/if}
						<button class="btn btn-ghost btn-sm" onclick={cancel}><X size={13} /> {t('Cancel')}</button>
					</div>
					<p class="hint">{t('The code works once and only in a private chat with the bot.')}</p>
				</div>
			</div>
		{:else}
			<button class="btn btn-primary" onclick={start} disabled={busy || session.readOnly} title={session.readOnly ? t('Read-only view') : ''}><Send size={15} /> {t('Connect Telegram')}</button>
		{/if}

		<div>
			<div class="mb-1.5 text-[13px] font-medium">{t('Linked chats')}</div>
			{#if links === null}
				<p class="text-[13px] muted">{t('Loading…')}</p>
			{:else if !links.length}
				<p class="text-[13px] muted">{t('No Telegram chat is linked to this account.')}</p>
			{:else}
				<ul class="divide-y divide-zinc-100 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
					{#each links as l (l.id)}
						<li class="flex flex-wrap items-center gap-2 px-3 py-2 text-[13px]">
							<Send size={14} class="muted" />
							<span class="font-medium">{name(l)}</span>
							<span class="text-xs muted" title={date(l.linked_at)}>{t('linked {when}', { when: ago(l.linked_at) })}{l.last_used_at ? ' · ' + t('last used {when}', { when: ago(l.last_used_at) }) : ''}</span>
							<button class="btn btn-ghost btn-sm ml-auto" onclick={() => unlink(l)} disabled={session.readOnly}><Link2Off size={13} /> {t('Unlink')}</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	</div>
</div>
