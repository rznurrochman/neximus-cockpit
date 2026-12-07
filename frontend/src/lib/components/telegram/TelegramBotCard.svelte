<script lang="ts">
	// Phase 12 F3 (admin): the interactive bot — on/off, allowed actions, daily summary, poller status, every linked chat.
	import DataTable, { type Col } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { TelegramBot, TelegramLink, TgAction } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Bot, Save, Link2Off, RefreshCw } from '@lucide/svelte';

	let { configured = false }: { configured?: boolean } = $props();

	let bot = $state<TelegramBot | null>(null);
	let form = $state<{ enabled: boolean; actions: TgAction[]; summary_enabled: boolean; summary_time: string } | null>(null);
	let links = $state<TelegramLink[] | null>(null);
	let busy = $state(false);
	let err = $state('');

	const ACTIONS: [TgAction, string, string][] = [
		['container', t('Containers'), t('/restart, /nyalakan, /matikan a container (container Operator or higher)')],
		['web_service', t('Web services'), t('/reload or /restart_layanan nginx and PHP-FPM after a config test (admins)')],
		['backup', t('Full backup'), t('/backup_sekarang starts a full backup (admins)')],
		['ip_block', t('Block IP'), t('/blokir and /buka_blokir an IP or network with the firewall (admins)')],
		['monitor', t('Uptime monitors'), t('/jeda and /lanjut an uptime monitor')]
	];

	async function load() {
		err = '';
		try {
			bot = await api.telegram.bot();
			form = { enabled: bot.enabled, actions: [...bot.actions], summary_enabled: bot.summary_enabled, summary_time: bot.summary_time };
		} catch (e) {
			err = String((e as Error)?.message ?? e);
		}
		try {
			links = await api.telegram.links(true);
		} catch {
			links = [];
		}
	}
	$effect(() => {
		// the bot token is saved by the parent card: reload when it changes
		void configured;
		load();
	});

	function toggleAction(a: TgAction, on: boolean) {
		if (!form) return;
		form.actions = on ? [...new Set([...form.actions, a])] : form.actions.filter((x) => x !== a);
	}

	async function save() {
		if (!form) return;
		busy = true;
		try {
			bot = await api.telegram.saveBot($state.snapshot(form));
			toasts.ok(t('Bot settings saved'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function unlink(l: TelegramLink) {
		if (!(await dialogs.confirm({ title: t('Unlink the chat of {user}?', { user: l.username }), confirm: t('Unlink'), danger: true }))) return;
		try {
			await api.telegram.unlink(l.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const cols: Col<TelegramLink>[] = [
		{ key: 'user', label: t('Panel user'), sort: (l) => l.username },
		{ key: 'tg', label: 'Telegram', sort: (l) => l.tg_username ?? l.first_name ?? '' },
		{ key: 'linked', label: t('Linked'), sort: (l) => l.linked_at },
		{ key: 'used', label: t('Last used'), sort: (l) => l.last_used_at ?? 0 },
		{ key: 'actions', label: '' }
	];
</script>

<div class="card mt-3">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><Bot size={15} class="muted" />{t('Telegram bot')}</span>
		{#if bot?.bot_username}<span class="font-mono text-xs muted">@{bot.bot_username}</span>{/if}
		<span class="ml-auto flex items-center gap-2">
			{#if bot}
				{#if !bot.configured}<span class="pill pill-zinc">{t('No bot token')}</span>
				{:else if !bot.enabled}<span class="pill pill-zinc">{t('Off')}</span>
				{:else if bot.polling.running && !bot.polling.last_error}<span class="pill pill-dot pill-green">{t('Listening')}</span>
				{:else}<span class="pill pill-dot pill-amber" title={bot.polling.last_error ?? ''}>{bot.polling.last_error ? t('Error') : t('Starting')}</span>{/if}
			{/if}
			<button class="btn btn-ghost btn-icon btn-sm" onclick={load} title={t('Refresh')} aria-label={t('Refresh')}><RefreshCw size={14} /></button>
		</span>
	</div>
	{#if err}
		<p class="p-4 text-[13px] text-[var(--red)]">{err}</p>
	{:else if !bot || !form}
		<p class="p-4 text-[13px] muted">{t('Loading…')}</p>
	{:else}
		<div class="grid gap-4 p-4 lg:grid-cols-[1fr_1fr]">
			<div class="space-y-3">
				{#if !bot.configured}
					<p class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[13px]">{t('Save a bot token above first. Users then link their own chat from their Account page (QR code or key) — no chat ID to copy.')}</p>
				{/if}
				<Toggle bind:checked={form.enabled} label={t('Answer commands')} hint={t('Long polling: no webhook and no open port. Off = notifications only.')} />
				<Toggle bind:checked={form.summary_enabled} label={t('Daily summary')} hint={t('Backups, disk, certificates, incidents, updates and reboot status to every linked chat (tenants: their own resources).')} />
				<div>
					<label class="label" for="tg-sum">{t('Summary time (WIB)')}</label>
					<input id="tg-sum" class="input w-32" type="time" bind:value={form.summary_time} disabled={!form.summary_enabled} />
				</div>
				<div class="text-xs muted">
					{#if bot.polling.last_ok_at}{t('Last contact with Telegram {when}', { when: ago(bot.polling.last_ok_at) })}{/if}
					{#if bot.polling.last_error}<div class="text-[var(--red)]">{bot.polling.last_error}</div>{/if}
				</div>
			</div>
			<div>
				<div class="label">{t('Commands that change something')}</div>
				<div class="space-y-2">
					{#each ACTIONS as [a, label, hint] (a)}
						<Toggle checked={form.actions.includes(a)} onchange={(v: boolean) => toggleAction(a, v)} {label} {hint} />
					{/each}
				</div>
				<p class="hint mt-2">{t('Each action asks for confirmation (valid 60 s). Mail services and restores are never available from Telegram.')}</p>
			</div>
			<div class="lg:col-span-2 flex justify-end">
				<button class="btn btn-primary" onclick={save} disabled={busy || session.readOnly}><Save size={15} /> {t('Save bot settings')}</button>
			</div>
		</div>
		<div class="border-t border-zinc-200 dark:border-zinc-800">
			<DataTable key="tg-links" rows={links} rowId={(l) => l.id} columns={cols} search={(l) => [l.username, l.tg_username, l.first_name]} placeholder={t('Search user')} bare>
				{#snippet empty()}<p class="p-4 text-[13px] muted">{t('No chat linked yet. Users link theirs from Account → Connect Telegram.')}</p>{/snippet}
				{#snippet row(l)}
					<td data-label={t('Panel user')} class="font-medium">{l.username}</td>
					<td data-label="Telegram">{l.tg_username ? '@' + l.tg_username : ''} <span class="muted">{l.first_name ?? ''}</span></td>
					<td data-label={t('Linked')} class="muted" title={date(l.linked_at)}>{ago(l.linked_at)}</td>
					<td data-label={t('Last used')} class="muted">{l.last_used_at ? ago(l.last_used_at) : '—'}</td>
					<td class="cell-actions text-right"><button class="btn btn-ghost btn-sm" onclick={() => unlink(l)} disabled={session.readOnly}><Link2Off size={13} /> {t('Unlink')}</button></td>
				{/snippet}
			</DataTable>
		</div>
	{/if}
</div>
