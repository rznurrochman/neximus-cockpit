<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { NotifySettings, NotifyEvents, NotifyThresholds, NotifyLog } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import ContainerAlertsCard from '#lib/components/ContainerAlertsCard.svelte';
	import TelegramBotCard from '#lib/components/telegram/TelegramBotCard.svelte';
	import { Save, Send, RefreshCw } from '@lucide/svelte';

	let st = $state<NotifySettings | null>(null);
	let token = $state('');
	let chat = $state('');
	let events = $state<NotifyEvents | null>(null);
	let th = $state<NotifyThresholds | null>(null);
	let quiet = $state({ from: '', to: '' });
	let busy = $state(false);
	let log = $state<NotifyLog[] | null>(null);

	const eventLabels: [keyof NotifyEvents, string, string][] = [
		['cert_expiry', t('Certificate expiring'), t('A certificate expires within the set number of days.')],
		['cert_failed', t('Certificate failed'), t("Issuing or renewing a Let's Encrypt certificate failed.")],
		['service_down', t('Service down'), t('nginx, PHP-FPM, MariaDB, Docker, mail or another service stopped.')],
		['disk_full', t('Disk almost full'), t('A disk is fuller than the threshold.')],
		['memory_high', t('High memory or load'), t('RAM use or load stays above the threshold.')],
		['backup_failed', t('Backup failed'), t('A scheduled or manual backup ended with an error.')],
		['login_failed_burst', t('Many failed logins'), t('Repeated failed logins to the panel.')],
		['login_new_ip', t('Login from a new IP'), t('An account logged in from an address not seen before.')],
		['container_down', t('Container stopped'), t('A container exited or became unhealthy unexpectedly.')],
		['container_resource', t('Container resource (CPU/RAM/restart/OOM)'), t('A container uses too much CPU or RAM, restarts often or runs out of memory (see Container alerts).')],
		['waf_attack', t('Attack on a website'), t('The WAF blocked many requests in a short time.')],
		['fail2ban_ban', t('IP banned'), t('Fail2ban banned an address.')],
		['panel_update', t('Panel and system updates'), t('Package upgrades and panel updates finished or failed.')],
		['migration', t('Migration'), t('Steps of the aaPanel migration script.')]
	];
	const thresholdLabels: [keyof NotifyThresholds, string, string][] = [
		['disk_pct', t('Disk use (%)'), '%'],
		['cert_days', t('Certificate days left'), t('days')],
		['login_failures', t('Failed logins in 10 minutes'), ''],
		['waf_blocks_per_10min', t('WAF blocks in 10 minutes'), ''],
		['mem_pct', t('Memory use (%)'), '%'],
		['load_per_core', t('Load per CPU core'), '']
	];

	async function load() {
		try {
			st = await api.notifications.settings();
			chat = st.telegram.chat_id ?? '';
			events = { ...st.events };
			th = { ...st.thresholds };
			quiet = { ...(st.quiet ?? { from: '', to: '' }) };
		} catch (e) {
			toasts.error(e);
		}
		loadLog();
	}
	async function loadLog() {
		try {
			log = await api.notifications.log(100);
		} catch {
			log = [];
		}
	}
	onMount(load);

	async function save() {
		if (!events || !th) return;
		busy = true;
		try {
			st = await api.notifications.save({
				telegram_bot_token: token.trim() || undefined,
				telegram_chat_id: chat.trim(),
				events: $state.snapshot(events),
				thresholds: $state.snapshot(th),
				quiet: $state.snapshot(quiet)
			});
			token = '';
			toasts.ok(t('Notification settings saved'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function test() {
		try {
			await api.notifications.test();
			toasts.ok(t('Test message sent. Check Telegram.'));
			loadLog();
		} catch (e) {
			toasts.error(e);
		}
	}

	const logColumns: Col<NotifyLog>[] = [
		{ key: 'time', label: t('Time'), sort: (l) => l.created_at },
		{ key: 'event', label: t('Event'), sort: (l) => l.event },
		{ key: 'message', label: t('Message'), sort: (l) => l.title },
		{ key: 'status', label: t('Status'), sort: (l) => l.status }
	];
	const logFilters: Filter<NotifyLog>[] = [
		{
			key: 'status',
			label: t('Status'),
			options: (['sent', 'error', 'muted'] as const).map((s) => ({ value: s, label: t(s), test: (l: NotifyLog) => l.status === s }))
		}
	];
</script>

<svelte:head><title>{t('Notifications')} · Cockpit</title></svelte:head>

<PageHeader title={t('Notifications')} subtitle={t('Telegram messages when something needs your attention')}>
	{#snippet actions()}
		<button class="btn" onclick={test} disabled={!st?.telegram.configured}><Send size={15} /> {t('Send test')}</button>
		<button class="btn btn-primary" onclick={save} disabled={busy || !st}><Save size={15} /> {t('Save')}</button>
	{/snippet}
</PageHeader>

{#if !st || !events || !th}
	<Loading />
{:else}
	<div class="grid gap-3 lg:grid-cols-3">
		<div class="card lg:col-span-1">
			<div class="card-head">
				<span class="card-title">Telegram</span>
				{#if st.telegram.configured}<span class="pill pill-green ml-auto">{t('Connected')}</span>
				{:else if st.telegram.bot_saved}<span class="pill pill-amber ml-auto">{t('Token saved, no chat linked')}</span>
				{:else}<span class="pill pill-zinc ml-auto">{t('Not set up')}</span>{/if}
			</div>
			<div class="space-y-3 p-4">
				<div>
					<label class="label" for="tok">{t('Bot token')}</label>
					<input id="tok" class="input mono" type="password" autocomplete="off" bind:value={token} placeholder={st.telegram.bot_saved ? st.telegram.bot_hint : '123456789:AA...'} />
					{#if st.telegram.bot_saved}
						<p class="hint">
							{t('Saved')}{#if st.telegram.bot_username} (<span class="font-mono">@{st.telegram.bot_username}</span>){/if}. {t('Leave empty to keep the saved token.')}
						</p>
						{#if !st.telegram.configured}
							<p class="mt-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12.5px]">
								{t('Next: open Account → Connect Telegram and scan the QR code, then press Send test.')}
								<a class="link" href="/account#telegram">{t('Open Account')}</a>
							</p>
						{/if}
					{/if}
				</div>
				<div>
					<label class="label" for="chat">{t('Chat ID (optional)')}</label>
					<input id="chat" class="input mono" bind:value={chat} placeholder="-1001234567890" />
					<p class="hint">{t('Not needed when admins link their chat from Account → Connect Telegram; use it for a group.')}</p>
				</div>
				<div class="rounded-md bg-zinc-100 p-3 text-[12.5px] leading-relaxed dark:bg-zinc-800/60">
					<div class="mb-1 font-medium">{t('How to set it up')}</div>
					<ol class="list-decimal space-y-1 pl-4">
						<li>{t('In Telegram, open @BotFather, send /newbot and follow the steps. Copy the bot token.')}</li>
						<li>{t('Paste the token here and save.')}</li>
						<li>{t('Open Account → Connect Telegram and scan the QR code (or send /pair CODE to the bot).')}</li>
						<li>{t('Press Send test.')}</li>
					</ol>
				</div>
				<div>
					<div class="label">{t('Quiet hours (only urgent messages)')}</div>
					<div class="flex items-center gap-2">
						<input class="input w-28" type="time" bind:value={quiet.from} aria-label={t('From')} />
						<span class="muted">–</span>
						<input class="input w-28" type="time" bind:value={quiet.to} aria-label={t('To')} />
					</div>
					<p class="hint">{t('Server time. Empty = always send.')}</p>
				</div>
			</div>
		</div>

		<div class="card lg:col-span-2">
			<div class="card-head"><span class="card-title">{t('Events')}</span></div>
			<div class="grid gap-x-6 gap-y-3 p-4 sm:grid-cols-2">
				{#each eventLabels as [key, label, hint] (key)}
					<Toggle bind:checked={events[key]} {label} {hint} />
				{/each}
			</div>
			<div class="card-head border-t border-zinc-200 dark:border-zinc-800"><span class="card-title">{t('Thresholds')}</span></div>
			<div class="grid gap-3 p-4 sm:grid-cols-3">
				{#each thresholdLabels as [key, label, unit] (key)}
					<div>
						<label class="label" for="th-{key}">{label}</label>
						<div class="flex items-center gap-1.5"><input id="th-{key}" class="input" type="number" min="0" step="any" bind:value={th[key]} />{#if unit}<span class="text-xs muted">{unit}</span>{/if}</div>
					</div>
				{/each}
			</div>
		</div>
	</div>

	<TelegramBotCard configured={st.telegram.bot_saved} />

	<ContainerAlertsCard />

	<div class="card mt-3">
		<div class="card-head"><span class="card-title">{t('Sent messages')}</span><button class="btn btn-ghost btn-icon btn-sm ml-auto" onclick={loadLog} title={t('Refresh')}><RefreshCw size={14} /></button></div>
		<DataTable
			key="notify-log"
			rows={log}
			rowId={(l) => l.id}
			columns={logColumns}
			filters={logFilters}
			search={(l) => [l.event, l.title, l.body]}
			placeholder={t('Search event or message')}
		>
			{#snippet empty()}<p class="p-4 text-[13px] muted">{t('Nothing sent yet.')}</p>{/snippet}
			{#snippet row(l)}
				<td data-label={t('Time')} class="whitespace-nowrap">{date(l.created_at)}</td>
				<td data-label={t('Event')} class="mono text-[12px]">{l.event}</td>
				<td data-label={t('Message')}><div class="font-medium">{l.title}</div><div class="max-w-[40rem] truncate text-xs muted" title={l.body}>{l.body}</div></td>
				<td data-label={t('Status')}>
					<span class="pill {l.status === 'sent' ? 'pill-green' : l.status === 'error' ? 'pill-red' : 'pill-zinc'}" title={l.error ?? ''}>{l.status === 'sent' ? t('sent') : l.status === 'error' ? t('error') : t('muted')}</span>
				</td>
			{/snippet}
		</DataTable>
	</div>
{/if}
