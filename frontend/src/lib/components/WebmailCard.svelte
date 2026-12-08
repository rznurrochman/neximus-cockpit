<script lang="ts">
	// Webmail (neximus-webmail) on the Mail page: service state and its IMAP/SMTP/Sieve checks, ManageSieve for
	// filters & auto-reply, webmail.<domain> hosts (nginx + Let's Encrypt) and the Roundcube import.
	import { t } from '#lib/i18n.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { WebmailOverview, WebmailDomain } from '#lib/types.ts';
	import { MailOpen, Plus, Trash2, ExternalLink, Check, X, Filter, Import, RefreshCw, RotateCw } from '@lucide/svelte';

	let { wm, onreload }: { wm: WebmailOverview | null; onreload: () => void } = $props();

	let pick = $state('');
	let busy = $state(false);

	const certPill = (d: WebmailDomain) => {
		const s = d.cert_status ?? '';
		return s === 'valid' ? 'pill-green' : s === 'pending' ? 'pill-blue' : s ? 'pill-amber' : 'pill-zinc';
	};

	async function add() {
		const domain = pick;
		if (!domain) return;
		busy = true;
		try {
			let start: { job_id: string };
			try {
				start = await api.mail.addWebmailDomain(domain);
			} catch (e) {
				if (e instanceof ApiError && e.status === 409) {
					const w = e.data?.website as { name?: string } | string | undefined;
					const wname = typeof w === 'string' ? w : (w?.name ?? `webmail.${domain}`);
					const ok = await dialogs.confirm({
						title: t('Replace website {name}?', { name: wname }),
						body: t('webmail.{domain} is served by the website {name}. It will be disabled (not deleted: files and database stay) and the new webmail takes over the domain.', { domain, name: wname }),
						confirm: t('Replace'),
						danger: true
					});
					if (!ok) return;
					start = await api.mail.addWebmailDomain(domain, true);
				} else throw e;
			}
			const s = start;
			await runJob(async () => s, t('Webmail for {domain}', { domain }));
			pick = '';
			onreload();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	async function remove(d: WebmailDomain) {
		const r = await dialogs.confirmCheck({
			title: t('Remove webmail from {domain}?', { domain: d.domain }),
			body:
				t('Mailbox owners can no longer use {domain}. Mail itself is not affected.', { domain: d.domain }) +
				(d.replaced_website_id ? ' ' + t('The website it replaced stays disabled; enable it again from Websites if you need it.') : ''),
			confirm: t('Remove'),
			danger: true,
			check: t('Also delete its certificate')
		});
		if (!r.ok) return;
		try {
			await api.mail.removeWebmailDomain(d.domain, r.checked);
			toasts.ok(t('Webmail removed from {domain}', { domain: d.domain }));
			onreload();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function installSieve() {
		const ok = await dialogs.confirm({
			title: t('Install ManageSieve?'),
			body: t('Installs ManageSieve (Debian: dovecot-managesieved, RHEL: dovecot-pigeonhole, Arch: pigeonhole) listening on 127.0.0.1:4190 only, validates the configuration and reloads Dovecot. A reload keeps IMAP connections open; on any error the change is rolled back.'),
			confirm: t('Install')
		});
		if (!ok) return;
		const j = await runJob(() => api.mail.installManageSieve(), t('Install ManageSieve'));
		// a dovecot started before the package cannot load the new protocol on reload: one restart is needed
		needsRestart = !!(j && j.status !== 'done' && (j.result as { needs_restart?: boolean } | null)?.needs_restart);
		onreload();
	}
	let needsRestart = $state(false);
	async function restartSieve() {
		const ok = await dialogs.confirm({
			title: t('Restart Dovecot and enable ManageSieve?'),
			body: t('Dovecot restarts once (about 2 seconds). Mail apps reconnect by themselves and incoming mail waits in the Postfix queue, so nothing is lost. The configuration is validated first and restored if Dovecot does not come back.'),
			confirm: t('Restart Dovecot & enable')
		});
		if (!ok) return;
		const j = await runJob(() => api.mail.installManageSieve(true), t('Restart Dovecot & enable'));
		if (j?.status === 'done') needsRestart = false;
		onreload();
	}
	async function importRc() {
		const rc = wm?.roundcube;
		if (!rc) return;
		const ok = await dialogs.confirm({
			title: t('Import from Roundcube?'),
			body: t('Copies identities, signatures and contacts of {users} Roundcube users into the new webmail. Roundcube itself is not changed.', { users: rc.users ?? '?' }),
			confirm: t('Import')
		});
		if (!ok) return;
		await runJob(() => api.mail.importRoundcube(rc.website_id), t('Import from Roundcube'));
		onreload();
	}
	const check = (ok: boolean | undefined, label: string) => ({ ok: !!ok, label });
</script>

<div class="card mb-4">
	<div class="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200 px-4 py-3 dark:border-zinc-800">
		<div class="flex items-center gap-2">
			<MailOpen size={16} />
			<span class="font-medium">{t('Webmail')}</span>
			{#if wm}
				{#if !wm.installed}<span class="pill pill-zinc">{t('not installed')}</span>
				{:else}<span class="pill pill-dot {wm.running ? 'pill-green' : 'pill-red'}">{wm.running ? t('running') : t('stopped')}</span>{/if}
				{#if wm.version}<span class="mono text-xs muted">v{wm.version}</span>{/if}
			{/if}
		</div>
		<div class="flex flex-wrap items-center gap-1.5">
			{#if wm?.checks}
				{#each [check(wm.checks.imap_ok, 'IMAP'), check(wm.checks.smtp_ok, 'SMTP'), check(wm.checks.sieve_ok, 'Sieve')] as c (c.label)}
					<span class="pill {c.ok ? 'pill-green' : 'pill-amber'}">{#if c.ok}<Check size={10} />{:else}<X size={10} />{/if}{c.label}</span>
				{/each}
			{/if}
			<button class="btn btn-ghost btn-icon btn-sm" title={t('Refresh')} onclick={onreload}><RefreshCw size={14} /></button>
		</div>
	</div>

	{#if !wm}
		<p class="px-4 py-3 text-[13px] muted">{t('Loading…')}</p>
	{:else if !wm.installed}
		<p class="px-4 py-3 text-[13px] muted">{t('The webmail service (neximus-webmail) is not installed on this server. It is installed together with Cockpit updates.')}</p>
	{:else}
		<div class="space-y-4 p-4">
			{#if session.isAdmin && !wm.managesieve}
				<div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[13px]">
					<div class="flex items-start gap-2">
						<Filter size={15} class="mt-0.5 shrink-0 text-amber-500" />
						<div>
							<div class="font-medium">{t('Filters and auto-reply need ManageSieve')}</div>
							<div class="text-xs muted">{t('Dovecot is reloaded, not restarted: open IMAP sessions keep working.')}</div>
						</div>
					</div>
					<button class="btn btn-sm btn-primary" disabled={session.readOnly} onclick={installSieve}>{t('Install ManageSieve')}</button>
				</div>
				{#if needsRestart}
					<div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-[13px]">
						<div class="flex items-start gap-2">
							<RotateCw size={15} class="mt-0.5 shrink-0 text-sky-500" />
							<div>
								<div class="font-medium">{t('Dovecot needs one restart')}</div>
								<div class="text-xs muted">{t('The running Dovecot was started before ManageSieve was installed, so a reload cannot enable it. A restart takes about 2 seconds: mail apps reconnect and Postfix queues incoming mail meanwhile.')}</div>
							</div>
						</div>
						<button class="btn btn-sm btn-primary" disabled={session.readOnly} onclick={restartSieve}>{t('Restart Dovecot & enable')}</button>
					</div>
				{/if}
			{/if}

			<div>
				<div class="mb-2 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{t('Webmail addresses')}</div>
				{#if wm.domains.length}
					<div class="divide-y divide-zinc-200 rounded-lg border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
						{#each wm.domains as d (d.domain)}
							<div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[13px]">
								<div class="flex min-w-0 flex-wrap items-center gap-2">
									<a class="link mono font-medium" href={d.url} target="_blank" rel="noopener noreferrer">{d.domain}</a>
									<span class="text-xs muted">{t('for {domain}', { domain: d.mail_domain })}</span>
									<span class="pill {certPill(d)}">SSL {d.cert_status ?? t('none')}</span>
									{#if !d.enabled}<span class="pill pill-zinc">{t('Disabled')}</span>{/if}
								</div>
								<div class="flex items-center gap-1">
									<a class="btn btn-sm" href={d.url} target="_blank" rel="noopener noreferrer"><ExternalLink size={13} /> {t('Open webmail')}</a>
									<button class="btn btn-ghost btn-icon btn-sm" title={t('Remove')} disabled={session.readOnly} onclick={() => remove(d)}><Trash2 size={14} /></button>
								</div>
							</div>
						{/each}
					</div>
				{:else}
					<p class="text-[13px] muted">{t('No webmail address yet.')}</p>
				{/if}
				{#if wm.candidates.length}
					<div class="mt-3 flex flex-wrap items-center gap-2">
						<select class="select w-auto min-w-48" bind:value={pick} disabled={session.readOnly}>
							<option value="">{t('Choose a mail domain…')}</option>
							{#each wm.candidates as c (c)}<option value={c}>webmail.{c}</option>{/each}
						</select>
						<button class="btn" disabled={!pick || busy || session.readOnly} onclick={add}><Plus size={14} /> {t('Add webmail')}</button>
						<span class="text-xs muted">{t('DNS of webmail.<domain> must point to this server; SSL is issued automatically.')}</span>
					</div>
				{/if}
			</div>

			{#if session.isAdmin && wm.roundcube}
				{@const rc = wm.roundcube}
				<div class="rounded-lg border border-zinc-200 p-3 text-[13px] dark:border-zinc-800">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<div class="font-medium">{t('Roundcube found: {name}', { name: rc.name })}</div>
							<div class="text-xs muted">{t('{users} users · {identities} identities · {contacts} contacts', { users: rc.users ?? '—', identities: rc.identities ?? '—', contacts: rc.contacts ?? '—' })}</div>
						</div>
						{#if rc.imported}
							<span class="pill pill-green"><Check size={10} /> {t('Imported')}</span>
						{:else}
							<button class="btn btn-sm" disabled={session.readOnly} onclick={importRc}><Import size={13} /> {t('Import into webmail')}</button>
						{/if}
					</div>
					{#if rc.imported}
						<p class="mt-2 text-xs muted">
							{t('After checking the new webmail, you can delete the Roundcube website from')}
							<a class="link" href="/websites/{rc.website_id}">{t('Websites')}</a>.
						</p>
					{/if}
				</div>
			{/if}
		</div>
	{/if}
</div>
