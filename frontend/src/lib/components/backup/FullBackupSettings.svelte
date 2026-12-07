<script lang="ts">
	// Full backup settings: schedule (Asia/Jakarta), what is included, excludes, GFS retention for local and
	// off-site copies, age encryption of uploads (passphrase revealed after re-entering the password) and Telegram.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { FullBackupConfig, BackupScope, GfsRetention } from '#lib/types.ts';
	import { nextRuns, describeCron, parseCron } from '#lib/cron.ts';
	import { date } from '#lib/format.ts';
	import Toggle from '../Toggle.svelte';
	import CopyButton from '../CopyButton.svelte';
	import Modal from '../Modal.svelte';
	import { Save, Undo2, KeyRound, TriangleAlert, X } from '@lucide/svelte';

	let { config, onsaved }: { config: FullBackupConfig; onsaved?: (c: FullBackupConfig) => void } = $props();

	const fresh = () => {
		const c = $state.snapshot(config) as FullBackupConfig;
		return {
			...c,
			scope: Object.assign({ sites: true, databases: true, docker: true, volumes: true, mail: true, config: true }, c.scope ?? {}),
			exclude: { sites: [...(c.exclude?.sites ?? [])], stacks: [...(c.exclude?.stacks ?? [])], volumes: [...(c.exclude?.volumes ?? [])] },
			retention: Object.assign({ daily: 7, weekly: 4, monthly: 6 }, c.retention ?? {}),
			local_retention: Object.assign({ daily: 7, weekly: 4, monthly: 6 }, c.local_retention ?? {}),
			notify: Object.assign({ success: false, failure: true }, c.notify ?? {})
		};
	};
	let f = $state(fresh());
	let busy = $state(false);
	let lists = $state<{ sites: string[]; stacks: string[]; volumes: string[] }>({ sites: [], stacks: [], volumes: [] });
	let passOpen = $state(false);
	let passphrase = $state('');

	onMount(async () => {
		const [w, st, vol] = await Promise.all([
			api.websites.list().catch(() => []),
			api.docker.stacks().catch(() => []),
			api.docker.volumes().catch(() => [])
		]);
		lists = {
			sites: w.map((x) => x.name).sort(),
			stacks: st.map((x) => x.name).sort(),
			volumes: vol.map((x) => x.name).filter(Boolean).sort()
		};
	});

	const dirty = $derived(JSON.stringify($state.snapshot(f)) !== JSON.stringify(fresh()));
	const cronOk = $derived(!!parseCron(f.schedule));
	const verifyOk = $derived(!f.verify_schedule || !!parseCron(f.verify_schedule));
	const runs = $derived(cronOk ? nextRuns(f.schedule, f.timezone || 'Asia/Jakarta', 3) : []);
	const human = $derived(describeCron(f.schedule));
	const PRESETS: [string, string][] = [
		[t('Daily 02:00'), '0 2 * * *'],
		[t('Every 6 h'), '0 */6 * * *'],
		[t('Every 12 h'), '0 */12 * * *'],
		[t('Weekly (Sunday 02:00)'), '0 2 * * 0']
	];
	const SCOPE: [keyof BackupScope, string, string][] = [
		['sites', t('Websites'), t('every site directory')],
		['databases', t('Databases'), t('MariaDB/PostgreSQL dumps and database users')],
		['docker', t('Docker stacks'), t('compose folders and database containers (dumped with their own tools)')],
		['volumes', t('Docker volumes'), t('contents of every named volume')],
		['mail', t('Mail'), t('mailboxes, mail accounts database, DKIM keys, postfix/dovecot/rspamd configuration')],
		['config', t('Server & panel configuration'), t('panel database + secret key, nginx, certificates, PHP/MariaDB/FTP/firewall configuration, crontabs')]
	];
	const RET: [keyof GfsRetention, string][] = [
		['daily', t('Daily')],
		['weekly', t('Weekly')],
		['monthly', t('Monthly')]
	];

	function toggleExclude(kind: 'sites' | 'stacks' | 'volumes', name: string) {
		const cur = f.exclude[kind];
		f.exclude[kind] = cur.includes(name) ? cur.filter((x) => x !== name) : [...cur, name];
	}

	async function save() {
		if (!cronOk || !verifyOk) return;
		busy = true;
		try {
			const body = $state.snapshot(f) as Record<string, unknown>;
			// destinations are edited on their own tab: leaving them out keeps them as they are
			for (const k of ['destinations', 'estimate', 'next_runs', 'next_verify', 'running', 'job_id', 'last_success_at', 'ssh_public_key', 'passphrase_set', 'passphrase_generated', 'timezone']) delete body[k];
			const saved = await api.backupFull.saveConfig(body);
			toasts.ok(t('Backup settings saved'));
			// turning encryption on generates a passphrase: shown once, the user must keep it
			if (saved.passphrase_generated) {
				passphrase = saved.passphrase_generated;
				passOpen = true;
			}
			onsaved?.({ ...saved, passphrase_generated: null });
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function reveal() {
		const password = await dialogs.prompt({ title: t('Show the encryption passphrase'), label: t('Enter your panel password to continue.'), type: 'password', confirm: t('Show') });
		if (!password) return;
		try {
			passphrase = (await api.backupFull.revealPassphrase(password)).passphrase;
			passOpen = true;
		} catch (e) {
			toasts.error(e);
		}
	}
	function strip(c: FullBackupConfig) {
		const body = $state.snapshot(c) as Record<string, unknown>;
		for (const k of ['destinations', 'estimate', 'next_runs', 'next_verify', 'running', 'job_id', 'last_success_at', 'ssh_public_key', 'passphrase_set', 'passphrase_generated', 'timezone']) delete body[k];
		return body;
	}
	async function regenerate() {
		if (
			!(await dialogs.confirm({
				title: t('Generate a new passphrase?'),
				body: t('New uploads are encrypted with the new passphrase. Sets uploaded before stay encrypted with the old one; the panel keeps old passphrases so it can still restore them, but keep your copy of the old one for the disaster recovery script.'),
				confirm: t('Generate')
			}))
		)
			return;
		try {
			const saved = await api.backupFull.saveConfig({ ...strip(config), regenerate_passphrase: true });
			if (saved.passphrase_generated) {
				passphrase = saved.passphrase_generated;
				passOpen = true;
			}
			onsaved?.({ ...saved, passphrase_generated: null });
		} catch (e) {
			toasts.error(e);
		}
	}
	async function ownPassphrase() {
		const p = await dialogs.prompt({ title: t('Use your own passphrase'), label: t('At least 12 characters. New uploads are encrypted with it; keep a copy outside this server.'), type: 'password', confirm: t('Save') });
		if (!p) return;
		try {
			const saved = await api.backupFull.saveConfig({ ...strip(config), passphrase: p });
			toasts.ok(t('Passphrase saved'));
			onsaved?.({ ...saved, passphrase_generated: null });
		} catch (e) {
			toasts.error(e);
		}
	}
	function closePass() {
		passOpen = false;
		passphrase = '';
	}
</script>

<div class="space-y-6 p-4">
	<section class="grid max-w-4xl gap-4 sm:grid-cols-2">
		<div class="sm:col-span-2">
			<Toggle bind:checked={f.enabled} disabled={session.readOnly} label={t('Scheduled full backup')} hint={t('Runs with low CPU and disk priority; one run at a time.')} />
		</div>
		<div>
			<label class="label" for="fb-cron">{t('Schedule (cron, {tz})', { tz: f.timezone || 'Asia/Jakarta' })}</label>
			<input id="fb-cron" class="input mono {cronOk ? '' : 'border-red-500'}" bind:value={f.schedule} disabled={session.readOnly} />
			<div class="mt-1 flex flex-wrap gap-1">
				{#each PRESETS as [l, v] (v)}<button type="button" class="btn btn-sm {f.schedule === v ? 'btn-primary' : ''}" disabled={session.readOnly} onclick={() => (f.schedule = v)}>{l}</button>{/each}
			</div>
			<p class="hint">
				{#if !cronOk}<span class="text-red-600 dark:text-red-400">{t('Invalid cron expression (5 fields: minute hour day month weekday).')}</span>
				{:else}{human ?? f.schedule}{#if runs.length} · {t('next:')} {runs.map((r) => date(r)).join(', ')}{/if}{/if}
			</p>
		</div>
		<div>
			<label class="label" for="fb-verify">{t('Verification schedule (cron)')}</label>
			<input id="fb-verify" class="input mono {verifyOk ? '' : 'border-red-500'}" bind:value={f.verify_schedule} disabled={session.readOnly} />
			<p class="hint">{describeCron(f.verify_schedule ?? '') ?? f.verify_schedule} · {t('checksums of local sets, remote listing; full download test of the newest set monthly')}</p>
		</div>
	</section>

	<section class="max-w-4xl">
		<h3 class="mb-2 text-[13px] font-semibold">{t('What is backed up')}</h3>
		<div class="grid gap-3 sm:grid-cols-2">
			{#each SCOPE as [k, l, d] (k)}
				<Toggle bind:checked={f.scope[k]} disabled={session.readOnly} label={l} hint={d} />
			{/each}
		</div>
	</section>

	<section class="max-w-4xl">
		<h3 class="mb-1 text-[13px] font-semibold">{t('Exclude')}</h3>
		<p class="mb-2 text-xs muted">{t('Click to exclude an item from the full backup (it can still be backed up on its own).')}</p>
		{#each [['sites', t('Websites')], ['stacks', t('Docker stacks')], ['volumes', t('Docker volumes')]] as [k, l] (k)}
			{@const kind = k as 'sites' | 'stacks' | 'volumes'}
			<div class="mb-2">
				<div class="mb-1 text-xs font-medium">{l} {#if f.exclude[kind].length}<span class="muted">· {t('{n} excluded', { n: f.exclude[kind].length })}</span>{/if}</div>
				<div class="flex flex-wrap gap-1">
					{#each Array.from(new Set([...lists[kind], ...f.exclude[kind]])) as name (name)}
						{@const off = f.exclude[kind].includes(name)}
						<button type="button" class="pill {off ? 'pill-red line-through' : 'pill-zinc'} cursor-pointer" disabled={session.readOnly} title={off ? t('Excluded: click to include') : t('Included: click to exclude')} onclick={() => toggleExclude(kind, name)}>
							{name}{#if off}<X size={10} />{/if}
						</button>
					{:else}
						<span class="text-xs muted">—</span>
					{/each}
				</div>
			</div>
		{/each}
	</section>

	<section class="grid max-w-4xl gap-4 sm:grid-cols-2">
		{#each [['local_retention', t('Keep on this server'), t('Local copies (same disk as the data).')], ['retention', t('Keep off-site'), t('Copies on every destination.')]] as [k, l, d] (k)}
			{@const r = f[k as 'retention' | 'local_retention']}
			<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<div class="text-[13px] font-medium">{l}</div>
				<p class="mb-2 text-xs muted">{d} {t('The newest set of each day, ISO week and month is kept.')}</p>
				<div class="grid grid-cols-3 gap-2">
					{#each RET as [rk, rl] (rk)}
						<div>
							<label class="label" for="{k}-{rk}">{rl}</label>
							<input id="{k}-{rk}" class="input" type="number" min="0" max="365" bind:value={r[rk]} disabled={session.readOnly} />
						</div>
					{/each}
				</div>
			</div>
		{/each}
	</section>

	<section class="max-w-4xl space-y-3">
		<Toggle bind:checked={f.encryption} disabled={session.readOnly} label={t('Encrypt off-site copies (age)')} hint={t('Uploads are encrypted with a passphrase; local copies stay readable by root only.')} />
		{#if f.encryption}
			<div class="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[13px] text-amber-800 dark:text-amber-300">
				<TriangleAlert size={15} class="shrink-0" />
				<span>{t('Without the passphrase off-site backups cannot be restored, also not by the disaster recovery script. Store it outside this server (password manager).')}</span>
				<span class="ml-auto flex flex-wrap gap-1">
					{#if config.passphrase_set !== false}<button class="btn btn-sm" disabled={session.readOnly} onclick={reveal}><KeyRound size={13} /> {t('Show passphrase')}</button>{/if}
					<button class="btn btn-sm" disabled={session.readOnly} onclick={regenerate}>{t('New passphrase')}</button>
					<button class="btn btn-sm" disabled={session.readOnly} onclick={ownPassphrase}>{t('Use my own')}</button>
				</span>
			</div>
		{/if}
		<Toggle bind:checked={f.notify.success} disabled={session.readOnly} label={t('Telegram message after every successful backup')} hint={t('Failures, missed backups, failed verification and low disk are always reported.')} />
	</section>

	<div class="flex gap-2">
		<button class="btn btn-primary" disabled={!dirty || busy || !cronOk || !verifyOk || session.readOnly} onclick={save}><Save size={14} /> {t('Save')}</button>
		<button class="btn" disabled={!dirty || busy} onclick={() => (f = fresh())}><Undo2 size={14} /> {t('Discard')}</button>
	</div>
</div>

<Modal open={passOpen} title={t('Encryption passphrase')} onclose={closePass}>
	<div class="space-y-3">
		<p class="text-[13px]">{t('Store this passphrase in a safe place outside this server. It is needed to restore off-site backups.')}</p>
		<div class="flex items-center gap-2 rounded-md bg-zinc-100 p-2 dark:bg-zinc-900">
			<code class="mono flex-1 break-all text-[13px]">{passphrase}</code>
			<CopyButton text={passphrase} />
		</div>
	</div>
	{#snippet footer()}
		<button class="btn btn-primary" onclick={closePass}>{t('I stored it')}</button>
	{/snippet}
</Modal>
