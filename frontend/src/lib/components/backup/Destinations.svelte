<script lang="ts">
	// Off-site destinations of the full backup: S3-compatible storage (R2, B2, Wasabi, AWS, MinIO) and SFTP.
	// Secrets are write-only: the server keeps them encrypted and only shows a hint. SFTP uses a key pair the
	// server generates; its public key is shown here for the remote authorized_keys.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { FullBackupConfig, BackupDestination } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import Modal from '../Modal.svelte';
	import Toggle from '../Toggle.svelte';
	import CopyButton from '../CopyButton.svelte';
	import Empty from '../Empty.svelte';
	import { Plus, Pencil, Trash2, PlugZap, CloudUpload, Server, CircleCheck, CircleX } from '@lucide/svelte';

	let { config, onsaved }: { config: FullBackupConfig; onsaved?: (c: FullBackupConfig) => void } = $props();

	const dests = $derived(config.destinations ?? []);
	// one key pair for all SFTP destinations, kept on the config
	const sshKey = $derived(config.ssh_public_key || '');
	const keyOf = (d: BackupDestination) => d.sftp?.public_key || sshKey;
	let open = $state(false);
	let busy = $state(false);
	let testing = $state<string | null>(null);
	let tests = $state<Record<string, { ok: boolean; error: string | null; latency_ms: number | null }>>({});

	type Form = {
		id: number | string | null;
		kind: 's3' | 'sftp';
		label: string;
		enabled: boolean;
		s3: { endpoint: string; region: string; bucket: string; prefix: string; access_key: string; secret: string; secret_hint: string; path_style: boolean };
		sftp: { host: string; port: number; user: string; path: string };
	};
	const blank = (): Form => ({
		id: null,
		kind: 's3',
		label: '',
		enabled: true,
		s3: { endpoint: '', region: 'auto', bucket: '', prefix: 'cockpit', access_key: '', secret: '', secret_hint: '', path_style: false },
		sftp: { host: '', port: 22, user: '', path: 'backups/cockpit' }
	});
	let f = $state<Form>(blank());

	const PRESETS: { id: string; label: string; endpoint: string; region: string; hint: string }[] = [
		{ id: 'r2', label: 'Cloudflare R2', endpoint: 'https://<account-id>.r2.cloudflarestorage.com', region: 'auto', hint: t('Replace <account-id> with your Cloudflare account ID; create an R2 API token with Object Read & Write.') },
		{ id: 'b2', label: 'Backblaze B2', endpoint: 'https://s3.<region>.backblazeb2.com', region: 'us-west-004', hint: t('Use the S3 endpoint of the bucket (Bucket details) and an application key.') },
		{ id: 'wasabi', label: 'Wasabi', endpoint: 'https://s3.<region>.wasabisys.com', region: 'ap-southeast-1', hint: t('Endpoint of the bucket region, e.g. s3.ap-southeast-1.wasabisys.com.') },
		{ id: 'aws', label: 'AWS S3', endpoint: 'https://s3.<region>.amazonaws.com', region: 'ap-southeast-3', hint: t('Jakarta is ap-southeast-3.') },
		{ id: 'custom', label: t('MinIO / custom'), endpoint: 'https://', region: 'us-east-1', hint: t('Any S3-compatible endpoint; MinIO usually needs path-style addressing.') }
	];
	let preset = $state('r2');
	const presetHint = $derived(PRESETS.find((p) => p.id === preset)?.hint ?? '');
	function applyPreset(id: string) {
		preset = id;
		const p = PRESETS.find((x) => x.id === id);
		if (!p) return;
		f.s3.endpoint = p.endpoint;
		f.s3.region = p.region;
		f.s3.path_style = id === 'custom';
		if (!f.label) f.label = p.label;
	}

	function add() {
		f = blank();
		applyPreset('r2');
		open = true;
	}
	function edit(d: BackupDestination) {
		f = {
			id: d.id,
			kind: d.kind,
			label: d.label,
			enabled: d.enabled,
			s3: { ...blank().s3, ...(d.s3 ?? {}), secret: '', secret_hint: d.s3?.secret_hint ?? '', path_style: !!d.s3?.path_style },
			sftp: { ...blank().sftp, ...(d.sftp ?? {}) }
		};
		preset = 'custom';
		open = true;
	}

	/** destination as sent to the server: secrets only when typed */
	function wire(x: Form) {
		const base: Record<string, unknown> = { kind: x.kind, label: x.label.trim() || (x.kind === 's3' ? x.s3.bucket : x.sftp.host), enabled: x.enabled };
		if (x.id !== null) base.id = x.id;
		if (x.kind === 's3') {
			const { secret, secret_hint: _h, ...s3 } = x.s3;
			// write-only: the server keeps the stored secret when secret_key is absent
			base.s3 = { ...s3, ...(secret ? { secret_key: secret } : {}) };
		} else base.sftp = { ...x.sftp, port: Number(x.sftp.port) || 22 };
		return base;
	}
	const existing = (d: BackupDestination) => {
		const { last_ok_at: _a, last_error: _b, ...rest } = $state.snapshot(d) as BackupDestination;
		if (rest.s3) {
			const { secret_hint: _c, ...s3 } = rest.s3;
			return { ...rest, s3 };
		}
		if (rest.sftp) {
			const { public_key: _p, host_key_fp: _f, ...sftp } = rest.sftp;
			return { ...rest, sftp };
		}
		return rest;
	};

	async function store(list: unknown[]) {
		const body = $state.snapshot(config) as Record<string, unknown>;
		for (const k of ['estimate', 'next_runs', 'next_verify', 'running', 'job_id', 'last_success_at', 'ssh_public_key', 'passphrase_set', 'passphrase_generated', 'timezone']) delete body[k];
		body.destinations = list;
		const saved = await api.backupFull.saveConfig(body);
		onsaved?.(saved);
		return saved;
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (f.kind === 's3' && f.id === null && !f.s3.secret) return toasts.error(t('Enter the secret key.'));
		busy = true;
		try {
			const mine = wire($state.snapshot(f) as Form);
			const list = f.id === null ? [...dests.map(existing), mine] : dests.map((d) => (d.id === f.id ? mine : existing(d)));
			const saved = await store(list);
			open = false;
			toasts.ok(t('Destination saved'));
			// a new SFTP destination: its public key is known now
			const added = f.id === null ? saved.destinations[saved.destinations.length - 1] : null;
			if (added?.kind === 'sftp') toasts.push('info', t('Add the public key shown on the card to ~/.ssh/authorized_keys of {user}@{host}, then press Test.', { user: added.sftp?.user ?? '', host: added.sftp?.host ?? '' }));
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function remove(d: BackupDestination) {
		if (!(await dialogs.confirm({ title: t('Remove destination {name}?', { name: d.label }), body: t('Backups already uploaded there are not deleted.'), confirm: t('Remove'), danger: true }))) return;
		try {
			await store(dests.filter((x) => x.id !== d.id).map(existing));
			toasts.ok(t('Destination removed'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function setEnabled(d: BackupDestination, enabled: boolean) {
		try {
			await store(dests.map((x) => (x.id === d.id ? { ...existing(x), enabled } : existing(x))));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function test(d: BackupDestination) {
		const k = String(d.id);
		testing = k;
		try {
			const r = await api.backupFull.testDestination(d.id);
			tests[k] = { ok: r.ok, error: r.error, latency_ms: r.latency_ms };
			if (r.ok) toasts.ok(t('{name}: connection OK ({ms} ms)', { name: d.label, ms: r.latency_ms ?? '?' }));
			else toasts.push('error', t('{name}: {error}', { name: d.label, error: r.error ?? t('failed') }));
			// the SFTP host key is pinned on the first test: reload to show its fingerprint
			const c = await api.backupFull.config().catch(() => null);
			if (c) onsaved?.(c);
		} catch (e) {
			toasts.error(e);
		} finally {
			testing = null;
		}
	}
</script>

<div class="space-y-3 p-4">
	<div class="flex flex-wrap items-center gap-2">
		<p class="text-[13px] muted">{t('Each backup set is uploaded to every enabled destination after it is written locally.')}</p>
		<button class="btn btn-primary ml-auto" disabled={session.readOnly} onclick={add}><Plus size={15} /> {t('Add destination')}</button>
	</div>
	{#if !dests.length}
		<Empty icon={CloudUpload} title={t('No off-site destination')} text={t('Backups stay on this server only. Add S3-compatible storage (Cloudflare R2, Backblaze B2, Wasabi, AWS) or an SFTP server so a broken disk or VPS does not take the backups with it.')} />
	{:else}
		<div class="grid gap-3 lg:grid-cols-2">
			{#each dests as d (d.id)}
				{@const tr = tests[String(d.id)]}
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="flex items-center gap-2">
						{#if d.kind === 's3'}<CloudUpload size={16} class="text-zinc-400" />{:else}<Server size={16} class="text-zinc-400" />{/if}
						<span class="font-medium">{d.label}</span>
						<span class="pill pill-zinc">{d.kind === 's3' ? 'S3' : 'SFTP'}</span>
						<div class="ml-auto"><Toggle checked={d.enabled} disabled={session.readOnly} onchange={(v: boolean) => setEnabled(d, v)} /></div>
					</div>
					<dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[12px]">
						{#if d.kind === 's3' && d.s3}
							<dt class="muted">{t('Endpoint')}</dt><dd class="mono truncate" title={d.s3.endpoint}>{d.s3.endpoint}</dd>
							<dt class="muted">{t('Bucket')}</dt><dd class="mono">{d.s3.bucket}{d.s3.prefix ? `/${d.s3.prefix}` : ''}</dd>
							<dt class="muted">{t('Access key')}</dt><dd class="mono">{d.s3.access_key} · {t('secret')} {d.s3.secret_hint ?? '••••'}</dd>
						{:else if d.sftp}
							<dt class="muted">{t('Server')}</dt><dd class="mono">{d.sftp.user}@{d.sftp.host}:{d.sftp.port}</dd>
							<dt class="muted">{t('Path')}</dt><dd class="mono">{d.sftp.path}</dd>
							<dt class="muted">{t('Host key')}</dt><dd class="mono truncate">{d.sftp.host_key_fp ?? t('pinned on the first test')}</dd>
						{/if}
						<dt class="muted">{t('Last upload')}</dt>
						<dd>{#if d.last_error}<span class="text-red-600 dark:text-red-400">{d.last_error}</span>{:else if d.last_ok_at}{ago(d.last_ok_at)}{:else}—{/if}</dd>
					</dl>
					{#if d.kind === 'sftp' && d.sftp && keyOf(d)}
						<div class="mt-2">
							<div class="mb-1 text-xs muted">{t('Add this public key to ~/.ssh/authorized_keys of {user} on {host}:', { user: d.sftp.user, host: d.sftp.host })}</div>
							<div class="flex items-start gap-1 rounded-md bg-zinc-100 p-2 dark:bg-zinc-900">
								<code class="mono flex-1 text-[11px] break-all">{keyOf(d)}</code>
								<CopyButton text={keyOf(d)} />
							</div>
						</div>
					{/if}
					{#if tr}
						<div class="mt-2 flex items-center gap-1 text-[12px] {tr.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}">
							{#if tr.ok}<CircleCheck size={13} /> {t('OK · {ms} ms', { ms: tr.latency_ms ?? '?' })}{:else}<CircleX size={13} /> {tr.error}{/if}
						</div>
					{/if}
					<div class="mt-2 flex gap-1">
						<button class="btn btn-sm" disabled={testing === String(d.id) || session.readOnly} onclick={() => test(d)}><PlugZap size={13} /> {testing === String(d.id) ? t('Testing…') : t('Test')}</button>
						<button class="btn btn-sm btn-ghost" disabled={session.readOnly} onclick={() => edit(d)}><Pencil size={13} /> {t('Edit')}</button>
						<button class="btn btn-sm btn-ghost text-red-600 dark:text-red-400" disabled={session.readOnly} onclick={() => remove(d)}><Trash2 size={13} /> {t('Remove')}</button>
					</div>
				</div>
			{/each}
		</div>
	{/if}
</div>

<Modal bind:open title={f.id === null ? t('Add destination') : t('Edit destination')} size="lg">
	<form id="dest-form" class="space-y-4" onsubmit={submit}>
		{#if f.id === null}
			<div class="mtabs w-fit">
				<button type="button" class="mtab {f.kind === 's3' ? 'mtab-active' : ''}" onclick={() => (f.kind = 's3')}>{t('S3-compatible')}</button>
				<button type="button" class="mtab {f.kind === 'sftp' ? 'mtab-active' : ''}" onclick={() => (f.kind = 'sftp')}>SFTP</button>
			</div>
		{/if}
		<div>
			<label class="label" for="d-label">{t('Name')}</label>
			<input id="d-label" class="input" bind:value={f.label} placeholder={f.kind === 's3' ? 'Cloudflare R2' : t('Backup server')} />
		</div>
		{#if f.kind === 's3'}
			<div class="flex flex-wrap gap-1">
				{#each PRESETS as p (p.id)}<button type="button" class="btn btn-sm {preset === p.id ? 'btn-primary' : ''}" onclick={() => applyPreset(p.id)}>{p.label}</button>{/each}
			</div>
			{#if presetHint}<p class="hint -mt-2">{presetHint}</p>{/if}
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="sm:col-span-2"><label class="label" for="d-ep">{t('Endpoint')}</label><input id="d-ep" class="input mono" bind:value={f.s3.endpoint} required /></div>
				<div><label class="label" for="d-rg">{t('Region')}</label><input id="d-rg" class="input mono" bind:value={f.s3.region} /></div>
				<div><label class="label" for="d-bk">{t('Bucket')}</label><input id="d-bk" class="input mono" bind:value={f.s3.bucket} required /></div>
				<div class="sm:col-span-2"><label class="label" for="d-px">{t('Prefix (folder)')}</label><input id="d-px" class="input mono" bind:value={f.s3.prefix} placeholder="cockpit" /><p class="hint">{t('Sets are stored at <prefix>/<hostname>/<set>/.')}</p></div>
				<div><label class="label" for="d-ak">{t('Access key ID')}</label><input id="d-ak" class="input mono" bind:value={f.s3.access_key} required autocomplete="off" /></div>
				<div>
					<label class="label" for="d-sk">{t('Secret access key')}</label>
					<input id="d-sk" class="input mono" type="password" bind:value={f.s3.secret} autocomplete="new-password" placeholder={f.id !== null ? t('unchanged ({hint})', { hint: f.s3.secret_hint || '••••' }) : ''} required={f.id === null} />
				</div>
				<div class="sm:col-span-2"><Toggle bind:checked={f.s3.path_style} label={t('Path-style addressing')} hint={t('endpoint/bucket/key instead of bucket.endpoint/key (MinIO)')} /></div>
			</div>
		{:else}
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="sm:col-span-2"><label class="label" for="d-h">{t('Host')}</label><input id="d-h" class="input mono" bind:value={f.sftp.host} required /></div>
				<div><label class="label" for="d-p">{t('Port')}</label><input id="d-p" class="input" type="number" min="1" max="65535" bind:value={f.sftp.port} /></div>
				<div><label class="label" for="d-u">{t('User')}</label><input id="d-u" class="input mono" bind:value={f.sftp.user} required /></div>
				<div class="sm:col-span-2"><label class="label" for="d-pa">{t('Path')}</label><input id="d-pa" class="input mono" bind:value={f.sftp.path} required /></div>
			</div>
			<p class="hint">{t('No password: the server creates an ed25519 key pair. After saving, copy its public key to the remote ~/.ssh/authorized_keys and press Test (the host key is pinned then).')}</p>
			{#if sshKey}
				<div class="flex items-start gap-1 rounded-md bg-zinc-100 p-2 dark:bg-zinc-900">
					<code class="mono flex-1 text-[11px] break-all">{sshKey}</code>
					<CopyButton text={sshKey} />
				</div>
			{/if}
		{/if}
		<Toggle bind:checked={f.enabled} label={t('Enabled')} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="dest-form" disabled={busy}>{t('Save')}</button>
	{/snippet}
</Modal>
