<script lang="ts">
	// FTP accounts limited to one website's folder, for a manager of a shared site (GET/POST /api/websites/{id}/ftp;
	// accounts belong to the site owner and count on the owner's quota; edit/delete through /api/ftp/{id}).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { FtpAccount } from '#lib/types.ts';
	import Modal from '../Modal.svelte';
	import Loading from '../Loading.svelte';
	import CopyButton from '../CopyButton.svelte';
	import { Plus, KeyRound, Trash2, Power, PowerOff, FolderUp } from '@lucide/svelte';

	let { siteId, siteName, owner }: { siteId: number; siteName: string; owner: string } = $props();
	let rows = $state<FtpAccount[] | null>(null);
	let info = $state<{ host: string; port: number; passive_ports: string } | null>(null);
	let open = $state(false);
	let busy = $state(false);
	let f = $state({ login: '', password: '', dir: '', note: '' });
	const base = $derived(`sites/${siteName}`);
	const rel = (d: string) => (d === base ? '/' : d.startsWith(base + '/') ? d.slice(base.length) : d);

	async function load() {
		try {
			rows = await api.websites.ftp(siteId);
		} catch (e) {
			rows = [];
			toasts.error(e);
		}
	}
	onMount(() => {
		load();
		api.ftp.info().then((i) => (info = i)).catch(() => {});
	});
	function gen() {
		const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
		return Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => set[x % set.length]).join('');
	}
	function start() {
		f = { login: `${siteName.replace(/[^a-z0-9]/g, '').slice(0, 20)}_ftp`, password: gen(), dir: '', note: '' };
		open = true;
	}
	async function create(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api.websites.createFtp(siteId, { login: f.login.trim(), password: f.password, dir: f.dir.replace(/^\/+/, '') || undefined, note: f.note || undefined });
			open = false;
			toasts.ok(t('FTP account created'));
			load();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function password(a: FtpAccount) {
		const p = await dialogs.prompt({ title: t('New password for {login}', { login: a.login }), label: t('Password (8+ characters)'), value: gen(), type: 'text', confirm: t('Set password') });
		if (!p) return;
		try {
			await api.ftp.update(a.id, { password: p });
			toasts.ok(t('Password changed'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function toggle(a: FtpAccount) {
		try {
			await api.ftp.update(a.id, { enabled: !a.enabled });
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(a: FtpAccount) {
		if (!(await dialogs.confirm({ title: t('Delete {login}?', { login: a.login }), body: t('The files stay; only the FTP login is removed.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.ftp.remove(a.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<div class="space-y-3">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<p class="max-w-2xl text-[13px] muted">{t('FTP accounts limited to this website’s folder. They belong to {owner} and count on the owner’s quota.', { owner })}{#if info} <span class="mono">{info.host}:{info.port}</span>{/if}</p>
		<button class="btn btn-primary" disabled={session.readOnly} onclick={start}><Plus size={15} /> {t('New FTP account')}</button>
	</div>
	{#if rows === null}
		<Loading />
	{:else if !rows.length}
		<p class="flex items-center gap-2 text-[13px] muted"><FolderUp size={15} /> {t('No FTP account for this site yet.')}</p>
	{:else}
		<table class="tbl">
			<thead><tr><th>{t('Login')}</th><th>{t('Folder')}</th><th>{t('Status')}</th><th></th></tr></thead>
			<tbody>
				{#each rows as a (a.id)}
					<tr>
						<td data-label={t('Login')} class="mono font-medium">{a.login} <CopyButton text={a.login} /></td>
						<td data-label={t('Folder')} class="mono text-[12px]">{rel(a.dir)}</td>
						<td data-label={t('Status')}><span class="pill pill-dot {a.enabled ? 'pill-green' : 'pill-zinc'}">{a.enabled ? t('Active') : t('Disabled')}</span></td>
						<td class="cell-actions text-right whitespace-nowrap">
							{#if !session.readOnly}
								<button class="btn btn-ghost btn-icon btn-sm" title={t('Reset password')} onclick={() => password(a)}><KeyRound size={14} /></button>
								<button class="btn btn-ghost btn-icon btn-sm" title={a.enabled ? t('Disable') : t('Enable')} onclick={() => toggle(a)}>{#if a.enabled}<PowerOff size={14} />{:else}<Power size={14} />{/if}</button>
								<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} onclick={() => remove(a)}><Trash2 size={14} /></button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	{/if}
</div>

<Modal bind:open title={t('New FTP account for {name}', { name: siteName })}>
	<form id="site-ftp" class="space-y-4" onsubmit={create}>
		<div><label class="label" for="sf-l">{t('Login')}</label><input id="sf-l" class="input mono" bind:value={f.login} required pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]{'{2,31}'}" autocomplete="off" /></div>
		<div>
			<label class="label" for="sf-p">{t('Password')}</label>
			<div class="flex gap-2"><input id="sf-p" class="input mono" bind:value={f.password} minlength="8" required autocomplete="off" /><button type="button" class="btn" onclick={() => (f.password = gen())}>{t('Generate')}</button><CopyButton text={f.password} /></div>
		</div>
		<div><label class="label" for="sf-d">{t('Folder inside the site (empty = whole site)')}</label><div class="flex items-center gap-1"><span class="mono text-xs muted">{base}/</span><input id="sf-d" class="input mono" bind:value={f.dir} placeholder="public_html" /></div></div>
		<div><label class="label" for="sf-n">{t('Note')}</label><input id="sf-n" class="input" bind:value={f.note} /></div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="site-ftp" disabled={busy}>{t('Create')}</button>
	{/snippet}
</Modal>
