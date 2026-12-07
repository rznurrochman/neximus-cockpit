<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { FtpAccount } from '#lib/types.ts';
	import { day } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import { Plus, FolderUp, Pencil, Trash2, Power, PowerOff } from '@lucide/svelte';

	let list = $state<FtpAccount[] | null>(null);
	let info = $state<{ host: string; port: number; passive_ports: string } | null>(null);
	let open = $state(false);
	let editing = $state<FtpAccount | null>(null);
	let f = $state({ login: '', password: '', dir: '', enabled: true, note: '', owner_id: undefined as number | undefined });

	async function load() {
		try {
			list = await api.ftp.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		load();
		api.ftp.info().then((i) => (info = i)).catch(() => {});
	});

	function genPassword() {
		const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
		const a = crypto.getRandomValues(new Uint8Array(16));
		f.password = Array.from(a, (b) => set[b % set.length]).join('');
	}
	function start(a: FtpAccount | null) {
		editing = a;
		f = { login: a?.login ?? '', password: '', dir: a?.dir ?? '', enabled: a?.enabled ?? true, note: a?.note ?? '', owner_id: undefined };
		if (!a) genPassword();
		open = true;
	}
	async function save(e: SubmitEvent) {
		e.preventDefault();
		try {
			if (editing) await api.ftp.update(editing.id, { password: f.password || undefined, dir: f.dir, enabled: f.enabled, note: f.note });
			else await api.ftp.create({ login: f.login.trim(), password: f.password, dir: f.dir, owner_id: f.owner_id });
			open = false;
			toasts.ok(t('FTP account saved'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function remove(a: FtpAccount) {
		if (!(await dialogs.confirm({ title: t("Delete {login}?", { login: a.login }), body: t('Files stay; only the FTP login is removed.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.ftp.remove(a.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<FtpAccount>[] = [
		{ key: 'login', label: t('Login'), sort: (a) => a.login },
		{ key: 'dir', label: t('Folder'), sort: (a) => a.dir },
		{ key: 'enabled', label: t('Status'), sort: (a) => a.enabled },
		{ key: 'note', label: t('Note'), sort: (a) => a.note },
		{ key: 'owner', label: t('Owner'), sort: (a) => a.owner },
		{ key: 'created', label: t('Created'), sort: (a) => a.created_at },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<FtpAccount>[] = [
		{
			key: 'enabled',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Enabled'), test: (a) => a.enabled },
				{ value: 'off', label: t('Disabled'), test: (a) => !a.enabled }
			]
		}
	];
	const setEnabled = (on: boolean): BulkAction<FtpAccount> => ({
		label: on ? t('Enable') : t('Disable'),
		icon: on ? Power : PowerOff,
		danger: !on,
		run: async (rows) => {
			await runBulk(rows, { label: on ? t('Enable') : t('Disable'), name: (a) => a.login, confirm: !on, run: (a) => api.ftp.update(a.id, { enabled: on }) });
			load();
		}
	});
	const bulk: BulkAction<FtpAccount>[] = [
		setEnabled(true),
		setEnabled(false),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (a) => a.login, confirm: true, run: (a) => api.ftp.remove(a.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("FTP · Cockpit")}</title></svelte:head>

<PageHeader title={t("FTP accounts")} subtitle={t("Pure-FTPd logins locked to a folder of your home")}>
	{#snippet actions()}<button class="btn btn-primary" onclick={() => start(null)}><Plus size={15} /> {t("New account")}</button>{/snippet}
</PageHeader>

{#if info}
	<div class="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-[13px]">
		<span>{t("Host")} <span class="code">{info.host}</span></span>
		<span>{t("Port")} <span class="code">{info.port}</span></span>
		<span>{t("Passive ports")} <span class="code">{info.passive_ports}</span></span>
		<span class="muted">{t("Use explicit FTPS (TLS) when your client supports it.")}</span>
	</div>
{/if}

<div class="card">
	<DataTable
		key="ftp"
		rows={list}
		rowId={(a) => a.id}
		{columns}
		{filters}
		{bulk}
		search={(a) => [a.login, a.dir, a.note, a.owner]}
		placeholder={t("Search login, folder, note")}
	>
		{#snippet empty()}
			<Empty icon={FolderUp} title={t("No FTP accounts")}><button class="btn btn-primary" onclick={() => start(null)}><Plus size={15} /> {t("New account")}</button></Empty>
		{/snippet}
		{#snippet row(a)}
			<td data-label={t("Login")} class="mono font-medium">{a.login}</td>
			<td data-label={t("Folder")} class="mono text-[12px]">~/{a.dir}</td>
			<td data-label={t("Status")}><span class="pill pill-dot {a.enabled ? 'pill-green' : 'pill-zinc'}">{a.enabled ? t('Enabled') : t('Disabled')}</span></td>
			<td data-label={t("Note")} class="muted">{a.note ?? ''}</td>
			<td data-label={t("Owner")} class="muted">{a.owner}</td>
			<td data-label={t("Created")} class="muted">{day(a.created_at)}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => start(a)}><Pencil size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(a)}><Trash2 size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={editing ? t("Edit {login}", { login: editing.login }) : t('New FTP account')}>
	<form id="ff" class="space-y-4" onsubmit={save}>
		{#if !editing}
			<div><label class="label" for="fl">{t("Login")}</label><input id="fl" class="input mono" bind:value={f.login} pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{'{2,31}'}" required /></div>
		{/if}
		<div>
			<label class="label" for="fp">{editing ? t('New password (empty = keep)') : t('Password')}</label>
			<div class="flex gap-2">
				<input id="fp" class="input mono" bind:value={f.password} required={!editing} minlength="8" autocomplete="off" />
				<button type="button" class="btn" onclick={genPassword}>{t("Generate")}</button>
				{#if f.password}<CopyButton text={f.password} />{/if}
			</div>
		</div>
		<div>
			<label class="label" for="fd">{t("Folder")}</label>
			<div class="flex items-center gap-1"><span class="mono muted">~/</span><input id="fd" class="input mono" bind:value={f.dir} placeholder={t("sites/my-site")} /></div>
			<p class="hint">{t("Relative to your home. Empty = the whole home.")}</p>
		</div>
		{#if editing}
			<div><label class="label" for="fn">{t("Note")}</label><input id="fn" class="input" bind:value={f.note} /></div>
			<Toggle bind:checked={f.enabled} label={t("Enabled")} />
		{:else}
			<OwnerSelect bind:value={f.owner_id} />
		{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="ff">{t("Save")}</button>
	{/snippet}
</Modal>
