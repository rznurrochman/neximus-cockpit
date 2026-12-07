<script lang="ts">
	// Website detail → WordPress tab (phase 12 F10). Viewer: info; Manager: updates, maintenance, login, settings, tools;
	// Owner/Admin: admin password reset. Every update makes a backup first and rolls back when the site answers worse.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob, jobs, errorText } from '#lib/ui.svelte.ts';
	import { bytes } from '#lib/format.ts';
	import type { WpInfo, WpItem, WpUpdateResult, Website } from '#lib/types.ts';
	import { deniedHint } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import DataTable, { type Col, type BulkAction } from '#lib/components/DataTable.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import HardeningCard from './HardeningCard.svelte';
	import ProbeTable from './ProbeTable.svelte';
	import { LogIn, RefreshCw, Download, Wrench, KeyRound, Replace, Construction, ArrowUpCircle, TriangleAlert, ShieldCheck } from '@lucide/svelte';

	let { site, canManage = false, canOwn = false, onchanged }: { site: Website; canManage?: boolean; canOwn?: boolean; onchanged?: () => void } = $props();

	let info = $state<WpInfo | null>(null);
	let loadError = $state('');
	let busy = $state(false);

	async function load(check = true) {
		try {
			info = await api.wordpress.info(site.id, check);
			loadError = '';
		} catch (e) {
			loadError = errorText(e);
		}
	}
	onMount(() => load());

	// ---- update dialog
	let upOpen = $state(false);
	let upCore = $state<'none' | 'minor' | 'latest'>('none');
	let upPlugins = $state<string[]>([]);
	let upThemes = $state<string[]>([]);
	let upResult = $state<(Omit<WpUpdateResult, 'error'> & { ok: boolean; error: string | null }) | null>(null);
	const coreUpdate = $derived(info?.core_updates?.[0] ?? null);
	const pluginUpdates = $derived((info?.plugins ?? []).filter((p) => p.update === 'available'));
	const themeUpdates = $derived((info?.themes ?? []).filter((p) => p.update === 'available'));

	function openUpdate(core: 'none' | 'minor' | 'latest', plugins: string[], themes: string[]) {
		upCore = core;
		upPlugins = plugins;
		upThemes = themes;
		upOpen = true;
	}
	async function runUpdate() {
		upOpen = false;
		busy = true;
		const body = { core: upCore, plugins: $state.snapshot(upPlugins), themes: $state.snapshot(upThemes) };
		const j = await runJob(() => api.wordpress.update(site.id, body), t('WordPress update of {name}', { name: site.name }));
		busy = false;
		if (j) {
			jobs.close();
			const r = (j.result ?? {}) as WpUpdateResult;
			upResult = { ...r, ok: j.status === 'done' && !r.rolled_back, error: j.error };
		}
		load();
	}

	// ---- one-click login
	let loginUser = $state<number | undefined>(undefined);
	async function login() {
		// open the tab first (popup blockers allow it only inside the click), then point it at the link
		const win = window.open('about:blank', '_blank');
		try {
			const r = await api.wordpress.login(site.id, loginUser);
			if (win) {
				win.opener = null;
				win.location.href = r.url;
			} else window.open(r.url, '_blank', 'noopener');
			toasts.ok(t('Login link opened (valid 60 seconds, once).'));
		} catch (e) {
			win?.close();
			toasts.error(e);
		}
	}

	// ---- maintenance
	async function setMaintenance(on: boolean) {
		busy = true;
		try {
			await api.wordpress.maintenance(site.id, on);
			if (info) info.maintenance = on;
			toasts.ok(on ? t('Maintenance mode on: visitors see a 503 page') : t('Maintenance mode off'));
		} catch (e) {
			toasts.error(e);
			load(false);
		} finally {
			busy = false;
		}
	}

	// ---- settings
	async function saveSetting(b: { auto_update?: 'minor' | 'none'; disallow_file_edit?: boolean }) {
		busy = true;
		try {
			info = { ...(info as WpInfo), ...(await api.wordpress.settings(site.id, b)) };
			toasts.ok(t('Saved'));
		} catch (e) {
			toasts.error(e);
			load(false);
		} finally {
			busy = false;
		}
	}

	// ---- admin password
	let pwUser = $state<number | undefined>(undefined);
	let pwResult = $state<{ login: string; password: string } | null>(null);
	async function resetPassword() {
		const a = info?.admins?.find((x) => x.id === pwUser);
		if (!a) return;
		if (!(await dialogs.confirm({ title: t('New password for {login}?', { login: a.login }), body: t('The current password stops working. The new one is shown once.'), confirm: t('Reset password'), danger: true }))) return;
		busy = true;
		try {
			const r = await api.wordpress.password(site.id, a.id);
			pwResult = { login: r.login, password: r.password };
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	// ---- search-replace (dry run first)
	let srFrom = $state('');
	let srTo = $state('');
	let srChecked = $state<{ from: string; to: string; replacements: number | null } | null>(null);
	async function searchReplace(dry: boolean) {
		if (!srFrom.trim() || !srTo.trim()) return;
		if (!dry && !(await dialogs.confirm({ title: t('Replace in the database?'), body: t('"{from}" → "{to}" in every table of this WordPress (guid columns are skipped). A backup is not made automatically: make one first if unsure.', { from: srFrom, to: srTo }), confirm: t('Replace'), danger: true }))) return;
		busy = true;
		const j = await runJob(() => api.wordpress.searchReplace(site.id, { from: srFrom.trim(), to: srTo.trim(), dry_run: dry }), dry ? t('Dry run: search-replace') : t('Search-replace'));
		busy = false;
		if (j?.status === 'done') {
			const n = (j.result as { replacements?: number } | null)?.replacements ?? null;
			if (dry) srChecked = { from: srFrom.trim(), to: srTo.trim(), replacements: n };
			else {
				srChecked = null;
				toasts.ok(t('{n} replacements made', { n: n ?? 0 }));
			}
		}
	}
	const srReady = $derived(!!srChecked && srChecked.from === srFrom.trim() && srChecked.to === srTo.trim());

	async function fixPermissions() {
		if (!(await dialogs.confirm({ title: t('Fix file permissions?'), body: t('Folders 2750, files 0640 (0750 when executable) for everything the site owner owns. Symlinks and files of others are skipped.'), confirm: t('Fix permissions') }))) return;
		busy = true;
		const j = await runJob(() => api.wordpress.fixPermissions(site.id), t('Fix permissions of {name}', { name: site.name }));
		busy = false;
		if (j?.status === 'done') {
			const r = (j.result ?? {}) as { dirs?: number; files?: number; skipped?: number };
			toasts.ok(t('{d} folders, {f} files fixed, {s} skipped', { d: r.dirs ?? 0, f: r.files ?? 0, s: r.skipped ?? 0 }));
		}
	}

	async function installCli() {
		busy = true;
		await runJob(() => api.wordpress.installCli(), t('Install WP-CLI'));
		busy = false;
		load();
	}

	// ---- plugin / theme tables
	const itemCols: Col<WpItem>[] = [
		{ key: 'name', label: t('Name'), sort: (p) => p.title || p.name },
		{ key: 'status', label: t('Status'), sort: (p) => p.status },
		{ key: 'version', label: t('Version'), sort: (p) => p.version },
		{ key: 'update', label: t('Update'), sort: (p) => p.update === 'available' }
	];
	const itemBulk = (kind: 'plugins' | 'themes'): BulkAction<WpItem>[] =>
		canManage
			? [
					{
						label: t('Update selected'),
						icon: ArrowUpCircle,
						mutating: true,
						run: (rows: WpItem[]) => {
							const names = rows.filter((r) => r.update === 'available').map((r) => r.name);
							if (!names.length) return toasts.push('info', t('None of the selected items has an update.'));
							openUpdate('none', kind === 'plugins' ? names : [], kind === 'themes' ? names : []);
						}
					}
				]
			: [];
	const pluginBulk = $derived(itemBulk('plugins'));
	const themeBulk = $derived(itemBulk('themes'));
</script>

{#if !info && !loadError}
	<Loading />
{:else if !info}
	<div class="rounded-md border border-red-500/40 bg-red-500/10 p-3 text-[13px] text-red-700 dark:text-red-300">{loadError}</div>
	<button class="btn mt-2" onclick={() => load()}><RefreshCw size={14} /> {t('Retry')}</button>
{:else if !info.detected}
	<p class="text-[13px] muted">{t('No WordPress found in the web root of this site (wp-includes/version.php and wp-config.php).')}</p>
{:else}
	<div class="space-y-4">
		<div class="flex flex-wrap items-center gap-2 text-[13px]">
			<span class="pill pill-blue">WordPress {info.version}</span>
			{#if coreUpdate}<span class="pill pill-amber">{t('{v} available', { v: coreUpdate.version })}</span>{:else if info.wp_cli}<span class="pill pill-green">{t('up to date')}</span>{/if}
			{#if info.maintenance}<span class="pill pill-amber"><Construction size={12} /> {t('maintenance')}</span>{/if}
			{#if info.debug}<span class="pill pill-red">WP_DEBUG</span>{/if}
			{#if info.db_size_bytes != null}<span class="muted">{t('Database')}: {bytes(info.db_size_bytes)}</span>{/if}
			{#if info.home}<a class="link mono" href={info.home} target="_blank" rel="noreferrer">{info.home}</a>{/if}
			<span class="flex-1"></span>
			<button class="btn btn-ghost btn-icon btn-sm" title={t('Check again (asks wordpress.org for updates)')} disabled={busy} onclick={() => load()}><RefreshCw size={14} /></button>
		</div>

		{#if info.wp_cli === false}
			<div class="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-[13px] text-amber-800 dark:text-amber-200">
				{t('WP-CLI is not installed on the server: plugin lists, updates, login links and tools need it.')}
				{#if session.isAdmin && !session.readOnly}
					<div class="mt-2"><button class="btn btn-sm btn-primary" disabled={busy} onclick={installCli}><Download size={14} /> {t('Install WP-CLI')}</button></div>
				{:else}
					{t('Ask an administrator to install it.')}
				{/if}
			</div>
			<HardeningCard id={site.id} value={info.hardening ?? site.hardening} canEdit={canManage} wordpress onsaved={() => onchanged?.()} />
		{:else}
			<!-- quick actions -->
			<div class="flex flex-wrap items-end gap-2">
				{#if (info.admins?.length ?? 0) > 1}
					<div>
						<label class="label" for="wp-lu">{t('Log in as')}</label>
						<select id="wp-lu" class="select w-48" bind:value={loginUser}>
							<option value={undefined}>{info.admins?.[0]?.login}</option>
							{#each (info.admins ?? []).slice(1) as a (a.id)}<option value={a.id}>{a.login}</option>{/each}
						</select>
					</div>
				{/if}
				<button class="btn btn-primary" disabled={busy || !canManage || !info.admins?.length} title={deniedHint(site, 'manager') || t('A single-use link valid for 60 seconds; no password needed.')} onclick={login}><LogIn size={14} /> {t('Log in to wp-admin')}</button>
				{#if coreUpdate || pluginUpdates.length || themeUpdates.length}
					<button class="btn" disabled={busy || !canManage} title={deniedHint(site, 'manager')} onclick={() => openUpdate(coreUpdate ? (coreUpdate.update_type === 'minor' ? 'minor' : 'latest') : 'none', pluginUpdates.map((p) => p.name), themeUpdates.map((p) => p.name))}><ArrowUpCircle size={14} /> {t('Update everything')}</button>
				{/if}
				<div class="ml-auto">
					<Toggle checked={!!info.maintenance} disabled={busy || !canManage} label={t('Maintenance mode')} hint={t('Visitors get a 503 page; logged-in admins too.')} onchange={(v: boolean) => setMaintenance(v)} />
				</div>
			</div>

			{#if coreUpdate}
				<div class="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-[13px]">
					<ArrowUpCircle size={15} class="text-amber-600" />
					<span>{t('WordPress {v} is available ({type}).', { v: coreUpdate.version, type: coreUpdate.update_type })}</span>
					{#if canManage}<button class="btn btn-sm ml-auto" disabled={busy} onclick={() => openUpdate(coreUpdate.update_type === 'minor' ? 'minor' : 'latest', [], [])}>{t('Update core')}</button>{/if}
				</div>
			{/if}

			<div>
				<div class="mb-1 text-[13px] font-medium">{t('Plugins')} <span class="muted">({info.plugins?.length ?? 0}{pluginUpdates.length ? ` · ${t('{n} updates', { n: pluginUpdates.length })}` : ''})</span></div>
				<DataTable key="wp-plugins" rows={info.plugins ?? []} rowId={(p) => p.name} columns={itemCols} bulk={pluginBulk} search={(p) => [p.name, p.title]} placeholder={t('Search plugins')} defaultSort={{ key: 'update', dir: 'desc' }}>
					{#snippet row(p)}
						<td data-label={t('Name')}><div class="font-medium">{p.title || p.name}</div><div class="mono text-xs muted">{p.name}</div></td>
						<td data-label={t('Status')}><span class="pill {p.status === 'active' || p.status === 'must-use' ? 'pill-green' : 'pill-zinc'}">{p.status}</span></td>
						<td data-label={t('Version')} class="mono">{p.version}</td>
						<td data-label={t('Update')}>
							{#if p.update === 'available'}
								<button class="pill pill-amber" disabled={!canManage || busy} onclick={() => openUpdate('none', [p.name], [])} title={t('Update this plugin')}>→ {p.update_version}</button>
							{:else}<span class="muted text-xs">—</span>{/if}
						</td>
					{/snippet}
				</DataTable>
			</div>

			<div>
				<div class="mb-1 text-[13px] font-medium">{t('Themes')} <span class="muted">({info.themes?.length ?? 0}{themeUpdates.length ? ` · ${t('{n} updates', { n: themeUpdates.length })}` : ''})</span></div>
				<DataTable key="wp-themes" rows={info.themes ?? []} rowId={(p) => p.name} columns={itemCols} bulk={themeBulk} search={(p) => [p.name, p.title]} placeholder={t('Search themes')}>
					{#snippet row(p)}
						<td data-label={t('Name')}><div class="font-medium">{p.title || p.name}</div><div class="mono text-xs muted">{p.name}</div></td>
						<td data-label={t('Status')}><span class="pill {p.status === 'active' ? 'pill-green' : p.status === 'parent' ? 'pill-blue' : 'pill-zinc'}">{p.status}</span></td>
						<td data-label={t('Version')} class="mono">{p.version}</td>
						<td data-label={t('Update')}>
							{#if p.update === 'available'}
								<button class="pill pill-amber" disabled={!canManage || busy} onclick={() => openUpdate('none', [], [p.name])} title={t('Update this theme')}>→ {p.update_version}</button>
							{:else}<span class="muted text-xs">—</span>{/if}
						</td>
					{/snippet}
				</DataTable>
			</div>

			<div class="grid gap-4 lg:grid-cols-2">
				<!-- settings -->
				<div class="space-y-4">
					<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
						<div class="mb-3 flex items-center gap-2 text-[13px] font-medium"><ShieldCheck size={15} /> {t('Updates & editing')}</div>
						<label class="label" for="wp-au">{t('Automatic core updates')}</label>
						<select id="wp-au" class="select" value={info.auto_update === 'none' ? 'none' : 'minor'} disabled={busy || !canManage} onchange={(e) => saveSetting({ auto_update: e.currentTarget.value as 'minor' | 'none' })}>
							<option value="minor">{t('Minor and security releases (recommended)')}</option>
							<option value="none">{t('Off')}</option>
						</select>
						{#if info.auto_update === 'all'}<p class="hint text-amber-600 dark:text-amber-400">{t('wp-config.php currently allows major updates too; choosing an option here replaces that.')}</p>{/if}
						<p class="hint">{t('Plugins, themes and major versions are updated from here, with a backup first.')}</p>
						<div class="mt-3">
							<Toggle checked={!!info.disallow_file_edit} disabled={busy || !canManage} label={t('Disable the file editor in wp-admin')} hint={t('DISALLOW_FILE_EDIT: a stolen admin login cannot edit PHP files.')} onchange={(v: boolean) => saveSetting({ disallow_file_edit: v })} />
						</div>
					</div>
					<HardeningCard id={site.id} value={info.hardening ?? site.hardening} canEdit={canManage} wordpress onsaved={() => onchanged?.()} />
				</div>

				<!-- tools -->
				<div class="space-y-4">
					<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
						<div class="mb-2 flex items-center gap-2 text-[13px] font-medium"><Replace size={15} /> {t('Search & replace in the database')}</div>
						<div class="grid gap-2 sm:grid-cols-2">
							<input id="wp-sr-from" class="input mono" bind:value={srFrom} placeholder="http://old.example.com" aria-label={t('Search for')} disabled={!canManage} />
							<input id="wp-sr-to" class="input mono" bind:value={srTo} placeholder="https://new.example.com" aria-label={t('Replace with')} disabled={!canManage} />
						</div>
						{#if srChecked && srReady}<p class="hint">{t('Dry run: {n} replacements would be made.', { n: srChecked.replacements ?? 0 })}</p>{/if}
						<div class="mt-2 flex flex-wrap gap-2">
							<button class="btn btn-sm" disabled={busy || !canManage || !srFrom.trim() || !srTo.trim()} onclick={() => searchReplace(true)}>{t('Dry run')}</button>
							<button class="btn btn-sm btn-primary" disabled={busy || !canManage || !srReady} title={srReady ? '' : t('Run a dry run first')} onclick={() => searchReplace(false)}>{t('Replace')}</button>
						</div>
					</div>
					<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
						<div class="mb-2 flex items-center gap-2 text-[13px] font-medium"><Wrench size={15} /> {t('File permissions')}</div>
						<p class="mb-2 text-xs muted">{t('Resets folders and files of the site to safe permissions when uploads or updates fail.')}</p>
						<button class="btn btn-sm" disabled={busy || !canManage} title={deniedHint(site, 'manager')} onclick={fixPermissions}>{t('Fix permissions')}</button>
					</div>
					{#if canOwn}
						<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
							<div class="mb-2 flex items-center gap-2 text-[13px] font-medium"><KeyRound size={15} /> {t('Administrator password')}</div>
							<div class="flex flex-wrap gap-2">
								<select class="select w-48" bind:value={pwUser} aria-label={t('Administrator')}>
									<option value={undefined}>{t('Choose an administrator…')}</option>
									{#each info.admins ?? [] as a (a.id)}<option value={a.id}>{a.login} · {a.email}</option>{/each}
								</select>
								<button class="btn btn-sm" disabled={busy || pwUser === undefined || session.readOnly} onclick={resetPassword}>{t('Reset password')}</button>
							</div>
						</div>
					{/if}
				</div>
			</div>
		{/if}
	</div>
{/if}

<Modal bind:open={upOpen} title={t('Update WordPress of {name}', { name: site.name })} size="lg">
	<div class="space-y-3 text-[13px]">
		<div class="rounded-md border border-sky-500/30 bg-sky-500/10 p-2.5 text-sky-800 dark:text-sky-200">
			{t('First a backup of the site and its database is made. Every domain is checked before and after; if the site starts answering with errors, the backup is restored automatically.')}
		</div>
		<div>
			<label class="label" for="wp-uc">{t('Core')}</label>
			<select id="wp-uc" class="select" bind:value={upCore}>
				<option value="none">{t('Leave as it is')}</option>
				<option value="minor">{t('Minor update only')}</option>
				<option value="latest">{t('Latest version')}{coreUpdate ? ` (${coreUpdate.version})` : ''}</option>
			</select>
		</div>
		{#if upPlugins.length}<div><span class="label">{t('Plugins')}</span><div class="flex flex-wrap gap-1">{#each upPlugins as p (p)}<span class="pill pill-zinc mono">{p}</span>{/each}</div></div>{/if}
		{#if upThemes.length}<div><span class="label">{t('Themes')}</span><div class="flex flex-wrap gap-1">{#each upThemes as p (p)}<span class="pill pill-zinc mono">{p}</span>{/each}</div></div>{/if}
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (upOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" disabled={busy || (upCore === 'none' && !upPlugins.length && !upThemes.length)} onclick={runUpdate}>{t('Back up and update')}</button>
	{/snippet}
</Modal>

<Modal open={!!upResult} title={t('Update result')} size="lg" onclose={() => (upResult = null)}>
	{#if upResult}
		{#if upResult.rolled_back}
			<div class="mb-3 flex gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-2.5 text-[13px] text-red-700 dark:text-red-300">
				<TriangleAlert size={15} class="mt-0.5 shrink-0" />
				<div>{t('The update broke the site or failed: the backup was restored.')}{#if upResult.error}<div class="mono mt-1 text-xs">{upResult.error}</div>{/if}</div>
			</div>
		{:else if !upResult.ok}
			<p class="mb-2 text-[13px] text-red-600 dark:text-red-400">{upResult.error ?? t('The update failed.')}</p>
		{:else}
			<p class="mb-2 text-[13px] text-emerald-600 dark:text-emerald-400">{t('Updated; the site answers as before.')}</p>
		{/if}
		<ProbeTable before={upResult.before ?? []} after={upResult.after ?? []} />
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (upResult = null)}>{t('Close')}</button>{/snippet}
</Modal>

<Modal open={!!pwResult} title={t('New administrator password')} onclose={() => (pwResult = null)}>
	{#if pwResult}
		<p class="mb-2 text-[13px]">{t('Password of {login} (shown only now):', { login: pwResult.login })}</p>
		<div class="flex items-center gap-2"><code class="mono flex-1 rounded bg-zinc-100 px-2 py-1.5 break-all dark:bg-zinc-900">{pwResult.password}</code><CopyButton text={pwResult.password} /></div>
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (pwResult = null)}>{t('Done')}</button>{/snippet}
</Modal>
