<script lang="ts">
	import { sourceLabel } from '#lib/format.ts';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import UptimeBadge from '#lib/components/uptime/UptimeBadge.svelte';
	import { autoMonitors } from '#lib/uptime.ts';
	import type { UptimeMonitor } from '#lib/types.ts';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, jobs } from '#lib/ui.svelte.ts';
	import type { Website, Preset, WebEngine, WebEngineName } from '#lib/types.ts';
	import { ENGINES, engineOf, engineLabel, enginePill } from '#lib/engines.ts';
	import { domainList, ago } from '#lib/format.ts';
	import { defaultSsl, defaultDns, sslDnsBody } from '#lib/forms.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import SslDns from '#lib/components/SslDns.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, deniedHint, isShared, sharedFilter } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import { Plus, Globe, Lock, LockOpen, RefreshCw, Trash2, ExternalLink, Power, PowerOff, ArrowRightLeft, GitBranch } from '@lucide/svelte';
	import AppForm from '#lib/components/site/AppForm.svelte';
	import { appDefaults, appBody, appErrors, runtimeLabel } from '#lib/apps.ts';
	import type { AppRuntimes } from '#lib/types.ts';

	let list = $state<Website[] | null>(null);
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);
	const noRole = (need: 'manager' | 'owner') => (w: Website) => (allowed(w, need) ? null : t('your role does not allow this'));
	let open = $state(false);
	let busy = $state(false);
	let php = $state<string[]>([]);
	// phase 8: engines and LSPHP versions (empty on servers without it → only nginx is offered)
	let engines = $state<WebEngine[]>([]);
	let lsphp = $state<string[]>([]);
	const installedEngine = (e: WebEngineName) => e === 'nginx' || engines.some((x) => x.engine === e && x.installed);
	const showEngines = $derived(engines.length > 0);

	const presets: { v: Preset; l: string }[] = [
		{ v: 'none', l: t('Plain') },
		{ v: 'wordpress', l: t('WordPress') },
		{ v: 'laravel', l: 'Laravel' },
		{ v: 'codeigniter', l: t('CodeIgniter') },
		{ v: 'drupal', l: t('Drupal') },
		{ v: 'joomla', l: t('Joomla') },
		{ v: 'spa', l: t('Single-page app') }
	];

	let f = $state(blank());
	// phase 12 F9: app sites
	let runtimes = $state<AppRuntimes | null>(null);
	const appErr = $derived(f.kind === 'app' ? appErrors(f.app) : []);
	const myApps = $derived((list ?? []).filter((w) => w.kind === 'app' && w.owner_id === (f.owner_id ?? session.user?.id)).length);
	const maxApps = $derived(session.isAdmin ? 0 : (session.user?.permissions?.max_apps ?? 0));
	const appsFull = $derived(f.kind === 'app' && maxApps > 0 && myApps >= maxApps);
	const nameOf = (id: number | null | undefined) => (list ?? []).find((x) => x.id === id)?.name ?? '';
	const phpChoices = $derived(f.engine === 'ols' ? lsphp : php);
	function blank() {
		return {
			name: '',
			kind: 'php' as 'static' | 'php' | 'app',
			app: appDefaults(),
			domains: '',
			web_root: 'public_html',
			php_version: '',
			engine: 'nginx' as WebEngineName,
			preset: 'none' as Preset,
			owner_id: undefined as number | undefined,
			ssl: defaultSsl(),
			dns: defaultDns()
		};
	}

	let mons = $state<Map<string, UptimeMonitor>>(new Map());
	async function load() {
		autoMonitors().then((m) => (mons = m));
		try {
			list = await api.websites.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}

	onMount(() => {
		load();
		api.websites
			.php()
			.then((p) => {
				php = p.installed;
				lsphp = p.lsphp_installed ?? [];
			})
			.catch(() => {});
		api.webEngines.list().then((x) => (engines = x)).catch(() => (engines = []));
		// /websites?create=1&name=x (e.g. after restoring site files under a new name from a full backup)
		if (page.url.searchParams.get('create') === '1') {
			startCreate();
			f.name = (page.url.searchParams.get('name') ?? '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').slice(0, 50);
			if (page.url.searchParams.get('kind') === 'app') f.kind = 'app';
			goto('/websites', { replaceState: true });
		}
	});
	function pickEngine(e: WebEngineName) {
		f.engine = e;
		const choices = e === 'ols' ? lsphp : php;
		if (!choices.includes(f.php_version)) f.php_version = choices[choices.length - 1] ?? '';
	}

	const domains = $derived(domainList(f.domains));

	function startCreate() {
		f = blank();
		f.php_version = php[php.length - 1] ?? '';
		open = true;
		if (!runtimes) api.appRuntimes.list().then((r) => (runtimes = r)).catch(() => {});
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			const name = f.name.trim() || (domains[0] ?? '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50);
			const isApp = f.kind === 'app';
			const w = await api.websites.create({
				name,
				kind: f.kind,
				domains,
				web_root: f.web_root,
				php_version: f.kind === 'php' ? f.php_version : null,
				...(f.engine !== 'nginx' && !isApp ? { engine: f.engine } : {}),
				preset: isApp ? 'none' : f.preset,
				owner_id: f.owner_id,
				...(isApp ? { app: appBody($state.snapshot(f.app)) } : {}),
				...sslDnsBody(f.ssl, f.dns)
			});
			open = false;
			toasts.ok(t("Website {name} created", { name: w.name }));
			if (w.runtime_job_id) jobs.watch(w.runtime_job_id, t('Install runtime for {name}', { name: w.name }));
			if (w.job_id) jobs.watch(w.job_id, t("Certificate for {domains}", { domains: w.domains[0] }));
			goto(`/websites/${w.id}`);
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}

	async function remove(w: Website) {
		const r = await dialogs.confirmCheck({ title: t("Delete {name}?", { name: w.name }), body: t("The nginx configuration of {v} is removed.", { v: w.domains.join(', ') }), check: t('Also delete the website files'), confirm: t('Delete'), danger: true });
		if (!r.ok) return;
		try {
			await api.websites.remove(w.id, r.checked);
			toasts.ok(t('Website deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const columns: Col<Website>[] = [
		{ key: 'name', label: t('Name'), sort: (w) => w.name },
		{ key: 'domains', label: t('Domains'), sort: (w) => w.domains[0] },
		{ key: 'kind', label: t('Type'), sort: (w) => (w.kind === 'php' ? `php ${w.php_version}` : w.kind === 'app' ? `app ${w.app?.runtime ?? ''}` : 'static') },
		{ key: 'engine', label: t('Engine'), sort: (w) => engineOf(w) },
		{ key: 'https', label: t('HTTPS'), sort: (w) => !!w.cert_id },
		{ key: 'enabled', label: t('Status'), sort: (w) => w.enabled },
		{ key: 'owner', label: t('Owner'), sort: (w) => w.owner },
		{ key: 'updated', label: t('Updated'), sort: (w) => w.updated_at },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Website>[] = $derived([
		...((list ?? []).some((w) => isShared(w)) ? [sharedFilter<Website>()] : []),
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Enabled'), test: (w) => w.enabled },
				{ value: 'off', label: t('Disabled'), test: (w) => !w.enabled }
			]
		},
		{
			key: 'kind',
			label: t('Type'),
			options: [
				{ value: 'php', label: t('PHP'), test: (w) => w.kind === 'php' },
				{ value: 'static', label: t('Static'), test: (w) => w.kind === 'static' },
				{ value: 'app', label: t('App'), test: (w) => w.kind === 'app' }
			]
		},
		{
			key: 'staging',
			label: t('Staging'),
			options: [
				{ value: 'staging', label: t('Staging copies'), test: (w) => !!w.staging_of },
				{ value: 'prod', label: t('Not staging'), test: (w) => !w.staging_of }
			]
		},
		{
			key: 'engine',
			label: t('Engine'),
			options: ENGINES.map((e) => ({ value: e, label: engineLabel(e), test: (w: Website) => engineOf(w) === e }))
		},
		{
			key: 'https',
			label: t('HTTPS'),
			options: [
				{ value: 'yes', label: t('with certificate'), test: (w) => !!w.cert_id },
				{ value: 'no', label: t('without certificate'), test: (w) => !w.cert_id }
			]
		}
	]);
	const bulk: BulkAction<Website>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: Website[]) => {
							transferItems = rows.map((w) => ({ type: 'website' as const, id: w.id, name: w.name, owner: w.owner, owner_id: w.owner_id }));
							transferOpen = true;
						}
					}
				]
			: []),
		{
			label: t('Enable'),
			icon: Power,
			run: async (rows) => {
				await runBulk(rows, { label: t('Enable'), name: (w) => w.name, skip: noRole('manager'), run: (w) => api.websites.enable(w.id) });
				load();
			}
		},
		{
			label: t('Disable'),
			icon: PowerOff,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Disable'), name: (w) => w.name, confirm: true, skip: noRole('manager'), run: (w) => api.websites.disable(w.id) });
				load();
			}
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (w) => w.name, confirm: true, check: t('Also delete the website files'), skip: noRole('owner'), run: (w, files) => api.websites.remove(w.id, files) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Websites · Cockpit")}</title></svelte:head>

<PageHeader title={t("Websites")} subtitle={showEngines ? t("Static, PHP and app sites: nginx in front, Apache or OpenLiteSpeed per site") : t("Static, PHP and app sites served by nginx")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={startCreate}><Plus size={15} /> {t("New website")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="websites"
		rows={list}
		rowId={(w) => w.id}
		{columns}
		{filters}
		{bulk}
		search={(w) => [w.name, ...w.domains, w.owner, w.php_version, engineLabel(engineOf(w))]}
		placeholder={t("Search name or domain")}
	>
		{#snippet empty()}
			<Empty icon={Globe} title={t('No websites yet')} text={t("Create a static or PHP website; nginx, PHP-FPM and HTTPS are set up for you.")}>
				<button class="btn btn-primary" onclick={startCreate}><Plus size={15} /> {t("New website")}</button>
			</Empty>
		{/snippet}
		{#snippet row(w)}
			<td data-label={t("Name")}><a class="font-medium link" href="/websites/{w.id}">{w.name}</a>{#if sourceLabel(w.source)}<span class="pill pill-violet ml-1.5">{sourceLabel(w.source)}</span>{/if}<RoleBadge item={w} owner={w.owner} compact />{#if w.staging_of}<span class="pill pill-violet ml-1.5" title={t('Staging copy of {name}', { name: nameOf(w.staging_of) })}><GitBranch size={11} /> {t('staging')}</span>{/if}</td>
			<td data-label={t("Domains")}>
				<a class="inline-flex items-center gap-1 hover:underline" href="{w.cert_id ? 'https' : 'http'}://{w.domains[0]}" target="_blank" rel="noreferrer">{w.domains[0]} <ExternalLink size={11} class="text-zinc-400" /></a>
				{#if w.domains.length > 1}<span class="text-xs muted">+{w.domains.length - 1}</span>{/if}
			</td>
			<td data-label={t("Type")}>{#if w.kind === 'php'}<span class="pill pill-blue">{t("PHP")} {w.php_version}</span>{:else if w.kind === 'app'}<span class="pill pill-cyan">{runtimeLabel(w.app?.runtime ?? 'node')}{w.app?.version ? ` ${w.app.version}` : ''}</span>{:else}<span class="pill pill-zinc">{t("Static")}</span>{/if}</td>
			<td data-label={t("Engine")}>{#if w.kind === 'app'}<span class="pill pill-zinc" title={t('nginx in front of the app')}>{t('app')}</span>{:else}<span class="pill {enginePill(engineOf(w))}">{engineLabel(engineOf(w))}</span>{/if}{#if w.lscache}<span class="pill pill-green ml-1" title={t('LSCache on')}>{t('cache')}</span>{/if}</td>
			<td data-label={t("HTTPS")}>{#if w.cert_id}<Lock size={14} class="text-emerald-500" />{:else}<LockOpen size={14} class="text-zinc-400" />{/if}</td>
			<td data-label={t("Status")}><span class="pill pill-dot {w.enabled ? 'pill-green' : 'pill-zinc'}">{w.enabled ? t('Enabled') : t('Disabled')}</span><UptimeBadge m={mons.get(`website:${w.id}`)} /></td>
			<td data-label={t("Owner")} class="muted">{w.owner}</td>
			<td data-label={t("Updated")} class="muted">{ago(w.updated_at)}</td>
			<td class="cell-actions text-right">{#if allowed(w, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(w)}><Trash2 size={14} /></button>{:else}<span class="sr-only">{deniedHint(w, 'owner')}</span>{/if}</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={t("New website")} size="lg">
	<form id="wf" class="space-y-4" onsubmit={create}>
		<div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
			{#each [['php', 'PHP', t('WordPress, Laravel, any PHP app')], ['static', t('Static'), t('HTML, CSS, JS, built SPA')], ['app', t('App (Node.js/Python/Go)'), t('Your own server process behind nginx')]] as [k, lbl, d] (k)}
				<button type="button" class="rounded-md border p-3 text-left transition-colors {f.kind === k ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 hover:border-zinc-400 dark:border-zinc-700'}" onclick={() => (f.kind = k as 'php' | 'static' | 'app')}>
					<div class="text-[13px] font-medium">{lbl}</div><div class="text-xs muted">{d}</div>
				</button>
			{/each}
		</div>
		<div>
			<label class="label" for="dom">{t("Domains")}</label>
			<textarea id="dom" class="textarea mono" rows="2" bind:value={f.domains} placeholder={t("example.com www.example.com")} required></textarea>
			<p class="hint">{t("Space, comma or one per line. The first one is the main domain.")}</p>
		</div>
		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="nm">{t("Name")}</label>
				<input id="nm" class="input" bind:value={f.name} placeholder={(domains[0] ?? 'my-site').replace(/[^a-z0-9]+/g, '-')} pattern="[a-z0-9\-]*" />
				<p class="hint">{t("Lowercase, digits and -; folder and config name.")}</p>
			</div>
			{#if f.kind !== 'app'}
			<div>
				<label class="label" for="wr">{t("Web root")}</label>
				<input id="wr" class="input mono" bind:value={f.web_root} placeholder={t("public_html")} />
				<p class="hint">{t("Relative to the site folder (Laravel: public).")}</p>
			</div>
			{/if}
			{#if showEngines && f.kind !== 'app'}
				<div class="sm:col-span-2">
					<span class="label">{t("Web engine")}</span>
					<div class="grid grid-cols-3 gap-2">
						{#each ENGINES as e (e)}
							<button
								type="button"
								class="rounded-md border p-2 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50 {f.engine === e ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 hover:border-zinc-400 dark:border-zinc-700'}"
								disabled={!installedEngine(e)}
								onclick={() => pickEngine(e)}
							>
								<div class="text-[13px] font-medium">{engineLabel(e)}</div>
								<div class="text-[11px] muted">
									{#if !installedEngine(e)}{t('not installed')}{:else if e === 'nginx'}{t('default, PHP-FPM')}{:else if e === 'apache'}{t('.htaccess, PHP-FPM')}{:else}{t('.htaccess, LSPHP + LSCache')}{/if}
								</div>
							</button>
						{/each}
					</div>
					{#if ENGINES.some((e) => !installedEngine(e))}<p class="hint">{t('Missing engines can be installed in System → Services → Install software.')} <a class="link" href="/services">{t('Open')}</a></p>{/if}
				</div>
			{/if}
			{#if f.kind === 'php'}
				<div>
					<label class="label" for="pv">{f.engine === 'ols' ? t("LSPHP version") : t("PHP version")}</label>
					<select id="pv" class="select" bind:value={f.php_version} required>
						{#each phpChoices as v (v)}<option value={v}>{f.engine === 'ols' ? 'LSPHP' : 'PHP'} {v}</option>{/each}
						{#if !phpChoices.length}<option value="">{f.engine === 'ols' ? t("No LSPHP installed") : t("No PHP installed")}</option>{/if}
					</select>
				</div>
			{/if}
			{#if f.kind !== 'app'}
			<div>
				<label class="label" for="ps">{t("Application preset")}</label>
				<select id="ps" class="select" bind:value={f.preset}>
					{#each presets as p (p.v)}<option value={p.v}>{p.l}</option>{/each}
				</select>
			</div>
			{/if}
			<OwnerSelect bind:value={f.owner_id} />
		</div>
		{#if f.kind === 'app'}
			<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<div class="mb-3 flex flex-wrap items-center gap-2">
					<span class="text-[13px] font-medium">{t('App')}</span>
					{#if maxApps > 0}<span class="pill {appsFull ? 'pill-red' : 'pill-zinc'}">{t('{n} of {max} app sites', { n: myApps, max: maxApps })}</span>{/if}
					<span class="text-xs muted">{t('Upload the code to the site folder (Files or FTP) after creating; then Build and Start in the App tab.')}</span>
				</div>
				<AppForm bind:value={f.app} {runtimes} idp="newapp" />
			</div>
		{/if}
		<SslDns bind:ssl={f.ssl} bind:dns={f.dns} wildcard={domains.some((d) => d.startsWith('*.'))} {domains} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="wf" disabled={busy || !domains.length || appErr.length > 0 || appsFull}>{t("Create website")}</button>
	{/snippet}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
