<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, untrack } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import { defaultWaf, type Website, type Certificate, type Preset, type WebEngine, type WebEngineName, type Htaccess } from '#lib/types.ts';
	import { ENGINES, engineOf, engineLabel, enginePill } from '#lib/engines.ts';
	import { session } from '#lib/session.svelte.ts';
	import { errorText } from '#lib/ui.svelte.ts';
	import WafEditor from '#lib/components/WafEditor.svelte';
	import AnalyticsPanel from '#lib/components/analytics/AnalyticsPanel.svelte';
	import ProtectionEditor from '#lib/components/security/ProtectionEditor.svelte';
	import ResourceUptime from '#lib/components/uptime/ResourceUptime.svelte';
	import { domainList, inDays } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog from '#lib/components/share/TransferDialog.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import MalwareBadge from '#lib/components/malware/MalwareBadge.svelte';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import SiteFtp from '#lib/components/share/SiteFtp.svelte';
	import { allowed, deniedHint, isShared, accessOf, roleLabel } from '#lib/access.ts';
	import { Save, Power, RefreshCw, FolderOpen, ShieldPlus, Repeat, Trash, Undo2, ArrowRightLeft, Eye, Copy, GitBranch } from '@lucide/svelte';
	import CloneDialog from '#lib/components/site/CloneDialog.svelte';
	import StagingCard from '#lib/components/site/StagingCard.svelte';
	import HardeningCard from '#lib/components/site/HardeningCard.svelte';
	import { runtimeLabel } from '#lib/apps.ts';

	const id = $derived(Number(page.params.id));
	let w = $state<Website | null>(null);
	type Tab = 'settings' | 'app' | 'wordpress' | 'php' | 'ssl' | 'rewrite' | 'htaccess' | 'cache' | 'waf' | 'protection' | 'traffic' | 'uptime' | 'logs' | 'config' | 'access' | 'ftp';
	let tab = $state<Tab>('settings');
	// phase 12 F8/F9/F10: clone & staging, app sites, WordPress
	let cloneOpen = $state(false);
	let cloneAs = $state<'staging' | 'copy'>('staging');
	let isWp = $state(false);
	let wpCli = $state<boolean | null>(null);
	const isApp = $derived(w?.kind === 'app');
	// phase 9: what my role allows (owner / admin: everything)
	const canManage = $derived(allowed(w, 'manager'));
	const canOperate = $derived(allowed(w, 'operator'));
	const canOwn = $derived(allowed(w, 'owner'));
	let transferOpen = $state(false);
	// phase 8: engine behind nginx
	let engines = $state<WebEngine[]>([]);
	let lsphp = $state<string[]>([]);
	let target = $state<WebEngineName>('nginx');
	let targetPhp = $state('');
	let switching = $state(false);
	// job result of an engine switch: per-domain HTTP status before / after
	type Probe = { domain: string; status: number; size?: number | null };
	let switchResult = $state<{ engine: string; before: Probe[]; after: Probe[]; ok: boolean; error: string | null } | null>(null);
	const engine = $derived<WebEngineName>(w ? engineOf(w) : 'nginx');
	const showEngines = $derived(w?.kind !== 'app' && (engines.length > 0 || engine !== 'nginx'));
	const installedEngine = (e: WebEngineName) => e === 'nginx' || e === engine || engines.some((x) => x.engine === e && x.installed);
	let logSource = $state<WebEngineName>('nginx');
	// .htaccess
	let ht = $state<Htaccess | null>(null);
	let htText = $state('');
	let htError = $state('');
	let htBusy = $state(false);
	let cacheBusy = $state(false);
	let busy = $state(false);
	let php = $state<string[]>([]);
	let certs = $state<Certificate[]>([]);
	const targetPhpChoices = $derived(target === 'ols' ? lsphp : php);
	const needsPhpPick = $derived(!!w && w.kind === 'php' && !targetPhpChoices.includes(w.php_version ?? ''));
	let templates = $state<Record<string, string>>({});
	// curated php.ini keys of the site's PHP version (custom per-site overrides)
	let phpKeys = $state<{ key: string; description: string }[]>([]);
	let phpKeysFor = '';
	let newKey = $state('');
	let newVal = $state('');
	const TIMEZONES = ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura', 'Asia/Singapore', 'Asia/Kuala_Lumpur', 'Asia/Bangkok', 'Asia/Tokyo', 'Asia/Shanghai', 'Asia/Kolkata', 'Asia/Dubai', 'Europe/London', 'Europe/Amsterdam', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Australia/Sydney', 'UTC'];
	function addCustom() {
		if (!form || !newKey) return;
		form.php.custom = { ...(form.php.custom ?? {}), [newKey]: newVal };
		newKey = '';
		newVal = '';
	}
	function removeCustom(k: string) {
		if (!form) return;
		const { [k]: _, ...rest } = form.php.custom ?? {};
		form.php.custom = rest;
	}

	// editable copy
	let domains = $state('');
	let form = $state<Website | null>(null);
	const customEntries = $derived(Object.entries(form?.php?.custom ?? {}));

	let logKind = $state<'access' | 'error' | 'php'>('error');
	let logText = $state('');
	let configText = $state('');

	async function load() {
		try {
			w = await api.websites.get(id);
			form = structuredClone($state.snapshot(w)) as Website;
			form.waf = { ...defaultWaf(), ...(form.waf ?? {}) };
			form.php = { ...form.php, custom: { ...(form.php?.custom ?? {}) }, timezone: form.php?.timezone ?? null };
			domains = w.domains.join('\n');
			target = engineOf(w);
			if (logSource !== 'nginx' && logSource !== engineOf(w)) logSource = 'nginx';
		} catch (e) {
			toasts.error(e);
			goto('/websites');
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
		api.certs.list().then((c) => (certs = c)).catch(() => {});
		api.websites.rewriteTemplates().then((x) => (templates = x)).catch(() => {});
		api.webEngines.list().then((x) => (engines = x)).catch(() => (engines = []));
		// WordPress tab only for sites with WordPress (cheap detection over every site I can see)
		api.wordpress
			.list()
			.then((l) => (isWp = l.some((x) => x.website_id === id)))
			.catch(() => (isWp = false));
		if (session.isAdmin) api.wordpress.cli().then((c) => (wpCli = c.installed)).catch(() => (wpCli = null));
		const want = page.url.searchParams.get('tab');
		if (want) tab = want as Tab;
	});
	function openClone(as: 'staging' | 'copy') {
		cloneAs = as;
		cloneOpen = true;
	}

	function pickTarget(e: WebEngineName) {
		target = e;
		const choices = e === 'ols' ? lsphp : php;
		targetPhp = choices.includes(w?.php_version ?? '') ? (w?.php_version ?? '') : (choices[choices.length - 1] ?? '');
	}

	async function switchEngine() {
		if (!w || target === engine) return;
		const body = [
			t('{from} → {to}', { from: engineLabel(engine), to: engineLabel(target) }),
			t('Every domain is checked before and after the switch (HTTP status through 127.0.0.1). If a domain turns into an error, the previous engine is restored automatically.'),
			target === 'nginx' ? t('.htaccess files are ignored by nginx: rewrite rules must be nginx rules (Rewrite rules tab).') : t('.htaccess files in the site are read by {engine}.', { engine: engineLabel(target) })
		].join('\n\n');
		if (!(await dialogs.confirm({ title: t('Switch {name} to {engine}?', { name: w.name, engine: engineLabel(target) }), body, confirm: t('Switch engine') }))) return;
		switching = true;
		const php_version = w.kind === 'php' && needsPhpPick ? targetPhp : null;
		const j = await runJob(() => api.websites.switchEngine(id, target, php_version), t('Switch {name} to {engine}', { name: w!.name, engine: engineLabel(target) }));
		switching = false;
		if (j) {
			const r = (j.result ?? {}) as { engine?: string; before?: Probe[]; after?: Probe[] };
			if (r.before || r.after) switchResult = { engine: r.engine ?? target, before: r.before ?? [], after: r.after ?? [], ok: j.status === 'done', error: j.error };
			await load();
		}
	}

	async function loadHtaccess() {
		htError = '';
		try {
			ht = await api.websites.htaccess(id);
			htText = ht.content ?? '';
		} catch (e) {
			ht = { path: '', content: '', exists: false, engine_reads_it: engine !== 'nginx' };
			htText = '';
			htError = errorText(e);
		}
	}
	async function saveHtaccess() {
		if (!(await dialogs.confirm({ title: t('Save .htaccess?'), body: t('Every domain is checked after saving; if it starts returning errors the previous file is restored.'), confirm: t('Save') }))) return;
		htBusy = true;
		htError = '';
		try {
			await api.websites.saveHtaccess(id, htText);
			ht = await api.websites.htaccess(id).catch(() => (ht ? { ...ht, content: htText, exists: true } : null));
			htText = ht?.content ?? htText;
			toasts.ok(t('.htaccess saved'));
		} catch (e) {
			htError = errorText(e);
			// the backend restored the previous file: show what is on disk now
			api.websites.htaccess(id).then((x) => (ht = x)).catch(() => {});
		} finally {
			htBusy = false;
		}
	}
	async function setCache(enabled: boolean) {
		cacheBusy = true;
		try {
			const r = await api.websites.lscache(id, enabled);
			if (w) w.lscache = r?.lscache ?? enabled;
			toasts.ok(enabled ? t('LSCache enabled') : t('LSCache disabled'));
		} catch (e) {
			toasts.error(e);
		} finally {
			cacheBusy = false;
		}
	}
	async function purge() {
		if (!(await dialogs.confirm({ title: t('Purge the cache of {name}?', { name: w?.name ?? '' }), body: t('Pages are cached again on their next visit.'), confirm: t('Purge') }))) return;
		cacheBusy = true;
		try {
			await api.websites.purgeCache(id);
			toasts.ok(t('Cache purged'));
		} catch (e) {
			toasts.error(e);
		} finally {
			cacheBusy = false;
		}
	}

	$effect(() => {
		const cur = tab;
		untrack(() => {
			if (!w) return;
			if (cur === 'logs') loadLogs();
			if (cur === 'htaccess') loadHtaccess();
			if (cur === 'php' && form?.php_version && phpKeysFor !== form.php_version) {
				phpKeysFor = form.php_version;
				api.php
					.ini(form.php_version)
					.then((x) => (phpKeys = (x.settings ?? []).filter((k) => (k as { per_site?: boolean }).per_site !== false).map((k) => ({ key: k.key, description: k.description }))))
					.catch(() => (phpKeys = []));
			}
			if (cur === 'config') api.websites.config(id).then((c) => (configText = c.text)).catch(toasts.error.bind(toasts));
		});
	});

	async function loadLogs() {
		try {
			logText = (await api.websites.logs(id, logKind, 300, logKind === 'php' ? undefined : logSource)).text || '(empty)';
		} catch (e) {
			logText = '';
			toasts.error(e);
		}
	}

	async function save() {
		if (!form) return;
		busy = true;
		try {
			w = await api.websites.update(id, {
				domains: domainList(domains),
				web_root: form.web_root,
				kind: form.kind,
				php_version: form.kind === 'php' ? form.php_version : null,
				preset: form.preset,
				php: form.php,
				cert_id: form.cert_id,
				force_https: form.force_https,
				http2: form.http2,
				hsts: form.hsts,
				rewrite: form.rewrite,
				client_max_body_mb: form.client_max_body_mb || null,
				waf: form.waf
			});
			form = structuredClone($state.snapshot(w)) as Website;
			form.waf = { ...defaultWaf(), ...(form.waf ?? {}) };
			toasts.ok(t('Saved and applied'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function toggle() {
		if (!w) return;
		try {
			w = w.enabled ? await api.websites.disable(id) : await api.websites.enable(id);
			form && (form.enabled = w.enabled);
			toasts.ok(w.enabled ? t('Enabled') : t('Disabled'));
		} catch (e) {
			toasts.error(e);
		}
	}

	async function issueCert() {
		if (!w) return;
		const wildcard = w.domains.some((d) => d.startsWith('*.'));
		let cf: number | null = null;
		let challenge: 'http01' | 'dns01' = wildcard ? 'dns01' : 'http01';
		if (wildcard) {
			const cfs = await api.cloudflare.list().catch(() => []);
			if (!cfs.length) return toasts.push('error', t('Wildcard certificates need a Cloudflare token.'));
			cf = cfs[0].id;
		}
		const ok = await dialogs.confirm({ title: t('Issue certificate'), body: t("Let's Encrypt ({v}) for:\n{v2}", { v: challenge === 'http01' ? 'HTTP-01' : 'DNS-01', v2: w.domains.join('\n') }), confirm: t('Issue') });
		if (!ok) return;
		let certId: number | null = null;
		const j = await runJob(async () => {
			const r = await api.certs.issue({ name: w!.name, domains: w!.domains, challenge, cf_config_id: cf });
			certId = r.certificate.id;
			return r;
		}, t("Certificate for {domains}", { domains: w.domains[0] }));
		if (j?.status === 'done' && certId && form) {
			form.cert_id = certId;
			certs = await api.certs.list();
			await save();
		}
	}

	const matching = $derived(certs.filter((c) => c.status !== 'error'));
	const presets: Preset[] = ['none', 'wordpress', 'laravel', 'codeigniter', 'drupal', 'joomla', 'spa'];
</script>

<svelte:head><title>{w?.name ?? t('Website')} {t("· Cockpit")}</title></svelte:head>

{#if !w || !form}
	<Loading />
{:else}
	<PageHeader title={w.name} subtitle={w.domains.join(' · ')} back="/websites">
		{#snippet actions()}
			{#if canOperate}<a class="btn" href={isShared(w) ? `/files?site=${w!.id}` : `/files?path=${encodeURIComponent(w!.path)}`}><FolderOpen size={15} /> {t("Files")}</a>{/if}
			<LeaveShare item={w} type="website" id={w!.id} name={w!.name} back="/websites" />
			{#if canOwn}
				{#if !w!.staging_of}<button class="btn" onclick={() => openClone('staging')} title={t('A copy under other domains to try changes, then push them back')}><GitBranch size={15} /> {t('Create staging')}</button>{/if}
				<button class="btn" onclick={() => openClone('copy')}><Copy size={15} /> {t('Clone')}</button>
			{/if}
			{#if session.isAdmin && !session.readOnly}<button class="btn" onclick={() => (transferOpen = true)}><ArrowRightLeft size={15} /> {t("Transfer owner")}</button>{/if}
			<button class="btn" onclick={toggle} disabled={!canManage} title={deniedHint(w, 'manager')}><Power size={15} /> {w!.enabled ? t('Disable') : t('Enable')}</button>
			<button class="btn btn-primary" onclick={save} disabled={busy || !canManage} title={deniedHint(w, 'manager')}><Save size={15} /> {t("Save")}</button>
		{/snippet}
	</PageHeader>

	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<span class="pill pill-dot {w.enabled ? 'pill-green' : 'pill-zinc'}">{w.enabled ? t('Enabled') : t('Disabled')}</span>
		{#if w.kind === 'php'}<span class="pill pill-blue">{t("PHP")} {w.php_version}</span>{:else if w.kind === 'app'}<span class="pill pill-cyan">{t('App')} · {runtimeLabel(w.app?.runtime ?? 'node')}{w.app?.version ? ` ${w.app.version}` : ''}</span>{:else}<span class="pill pill-zinc">{t("Static")}</span>{/if}
		{#if isWp}<span class="pill pill-blue">WordPress</span>{/if}
		{#if w.staging_of}<span class="pill pill-violet"><GitBranch size={11} /> {t('staging')}</span>{/if}
		{#if showEngines}<span class="pill {enginePill(engine)}" title={t('Web engine')}>{engineLabel(engine)}</span>{/if}
		{#if w.cert_id}<span class="pill pill-green">{t("HTTPS ·")} {w.cert_name}</span>{:else}<span class="pill pill-amber">{t("HTTP only")}</span>{/if}
		<span class="mono muted">{w.path}</span><CopyButton text={w.path} />
		<RoleBadge item={w} owner={w.owner} />
		{#if canManage}<MalwareBadge websiteId={w.id} />{/if}
	</div>
	{#if isShared(w) && !canManage}
		<div class="mb-3 flex items-center gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-[13px] text-sky-800 dark:text-sky-200">
			<Eye size={14} /> {t('Shared with you as {role}: settings are read-only.', { role: roleLabel(accessOf(w)) })}
		</div>
	{/if}

	<StagingCard site={w} {canOwn} />

	<div class="card">
		<div class="tabs px-2">
			{#each [['settings', t('Settings')], ...(isApp ? [['app', t('App')]] : []), ...(isWp && !isApp ? [['wordpress', 'WordPress']] : []), ...(isApp ? [] : [['php', 'PHP']]), ['ssl', 'SSL'], ...(isApp ? [] : [['rewrite', t('Rewrite rules')]]), ...(showEngines ? [['htaccess', '.htaccess']] : []), ...(engine === 'ols' && !isApp ? [['cache', t('Cache')]] : []), ['waf', 'WAF'], ['protection', t('Protection')], ['traffic', t('Analytics')], ['uptime', t('Uptime')], ['logs', t('Logs')], ['config', t('nginx config')], ...(isShared(w) && canManage ? [['ftp', 'FTP']] : []), ...(canOwn ? [['access', t('Access')]] : [])] as [k, l] (k)}
				<button class="tab {tab === k ? 'tab-active' : ''}" onclick={() => (tab = k as typeof tab)}>{l}</button>
			{/each}
		</div>
		<div class="p-4">
			{#if tab === 'settings'}
				<div class="grid max-w-3xl gap-4 sm:grid-cols-2">
					<div class="sm:col-span-2">
						<label class="label" for="d">{t("Domains")}</label>
						<textarea id="d" class="textarea mono" rows="3" bind:value={domains}></textarea>
					</div>
					{#if isApp}
						<div class="sm:col-span-2 text-[13px]">
							<span class="label">{t("Type")}</span>
							{t('App site: the runtime, commands and environment are in the App tab. An app cannot be switched to a PHP or static site.')}
							<button class="link ml-1" onclick={() => (tab = 'app')}>{t('Open App tab')}</button>
						</div>
					{:else}
						<div>
							<label class="label" for="k">{t("Type")}</label>
							<select id="k" class="select" bind:value={form.kind}><option value="php">{t("PHP")}</option><option value="static">{t("Static")}</option></select>
						</div>
						<div>
							<label class="label" for="r">{t("Web root")}</label>
							<input id="r" class="input mono" bind:value={form.web_root} />
						</div>
						<div>
							<label class="label" for="p">{t("Preset")}</label>
							<select id="p" class="select" bind:value={form.preset}>{#each presets as p (p)}<option value={p}>{p}</option>{/each}</select>
						</div>
					{/if}
					<div>
						<label class="label" for="b">{t("Max upload body (MB)")}</label>
						<input id="b" class="input" type="number" min="1" bind:value={form.client_max_body_mb} placeholder={t("default")} />
					</div>
				</div>
				{#if showEngines}
					<div class="mt-6 max-w-3xl rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
						<div class="flex flex-wrap items-center gap-2">
							<span class="font-medium text-[13px]">{t('Web engine')}</span>
							<span class="pill {enginePill(engine)}">{engineLabel(engine)}</span>
							<span class="text-xs muted">{t('nginx stays in front (TLS, WAF); the engine runs on 127.0.0.1 behind it.')}</span>
						</div>
						<div class="mt-3 flex flex-wrap items-end gap-2">
							<div>
								<label class="label" for="eng">{t('Switch to')}</label>
								<select id="eng" class="select w-48" value={target} onchange={(e) => pickTarget(e.currentTarget.value as WebEngineName)} disabled={!canManage || switching}>
									{#each ENGINES as e (e)}<option value={e} disabled={!installedEngine(e)}>{engineLabel(e)}{installedEngine(e) ? '' : ` (${t('not installed')})`}</option>{/each}
								</select>
							</div>
							{#if target !== engine && w.kind === 'php' && needsPhpPick}
								<div>
									<label class="label" for="tpv">{target === 'ols' ? t('LSPHP version') : t('PHP version')}</label>
									<select id="tpv" class="select w-40" bind:value={targetPhp}>
										{#each targetPhpChoices as v (v)}<option value={v}>{target === 'ols' ? 'LSPHP' : 'PHP'} {v}</option>{/each}
										{#if !targetPhpChoices.length}<option value="">{t('none installed')}</option>{/if}
									</select>
								</div>
							{/if}
							<button class="btn" disabled={!canManage || switching || target === engine || (w.kind === 'php' && needsPhpPick && !targetPhp)} title={deniedHint(w, 'manager')} onclick={switchEngine}><Repeat size={14} /> {t('Switch engine')}</button>
						</div>
						{#if ENGINES.some((e) => !installedEngine(e))}<p class="hint">{t('Missing engines can be installed in System → Services → Install software.')} <a class="link" href="/services">{t('Open')}</a></p>{/if}
					</div>
				{/if}
			{:else if tab === 'app'}
				{#await import('#lib/components/site/AppPanel.svelte') then P}<P.default site={w} {canOperate} {canManage} />{/await}
			{:else if tab === 'wordpress'}
				{#await import('#lib/components/site/WordPressPanel.svelte') then P}<P.default site={w} {canManage} {canOwn} onchanged={load} />{/await}
			{:else if tab === 'php'}
				{#if form.kind !== 'php'}
					<p class="text-[13px] muted">{t("This is a static website. Switch the type to PHP in Settings to run PHP.")}</p>
				{:else}
					<div class="grid max-w-3xl gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="pv">{t("PHP version")}</label>
							<select id="pv" class="select" bind:value={form.php_version}>{#each php as v (v)}<option value={v}>PHP {v}</option>{/each}</select>
						</div>
						<div>
							<label class="label" for="um">{t("Upload max (MB)")}</label>
							<input id="um" class="input" type="number" min="1" bind:value={form.php.upload_max_mb} />
						</div>
						<div>
							<label class="label" for="ml">{t("Memory limit (MB)")}</label>
							<input id="ml" class="input" type="number" min="16" bind:value={form.php.memory_limit_mb} />
						</div>
						<div>
							<label class="label" for="me">{t("Max execution time (s)")}</label>
							<input id="me" class="input" type="number" min="1" bind:value={form.php.max_execution_time} />
						</div>
						<div>
							<label class="label" for="mc">{t("Max workers")}</label>
							<input id="mc" class="input" type="number" min="1" bind:value={form.php.max_children} />
						</div>
						<div>
							<label class="label" for="miv">{t("max_input_vars")}</label>
							<input id="miv" class="input" type="number" min="100" bind:value={form.php.max_input_vars} placeholder="1000" />
						</div>
						<div>
							<label class="label" for="tz">{t("Timezone (date.timezone)")}</label>
							<input id="tz" class="input" list="tz-list" value={form.php.timezone ?? ''} oninput={(e) => form && (form.php.timezone = e.currentTarget.value.trim() || null)} placeholder={t("server default")} />
							<datalist id="tz-list">{#each TIMEZONES as z (z)}<option value={z}></option>{/each}</datalist>
						</div>
						<div class="space-y-3 sm:col-span-2">
							<Toggle bind:checked={form.php.open_basedir} label={t("open_basedir")} hint={t("Limit PHP to the site folder and /tmp.")} />
							<Toggle bind:checked={form.php.display_errors} label={t("Display errors")} hint={t("Only while debugging.")} />
						</div>
						<div class="sm:col-span-2">
							<span class="label">{t("Custom overrides")}</span>
							<p class="mb-2 text-xs muted">{t("php.ini values only for this site (php_admin_value in its pool). Server-wide values: System → PHP.")}</p>
							{#if customEntries.length}
								<div class="mb-2 divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
									{#each customEntries as [k, v] (k)}
										<div class="flex items-center gap-2 px-3 py-1.5">
											<span class="mono w-56 shrink-0 truncate text-[13px]" title={phpKeys.find((x) => x.key === k)?.description ?? ''}>{k}</span>
											<input class="input mono h-8" value={v} oninput={(e) => form && (form.php.custom = { ...(form.php.custom ?? {}), [k]: e.currentTarget.value })} />
											<button class="btn btn-ghost btn-icon btn-sm" title={t("Remove")} onclick={() => removeCustom(k)}>✕</button>
										</div>
									{/each}
								</div>
							{/if}
							<div class="flex flex-wrap gap-2">
								<select class="select w-64" bind:value={newKey}>
									<option value="">{phpKeys.length ? t("Choose a setting…") : t("Loading settings…")}</option>
									{#each phpKeys.filter((x) => !(x.key in (form?.php.custom ?? {}))) as k (k.key)}<option value={k.key} title={k.description}>{k.key}</option>{/each}
								</select>
								<input class="input mono w-48" bind:value={newVal} placeholder={t("value")} />
								<button class="btn" disabled={!newKey} onclick={addCustom}>{t("Add")}</button>
							</div>
						</div>
					</div>
				{/if}
			{:else if tab === 'ssl'}
				<div class="max-w-2xl space-y-4">
					<div>
						<label class="label" for="c">{t("Certificate")}</label>
						<div class="flex gap-2">
							<select id="c" class="select" bind:value={form.cert_id}>
								<option value={null}>{t("None (HTTP only)")}</option>
								{#each matching as c (c.id)}<option value={c.id}>{c.name} — {c.domains.join(', ')} ({inDays(c.expires_at)})</option>{/each}
							</select>
							{#if canOwn}<button class="btn" onclick={issueCert}><ShieldPlus size={15} /> {t("Issue new")}</button>{/if}
						</div>
					</div>
					{#if !canOwn}<p class="hint">{t("You can attach certificates the owner already has; issuing a new one is up to the owner or an administrator.")}</p>{/if}
					<Toggle bind:checked={form.force_https} label={t("Force HTTPS")} hint={t("Redirect http:// to https://")} />
					<Toggle bind:checked={form.http2} label={t("HTTP/2")} />
					<Toggle bind:checked={form.hsts} label={t("HSTS")} hint={t("Browsers remember to use HTTPS for 2 years.")} />
				</div>
			{:else if tab === 'rewrite' && engine !== 'nginx'}
				<div class="max-w-2xl space-y-3 text-[13px]">
					<p>{t('This site runs on {engine}: nginx rewrite rules are not used. Put rewrite rules in .htaccess instead.', { engine: engineLabel(engine) })}</p>
					<button class="btn" onclick={() => (tab = 'htaccess')}>{t('Open .htaccess')}</button>
				</div>
			{:else if tab === 'rewrite'}
				<div class="mb-2 flex flex-wrap items-center gap-2">
					<span class="text-xs muted">{t("Templates:")}</span>
					{#each Object.keys(templates) as tpl (tpl)}
						<button class="btn btn-sm" onclick={() => form && (form.rewrite = templates[tpl])}>{tpl}</button>
					{/each}
					<button class="btn btn-sm btn-ghost" onclick={() => form && (form.rewrite = '')}>{t("Clear")}</button>
				</div>
				<CodeEditor bind:value={form.rewrite} height="380px" placeholder={'location / {\n    try_files $uri $uri/ /index.php?$args;\n}'} />
				<p class="hint">{t("nginx directives inside the server block. Allowed: location, if, rewrite, return, try_files, set, headers, proxy_pass to http(s) addresses. Save to apply; nginx is tested first.")}</p>
			{:else if tab === 'htaccess'}
				{#if engine === 'nginx' || (ht && !ht.engine_reads_it)}
					<div class="mb-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[13px] text-amber-700 dark:text-amber-300">
						{t('This site runs on nginx, which ignores .htaccess. Switch the engine to Apache or OpenLiteSpeed (Settings) or use the Rewrite rules tab.')}
					</div>
				{/if}
				{#if ht}
					<div class="mb-2 flex flex-wrap items-center gap-2 text-xs muted">
						<span class="mono">{ht.path || '.htaccess'}</span>
						{#if !ht.exists}<span class="pill pill-zinc">{t('not created yet')}</span>{/if}
					</div>
					<CodeEditor bind:value={htText} height="380px" readonly={!canOperate} placeholder={'RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]'} />
					{#if htError}
						<pre class="mono mt-2 max-h-48 overflow-auto rounded-md border border-red-500/40 bg-red-500/10 p-2 text-[12px] whitespace-pre-wrap text-red-700 dark:text-red-300">{htError}</pre>
						<p class="hint">{t('The previous file was restored.')}{#if engine === 'apache' && /FollowSymLinks|ExecCGI|Options/i.test(htText)} {t('Apache here does not allow Options FollowSymLinks or ExecCGI in .htaccess; use Options +SymLinksIfOwnerMatch instead.')}{/if}</p>
					{/if}
					<div class="mt-2 flex flex-wrap gap-2">
						<button class="btn btn-primary" disabled={htBusy || !canOperate || htText === (ht.content ?? '')} title={deniedHint(w, 'operator')} onclick={saveHtaccess}><Save size={14} /> {t('Save .htaccess')}</button>
						<button class="btn" disabled={htBusy || htText === (ht.content ?? '')} onclick={() => (htText = ht?.content ?? '')}><Undo2 size={14} /> {t('Discard')}</button>
						<button class="btn btn-ghost" onclick={loadHtaccess}><RefreshCw size={14} /> {t('Reload')}</button>
					</div>
					<p class="hint">{t('Saved as the site owner; every domain is probed afterwards and a new HTTP 500 restores the previous file.')}</p>
				{:else}
					<Loading />
				{/if}
			{:else if tab === 'cache'}
				<div class="max-w-2xl space-y-4">
					<Toggle checked={!!w.lscache} disabled={cacheBusy || !canManage} label={t('LSCache')} hint={t('OpenLiteSpeed page cache for this site. WordPress: also install the LiteSpeed Cache plugin to control what is cached.')} onchange={(v: boolean) => setCache(v)} />
					<button class="btn" disabled={cacheBusy || !canOperate || !w.lscache} title={deniedHint(w, 'operator')} onclick={purge}><Trash size={14} /> {t('Purge cache')}</button>
				</div>
			{:else if tab === 'waf'}
				{#if form.waf}<WafEditor bind:value={form.waf} site={w.name} />{/if}
				<p class="hint mt-3">{t('Save to apply; nginx is tested first.')}</p>
			{:else if tab === 'protection'}
				<ProtectionEditor kind="website" id={w.id} site={w.name} canEdit={canManage} />
				<div class="mt-4 max-w-3xl"><HardeningCard id={w.id} value={w.hardening} canEdit={canManage} wordpress={isWp || w.preset === 'wordpress'} onsaved={(x) => (w = x)} /></div>
			{:else if tab === 'traffic'}
				<AnalyticsPanel kind="website" id={w.id} name={w.name} />
			{:else if tab === 'uptime'}
				<ResourceUptime type="website" id={w.id} />
			{:else if tab === 'logs'}
				<div class="mb-2 flex flex-wrap items-center gap-2">
					{#if engine !== 'nginx' && logKind !== 'php'}
						<select class="select w-auto" bind:value={logSource} onchange={loadLogs} title={t('Log source')}>
							<option value="nginx">nginx</option>
							<option value={engine}>{engineLabel(engine)}</option>
						</select>
					{/if}
					<select class="select w-auto" bind:value={logKind} onchange={loadLogs}>
						<option value="error">{engine === 'nginx' ? t("nginx error log") : t("Error log")}</option>
						<option value="access">{engine === 'nginx' ? t("nginx access log") : t("Access log")}</option>
						<option value="php">{t("PHP error log")}</option>
					</select>
					<button class="btn" onclick={loadLogs}><RefreshCw size={14} /> {t("Refresh")}</button>
				</div>
				<pre class="mono h-[60dvh] overflow-auto rounded-md bg-zinc-950 p-3 text-[12px] whitespace-pre-wrap text-zinc-200">{logText}</pre>
			{:else if tab === 'config'}
				<CodeEditor value={configText} readonly height="60dvh" />
				<p class="hint">{t("Generated by Cockpit; read only.")}</p>
			{:else if tab === 'ftp'}
				<SiteFtp siteId={w.id} siteName={w.name} owner={w.owner} />
			{:else if tab === 'access'}
				<AccessPanel type="website" id={w.id} name={w.name} owner={w.owner} ownerId={w.owner_id} canManage={canOwn} />
			{/if}
		</div>
	</div>
{/if}

<Modal open={!!switchResult} title={switchResult ? t('Engine switch: {engine}', { engine: engineLabel(switchResult.engine as WebEngineName) }) : ''} onclose={() => (switchResult = null)}>
	{#if switchResult}
		{#if !switchResult.ok}<p class="mb-2 text-[13px] text-red-600 dark:text-red-400">{switchResult.error ?? t('The previous engine was restored.')}</p>{/if}
		<table class="w-full text-[13px]">
			<thead><tr class="text-left text-xs muted"><th class="py-1">{t('Domain')}</th><th>{t('Before')}</th><th>{t('After')}</th></tr></thead>
			<tbody>
				{#each Array.from(new Set([...switchResult.before.map((p) => p.domain), ...switchResult.after.map((p) => p.domain)])) as d (d)}
					{@const b = switchResult.before.find((p) => p.domain === d)}
					{@const a = switchResult.after.find((p) => p.domain === d)}
					{@const bad = !!a && (a.status === 0 || a.status >= 500) && !!b && b.status > 0 && b.status < 500}
					<tr class="border-t border-zinc-200 dark:border-zinc-800">
						<td class="mono py-1">{d}</td>
						<td class="mono">{b ? b.status || t('no answer') : '—'}</td>
						<td class="mono {bad ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'}">{a ? a.status || t('no answer') : '—'}</td>
					</tr>
				{:else}
					<tr><td colspan="3" class="py-2 muted">{t('No domain was probed (site disabled or no domains).')}</td></tr>
				{/each}
			</tbody>
		</table>
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (switchResult = null)}>{t('Close')}</button>{/snippet}
</Modal>

{#if w}
	<TransferDialog bind:open={transferOpen} items={[{ type: 'website', id: w.id, name: w.name, owner: w.owner, owner_id: w.owner_id }]} ondone={() => load()} />
	<CloneDialog bind:open={cloneOpen} site={w} as={cloneAs} wordpress={isWp} {wpCli} />
{/if}
