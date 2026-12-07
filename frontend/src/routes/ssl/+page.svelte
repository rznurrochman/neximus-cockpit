<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { Certificate, CloudflareConfig } from '#lib/types.ts';
	import { domainList, inDays, daysLeft, day } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import State from '#lib/components/State.svelte';
	import CertRecreate from '#lib/components/CertRecreate.svelte';
	import { session } from '#lib/session.svelte.ts';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Plus, ShieldCheck, Upload, RefreshCw, Trash2, RotateCw, RefreshCcw, TriangleAlert } from '@lucide/svelte';

	let list = $state<Certificate[] | null>(null);
	let cfs = $state<CloudflareConfig[]>([]);
	let issueOpen = $state(false);
	let importOpen = $state(false);
	let f = $state({ name: '', domains: '', challenge: 'http01' as 'http01' | 'dns01', cf_config_id: null as number | null });
	let imp = $state({ name: '', cert_pem: '', key_pem: '' });

	// recreate (one or many)
	let recreateOpen = $state(false);
	let recreateList = $state<Certificate[]>([]);
	const isExpired = (c: Certificate) => c.status === 'expired' || (daysLeft(c.expires_at) ?? 1) < 0;
	const isWrongName = (c: Certificate) => (c.uncovered?.length ?? 0) > 0;
	const isExpiring = (c: Certificate) => {
		const d = daysLeft(c.expires_at);
		return d !== null && d >= 0 && d < 21;
	};
	function recreate(cs: Certificate[]) {
		if (!cs.length) return;
		recreateList = cs;
		recreateOpen = true;
	}
	function afterRecreate() {
		load();
	}

	async function load() {
		try {
			list = await api.certs.list();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		// the command palette opens /ssl?recreate=<id>: start the recreate dialog for that certificate
		const want = Number(page.url.searchParams.get('recreate'));
		load().then(() => {
			const c = want ? list?.find((x) => x.id === want) : undefined;
			if (c && !session.readOnly) recreate([c]);
			if (want) goto('/ssl', { replaceState: true });
		});
		api.cloudflare.list().then((c) => {
			cfs = c;
			f.cf_config_id = c[0]?.id ?? null;
		}).catch(() => {});
	});

	const domains = $derived(domainList(f.domains));
	$effect(() => {
		if (domains.some((d) => d.startsWith('*.'))) f.challenge = 'dns01';
	});

	async function issue(e: SubmitEvent) {
		e.preventDefault();
		issueOpen = false;
		await runJob(() => api.certs.issue({ name: f.name || undefined, domains, challenge: f.challenge, cf_config_id: f.challenge === 'dns01' ? f.cf_config_id : null }), t("Certificate for {domains}", { domains: domains[0] }));
		load();
	}

	async function doImport(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.certs.import(imp);
			importOpen = false;
			imp = { name: '', cert_pem: '', key_pem: '' };
			toasts.ok(t('Certificate imported'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}

	function readFile(e: Event, key: 'cert_pem' | 'key_pem') {
		const file = (e.target as HTMLInputElement).files?.[0];
		if (file) file.text().then((x) => (imp[key] = x));
	}

	async function renew(c: Certificate) {
		await runJob(() => api.certs.renew(c.id), t("Renew {name}", { name: c.name }));
		load();
	}
	async function autoRenew(c: Certificate) {
		try {
			await api.certs.update(c.id, { auto_renew: !c.auto_renew });
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove(c: Certificate) {
		if (!(await dialogs.confirm({ title: t("Delete {name}?", { name: c.name }), body: c.used_by.length ? t("Used by {v}.", { v: c.used_by.map((u) => u.name).join(', ') }) : undefined, confirm: t('Delete'), danger: true }))) return;
		try {
			await api.certs.remove(c.id);
			toasts.ok(t('Deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function expiryClass(exp: number | null) {
		const d = daysLeft(exp);
		if (d === null) return 'pill-zinc';
		return d < 0 ? 'pill-red' : d < 14 ? 'pill-amber' : 'pill-green';
	}

	const columns: Col<Certificate>[] = [
		{ key: 'name', label: t('Name'), sort: (c) => c.name },
		{ key: 'domains', label: t('Domains'), sort: (c) => c.domains[0] },
		{ key: 'kind', label: t('Type'), sort: (c) => c.kind },
		{ key: 'expires', label: t('Expires'), sort: (c) => c.expires_at },
		{ key: 'status', label: t('Status'), sort: (c) => c.status },
		{ key: 'used', label: t('Used by'), sort: (c) => c.used_by.length },
		{ key: 'renew', label: t('Auto-renew'), sort: (c) => (c.kind === 'letsencrypt' ? c.auto_renew : null) },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Certificate>[] = [
		{
			key: 'problem',
			label: t('Health'),
			options: [
				{ value: 'expired', label: t('Expired'), test: isExpired },
				{ value: 'wrong', label: t('Wrong name'), test: isWrongName },
				{ value: 'expiring', label: t('Expiring < 21 days'), test: isExpiring },
				{ value: 'ok', label: t('OK'), test: (c) => !isExpired(c) && !isWrongName(c) && !isExpiring(c) }
			]
		},
		{
			key: 'kind',
			label: t('Type'),
			options: [
				{ value: 'le', label: "Let's Encrypt", test: (c) => c.kind === 'letsencrypt' },
				{ value: 'custom', label: t('Custom'), test: (c) => c.kind !== 'letsencrypt' }
			]
		},
		{
			key: 'use',
			label: t('Use'),
			options: [
				{ value: 'used', label: t('in use'), test: (c) => c.used_by.length > 0 },
				{ value: 'unused', label: t('unused'), test: (c) => !c.used_by.length }
			]
		}
	];
	const bulk: BulkAction<Certificate>[] = [
		{ label: t('Recreate'), icon: RefreshCcw, run: (rows) => recreate(rows) },
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, {
					label: t('Delete'),
					name: (c) => c.name,
					confirm: true,
					skip: (c) => (c.used_by.length ? t('in use by {v}', { v: c.used_by.map((u) => u.name).join(', ') }) : null),
					run: (c) => api.certs.remove(c.id)
				});
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("SSL · Cockpit")}</title></svelte:head>

<PageHeader title={t("SSL certificates")} subtitle={t("Let's Encrypt (HTTP-01 or Cloudflare DNS-01) and imported certificates")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<button class="btn" onclick={() => (importOpen = true)}><Upload size={15} /> {t("Import")}</button>
		<button class="btn btn-primary" onclick={() => (issueOpen = true)}><Plus size={15} /> {t("Issue certificate")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="ssl"
		rows={list}
		rowId={(c) => c.id}
		{columns}
		{filters}
		{bulk}
		search={(c) => [c.name, ...c.domains, ...c.used_by.map((u) => u.name)]}
		placeholder={t("Search name, domain, site")}
		emptyTitle={t("No certificates")}
		emptyText={t("Issue one here, or tick “Issue a certificate” when creating a website or proxy host.")}
		emptyIcon={ShieldCheck}
	>
		{#snippet row(c)}
			<td data-label={t("Name")} class="font-medium">{c.name}</td>
			<td data-label={t("Domains")} class="mono text-[12px]">{c.domains.join(', ')}</td>
			<td data-label={t("Type")}>{c.kind === 'letsencrypt' ? t("Let's Encrypt{v}", { v: c.challenge ? ' · ' + (c.challenge === 'dns01' ? 'DNS' : 'HTTP') : '' }) : t('Custom')}</td>
			<td data-label={t("Expires")}>
				<span class="flex flex-wrap gap-1">
					<span class="pill {expiryClass(c.expires_at)}" title={day(c.expires_at)}>{inDays(c.expires_at)}</span>
					{#if isWrongName(c)}<span class="pill pill-amber" title={t("Not covered: {v}", { v: (c.uncovered ?? []).join(', ') })}><TriangleAlert size={10} /> {t("wrong name")}</span>{/if}
				</span>
			</td>
			<td data-label={t("Status")}><span title={c.last_error ?? ''}><State value={c.status} /></span></td>
			<td data-label={t("Used by")} class="text-xs muted">{c.used_by.map((u) => u.name).join(', ') || '—'}</td>
			<td data-label={t("Auto-renew")}>{#if c.kind === 'letsencrypt'}<input type="checkbox" class="checkbox" checked={c.auto_renew} onchange={() => autoRenew(c)} />{:else}—{/if}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Recreate")} disabled={session.readOnly} onclick={() => recreate([c])}><RefreshCcw size={14} /></button>
				{#if c.kind === 'letsencrypt'}<button class="btn btn-ghost btn-icon btn-sm" title={t("Renew now")} onclick={() => renew(c)}><RotateCw size={14} /></button>{/if}
				<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(c)}><Trash2 size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open={issueOpen} title={t("Issue a Let's Encrypt certificate")}>
	<form id="if" class="space-y-4" onsubmit={issue}>
		<div>
			<label class="label" for="cd">{t("Domains")}</label>
			<textarea id="cd" class="textarea mono" rows="3" bind:value={f.domains} placeholder={'example.com\n*.example.com'} required></textarea>
		</div>
		<div>
			<label class="label" for="cn">{t("Name (optional)")}</label>
			<input id="cn" class="input" bind:value={f.name} placeholder={t("example-com")} />
		</div>
		<div>
			<label class="label" for="cc">{t("Challenge")}</label>
			<select id="cc" class="select" bind:value={f.challenge}>
				<option value="http01" disabled={domains.some((d) => d.startsWith('*.'))}>{t("HTTP-01 — domains already point to this server")}</option>
				<option value="dns01" disabled={!cfs.length}>{t("DNS-01 — via Cloudflare (needed for wildcards)")}</option>
			</select>
		</div>
		{#if f.challenge === 'dns01'}
			<div>
				<label class="label" for="ca">{t("Cloudflare account")}</label>
				<select id="ca" class="select" bind:value={f.cf_config_id}>{#each cfs as c (c.id)}<option value={c.id}>{c.label}</option>{/each}</select>
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (issueOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="if" disabled={!domains.length}>{t("Issue")}</button>
	{/snippet}
</Modal>

<Modal bind:open={importOpen} title={t("Import a certificate")} size="lg">
	<form id="imf" class="space-y-4" onsubmit={doImport}>
		<div>
			<label class="label" for="in">{t("Name")}</label>
			<input id="in" class="input" bind:value={imp.name} placeholder={t("my-cert")} pattern="[a-z0-9\-]+" required />
		</div>
		<div>
			<div class="flex items-center justify-between"><label class="label" for="ic">{t("Certificate (full chain, PEM)")}</label><input type="file" class="text-xs" accept=".pem,.crt,.cer" onchange={(e) => readFile(e, 'cert_pem')} /></div>
			<textarea id="ic" class="textarea mono" rows="6" bind:value={imp.cert_pem} placeholder={t("-----BEGIN CERTIFICATE-----")} required></textarea>
		</div>
		<div>
			<div class="flex items-center justify-between"><label class="label" for="ik">{t("Private key (PEM)")}</label><input type="file" class="text-xs" accept=".pem,.key" onchange={(e) => readFile(e, 'key_pem')} /></div>
			<textarea id="ik" class="textarea mono" rows="6" bind:value={imp.key_pem} placeholder={t("-----BEGIN PRIVATE KEY-----")} required></textarea>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (importOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="imf">{t("Import")}</button>
	{/snippet}
</Modal>

<CertRecreate bind:open={recreateOpen} certs={recreateList} ondone={afterRecreate} />
