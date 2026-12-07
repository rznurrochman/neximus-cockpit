<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { MailDomain } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import MailTlsCard from '#lib/components/MailTlsCard.svelte';
	import WebmailCard from '#lib/components/WebmailCard.svelte';
	import type { WebmailOverview } from '#lib/types.ts';
	import { session } from '#lib/session.svelte.ts';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, isShared, sharedFilter } from '#lib/access.ts';
	import { Plus, Mail, Trash2, ChevronRight, Check, X, MailOpen, ArrowRightLeft } from '@lucide/svelte';
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);

	let data = $state<{ installed: boolean; domains: MailDomain[] } | null>(null);
	let open = $state(false);
	let f = $state({ domain: '', quota_mb: 10240, mailbox_quota_mb: 5120 });

	async function load() {
		try {
			data = await api.mail.overview();
		} catch (e) {
			toasts.error(e);
			data = { installed: false, domains: [] };
		}
	}
	let wm = $state<WebmailOverview | null>(null);
	async function loadWebmail() {
		try {
			wm = await api.mail.webmail();
		} catch {
			wm = { installed: false, running: false, version: null, checks: null, managesieve: false, domains: [], candidates: [], roundcube: null };
		}
	}
	/** webmail URL of a mail domain, when one is bound */
	const webmailOf = (domain: string) => wm?.domains.find((x) => x.mail_domain === domain && x.enabled)?.url ?? null;
	onMount(() => {
		load();
		loadWebmail();
	});

	async function add(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.mail.addDomain({ domain: f.domain.trim().toLowerCase(), quota_mb: Number(f.quota_mb), mailbox_quota_mb: Number(f.mailbox_quota_mb), active: true });
			open = false;
			f.domain = '';
			toasts.ok(t('Mail domain added. Publish its DNS records next.'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function remove(d: MailDomain) {
		if (!(await dialogs.confirm({ title: t("Delete mail domain {domain}?", { domain: d.domain }), body: t("{mailboxes} mailboxes and {aliases} aliases stop receiving mail.", { mailboxes: d.mailboxes, aliases: d.aliases }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.mail.removeDomain(d.domain);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const dnsOk = (d: MailDomain) => !!d.dns && d.dns.mx && d.dns.spf && d.dns.dkim && d.dns.dmarc;
	const columns: Col<MailDomain>[] = [
		{ key: 'domain', label: t('Domain'), sort: (d) => d.domain },
		{ key: 'mailboxes', label: t('Mailboxes'), sort: (d) => d.mailboxes },
		{ key: 'aliases', label: t('Aliases'), sort: (d) => d.aliases },
		{ key: 'dns', label: t('DNS'), sort: (d) => (d.dns ? Number(d.dns.mx) + Number(d.dns.spf) + Number(d.dns.dkim) + Number(d.dns.dmarc) : null) },
		{ key: 'active', label: t('Status'), sort: (d) => d.active },
		{ key: 'owner', label: t('Owner'), sort: (d) => d.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<MailDomain>[] = $derived([
		...((data?.domains ?? []).some((d) => isShared(d)) ? [sharedFilter<MailDomain>()] : []),
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Active'), test: (d) => d.active },
				{ value: 'off', label: t('Disabled'), test: (d) => !d.active }
			]
		},
		{
			key: 'dns',
			label: t('DNS'),
			options: [
				{ value: 'ok', label: t('complete'), test: dnsOk },
				{ value: 'missing', label: t('records missing'), test: (d) => !!d.dns && !dnsOk(d) }
			]
		}
	]);
	const bulk: BulkAction<MailDomain>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: MailDomain[]) => {
							transferItems = rows.map((d) => ({ type: 'mail_domain' as const, id: d.domain, name: d.domain, owner: d.owner }));
							transferOpen = true;
						}
					}
				]
			: []),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (d) => d.domain, confirm: true, skip: (d) => (allowed(d, 'owner') ? null : t('your role does not allow this')), run: (d) => api.mail.removeDomain(d.domain) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Mail · Cockpit")}</title></svelte:head>

<PageHeader title={t("Mail")} subtitle={t("Postfix + Dovecot domains, mailboxes and aliases")}>
	{#snippet actions()}{#if data?.installed}<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Add domain")}</button>{/if}{/snippet}
</PageHeader>

{#if session.isAdmin && data?.installed}<MailTlsCard />{/if}
{#if data?.installed}<WebmailCard {wm} onreload={loadWebmail} />{/if}

<div class="card">
	{#if data === null}
		<Loading />
	{:else if !data.installed}
		<Empty icon={Mail} title={t("Mail server not installed")} text={t("Postfix and Dovecot were not found on this server.")} />
	{:else if !data.domains.length}
		<Empty icon={Mail} title={t("No mail domains")}><button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("Add domain")}</button></Empty>
	{:else}
		<DataTable
			key="mail-domains"
			rows={data.domains}
			rowId={(d) => d.domain}
			{columns}
			{filters}
			{bulk}
			search={(d) => [d.domain, d.owner]}
			placeholder={t("Search domain or owner")}
		>
			{#snippet row(d)}
				<td data-label={t("Domain")}><a href="/mail/{encodeURIComponent(d.domain)}" class="font-medium link">{d.domain}</a><RoleBadge item={d} owner={d.owner} compact /></td>
				<td data-label={t("Mailboxes")}>{d.mailboxes}</td>
				<td data-label={t("Aliases")}>{d.aliases}</td>
				<td data-label={t("DNS")}>
					{#if d.dns}
						<span class="flex flex-wrap gap-1">
							{#each [['MX', d.dns.mx], ['SPF', d.dns.spf], ['DKIM', d.dns.dkim], ['DMARC', d.dns.dmarc]] as [l, ok] (l)}
								<span class="pill {ok ? 'pill-green' : 'pill-amber'}">{#if ok}<Check size={10} />{:else}<X size={10} />{/if}{l}</span>
							{/each}
						</span>
					{:else}<a class="link text-xs" href="/mail/{encodeURIComponent(d.domain)}">{t("Check records")}</a>{/if}
				</td>
				<td data-label={t("Status")}><span class="pill pill-dot {d.active ? 'pill-green' : 'pill-zinc'}">{d.active ? t('Active') : t('Disabled')}</span></td>
				<td data-label={t("Owner")} class="muted">{d.owner}</td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if webmailOf(d.domain)}<a class="btn btn-ghost btn-icon btn-sm" href={webmailOf(d.domain)} target="_blank" rel="noopener noreferrer" title={t("Open webmail")}><MailOpen size={14} /></a>{/if}
					{#if allowed(d, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(d)}><Trash2 size={14} /></button>{/if}
					<a class="btn btn-ghost btn-icon btn-sm" href="/mail/{encodeURIComponent(d.domain)}" title={t("Open")}><ChevronRight size={16} /></a>
				</td>
			{/snippet}
		</DataTable>
	{/if}
</div>

<Modal bind:open title={t("Add mail domain")}>
	<form id="md" class="space-y-4" onsubmit={add}>
		<div><label class="label" for="dd">{t("Domain")}</label><input id="dd" class="input mono" bind:value={f.domain} placeholder={t("example.com")} required /></div>
		<div class="grid grid-cols-2 gap-3">
			<div><label class="label" for="dq">{t("Domain quota (MB)")}</label><input id="dq" class="input" type="number" min="0" bind:value={f.quota_mb} /></div>
			<div><label class="label" for="mq">{t("Default mailbox quota (MB)")}</label><input id="mq" class="input" type="number" min="0" bind:value={f.mailbox_quota_mb} /></div>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="md">{t("Add")}</button>
	{/snippet}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
