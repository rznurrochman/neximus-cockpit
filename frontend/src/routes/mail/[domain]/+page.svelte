<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { Mailbox, MailAlias, MailDnsRecord, Dkim } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import Meter from '#lib/components/Meter.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog from '#lib/components/share/TransferDialog.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import { allowed, deniedHint } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { MailDomain } from '#lib/types.ts';
	import { Plus, Inbox, Forward, Pencil, Trash2, KeyRound, Power, PowerOff, MailOpen, ArrowRightLeft } from '@lucide/svelte';

	const domain = $derived(decodeURIComponent(page.params.domain ?? ''));
	let tab = $state<'mailboxes' | 'aliases' | 'dns' | 'access'>('mailboxes');
	// phase 9: the domain row (owner, my access) from the overview
	let info = $state<MailDomain | null>(null);
	let transferOpen = $state(false);
	const canOperate = $derived(allowed(info, 'operator'));
	const canManage = $derived(allowed(info, 'manager'));
	const canOwn = $derived(allowed(info, 'owner'));
	let boxes = $state<Mailbox[] | null>(null);
	let aliases = $state<MailAlias[] | null>(null);
	let dns = $state<MailDnsRecord[] | null>(null);

	let boxOpen = $state(false);
	let editingBox = $state<Mailbox | null>(null);
	let b = $state({ local: '', password: '', full_name: '', quota_mb: 5120, active: true });
	let aliasOpen = $state(false);
	let editingAlias = $state<MailAlias | null>(null);
	let a = $state({ local: '', goto: '', active: true });

	async function load() {
		try {
			[boxes, aliases] = await Promise.all([api.mail.mailboxes(domain), api.mail.aliases(domain)]);
		} catch (e) {
			toasts.error(e);
			boxes ??= [];
			aliases ??= [];
		}
	}
	/** webmail.<domain> URL when webmail is bound to this mail domain */
	let webmailUrl = $state<string | null>(null);
	onMount(() => {
		load();
		api.mail.overview().then((o) => (info = o.domains.find((d) => d.domain === domain) ?? null)).catch(() => {});
		api.mail
			.webmail()
			.then((w) => (webmailUrl = w.domains.find((x) => x.mail_domain === domain && x.enabled)?.url ?? null))
			.catch(() => {});
	});
	let dkim = $state<Dkim | null>(null);
	function loadDns() {
		dns = [];
		api.mail.dkim(domain).then((d) => (dkim = d)).catch(() => (dkim = { selector: 'default', public_record: null, exists: false }));
	}
	$effect(() => {
		if (tab === 'dns' && dns === null) loadDns();
	});
	// phase 12 (F7): the email DNS wizard replaces the old record table
	let wizardKey = $state(0);
	async function genDkim() {
		const force = !!dkim?.exists;
		if (force && !(await dialogs.confirm({ title: t('Replace the DKIM key?'), body: t('Mail signed with the old key fails DKIM checks until the new DNS record is published.'), confirm: t('Replace'), danger: true }))) return;
		try {
			dkim = await api.mail.generateDkim(domain, force);
			toasts.ok(t('DKIM key ready. Publish its DNS record.'));
			dns = null;
			loadDns();
			wizardKey++;
		} catch (e) {
			toasts.error(e);
		}
	}

	function genPassword() {
		const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
		b.password = Array.from(crypto.getRandomValues(new Uint8Array(14)), (x) => set[x % set.length]).join('');
	}
	function startBox(m: Mailbox | null) {
		editingBox = m;
		b = { local: m ? m.address.split('@')[0] : '', password: '', full_name: m?.full_name ?? '', quota_mb: m?.quota_mb ?? 5120, active: m?.active ?? true };
		if (!m) genPassword();
		boxOpen = true;
	}
	async function saveBox(e: SubmitEvent) {
		e.preventDefault();
		try {
			if (editingBox) await api.mail.updateMailbox(editingBox.address, { password: b.password || undefined, full_name: b.full_name, quota_mb: Number(b.quota_mb), active: b.active });
			else await api.mail.addMailbox({ address: `${b.local.trim().toLowerCase()}@${domain}`, password: b.password, full_name: b.full_name, quota_mb: Number(b.quota_mb), active: b.active });
			boxOpen = false;
			toasts.ok(t('Mailbox saved'));
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function removeBox(m: Mailbox) {
		if (!(await dialogs.confirm({ title: t("Delete {address}?", { address: m.address }), body: t('Its stored mail is deleted.'), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.mail.removeMailbox(m.address);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function startAlias(x: MailAlias | null) {
		editingAlias = x;
		a = { local: x ? x.address.split('@')[0] : '', goto: x?.goto.join('\n') ?? '', active: x?.active ?? true };
		aliasOpen = true;
	}
	async function saveAlias(e: SubmitEvent) {
		e.preventDefault();
		const goto = a.goto.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
		try {
			if (editingAlias) await api.mail.updateAlias(editingAlias.address, { goto, active: a.active });
			else await api.mail.addAlias({ address: `${a.local.trim().toLowerCase()}@${domain}`, goto, active: a.active });
			aliasOpen = false;
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function removeAlias(x: MailAlias) {
		if (!(await dialogs.confirm({ title: t("Delete alias {address}?", { address: x.address }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.mail.removeAlias(x.address);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const activeFilter = <X extends { active: boolean }>(): Filter<X>[] => [
		{
			key: 'status',
			label: t('Status'),
			options: [
				{ value: 'on', label: t('Active'), test: (x) => x.active },
				{ value: 'off', label: t('Disabled'), test: (x) => !x.active }
			]
		}
	];
	const usePct = (m: Mailbox) => (m.quota_mb ? m.used_bytes / (m.quota_mb * 1048576) : null);
	const boxColumns: Col<Mailbox>[] = [
		{ key: 'address', label: t('Address'), sort: (m) => m.address },
		{ key: 'name', label: t('Name'), sort: (m) => m.full_name },
		{ key: 'usage', label: t('Usage'), sort: (m) => m.used_bytes },
		{ key: 'active', label: t('Status'), sort: (m) => m.active },
		{ key: 'actions', label: '' }
	];
	const boxFilters: Filter<Mailbox>[] = [
		...activeFilter<Mailbox>(),
		{ key: 'usage', label: t('Usage'), options: [{ value: 'full', label: t('≥ 80 % of quota'), test: (m) => (usePct(m) ?? 0) >= 0.8 }] }
	];
	const setBox = (on: boolean): BulkAction<Mailbox> => ({
		label: on ? t('Enable') : t('Disable'),
		icon: on ? Power : PowerOff,
		danger: !on,
		run: async (rows) => {
			await runBulk(rows, { label: on ? t('Enable') : t('Disable'), name: (m) => m.address, confirm: !on, skip: () => (canOperate ? null : t('your role does not allow this')), run: (m) => api.mail.updateMailbox(m.address, { active: on }) });
			load();
		}
	});
	const boxBulk: BulkAction<Mailbox>[] = [
		setBox(true),
		setBox(false),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (m) => m.address, confirm: true, skip: () => (canManage ? null : t('your role does not allow this')), run: (m) => api.mail.removeMailbox(m.address) });
				load();
			}
		}
	];
	const aliasColumns: Col<MailAlias>[] = [
		{ key: 'address', label: t('Address'), sort: (x) => x.address },
		{ key: 'goto', label: t('Forwards to'), sort: (x) => x.goto.join(',') },
		{ key: 'active', label: t('Status'), sort: (x) => x.active },
		{ key: 'actions', label: '' }
	];
	const aliasBulk: BulkAction<MailAlias>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (x) => x.address, confirm: true, skip: () => (canOperate ? null : t('your role does not allow this')), run: (x) => api.mail.removeAlias(x.address) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{domain} {t("· Mail · Cockpit")}</title></svelte:head>

<PageHeader title={domain} subtitle={info?.owner ? t("Mail domain · owner {owner}", { owner: info.owner }) : t("Mail domain")} back="/mail">
	{#snippet actions()}
		<RoleBadge item={info} owner={info?.owner} />
		<LeaveShare item={info} type="mail_domain" id={domain} name={domain} back="/mail" />
		{#if webmailUrl}<a class="btn" href={webmailUrl} target="_blank" rel="noopener noreferrer"><MailOpen size={15} /> {t("Open webmail")}</a>{/if}
		{#if session.isAdmin && !session.readOnly && info}<button class="btn" onclick={() => (transferOpen = true)}><ArrowRightLeft size={15} /> {t("Transfer owner")}</button>{/if}
		{#if tab === 'aliases'}<button class="btn btn-primary" disabled={!canOperate} title={deniedHint(info, 'operator')} onclick={() => startAlias(null)}><Plus size={15} /> {t("New alias")}</button>
		{:else if tab === 'mailboxes'}<button class="btn btn-primary" disabled={!canManage} title={deniedHint(info, 'manager')} onclick={() => startBox(null)}><Plus size={15} /> {t("New mailbox")}</button>{/if}
	{/snippet}
</PageHeader>

<div class="card">
	<div class="tabs px-2">
		<button class="tab {tab === 'mailboxes' ? 'tab-active' : ''}" onclick={() => (tab = 'mailboxes')}>{t("Mailboxes")}</button>
		<button class="tab {tab === 'aliases' ? 'tab-active' : ''}" onclick={() => (tab = 'aliases')}>{t("Aliases")}</button>
		<button class="tab {tab === 'dns' ? 'tab-active' : ''}" onclick={() => (tab = 'dns')}>{t("Email DNS")}</button>
		{#if canOwn && info}<button class="tab {tab === 'access' ? 'tab-active' : ''}" onclick={() => (tab = 'access')}>{t("Access")}</button>{/if}
	</div>
	{#if tab === 'mailboxes'}
		<DataTable
			key="mailboxes"
			rows={boxes}
			rowId={(m) => m.address}
			columns={boxColumns}
			filters={boxFilters}
			bulk={boxBulk}
			search={(m) => [m.address, m.full_name]}
			placeholder={t("Search address or name")}
			emptyTitle={t("No mailboxes")}
			emptyIcon={Inbox}
		>
			{#snippet row(m)}
				<td data-label={t("Address")} class="mono font-medium">{m.address}</td>
				<td data-label={t("Name")}>{m.full_name}</td>
				<td data-label={t("Usage")} class="min-w-[160px]">
					<div class="text-xs muted">{bytes(m.used_bytes)} / {m.quota_mb ? bytes(m.quota_mb * 1048576) : '∞'}</div>
					{#if m.quota_mb}<Meter pct={(m.used_bytes / (m.quota_mb * 1048576)) * 100} />{/if}
				</td>
				<td data-label={t("Status")}><span class="pill pill-dot {m.active ? 'pill-green' : 'pill-zinc'}">{m.active ? t('Active') : t('Disabled')}</span></td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if webmailUrl}<a class="btn btn-ghost btn-icon btn-sm" href="{webmailUrl}?login={encodeURIComponent(m.address)}" target="_blank" rel="noopener noreferrer" title={t("Open webmail")}><MailOpen size={14} /></a>{/if}
					{#if canOperate}<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => startBox(m)}><Pencil size={14} /></button>{/if}
					{#if canManage}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => removeBox(m)}><Trash2 size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
	{:else if tab === 'aliases'}
		<DataTable
			key="mail-aliases"
			rows={aliases}
			rowId={(x) => x.address}
			columns={aliasColumns}
			filters={activeFilter<MailAlias>()}
			bulk={aliasBulk}
			search={(x) => [x.address, ...x.goto]}
			placeholder={t("Search address or target")}
			emptyTitle={t("No aliases")}
			emptyText={t("Forward an address to one or more mailboxes.")}
			emptyIcon={Forward}
		>
			{#snippet row(x)}
				<td data-label={t("Address")} class="mono font-medium">{x.address}</td>
				<td data-label={t("Forwards to")} class="mono text-[12px]">{x.goto.join(', ')}</td>
				<td data-label={t("Status")}><span class="pill pill-dot {x.active ? 'pill-green' : 'pill-zinc'}">{x.active ? t('Active') : t('Disabled')}</span></td>
				<td class="cell-actions text-right whitespace-nowrap">
					{#if canOperate}<button class="btn btn-ghost btn-icon btn-sm" title={t("Edit")} onclick={() => startAlias(x)}><Pencil size={14} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => removeAlias(x)}><Trash2 size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
	{:else if tab === 'access'}
		{#if info}<div class="p-4"><AccessPanel type="mail_domain" id={domain} name={domain} owner={info.owner} canManage={canOwn} /></div>{/if}
	{:else}
		{#if dns === null}<Loading />
		{:else}
			<div class="m-4 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
				<div class="mb-2 flex flex-wrap items-center gap-2">
					<KeyRound size={15} class="text-zinc-400" />
					<span class="text-[13px] font-medium">DKIM</span>
					{#if dkim?.exists}<span class="pill pill-green">{t('Key present')} · {dkim.selector}</span>{:else if dkim}<span class="pill pill-amber">{t('No key')}</span>{/if}
					<button class="btn btn-sm ml-auto" disabled={!canManage} title={deniedHint(info, 'manager')} onclick={genDkim}>{dkim?.exists ? t('Regenerate') : t('Generate key')}</button>
				</div>
				{#if dkim?.public_record}
					<div class="flex items-start gap-2"><code class="mono min-w-0 flex-1 text-[11.5px] break-all">{dkim.public_record}</code><CopyButton text={dkim.public_record} /></div>
				{/if}
			</div>
			<div class="px-4 pb-4">
				{#await import('#lib/components/dns/MailDnsWizard.svelte')}
					<Loading rows={3} />
				{:then m}
					{#key wizardKey}<m.default {domain} {canManage} />{/key}
				{/await}
			</div>
		{/if}
	{/if}
</div>

<Modal bind:open={boxOpen} title={editingBox ? t("Edit {address}", { address: editingBox.address }) : t('New mailbox')}>
	<form id="mb" class="space-y-4" onsubmit={saveBox}>
		{#if !editingBox}
			<div><label class="label" for="ml">{t("Address")}</label><div class="flex items-center gap-1"><input id="ml" class="input mono" bind:value={b.local} required /><span class="mono muted">@{domain}</span></div></div>
		{/if}
		<div><label class="label" for="mn">{t("Full name")}</label><input id="mn" class="input" bind:value={b.full_name} /></div>
		<div>
			<label class="label" for="mp">{editingBox ? t('New password (empty = keep)') : t('Password')}</label>
			<div class="flex gap-2"><input id="mp" class="input mono" bind:value={b.password} required={!editingBox} minlength="8" autocomplete="off" /><button type="button" class="btn" onclick={genPassword}>{t("Generate")}</button>{#if b.password}<CopyButton text={b.password} />{/if}</div>
		</div>
		<div><label class="label" for="mq">{t("Quota (MB, 0 = unlimited)")}</label><input id="mq" class="input" type="number" min="0" bind:value={b.quota_mb} /></div>
		<Toggle bind:checked={b.active} label={t("Active")} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (boxOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="mb">{t("Save")}</button>
	{/snippet}
</Modal>

<Modal bind:open={aliasOpen} title={editingAlias ? t("Edit {address}", { address: editingAlias.address }) : t('New alias')}>
	<form id="al" class="space-y-4" onsubmit={saveAlias}>
		{#if !editingAlias}
			<div><label class="label" for="al1">{t("Address")}</label><div class="flex items-center gap-1"><input id="al1" class="input mono" bind:value={a.local} required /><span class="mono muted">@{domain}</span></div></div>
		{/if}
		<div><label class="label" for="al2">{t("Forward to")}</label><textarea id="al2" class="textarea mono" rows="3" bind:value={a.goto} placeholder={t("someone@example.com")} required></textarea></div>
		<Toggle bind:checked={a.active} label={t("Active")} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (aliasOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="al">{t("Save")}</button>
	{/snippet}
</Modal>

{#if info}
	<TransferDialog bind:open={transferOpen} items={[{ type: 'mail_domain', id: domain, name: domain, owner: info.owner }]} ondone={() => api.mail.overview().then((o) => (info = o.domains.find((d) => d.domain === domain) ?? info)).catch(() => {})} />
{/if}
