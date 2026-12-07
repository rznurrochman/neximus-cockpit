<script lang="ts">
	// Mail operations (phase 12, F12): queue, spam history, deliverability, mailbox import, delivery log.
	// postfix, dovecot and rspamd are never restarted or reconfigured from here.
	import { t } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { Inbox, ShieldAlert, MailCheck, Import, ScrollText } from '@lucide/svelte';

	type Tab = 'queue' | 'spam' | 'deliverability' | 'delivery';
	const tabs = $derived(
		[
			{ k: 'queue' as Tab, l: t('Queue'), icon: Inbox },
			{ k: 'spam' as Tab, l: t('Spam'), icon: ShieldAlert },
			...(session.isAdmin ? [{ k: 'deliverability' as Tab, l: t('Deliverability'), icon: MailCheck }] : []),
			{ k: 'delivery' as Tab, l: t('Delivery log'), icon: ScrollText }
		]
	);
	const tab = $derived<Tab>(((t0) => (tabs.some((x) => x.k === t0) ? t0 : 'queue'))(page.url.searchParams.get('tab') as Tab));
	const address = $derived(page.url.searchParams.get('address') ?? '');
	function setTab(k: Tab) {
		const q = new URLSearchParams(page.url.search);
		q.set('tab', k);
		goto(`${page.url.pathname}?${q}`, { replaceState: true });
	}

	// mailbox import (admin or mail-domain Manager+)
	let impOpen = $state(false);
	let imp = $state({ mailbox: '', host: '', port: 993, security: 'ssl' as 'ssl' | 'starttls', username: '', password: '' });
	let domains = $state<string[]>([]);
	onMount(() => {
		api.mail
			.overview()
			.then((o) => (domains = o.domains.map((d) => d.domain)))
			.catch(() => {});
	});
	/** switch the default port with the security mode (a custom port stays) */
	function secChanged() {
		if (imp.security === 'ssl' && imp.port === 143) imp.port = 993;
		if (imp.security === 'starttls' && imp.port === 993) imp.port = 143;
	}
	async function startImport(e: SubmitEvent) {
		e.preventDefault();
		const body = { ...$state.snapshot(imp), mailbox: imp.mailbox.trim().toLowerCase(), host: imp.host.trim(), username: imp.username.trim(), port: Number(imp.port) };
		impOpen = false;
		imp.password = '';
		await runJob(() => api.mail.importMailbox(body), t('Import into {m}', { m: body.mailbox }));
	}
</script>

<svelte:head><title>{t('Mail operations · Cockpit')}</title></svelte:head>

<PageHeader title={t('Mail operations')} subtitle={t('Queue, spam, deliverability and delivery logs')}>
	{#snippet actions()}
		<button class="btn" disabled={session.readOnly} onclick={() => (impOpen = true)}><Import size={15} /> {t('Import mailbox')}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<div class="tabs px-2" role="tablist">
		{#each tabs as x (x.k)}
			{@const Icon = x.icon}
			<button class="tab {tab === x.k ? 'tab-active' : ''}" role="tab" aria-selected={tab === x.k} onclick={() => setTab(x.k)}><Icon size={13} class="mr-1 inline" />{x.l}</button>
		{/each}
	</div>
	{#if tab === 'queue'}
		{#await import('#lib/components/mailops/QueueTab.svelte')}<Loading />{:then m}<m.default />{/await}
	{:else if tab === 'spam'}
		{#await import('#lib/components/mailops/SpamTab.svelte')}<Loading />{:then m}<m.default />{/await}
	{:else if tab === 'deliverability'}
		{#await import('#lib/components/mailops/DeliverabilityTab.svelte')}<Loading />{:then m}<m.default />{/await}
	{:else}
		{#await import('#lib/components/mailops/DeliveryTab.svelte')}<Loading />{:then m}<m.default {address} />{/await}
	{/if}
</div>

<Modal bind:open={impOpen} title={t('Import a mailbox from another server')}>
	<form id="imp" class="space-y-4" onsubmit={startImport} autocomplete="off">
		<p class="text-[13px] muted">{t("Copies every folder of a remote IMAP account into a local mailbox, with dovecot's own IMAP client. Local mail is never deleted; running it again copies the messages again. The remote password is used once and not stored.")}</p>
		<div>
			<label class="label" for="imp-mb">{t('Local mailbox')}</label>
			<input id="imp-mb" class="input mono" type="email" list="imp-domains" bind:value={imp.mailbox} placeholder={`name@${domains[0] ?? 'example.com'}`} required />
			<datalist id="imp-domains">{#each domains as d (d)}<option value={`@${d}`}></option>{/each}</datalist>
		</div>
		<div class="grid grid-cols-[1fr_100px] gap-2">
			<div><label class="label" for="imp-host">{t('Remote IMAP server')}</label><input id="imp-host" class="input mono" bind:value={imp.host} placeholder="imap.example.com" required /></div>
			<div><label class="label" for="imp-port">{t('Port')}</label><input id="imp-port" class="input" type="number" min="1" max="65535" bind:value={imp.port} required /></div>
		</div>
		<div>
			<span class="label">{t('Security')}</span>
			<div class="flex gap-3 text-[13px]">
				<label class="flex items-center gap-1.5"><input type="radio" class="checkbox rounded-full" bind:group={imp.security} value="ssl" onchange={secChanged} /> SSL/TLS</label>
				<label class="flex items-center gap-1.5"><input type="radio" class="checkbox rounded-full" bind:group={imp.security} value="starttls" onchange={secChanged} /> STARTTLS</label>
			</div>
		</div>
		<div class="grid gap-2 sm:grid-cols-2">
			<div><label class="label" for="imp-user">{t('Remote username')}</label><input id="imp-user" class="input mono" bind:value={imp.username} autocomplete="off" required /></div>
			<div><label class="label" for="imp-pass">{t('Remote password')}</label><input id="imp-pass" class="input" type="password" bind:value={imp.password} autocomplete="new-password" required /></div>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (impOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="imp">{t('Start import')}</button>
	{/snippet}
</Modal>
