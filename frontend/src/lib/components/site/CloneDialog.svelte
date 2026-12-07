<script lang="ts">
	// Clone a website or create a staging copy (POST /api/websites/{id}/clone, owner/admin). Domains are typed each time
	// (owner decision); staging copies are always noindex; basic auth is optional.
	import { t } from '#lib/i18n.svelte.ts';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, runJob, jobs } from '#lib/ui.svelte.ts';
	import { domainList } from '#lib/format.ts';
	import type { CloneResult, Website } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Info } from '@lucide/svelte';

	let {
		open = $bindable(false),
		site,
		as = 'staging',
		wordpress = false,
		wpCli = null
	}: { open?: boolean; site: Website; as?: 'staging' | 'copy'; wordpress?: boolean; wpCli?: boolean | null } = $props();

	let name = $state('');
	let domains = $state('');
	let withDb = $state(true);
	let searchReplace = $state(true);
	let auth = $state(false);
	let user = $state('');
	let pass = $state('');
	let ssl = $state(false);
	let busy = $state(false);

	const staging = $derived(as === 'staging');
	const list = $derived(domainList(domains));
	const srBlocked = $derived(wordpress && wpCli === false);
	const app = $derived(site.kind === 'app');

	$effect(() => {
		if (open) {
			name = `${site.name}-${as === 'staging' ? 'staging' : 'copy'}`.slice(0, 50);
			domains = '';
			withDb = !app;
			searchReplace = !srBlocked;
			auth = false;
			user = '';
			pass = '';
			ssl = false;
		}
	});

	const nameOk = $derived(/^[a-z0-9][a-z0-9-]{0,49}$/.test(name));
	const authOk = $derived(!auth || (user.trim().length > 0 && pass.length >= 8));

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!nameOk || !list.length || !authOk) return;
		busy = true;
		let newId: number | null = null;
		const body: Record<string, unknown> = {
			name,
			domains: list,
			as,
			with_database: withDb,
			search_replace: searchReplace && !srBlocked,
			basic_auth: auth ? { user: user.trim(), password: pass } : null,
			ssl: ssl ? { issue: true } : null
		};
		open = false;
		const j = await runJob(async () => {
			const r = await api.websites.clone(site.id, body);
			newId = r.website_id;
			return r;
		}, staging ? t('Staging copy of {name}', { name: site.name }) : t('Copy of {name}', { name: site.name }));
		busy = false;
		if (j?.status === 'done') {
			const r = (j.result ?? {}) as Partial<CloneResult>;
			if (r.cert_job_id) jobs.watch(r.cert_job_id, t('Certificate for {domains}', { domains: list[0] }));
			const target = r.website_id ?? newId;
			if (target) goto(`/websites/${target}`);
		} else if (j) {
			toasts.push('error', t('Nothing was kept: the copy was removed again.'));
		}
	}
</script>

<Modal bind:open title={staging ? t('Create staging copy of {name}', { name: site.name }) : t('Clone {name}', { name: site.name })} size="lg">
	<form id="clone-f" class="space-y-4" onsubmit={submit}>
		<div class="flex gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 p-2.5 text-[13px] text-sky-800 dark:text-sky-200">
			<Info size={15} class="mt-0.5 shrink-0" />
			<div>
				{#if staging}
					{t('A full copy (files, database, settings) under new domains, marked as staging. Search engines are always told not to index it. Changes can be pushed back to production later.')}
				{:else}
					{t('A full, independent copy (files, database, settings) under new domains.')}
				{/if}
				{t('The copy counts against the quota of {owner}: one website and one database.', { owner: site.owner })}
			</div>
		</div>
		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="cl-n">{t('Name')}</label>
				<input id="cl-n" class="input mono" bind:value={name} required />
				{#if !nameOk}<p class="hint text-red-600 dark:text-red-400">{t('Lowercase, digits and -; folder and config name.')}</p>{/if}
			</div>
			<div class="sm:col-span-2">
				<label class="label" for="cl-d">{t('Domains')}</label>
				<textarea id="cl-d" class="textarea mono" rows="2" bind:value={domains} placeholder={staging ? `staging.${site.domains[0] ?? 'example.com'}` : 'copy.example.com'} required></textarea>
				<p class="hint">{t('Type the domains for the copy; point their DNS to this server first. Space, comma or one per line.')}</p>
			</div>
		</div>
		<div class="space-y-3">
			<Toggle bind:checked={withDb} disabled={app} label={t('Copy the database')} hint={app ? t('App sites keep their own data; only files are copied.') : t('When the site config names a panel database (WordPress, Laravel): a new database and user are created and the data is imported.')} />
			<Toggle bind:checked={searchReplace} disabled={srBlocked} label={t('Replace the site URL in the database')} hint={srBlocked ? t('WP-CLI is not installed on the server: ask an administrator to install it (WordPress tab), or turn this off.') : t('WordPress: wp search-replace of the old URL with the new one. Other sites: only the config files are rewritten.')} />
			<Toggle bind:checked={ssl} label={t("Issue a Let's Encrypt certificate")} hint={t('After the copy is live; DNS must already point here.')} />
			<Toggle bind:checked={auth} label={t('Password-protect the copy (basic auth)')} hint={t('Optional. Visitors need this user and password.')} />
			{#if auth}
				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="cl-u">{t('User')}</label>
						<input id="cl-u" class="input" bind:value={user} autocomplete="off" />
					</div>
					<div>
						<label class="label" for="cl-p">{t('Password')}</label>
						<input id="cl-p" class="input" type="password" bind:value={pass} autocomplete="new-password" minlength="8" />
						<p class="hint">{t('At least 8 characters. Stored hashed; it is not shown again.')}</p>
					</div>
				</div>
			{/if}
			{#if staging}<p class="text-xs muted">{t('noindex: always on for staging copies.')}</p>{/if}
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="clone-f" disabled={busy || !nameOk || !list.length || !authOk}>{staging ? t('Create staging') : t('Clone')}</button>
	{/snippet}
</Modal>
