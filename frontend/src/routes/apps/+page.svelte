<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, jobs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { AppDef, AppInstallResult } from '#lib/types.ts';
	import { defaultSsl, defaultDns, sslDnsBody } from '#lib/forms.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import SslDns from '#lib/components/SslDns.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import { Store, Globe, Layers, Download, KeyRound, Newspaper, Code, Activity, Workflow, GitBranch, Cloud, Database, Zap, Table, FolderOpen, SquareTerminal } from '@lucide/svelte';

	/** lucide icon names the API sends → components */
	const ICONS: Record<string, typeof Globe> = {
		newspaper: Newspaper, code: Code, activity: Activity, workflow: Workflow, 'git-branch': GitBranch, 'key-round': KeyRound,
		cloud: Cloud, database: Database, zap: Zap, table: Table, 'folder-open': FolderOpen, 'square-terminal': SquareTerminal
	};

	let apps = $state<AppDef[] | null>(null);
	let q = $state('');
	let cat = $state('');
	let open = $state(false);
	let app = $state<AppDef | null>(null);
	let values = $state<Record<string, string | number>>({});
	let domain = $state('');
	let owner = $state<number | undefined>(undefined);
	let ssl = $state(defaultSsl());
	let dns = $state(defaultDns());
	let busy = $state(false);
	let result = $state<AppInstallResult | null>(null);
	let resultOpen = $state(false);

	onMount(async () => {
		try {
			apps = await api.apps.list();
		} catch (e) {
			toasts.error(e);
			apps = [];
		}
	});

	const canStack = $derived(session.can('can_manage_docker'));
	const cats = $derived([...new Set((apps ?? []).map((a) => a.category))].sort());
	const shown = $derived(
		(apps ?? []).filter(
			(a) => (!cat || a.category === cat) && (!q || (a.name + ' ' + a.description).toLowerCase().includes(q.toLowerCase())) && (a.kind === 'site' || canStack)
		)
	);

	function start(a: AppDef) {
		app = a;
		values = Object.fromEntries(a.fields.map((f) => [f.key, f.default ?? '']));
		domain = '';
		ssl = defaultSsl();
		dns = defaultDns();
		owner = undefined;
		open = true;
	}

	async function install(e: SubmitEvent) {
		e.preventDefault();
		if (!app) return;
		busy = true;
		try {
			const r = await api.apps.install(app.id, { ...$state.snapshot(values), domain: domain.trim().toLowerCase(), owner_id: owner, ...sslDnsBody(ssl, dns) });
			open = false;
			result = r;
			if (r.credentials && Object.keys(r.credentials).length) resultOpen = true;
			const j = await jobs.watch(r.job_id, t('Install {name}', { name: app.name }));
			if (j.status === 'done') {
				toasts.ok(t('{name} installed', { name: app.name }));
				if (!resultOpen) {
					if (r.website_id) goto(`/websites/${r.website_id}`);
					else if (r.stack_id) goto(`/docker/stacks/${r.stack_id}`);
				}
			} else toasts.push('error', t('{title}: {error}', { title: app.name, error: j.error || t('failed') }));
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}

	const isUrl = (s: string) => /^(https?:)?\//.test(s);
	const isEmoji = (s: string) => !!s && s.length <= 4 && !/^[a-z0-9-]+$/i.test(s);
</script>

<svelte:head><title>{t('Apps')} · Cockpit</title></svelte:head>

<PageHeader title={t('Apps')} subtitle={t('Install a ready-made application with its domain, database and HTTPS in one step')} />

<div class="mb-3 flex flex-wrap items-center gap-2">
	<input class="input w-full sm:w-64" placeholder={t('Search')} bind:value={q} />
	<div class="flex flex-wrap gap-1">
		<button class="btn btn-sm {cat === '' ? 'btn-primary' : ''}" onclick={() => (cat = '')}>{t('All')}</button>
		{#each cats as c (c)}<button class="btn btn-sm {cat === c ? 'btn-primary' : ''}" onclick={() => (cat = c)}>{c}</button>{/each}
	</div>
</div>

{#if apps === null}
	<Loading />
{:else if !shown.length}
	<div class="card"><Empty icon={Store} title={t('No apps found')} /></div>
{:else}
	<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
		{#each shown as a (a.id)}
			<div class="card flex flex-col p-4">
				<div class="flex items-start gap-3">
					<div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-zinc-100 text-xl dark:bg-zinc-800">
						{#if isUrl(a.icon)}<img src={a.icon} alt="" class="h-7 w-7" />
						{:else if isEmoji(a.icon)}{a.icon}
						{:else if a.icon && ICONS[a.icon]}{@const Icon = ICONS[a.icon]}<Icon size={18} class="text-accent-500" />
						{:else if a.kind === 'site'}<Globe size={18} class="text-accent-500" />
						{:else}<Layers size={18} class="text-accent-500" />{/if}
					</div>
					<div class="min-w-0">
						<div class="font-medium">{a.name}</div>
						<div class="mt-0.5 flex flex-wrap gap-1">
							<span class="pill pill-zinc">{a.category}</span>
							<span class="pill {a.kind === 'site' ? 'pill-blue' : 'pill-violet'}">{a.kind === 'site' ? t('Website') : t('Docker stack')}</span>
						</div>
					</div>
				</div>
				<p class="mt-2 flex-1 text-[13px] muted">{a.description}</p>
				<div class="mt-3"><button class="btn btn-primary btn-sm" onclick={() => start(a)}><Download size={14} /> {t('Install')}</button></div>
			</div>
		{/each}
	</div>
{/if}

<Modal bind:open title={app ? t('Install {name}', { name: app.name }) : ''} size="lg">
	{#if app}
		<form id="af" class="space-y-4" onsubmit={install}>
			<div>
				<label class="label" for="ad">{t('Domain')}</label>
				<input id="ad" class="input mono" bind:value={domain} placeholder="app.example.com" required />
			</div>
			{#if app.fields.length}
				<div class="grid gap-3 sm:grid-cols-2">
					{#each app.fields as f (f.key)}
						<div>
							<label class="label" for="af-{f.key}">{f.label}{f.required ? ' *' : ''}</label>
							{#if f.type === 'select'}
								<select id="af-{f.key}" class="select" bind:value={values[f.key]} required={f.required}>
									{#each f.options ?? [] as o (o)}<option value={o}>{o}</option>{/each}
								</select>
							{:else}
								<input
									id="af-{f.key}"
									class="input {f.type === 'password' || f.type === 'domain' ? 'mono' : ''}"
									type={f.type === 'number' ? 'number' : f.type === 'password' ? 'text' : 'text'}
									autocomplete="off"
									bind:value={values[f.key]}
									required={f.required}
									placeholder={f.type === 'password' ? t('empty = generate') : ''}
								/>
							{/if}
						</div>
					{/each}
				</div>
			{/if}
			{#if session.isAdmin}<OwnerSelect bind:value={owner} />{/if}
			<SslDns bind:ssl bind:dns wildcard={false} />
		</form>
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="af" disabled={busy || !domain.trim()}>{t('Install')}</button>
	{/snippet}
</Modal>

<Modal bind:open={resultOpen} title={t('Save these credentials')} size="md">
	{#if result?.credentials}
		<p class="mb-3 flex items-center gap-2 text-[13px] text-amber-600 dark:text-amber-400"><KeyRound size={15} /> {t('They are shown only once. Store them in your password manager.')}</p>
		<div class="space-y-2">
			{#each Object.entries(result.credentials) as [k, v] (k)}
				<div class="flex items-center gap-2 rounded-md border border-zinc-200 px-3 py-2 dark:border-zinc-700">
					<span class="w-32 shrink-0 text-xs muted">{k}</span>
					<span class="mono min-w-0 flex-1 truncate text-[12.5px]">{v}</span>
					<CopyButton text={v} />
				</div>
			{/each}
		</div>
	{/if}
	{#snippet footer()}
		<button class="btn btn-primary" onclick={() => (resultOpen = false)}>{t('Done')}</button>
	{/snippet}
</Modal>
