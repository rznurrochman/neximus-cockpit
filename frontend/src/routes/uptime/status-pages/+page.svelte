<script lang="ts">
	// Phase 12 F2: public status pages (admin). The page itself is served by the panel at /status/<slug>, without login,
	// and can get its own domain (Let's Encrypt). Only labels and states are public — never addresses or errors.
	import DataTable, { type Col } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { UptimeMonitor, StatusPage, StatusPageEntry } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import { statusPill, statusLabel } from '#lib/uptime.ts';
	import { Plus, Globe, Pencil, Trash2, ExternalLink, Link2, Unlink, ArrowUp, ArrowDown, X, PanelsTopLeft } from '@lucide/svelte';

	let list = $state<StatusPage[] | null>(null);
	let monitors = $state<UptimeMonitor[]>([]);
	let open = $state(false);
	let editing = $state<StatusPage | null>(null);
	let f = $state({ title: '', slug: '', description: '', public: true, entries: [] as StatusPageEntry[] });
	let pick = $state('');
	let error = $state('');
	let busy = $state(false);

	async function load() {
		try {
			[list, monitors] = await Promise.all([api.statusPages.list(), api.uptime.list()]);
		} catch (e) {
			toasts.error(e);
			list ??= [];
		}
	}
	onMount(load);

	const byId = $derived(new Map(monitors.map((m) => [m.id, m])));
	const slugify = (s: string) =>
		s
			.toLowerCase()
			.normalize('NFKD')
			.replace(/[^a-z0-9]+/g, '-')
			.replace(/^-+|-+$/g, '')
			.slice(0, 40);
	let slugTouched = false;

	function start(p: StatusPage | null) {
		editing = p;
		error = '';
		slugTouched = !!p;
		f = p ? { title: p.title, slug: p.slug, description: p.description ?? '', public: p.public, entries: p.entries.map((e) => ({ ...e })) } : { title: '', slug: '', description: '', public: true, entries: [] };
		open = true;
	}
	function add() {
		const m = byId.get(Number(pick));
		if (!m || f.entries.some((e) => e.monitor_id === m.id)) return;
		f.entries = [...f.entries, { monitor_id: m.id, label: m.resource_name ?? m.name }];
		pick = '';
	}
	function move(i: number, d: number) {
		const e = [...f.entries];
		const j = i + d;
		if (j < 0 || j >= e.length) return;
		[e[i], e[j]] = [e[j], e[i]];
		f.entries = e;
	}
	async function save(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		const body = { title: f.title.trim(), slug: f.slug.trim(), description: f.description.trim() || null, public: f.public, entries: f.entries.map((x) => ({ monitor_id: x.monitor_id, label: x.label.trim() })) };
		try {
			if (editing) await api.statusPages.update(editing.id, body);
			else await api.statusPages.create(body);
			open = false;
			toasts.ok(t('Status page saved'));
			load();
		} catch (err) {
			error = errorText(err);
		} finally {
			busy = false;
		}
	}
	async function remove(p: StatusPage) {
		if (!(await dialogs.confirm({ title: t('Delete {name}?', { name: p.title }), body: p.domain ? t('Its domain {d} is removed from nginx too.', { d: p.domain }) : '', confirm: t('Delete'), danger: true }))) return;
		try {
			await api.statusPages.remove(p.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function bind(p: StatusPage) {
		const d = await dialogs.prompt({
			title: t('Domain for {name}', { name: p.title }),
			label: t('Domain (its DNS A/AAAA record must point to this server first)'),
			placeholder: 'status.example.com',
			confirm: t('Connect')
		});
		if (!d?.trim()) return;
		await runJob(() => api.statusPages.bindDomain(p.id, d.trim().toLowerCase()), t('Status page domain {d}', { d: d.trim() }));
		load();
	}
	async function unbind(p: StatusPage) {
		if (!(await dialogs.confirm({ title: t('Remove {d}?', { d: p.domain ?? '' }), body: t('The page stays available on the panel address.'), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.statusPages.unbindDomain(p.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	const pageUrl = (p: StatusPage) => p.url ?? `${location.origin}/status/${p.slug}`;

	const columns: Col<StatusPage>[] = [
		{ key: 'title', label: t('Title'), sort: (p) => p.title },
		{ key: 'url', label: t('Address'), sort: (p) => p.domain ?? p.slug },
		{ key: 'monitors', label: t('Monitors'), sort: (p) => p.entries.length },
		{ key: 'public', label: t('Public'), sort: (p) => p.public },
		{ key: 'actions', label: '' }
	];
</script>

<svelte:head><title>{t('Status pages · Cockpit')}</title></svelte:head>

<PageHeader title={t('Status pages')} subtitle={t('Public pages showing whether your services are up')}>
	{#snippet actions()}<button class="btn btn-primary" onclick={() => start(null)} disabled={session.readOnly}><Plus size={15} /> {t('New status page')}</button>{/snippet}
</PageHeader>

<div class="card">
	<DataTable key="status-pages" rows={list} rowId={(p) => p.id} {columns} search={(p) => [p.title, p.slug, p.domain]} placeholder={t('Search title, domain')}>
		{#snippet empty()}
			<Empty icon={PanelsTopLeft} title={t('No status pages')} text={t('Choose which monitors are shown; visitors see only names and states, never addresses or errors.')}>
				<button class="btn btn-primary" onclick={() => start(null)}><Plus size={15} /> {t('New status page')}</button>
			</Empty>
		{/snippet}
		{#snippet row(p)}
			<td data-label={t('Title')} class="font-medium">{p.title}</td>
			<td data-label={t('Address')} class="max-w-xs">
				<div class="flex items-center gap-1">
					<a class="link truncate font-mono text-[12px]" href={pageUrl(p)} target="_blank" rel="noreferrer noopener">{pageUrl(p)}</a>
					<CopyButton text={pageUrl(p)} />
				</div>
				{#if p.domain}<span class="pill pill-green mt-0.5"><Globe size={11} /> {p.domain}</span>{/if}
			</td>
			<td data-label={t('Monitors')}>
				<div class="flex flex-wrap gap-1">
					{#each p.entries.slice(0, 4) as e (e.monitor_id)}
						{@const m = byId.get(e.monitor_id)}
						<span class="pill pill-dot {m ? statusPill(m.status) : 'pill-zinc'}" title={m ? statusLabel(m.status) : ''}>{e.label}</span>
					{/each}
					{#if p.entries.length > 4}<span class="pill pill-zinc">+{p.entries.length - 4}</span>{/if}
				</div>
			</td>
			<td data-label={t('Public')}>{#if p.public}<span class="pill pill-green">{t('Public')}</span>{:else}<span class="pill pill-zinc">{t('Hidden')}</span>{/if}</td>
			<td class="whitespace-nowrap text-right">
				<a class="btn btn-ghost btn-icon btn-sm" href={pageUrl(p)} target="_blank" rel="noreferrer noopener" title={t('Open')} aria-label={t('Open')}><ExternalLink size={14} /></a>
				{#if p.domain}
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Remove domain')} aria-label={t('Remove domain')} disabled={session.readOnly} onclick={() => unbind(p)}><Unlink size={14} /></button>
				{:else}
					<button class="btn btn-ghost btn-icon btn-sm" title={t('Connect a domain')} aria-label={t('Connect a domain')} disabled={session.readOnly} onclick={() => bind(p)}><Link2 size={14} /></button>
				{/if}
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Edit')} aria-label={t('Edit')} disabled={session.readOnly} onclick={() => start(p)}><Pencil size={14} /></button>
				<button class="btn btn-ghost btn-icon btn-sm" title={t('Delete')} aria-label={t('Delete')} disabled={session.readOnly} onclick={() => remove(p)}><Trash2 size={14} /></button>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={editing ? t('Edit status page') : t('New status page')} size="lg">
	<form id="sp-form" class="space-y-3" onsubmit={save}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="spt">{t('Title')}</label>
				<input id="spt" class="input" bind:value={f.title} maxlength="100" required oninput={() => !slugTouched && (f.slug = slugify(f.title))} />
			</div>
			<div>
				<label class="label" for="sps">{t('Address name (slug)')}</label>
				<input id="sps" class="input font-mono" bind:value={f.slug} required pattern="[a-z0-9][a-z0-9\-]*" maxlength="40" oninput={() => (slugTouched = true)} />
				<p class="hint font-mono">/status/{f.slug || '…'}</p>
			</div>
		</div>
		<div>
			<label class="label" for="spd">{t('Description (optional)')}</label>
			<textarea id="spd" class="textarea" rows="2" maxlength="500" bind:value={f.description}></textarea>
		</div>
		<div>
			<span class="label">{t('Monitors shown')}</span>
			<ul class="space-y-1.5">
				{#each f.entries as e, i (e.monitor_id)}
					{@const m = byId.get(e.monitor_id)}
					<li class="flex items-center gap-2">
						<span class="pill pill-dot {m ? statusPill(m.status) : 'pill-zinc'} shrink-0" title={m?.name ?? ''}>{m?.name ?? `#${e.monitor_id}`}</span>
						<input class="input h-8 min-w-0 flex-1" bind:value={e.label} maxlength="100" aria-label={t('Label shown to visitors')} required />
						<button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label={t('Move up')} onclick={() => move(i, -1)}><ArrowUp size={14} /></button>
						<button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label={t('Move down')} onclick={() => move(i, 1)}><ArrowDown size={14} /></button>
						<button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label={t('Remove')} onclick={() => (f.entries = f.entries.filter((x) => x.monitor_id !== e.monitor_id))}><X size={14} /></button>
					</li>
				{:else}
					<li class="text-[13px] muted">{t('No monitors yet.')}</li>
				{/each}
			</ul>
			<div class="mt-2 flex gap-2">
				<select class="select min-w-0 flex-1" bind:value={pick} aria-label={t('Add a monitor')}>
					<option value="">{t('Add a monitor…')}</option>
					{#each monitors.filter((m) => !f.entries.some((e) => e.monitor_id === m.id)) as m (m.id)}<option value={String(m.id)}>{m.name}</option>{/each}
				</select>
				<button type="button" class="btn" onclick={add} disabled={!pick}><Plus size={14} /> {t('Add')}</button>
			</div>
			<p class="hint mt-1">{t('Visitors see the label and the state only.')}</p>
		</div>
		<Toggle bind:checked={f.public} label={t('Public')} hint={t('Off = the page answers 404.')} />
		{#if error}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{error}</div>{/if}
	</form>
	{#snippet footer()}
		<button class="btn" type="button" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="sp-form" disabled={busy}>{t('Save')}</button>
	{/snippet}
</Modal>
