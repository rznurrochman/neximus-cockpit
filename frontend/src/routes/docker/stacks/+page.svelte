<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { Stack } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import State from '#lib/components/State.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk, jobStep } from '#lib/bulk.svelte.ts';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, deniedHint, isShared, sharedFilter } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import { Plus, Layers, Play, Square, RotateCw, Trash2, RefreshCw, Download, ArrowRightLeft } from '@lucide/svelte';

	let list = $state<Stack[] | null>(null);
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);
	const noRole = (need: 'operator' | 'manager' | 'owner') => (s: Stack) => (allowed(s, need) ? null : t('your role does not allow this'));
	let open = $state(false);
	let f = $state({ name: '', compose: 'services:\n  web:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:8080:80"\n', env: '', owner_id: undefined as number | undefined });

	async function load() {
		try {
			list = await api.docker.stacks();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);

	async function create(e: SubmitEvent) {
		e.preventDefault();
		try {
			const s = await api.docker.createStack({ name: f.name.trim(), compose: f.compose, env: f.env || undefined, owner_id: f.owner_id });
			open = false;
			await runJob(() => api.docker.stackAction(s.id, 'up'), t("Deploy {name}", { name: s.name }));
			goto(`/docker/stacks/${s.id}`);
		} catch (err) {
			toasts.error(err);
		}
	}
	const running = (s: Stack) => s.services.filter((x) => x.state === 'running').length;
	const columns: Col<Stack>[] = [
		{ key: 'name', label: t('Name'), sort: (s) => s.name },
		{ key: 'status', label: t('State'), sort: (s) => s.status },
		{ key: 'services', label: t('Services'), sort: (s) => running(s) * 1000 + s.services.length },
		{ key: 'owner', label: t('Owner'), sort: (s) => s.owner },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Stack>[] = $derived([
		...((list ?? []).some((s) => isShared(s)) ? [sharedFilter<Stack>()] : []),
		{
			key: 'status',
			label: t('State'),
			options: [
				{ value: 'running', label: t('running'), test: (s) => s.services.length > 0 && running(s) === s.services.length },
				{ value: 'partial', label: t('partly running'), test: (s) => running(s) > 0 && running(s) < s.services.length },
				{ value: 'stopped', label: t('stopped'), test: (s) => running(s) === 0 }
			]
		},
		{
			key: 'kind',
			label: t('Kind'),
			options: [
				{ value: 'managed', label: t('managed'), test: (s) => !s.external },
				{ value: 'external', label: t('external'), test: (s) => !!s.external }
			]
		}
	]);
	// stack actions are jobs: run them one after another, waiting for each to end
	const stackJob = (s: Stack, a: 'up' | 'down' | 'restart' | 'pull' | 'start' | 'stop') => jobStep(() => api.docker.stackAction(s.id, a), `${s.name}: ${a}`);
	const jobAct = (a: 'up' | 'down' | 'restart' | 'pull' | 'start' | 'stop', label: string, icon: typeof Play, confirm = false): BulkAction<Stack> => ({
		label,
		icon,
		danger: confirm,
		run: async (rows) => {
			// restart: operator; up/down/pull (create, remove, new images): manager
			await runBulk(rows, { label, name: (s) => s.name, run: (s) => stackJob(s, a), confirm, skip: noRole(a === 'restart' || a === 'start' || a === 'stop' ? 'operator' : 'manager') });
			load();
		}
	});
	const bulk: BulkAction<Stack>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: Stack[]) => {
							transferItems = rows.map((s) => ({ type: 'stack' as const, id: s.id, name: s.name, owner: s.owner, owner_id: s.owner_id ?? null }));
							transferOpen = true;
						}
					}
				]
			: []),
		jobAct('up', t('Up'), Play),
		jobAct('down', t('Down'), Square, true),
		jobAct('restart', t('Restart'), RotateCw),
		jobAct('start', t('Start'), Play),
		jobAct('stop', t('Stop'), Square, true),
		jobAct('pull', t('Pull'), Download),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, {
					label: t('Delete'),
					name: (s) => s.name,
					confirm: true,
					skip: (s) => (s.external ? t('external') : noRole('owner')(s)),
					run: (s) => api.docker.removeStack(s.id)
				});
				load();
			}
		}
	];

	async function action(s: Stack, a: 'up' | 'down' | 'restart') {
		await runJob(() => api.docker.stackAction(s.id, a), `${s.name}: ${a}`);
		load();
	}
	async function remove(s: Stack) {
		const body = s.external ? t('Cockpit forgets this adopted stack; its folder is not deleted. Containers are stopped and removed (compose down).') : t('Containers are removed (compose down) and the stack folder is deleted. Named volumes stay.');
		if (!(await dialogs.confirm({ title: t("Delete stack {name}?", { name: s.name }), body, confirm: t('Delete'), danger: true }))) return;
		try {
			await api.docker.removeStack(s.id);
			toasts.ok(t('Stack deleted'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<svelte:head><title>{t("Stacks · Cockpit")}</title></svelte:head>

<PageHeader title={t("Stacks")} subtitle={t("Docker Compose applications")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("New stack")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="docker-stacks"
		rows={list}
		rowId={(s) => s.id}
		{columns}
		{filters}
		{bulk}
		search={(s) => [s.name, s.dir, s.owner, ...s.services.map((x) => x.name)]}
		placeholder={t("Search name, folder, service")}
	>
		{#snippet empty()}
			<Empty icon={Layers} title={t("No stacks")} text={t("Paste a docker-compose.yml to deploy a multi-container app.")}><button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("New stack")}</button></Empty>
		{/snippet}
		{#snippet row(s)}
			<td data-label={t("Name")}>
				<a href="/docker/stacks/{s.id}" class="flex items-center gap-2 font-medium link"><Layers size={14} class="text-accent-500" />{s.name}<RoleBadge item={s} owner={s.owner} compact /></a>
				<div class="mt-0.5 max-w-[260px] truncate text-xs mono muted" title={s.dir}>{s.dir}</div>
			</td>
			<td data-label={t("State")}>
				<State value={s.status} />
				{#if s.external}<span class="pill pill-violet ml-1" title={t("Adopted in place: Cockpit does not own the folder")}>{t("external")}</span>{/if}
			</td>
			<td data-label={t("Services")}>
				<div class="flex flex-wrap gap-1">
					{#each s.services as svc (svc.name)}
						<span class="inline-flex items-center gap-1 rounded border border-zinc-200 px-1.5 py-0.5 text-[11px] dark:border-zinc-800" title={svc.state || 'missing'}>
							<span class="h-1.5 w-1.5 rounded-full {svc.state === 'running' ? 'bg-emerald-500' : svc.state ? 'bg-zinc-400' : 'bg-red-500'}"></span>{svc.name}
						</span>
					{:else}<span class="muted">{t("No containers")}</span>{/each}
				</div>
			</td>
			<td data-label={t("Owner")} class="muted">{s.owner ?? '—'}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				{#if allowed(s, 'manager')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Up")} onclick={() => action(s, 'up')}><Play size={14} /></button>{/if}
				{#if allowed(s, 'operator')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Restart")} onclick={() => action(s, 'restart')}><RotateCw size={14} /></button>{/if}
				{#if allowed(s, 'manager')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Down")} onclick={() => action(s, 'down')}><Square size={14} /></button>{/if}
				{#if allowed(s, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(s)}><Trash2 size={14} /></button>{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={t("New stack")} size="xl">
	<form id="sf" class="space-y-4" onsubmit={create}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div><label class="label" for="sn">{t("Name")}</label><input id="sn" class="input mono" bind:value={f.name} pattern="[a-z0-9][a-z0-9_\-]*" required /></div>
			<OwnerSelect bind:value={f.owner_id} />
		</div>
		<div><span class="label">{t("docker-compose.yml")}</span><CodeEditor bind:value={f.compose} height="340px" /></div>
		<div><span class="label">{t(".env (optional)")}</span><CodeEditor bind:value={f.env} height="100px" placeholder={t("KEY=value")} /></div>
		<p class="hint">{t("Not allowed for non-admins: privileged, host network, devices, docker.sock, and bind mounts outside your home.")}</p>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="sf">{t("Create and deploy")}</button>
	{/snippet}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
