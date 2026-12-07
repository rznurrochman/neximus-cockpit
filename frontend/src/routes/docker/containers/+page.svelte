<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { Container } from '#lib/types.ts';
	import { ago, bytes } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import State from '#lib/components/State.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, isShared, sharedFilter } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import { Plus, Box, Play, Square, RotateCw, Trash2, RefreshCw, Layers, X, Pause, Zap, ArrowRightLeft, FolderOpen } from '@lucide/svelte';

	let list = $state<Container[] | null>(null);
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);
	const noRole = (need: 'operator' | 'owner') => (c: Container) => (allowed(c, need) ? null : t('your role does not allow this'));
	let busyId = $state<string | null>(null);
	let open = $state(false);
	let creating = $state(false);

	type Row = { a: string; b: string; c?: string };
	let f = $state({
		name: '',
		image: '',
		restart: 'unless-stopped',
		cpus: '' as string | number,
		memory_mb: '' as string | number,
		command: '',
		network: '',
		ports: [{ a: '', b: '', c: 'tcp' }] as Row[],
		env: [{ a: '', b: '' }] as Row[],
		volumes: [] as Row[],
		owner_id: undefined as number | undefined
	});

	async function load() {
		try {
			list = await api.docker.containers();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		load();
		const timer = setInterval(load, 10000);
		return () => clearInterval(timer);
	});

	const running = $derived((list ?? []).filter((c) => c.state === 'running').length);

	const columns: Col<Container>[] = [
		{ key: 'name', label: t('Name'), sort: (c) => c.name },
		{ key: 'state', label: t('State'), sort: (c) => c.state },
		{ key: 'image', label: t('Image'), sort: (c) => c.image },
		{ key: 'ports', label: t('Ports'), sort: (c) => portText(c) },
		{ key: 'stack', label: t('Stack'), sort: (c) => c.stack },
		{ key: 'owner', label: t('Owner'), sort: (c) => c.owner },
		{ key: 'created', label: t('Created'), sort: (c) => c.created },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<Container>[] = $derived([
		...((list ?? []).some((c) => isShared(c)) ? [sharedFilter<Container>()] : []),
		{
			key: 'state',
			label: t('State'),
			options: [
				{ value: 'running', label: t('running'), test: (c) => c.state === 'running' },
				{ value: 'stopped', label: t('stopped'), test: (c) => c.state !== 'running' && c.state !== 'paused' },
				{ value: 'paused', label: t('paused'), test: (c) => c.state === 'paused' }
			]
		},
		{
			key: 'stack',
			label: t('Stack'),
			options: [
				{ value: 'stack', label: t('in a stack'), test: (c) => !!c.stack },
				{ value: 'none', label: t('standalone'), test: (c) => !c.stack }
			]
		}
	]);
	type A = 'start' | 'stop' | 'restart' | 'kill' | 'pause' | 'unpause';
	const bulkAct = (a: A, label: string, icon: typeof Play, confirm = false): BulkAction<Container> => ({
		label,
		icon,
		danger: confirm,
		run: async (rows) => {
			await runBulk(rows, { label, name: (c) => c.name, run: (c) => api.docker.action(c.id, a), confirm, skip: noRole('operator') });
			load();
		}
	});
	const bulk: BulkAction<Container>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: Container[]) => {
							const solo = rows.filter((c) => !c.stack);
							if (solo.length < rows.length) toasts.info(t('Containers of a stack move with their stack: {list}', { list: rows.filter((c) => c.stack).map((c) => c.name).join(', ') }));
							if (!solo.length) return;
							transferItems = solo.map((c) => ({ type: 'container' as const, id: c.name, name: c.name, owner: c.owner }));
							transferOpen = true;
						}
					}
				]
			: []),
		bulkAct('start', t('Start'), Play),
		bulkAct('stop', t('Stop'), Square, true),
		bulkAct('restart', t('Restart'), RotateCw),
		bulkAct('kill', t('Kill'), Zap, true),
		bulkAct('pause', t('Pause'), Pause),
		bulkAct('unpause', t('Resume'), Play),
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (c) => c.name, confirm: true, check: t('Force: also remove running containers'), skip: noRole('owner'), run: (c, force) => api.docker.remove(c.id, force, false) });
				load();
			}
		}
	];

	async function act(c: Container, a: 'start' | 'stop' | 'restart') {
		busyId = c.id;
		try {
			await api.docker.action(c.id, a);
			toasts.ok(`${c.name}: ${a}`);
			await load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busyId = null;
		}
	}
	async function remove(c: Container) {
		const r = await dialogs.confirmCheck({ title: t("Remove {name}?", { name: c.name }), body: c.stack ? t("Part of stack {stack}: compose up will create it again.", { stack: c.stack }) : undefined, check: t('Also remove its anonymous volumes'), confirm: t('Remove'), danger: true });
		if (!r.ok) return;
		try {
			await api.docker.remove(c.id, true, r.checked);
			toasts.ok(t('Removed'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		creating = true;
		try {
			const r = await api.docker.create({
				name: f.name.trim(),
				image: f.image.trim(),
				restart: f.restart,
				cpus: f.cpus ? Number(f.cpus) : undefined,
				memory_mb: f.memory_mb ? Number(f.memory_mb) : undefined,
				command: f.command.trim() || undefined,
				network: f.network.trim() || undefined,
				ports: f.ports.filter((p) => p.b).map((p) => ({ host: p.a ? Number(p.a) : null, container: Number(p.b), proto: p.c || 'tcp' })),
				env: f.env.filter((x) => x.a).map((x) => `${x.a}=${x.b}`),
				volumes: f.volumes.filter((v) => v.a && v.b).map((v) => ({ source: v.a, target: v.b, readonly: v.c === 'ro' })),
				owner_id: f.owner_id
			});
			open = false;
			toasts.ok(t('Container created'));
			goto(`/docker/containers/${r.id}`);
		} catch (err) {
			toasts.error(err);
		} finally {
			creating = false;
		}
	}
	function portText(c: Container) {
		return c.ports
			.filter((p) => p.public)
			.map((p) => `${p.ip && p.ip !== '0.0.0.0' && p.ip !== '::' ? p.ip + ':' : ''}${p.public}→${p.private}`)
			.filter((v, i, a) => a.indexOf(v) === i)
			.join(', ');
	}
</script>

<svelte:head><title>{t("Containers · Cockpit")}</title></svelte:head>

<PageHeader title={t("Containers")} subtitle={list ? t("{running} running · {length} total", { running, length: list.length }) : ''}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<button class="btn btn-primary" onclick={() => (open = true)}><Plus size={15} /> {t("New container")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="docker-containers"
		rows={list}
		rowId={(c) => c.id}
		{columns}
		{filters}
		{bulk}
		search={(c) => [c.name, c.image, c.stack, c.owner, portText(c)]}
		placeholder={t("Search name, image, stack")}
		emptyTitle={t('No containers')}
		emptyIcon={Box}
		loadingRows={6}
	>
		{#snippet row(c)}
			<td data-label={t("Name")}><a class="font-medium link" href="/docker/containers/{c.id}">{c.name}</a><RoleBadge item={c} owner={c.owner} compact /></td>
			<td data-label={t("State")}><span title={c.status}><State value={c.state} /></span></td>
			<td data-label={t("Image")} class="mono max-w-[220px] truncate text-[12px]" title={c.image}>{c.image}</td>
			<td data-label={t("Ports")} class="mono text-[12px]">{portText(c) || '—'}</td>
			<td data-label={t("Stack")}>{#if c.stack}<span class="inline-flex items-center gap-1 text-[12px]"><Layers size={12} class="text-zinc-400" />{c.stack}</span>{:else}—{/if}</td>
			<td data-label={t("Owner")} class="muted">{c.owner ?? '—'}</td>
			<td data-label={t("Created")} class="muted">{ago(c.created)}</td>
			<td class="cell-actions text-right whitespace-nowrap">
				{#if !allowed(c, 'operator')}
					<!-- viewer: no actions -->
				{:else if c.state === 'running'}
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Restart")} disabled={busyId === c.id} onclick={() => act(c, 'restart')}><RotateCw size={14} /></button>
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Stop")} disabled={busyId === c.id} onclick={() => act(c, 'stop')}><Square size={14} /></button>
				{:else}
					<button class="btn btn-ghost btn-icon btn-sm" title={t("Start")} disabled={busyId === c.id} onclick={() => act(c, 'start')}><Play size={14} /></button>
				{/if}
				{#if allowed(c, 'operator')}<a class="btn btn-ghost btn-icon btn-sm" title={t("Files")} href="/docker/containers/{encodeURIComponent(c.id)}?tab=files"><FolderOpen size={14} /></a>{/if}
				{#if allowed(c, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Remove")} onclick={() => remove(c)}><Trash2 size={14} /></button>{/if}
			</td>
		{/snippet}
	</DataTable>
</div>

{#snippet rows(list: Row[], ph: [string, string], third?: 'proto' | 'ro')}
	<div class="space-y-1.5">
		{#each list as r, i (i)}
			<div class="flex gap-1.5">
				<input class="input mono" bind:value={r.a} placeholder={ph[0]} />
				<input class="input mono" bind:value={r.b} placeholder={ph[1]} />
				{#if third === 'proto'}<select class="select w-20" bind:value={r.c}><option>tcp</option><option>udp</option></select>{/if}
				{#if third === 'ro'}<select class="select w-20" bind:value={r.c}><option value="rw">{t("rw")}</option><option value="ro">{t("ro")}</option></select>{/if}
				<button type="button" class="btn btn-ghost btn-icon" onclick={() => list.splice(i, 1)}><X size={14} /></button>
			</div>
		{/each}
		<button type="button" class="btn btn-sm" onclick={() => list.push({ a: '', b: '', c: third === 'proto' ? 'tcp' : 'rw' })}><Plus size={13} /> {t("Add")}</button>
	</div>
{/snippet}

<Modal bind:open title={t("New container")} size="lg">
	<form id="cf" class="space-y-4" onsubmit={create}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div><label class="label" for="cn">{t("Name")}</label><input id="cn" class="input mono" bind:value={f.name} pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]*" required /></div>
			<div><label class="label" for="ci">{t("Image")}</label><input id="ci" class="input mono" bind:value={f.image} placeholder={t("nginx:alpine")} required /></div>
			<div>
				<label class="label" for="cr">{t("Restart policy")}</label>
				<select id="cr" class="select" bind:value={f.restart}><option value="no">{t("no")}</option><option value="always">{t("always")}</option><option value="unless-stopped">{t("unless-stopped")}</option><option value="on-failure">{t("on-failure")}</option></select>
			</div>
			<div><label class="label" for="cnet">{t("Network")}</label><input id="cnet" class="input mono" bind:value={f.network} placeholder={t("bridge")} /></div>
			<div><label class="label" for="ccpu">{t("CPUs")}</label><input id="ccpu" class="input" type="number" step="0.1" min="0.1" bind:value={f.cpus} placeholder={t("quota default")} /></div>
			<div><label class="label" for="cmem">{t("Memory (MB)")}</label><input id="cmem" class="input" type="number" min="16" bind:value={f.memory_mb} placeholder={t("quota default")} /></div>
			<div class="sm:col-span-2"><label class="label" for="ccmd">{t("Command (optional)")}</label><input id="ccmd" class="input mono" bind:value={f.command} /></div>
		</div>
		<div><span class="label">{t("Ports (host → container)")}</span>{@render rows(f.ports, [t('8080 (host)'), t('80 (container)')], 'proto')}<p class="hint">{t("Host ports bind to 127.0.0.1; publish them with a reverse proxy host.")}</p></div>
		<div><span class="label">{t("Environment")}</span>{@render rows(f.env, ['KEY', 'value'])}</div>
		<div><span class="label">{t("Volumes (named volume or folder in your home → path)")}</span>{@render rows(f.volumes, [t('data or sites/app/data'), '/data'], 'ro')}</div>
		<OwnerSelect bind:value={f.owner_id} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="cf" disabled={creating}>{t("Create and start")}</button>
	{/snippet}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
