<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { Stack } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import State from '#lib/components/State.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import ResourceCharts from '#lib/components/ResourceCharts.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog from '#lib/components/share/TransferDialog.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import UpdateBadge from '#lib/components/docker/UpdateBadge.svelte';
	import { allowed, deniedHint, isShared, accessOf } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import { Play, Square, RotateCw, Download, Save, Trash2, ArrowRightLeft, Users } from '@lucide/svelte';

	const id = $derived(Number(page.params.id));
	let stack = $state<Stack | null>(null);
	let compose = $state('');
	let env = $state('');
	let saved = $state({ compose: '', env: '' });
	let busy = $state(false);
	let transferOpen = $state(false);
	let hidden = $state(false);
	let accessOpen = $state(false);
	const canManage = $derived(allowed(stack, 'manager'));
	const canOperate = $derived(allowed(stack, 'operator'));
	const canOwn = $derived(allowed(stack, 'owner'));

	async function load() {
		try {
			const r = await api.docker.stack(id);
			stack = r.stack;
			// below manager the server hides the compose file and .env (null)
			hidden = r.compose === null || r.compose === undefined;
			compose = r.compose ?? '';
			env = r.env ?? '';
			saved = { compose, env };
		} catch (e) {
			toasts.error(e);
			goto('/docker/stacks');
		}
	}
	onMount(load);
	const dirty = $derived(compose !== saved.compose || env !== saved.env);

	async function save(deploy: boolean) {
		busy = true;
		try {
			await api.docker.updateStack(id, { compose, env });
			saved = { compose, env };
			toasts.ok(t('Saved'));
			if (deploy) await runJob(() => api.docker.stackAction(id, 'up'), t("Deploy {name}", { name: stack?.name }));
			load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	async function action(a: 'up' | 'down' | 'restart' | 'pull' | 'start' | 'stop') {
		await runJob(() => api.docker.stackAction(id, a), `${stack?.name}: ${a}`);
		load();
	}
	async function remove() {
		if (!stack || !(await dialogs.confirm({ title: t("Delete stack {name}?", { name: stack.name }), confirm: t('Delete'), danger: true }))) return;
		try {
			await api.docker.removeStack(id);
			goto('/docker/stacks');
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<svelte:head><title>{stack?.name ?? t('Stack')} {t("· Cockpit")}</title></svelte:head>

{#if !stack}
	<Loading />
{:else}
	<PageHeader title={stack.name} subtitle={stack.dir} back="/docker/stacks">
		{#snippet actions()}
			{#if canOwn}<button class="btn" onclick={() => (accessOpen = !accessOpen)}><Users size={15} /> {t("Access")}</button>{/if}
			{#if session.isAdmin && !session.readOnly}<button class="btn" onclick={() => (transferOpen = true)}><ArrowRightLeft size={15} /> {t("Transfer owner")}</button>{/if}
			<LeaveShare item={stack} type="stack" id={stack!.id} name={stack!.name} back="/docker/stacks" />
			<button class="btn" onclick={() => action('pull')} disabled={!canManage} title={deniedHint(stack, 'manager')}><Download size={15} /> {t("Pull")}</button>
			<button class="btn" onclick={() => action('restart')} disabled={!canOperate} title={deniedHint(stack, 'operator')}><RotateCw size={15} /> {t("Restart")}</button>
			{#if !canManage && canOperate}
				<button class="btn" onclick={() => action('stop')} title={t("Stop the containers (they stay; Down removes them)")}><Square size={15} /> {t("Stop")}</button>
				<button class="btn" onclick={() => action('start')}><Play size={15} /> {t("Start")}</button>
			{/if}
			<button class="btn" onclick={() => action('down')} disabled={!canManage} title={deniedHint(stack, 'manager')}><Square size={15} /> {t("Down")}</button>
			<button class="btn" onclick={() => action('up')} disabled={!canManage} title={deniedHint(stack, 'manager')}><Play size={15} /> {t("Up")}</button>
			{#if canOwn}<button class="btn btn-ghost btn-icon" title={t("Delete")} onclick={remove}><Trash2 size={15} /></button>{/if}
		{/snippet}
	</PageHeader>

	<div class="mb-3 flex flex-wrap items-center gap-2">
		<State value={stack.status} />
		{#if stack.external}<span class="pill pill-violet">{t("external · adopted in place")}</span>{/if}
		<span class="text-xs muted">{t("owner")} {stack.owner}</span>
		<RoleBadge item={stack} owner={stack.owner} />
		<UpdateBadge kind="stack" name={stack.name} {stack} access={accessOf(stack)} />
	</div>
	{#if accessOpen && canOwn}
		<div class="card mb-3 p-4">
			<div class="mb-3 text-[13px] font-medium">{t("Access")}</div>
			<AccessPanel type="stack" id={stack.id} name={stack.name} owner={stack.owner} ownerId={stack.owner_id ?? null} canManage={canOwn} />
		</div>
	{/if}

	<div class="grid gap-3 xl:grid-cols-[1fr_300px]">
		<div class="card min-w-0 p-3">
			<div class="mb-2 flex items-center justify-between">
				<span class="text-[13px] font-medium">{t("Compose file")}</span>
				<div class="flex gap-2">
					<button class="btn btn-sm" disabled={!dirty || busy || !canManage || hidden} title={deniedHint(stack, 'manager')} onclick={() => save(false)}><Save size={13} /> {t("Save")}</button>
					<button class="btn btn-sm btn-primary" disabled={busy || !canManage || hidden} title={deniedHint(stack, 'manager')} onclick={() => save(true)}><Play size={13} /> {t("Save and deploy")}</button>
				</div>
			</div>
			{#if hidden}
				<p class="rounded-md border border-dashed border-zinc-300 p-4 text-[13px] muted dark:border-zinc-700">{t("The compose file and .env are only shown to managers of this stack.")}</p>
			{:else}
				{#if isShared(stack) && !canManage}<p class="mb-2 text-xs muted">{t("Read-only: your role cannot change the compose file.")}</p>{/if}
				<CodeEditor bind:value={compose} height="55dvh" readonly={!canManage} />
				<div class="mt-3 mb-1 text-[13px] font-medium">{t(".env")}</div>
				<CodeEditor bind:value={env} height="120px" placeholder={t("KEY=value")} readonly={!canManage} />
			{/if}
		</div>
		<div class="card h-fit">
			<div class="card-head"><span class="card-title">{t("Services")}</span></div>
			<ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
				{#each stack.services as s (s.name)}
					<li class="flex items-center justify-between gap-2 px-4 py-2 text-[13px]">
						{#if s.container}<a class="truncate link" href="/docker/containers/{encodeURIComponent(s.container)}">{s.name}</a>{:else}<span class="truncate">{s.name}</span>{/if}
						<State value={s.state || 'missing'} />
					</li>
				{:else}<li class="px-4 py-3 text-[13px] muted">{t("Not deployed")}</li>{/each}
			</ul>
		</div>
	</div>
	<div class="card mt-3 p-4"><ResourceCharts kind="stack" name={stack.name} /></div>
{/if}

{#if stack}
	<TransferDialog bind:open={transferOpen} items={[{ type: 'stack', id: stack.id, name: stack.name, owner: stack.owner, owner_id: stack.owner_id ?? null }]} ondone={load} />
{/if}
