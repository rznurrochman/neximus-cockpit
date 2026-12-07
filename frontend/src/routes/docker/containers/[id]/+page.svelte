<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, wsUrl } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { ContainerStats } from '#lib/types.ts';
	import { bytes, pct, date } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import State from '#lib/components/State.svelte';
	import Sparkline from '#lib/components/Sparkline.svelte';
	import LogStream from '#lib/components/LogStream.svelte';
	import Terminal from '#lib/components/Terminal.svelte';
	import CodeEditor from '#lib/components/CodeEditor.svelte';
	import ResourceCharts from '#lib/components/ResourceCharts.svelte';
	import ContainerLimits from '#lib/components/ContainerLimits.svelte';
	import AccessPanel from '#lib/components/share/AccessPanel.svelte';
	import TransferDialog from '#lib/components/share/TransferDialog.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import LeaveShare from '#lib/components/share/LeaveShare.svelte';
	import UpdateBadge from '#lib/components/docker/UpdateBadge.svelte';
	import { allowed, deniedHint, accessOf } from '#lib/access.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Container } from '#lib/types.ts';
	import { Play, Square, RotateCw, Trash2, Pause, Zap, ArrowRightLeft } from '@lucide/svelte';

	const id = $derived(page.params.id ?? '');
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	let info = $state<any>(null);
	let tab = $state<'overview' | 'resources' | 'logs' | 'stats' | 'files' | 'exec' | 'inspect' | 'access'>(((): 'overview' | 'files' => (page.url.searchParams.get('tab') === 'files' ? 'files' : 'overview'))());
	// the file manager is only loaded when its tab opens
	const filesView = () => import('#lib/components/docker/ContainerFiles.svelte');
	// phase 9: the list entry carries owner and my access (docker inspect does not)
	let meta = $state<Container | null>(null);
	// my access is known (list answered): until then the file manager stays read-only
	let metaReady = $state(false);
	let transferOpen = $state(false);
	const canOperate = $derived(allowed(meta, 'operator'));
	const canManage = $derived(allowed(meta, 'manager'));
	const canOwn = $derived(allowed(meta, 'owner'));
	// files: operators read, managers write; the read-only "view as" still browses
	const canFiles = $derived(canOperate || (session.readOnly && ['operator', 'manager', 'owner', 'admin'].includes(accessOf(meta))));
	let stats = $state<ContainerStats | null>(null);
	let hist = $state({ cpu: [] as number[], mem: [] as number[] });
	let shell = $state('/bin/sh');
	let execKey = $state(0);
	let tail = $state(300);

	async function load() {
		try {
			info = await api.docker.inspect(id);
			api.docker
				.containers()
				.then((l) => (meta = l.find((c) => c.id === id || c.id.startsWith(id) || id.startsWith(c.id) || c.name === id || c.name === String(info?.Name ?? '').replace(/^\//, '')) ?? null))
				.catch(() => {})
				.finally(() => (metaReady = true));
		} catch (e) {
			toasts.error(e);
			goto('/docker/containers');
		}
	}
	onMount(load);

	$effect(() => {
		if (tab !== 'stats' && tab !== 'overview') return;
		if (info?.State?.Running !== true) return;
		const ws = new WebSocket(wsUrl(`/api/ws/docker/containers/${encodeURIComponent(id)}/stats`));
		ws.onmessage = (e) => {
			try {
				const s: ContainerStats = JSON.parse(e.data);
				stats = s;
				hist.cpu.push(s.cpu_pct);
				hist.mem.push(s.mem_pct);
				if (hist.cpu.length > 60) hist.cpu.shift();
				if (hist.mem.length > 60) hist.mem.shift();
			} catch {
				/* ignore */
			}
		};
		return () => ws.close();
	});

	async function act(a: 'start' | 'stop' | 'restart' | 'kill' | 'pause' | 'unpause') {
		try {
			await api.docker.action(id, a);
			toasts.ok(a);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function remove() {
		if (!(await dialogs.confirm({ title: t("Remove {name}?", { name }), confirm: t('Remove'), danger: true }))) return;
		try {
			await api.docker.remove(id, true);
			goto('/docker/containers');
		} catch (e) {
			toasts.error(e);
		}
	}

	const name = $derived(String(info?.Name ?? '').replace(/^\//, ''));
	const cstatus = $derived(info?.State?.Status ?? "");
	const env = $derived((info?.Config?.Env ?? []) as string[]);
	const mounts = $derived((info?.Mounts ?? []) as { Type: string; Source: string; Destination: string; RW: boolean; Name?: string }[]);
	const ports = $derived(Object.entries((info?.NetworkSettings?.Ports ?? {}) as Record<string, { HostIp: string; HostPort: string }[] | null>));
	const networks = $derived(Object.entries((info?.NetworkSettings?.Networks ?? {}) as Record<string, { IPAddress: string }>));
	const labels = $derived(Object.entries((info?.Config?.Labels ?? {}) as Record<string, string>));
	const inspectText = $derived(info ? JSON.stringify(info, null, 2) : '');
</script>

<svelte:head><title>{name || t('Container')} {t("· Cockpit")}</title></svelte:head>

{#if !info}
	<Loading />
{:else}
	<PageHeader title={name} subtitle={info.Config?.Image} back="/docker/containers">
		{#snippet actions()}
			{#if session.isAdmin && !session.readOnly && meta && !meta.stack}<button class="btn" onclick={() => (transferOpen = true)}><ArrowRightLeft size={15} /> {t("Transfer owner")}</button>{/if}
 			{#if meta}<LeaveShare item={meta} type="container" id={meta.name} name={meta.name} back="/docker/containers" />{/if}
			{#if !canOperate}
				<span class="text-xs muted" title={deniedHint(meta, 'operator')}>{t("View only")}</span>
			{:else if info.State?.Running}
				{#if info.State?.Paused}<button class="btn" onclick={() => act('unpause')}><Play size={15} /> {t("Resume")}</button>
				{:else}<button class="btn" onclick={() => act('pause')}><Pause size={15} /> {t("Pause")}</button>{/if}
				<button class="btn" onclick={() => act('restart')}><RotateCw size={15} /> {t("Restart")}</button>
				<button class="btn" onclick={() => act('stop')}><Square size={15} /> {t("Stop")}</button>
				<button class="btn btn-ghost btn-icon" title={t("Kill")} onclick={() => act('kill')}><Zap size={15} /></button>
			{:else}
				<button class="btn btn-primary" onclick={() => act('start')}><Play size={15} /> {t("Start")}</button>
			{/if}
			{#if canOwn}<button class="btn btn-ghost btn-icon" title={t("Remove")} onclick={remove}><Trash2 size={15} /></button>{/if}
		{/snippet}
	</PageHeader>

	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		<State value={cstatus} />
		{#if info.State?.Health}<State value={info.State.Health.Status} />{/if}
		<span class="mono text-xs muted">{String(info.Id).slice(0, 12)}</span>
		<span class="text-xs muted">{t("started")} {date(Date.parse(info.State?.StartedAt) / 1000)}</span>
		{#if meta?.owner}<span class="text-xs muted">{t("owner")} {meta.owner}</span>{/if}
		<RoleBadge item={meta} owner={meta?.owner} />
		{#if metaReady && meta}
			{#if meta.stack}<a class="text-xs link" href="/docker/updates">{t('Image updates of stack {name}', { name: meta.stack })}</a>
			{:else}<UpdateBadge kind="container" name={meta.name} access={accessOf(meta)} />{/if}
		{/if}
	</div>

	<div class="card">
		<div class="tabs px-2">
			{#each [['overview', t('Overview')], ['resources', t('Resources')], ['logs', t('Logs')], ['stats', t('Stats')], ...(canFiles ? [['files', t('Files')]] : []), ...(canOperate ? [['exec', t('Console')]] : []), ['inspect', t('Inspect')], ...(canOwn && meta ? [['access', t('Access')]] : [])] as [k, l] (k)}
				<button class="tab {tab === k ? 'tab-active' : ''}" onclick={() => (tab = k as typeof tab)}>{l}</button>
			{/each}
		</div>
		<div class="p-4">
			{#if tab === 'overview'}
				<div class="grid gap-4 lg:grid-cols-2">
					<div>
						<h3 class="mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Ports")}</h3>
						<div class="space-y-1 text-[13px]">
							{#each ports as [cport, binds] (cport)}
								<div class="mono">{cport} {#if binds?.length}← {binds.map((b) => `${b.HostIp || '0.0.0.0'}:${b.HostPort}`).join(', ')}{:else}<span class="muted">{t("(not published)")}</span>{/if}</div>
							{:else}<div class="muted">{t("None")}</div>{/each}
						</div>
						<h3 class="mt-4 mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Networks")}</h3>
						<div class="space-y-1 text-[13px]">
							{#each networks as [n, v] (n)}<div><span class="mono">{n}</span> <span class="muted mono">{v.IPAddress}</span></div>{:else}<div class="muted">{t("None")}</div>{/each}
						</div>
						<h3 class="mt-4 mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Mounts")}</h3>
						<div class="space-y-1 text-[13px]">
							{#each mounts as m, i (i)}<div class="mono text-[12px] break-all">{m.Name ?? m.Source} → {m.Destination} <span class="muted">{m.RW ? 'rw' : 'ro'}</span></div>{:else}<div class="muted">{t("None")}</div>{/each}
						</div>
						{#if stats}
							<h3 class="mt-4 mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Usage")}</h3>
							<div class="text-[13px]">{t("CPU")} {pct(stats.cpu_pct)} {t("· RAM")} {bytes(stats.mem_used)} / {bytes(stats.mem_limit)}</div>
						{/if}
					</div>
					<div class="min-w-0">
						<h3 class="mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Environment")}</h3>
						<div class="max-h-64 overflow-auto rounded-md bg-zinc-50 p-2 dark:bg-zinc-950">
							{#each env as e, i (i)}<div class="mono text-[12px] break-all">{e}</div>{:else}<div class="muted">{t("None")}</div>{/each}
						</div>
						<h3 class="mt-4 mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Labels")}</h3>
						<div class="max-h-48 overflow-auto rounded-md bg-zinc-50 p-2 dark:bg-zinc-950">
							{#each labels as [k, v] (k)}<div class="mono text-[12px] break-all"><span class="muted">{k}</span>={v}</div>{:else}<div class="muted">{t("None")}</div>{/each}
						</div>
						<div class="mt-4 text-[13px]"><span class="muted">{t("Restart policy:")}</span> {info.HostConfig?.RestartPolicy?.Name || 'no'}</div>
					</div>
				</div>
			{:else if tab === 'resources'}
				{#if name}<ResourceCharts kind="container" {name} />{/if}
				<div class="mt-4 max-w-2xl">
					{#if canManage}<ContainerLimits id={String(info.Id)} nanoCpus={info.HostConfig?.NanoCpus ?? 0} memory={info.HostConfig?.Memory ?? 0} onsaved={load} />{/if}
				</div>
			{:else if tab === 'logs'}
				<div class="mb-2 flex items-center gap-2 text-xs"><span class="muted">{t("Tail")}</span>
					<select class="select h-7 w-24" bind:value={tail}><option value={100}>100</option><option value={300}>300</option><option value={1000}>1000</option><option value={5000}>5000</option></select>
				</div>
				{#key tail}<LogStream path="/api/ws/docker/containers/{encodeURIComponent(id)}/logs" query={{ tail }} />{/key}
			{:else if tab === 'stats'}
				{#if !info.State?.Running}
					<p class="text-[13px] muted">{t("The container is not running.")}</p>
				{:else}
					<div class="grid gap-3 sm:grid-cols-2">
						<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
							<div class="text-xs muted">{t("CPU")}</div><div class="text-xl font-semibold tabular-nums">{pct(stats?.cpu_pct)}</div>
							<div class="mt-2 h-12 text-accent-500"><Sparkline values={hist.cpu} /></div>
						</div>
						<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
							<div class="text-xs muted">{t("Memory")}</div><div class="text-xl font-semibold tabular-nums">{bytes(stats?.mem_used)} <span class="text-sm muted">/ {bytes(stats?.mem_limit)}</span></div>
							<div class="mt-2 h-12 text-violet-500"><Sparkline values={hist.mem} max={100} /></div>
						</div>
						<div class="rounded-md border border-zinc-200 p-3 text-[13px] dark:border-zinc-800">{t("Network ↓")} {bytes(stats?.net_rx)} · ↑ {bytes(stats?.net_tx)}</div>
						<div class="rounded-md border border-zinc-200 p-3 text-[13px] dark:border-zinc-800">{t("Block I/O read")} {bytes(stats?.blk_read)} {t("· write")} {bytes(stats?.blk_write)} {t("· PIDs")} {stats?.pids ?? '—'}</div>
					</div>
				{/if}
			{:else if tab === 'files'}
				{#await filesView()}<Loading />{:then m}<m.default id={String(info.Id)} canWrite={metaReady && canManage} writeHint={deniedHint(meta, 'manager')} ready={metaReady} />{/await}
			{:else if tab === 'exec'}
				{#if !info.State?.Running}
					<p class="text-[13px] muted">{t("Start the container to open a console.")}</p>
				{:else}
					<div class="mb-2 flex items-center gap-2">
						<select class="select w-auto" bind:value={shell}><option value="/bin/sh">{t("/bin/sh")}</option><option value="/bin/bash">{t("/bin/bash")}</option><option value="/bin/ash">{t("/bin/ash")}</option></select>
						<button class="btn" onclick={() => execKey++}>{t("Connect")}</button>
					</div>
					{#key execKey}<Terminal path="/api/ws/docker/containers/{encodeURIComponent(id)}/exec" query={{ cmd: shell }} height="60dvh" />{/key}
				{/if}
			{:else if tab === 'inspect'}
				<CodeEditor value={inspectText} readonly height="65dvh" />
			{:else if tab === 'access' && meta}
				{#if meta.stack}
					<p class="text-[13px]">{t("This container belongs to stack {stack}: share the stack to give access to all its containers.", { stack: meta.stack })} <a class="link" href="/docker/stacks">{t("Stacks")}</a></p>
				{:else}
					<AccessPanel type="container" id={meta.name} name={meta.name} owner={meta.owner} canManage={canOwn} />
				{/if}
			{/if}
		</div>
	</div>
{/if}

{#if meta && !meta.stack}
	<TransferDialog bind:open={transferOpen} items={[{ type: 'container', id: meta.name, name: meta.name, owner: meta.owner }]} ondone={load} />
{/if}
