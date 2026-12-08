<script lang="ts">
	// Phase 12 F11: update the containers/stacks of one or more images (pull → recreate → health check → automatic rollback).
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { runJob, toasts } from '#lib/ui.svelte.ts';
	import type { ImageUpdate, Stack } from '#lib/types.ts';
	import { atLeast, targetsOf, type UpdTarget } from '#lib/imgupd.ts';
	import { deniedHintFor } from '#lib/components/docker/hint.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Box, Layers, TriangleAlert, Download } from '@lucide/svelte';

	let {
		open = $bindable(false),
		items = [],
		stacks = [],
		ondone
	}: { open?: boolean; items?: ImageUpdate[]; stacks?: Stack[]; ondone?: () => void } = $props();

	let backup = $state(false);
	let picked = $state<Record<string, boolean>>({});
	let services = $state<Record<string, string[]>>({});
	let busy = $state(false);

	const targets = $derived(targetsOf(items, stacks));
	const key = (x: UpdTarget) => `${x.kind}:${x.name}`;

	$effect(() => {
		if (!open) return;
		const p: Record<string, boolean> = {};
		const s: Record<string, string[]> = {};
		for (const x of targetsOf(items, stacks)) {
			p[key(x)] = atLeast(x.access, 'manager');
			if (x.kind === 'stack') s[key(x)] = [...x.services];
		}
		picked = p;
		services = s;
		backup = false;
	});

	function toggleService(x: UpdTarget, svc: string, on: boolean) {
		const k = key(x);
		const cur = services[k] ?? [];
		services = { ...services, [k]: on ? [...new Set([...cur, svc])] : cur.filter((s) => s !== svc) };
	}

	const chosen = $derived(targets.filter((x) => picked[key(x)] && atLeast(x.access, 'manager') && (x.kind === 'container' || (services[key(x)] ?? []).length)));

	async function run() {
		busy = true;
		open = false;
		let ok = 0;
		for (const x of chosen) {
			const j =
				x.kind === 'container'
					? await runJob(() => api.dockerUpdates.updateContainer(x.name, backup), t('Update {name}', { name: x.name }))
					: await runJob(() => api.dockerUpdates.updateStack(x.id, { services: services[key(x)], backup_volumes: backup }), t('Update stack {name}', { name: x.name }));
			if (j?.status === 'done') {
				ok++;
				const r = j.result as { rolled_back?: boolean } | null;
				if (r?.rolled_back) toasts.push('error', t('{name}: the new version was unhealthy and was rolled back automatically.', { name: x.name }));
			}
		}
		busy = false;
		if (chosen.length > 1) toasts.ok(t('{ok} of {n} updates finished', { ok, n: chosen.length }));
		ondone?.();
	}
</script>

<Modal bind:open title={t('Update containers')} size="lg">
	<div class="space-y-4 text-[13px]">
		<div class="flex gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2" role="note">
			<TriangleAlert size={15} class="mt-0.5 shrink-0 text-[var(--amber)]" />
			<div>
				{t('Each container is recreated from the new image: it restarts (a few seconds of downtime). Its settings, volumes and networks are kept. If the new version does not become healthy, Cockpit rolls back to the previous image automatically.')}
			</div>
		</div>
		{#if !targets.length}
			<p class="muted">{t('Nothing to update.')}</p>
		{:else}
			<ul class="divide-y divide-zinc-100 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
				{#each targets as x (key(x))}
					{@const allowedX = atLeast(x.access, 'manager')}
					<li class="px-3 py-2.5">
						<label class="flex items-center gap-2 {allowedX ? '' : 'opacity-60'}" title={allowedX ? '' : deniedHintFor(x.access, 'manager')}>
							<input type="checkbox" class="checkbox" bind:checked={picked[key(x)]} disabled={!allowedX} />
							{#if x.kind === 'stack'}<Layers size={14} class="muted" />{:else}<Box size={14} class="muted" />{/if}
							<span class="font-medium">{x.name}</span>
							<span class="truncate font-mono text-xs muted">{x.image}</span>
						</label>
						{#if x.kind === 'stack' && picked[key(x)]}
							<div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 pl-7">
								{#each x.services as svc (svc)}
									<label class="flex items-center gap-1.5 text-[12.5px]">
										<input type="checkbox" class="checkbox" checked={(services[key(x)] ?? []).includes(svc)} onchange={(e) => toggleService(x, svc, (e.currentTarget as HTMLInputElement).checked)} />
										<span class="font-mono">{svc}</span>
									</label>
								{/each}
							</div>
						{/if}
					</li>
				{/each}
			</ul>
			<Toggle bind:checked={backup} label={t('Back up named volumes first')} hint={t('Archives the volumes to /var/lib/neximus/backups/image-updates (kept 14 days) before pulling. Slower for large volumes.')} />
		{/if}
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" onclick={run} disabled={busy || !chosen.length}><Download size={15} /> {t('Update {n}', { n: chosen.length })}</button>
	{/snippet}
</Modal>
