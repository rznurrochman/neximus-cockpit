<script lang="ts" module>
	import type { ImageUpdate } from '#lib/types.ts';
	import { api } from '#lib/api.ts';
	// one GET /api/docker/updates per page view, shared by every badge
	let cache: { at: number; p: Promise<ImageUpdate[]> } | null = null;
	export function updatesCached(force = false): Promise<ImageUpdate[]> {
		if (force || !cache || Date.now() - cache.at > 30_000) {
			cache = { at: Date.now(), p: api.dockerUpdates.list().catch(() => [] as ImageUpdate[]) };
		}
		return cache.p;
	}
</script>

<script lang="ts">
	// Phase 12 F11: image update status of a container or stack, with "Update" and "Previous versions".
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import type { Access, Stack } from '#lib/types.ts';
	import { statusLabel, statusPill, statusHint, atLeast } from '#lib/imgupd.ts';
	import UpdateDialog from './UpdateDialog.svelte';
	import RollbacksDialog from './RollbacksDialog.svelte';
	import { Download, History } from '@lucide/svelte';

	let {
		kind = 'container',
		name,
		stack = null,
		access
	}: { kind?: 'container' | 'stack'; name: string; stack?: Stack | null; access?: Access } = $props();

	let items = $state<ImageUpdate[]>([]);
	let updOpen = $state(false);
	let rbOpen = $state(false);

	async function load(force = false) {
		const all = await updatesCached(force);
		items = all.filter((i) => i.containers.some((c) => (kind === 'stack' ? c.stack === name : c.name === name && !c.stack)));
	}
	onMount(() => load());

	const available = $derived(items.filter((i) => i.status === 'update_available'));
	const main = $derived(available[0] ?? items.find((i) => i.status === 'error') ?? items[0] ?? null);
	const canManage = $derived(atLeast(access, 'manager'));
</script>

{#if main}
	<span class="pill {statusPill(main.status)}" title={main.error ?? statusHint(main.status)}>
		{available.length > 1 ? t('{n} updates available', { n: available.length }) : statusLabel(main.status)}
	</span>
	{#if available.length}
		<button class="btn btn-sm" onclick={() => (updOpen = true)} disabled={!canManage} title={canManage ? '' : t('Updating needs Manager access.')}><Download size={13} /> {t('Update')}</button>
	{/if}
	<button class="btn btn-ghost btn-sm" onclick={() => (rbOpen = true)}><History size={13} /> {t('Previous versions')}</button>
	<UpdateDialog bind:open={updOpen} items={available} stacks={stack ? [stack] : []} ondone={() => load(true)} />
	<RollbacksDialog bind:open={rbOpen} {kind} target={name} stackId={stack?.id ?? 0} canRollback={canManage} ondone={() => load(true)} />
{/if}
