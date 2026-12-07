<script lang="ts">
	// Phase 12 F11: images saved before an update (cockpit-rollback/…, newest 3 kept) and "roll back" to one of them.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { dialogs, runJob, toasts } from '#lib/ui.svelte.ts';
	import type { RollbackTag } from '#lib/types.ts';
	import { bytes, date } from '#lib/format.ts';
	import { shortDigest } from '#lib/imgupd.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { Undo2, History } from '@lucide/svelte';

	let {
		open = $bindable(false),
		kind = 'container',
		target = '',
		stackId = 0,
		canRollback = false,
		ondone
	}: { open?: boolean; kind?: 'container' | 'stack'; target?: string; stackId?: number; canRollback?: boolean; ondone?: () => void } = $props();

	let tags = $state<RollbackTag[] | null>(null);
	let busy = $state(false);

	async function load() {
		tags = null;
		try {
			tags = kind === 'stack' ? await api.dockerUpdates.stackRollbacks(stackId) : await api.dockerUpdates.containerRollbacks(target);
		} catch (e) {
			toasts.error(e);
			tags = [];
		}
	}
	$effect(() => {
		if (open) load();
	});

	async function rollback(r: RollbackTag) {
		const what = r.service ? `${target} / ${r.service}` : target;
		if (
			!(await dialogs.confirm({
				title: t('Roll back {name}?', { name: what }),
				body: t('The container is recreated from the image saved on {when}. It restarts; volumes and settings are kept.', { when: date(r.created_at) }),
				confirm: t('Roll back'),
				danger: true
			}))
		)
			return;
		busy = true;
		const j = await runJob(
			() => (kind === 'stack' ? api.dockerUpdates.rollbackStack(stackId, r.service ?? '', r.tag) : api.dockerUpdates.rollbackContainer(target, r.tag)),
			t('Roll back {name}', { name: what })
		);
		busy = false;
		if (j) {
			load();
			ondone?.();
		}
	}
</script>

<Modal bind:open title={t('Previous versions · {name}', { name: target })} size="lg">
	{#if tags === null}
		<p class="text-[13px] muted">{t('Loading…')}</p>
	{:else if !tags.length}
		<div class="flex flex-col items-center gap-2 py-6 text-center text-[13px] muted">
			<History size={22} />
			{t('No saved version yet. One is kept automatically before each update (the newest 3).')}
		</div>
	{:else}
		<ul class="divide-y divide-zinc-100 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
			{#each tags as r (r.tag)}
				<li class="flex flex-wrap items-center gap-2 px-3 py-2.5 text-[13px]">
					<div class="min-w-0">
						{#if r.service}<span class="pill pill-blue mr-1">{r.service}</span>{/if}
						<span class="font-medium">{date(r.created_at)}</span>
						<div class="truncate font-mono text-[11.5px] muted">{r.tag} · {shortDigest(r.image_id)}{r.size ? ' · ' + bytes(r.size) : ''}</div>
					</div>
					<button class="btn btn-sm ml-auto" onclick={() => rollback(r)} disabled={busy || !canRollback} title={canRollback ? '' : t('Rolling back needs Manager access.')}><Undo2 size={13} /> {t('Roll back')}</button>
				</li>
			{/each}
		</ul>
	{/if}
</Modal>
