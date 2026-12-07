<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { DockerImage } from '#lib/types.ts';
	import { bytes, ago } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
		import { Download, Disc3, Trash2, Eraser, RefreshCw } from '@lucide/svelte';

	let list = $state<DockerImage[] | null>(null);
	let open = $state(false);
	let image = $state('');

	async function load() {
		try {
			list = await api.docker.images();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(load);
	const total = $derived((list ?? []).reduce((a, i) => a + i.size, 0));

	async function pull(e: SubmitEvent) {
		e.preventDefault();
		open = false;
		await runJob(() => api.docker.pull(image.trim()), t("Pull {image}", { image }));
		image = '';
		load();
	}
	async function remove(i: DockerImage) {
		const r = await dialogs.confirmCheck({ title: t("Delete {v}?", { v: i.tags[0] ?? i.id.slice(7, 19) }), check: t('Force (also untag from other repos)'), confirm: t('Delete'), danger: true });
		if (!r.ok) return;
		try {
			await api.docker.removeImage(i.id, r.checked);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function prune() {
		if (!(await dialogs.confirm({ title: t('Remove unused images?'), body: t('Dangling images no container uses are deleted.'), confirm: t('Prune') }))) return;
		try {
			const r = await api.docker.pruneImages();
			toasts.ok(t("Reclaimed {v}", { v: bytes(r?.reclaimed ?? 0) }));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	const imgName = (i: DockerImage) => i.tags[0] ?? i.id.replace('sha256:', '').slice(0, 12);
	const columns: Col<DockerImage>[] = [
		{ key: 'tag', label: t('Tag'), sort: (i) => i.tags[0] ?? '' },
		{ key: 'id', label: t('ID'), sort: (i) => i.id },
		{ key: 'size', label: t('Size'), sort: (i) => i.size },
		{ key: 'used', label: t('Used by'), sort: (i) => i.containers },
		{ key: 'created', label: t('Created'), sort: (i) => i.created },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<DockerImage>[] = [
		{
			key: 'use',
			label: t('Use'),
			options: [
				{ value: 'used', label: t('in use'), test: (i) => (i.containers ?? 0) > 0 },
				{ value: 'unused', label: t('unused'), test: (i) => !i.containers },
				{ value: 'dangling', label: t('untagged'), test: (i) => !i.tags.length }
			]
		}
	];
	const bulk: BulkAction<DockerImage>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: imgName, confirm: true, check: t('Force (also untag from other repos)'), run: (i, force) => api.docker.removeImage(i.id, force) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Images · Cockpit")}</title></svelte:head>

<PageHeader title={t("Images")} subtitle={list ? t("{length} images · {v}", { length: list.length, v: bytes(total) }) : ''}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load}><RefreshCw size={15} /></button>
		<button class="btn" onclick={prune}><Eraser size={15} /> {t("Prune")}</button>
		<button class="btn btn-primary" onclick={() => (open = true)}><Download size={15} /> {t("Pull image")}</button>
	{/snippet}
</PageHeader>

<div class="card">
	<DataTable
		key="docker-images"
		rows={list}
		rowId={(i) => i.id}
		{columns}
		{filters}
		{bulk}
		search={(i) => [...i.tags, i.id]}
		placeholder={t("Search tag or ID")}
		emptyTitle={t("No images")}
		emptyIcon={Disc3}
	>
		{#snippet row(i)}
			<td data-label={t("Tag")} class="mono text-[12px]">{#each i.tags.length ? i.tags : ['<none>'] as tag (tag)}<div class="break-all">{tag}</div>{/each}</td>
			<td data-label={t("ID")} class="mono text-[12px] muted">{i.id.replace('sha256:', '').slice(0, 12)}</td>
			<td data-label={t("Size")}>{bytes(i.size)}</td>
			<td data-label={t("Used by")}>{i.containers ?? '—'}</td>
			<td data-label={t("Created")} class="muted">{ago(i.created)}</td>
			<td class="cell-actions text-right"><button class="btn btn-ghost btn-icon btn-sm" title={t("Delete")} onclick={() => remove(i)}><Trash2 size={14} /></button></td>
		{/snippet}
	</DataTable>
</div>

<Modal bind:open title={t("Pull an image")} size="sm">
	<form id="pi" onsubmit={pull}>
		<label class="label" for="im">{t("Image")}</label>
		<input id="im" class="input mono" bind:value={image} placeholder={t("nginx:alpine or ghcr.io/org/app:1.2")} required />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="pi">{t("Pull")}</button>
	{/snippet}
</Modal>
