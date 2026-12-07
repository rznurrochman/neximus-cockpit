<script lang="ts">
	// Import a BIND zone file into a Cloudflare zone: preview the plan, then apply (phase 12, F7).
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { CfImportResult, CfRecordInput } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Upload, TriangleAlert, Eye, Check, X } from '@lucide/svelte';

	let { open = $bindable(), cfId, zone, zoneName, ondone }: { open: boolean; cfId: number; zone: string; zoneName: string; ondone?: () => void } = $props();

	let content = $state('');
	let deleteMissing = $state(false);
	let preview = $state<CfImportResult | null>(null);
	let result = $state<CfImportResult | null>(null);
	let busy = $state(false);

	$effect(() => {
		if (open) {
			preview = null;
			result = null;
		}
	});
	// a changed file or option needs a new preview
	$effect(() => {
		void content;
		void deleteMissing;
		preview = null;
	});

	async function pick(e: Event) {
		const file = (e.currentTarget as HTMLInputElement).files?.[0];
		if (!file) return;
		if (file.size > 2 * 1024 * 1024) {
			toasts.push('error', t('The zone file is larger than 2 MB.'));
			return;
		}
		content = await file.text();
	}

	async function doPreview() {
		busy = true;
		try {
			preview = await api.cloudflare.importZone(cfId, zone, { content, delete_missing: deleteMissing });
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	const changes = $derived(preview ? preview.plan.create.length + preview.plan.update.length + preview.plan.delete.length : 0);

	async function apply() {
		if (!preview) return;
		const body = deleteMissing
			? t('{n} records that are not in the file will be DELETED from Cloudflare. This cannot be undone.', { n: preview.plan.delete.length })
			: t('{n} changes will be written to Cloudflare.', { n: changes });
		if (!(await dialogs.confirm({ title: t('Apply the import to {zone}?', { zone: zoneName }), body, confirm: t('Apply'), danger: deleteMissing && preview.plan.delete.length > 0 }))) return;
		busy = true;
		try {
			result = await api.cloudflare.importZone(cfId, zone, { content, delete_missing: deleteMissing, apply: true });
			toasts.ok(t('{applied} applied, {failed} failed', { applied: result.applied ?? 0, failed: result.failed ?? 0 }));
			ondone?.();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	const recText = (r: CfRecordInput) => `${r.priority != null && (r.type === 'MX' || r.type === 'SRV') ? r.priority + ' ' : ''}${r.content}`;
</script>

<Modal bind:open title={t('Import zone file')} size="lg">
	{#if result}
		<div class="space-y-3">
			<p class="text-[13px]">{t('{applied} applied, {failed} failed', { applied: result.applied ?? 0, failed: result.failed ?? 0 })}</p>
			<div class="max-h-[50dvh] overflow-auto rounded-md border border-zinc-200 dark:border-zinc-800">
				<table class="tbl">
					<thead><tr><th>{t('Action')}</th><th>{t('Type')}</th><th>{t('Name')}</th><th>{t('Result')}</th></tr></thead>
					<tbody>
						{#each result.results ?? [] as r, i (i)}
							<tr>
								<td data-label={t('Action')}>{r.action}</td>
								<td data-label={t('Type')}><span class="pill pill-zinc">{r.type}</span></td>
								<td data-label={t('Name')} class="mono text-[12px] break-all">{r.name}</td>
								<td data-label={t('Result')}>{#if r.ok}<Check size={14} class="text-emerald-500" />{:else}<span class="text-[12px] text-red-600 dark:text-red-400">{r.error}</span>{/if}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>
	{:else}
		<div class="space-y-4">
			<div>
				<div class="mb-1 flex flex-wrap items-center justify-between gap-2">
					<label class="label mb-0" for="zf-text">{t('BIND zone file')}</label>
					<label class="btn btn-sm cursor-pointer"><Upload size={13} /> {t('Choose file')}<input type="file" accept=".zone,.txt,.db,text/plain" class="hidden" onchange={pick} /></label>
				</div>
				<textarea id="zf-text" class="textarea mono text-[12px]" rows="9" bind:value={content} placeholder={'$ORIGIN ' + zoneName + '.\n@   3600 IN A    203.0.113.10\nwww 3600 IN CNAME @'}></textarea>
				<p class="hint">{t('SOA, the apex NS records, records outside the zone and unsupported types are ignored and listed.')}</p>
			</div>
			<div class="rounded-md border p-3 {deleteMissing ? 'border-red-500/40 bg-red-500/5' : 'border-zinc-200 dark:border-zinc-800'}">
				<Toggle bind:checked={deleteMissing} label={t('Delete records that are not in the file')} hint={t('Makes Cloudflare match the file exactly. The zone apex NS records are never deleted.')} />
				{#if deleteMissing}
					<p class="mt-2 flex items-start gap-1.5 text-[12.5px] text-red-700 dark:text-red-300"><TriangleAlert size={14} class="mt-0.5 shrink-0" />{t('Every record of this zone that is missing from the file will be removed — websites and mail may stop working. Check the preview carefully.')}</p>
				{/if}
			</div>

			{#if preview}
				<div class="space-y-3">
					<div class="flex flex-wrap gap-2 text-[12.5px]">
						<span class="pill pill-zinc">{t('{n} parsed', { n: preview.parsed })}</span>
						<span class="pill pill-green">+ {preview.plan.create.length} {t('create')}</span>
						<span class="pill pill-amber">~ {preview.plan.update.length} {t('update')}</span>
						<span class="pill {preview.plan.delete.length ? 'pill-red' : 'pill-zinc'}">− {preview.plan.delete.length} {t('delete')}</span>
						<span class="pill pill-zinc">{preview.plan.unchanged} {t('unchanged')}</span>
					</div>
					{#if preview.errors.length}
						<div class="rounded-md border border-red-500/30 bg-red-500/10 p-2.5 text-[12.5px] text-red-700 dark:text-red-300">
							<div class="mb-1 font-medium">{t('Errors (fix them before applying)')}</div>
							<ul class="space-y-0.5">{#each preview.errors as e, i (i)}<li class="mono">{t('line {n}', { n: e.line })}: {e.message}</li>{/each}</ul>
						</div>
					{/if}
					{#if preview.ignored.length}
						<details class="rounded-md border border-zinc-200 p-2.5 text-[12.5px] dark:border-zinc-800">
							<summary class="cursor-pointer muted">{t('{n} lines ignored', { n: preview.ignored.length })}</summary>
							<ul class="mt-1 space-y-0.5">{#each preview.ignored as e, i (i)}<li class="mono">{t('line {n}', { n: e.line })}: {e.message}</li>{/each}</ul>
						</details>
					{/if}
					{#if changes}
						<div class="max-h-[40dvh] overflow-auto rounded-md border border-zinc-200 dark:border-zinc-800">
							<table class="tbl">
								<thead><tr><th></th><th>{t('Type')}</th><th>{t('Name')}</th><th>{t('Content')}</th></tr></thead>
								<tbody>
									{#each preview.plan.create as r, i ('c' + i)}
										<tr><td><span class="pill pill-green">+</span></td><td data-label={t('Type')}>{r.type}</td><td data-label={t('Name')} class="mono text-[12px] break-all">{r.name}</td><td data-label={t('Content')} class="mono text-[12px] break-all">{recText(r)}</td></tr>
									{/each}
									{#each preview.plan.update as u (u.id)}
										<tr><td><span class="pill pill-amber">~</span></td><td data-label={t('Type')}>{u.to.type}</td><td data-label={t('Name')} class="mono text-[12px] break-all">{u.to.name}</td><td data-label={t('Content')} class="mono text-[12px] break-all"><span class="line-through opacity-60">{u.from.content}</span> → {recText(u.to)}</td></tr>
									{/each}
									{#each preview.plan.delete as r (r.id)}
										<tr><td><span class="pill pill-red">−</span></td><td data-label={t('Type')}>{r.type}</td><td data-label={t('Name')} class="mono text-[12px] break-all">{r.name}</td><td data-label={t('Content')} class="mono text-[12px] break-all">{r.content}</td></tr>
									{/each}
								</tbody>
							</table>
						</div>
					{:else}
						<p class="text-[13px] muted"><X size={13} class="inline" /> {t('Nothing to change: the zone already matches the file.')}</p>
					{/if}
				</div>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{result ? t('Close') : t('Cancel')}</button>
		{#if !result}
			<button class="btn" disabled={busy || !content.trim()} onclick={doPreview}><Eye size={14} /> {t('Preview')}</button>
			<button class="btn {deleteMissing && (preview?.plan.delete.length ?? 0) > 0 ? 'btn-danger' : 'btn-primary'}" disabled={busy || !preview || !changes || preview.errors.length > 0} onclick={apply}>{t('Apply')}</button>
		{/if}
	{/snippet}
</Modal>
