<script lang="ts">
	// Push a staging copy to its production site (POST /api/websites/{id}/push, owner/admin of both). Production is backed up
	// first, probed before/after and restored from that backup when a domain got worse.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { dialogs, runJob, jobs } from '#lib/ui.svelte.ts';
	import type { PushResult, Website } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import ListEditor from '#lib/components/ListEditor.svelte';
	import ProbeTable from './ProbeTable.svelte';
	import { Upload, TriangleAlert } from '@lucide/svelte';

	const DEFAULT_EXCLUDE = ['.env', 'wp-config.php', '.user.ini', 'wp-content/cache'];
	let {
		open = $bindable(false),
		site,
		target,
		ondone
	}: { open?: boolean; site: Website; target: { id: number; name: string; domains: string[] }; ondone?: () => void } = $props();

	let files = $state(true);
	let database = $state(false);
	let del = $state(false);
	let exclude = $state<string[]>([...DEFAULT_EXCLUDE]);
	let busy = $state(false);
	let result = $state<(Omit<PushResult, 'error'> & { ok: boolean; error: string | null }) | null>(null);

	$effect(() => {
		if (open) {
			files = true;
			database = false;
			del = false;
			exclude = [...DEFAULT_EXCLUDE];
		}
	});

	async function submit() {
		const what = [files ? t('files') : '', database ? t('database') : ''].filter(Boolean).join(' + ');
		const ok = await dialogs.confirm({
			title: t('Push {from} to {to}?', { from: site.name, to: target.name }),
			body: t('{what} of {from} replace those of the production site {to} ({domains}). Production is backed up first and restored automatically when a domain answers worse afterwards.', {
				what,
				from: site.name,
				to: target.name,
				domains: target.domains.join(', ')
			}),
			confirm: t('Push to production'),
			danger: true
		});
		if (!ok) return;
		busy = true;
		open = false;
		const j = await runJob(() => api.websites.push(site.id, { files, database, exclude: $state.snapshot(exclude), delete: del }), t('Push {from} → {to}', { from: site.name, to: target.name }));
		busy = false;
		if (j) {
			// the result (per-domain table) replaces the job log window
			jobs.close();
			const r = (j.result ?? {}) as PushResult;
			result = { ...r, ok: j.status === 'done' && !r.rolled_back, error: j.error };
			ondone?.();
		}
	}
</script>

<Modal bind:open title={t('Push to production')} size="lg">
	<div class="space-y-4">
		<p class="text-[13px]">
			{t('From the staging copy {from} to {to}.', { from: site.name, to: target.name })}
		</p>
		<div class="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 text-[13px] text-amber-800 dark:text-amber-200">
			{t('Before anything changes, the production site (and its database when pushed) is backed up. Every production domain is checked before and after; if one answers worse, production is restored from that backup.')}
		</div>
		<div class="space-y-3">
			<Toggle bind:checked={files} label={t('Files')} hint={t('Copied with rsync as the site owner. .cockpit (login keys) is never copied.')} />
			<Toggle bind:checked={database} label={t('Database')} hint={t('The staging database replaces the production one; WordPress URLs are rewritten to the production URL.')} />
			<Toggle bind:checked={del} disabled={!files} label={t('Delete production files missing on staging')} hint={t('Off: files that exist only on production stay.')} />
		</div>
		{#if files}
			<div>
				<label class="label" for="push-ex">{t('Exclude (relative paths)')}</label>
				<ListEditor id="push-ex" bind:value={exclude} rows={4} />
				<p class="hint">{t('One per line. Defaults keep production secrets and caches: .env, wp-config.php, .user.ini, wp-content/cache.')} <button type="button" class="link" onclick={() => (exclude = [...DEFAULT_EXCLUDE])}>{t('Reset')}</button></p>
			</div>
		{/if}
	</div>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" disabled={busy || (!files && !database)} onclick={submit}><Upload size={14} /> {t('Push to production')}</button>
	{/snippet}
</Modal>

<Modal open={!!result} title={t('Push result')} onclose={() => (result = null)} size="lg">
	{#if result}
		{#if result.rolled_back}
			<div class="mb-3 flex gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-2.5 text-[13px] text-red-700 dark:text-red-300">
				<TriangleAlert size={15} class="mt-0.5 shrink-0" />{t('A production domain got worse: production was restored from the backup made before the push.')}
			</div>
		{:else if !result.ok}
			<p class="mb-2 text-[13px] text-red-600 dark:text-red-400">{result.error ?? t('The push failed.')}</p>
		{:else}
			<p class="mb-2 text-[13px] text-emerald-600 dark:text-emerald-400">{t('Pushed. Production answers as before.')}</p>
		{/if}
		<ProbeTable before={result.before ?? []} after={result.after ?? []} />
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (result = null)}>{t('Close')}</button>{/snippet}
</Modal>
