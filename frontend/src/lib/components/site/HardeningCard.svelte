<script lang="ts">
	// nginx hardening flags of a website (PUT /api/websites/{id}/hardening, Manager). Rendered for every engine.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { SiteHardening, Website } from '#lib/types.ts';
	import Toggle from '#lib/components/Toggle.svelte';
	import { ShieldCheck, Save } from '@lucide/svelte';

	let {
		id,
		value,
		canEdit = false,
		wordpress = false,
		onsaved
	}: { id: number; value?: Partial<SiteHardening> | null; canEdit?: boolean; wordpress?: boolean; onsaved?: (w: Website) => void } = $props();

	const norm = (v?: Partial<SiteHardening> | null): SiteHardening => ({
		noindex: !!v?.noindex,
		block_xmlrpc: !!v?.block_xmlrpc,
		deny_uploads_php: !!v?.deny_uploads_php,
		deny_sensitive: !!v?.deny_sensitive
	});
	let h = $state(norm(null));
	let saved = $state(norm(null));
	let busy = $state(false);
	$effect(() => {
		const n = norm(value);
		h = n;
		saved = { ...n };
	});
	const dirty = $derived(JSON.stringify(h) !== JSON.stringify(saved));

	async function save() {
		busy = true;
		try {
			const w = await api.websites.hardening(id, $state.snapshot(h));
			saved = norm(w.hardening ?? h);
			h = { ...saved };
			toasts.ok(t('Hardening saved'));
			onsaved?.(w);
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
</script>

<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
	<div class="mb-3 flex items-center gap-2">
		<ShieldCheck size={15} />
		<span class="text-[13px] font-medium">{t('Hardening')}</span>
		<span class="text-xs muted">{t('nginx rules in front of the site (any engine).')}</span>
	</div>
	<div class="space-y-3">
		<Toggle bind:checked={h.noindex} disabled={!canEdit || busy} label={t('Hide from search engines (noindex)')} hint={t('X-Robots-Tag: noindex and a robots.txt that disallows everything. Always on for staging copies.')} />
		<Toggle bind:checked={h.deny_sensitive} disabled={!canEdit || busy} label={t('Block sensitive files')} hint={t('404 for wp-config.php, readme.html, license.txt, install scripts and wp-content/debug.log.')} />
		<Toggle bind:checked={h.block_xmlrpc} disabled={!canEdit || busy} label={t('Block xmlrpc.php')} hint={wordpress ? t('Stops XML-RPC brute force; the WordPress preset already blocks it.') : t('Only matters for WordPress.')} />
		<Toggle bind:checked={h.deny_uploads_php} disabled={!canEdit || busy} label={t('No PHP in wp-content/uploads')} hint={t('Uploaded files can never run as PHP.')} />
	</div>
	{#if canEdit}
		<div class="mt-3"><button class="btn btn-primary btn-sm" disabled={busy || !dirty} onclick={save}><Save size={14} /> {t('Save hardening')}</button></div>
	{/if}
</div>
