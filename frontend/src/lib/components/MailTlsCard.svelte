<script lang="ts">
	// TLS certificate of the mail server (postfix + dovecot): show, issue Let's Encrypt, or pick one.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, runJob } from '#lib/ui.svelte.ts';
	import type { MailTls, Certificate, CloudflareConfig } from '#lib/types.ts';
	import { inDays, daysLeft } from '#lib/format.ts';
	import { ShieldCheck, TriangleAlert, Check } from '@lucide/svelte';

	let tls = $state<MailTls | null>(null);
	let certs = $state<Certificate[]>([]);
	let cfs = $state<CloudflareConfig[]>([]);
	let pick = $state<number | null>(null);
	let challenge = $state<'http01' | 'dns01'>('http01');
	let cf = $state<number | null>(null);

	async function load() {
		try {
			tls = await api.mail.tls();
			pick = tls.cert_id;
		} catch (e) {
			toasts.error(e);
		}
	}
	onMount(() => {
		load();
		api.certs.list().then((c) => (certs = c.filter((x) => x.status === 'valid'))).catch(() => {});
		api.cloudflare
			.list()
			.then((c) => {
				cfs = c;
				cf = c[0]?.id ?? null;
			})
			.catch(() => {});
	});

	async function issue() {
		const j = await runJob(() => api.mail.issueTls({ challenge, cf_config_id: challenge === 'dns01' ? cf : null }), t('Mail certificate'));
		if (j) load();
	}
	async function apply() {
		if (!pick) return;
		try {
			tls = await api.mail.setTls(pick);
			toasts.ok(t('Mail certificate applied'));
		} catch (e) {
			toasts.error(e);
		}
	}
	const left = $derived(daysLeft(tls?.expires_at));
</script>

<div class="card mb-3">
	<div class="card-head"><span class="card-title">{t('Mail TLS certificate')}</span></div>
	{#if !tls}
		<div class="p-4 text-[13px] muted">{t('Loading…')}</div>
	{:else}
		<div class="grid gap-4 p-4 lg:grid-cols-2">
			<div class="space-y-1.5 text-[13px]">
				<div><span class="muted">{t('Mail host name')}:</span> <span class="mono">{tls.hostname}</span></div>
				{#if tls.self_signed}
					<div class="flex items-start gap-2 rounded-md bg-amber-500/10 p-2.5 text-amber-700 dark:text-amber-300">
						<TriangleAlert size={16} class="mt-0.5 shrink-0" />
						<span>{t('Self-signed certificate: mail apps show a security warning. Issue a Let\'s Encrypt certificate below.')}</span>
					</div>
				{:else}
					<div class="flex items-center gap-2"><ShieldCheck size={15} class="text-emerald-500" /> {t('Trusted certificate')} {#if tls.expires_at}<span class="pill {left !== null && left < 14 ? 'pill-amber' : 'pill-green'}">{inDays(tls.expires_at)}</span>{/if}</div>
				{/if}
				{#if tls.domains.length}<div class="mono text-[12px] break-all muted">{tls.domains.join(', ')}</div>{/if}
			</div>
			<div class="space-y-3">
				<div>
					<div class="label">{t("Issue Let's Encrypt for the mail host and mail.<domain> of every mail domain")}</div>
					<div class="flex flex-wrap items-center gap-2">
						<select class="select w-auto" bind:value={challenge}>
							<option value="http01">{t('HTTP-01 (names point to this server)')}</option>
							<option value="dns01" disabled={!cfs.length}>{t('DNS-01 via Cloudflare')}</option>
						</select>
						{#if challenge === 'dns01'}
							<select class="select w-auto" bind:value={cf}>{#each cfs as c (c.id)}<option value={c.id}>{c.label}</option>{/each}</select>
						{/if}
						<button class="btn btn-primary btn-sm" onclick={issue}><ShieldCheck size={14} /> {t('Issue')}</button>
					</div>
				</div>
				<div>
					<div class="label">{t('Or use an existing certificate')}</div>
					<div class="flex flex-wrap items-center gap-2">
						<select class="select w-auto max-w-full" bind:value={pick}>
							<option value={null}>—</option>
							{#each certs as c (c.id)}<option value={c.id}>{c.name} — {c.domains.join(', ')}</option>{/each}
						</select>
						<button class="btn btn-sm" onclick={apply} disabled={!pick || pick === tls.cert_id}><Check size={14} /> {t('Apply')}</button>
					</div>
				</div>
			</div>
		</div>
	{/if}
</div>
