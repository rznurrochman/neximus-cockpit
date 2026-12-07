<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	// "Issue an SSL certificate" + "Create Cloudflare DNS records" options shared by the website and proxy forms.
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { CloudflareConfig, CfZoneMatch } from '#lib/types.ts';
	import type { SslOpt, DnsOpt } from '#lib/forms.ts';
	import Toggle from './Toggle.svelte';

	let { ssl = $bindable(), dns = $bindable(), wildcard = false, domains = [] }: { ssl: SslOpt; dns: DnsOpt; wildcard?: boolean; domains?: string[] } = $props();
	let cfs = $state<CloudflareConfig[]>([]);
	// phase 12 (F7): a Cloudflare zone of mine holds the first domain → offer "point DNS to this server"
	let match = $state<CfZoneMatch | null>(null);
	let matchTimer: ReturnType<typeof setTimeout> | null = null;
	let offered = '';
	$effect(() => {
		const d = (domains[0] ?? '').replace(/^\*\./, '').trim().toLowerCase();
		if (matchTimer) clearTimeout(matchTimer);
		if (!cfs.length || !d || !d.includes('.')) {
			match = null;
			return;
		}
		matchTimer = setTimeout(async () => {
			try {
				const m = await api.cloudflare.match(d);
				match = m;
				// first time a zone is found for this domain: switch the option on with automatic account choice
				if (m && offered !== d && !dns.enabled) {
					offered = d;
					dns.enabled = true;
					dns.cf_config_id = 0;
				}
			} catch {
				match = null;
			}
		}, 500);
	});

	onMount(async () => {
		if (!session.can('can_manage_proxy_ssl')) return;
		try {
			cfs = await api.cloudflare.list();
			if (cfs.length) {
				ssl.cf_config_id ??= cfs[0].id;
				dns.cf_config_id ??= cfs[0].id;
			}
		} catch {
			/* no access */
		}
	});

	$effect(() => {
		if (wildcard && ssl.issue) ssl.challenge = 'dns01';
	});
</script>

{#if session.can('can_manage_proxy_ssl')}
	<div class="space-y-3 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
		<Toggle bind:checked={ssl.issue} label={t("Issue a Let's Encrypt certificate")} hint={t("HTTPS for all domains; renewed automatically.")} />
		{#if ssl.issue}
			<div class="grid gap-3 pl-10 sm:grid-cols-2">
				<div>
					<label class="label" for="ch">{t("Challenge")}</label>
					<select id="ch" class="select" bind:value={ssl.challenge}>
						<option value="http01" disabled={wildcard}>{t("HTTP-01 (domain points here)")}</option>
						<option value="dns01" disabled={!cfs.length}>{t("DNS-01 via Cloudflare")}{wildcard ? t(' (wildcard)') : ''}</option>
					</select>
				</div>
				{#if ssl.challenge === 'dns01'}
					<div>
						<label class="label" for="cfa">{t("Cloudflare account")}</label>
						<select id="cfa" class="select" bind:value={ssl.cf_config_id}>
							{#each cfs as c (c.id)}<option value={c.id}>{c.label}</option>{/each}
						</select>
					</div>
				{/if}
			</div>
		{/if}
		<div class="border-t border-zinc-200 pt-3 dark:border-zinc-800">
			<Toggle bind:checked={dns.enabled} disabled={!cfs.length} label={match ? t('Point DNS to this server') : t("Create Cloudflare DNS records")} hint={cfs.length ? (match ? t('Zone {zone} found in your Cloudflare account {label}: A/AAAA records for every domain are created or updated.', { zone: match.zone_name, label: match.label }) : t('A/AAAA records to this server for every domain.')) : t('Add a Cloudflare token first (Cloudflare DNS).')} />
			{#if dns.enabled}
				<div class="mt-3 grid gap-3 pl-10 sm:grid-cols-2">
					<div>
						<label class="label" for="cfd">{t("Cloudflare account")}</label>
						<select id="cfd" class="select" bind:value={dns.cf_config_id}>
							<option value={0}>{t('Automatic (account holding the zone)')}</option>
							{#each cfs as c (c.id)}<option value={c.id}>{c.label}</option>{/each}
						</select>
					</div>
					<div class="flex items-end pb-1"><Toggle bind:checked={dns.proxied} label={t("Proxied (orange cloud)")} /></div>
				</div>
			{/if}
		</div>
	</div>
{/if}
