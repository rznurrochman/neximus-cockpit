<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { Settings, SystemInfo } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import PanelDomainCard from '#lib/components/PanelDomainCard.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Save } from '@lucide/svelte';

	let s = $state<Settings | null>(null);
	let info = $state<SystemInfo | null>(null);
	let php = $state<string[]>([]);
	let busy = $state(false);

	onMount(async () => {
		try {
			s = await api.admin.settings();
		} catch (e) {
			toasts.error(e);
			s = {};
		}
		api.system.info().then((i) => (info = i)).catch(() => {});
		api.websites.php().then((p) => (php = p.installed)).catch(() => {});
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!s) return;
		busy = true;
		try {
			s = await api.admin.saveSettings(s);
			toasts.ok(t('Settings saved'));
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	// keys shown in the form; others are kept as they are
	// panel_domain is owned by the Panel domain card
	const known = ['panel_name', 'letsencrypt_email', 'public_ipv4', 'public_ipv6', 'default_php', 'backup_keep_days', 'panel_domain', 'owners_can_share'];
	// stored as text on some servers
	const truthy = (v: unknown) => v === true || v === 'true' || v === '1' || v === 1;
	const extra = $derived(s ? Object.keys(s).filter((k) => !known.includes(k)) : []);
</script>

<svelte:head><title>{t("Settings · Cockpit")}</title></svelte:head>

<PageHeader title={t("Settings")} subtitle={info ? t("Cockpit {panel_version} on {hostname}", { panel_version: info.panel_version, hostname: info.hostname }) : ''} />

{#if !s}
	<Loading />
{:else}
	<form class="card max-w-3xl space-y-4 p-4" onsubmit={save}>
		<div class="grid gap-4 sm:grid-cols-2">
			<div><label class="label" for="pn">{t("Panel name")}</label><input id="pn" class="input" bind:value={s.panel_name} placeholder={t("Cockpit")} /></div>
			<div><label class="label" for="le">{t("Let's Encrypt email")}</label><input id="le" class="input" type="email" bind:value={s.letsencrypt_email} placeholder={t("admin@example.com")} /><p class="hint">{t("Expiry notices from Let's Encrypt.")}</p></div>
			<div><label class="label" for="v4">{t("Public IPv4")}</label><input id="v4" class="input mono" bind:value={s.public_ipv4} placeholder={info?.public_ipv4 ?? ''} /><p class="hint">{t("Used for Cloudflare A records.")}</p></div>
			<div><label class="label" for="v6">{t("Public IPv6")}</label><input id="v6" class="input mono" bind:value={s.public_ipv6} placeholder={info?.public_ipv6 ?? 'none'} /></div>
			<div><label class="label" for="dp">{t("Default PHP")}</label><select id="dp" class="select" bind:value={s.default_php}><option value={undefined}>{t("Newest installed")}</option>{#each php as v (v)}<option value={v}>PHP {v}</option>{/each}</select></div>
			<div><label class="label" for="bk">{t("Keep backups (days)")}</label><input id="bk" class="input" type="number" min="1" bind:value={s.backup_keep_days} /></div>
			<div class="sm:col-span-2">
				<Toggle checked={truthy(s.owners_can_share)} label={t("Owners can share")} hint={t("Users may add collaborators (viewer, operator, manager) to their own websites, stacks, databases, proxies and mail domains. Off: only administrators share.")} onchange={(v: boolean) => s && (s.owners_can_share = v ? '1' : '0')} />
			</div>
			{#each extra as k (k)}
				<div><label class="label" for="x-{k}">{k}</label><input id="x-{k}" class="input mono" value={String(s[k] ?? '')} oninput={(e) => s && (s[k] = (e.target as HTMLInputElement).value)} /></div>
			{/each}
		</div>
		<div class="flex justify-end"><button class="btn btn-primary" disabled={busy}><Save size={15} /> {t("Save")}</button></div>
	</form>
	<div class="mt-6"><PanelDomainCard /></div>
{/if}
