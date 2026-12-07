<script lang="ts">
	// Admin → Settings: the panel on its own domain (nginx + Let's Encrypt + WAF + login rate limit + basic auth).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { PanelDomain } from '#lib/types.ts';
	import { inDays, day } from '#lib/format.ts';
	import Toggle from './Toggle.svelte';
	import Loading from './Loading.svelte';
	import { Globe, ExternalLink, CircleCheck, TriangleAlert, Trash2, Check } from '@lucide/svelte';

	let pd = $state<PanelDomain | null>(null);
	let f = $state({ domain: '', waf: true, basic: false, user: 'admin', password: '', password2: '' });
	let busy = $state(false);
	let doneUrl = $state<string | null>(null);

	async function load() {
		try {
			pd = await api.admin.panelDomain();
			f.domain = pd.domain ?? '';
			f.waf = pd.waf ?? true;
			f.basic = !!pd.basic_auth?.enabled;
			f.user = pd.basic_auth?.user || 'admin';
			f.password = '';
			f.password2 = '';
		} catch (e) {
			toasts.error(e);
		}
	}
	onMount(load);

	// a password is needed when basic auth is switched on for the first time
	const needPassword = $derived(f.basic && !pd?.basic_auth?.enabled);
	const pwError = $derived(
		f.basic && (f.password || f.password2)
			? f.password !== f.password2
				? t('Passwords differ')
				: f.password.length < 8
					? t('At least 8 characters')
					: ''
			: needPassword
				? t('Set a password')
				: ''
	);

	async function apply(e: SubmitEvent) {
		e.preventDefault();
		if (!f.domain.trim()) return;
		busy = true;
		doneUrl = null;
		const domain = f.domain.trim().toLowerCase();
		const j = await runJob(
			() =>
				api.admin.setPanelDomain({
					domain,
					waf: f.waf,
					basic_auth: { enabled: f.basic, user: f.user.trim(), password: f.password || undefined }
				}),
			t('Panel domain {d}', { d: domain })
		);
		busy = false;
		if (j?.status === 'done') doneUrl = `https://${domain}/`;
		load();
	}

	async function remove() {
		if (!(await dialogs.confirm({ title: t('Remove the panel domain?'), body: t('The panel stays reachable through IP:7843.'), confirm: t('Remove'), danger: true }))) return;
		busy = true;
		await runJob(() => api.admin.setPanelDomain({ domain: '', waf: f.waf, basic_auth: { enabled: false, user: '' } }), t('Remove panel domain'));
		busy = false;
		doneUrl = null;
		load();
	}
</script>

<div class="card max-w-3xl">
	<div class="card-head">
		<Globe size={15} class="text-orange-400" />
		<span class="card-title">{t('Panel domain')}</span>
		{#if pd?.url}<a class="link ml-auto inline-flex items-center gap-1 text-xs" href={pd.url} target="_blank" rel="noopener">{pd.url} <ExternalLink size={12} /></a>{/if}
	</div>
	{#if !pd}
		<Loading />
	{:else}
		<form class="space-y-4 p-4" onsubmit={apply}>
			<div>
				<label class="label" for="pdd">{t('Domain or subdomain')}</label>
				<input id="pdd" class="input mono" bind:value={f.domain} placeholder="panel.example.com" required />
				<p class="hint">{t('Point an A record at this server first. IP:7843 stays available as a fallback.')}</p>
			</div>

			{#if pd.domain}
				<div class="grid gap-1.5 rounded-lg bg-zinc-50 p-2.5 text-[12px] dark:bg-obsidian-900">
					{#if pd.dns}
						<div class="flex items-center gap-2">
							{#if pd.dns.ok}<CircleCheck size={13} class="text-emerald-400" />{:else}<TriangleAlert size={13} class="text-red-400" />{/if}
							<span class="mono">{pd.dns.domain}</span>
							<span class="muted">{t(pd.dns.note)}</span>
							<span class="mono ml-auto muted">{(pd.dns.ips ?? []).join(' ')}</span>
						</div>
					{/if}
					{#if pd.certificate}
						<div class="flex items-center gap-2">
							{#if pd.certificate.status === 'valid'}<CircleCheck size={13} class="text-emerald-400" />{:else}<TriangleAlert size={13} class="text-amber-400" />{/if}
							<span>{t("Let's Encrypt certificate")}</span>
							<span class="muted" title={day(pd.certificate.expires_at)}>{pd.certificate.status} · {inDays(pd.certificate.expires_at)}</span>
						</div>
					{/if}
				</div>
			{/if}

			<Toggle bind:checked={f.waf} label={t('WAF + login rate limit (10 attempts/min per IP)')} />
			<Toggle bind:checked={f.basic} label={t('Basic auth in front of the panel')} />
			{#if f.basic}
				<div class="grid gap-3 sm:grid-cols-3">
					<div><label class="label" for="pdu">{t('User')}</label><input id="pdu" class="input" bind:value={f.user} required autocomplete="off" /></div>
					<div>
						<label class="label" for="pdp">{t('Password')}</label>
						<input id="pdp" class="input" type="password" bind:value={f.password} autocomplete="new-password" placeholder={pd.basic_auth?.enabled ? t('unchanged') : ''} />
					</div>
					<div><label class="label" for="pdp2">{t('Confirm')}</label><input id="pdp2" class="input" type="password" bind:value={f.password2} autocomplete="new-password" /></div>
				</div>
				<p class="hint">{t('The browser asks for this user and password before the login page (on the domain only, not on IP:7843).')}</p>
				{#if pwError}<p class="text-xs text-red-500">{pwError}</p>{/if}
			{/if}

			{#if doneUrl}
				<div class="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[13px] text-emerald-500">
					<Check size={14} /> {t('Done.')} <a class="link inline-flex items-center gap-1" href={doneUrl} target="_blank" rel="noopener">{t('Open {url}', { url: doneUrl })} <ExternalLink size={12} /></a>
				</div>
			{/if}

			<div class="flex flex-wrap justify-end gap-2">
				{#if pd.domain}<button type="button" class="btn btn-danger" disabled={busy || session.readOnly} onclick={remove}><Trash2 size={15} /> {t('Remove domain')}</button>{/if}
				<button class="btn btn-primary" disabled={busy || session.readOnly || !f.domain.trim() || !!pwError}><Globe size={15} /> {t('Apply')}</button>
			</div>
		</form>
	{/if}
</div>
