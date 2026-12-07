<script lang="ts">
	// Phase 12 F6: per-site protection of a website or proxy — countries, bots, path rate limits, hotlinking, password-protected paths.
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { GeoStatus, PathLimit, Protection, ProtectionDefaults } from '#lib/types.ts';
	import { ago } from '#lib/format.ts';
	import Toggle from '#lib/components/Toggle.svelte';
	import ListEditor from '#lib/components/ListEditor.svelte';
	import { ShieldCheck, Save, Plus, Trash2, Globe, Bot, Gauge, Image, Lock, Search, X, RotateCcw } from '@lucide/svelte';

	let { kind, id, site, canEdit = false }: { kind: 'website' | 'proxy'; id: number; site: string; canEdit?: boolean } = $props();

	let p = $state<Protection | null>(null);
	let saved = $state('');
	let geo = $state<GeoStatus | null>(null);
	let defs = $state<ProtectionDefaults | null>(null);
	let blockedToday = $state<number | null>(null);
	let busy = $state(false);
	let error = $state('');
	let showBad = $state(false);
	let cq = $state('');

	const ro = $derived(!canEdit || session.readOnly);
	const dirty = $derived(!!p && JSON.stringify(p) !== saved);

	const names = $derived.by(() => {
		try {
			return new Intl.DisplayNames([i18n.lang === 'id' ? 'id' : 'en'], { type: 'region' });
		} catch {
			return null;
		}
	});
	const cname = (c: string) => (c === 'ZZ' ? t('Reserved / private') : (names?.of(c) ?? c));

	async function load() {
		error = '';
		try {
			const [v, d] = await Promise.all([api.protection.get(kind, id), api.protection.defaults()]);
			p = normalize(v.protection);
			saved = JSON.stringify(p);
			geo = v.geo;
			defs = d;
		} catch (e) {
			error = errorText(e);
		}
		if (session.isAdmin)
			api.security
				.waf()
				.then((w) => (blockedToday = w.today.by_site.find((s) => s.site === site)?.count ?? 0))
				.catch(() => {});
	}
	onMount(load);

	function normalize(x: Protection): Protection {
		return {
			countries: { mode: x.countries?.mode ?? 'off', list: [...(x.countries?.list ?? [])] },
			bots: { block_bad: !!x.bots?.block_bad, block_empty_ua: !!x.bots?.block_empty_ua, custom_ua: [...(x.bots?.custom_ua ?? [])], allow_verified_search_only: !!x.bots?.allow_verified_search_only },
			path_limits: (x.path_limits ?? []).map((l) => ({ ...l })),
			hotlink: { enabled: !!x.hotlink?.enabled, extensions: [...(x.hotlink?.extensions ?? [])], allowed_referers: [...(x.hotlink?.allowed_referers ?? [])] },
			protected_paths: (x.protected_paths ?? []).map((pp) => ({ path: pp.path, users: pp.users.map((u) => ({ name: u.name, has_password: u.has_password, password: '' })) }))
		};
	}

	function body(x: Protection): Protection {
		const c = $state.snapshot(x) as Protection;
		c.protected_paths = c.protected_paths.map((pp) => ({ path: pp.path, users: pp.users.map((u) => (u.password ? { name: u.name, password: u.password } : { name: u.name })) }));
		return c;
	}

	async function save() {
		if (!p) return;
		busy = true;
		try {
			const v = await api.protection.save(kind, id, body(p));
			p = normalize(v.protection);
			saved = JSON.stringify(p);
			geo = v.geo;
			toasts.ok(t('Protection saved and applied'));
		} catch (e) {
			if (e instanceof ApiError && e.status === 422) toasts.push('error', errorText(e));
			else toasts.error(e);
		} finally {
			busy = false;
		}
	}
	function reset() {
		if (defs) p = normalize(defs.preset);
	}

	const countryChoices = $derived(
		(defs?.countries ?? [])
			.filter((c) => !p?.countries.list.includes(c))
			.filter((c) => !cq || c.toLowerCase().includes(cq.toLowerCase()) || cname(c).toLowerCase().includes(cq.toLowerCase()))
			.slice(0, 40)
	);
	function addCountry(c: string) {
		if (p && !p.countries.list.includes(c)) p.countries.list = [...p.countries.list, c].sort();
		cq = '';
	}
	function addLimits(list: PathLimit[]) {
		if (!p) return;
		const have = new Set(p.path_limits.map((l) => l.pattern));
		p.path_limits = [...p.path_limits, ...list.filter((l) => !have.has(l.pattern)).map((l) => ({ ...l }))];
	}
	function addPath() {
		p?.protected_paths.push({ path: '/admin/', users: [{ name: '', password: '' }] });
	}
</script>

{#if error}
	<p class="text-[13px] text-[var(--red)]">{error}</p>
{:else if !p || !defs}
	<p class="text-[13px] muted">{t('Loading…')}</p>
{:else}
	<div class="space-y-4">
		<div class="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-[13px]" role="note">
			<ShieldCheck size={15} class="mt-0.5 shrink-0 text-[var(--green)]" />
			<span class="min-w-0 flex-1">{t('The safe preset is on by default for every site: bad bots and empty user agents are blocked, and /wp-login.php and /xmlrpc.php are rate limited. Requests from this server and Let\'s Encrypt checks are never blocked.')}</span>
			{#if blockedToday !== null}<span class="pill shrink-0 {blockedToday ? 'pill-amber' : 'pill-zinc'}">{t('{n} blocked today', { n: blockedToday })}</span>{/if}
		</div>
		{#if ro && !session.readOnly}<p class="text-xs muted">{t('Read-only: changing protection needs Manager access.')}</p>{/if}

		<fieldset class="card p-4" disabled={ro}>
			<legend class="sr-only">{t('Countries')}</legend>
			<div class="mb-3 flex flex-wrap items-center gap-2"><Globe size={15} class="muted" /><span class="text-[13.5px] font-semibold">{t('Countries')}</span>
				<span class="ml-auto text-[11.5px] muted">{t('data:')} <a class="link" href={geo?.attribution?.url ?? 'https://db-ip.com'} target="_blank" rel="noreferrer">DB-IP Lite</a> (CC-BY 4.0)</span>
			</div>
			{#if !geo?.available}
				<p class="mb-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12.5px]">{t('The country database is not downloaded yet, so country rules cannot be saved. It downloads by itself; admins can start it in Security → WAF → Geo data.')}</p>
			{/if}
			<div class="mb-3 inline-flex rounded-md border border-zinc-300 p-0.5 dark:border-zinc-700" role="radiogroup" aria-label={t('Country rule')}>
				{#each [['off', t('Off')], ['block', t('Block these countries')], ['allow', t('Allow only these countries')]] as [m, l] (m)}
					<button type="button" role="radio" aria-checked={p.countries.mode === m} class="rounded px-3 py-1 text-[12.5px] {p.countries.mode === m ? 'bg-zinc-200 font-medium dark:bg-zinc-700' : 'muted'}" disabled={ro || (!geo?.available && m !== 'off')} onclick={() => p && (p.countries.mode = m as typeof p.countries.mode)}>{l}</button>
				{/each}
			</div>
			{#if p.countries.mode !== 'off'}
				<div class="mb-2 flex flex-wrap gap-1.5">
					{#each p.countries.list as c (c)}
						<span class="pill pill-zinc inline-flex items-center gap-1"><b class="font-mono">{c}</b> {cname(c)}<button type="button" class="ml-0.5 opacity-70 hover:opacity-100" aria-label={t('Remove {c}', { c })} onclick={() => p && (p.countries.list = p.countries.list.filter((x) => x !== c))} disabled={ro}><X size={11} /></button></span>
					{:else}<span class="text-xs muted">{t('No country chosen yet.')}</span>{/each}
				</div>
				<div class="relative max-w-sm">
					<Search size={13} class="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 muted" />
					<input class="input pl-7" bind:value={cq} placeholder={t('Search a country (name or code)')} aria-label={t('Search a country')} disabled={ro} />
					{#if cq}
						<ul class="absolute z-10 mt-1 max-h-60 w-full overflow-y-auto rounded-md border border-zinc-200 bg-white shadow-lg dark:border-zinc-700 dark:bg-obsidian-850" role="listbox">
							{#each countryChoices as c (c)}<li><button type="button" class="w-full px-3 py-1.5 text-left text-[13px] hover:bg-zinc-100 dark:hover:bg-white/5" onclick={() => addCountry(c)}><b class="font-mono">{c}</b> {cname(c)}</button></li>
							{:else}<li class="px-3 py-1.5 text-[12.5px] muted">{t('No match')}</li>{/each}
						</ul>
					{/if}
				</div>
				<p class="hint mt-2">{p.countries.mode === 'allow' ? t('Visitors from other countries get 403. Private and reserved addresses (ZZ) are always allowed.') : t('Visitors from these countries get 403.')}</p>
			{/if}
		</fieldset>

		<fieldset class="card space-y-3 p-4" disabled={ro}>
			<div class="flex items-center gap-2"><Bot size={15} class="muted" /><span class="text-[13.5px] font-semibold">{t('Bots')}</span></div>
			<Toggle bind:checked={p.bots.block_bad} disabled={ro} label={t('Block known bad bots and scanners')} hint={t('Vulnerability scanners, scrapers and abusive crawlers ({n} names).', { n: defs.bad_bots.length })} />
			<button type="button" class="text-xs link" onclick={() => (showBad = !showBad)}>{showBad ? t('Hide the list') : t('Show the list')}</button>
			{#if showBad}<div class="flex max-h-40 flex-wrap gap-1 overflow-y-auto rounded-md border border-zinc-200 p-2 dark:border-zinc-800">{#each defs.bad_bots as b (b)}<span class="pill pill-zinc font-mono text-[11px]">{b}</span>{/each}</div>{/if}
			<Toggle bind:checked={p.bots.block_empty_ua} disabled={ro} label={t('Block requests without a user agent')} hint={t('Real browsers always send one.')} />
			<Toggle bind:checked={p.bots.allow_verified_search_only} disabled={ro} label={t('Only real Googlebot and Bingbot')} hint={geo?.search_ranges ? t('Requests that claim to be Googlebot/bingbot from other addresses get 403 (lists updated {when}).', { when: ago(geo.search_ranges.updated_at) }) : t('Inactive until Google\'s and Bing\'s crawler address lists are downloaded (with the country data).')} />
			<div>
				<label class="label" for="cua">{t('Also block these user agents (contains, case-insensitive)')}</label>
				<ListEditor id="cua" bind:value={p.bots.custom_ua} rows={3} placeholder="BadCrawler" />
			</div>
		</fieldset>

		<fieldset class="card p-4" disabled={ro}>
			<div class="mb-3 flex flex-wrap items-center gap-2"><Gauge size={15} class="muted" /><span class="text-[13.5px] font-semibold">{t('Rate limits per path')}</span>
				<span class="ml-auto flex gap-1.5">
					<button type="button" class="btn btn-sm" onclick={() => addLimits(defs?.path_presets.wordpress ?? [])} disabled={ro}>+ WordPress</button>
					<button type="button" class="btn btn-sm" onclick={() => addLimits(defs?.path_presets.api ?? [])} disabled={ro}>+ API</button>
				</span>
			</div>
			{#if p.path_limits.length}
				<div class="space-y-2">
					<div class="hidden grid-cols-[1fr_120px_100px_32px] gap-2 text-[11.5px] muted sm:grid"><span>{t('Path (* = anything)')}</span><span>{t('Requests / minute / IP')}</span><span>{t('Burst')}</span><span></span></div>
					{#each p.path_limits as l, i (i)}
						<div class="grid grid-cols-[1fr_32px] gap-2 sm:grid-cols-[1fr_120px_100px_32px]">
							<input class="input mono" bind:value={l.pattern} placeholder="/wp-login.php" aria-label={t('Path')} />
							<input class="input order-3 sm:order-none" type="number" min="1" max="6000" bind:value={l.rpm} aria-label={t('Requests / minute / IP')} />
							<input class="input order-4 sm:order-none" type="number" min="0" max="1000" bind:value={l.burst} aria-label={t('Burst')} />
							<button type="button" class="btn btn-ghost btn-icon order-2 sm:order-none" onclick={() => p?.path_limits.splice(i, 1)} aria-label={t('Remove')} disabled={ro}><Trash2 size={14} /></button>
						</div>
					{/each}
				</div>
			{:else}<p class="text-[12.5px] muted">{t('No path limit.')}</p>{/if}
			<button type="button" class="btn btn-sm mt-2" onclick={() => p?.path_limits.push({ pattern: '/', rpm: 60, burst: 20 })} disabled={ro}><Plus size={13} /> {t('Add path')}</button>
			<p class="hint mt-2">{t('Exact path, or a prefix when it ends with / or *. Over the limit: 429.')}</p>
		</fieldset>

		<fieldset class="card space-y-3 p-4" disabled={ro}>
			<div class="flex items-center gap-2"><Image size={15} class="muted" /><span class="text-[13.5px] font-semibold">{t('Hotlink protection')}</span></div>
			<Toggle bind:checked={p.hotlink.enabled} disabled={ro} label={t('Refuse images and media embedded by other sites')} hint={t('The site\'s own domains are always allowed; direct visits (no referer) too.')} />
			{#if p.hotlink.enabled}
				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="hx">{t('File extensions')}</label>
						<ListEditor id="hx" bind:value={p.hotlink.extensions} rows={3} placeholder="jpg png webp" />
					</div>
					<div>
						<label class="label" for="hr">{t('Also allowed sites')}</label>
						<ListEditor id="hr" bind:value={p.hotlink.allowed_referers} rows={3} placeholder="*.google.com" />
					</div>
				</div>
			{/if}
		</fieldset>

		<fieldset class="card p-4" disabled={ro}>
			<div class="mb-3 flex items-center gap-2"><Lock size={15} class="muted" /><span class="text-[13.5px] font-semibold">{t('Password-protected paths')}</span></div>
			{#each p.protected_paths as pp, i (i)}
				<div class="mb-3 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-2 flex gap-2">
						<input class="input mono" bind:value={pp.path} placeholder="/admin/" aria-label={t('Path')} />
						<button type="button" class="btn btn-ghost btn-icon" onclick={() => p?.protected_paths.splice(i, 1)} aria-label={t('Remove path')} disabled={ro}><Trash2 size={14} /></button>
					</div>
					{#each pp.users as u, j (j)}
						<div class="mb-1.5 grid grid-cols-[1fr_1fr_32px] gap-2">
							<input class="input" bind:value={u.name} placeholder={t('User')} autocomplete="off" aria-label={t('User')} />
							<input class="input" type="password" bind:value={u.password} autocomplete="new-password" placeholder={u.has_password ? t('•••• (unchanged)') : t('Password (8+ characters)')} aria-label={t('Password')} />
							<button type="button" class="btn btn-ghost btn-icon" onclick={() => pp.users.splice(j, 1)} aria-label={t('Remove user')} disabled={ro}><X size={14} /></button>
						</div>
					{/each}
					<button type="button" class="btn btn-ghost btn-sm" onclick={() => pp.users.push({ name: '', password: '' })} disabled={ro}><Plus size={13} /> {t('Add user')}</button>
				</div>
			{/each}
			<button type="button" class="btn btn-sm" onclick={addPath} disabled={ro}><Plus size={13} /> {t('Protect a path')}</button>
			<p class="hint mt-2">{t('Visitors must log in (HTTP basic auth). Passwords are stored as hashes and never shown again; leave the field empty to keep a password.')}</p>
		</fieldset>

		<div class="flex flex-wrap justify-end gap-2">
			<button type="button" class="btn" onclick={reset} disabled={ro}><RotateCcw size={14} /> {t('Back to the safe preset')}</button>
			<button type="button" class="btn btn-primary" onclick={save} disabled={ro || busy || !dirty}><Save size={15} /> {t('Save and apply')}</button>
		</div>
	</div>
{/if}
