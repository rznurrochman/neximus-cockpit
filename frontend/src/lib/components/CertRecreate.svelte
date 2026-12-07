<script lang="ts">
	// Recreate one or several certificates as Let's Encrypt ones: domains (synced from the hosts, editable),
	// verification method, and the pre-checks of each (DNS, port 80, weekly limit). One job for all of them.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { Certificate, RecreatePlan, RecreateItem } from '#lib/types.ts';
	import Modal from './Modal.svelte';
	import Loading from './Loading.svelte';
	import { CircleCheck, TriangleAlert, CircleX, X, Plus, ChevronDown, ChevronRight, RefreshCcw, Cloud } from '@lucide/svelte';

	let { open = $bindable(false), certs = [], ondone }: { open?: boolean; certs?: Certificate[]; ondone?: () => void } = $props();

	type Entry = {
		cert: Certificate;
		plan: RecreatePlan | null;
		error: string | null;
		domains: string[];
		add: string;
		challenge: 'auto' | 'http01' | 'dns01';
		expanded: boolean;
	};
	let entries = $state<Entry[]>([]);
	let loading = $state(false);
	let cfId = $state<number | null>(null);
	let busy = $state(false);

	const single = $derived(entries.length === 1);
	const cfOptions = $derived.by(() => {
		const seen = new Map<number, string>();
		for (const e of entries) for (const c of e.plan?.cloudflare_configs ?? []) seen.set(c.id, c.label);
		return [...seen].map(([id, label]) => ({ id, label }));
	});

	// (re)load the plans when the modal opens
	let loadedFor = '';
	$effect(() => {
		const key = open ? certs.map((c) => c.id).join(',') : '';
		if (!open || key === loadedFor) return;
		loadedFor = key;
		load();
	});
	$effect(() => {
		if (!open) loadedFor = '';
	});

	async function load() {
		loading = true;
		entries = certs.map((c) => ({ cert: c, plan: null, error: null, domains: [], add: '', challenge: 'auto', expanded: certs.length === 1 }));
		await Promise.all(
			entries.map(async (_, i) => {
				try {
					const p = await api.certs.recreatePlan(certs[i].id);
					entries[i].plan = p;
					entries[i].domains = [...(p.suggested_domains ?? [])];
				} catch (e) {
					entries[i].error = e instanceof Error ? e.message : String(e);
					entries[i].domains = [...(certs[i].domains ?? [])];
				}
			})
		);
		cfId = cfOptions[0]?.id ?? null;
		loading = false;
	}

	const wildcard = (e: Entry) => e.domains.some((d) => d.startsWith('*.'));
	const method = (e: Entry): 'http01' | 'dns01' => (wildcard(e) || e.challenge === 'dns01' ? 'dns01' : e.challenge === 'http01' ? 'http01' : 'http01');

	function addDomain(e: Entry) {
		const v = e.add.trim().toLowerCase().replace(/\.$/, '');
		if (v && !e.domains.includes(v)) e.domains = [...e.domains, v];
		e.add = '';
	}
	function removeDomain(e: Entry, d: string) {
		e.domains = e.domains.filter((x) => x !== d);
	}
	function dnsOf(e: Entry, d: string) {
		return e.plan?.dns?.find((x) => x.domain === d) ?? null;
	}

	type Issue = { level: 'red' | 'amber'; text: string };
	function issues(e: Entry): Issue[] {
		const out: Issue[] = [];
		if (e.error) out.push({ level: 'red', text: e.error });
		if (!e.domains.length) out.push({ level: 'red', text: t('No domains') });
		const p = e.plan;
		if (!p) return out;
		for (const d of e.domains) {
			const c = dnsOf(e, d);
			if (!c) {
				if (!d.startsWith('*.')) out.push({ level: 'amber', text: t('{d}: not checked (added here)', { d }) });
			} else if (!c.ok) out.push({ level: 'red', text: `${d}: ${t(c.note)}` });
		}
		if (method(e) === 'http01' && p.port80 && !p.port80.ok) out.push({ level: 'red', text: t('Port 80 is not reachable (needed for HTTP-01)') });
		if (method(e) === 'dns01' && !cfId) out.push({ level: 'red', text: t('DNS-01 needs a Cloudflare account') });
		if (p.rate_limit && !p.rate_limit.ok)
			out.push({ level: 'red', text: t("Let's Encrypt weekly limit reached ({n}/{max})", { n: p.rate_limit.issued_last_7_days, max: p.rate_limit.limit }) });
		return out;
	}
	const totals = $derived.by(() => {
		let red = 0,
			amber = 0;
		for (const e of entries)
			for (const i of issues(e)) {
				if (i.level === 'red') red++;
				else amber++;
			}
		return { red, amber };
	});

	async function submit() {
		const items: RecreateItem[] = entries.map((e) => ({
			id: e.cert.id,
			domains: $state.snapshot(e.domains),
			challenge: wildcard(e) ? 'dns01' : e.challenge,
			cf_config_id: method(e) === 'dns01' ? cfId : null
		}));
		busy = true;
		open = false;
		try {
			await runJob(
				() => api.certs.recreate(items),
				items.length === 1 ? t('Recreate {name}', { name: entries[0].cert.name }) : t('Recreate {n} certificates', { n: items.length })
			);
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
			ondone?.();
		}
	}
</script>

<Modal bind:open title={single ? t('Recreate {name}', { name: certs[0]?.name ?? '' }) : t('Recreate {n} certificates', { n: certs.length })} size="xl">
	{#if loading}
		<Loading />
	{:else}
		<div class="space-y-4">
			<p class="text-[13px] muted">
				{t("A new Let's Encrypt certificate is issued first; only when it succeeds do the sites and proxies switch to it. If it fails, the current certificate stays in use.")}
			</p>

			{#if cfOptions.length}
				<div class="flex flex-wrap items-center gap-2 text-[13px]">
					<Cloud size={14} class="text-orange-400" />
					<span class="muted">{t('Cloudflare account for DNS-01')}</span>
					<select class="select h-8 w-auto" bind:value={cfId}>
						{#each cfOptions as c (c.id)}<option value={c.id}>{c.label}</option>{/each}
					</select>
				</div>
			{/if}

			{#each entries as e (e.cert.id)}
				{@const iss = issues(e)}
				{@const reds = iss.filter((i) => i.level === 'red').length}
				<div class="rounded-xl border border-zinc-200 dark:border-zinc-800">
					<button type="button" class="flex w-full items-center gap-2 px-3 py-2.5 text-left" onclick={() => (e.expanded = !e.expanded)}>
						{#if e.expanded}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
						<span class="font-medium">{e.cert.name}</span>
						{#if e.cert.kind === 'custom'}<span class="pill pill-amber">{t('Imported → Let\'s Encrypt')}</span>{/if}
						<span class="mono truncate text-[12px] muted">{e.domains.join(', ')}</span>
						<span class="ml-auto shrink-0">
							{#if reds}<span class="pill pill-red"><CircleX size={11} /> {reds}</span>
							{:else if iss.length}<span class="pill pill-amber"><TriangleAlert size={11} /> {iss.length}</span>
							{:else}<span class="pill pill-green"><CircleCheck size={11} /> {t('ready')}</span>{/if}
						</span>
					</button>
					{#if e.expanded}
						<div class="space-y-3 border-t border-zinc-200 px-3 py-3 dark:border-zinc-800">
							{#if e.plan}
								<div class="text-[13px]">
									{#if e.plan.replaces_imported}<p>{t("Imported → Let's Encrypt, renews by itself.")}</p>{/if}
									<p class="muted">
										{t('Switches')}: {(e.plan.used_by ?? []).map((u) => u.name).join(', ') || t('no site or proxy uses it yet')}
									</p>
									{#if e.plan.uncovered?.length}<p class="text-amber-500">{t('Wrong name today: {v} not covered', { v: e.plan.uncovered.join(', ') })}</p>{/if}
								</div>
							{/if}

							<div>
								<div class="mb-1 flex items-center gap-2">
									<span class="label m-0">{t('Domains')}</span>
									{#if e.plan}
										<button type="button" class="btn btn-ghost btn-sm" onclick={() => (e.domains = [...(e.plan?.host_domains ?? [])])} disabled={!e.plan.host_domains?.length}>{t('From hosts')}</button>
										<button type="button" class="btn btn-ghost btn-sm" onclick={() => (e.domains = [...(e.plan?.current_domains ?? [])])}>{t('As before')}</button>
									{/if}
								</div>
								<div class="flex flex-wrap gap-1.5">
									{#each e.domains as d (d)}
										{@const c = dnsOf(e, d)}
										<span class="pill {c ? (c.ok ? 'pill-green' : 'pill-red') : 'pill-zinc'}" title={c ? `${c.note} ${c.ips.join(' ')}` : ''}>
											<span class="mono">{d}</span>
											{#if c?.cloudflare}<Cloud size={10} />{/if}
											<button type="button" class="ml-0.5 opacity-70 hover:opacity-100" onclick={() => removeDomain(e, d)} aria-label={t('Remove')}><X size={11} /></button>
										</span>
									{/each}
								</div>
								<div class="mt-2 flex gap-2">
									<input class="input h-8 mono text-[12px]" placeholder="sub.example.com" bind:value={e.add} onkeydown={(ev) => ev.key === 'Enter' && (ev.preventDefault(), addDomain(e))} />
									<button type="button" class="btn btn-sm" onclick={() => addDomain(e)}><Plus size={13} /> {t('Add')}</button>
								</div>
							</div>

							<div class="flex flex-wrap items-center gap-2 text-[13px]">
								<span class="muted">{t('Verification')}</span>
								<select class="select h-8 w-auto" bind:value={e.challenge} disabled={wildcard(e)}>
									<option value="auto">{t('Auto')}</option>
									<option value="http01">{t('HTTP-01')}</option>
									<option value="dns01">{t('DNS-01 Cloudflare')}</option>
								</select>
								{#if wildcard(e)}<span class="text-xs muted">{t('Wildcard: DNS-01 is required')}</span>{/if}
							</div>

							{#if e.plan}
								<div class="grid gap-1.5 rounded-lg bg-zinc-50 p-2.5 text-[12px] dark:bg-obsidian-900">
									{#each e.plan.dns ?? [] as c (c.domain)}
										<div class="flex items-center gap-2">
											{#if c.ok}<CircleCheck size={13} class="text-emerald-400" />{:else}<TriangleAlert size={13} class="text-red-400" />{/if}
											<span class="mono">{c.domain}</span>
											<span class="muted">{t(c.note)}</span>
											{#if c.cloudflare}<span class="pill pill-zinc">Cloudflare</span>{/if}
											<span class="mono ml-auto muted">{(c.ips ?? []).join(' ')}</span>
										</div>
									{/each}
									<div class="flex items-center gap-2">
										{#if e.plan.port80?.ok}<CircleCheck size={13} class="text-emerald-400" />{:else}<TriangleAlert size={13} class="text-amber-400" />{/if}
										<span>{t('Port 80')}</span>
										<span class="muted">{e.plan.port80?.listening ? t('answers') : t('no answer')} · {e.plan.port80?.firewall_allows ? t('firewall allows it') : t('firewall blocks it')}</span>
									</div>
									<div class="flex items-center gap-2">
										{#if e.plan.rate_limit?.ok}<CircleCheck size={13} class="text-emerald-400" />{:else}<CircleX size={13} class="text-red-400" />{/if}
										<span>{t("Let's Encrypt weekly limit")}</span>
										<span class="mono muted">{e.plan.rate_limit?.issued_last_7_days ?? 0}/{e.plan.rate_limit?.limit ?? 5}</span>
									</div>
								</div>
							{/if}

							{#if iss.length}
								<ul class="space-y-1 text-[12px]">
									{#each iss as i, k (k)}
										<li class={i.level === 'red' ? 'text-red-500' : 'text-amber-500'}>• {i.text}</li>
									{/each}
								</ul>
							{/if}
						</div>
					{/if}
				</div>
			{/each}

			{#if totals.red || totals.amber}
				<div class="rounded-lg border px-3 py-2 text-[13px] {totals.red ? 'border-red-500/30 bg-red-500/10 text-red-500' : 'border-amber-500/30 bg-amber-500/10 text-amber-500'}">
					{t('{red} problem(s), {amber} warning(s). You can still try: a failed certificate leaves its sites unchanged.', { red: totals.red, amber: totals.amber })}
				</div>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" onclick={submit} disabled={loading || busy || session.readOnly || !entries.length || entries.some((e) => !e.domains.length)}>
			<RefreshCcw size={15} /> {single ? t('Recreate') : t('Recreate {n}', { n: entries.length })}
		</button>
	{/snippet}
</Modal>
