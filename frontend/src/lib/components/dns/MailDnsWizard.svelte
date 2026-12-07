<script lang="ts">
	// Email DNS wizard of a mail domain (phase 12, F7): MX, mail host, SPF, DKIM, DMARC, PTR, HELO — with the exact
	// records to publish, copy buttons, and "fix with Cloudflare" for the fixable ones. Works without Cloudflare too.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { MailDnsReport, MailDnsCheck, MailDnsStatus, CloudflareConfig } from '#lib/types.ts';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { CircleCheck, CircleAlert, TriangleAlert, Info, CircleHelp, RefreshCw, Cloud, ArrowUpRight, Wrench } from '@lucide/svelte';

	let { domain, canManage = false }: { domain: string; canManage?: boolean } = $props();

	let report = $state<MailDnsReport | null>(null);
	let loading = $state(false);
	let error = $state('');
	let picked = $state<Set<string>>(new Set());
	let cfs = $state<CloudflareConfig[]>([]);
	let cf = $state<number | null>(null);
	let busy = $state(false);
	let lastFix = $state<{ applied: { id: string; action: string }[]; skipped: { id: string; reason: string }[] } | null>(null);

	async function run() {
		loading = true;
		error = '';
		try {
			report = await api.mail.dnsCheck(domain);
			picked = new Set(report.checks.filter((c) => c.fixable && c.status !== 'ok' && c.recommended).map((c) => c.id));
			cf = report.cloudflare?.cf_config_id ?? cf;
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		} finally {
			loading = false;
		}
	}
	$effect(() => {
		void domain;
		run();
		api.cloudflare
			.list()
			.then((c) => (cfs = c))
			.catch(() => (cfs = []));
	});

	const icon = (s: MailDnsStatus) => ({ ok: CircleCheck, warn: TriangleAlert, error: CircleAlert, info: Info, unknown: CircleHelp })[s];
	const tone = (s: MailDnsStatus) =>
		({
			ok: 'text-emerald-600 dark:text-emerald-400',
			warn: 'text-amber-600 dark:text-amber-400',
			error: 'text-red-600 dark:text-red-400',
			info: 'text-sky-600 dark:text-sky-400',
			unknown: 'text-zinc-500'
		})[s];
	const label = (id: string) =>
		({ mx: 'MX', mail_host: t('Mail host'), spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC', ptr4: 'PTR (IPv4)', ptr6: 'PTR (IPv6)', helo: 'HELO' })[id] ?? id;
	const recText = (c: MailDnsCheck) => (c.recommended ? `${c.recommended.priority != null ? c.recommended.priority + ' ' : ''}${c.recommended.content}` : '');
	const isPtr = (c: MailDnsCheck) => c.id === 'ptr4' || c.id === 'ptr6';

	function toggle(id: string) {
		const n = new Set(picked);
		if (n.has(id)) n.delete(id);
		else n.add(id);
		picked = n;
	}

	async function fix(checks: string[]) {
		if (!checks.length) return;
		const names = checks.map((c) => (c === 'dmarc_next' ? t('raise DMARC') : label(c))).join(', ');
		if (!(await dialogs.confirm({ title: t('Publish in Cloudflare?'), body: t('Records for: {names}. Existing SPF/DMARC records are updated in place; extra MX records are kept (remove old ones yourself).', { names }), confirm: t('Publish') }))) return;
		busy = true;
		try {
			const r = await api.mail.dnsFix(domain, checks, cf ?? undefined);
			lastFix = r;
			if (r.applied.length) toasts.ok(t('{n} records published', { n: r.applied.length }));
			if (r.skipped.length) toasts.push('info', t('{n} skipped: {why}', { n: r.skipped.length, why: r.skipped[0].reason }));
			await run();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	const fixable = $derived(report ? report.checks.filter((c) => c.fixable && c.status !== 'ok' && c.recommended) : []);
	const stageLabel = (s: string | null) => (s ? ({ missing: t('missing'), none: 'p=none', quarantine: 'p=quarantine', reject: 'p=reject', invalid: t('invalid') } as Record<string, string>)[s] ?? s : '—');
</script>

<div class="space-y-3">
	<div class="flex flex-wrap items-center gap-2">
		<div class="min-w-0 flex-1">
			<div class="text-[13px] font-medium">{t('Email DNS check')}</div>
			<p class="text-[12px] muted">{t('Checks what receiving servers see for {domain}, and the exact records to publish.', { domain })}</p>
		</div>
		{#if report}
			<div class="flex flex-wrap gap-1.5 text-[11.5px]">
				{#if report.summary.ok}<span class="pill pill-green">{report.summary.ok} OK</span>{/if}
				{#if report.summary.warn}<span class="pill pill-amber">{report.summary.warn} {t('warnings')}</span>{/if}
				{#if report.summary.error}<span class="pill pill-red">{report.summary.error} {t('problems')}</span>{/if}
			</div>
		{/if}
		<button class="btn btn-sm" onclick={run} disabled={loading}><RefreshCw size={13} class={loading ? 'animate-spin' : ''} /> {t('Check again')}</button>
	</div>

	{#if loading && !report}
		<Loading rows={4} />
	{:else if error}
		<div class="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-[13px] text-red-700 dark:text-red-300">{error}</div>
	{:else if report}
		<div class="flex flex-wrap gap-x-4 gap-y-1 text-[12px] muted">
			<span>{t('Server')}: <span class="mono">{report.server.ipv4 ?? '—'}</span>{#if report.server.ipv6} · <span class="mono">{report.server.ipv6}</span>{/if}</span>
			<span>HELO: <span class="mono">{report.server.helo}</span></span>
			<span>{#if report.cloudflare}<Cloud size={12} class="inline text-orange-500" /> {t('Cloudflare zone {zone} ({label})', { zone: report.cloudflare.zone_name, label: report.cloudflare.label })}{:else}{t('Not in a Cloudflare zone of yours: publish the records at your DNS provider.')}{/if}</span>
		</div>

		<div class="grid gap-2 md:grid-cols-2">
			{#each report.checks as c (c.id)}
				{@const Icon = icon(c.status)}
				<div class="rounded-md border p-3 {c.status === 'error' ? 'border-red-500/30' : c.status === 'warn' ? 'border-amber-500/30' : 'border-zinc-200 dark:border-zinc-800'}">
					<div class="flex items-start gap-2">
						<Icon size={16} class="mt-0.5 shrink-0 {tone(c.status)}" />
						<div class="min-w-0 flex-1">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="text-[13px] font-medium">{label(c.id)}</span>
								<span class="text-[12.5px]">{c.title}</span>
								{#if c.id === 'spf' && report.spf_lookups != null}
									<span class="pill {report.spf_lookups > 10 ? 'pill-red' : report.spf_lookups >= 8 ? 'pill-amber' : 'pill-zinc'}" title={t('DNS lookups needed to evaluate SPF (limit 10)')}>{report.spf_lookups}/10</span>
								{/if}
							</div>
							{#if c.detail}<p class="mt-0.5 text-[12px] break-words muted">{c.detail}</p>{/if}
							{#if c.found.length}
								<div class="mt-1.5 space-y-0.5">
									{#each c.found as v, i (i)}<div class="mono text-[11.5px] break-all text-zinc-600 dark:text-zinc-400">{v}</div>{/each}
								</div>
							{/if}
						</div>
						{#if c.fixable && c.status !== 'ok' && c.recommended && canManage}
							<input type="checkbox" class="checkbox mt-0.5" checked={picked.has(c.id)} onchange={() => toggle(c.id)} aria-label={t('Fix {what}', { what: label(c.id) })} />
						{/if}
					</div>
					{#if c.recommended && c.status !== 'ok'}
						<div class="mt-2 rounded border border-dashed border-zinc-300 p-2 dark:border-zinc-700">
							<div class="mb-1 flex items-center justify-between gap-2 text-[11px] font-medium tracking-wide uppercase muted">
								<span>{c.replaces ? t('Replace with') : t('Publish')}</span>
								<CopyButton text={recText(c)} />
							</div>
							<div class="grid grid-cols-[50px_1fr] gap-x-2 gap-y-0.5 text-[12px]">
								<span class="muted">{t('Type')}</span><span class="mono">{c.recommended.type}</span>
								<span class="muted">{t('Name')}</span><span class="mono break-all">{c.recommended.name}</span>
								<span class="muted">{t('Value')}</span><span class="mono break-all">{recText(c)}</span>
							</div>
							{#if c.replaces}<div class="mt-1 text-[11.5px] break-all muted">{t('Replaces')}: <span class="mono line-through">{c.replaces}</span></div>{/if}
							{#if isPtr(c)}
								<p class="mt-1.5 text-[11.5px] text-sky-700 dark:text-sky-300">{t('PTR (reverse DNS) is set at your VPS/server provider (often "Reverse DNS" in its control panel), not in Cloudflare. Set it to the HELO name above.')}</p>
							{:else if !c.fixable}
								<p class="mt-1.5 text-[11.5px] muted">{t('Publish this record at the DNS provider of {domain}.', { domain })}</p>
							{/if}
						</div>
					{/if}
					{#if c.id === 'dmarc'}
						<div class="mt-2 text-[12px]">
							<div class="flex flex-wrap items-center gap-1.5">
								<span class="muted">{t('Policy stage')}:</span>
								{#each ['none', 'quarantine', 'reject'] as s, i (s)}
									{#if i}<span class="muted">→</span>{/if}
									<span class="pill {report.dmarc_stage.current === s ? 'pill-green' : 'pill-zinc'}">{s}</span>
								{/each}
							</div>
							<p class="mt-1 muted">{report.dmarc_stage.explanation}</p>
							{#if report.dmarc_stage.next && report.dmarc_stage.next_record}
								<div class="mt-1.5 flex flex-wrap items-center gap-2">
									<span class="mono text-[11.5px] break-all">{report.dmarc_stage.next_record}</span>
									<CopyButton text={report.dmarc_stage.next_record} />
									{#if canManage && report.cloudflare}
										<button class="btn btn-sm" disabled={busy} onclick={() => fix(['dmarc_next'])}><ArrowUpRight size={13} /> {t('Raise DMARC to {stage}', { stage: stageLabel(report.dmarc_stage.next) })}</button>
									{/if}
								</div>
							{/if}
						</div>
					{/if}
				</div>
			{/each}
		</div>

		{#if canManage && fixable.length}
			<div class="flex flex-wrap items-center gap-2 rounded-md border border-orange-500/30 bg-orange-500/5 p-3">
				<Wrench size={15} class="text-orange-500" />
				<span class="min-w-0 flex-1 text-[13px]">{t('{n} of {m} problems can be fixed automatically in Cloudflare.', { n: picked.size, m: fixable.length })}</span>
				{#if !report.cloudflare && cfs.length}
					<select class="select h-8 w-auto text-[13px]" bind:value={cf} aria-label={t('Cloudflare account')}>
						{#each cfs as c (c.id)}<option value={c.id}>{c.label}</option>{/each}
					</select>
				{/if}
				<button class="btn btn-primary btn-sm" disabled={busy || !picked.size} onclick={() => fix([...picked])}><Cloud size={13} /> {t('Fix with Cloudflare')}</button>
			</div>
		{/if}

		{#if lastFix && (lastFix.applied.length || lastFix.skipped.length)}
			<div class="rounded-md border border-zinc-200 p-3 text-[12.5px] dark:border-zinc-800">
				{#each lastFix.applied as a, i ('a' + i)}<div><CircleCheck size={13} class="inline text-emerald-500" /> {label(a.id)}: {a.action === 'created' ? t('created') : t('updated')}</div>{/each}
				{#each lastFix.skipped as s, i ('s' + i)}<div class="muted"><Info size={13} class="inline" /> {label(s.id)}: {s.reason}</div>{/each}
			</div>
		{/if}
	{/if}
</div>
