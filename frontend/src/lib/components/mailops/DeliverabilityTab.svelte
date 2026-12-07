<script lang="ts">
	// Deliverability (admin, phase 12 F12): DNSBL listings, PTR, HELO, STARTTLS, outbound port 25, score + advice.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { ago, date } from '#lib/format.ts';
	import type { Deliverability, DeliverabilityPtr } from '#lib/types.ts';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import { CircleCheck, CircleAlert, CircleHelp, RefreshCw, MailCheck, Lightbulb } from '@lucide/svelte';

	let d = $state<Deliverability | null | undefined>(undefined);
	let busy = $state(false);

	onMount(async () => {
		try {
			d = await api.mail.deliverability();
		} catch (e) {
			toasts.error(e);
			d = null;
		}
	});
	async function check() {
		busy = true;
		try {
			d = await api.mail.deliverabilityCheck();
			toasts.ok(t('Deliverability checked: score {n}', { n: d.score }));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	const ptrRows = $derived(d ? (Object.entries(d.ptr ?? {}) as [string, DeliverabilityPtr][]) : []);
	const scoreTone = (s: number) => (s >= 90 ? 'text-emerald-500' : s >= 70 ? 'text-amber-500' : 'text-red-500');
</script>

<div class="space-y-4 p-4">
	<div class="flex flex-wrap items-center gap-2">
		<p class="min-w-0 flex-1 text-[13px] muted">{t('Checks whether other mail servers will trust mail from this server. Runs daily at 06:00 WIB; Telegram warns when a blocklist newly lists the server.')}</p>
		<button class="btn btn-sm btn-primary" disabled={busy} onclick={check}><RefreshCw size={13} class={busy ? 'animate-spin' : ''} /> {t('Check now')}</button>
	</div>
	{#if d === undefined}
		<Loading rows={4} />
	{:else if d === null}
		<Empty icon={MailCheck} title={t('Not checked yet')} text={t('Run the first check now; it takes a few seconds.')} />
	{:else}
		<div class="grid gap-3 lg:grid-cols-[220px_1fr]">
			<div class="flex flex-col items-center justify-center gap-1 rounded-md border border-zinc-200 p-4 dark:border-zinc-800">
				<div class="text-[11px] tracking-wide uppercase muted">{t('Score')}</div>
				<div class="mono text-5xl font-semibold tabular-nums {scoreTone(d.score)}" role="meter" aria-label={t('Score')} aria-valuemin={0} aria-valuemax={100} aria-valuenow={d.score}>{d.score}</div>
				<div class="h-1.5 w-32 overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800"><div class="h-full rounded-full {d.score >= 90 ? 'bg-emerald-500' : d.score >= 70 ? 'bg-amber-500' : 'bg-red-500'}" style="width: {Math.max(0, Math.min(100, d.score))}%"></div></div>
				<span class="text-[12px] {scoreTone(d.score)}">{d.score >= 90 ? t('Good') : d.score >= 70 ? t('Needs attention') : t('Poor')}</span>
				<span class="text-[11.5px] muted" title={date(d.checked_at)}>{t('Checked {when}', { when: ago(d.checked_at) })}</span>
			</div>
			<div class="space-y-2">
				<div class="grid gap-2 sm:grid-cols-2">
					<div class="rounded-md border border-zinc-200 p-3 text-[12.5px] dark:border-zinc-800">
						<div class="mb-1 font-medium">{t('Server')}</div>
						<div class="mono break-all">{d.ipv4 ?? '—'}{#if d.ipv6}<br />{d.ipv6}{/if}</div>
						<div class="mt-1 muted">HELO: <span class="mono">{d.hostname}</span>
							{#if d.helo.resolves_to_server}<CircleCheck size={13} class="inline text-emerald-500" />{:else}<CircleAlert size={13} class="inline text-red-500" /> {t('does not resolve to this server')}{/if}
						</div>
					</div>
					<div class="rounded-md border border-zinc-200 p-3 text-[12.5px] dark:border-zinc-800">
						<div class="mb-1 font-medium">{t('Reverse DNS (PTR)')} {#if d.ptr_ok}<CircleCheck size={13} class="inline text-emerald-500" />{:else}<CircleAlert size={13} class="inline text-red-500" />{/if}</div>
						{#each ptrRows as [fam, p] (fam)}
							<div class="break-all"><span class="muted">{fam}:</span> <span class="mono">{p.names.join(', ') || '—'}</span>
								{#if !p.matches_hostname}<span class="text-amber-600 dark:text-amber-400"> · {t('≠ HELO')}</span>{/if}
								{#if !p.forward_confirmed}<span class="text-amber-600 dark:text-amber-400"> · {t('not forward-confirmed')}</span>{/if}
							</div>
						{:else}<div class="muted">—</div>{/each}
						<p class="mt-1 text-[11.5px] muted">{t('PTR is set at your VPS/server provider.')}</p>
					</div>
					<div class="rounded-md border border-zinc-200 p-3 text-[12.5px] dark:border-zinc-800">
						<div class="mb-1 font-medium">STARTTLS {#if d.tls.starttls && d.tls.matches_hostname}<CircleCheck size={13} class="inline text-emerald-500" />{:else}<CircleAlert size={13} class="inline text-amber-500" />{/if}</div>
						{#if d.tls.starttls}
							<div class="break-all">{t('Certificate')}: <span class="mono">{d.tls.subject ?? '—'}</span></div>
							{#if d.tls.names?.length}<div class="break-all muted mono text-[11.5px]">{d.tls.names.join(', ')}</div>{/if}
							{#if d.tls.not_after}<div class="muted">{t('Expires')}: {d.tls.not_after}</div>{/if}
							{#if !d.tls.matches_hostname}<div class="text-amber-600 dark:text-amber-400">{t('The certificate does not match the HELO name.')}</div>{/if}
						{:else}<div class="text-red-600 dark:text-red-400">{t('Port 25 offers no STARTTLS.')}</div>{/if}
					</div>
					<div class="rounded-md border border-zinc-200 p-3 text-[12.5px] dark:border-zinc-800">
						<div class="mb-1 font-medium">{t('Outbound port 25')} {#if d.port25_out.ok}<CircleCheck size={13} class="inline text-emerald-500" />{:else}<CircleAlert size={13} class="inline text-red-500" />{/if}</div>
						<div class={d.port25_out.ok ? 'muted' : 'text-red-600 dark:text-red-400'}>{d.port25_out.ok ? t('This server can reach other mail servers.') : (d.port25_out.error ?? t('Blocked — ask your provider to open outbound port 25.'))}</div>
					</div>
				</div>
			</div>
		</div>

		<div class="rounded-md border border-zinc-200 dark:border-zinc-800">
			<div class="border-b border-zinc-200 px-3 py-2 text-[13px] font-medium dark:border-zinc-800">{t('Blocklists (DNSBL)')}</div>
			<div class="overflow-x-auto">
				<table class="tbl">
					<thead><tr><th>{t('List')}</th><th>IP</th><th>{t('Status')}</th><th>{t('Note')}</th></tr></thead>
					<tbody>
						{#each d.dnsbl as z, i (i)}
							<tr>
								<td data-label={t('List')} class="mono text-[12px]">{z.zone}</td>
								<td data-label="IP" class="mono text-[12px]">{z.ip}</td>
								<td data-label={t('Status')}>
									{#if z.listed === true}<span class="pill pill-red"><CircleAlert size={11} /> {t('Listed')}</span>
									{:else if z.listed === false}<span class="pill pill-green"><CircleCheck size={11} /> {t('Not listed')}</span>
									{:else}<span class="pill pill-zinc" title={t('The list refused or could not answer the query (e.g. Spamhaus refuses public resolvers).')}><CircleHelp size={11} /> {t('Unknown')}</span>{/if}
								</td>
								<td data-label={t('Note')} class="text-[12px] break-words muted">{[z.codes.join(', '), z.note].filter(Boolean).join(' · ')}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>

		{#if d.advice.length}
			<div class="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-[13px]">
				<div class="mb-1 flex items-center gap-1.5 font-medium"><Lightbulb size={14} class="text-amber-500" /> {t('Advice')}</div>
				<ul class="list-disc space-y-0.5 pl-5">{#each d.advice as a, i (i)}<li>{a}</li>{/each}</ul>
			</div>
		{/if}
	{/if}
</div>
