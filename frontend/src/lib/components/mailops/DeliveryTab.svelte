<script lang="ts">
	// Delivery log of one address (phase 12, F12): postfix journal + mail.log lines of the last days, via the Logs module.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { LogEntry } from '#lib/types.ts';
	import Empty from '#lib/components/Empty.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { Search, ScrollText, ExternalLink } from '@lucide/svelte';

	let { address: initial = '' }: { address?: string } = $props();
	let address = $state('');
	let days = $state(7);
	let res = $state<{ address: string; entries: LogEntry[]; truncated: boolean } | null>(null);
	let busy = $state(false);

	$effect(() => {
		if (initial && !address) {
			address = initial;
			search();
		}
	});

	async function search(e?: SubmitEvent) {
		e?.preventDefault();
		const a = address.trim().toLowerCase();
		if (!a) return;
		busy = true;
		try {
			res = await api.mail.delivery(a, { since: Date.now() - days * 86400000, limit: 1000 });
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	const fmt = (ms: number) => new Date(ms).toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
	const tone = (m: string) => (/status=sent/.test(m) ? 'text-emerald-600 dark:text-emerald-400' : /status=(bounced|expired)|reject/i.test(m) ? 'text-red-600 dark:text-red-400' : /status=deferred/.test(m) ? 'text-amber-600 dark:text-amber-400' : '');
	const sorted = $derived(res ? [...res.entries].sort((a, b) => a.ts - b.ts) : []);
</script>

<div class="space-y-3 p-4">
	<form class="flex flex-wrap items-end gap-2" onsubmit={search}>
		<div class="min-w-[220px] flex-1">
			<label class="label" for="dl-addr">{t('Address')}</label>
			<input id="dl-addr" class="input mono" type="email" bind:value={address} placeholder="someone@example.com" required />
		</div>
		<div>
			<label class="label" for="dl-days">{t('Period')}</label>
			<select id="dl-days" class="select" bind:value={days}><option value={1}>{t('24 hours')}</option><option value={7}>{t('7 days')}</option><option value={30}>{t('30 days')}</option></select>
		</div>
		<button class="btn btn-primary" disabled={busy}><Search size={14} /> {t('Search')}</button>
	</form>
	<p class="text-[12px] muted">{t('Shows postfix lines that mention the address: accepted, sent, deferred or bounced (green = delivered, amber = retrying, red = failed).')}</p>
	{#if busy && !res}
		<Loading rows={5} />
	{:else if res}
		{#if !sorted.length}
			<Empty icon={ScrollText} title={t('No log lines for {a}', { a: res.address })} text={t('Nothing was sent to or from this address in the chosen period.')} />
		{:else}
			<div class="flex flex-wrap items-center gap-2 text-[12px] muted">
				<span>{t('{n} lines', { n: sorted.length })}{#if res.truncated} · {t('limit reached, narrow the period')}{/if}</span>
				<a class="link ml-auto inline-flex items-center gap-1" href="/logs?sources=journal:postfix,file:mail&q={encodeURIComponent(res.address)}"><ExternalLink size={12} /> {t('Open in Logs')}</a>
			</div>
			<div class="max-h-[60dvh] overflow-auto rounded-md border border-zinc-200 bg-zinc-50 p-2 font-mono text-[11.5px] leading-relaxed dark:border-zinc-800 dark:bg-zinc-950">
				{#each sorted as e, i (i)}
					<div class="break-all {tone(e.message)}"><span class="muted">{fmt(e.ts)}</span> <span class="muted">[{e.source}]</span> {e.message}</div>
				{/each}
			</div>
		{/if}
	{/if}
</div>
