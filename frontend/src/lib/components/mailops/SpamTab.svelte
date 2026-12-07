<script lang="ts">
	// Rspamd history + stats + learn spam/ham from an uploaded .eml (phase 12, F12). rspamd's configuration is never changed.
	import DataTable, { type Col, type Filter } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { date } from '#lib/format.ts';
	import type { SpamRow } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { ShieldAlert, RefreshCw, Upload, ThumbsDown, ThumbsUp } from '@lucide/svelte';

	let rows = $state<SpamRow[] | null>(null);
	let stat = $state<Record<string, unknown> | null>(null);
	let detail = $state<SpamRow | null>(null);
	let detailOpen = $state(false);
	let learnOpen = $state(false);
	let learnFile = $state<File | null>(null);
	let learnSpam = $state(true);
	let busy = $state(false);
	const ro = $derived(session.readOnly);

	async function load() {
		rows = null;
		try {
			rows = await api.mail.spamHistory(300);
		} catch (e) {
			toasts.error(e);
			rows = [];
		}
		if (session.isAdmin) api.mail.spamStat().then((s) => (stat = s)).catch(() => (stat = null));
	}
	onMount(load);

	async function learn(e: SubmitEvent) {
		e.preventDefault();
		if (!learnFile) return;
		if (learnFile.size > 10 * 1024 * 1024) {
			toasts.push('error', t('The message is larger than 10 MB.'));
			return;
		}
		busy = true;
		try {
			const r = await api.mail.spamLearn(learnFile, learnSpam);
			toasts.ok(r.learned ? (learnSpam ? t('Learned as spam') : t('Learned as not spam')) : t('Rspamd already knew this message'));
			learnOpen = false;
			learnFile = null;
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}

	const num = (k: string) => (stat && typeof stat[k] === 'number' ? (stat[k] as number) : null);
	const actions = $derived(stat && stat.actions && typeof stat.actions === 'object' ? Object.entries(stat.actions as Record<string, number>).filter(([, v]) => typeof v === 'number') : []);
	const actionPill = (a: string) =>
		({ reject: 'pill-red', 'soft reject': 'pill-amber', greylist: 'pill-amber', 'add header': 'pill-amber', 'rewrite subject': 'pill-amber', 'no action': 'pill-green' })[a] ?? 'pill-zinc';
	const scorePill = (r: SpamRow) => (r.required && r.score >= r.required ? 'pill-red' : r.score >= 5 ? 'pill-amber' : 'pill-zinc');

	const columns: Col<SpamRow>[] = [
		{ key: 'time', label: t('Time'), sort: (r) => r.time },
		{ key: 'action', label: t('Action'), sort: (r) => r.action },
		{ key: 'score', label: t('Score'), sort: (r) => r.score },
		{ key: 'from', label: t('From'), sort: (r) => r.sender },
		{ key: 'rcpt', label: t('To'), sort: (r) => r.rcpt[0] },
		{ key: 'subject', label: t('Subject'), sort: (r) => r.subject },
		{ key: 'ip', label: t('IP'), sort: (r) => r.ip }
	];
	const filters: Filter<SpamRow>[] = [
		{
			key: 'action',
			label: t('Action'),
			options: ['reject', 'add header', 'greylist', 'soft reject', 'rewrite subject', 'no action'].map((a) => ({ value: a, label: a, test: (r: SpamRow) => r.action === a }))
		}
	];
</script>

{#if session.isAdmin && stat}
	<div class="grid grid-cols-2 gap-2 border-b border-zinc-200 p-3 sm:grid-cols-4 dark:border-zinc-800/80">
		{#each [[t('Scanned'), num('scanned')], [t('Learned'), num('learned')], [t('Spam learned'), num('spam_count')], [t('Ham learned'), num('ham_count')]] as [l, v] (l)}
			<div class="rounded-md border border-zinc-200 p-2.5 dark:border-zinc-800"><div class="text-[11px] tracking-wide uppercase muted">{l}</div><div class="mono text-lg tabular-nums">{v ?? '—'}</div></div>
		{/each}
		{#if actions.length}
			<div class="col-span-2 flex flex-wrap gap-1.5 sm:col-span-4">
				{#each actions as [a, n] (a)}<span class="pill {actionPill(a)}">{a}: {n}</span>{/each}
			</div>
		{/if}
	</div>
{/if}

<DataTable
	key="mail-spam"
	{rows}
	rowId={(r) => `${r.time}-${r.message_id ?? ''}-${r.rcpt.join(',')}`}
	{columns}
	{filters}
	search={(r) => [r.sender, r.subject, r.ip, r.message_id, ...r.rcpt, ...r.symbols.map((s) => s.name)]}
	placeholder={t('Search sender, subject, IP or symbol')}
	emptyTitle={t('No messages scanned yet')}
	emptyIcon={ShieldAlert}
	defaultSort={{ key: 'time', dir: 'desc' }}
>
	{#snippet toolbar()}
		<button class="btn btn-sm" onclick={load}><RefreshCw size={13} /> {t('Refresh')}</button>
		<!-- learning changes rspamd's shared Bayes data: admin only (security review, phase 12) -->
		{#if session.isAdmin}<button class="btn btn-sm" onclick={() => (learnOpen = true)} disabled={ro}><Upload size={13} /> {t('Learn from .eml')}</button>{/if}
	{/snippet}
	{#snippet row(r)}
		<td data-label={t('Time')} class="whitespace-nowrap muted"><button class="link text-left" onclick={() => ((detail = r), (detailOpen = true))}>{date(r.time)}</button></td>
		<td data-label={t('Action')}><span class="pill {actionPill(r.action)}">{r.action}</span></td>
		<td data-label={t('Score')} class="tabular-nums"><span class="pill {scorePill(r)}">{r.score.toFixed(1)}{#if r.required != null} / {r.required}{/if}</span></td>
		<td data-label={t('From')} class="mono text-[12px] break-all">{r.sender ?? '—'}</td>
		<td data-label={t('To')} class="mono text-[12px] break-all">{r.rcpt.join(', ')}</td>
		<td data-label={t('Subject')} class="max-w-xs break-words">{r.subject ?? ''}</td>
		<td data-label={t('IP')} class="mono text-[12px]">{r.ip ?? ''}</td>
	{/snippet}
</DataTable>

<Modal bind:open={detailOpen} title={t('Scan result')} size="lg">
	{#if detail}
		<div class="space-y-3 text-[13px]">
			<div class="grid grid-cols-[90px_1fr] gap-x-3 gap-y-1">
				<span class="muted">{t('Subject')}</span><span class="break-words">{detail.subject ?? '—'}</span>
				<span class="muted">{t('From')}</span><span class="mono break-all">{detail.sender ?? '—'}</span>
				<span class="muted">{t('To')}</span><span class="mono break-all">{detail.rcpt.join(', ')}</span>
				<span class="muted">{t('Message ID')}</span><span class="mono break-all">{detail.message_id ?? '—'}</span>
				<span class="muted">{t('Action')}</span><span><span class="pill {actionPill(detail.action)}">{detail.action}</span> · {detail.score.toFixed(2)}{#if detail.required != null} / {detail.required}{/if}</span>
			</div>
			<div>
				<div class="mb-1 text-[11px] font-medium tracking-wide uppercase muted">{t('Symbols')}</div>
				<div class="flex flex-wrap gap-1.5">
					{#each [...detail.symbols].sort((a, b) => b.score - a.score) as s (s.name)}
						<span class="pill {s.score > 0 ? 'pill-amber' : s.score < 0 ? 'pill-green' : 'pill-zinc'} mono">{s.name} {s.score > 0 ? '+' : ''}{s.score.toFixed(2)}</span>
					{/each}
				</div>
			</div>
		</div>
	{/if}
	{#snippet footer()}<button class="btn" onclick={() => (detailOpen = false)}>{t('Close')}</button>{/snippet}
</Modal>

<Modal bind:open={learnOpen} title={t('Teach rspamd')} size="sm">
	<form id="learn" class="space-y-3" onsubmit={learn}>
		<p class="text-[13px] muted">{t('Upload a message saved as .eml (in most mail clients: "Save as" or "Download message"). Rspamd learns from it; its configuration is not changed.')}</p>
		<input type="file" class="input" accept=".eml,message/rfc822" required onchange={(e) => (learnFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} aria-label={t('Message file')} />
		<div class="flex flex-wrap gap-2">
			<button type="button" class="btn btn-sm {learnSpam ? 'btn-danger' : ''}" onclick={() => (learnSpam = true)}><ThumbsDown size={13} /> {t('This is spam')}</button>
			<button type="button" class="btn btn-sm {!learnSpam ? 'btn-primary' : ''}" onclick={() => (learnSpam = false)}><ThumbsUp size={13} /> {t('This is not spam')}</button>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (learnOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="learn" disabled={busy || !learnFile}>{t('Learn')}</button>
	{/snippet}
</Modal>
