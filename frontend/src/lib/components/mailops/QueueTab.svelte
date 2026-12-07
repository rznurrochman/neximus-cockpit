<script lang="ts">
	// Postfix queue (phase 12, F12): list, headers, flush (admin), delete selected / by sender / by domain.
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { allowed } from '#lib/access.ts';
	import { bytes, duration, date } from '#lib/format.ts';
	import type { MailQueue, MailQueueEntry } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import { Inbox, RefreshCw, Send, Trash2, FileText, UserX, Globe } from '@lucide/svelte';

	let data = $state<MailQueue | null>(null);
	let headers = $state<{ id: string; headers: { name: string; value: string }[] } | null>(null);
	let hdrOpen = $state(false);
	let delOpen = $state(false);
	let delBy = $state<{ mode: 'sender' | 'domain'; value: string }>({ mode: 'sender', value: '' });
	const ro = $derived(session.readOnly);

	// tenants: their mail domains (Manager+), to grey out deletes the server would refuse (best effort; the server decides)
	let mine = $state<string[] | null>(null);
	const domainOf = (a: string) => (a.includes('@') ? a.slice(a.lastIndexOf('@') + 1).toLowerCase() : '');
	/** mirrors the API rule: all recipients in my domains, or my sender (the server also refuses when another account's
	 *  hosted domain is a recipient — that list isn't visible to tenants) */
	function deletable(e: MailQueueEntry): boolean {
		if (session.isAdmin || mine === null) return true;
		const own = (d: string) => !!d && mine!.includes(d);
		const rd = e.recipients.map((r) => domainOf(r.address));
		return (rd.length > 0 && rd.every(own)) || own(domainOf(e.sender));
	}
	async function load() {
		if (!session.isAdmin && mine === null)
			api.mail
				.overview()
				.then((o) => (mine = o.domains.filter((d) => allowed(d, 'manager')).map((d) => d.domain.toLowerCase())))
				.catch(() => (mine = []));
		try {
			data = await api.mail.queue();
		} catch (e) {
			toasts.error(e);
			data = { entries: [], counts: {} };
		}
	}
	onMount(load);

	async function showHeaders(e: MailQueueEntry) {
		headers = null;
		hdrOpen = true;
		try {
			headers = await api.mail.queueHeaders(e.id);
		} catch (err) {
			toasts.error(err);
			hdrOpen = false;
		}
	}
	async function flush() {
		try {
			await api.mail.queueFlush();
			toasts.ok(t('Queue flushed: postfix retries every deferred message now.'));
			setTimeout(load, 1500);
		} catch (e) {
			toasts.error(e);
		}
	}
	async function del(b: { ids?: string[]; sender?: string; domain?: string }, what: string) {
		if (!(await dialogs.confirm({ title: t('Delete {what} from the queue?', { what }), body: t('The messages are dropped without being delivered or bounced.'), confirm: t('Delete'), danger: true }))) return false;
		try {
			const r = await api.mail.queueDelete(b);
			toasts.ok(t('{n} messages deleted', { n: r.deleted }));
			load();
			return true;
		} catch (e) {
			toasts.error(e);
			return false;
		}
	}
	async function delByValue(e: SubmitEvent) {
		e.preventDefault();
		const v = delBy.value.trim().toLowerCase();
		if (!v) return;
		const ok = await del(delBy.mode === 'sender' ? { sender: v } : { domain: v }, delBy.mode === 'sender' ? t('every message from {v}', { v }) : t('every message of {v}', { v }));
		if (ok) delOpen = false;
	}

	const reason = (e: MailQueueEntry) => e.recipients.map((r) => r.reason).find(Boolean) ?? '';
	const qPill = (q: string) => ({ active: 'pill-green', deferred: 'pill-amber', hold: 'pill-red', incoming: 'pill-blue' })[q] ?? 'pill-zinc';
	const columns: Col<MailQueueEntry>[] = [
		{ key: 'id', label: t('ID'), sort: (e) => e.id },
		{ key: 'queue', label: t('Queue'), sort: (e) => e.queue },
		{ key: 'sender', label: t('Sender'), sort: (e) => e.sender },
		{ key: 'rcpt', label: t('Recipients'), sort: (e) => e.recipients[0]?.address },
		{ key: 'size', label: t('Size'), sort: (e) => e.size },
		{ key: 'age', label: t('Age'), sort: (e) => e.age_s },
		{ key: 'reason', label: t('Reason'), sort: (e) => reason(e) },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<MailQueueEntry>[] = [
		{ key: 'queue', label: t('Queue'), options: ['active', 'deferred', 'hold', 'incoming'].map((q) => ({ value: q, label: q, test: (e: MailQueueEntry) => e.queue === q })) }
	];
	const bulk: BulkAction<MailQueueEntry>[] = [
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				const ok = rows.filter(deletable);
				if (ok.length < rows.length) toasts.push('info', t('{n} messages skipped: they also go to mail domains you do not manage.', { n: rows.length - ok.length }));
				if (ok.length) await del({ ids: ok.map((r) => r.id) }, t('{n} messages', { n: ok.length }));
			}
		}
	];
</script>

<div class="flex flex-wrap items-center gap-2 border-b border-zinc-200 p-3 dark:border-zinc-800/80">
	<div class="flex flex-wrap gap-1.5 text-[12px]">
		{#each Object.entries(data?.counts ?? {}) as [q, n] (q)}<span class="pill {qPill(q)}">{q}: {n}</span>{/each}
		{#if data && !data.entries.length}<span class="pill pill-green">{t('Queue is empty')}</span>{/if}
	</div>
	<div class="ml-auto flex flex-wrap gap-1.5">
		<button class="btn btn-sm" onclick={load}><RefreshCw size={13} /> {t('Refresh')}</button>
		{#if session.isAdmin}<button class="btn btn-sm" onclick={flush} disabled={ro || !data?.entries.length}><Send size={13} /> {t('Flush')}</button>{/if}
		<button class="btn btn-sm" onclick={() => (delOpen = true)} disabled={ro || !data?.entries.length}><UserX size={13} /> {t('Delete by sender/domain')}</button>
	</div>
</div>
<DataTable
	key="mail-queue"
	rows={data?.entries ?? null}
	rowId={(e) => e.id}
	{columns}
	{filters}
	bulk={ro ? [] : bulk}
	selectable={deletable}
	search={(e) => [e.id, e.sender, ...e.recipients.map((r) => r.address), reason(e)]}
	placeholder={t('Search ID, address or reason')}
	emptyTitle={t('Queue is empty')}
	emptyText={t('Every message was delivered or bounced.')}
	emptyIcon={Inbox}
	defaultSort={{ key: 'age', dir: 'desc' }}
>
	{#snippet row(e)}
		<td data-label={t('ID')} class="mono text-[12px]">{e.id}</td>
		<td data-label={t('Queue')}><span class="pill {qPill(e.queue)}">{e.queue}</span></td>
		<td data-label={t('Sender')} class="mono text-[12px] break-all">{e.sender || '<>'}</td>
		<td data-label={t('Recipients')} class="mono text-[12px] break-all">{e.recipients.map((r) => r.address).join(', ')}</td>
		<td data-label={t('Size')} class="tabular-nums">{bytes(e.size)}</td>
		<td data-label={t('Age')} class="whitespace-nowrap tabular-nums" title={date(e.arrival)}>{duration(e.age_s)}</td>
		<td data-label={t('Reason')} class="max-w-xs text-[12px] break-words muted">{reason(e)}</td>
		<td class="cell-actions text-right whitespace-nowrap">
			<button class="btn btn-ghost btn-icon btn-sm" title={t('Headers')} onclick={() => showHeaders(e)}><FileText size={14} /></button>
			{#if !ro}<button class="btn btn-ghost btn-icon btn-sm" disabled={!deletable(e)} title={deletable(e) ? t('Delete') : t('Also goes to mail domains you do not manage: ask an administrator')} onclick={() => del({ ids: [e.id] }, e.id)}><Trash2 size={14} /></button>{/if}
		</td>
	{/snippet}
</DataTable>

<Modal bind:open={hdrOpen} title={t('Headers of {id}', { id: headers?.id ?? '' })} size="lg">
	{#if !headers}
		<Loading rows={6} />
	{:else}
		<p class="mb-2 text-[12px] muted">{t('Only the headers are shown; the message body is never read.')}</p>
		<div class="max-h-[60dvh] space-y-1 overflow-auto font-mono text-[12px]">
			{#each headers.headers as h, i (i)}<div class="break-all"><span class="font-semibold text-zinc-700 dark:text-zinc-300">{h.name}:</span> {h.value}</div>{/each}
		</div>
	{/if}
	{#snippet footer()}<button class="btn" onclick={() => (hdrOpen = false)}>{t('Close')}</button>{/snippet}
</Modal>

<Modal bind:open={delOpen} title={t('Delete queued messages')} size="sm">
	<form id="qdel" class="space-y-3" onsubmit={delByValue}>
		<div class="flex gap-2">
			<label class="flex items-center gap-1.5 text-[13px]"><input type="radio" class="checkbox rounded-full" bind:group={delBy.mode} value="sender" /> {t('Sender address')}</label>
			<label class="flex items-center gap-1.5 text-[13px]"><input type="radio" class="checkbox rounded-full" bind:group={delBy.mode} value="domain" /> <Globe size={13} /> {t('Domain')}</label>
		</div>
		<input class="input mono" bind:value={delBy.value} placeholder={delBy.mode === 'sender' ? 'spammer@example.com' : 'example.com'} required aria-label={delBy.mode === 'sender' ? t('Sender address') : t('Domain')} />
		<p class="hint">{delBy.mode === 'sender' ? t('Messages whose sender is exactly this address.') : t('Messages whose sender or a recipient is in this domain.')}{#if !session.isAdmin} {t('Only messages of your own domains are deleted.')}{/if}</p>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (delOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-danger" form="qdel">{t('Delete')}</button>
	{/snippet}
</Modal>
