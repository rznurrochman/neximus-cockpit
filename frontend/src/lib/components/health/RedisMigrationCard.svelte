<script lang="ts">
	// Phase 12 F14-B: move rspamd's Redis from the aaPanel build (/www/server/redis) to Redis 7.4 from packages.redis.io.
	// The switch happens in the 01:00–02:00 WIB window (a few seconds without Redis) and rolls back by itself on failure.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, onDestroy } from 'svelte';
	import { api, platformSupports } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { RedisStatus } from '#lib/types.ts';
	import { wibTime, date } from '#lib/format.ts';
	import { Database, CalendarClock, Play, Undo2, X } from '@lucide/svelte';

	let r = $state<RedisStatus | null>(null);
	let busy = $state(false);
	let err = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;
	// Debian/Ubuntu only (packages.redis.io): the card is not shown on RHEL or Arch
	let supported = $state(false);

	async function load() {
		try {
			const v = await api.maintenance.redis();
			// the API answers {supported: false} off Debian
			if ((v as RedisStatus & { supported?: boolean }).supported === false) {
				supported = false;
				return;
			}
			r = v;
			err = '';
		} catch (e) {
			err = e instanceof Error ? e.message : String(e);
		}
	}
	onMount(async () => {
		supported = await platformSupports('redis_migration', true);
		if (!supported) return;
		load();
		timer = setInterval(() => r?.migration.state === 'running' && load(), 5000);
	});
	onDestroy(() => clearInterval(timer));

	const m = $derived(r?.migration);
	const tone = $derived(!m ? 'pill-zinc' : m.state === 'done' ? 'pill-green' : m.state === 'failed' ? 'pill-red' : m.state === 'running' || m.state === 'scheduled' ? 'pill-amber' : m.state === 'rolled_back' ? 'pill-violet' : 'pill-zinc');
	const label = $derived(
		!m
			? ''
			: ({ idle: t('Not started'), scheduled: t('Scheduled'), running: t('Running'), done: t('Done'), failed: t('Failed'), rolled_back: t('Rolled back') } as Record<string, string>)[m.state] ?? m.state
	);
	// the old folder is archived and removed 7 days after a successful migration
	const removeAt = $derived(m?.state === 'done' && m.finished_at && !m.old_removed_at ? m.finished_at + 7 * 86400 : null);

	async function act(fn: () => Promise<unknown>) {
		busy = true;
		try {
			await fn();
			await load();
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
	async function runNow() {
		const ok = await dialogs.confirm({
			title: t('Migrate Redis now?'),
			body: t('Redis stops for a few seconds while its data moves; rspamd keeps delivering mail without its Bayes/greylist data during that time. Any failure restores the old Redis automatically. The night window (01:00–02:00 WIB) is recommended.'),
			confirm: t('Migrate now'),
			danger: true
		});
		if (!ok) return;
		await runJob(() => api.maintenance.redisRun(), t('Redis migration'));
		load();
	}
	async function rollback() {
		const ok = await dialogs.confirm({ title: t('Go back to the old Redis?'), body: t('The new Redis is stopped and the aaPanel Redis is started again with its init script.'), confirm: t('Roll back'), danger: true });
		if (!ok) return;
		await runJob(() => api.maintenance.redisRollback(), t('Redis rollback'));
		load();
	}
</script>

{#if supported}
<div class="card space-y-3 p-4" id="redis">
	<div class="flex items-center justify-between gap-2">
		<div class="card-title flex items-center gap-1.5"><Database size={15} class="muted" />{t('Redis migration')}</div>
		{#if m}<span class="pill {tone}">{label}</span>{/if}
	</div>
	<p class="text-[13px] muted">{t('rspamd (mail) uses the Redis left over from aaPanel. It is moved, data included, to Redis 7.4 from the official redis.io packages so /www/server can go.')}</p>
	{#if !r && err}
		<p class="text-[13px] text-[var(--red)] break-words" role="alert">{err}</p>
	{:else if !r}
		<div class="skeleton h-24"></div>
	{:else}
		<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]">
			<dt class="muted">{t('Old (aaPanel)')}</dt>
			<dd>{#if r.old.present}{r.old.version ?? '?'} · {r.old.running ? t('running') : t('stopped')} · <span class="font-mono text-[12px]">{r.old.path}</span>{:else}{t('removed')}{/if}</dd>
			<dt class="muted">{t('New (redis.io)')}</dt>
			<dd>{#if r.new.installed}{r.new.version ?? '?'} · {r.new.running ? t('running') : t('stopped')}{:else}{t('not installed yet')}{/if}</dd>
			{#if m?.scheduled_at && m.state === 'scheduled'}<dt class="muted">{t('Scheduled for')}</dt><dd>{wibTime(m.scheduled_at)}</dd>{/if}
			{#if m?.started_at}<dt class="muted">{t('Started')}</dt><dd>{date(m.started_at)}</dd>{/if}
			{#if m?.finished_at}<dt class="muted">{t('Finished')}</dt><dd>{date(m.finished_at)}</dd>{/if}
			{#if m?.keys_before != null}<dt class="muted">{t('Keys')}</dt><dd class="font-mono">{m.keys_before} → {m.keys_after ?? '…'}</dd>{/if}
			{#if removeAt}<dt class="muted">{t('Old folder removed on')}</dt><dd>{wibTime(removeAt)} <span class="muted">({t('archived first')})</span></dd>{/if}
			{#if m?.old_removed_at}<dt class="muted">{t('Old folder')}</dt><dd>{t('removed {d}', { d: date(m.old_removed_at) })}{#if m.old_backup} · <span class="font-mono text-[12px]">{m.old_backup}</span>{/if}</dd>{/if}
		</dl>
		{#if m?.error}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[12.5px]" role="alert">{m.error}</div>{/if}
		<div class="flex flex-wrap gap-2">
			{#if m?.state === 'scheduled'}
				<button class="btn btn-sm" disabled={busy || session.readOnly} onclick={() => act(() => api.maintenance.redisUnschedule())}><X size={14} /> {t('Cancel schedule')}</button>
			{:else if r.old.present && m?.state !== 'running' && m?.state !== 'done'}
				<button class="btn btn-sm btn-primary" disabled={busy || session.readOnly} onclick={() => act(() => api.maintenance.redisSchedule())}><CalendarClock size={14} /> {t('Schedule for the next 01:00 WIB')}</button>
				<button class="btn btn-sm" disabled={busy || session.readOnly} onclick={runNow}><Play size={14} /> {t('Migrate now')}</button>
			{/if}
			{#if m?.state === 'done' && r.old.present}
				<button class="btn btn-sm" disabled={busy || session.readOnly} onclick={rollback}><Undo2 size={14} /> {t('Roll back')}</button>
			{/if}
		</div>
		<p class="hint">{t('Window {from}–{to} WIB; postponed while a backup or apt runs.', { from: r.window.from, to: r.window.to })}</p>
	{/if}
</div>
{/if}
