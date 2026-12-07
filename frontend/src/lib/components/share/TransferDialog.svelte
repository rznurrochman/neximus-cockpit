<script lang="ts" module>
	import type { ResourceType } from '#lib/types.ts';
	export type TransferItem = { type: ResourceType; id: number | string; name: string; owner?: string | null; owner_id?: number | null };
</script>

<script lang="ts">
	// Transfer owner (admin): choose the new owner → preflight of every item → options → one job per item.
	import { t } from '#lib/i18n.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts, jobs, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { ROLES, roleLabel, typeLabel } from '#lib/access.ts';
	import type { TransferOptions, TransferPreflight } from '#lib/types.ts';
	import Modal from '../Modal.svelte';
	import { ArrowRightLeft, CircleCheck, CircleAlert, CircleX, LoaderCircle, MoveRight } from '@lucide/svelte';

	let { open = $bindable(false), items, ondone }: { open?: boolean; items: TransferItem[]; ondone?: () => void } = $props();

	type Check = { item: TransferItem; pf: TransferPreflight | null; error: string; status: 'pending' | 'running' | 'done' | 'failed' | 'skipped'; jobError?: string | null };
	let users = $state<{ id: number; username: string; role: string; active: boolean }[]>([]);
	let to = $state<number | null>(null);
	let step = $state<'pick' | 'review' | 'run'>('pick');
	let checks = $state<Check[]>([]);
	let checking = $state(false);
	let running = $state(false);
	let opts = $state<TransferOptions>(defaults());
	let restartOk = $state(false);

	function defaults(): TransferOptions {
		return { move_ftp: true, move_cron: true, move_backups: true, move_db_users: true, move_certificates: true, keep_old_owner_as: 'none', allow_restart: false };
	}

	$effect(() => {
		if (!open) return;
		step = 'pick';
		to = null;
		checks = [];
		opts = defaults();
		restartOk = false;
		if (!users.length)
			api.admin
				.users()
				.then((u) => (users = u.filter((x) => x.active).map((x) => ({ id: x.id, username: x.username, role: x.role, active: x.active }))))
				.catch((e) => toasts.error(e));
	});

	const owners = $derived(new Set(items.map((i) => i.owner_id ?? i.owner)));
	const single = $derived(items.length === 1);
	// the current owner is no target when every item has the same owner
	const choices = $derived(users.filter((u) => !(owners.size === 1 && (owners.has(u.id) || owners.has(u.username)))));
	const toName = $derived(users.find((u) => u.id === to)?.username ?? '');

	async function preflight() {
		if (!to) return;
		checking = true;
		step = 'review';
		checks = items.map((item) => ({ item, pf: null, error: '', status: 'pending' }));
		await Promise.all(
			checks.map(async (c, i) => {
				try {
					checks[i].pf = await api.transfer.preflight(c.item.type, c.item.id, to!);
				} catch (e) {
					checks[i].error = errorText(e);
				}
			})
		);
		checking = false;
	}

	const blocked = (c: Check) => !!c.error || !c.pf || !c.pf.ok || c.pf.checks.some((x) => x.level === 'error');
	const runnable = $derived(checks.filter((c) => !blocked(c)));
	const needsRestart = $derived(runnable.some((c) => c.pf?.needs_restart));
	const types = $derived(new Set(items.map((i) => i.type)));
	const linkedCount = (k: 'ftp' | 'cron' | 'certificates' | 'db_users') => checks.reduce((n, c) => n + ((c.pf?.linked?.[k] as unknown[] | undefined)?.length ?? 0), 0);
	const backupCount = $derived(checks.reduce((n, c) => n + (Number(c.pf?.linked?.backups) || 0), 0));
	const linkedNames = (k: 'ftp' | 'cron' | 'certificates' | 'db_users') =>
		checks
			.flatMap((c) => (c.pf?.linked?.[k] as unknown[] | undefined) ?? [])
			.map((x) => (typeof x === 'string' ? x : ((x as Record<string, unknown>)?.name ?? (x as Record<string, unknown>)?.login ?? (x as Record<string, unknown>)?.username ?? JSON.stringify(x))) as string)
			.slice(0, 8)
			.join(', ');

	async function start() {
		if (!to || !runnable.length) return;
		if (needsRestart && !restartOk) return;
		running = true;
		step = 'run';
		const body = { ...$state.snapshot(opts), allow_restart: needsRestart && restartOk };
		for (const c of checks) {
			if (blocked(c)) {
				c.status = 'skipped';
				continue;
			}
			c.status = 'running';
			try {
				const { job_id } = await api.transfer.start({ resource_type: c.item.type, resource_id: c.item.id, new_owner_id: to, options: body });
				const j = await jobs.watch(job_id, t('Transfer {name} to {user}', { name: c.item.name, user: toName }));
				c.status = j.status === 'done' ? 'done' : 'failed';
				c.jobError = j.error;
			} catch (e) {
				c.status = 'failed';
				c.jobError = errorText(e);
				// 422: the preflight failed at start; the body repeats it with the failing checks
				if (e instanceof ApiError && Array.isArray(e.data?.checks)) c.pf = e.data as unknown as TransferPreflight;
			}
		}
		running = false;
		jobs.close();
		const ok = checks.filter((c) => c.status === 'done').length;
		const bad = checks.filter((c) => c.status === 'failed').length;
		if (bad) toasts.push('error', t('Transferred {ok}, failed {bad}', { ok, bad }));
		else toasts.ok(t('Transferred {ok} to {user}', { ok, user: toName }));
		ondone?.();
	}
	const icon = (l: 'ok' | 'warn' | 'error') => (l === 'ok' ? CircleCheck : l === 'warn' ? CircleAlert : CircleX);
	const tone = (l: 'ok' | 'warn' | 'error') => (l === 'ok' ? 'text-emerald-500' : l === 'warn' ? 'text-amber-500' : 'text-red-500');
</script>

<Modal bind:open title={single ? t('Transfer {name}', { name: items[0]?.name ?? '' }) : t('Transfer {n} items', { n: items.length })} size="lg">
	{#if step === 'pick'}
		<div class="space-y-4">
			<p class="text-[13px] muted">{t('The new owner gets the resource with its files, quotas and backups; the old owner loses access unless you keep them as a collaborator.')}</p>
			<ul class="space-y-1 text-[13px]">
				{#each items.slice(0, 10) as i (i.type + ':' + i.id)}<li><span class="pill pill-zinc">{typeLabel(i.type)}</span> <span class="font-medium">{i.name}</span> {#if i.owner}<span class="text-xs muted">{t('owner')} {i.owner}</span>{/if}</li>{/each}
				{#if items.length > 10}<li class="text-xs muted">{t(' and {n} more', { n: items.length - 10 })}</li>{/if}
			</ul>
			<div>
				<label class="label" for="tr-to">{t('New owner')}</label>
				<select id="tr-to" class="select" bind:value={to}>
					<option value={null}>{t('Choose a user…')}</option>
					{#each choices as u (u.id)}<option value={u.id}>{u.username}{u.role === 'admin' ? ` (${t('administrator')})` : ''}</option>{/each}
				</select>
			</div>
		</div>
	{:else}
		<div class="space-y-4">
			<div class="flex items-center gap-2 text-[13px]"><span class="muted">{t('New owner')}</span><MoveRight size={14} /><span class="font-medium">{toName}</span></div>
			{#each checks as c (c.item.type + ':' + c.item.id)}
				<div class="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="mb-1.5 flex flex-wrap items-center gap-2 text-[13px]">
						<span class="pill pill-zinc">{typeLabel(c.item.type)}</span>
						<span class="font-medium">{c.item.name}</span>
						{#if c.status === 'running'}<LoaderCircle size={13} class="animate-spin text-accent-500" />
						{:else if c.status === 'done'}<span class="pill pill-green">{t('Transferred')}</span>
						{:else if c.status === 'failed'}<span class="pill pill-red" title={c.jobError ?? ''}>{t('Failed')}</span>
						{:else if c.status === 'skipped'}<span class="pill pill-zinc">{t('Skipped')}</span>
						{:else if !c.pf && !c.error}<LoaderCircle size={13} class="animate-spin text-zinc-400" />
						{:else if blocked(c)}<span class="pill pill-red">{t('Cannot transfer')}</span>{/if}
					</div>
					{#if c.error}<p class="text-[13px] text-red-600 dark:text-red-400">{c.error}</p>{/if}
					{#if c.jobError && c.status === 'failed'}<p class="text-[13px] text-red-600 dark:text-red-400">{c.jobError}</p>{/if}
					{#if c.pf}
						<ul class="space-y-0.5 text-[12.5px]">
							{#each c.pf.checks as x, i (i)}
								{@const I = icon(x.level)}
								<li class="flex items-start gap-1.5"><I size={13} class="mt-0.5 shrink-0 {tone(x.level)}" /><span>{x.message}</span></li>
							{/each}
						</ul>
						{#if c.pf.moves?.length}
							<details class="mt-1.5 text-[12px]">
								<summary class="cursor-pointer muted">{t('What moves ({n})', { n: c.pf.moves.length })}</summary>
								<ul class="mono mt-1 space-y-0.5">
									{#each c.pf.moves as m, i (i)}<li><span class="muted">{m.what}:</span> {m.from} → {m.to}</li>{/each}
								</ul>
							</details>
						{/if}
						{#if c.pf.needs_restart}<p class="mt-1.5 text-[12.5px] text-amber-600 dark:text-amber-400">{c.pf.restart_reason || t('Needs a restart of the containers.')}</p>{/if}
					{/if}
				</div>
			{/each}

			{#if step === 'review' && !checking && runnable.length}
				<div class="space-y-2 rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
					<div class="text-[13px] font-medium">{t('Also move')}</div>
					{#if types.has('website')}
						<label class="flex items-start gap-2 text-[13px]"><input type="checkbox" bind:checked={opts.move_ftp} /> <span>{t('FTP accounts of the site ({n})', { n: linkedCount('ftp') })} <span class="text-xs muted">{linkedNames('ftp')}</span></span></label>
						<label class="flex items-start gap-2 text-[13px]"><input type="checkbox" bind:checked={opts.move_cron} /> <span>{t('Cron jobs that use the site path ({n})', { n: linkedCount('cron') })} <span class="text-xs muted">{linkedNames('cron')}</span></span></label>
					{/if}
					{#if types.has('website') || types.has('proxy')}
						<label class="flex items-start gap-2 text-[13px]"><input type="checkbox" bind:checked={opts.move_certificates} /> <span>{t('Attached certificates ({n})', { n: linkedCount('certificates') })} <span class="text-xs muted">{linkedNames('certificates')}</span></span></label>
					{/if}
					{#if types.has('website') || types.has('database') || types.has('stack')}
						<label class="flex items-start gap-2 text-[13px]"><input type="checkbox" bind:checked={opts.move_backups} /> <span>{t('Backups ({n})', { n: backupCount })}</span></label>
					{/if}
					{#if types.has('database')}
						<label class="flex items-start gap-2 text-[13px]"><input type="checkbox" bind:checked={opts.move_db_users} /> <span>{t('Database users granted only on this database ({n})', { n: linkedCount('db_users') })} <span class="text-xs muted">{linkedNames('db_users')}</span></span></label>
					{/if}
					<div class="pt-1">
						<label class="label" for="tr-keep">{t('Keep the old owner as')}</label>
						<select id="tr-keep" class="select w-56" bind:value={opts.keep_old_owner_as}>
							<option value="none">{t('No access')}</option>
							{#each ROLES as r (r)}<option value={r}>{roleLabel(r)}</option>{/each}
						</select>
					</div>
				</div>
				{#if needsRestart}
					<label class="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-[13px] text-amber-800 dark:text-amber-200">
						<input type="checkbox" bind:checked={restartOk} class="mt-0.5" />
						<span>{t('I understand the containers are stopped and started again (short downtime) to move the stack folder.')}</span>
					</label>
				{/if}
				{#if runnable.length < checks.length}<p class="text-xs muted">{t('{n} item(s) cannot be transferred and are skipped.', { n: checks.length - runnable.length })}</p>{/if}
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)} disabled={running}>{step === 'run' && !running ? t('Close') : t('Cancel')}</button>
		{#if step === 'pick'}
			<button class="btn btn-primary" disabled={!to || session.readOnly} onclick={preflight}>{t('Check')}</button>
		{:else if step === 'review'}
			<button class="btn" onclick={() => (step = 'pick')} disabled={checking}>{t('Back')}</button>
			<button class="btn btn-primary" disabled={checking || !runnable.length || (needsRestart && !restartOk) || session.readOnly} onclick={start}><ArrowRightLeft size={14} /> {t('Transfer {n}', { n: runnable.length })}</button>
		{/if}
	{/snippet}
</Modal>
