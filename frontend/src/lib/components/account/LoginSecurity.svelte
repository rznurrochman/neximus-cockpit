<script lang="ts">
	// Phase 12 F4: known devices, recent sign-ins (successes and failures) and "log out everywhere".
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { LoginDevice, LoginEvent } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { eventLabel, methodLabel } from '#lib/loginsec.ts';
	import { MonitorSmartphone, Trash2, LogOut, CircleCheck, CircleX } from '@lucide/svelte';

	let { onrevoked }: { onrevoked?: () => void } = $props();
	let devices = $state<LoginDevice[] | null>(null);
	let events = $state<LoginEvent[] | null>(null);

	async function load() {
		try {
			[devices, events] = await Promise.all([api.account.devices(), api.account.loginActivity(30)]);
		} catch (e) {
			toasts.error(e);
			devices ??= [];
			events ??= [];
		}
	}
	onMount(load);

	async function forget(d: LoginDevice) {
		if (!(await dialogs.confirm({ title: t('Forget {name}?', { name: d.label }), body: t('The next sign-in from it counts as a new device (and is reported).'), confirm: t('Forget'), danger: true }))) return;
		try {
			await api.account.forgetDevice(d.id);
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	async function revokeAll() {
		const ok = await dialogs.confirm({
			title: t('Log out all other devices?'),
			body: t('Every other browser and app signed in to this account must log in again. This device stays signed in.'),
			confirm: t('Log out others'),
			danger: true
		});
		if (!ok) return;
		try {
			const r = await api.account.revokeAll(true);
			toasts.ok(t('{n} sessions ended', { n: r.revoked }));
			if (r.passkeys?.length) toasts.push('info', t('Your {n} passkeys still work. Delete any you no longer trust in Passkeys below.', { n: r.passkeys.length }));
			onrevoked?.();
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<div class="card lg:col-span-2">
	<div class="card-head flex items-center justify-between gap-2">
		<span class="card-title">{t('Devices')}</span>
		<button class="btn btn-sm" onclick={revokeAll} disabled={session.readOnly}><LogOut size={14} /> {t('Log out all other devices')}</button>
	</div>
	<ul class="divide-y" style="border-color: var(--border)">
		{#each devices ?? [] as d (d.id)}
			<li class="flex items-center gap-3 px-4 py-2.5 text-[13px]">
				<MonitorSmartphone size={16} class="shrink-0 muted" />
				<div class="min-w-0 flex-1">
					<div class="truncate">{d.label}</div>
					<div class="text-xs muted">{d.last_ip ?? d.first_ip ?? ''} · {t('first seen {d}', { d: date(d.first_seen) })} · {t('last {d}', { d: ago(d.last_seen) })}</div>
				</div>
				{#if d.current}<span class="pill pill-blue">{t('This device')}</span>{:else}<button class="btn btn-ghost btn-icon btn-sm" title={t('Forget')} aria-label={t('Forget')} disabled={session.readOnly} onclick={() => forget(d)}><Trash2 size={14} /></button>{/if}
			</li>
		{:else}
			<li class="px-4 py-3 text-[13px] muted">{devices ? t('No devices recorded yet.') : '…'}</li>
		{/each}
	</ul>
</div>

<div class="card lg:col-span-2">
	<div class="card-head"><span class="card-title">{t('Recent sign-ins')}</span></div>
	<div class="overflow-x-auto">
		<table class="tbl">
			<thead><tr><th>{t('When')}</th><th>{t('Result')}</th><th>{t('Method')}</th><th>{t('IP')}</th><th>{t('Device')}</th></tr></thead>
			<tbody>
				{#each events ?? [] as e (e.id)}
					<tr>
						<td data-label={t('When')} class="whitespace-nowrap muted" title={date(e.ts)}>{ago(e.ts)}</td>
						<td data-label={t('Result')}>
							<span class="inline-flex items-center gap-1 {e.success ? 'text-[var(--green)]' : 'text-[var(--red)]'}">{#if e.success}<CircleCheck size={13} />{:else}<CircleX size={13} />{/if}{eventLabel(e.event)}</span>
							{#if e.new_device}<span class="pill pill-amber ml-1">{t('new device')}</span>{/if}
						</td>
						<td data-label={t('Method')}>{methodLabel(e.method)}</td>
						<td data-label={t('IP')} class="font-mono text-[12px]">{e.ip ?? '—'}</td>
						<td data-label={t('Device')} class="max-w-[16rem] truncate" title={e.device ?? ''}>{e.device ?? '—'}</td>
					</tr>
				{:else}
					<tr><td colspan="5" class="muted">{events ? t('No sign-ins recorded yet.') : '…'}</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
