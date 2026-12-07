<script lang="ts">
	// IP / CIDR whitelist of one database user. Each host becomes 'user'@'<ip>' REQUIRE SSL and a firewall rule for
	// the database port from that address only. In "pending" mode (new user) the list is only edited locally.
	import { onMount } from 'svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import type { DbRemoteHost, DbUser } from '#lib/types.ts';
	import RemoteRestart from './RemoteRestart.svelte';
	import { Plus, Trash2, Crosshair, Globe } from '@lucide/svelte';

	let {
		user = null,
		hosts = $bindable([]),
		used = 0,
		onchange
	}: {
		/** saved user: changes go to the API at once; null = pending list for a new user */
		user?: DbUser | null;
		hosts?: { host: string; note: string | null; created_at?: number }[];
		/** remote hosts the owner uses on their OTHER users (quota) */
		used?: number;
		onchange?: (u: DbUser) => void;
	} = $props();

	let host = $state('');
	let note = $state('');
	let busy = $state(false);
	let myIp = $state<string | null>(null);
	let restartPrompt: RemoteRestart | undefined = $state();

	const limit = $derived(session.isAdmin ? 0 : (session.user?.permissions?.max_db_remote_hosts ?? 0));
	const total = $derived(used + hosts.length);
	const full = $derived(limit > 0 && total >= limit);

	onMount(() => {
		api.account
			.sessions()
			.then((s) => (myIp = s.find((x) => x.current)?.ip ?? null))
			.catch(() => {});
	});

	// IPv4, IPv4/CIDR, IPv6, IPv6/CIDR — the backend validates again
	const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$/;
	const IPV6 = /^[0-9a-f:]+(\/(\d{1,3}))?$/i;
	const valid = (h: string) => IPV4.test(h) || (h.includes(':') && IPV6.test(h));
	const wide = (h: string) => /\/(\d+)$/.test(h) && Number(h.split('/')[1]) < (h.includes(':') ? 48 : 16);

	async function add(e?: Event) {
		e?.preventDefault();
		const h = host.trim();
		if (!valid(h)) {
			toasts.error(t('Enter an IP address or CIDR range, e.g. 203.0.113.7 or 203.0.113.0/24'));
			return;
		}
		const any = h === '0.0.0.0/0' || h === '::/0';
		if (any) {
			if (!session.isAdmin) {
				toasts.error(t('Opening the database to the whole internet is not allowed. Use specific addresses.'));
				return;
			}
			const ok = await dialogs.confirm({
				title: t('Allow connections from anywhere?'),
				body: t('{host} opens the database port to the whole internet. Only the password and SSL protect it. Prefer specific addresses.', { host: h }),
				confirm: t('Allow from anywhere'),
				danger: true
			});
			if (!ok) return;
		} else if (wide(h) && !(await dialogs.confirm({ title: t('Allow a large range?'), body: t('{host} covers many addresses. Prefer single IPs when you can.', { host: h }), confirm: t('Allow') }))) return;
		if (!user) {
			if (any) {
				toasts.error(t('Add this host after the user is created.'));
				return;
			}
			if (!hosts.some((x) => x.host === h)) hosts = [...hosts, { host: h, note: note.trim() || null }];
			host = note = '';
			return;
		}
		busy = true;
		try {
			const u = await api.databases.addHost(user.id, h, note.trim(), any);
			hosts = u.remote_hosts ?? [...hosts, { host: h, note: note.trim() || null, created_at: Date.now() / 1000 }];
			host = note = '';
			onchange?.(u);
			toasts.ok(t('{host} can now connect (SSL required)', { host: h }));
			restartPrompt?.ask(user.engine, u.restart_required);
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
	async function remove(h: DbRemoteHost | { host: string }) {
		if (!user) {
			hosts = hosts.filter((x) => x.host !== h.host);
			return;
		}
		if (!(await dialogs.confirm({ title: t('Remove {host}?', { host: h.host }), body: t('Connections from this address are refused and its firewall rule is removed.'), confirm: t('Remove'), danger: true }))) return;
		busy = true;
		try {
			await api.databases.removeHost(user.id, h.host);
			hosts = hosts.filter((x) => x.host !== h.host);
			onchange?.({ ...user, remote_hosts: $state.snapshot(hosts) as DbRemoteHost[] });
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-2">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<span class="label mb-0 flex items-center gap-1.5"><Globe size={13} /> {t('Remote hosts (IP whitelist)')}</span>
		{#if limit > 0}<span class="pill {full ? 'pill-amber' : 'pill-zinc'}">{t('{used} of {limit} used', { used: total, limit })}</span>{/if}
	</div>
	{#if hosts.length}
		<div class="divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
			{#each hosts as h (h.host)}
				<div class="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[13px]">
					<div class="min-w-0"><span class="mono">{h.host}</span> {#if h.note}<span class="muted text-xs">· {h.note}</span>{/if}</div>
					<button type="button" class="btn btn-ghost btn-icon btn-sm" title={t('Remove')} disabled={busy || session.readOnly} onclick={() => remove(h)}><Trash2 size={13} /></button>
				</div>
			{/each}
		</div>
	{:else}
		<p class="text-xs muted">{t('No remote hosts: this user can only connect from the server itself (localhost).')}</p>
	{/if}
	<div class="flex flex-wrap gap-2">
		<input class="input mono min-w-0 flex-1" placeholder="203.0.113.7 / 203.0.113.0/24" bind:value={host} disabled={full || session.readOnly} onkeydown={(e) => e.key === 'Enter' && add(e)} />
		<input class="input w-40" placeholder={t('Note (optional)')} bind:value={note} disabled={full || session.readOnly} />
		<button type="button" class="btn" disabled={busy || full || session.readOnly || !host.trim()} onclick={add}><Plus size={14} /> {t('Add')}</button>
	</div>
	{#if myIp}
		<button type="button" class="link text-xs" disabled={full || session.readOnly} onclick={() => (host = myIp ?? '')}><Crosshair size={11} class="inline" /> {t('Use my current IP ({ip})', { ip: myIp })}</button>
	{:else}
		<p class="text-xs muted">{t('Tip: search "what is my IP" from the computer that will connect.')}</p>
	{/if}
	{#if full}<p class="text-xs text-amber-600 dark:text-amber-400">{t('Remote host quota reached. Remove one or ask the administrator for more.')}</p>{/if}
</div>

<RemoteRestart bind:this={restartPrompt} />
