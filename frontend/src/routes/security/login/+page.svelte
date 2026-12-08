<script lang="ts">
	// Phase 12 F4 (admin): login policy, IP allowlist with anti-lockout confirmation, sign-in activity of every user.
	import DataTable, { type Col, type Filter } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount, onDestroy } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { AllowRule, Allowlist, LoginEvent, LoginPolicy, User } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { eventLabel, methodLabel } from '#lib/loginsec.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import { Save, Plus, Trash2, ShieldAlert, ShieldCheck, Clock, LogOut, CircleCheck, CircleX, TriangleAlert } from '@lucide/svelte';

	let policy = $state<LoginPolicy | null>(null);
	let policyErr = $state('');
	let allow = $state<Allowlist | null>(null);
	let draft = $state<{ enabled: boolean; rules: AllowRule[] }>({ enabled: false, rules: [] });
	let allowErr = $state('');
	let users = $state<User[]>([]);
	let events = $state<LoginEvent[] | null>(null);
	let now = $state(Math.floor(Date.now() / 1000));
	let tick: ReturnType<typeof setInterval> | undefined;
	let busy = $state(false);

	async function load() {
		try {
			const [p, a, u, ev] = await Promise.all([api.loginSecurity.policy(), api.loginSecurity.allowlist(), api.admin.users(), api.loginSecurity.activity({ limit: 300 })]);
			policy = p;
			setAllow(a);
			users = u;
			events = ev;
		} catch (e) {
			toasts.error(e);
			events ??= [];
		}
	}
	function setAllow(a: Allowlist) {
		allow = a;
		draft = { enabled: a.enabled, rules: a.rules.map((r) => ({ cidr: r.cidr, note: r.note ?? '', user_id: r.user_id })) };
	}
	onMount(() => {
		load();
		tick = setInterval(() => {
			now = Math.floor(Date.now() / 1000);
			// the server reverts an unconfirmed change after 5 minutes: show it when that happens
			if (allow?.pending && allow.pending.deadline <= now) api.loginSecurity.allowlist().then(setAllow).catch(() => {});
		}, 1000);
	});
	onDestroy(() => clearInterval(tick));

	async function savePolicy(e: SubmitEvent) {
		e.preventDefault();
		policyErr = '';
		try {
			policy = await api.loginSecurity.setPolicy({ require_2fa: policy!.require_2fa, min_password_length: Number(policy!.min_password_length), session_ttl_hours: Number(policy!.session_ttl_hours) });
			toasts.ok(t('Login policy saved'));
		} catch (err) {
			policyErr = errorText(err);
		}
	}

	// CIDR / IP check (the server validates again)
	const v4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
	function validCidr(s: string): boolean {
		const [ip, len, extra] = s.trim().split('/');
		if (extra !== undefined || !ip) return false;
		const isV4 = v4.test(ip);
		const isV6 = !isV4 && ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip);
		if (!isV4 && !isV6) return false;
		if (len === undefined) return true;
		const n = Number(len);
		return /^\d+$/.test(len) && n >= 0 && n <= (isV4 ? 32 : 128);
	}
	const invalid = $derived(draft.rules.map((r) => !validCidr(r.cidr)));
	const changed = $derived(!!allow && JSON.stringify({ e: allow.enabled, r: allow.rules.map((r) => [r.cidr, r.note ?? '', r.user_id]) }) !== JSON.stringify({ e: draft.enabled, r: draft.rules.map((r) => [r.cidr.trim(), r.note ?? '', r.user_id]) }));
	// would the current admin still get in with the draft? (global rules, or own rules; no rules for anyone = everyone)
	const myIpCovered = $derived.by(() => {
		if (!allow || !draft.enabled) return true;
		const mine = draft.rules.filter((r) => r.user_id === null || r.user_id === session.user?.id);
		if (!mine.length) return !draft.rules.some((r) => r.user_id === null);
		return mine.some((r) => r.cidr.trim() === allow!.your_ip || r.cidr.trim().split('/')[0] === allow!.your_ip || (r.cidr.includes('/') && cidrHas(r.cidr.trim(), allow!.your_ip)));
	});
	function cidrHas(cidr: string, ip: string): boolean {
		const [net, len] = cidr.split('/');
		if (!v4.test(net) || !v4.test(ip)) return true; // IPv6: let the server decide
		const n = Number(len);
		const toInt = (a: string) => a.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
		const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0;
		return (toInt(net) & mask) === (toInt(ip) & mask);
	}

	function addRule(myIp = false) {
		draft.rules = [...draft.rules, { cidr: myIp && allow ? allow.your_ip : '', note: myIp ? t('My address') : '', user_id: null }];
	}
	async function saveAllow() {
		allowErr = '';
		if (invalid.some(Boolean)) return (allowErr = t('Fix the highlighted addresses first.'));
		if (draft.enabled && !myIpCovered) {
			const ok = await dialogs.confirm({
				title: t('Your own address is not on the list'),
				body: t('With these rules {ip} would be refused. You could not confirm the change, and it would be reverted after 5 minutes. Continue anyway?', { ip: allow?.your_ip ?? '' }),
				confirm: t('Continue'),
				danger: true
			});
			if (!ok) return;
		}
		busy = true;
		try {
			setAllow(await api.loginSecurity.setAllowlist({ enabled: draft.enabled, rules: draft.rules.map((r) => ({ cidr: r.cidr.trim(), note: r.note?.trim() || null, user_id: r.user_id })) }));
			toasts.ok(t('Applied. Confirm within 5 minutes or it is reverted.'));
		} catch (err) {
			allowErr = errorText(err);
		} finally {
			busy = false;
		}
	}
	async function confirmAllow() {
		try {
			setAllow(await api.loginSecurity.confirmAllowlist());
			toasts.ok(t('Allowlist confirmed'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function cancelAllow() {
		try {
			setAllow(await api.loginSecurity.cancelAllowlist());
			toasts.ok(t('Change reverted'));
		} catch (e) {
			toasts.error(e);
		}
	}
	async function revokeUser(id: number, name: string) {
		if (!(await dialogs.confirm({ title: t('Log out {name} everywhere?', { name }), body: t('Every session and app of this user must log in again.'), confirm: t('Log out'), danger: true }))) return;
		try {
			const r = await api.loginSecurity.revokeUser(id);
			toasts.ok(t('{n} sessions ended', { n: r.revoked }));
		} catch (e) {
			toasts.error(e);
		}
	}
	const left = $derived(allow?.pending ? Math.max(0, allow.pending.deadline - now) : 0);
	const mmss = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

	const cols: Col<LoginEvent>[] = [
		{ key: 'ts', label: t('When'), sort: (e) => e.ts },
		{ key: 'user', label: t('User'), sort: (e) => e.username ?? '' },
		{ key: 'result', label: t('Result'), sort: (e) => (e.success ? 1 : 0) },
		{ key: 'method', label: t('Method'), sort: (e) => e.method ?? '' },
		{ key: 'ip', label: t('IP'), sort: (e) => e.ip ?? '' },
		{ key: 'device', label: t('Device'), sort: (e) => e.device ?? '' },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<LoginEvent>[] = [
		{
			key: 'result',
			label: t('Result'),
			options: [
				{ value: 'ok', label: t('Successful'), test: (e) => e.success },
				{ value: 'fail', label: t('Failed'), test: (e) => !e.success },
				{ value: 'new', label: t('New device'), test: (e) => e.new_device }
			]
		}
	];
	const userId = (name: string | undefined) => users.find((u) => u.username === name)?.id;
</script>

<svelte:head><title>{t('Login security · Cockpit')}</title></svelte:head>

<PageHeader title={t('Login security')} subtitle={t('Two-factor policy, allowed addresses and sign-in history')} />

<div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
	<form class="card space-y-3 p-4" onsubmit={savePolicy}>
		<div class="card-title">{t('Policy')}</div>
		{#if policy}
			<div>
				<span class="label">{t('Two-factor authentication (code or passkey)')}</span>
				<div class="flex flex-wrap gap-1.5">
					{#each [['none', t('Optional')], ['admins', t('Required for administrators')], ['all', t('Required for everyone')]] as [v, l] (v)}
						<button type="button" class="chip {policy.require_2fa === v ? 'chip-on' : ''}" aria-pressed={policy.require_2fa === v} onclick={() => (policy!.require_2fa = v as LoginPolicy['require_2fa'])}>{l}</button>
					{/each}
				</div>
				<p class="hint mt-1">{t('Users without it are asked to set it up at their next login and cannot use the rest of the panel until they do. API tokens are not affected.')}</p>
			</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<div>
					<label class="label" for="mpl">{t('Minimum password length')}</label>
					<input id="mpl" class="input w-28" type="number" min="8" max="128" bind:value={policy.min_password_length} />
				</div>
				<div>
					<label class="label" for="stl">{t('Stay signed in for (hours)')}</label>
					<input id="stl" class="input w-28" type="number" min="1" max="2160" bind:value={policy.session_ttl_hours} />
					<p class="hint">{t('{d} days', { d: Math.round((policy.session_ttl_hours / 24) * 10) / 10 })}</p>
				</div>
			</div>
			{#if policyErr}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{policyErr}</div>{/if}
			<div class="flex justify-end"><button class="btn btn-primary" disabled={session.readOnly}><Save size={15} /> {t('Save')}</button></div>
		{:else}
			<div class="skeleton h-32"></div>
		{/if}
	</form>

	<div class="card space-y-3 p-4">
		<div class="flex items-center justify-between gap-2">
			<div class="card-title">{t('IP allowlist')}</div>
			{#if allow}<span class="pill {allow.enabled ? 'pill-green' : 'pill-zinc'}">{allow.enabled ? t('On') : t('Off')}</span>{/if}
		</div>
		<p class="text-[13px] muted">{t('Only these addresses may open the panel (sign-in and every request, API tokens included). Rules for one user restrict only that user. Scripts that call the panel on 127.0.0.1 need a rule for it too.')}</p>
		{#if allow}
			<div class="flex flex-wrap items-center gap-2 text-[12.5px]">
				<span class="muted">{t('Your address')}:</span><span class="font-mono">{allow.your_ip}</span><CopyButton text={allow.your_ip} />
				{#if allow.enabled}<span class="pill {allow.you_allowed ? 'pill-green' : 'pill-red'}">{allow.you_allowed ? t('allowed') : t('not allowed')}</span>{/if}
			</div>
			{#if allow.pending}
				<div class="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[13px]" role="status" aria-live="polite">
					<div class="flex items-center gap-2 font-medium"><Clock size={14} /> {t('Change pending: reverted in {t} unless confirmed', { t: mmss(left) })}</div>
					<p class="text-[12.5px]">{t('Confirming must happen from an address the new rules allow — this proves you can still get in.')}</p>
					<div class="flex flex-wrap gap-2">
						<button class="btn btn-sm btn-primary" onclick={confirmAllow} disabled={session.readOnly}><ShieldCheck size={14} /> {t('Confirm')}</button>
						<button class="btn btn-sm" onclick={cancelAllow} disabled={session.readOnly}>{t('Revert now')}</button>
					</div>
				</div>
			{/if}
			<Toggle bind:checked={draft.enabled} label={t('Enforce the allowlist')} />
			<ul class="space-y-1.5">
				{#each draft.rules as r, i (i)}
					<li class="grid grid-cols-[minmax(0,1fr)_auto] gap-1.5 sm:grid-cols-[10rem_minmax(0,1fr)_9rem_auto]">
						<input class="input h-8 font-mono {invalid[i] ? 'border-red-500' : ''}" bind:value={r.cidr} placeholder="203.0.113.0/24" aria-label={t('Address or network')} aria-invalid={invalid[i]} />
						<button type="button" class="btn btn-ghost btn-icon btn-sm sm:order-last" aria-label={t('Remove')} onclick={() => (draft.rules = draft.rules.filter((_, j) => j !== i))}><Trash2 size={14} /></button>
						<input class="input h-8 col-span-2 sm:col-span-1" bind:value={r.note} placeholder={t('Note')} aria-label={t('Note')} maxlength="100" />
						<select class="select h-8 col-span-2 sm:col-span-1" bind:value={r.user_id} aria-label={t('Applies to')}>
							<option value={null}>{t('Everyone')}</option>
							{#each users as u (u.id)}<option value={u.id}>{u.username}</option>{/each}
						</select>
					</li>
				{:else}
					<li class="text-[13px] muted">{t('No rules: everyone may connect.')}</li>
				{/each}
			</ul>
			<div class="flex flex-wrap gap-2">
				<button type="button" class="btn btn-sm" onclick={() => addRule(false)}><Plus size={14} /> {t('Add address')}</button>
				<button type="button" class="btn btn-sm" onclick={() => addRule(true)}><Plus size={14} /> {t('Add my address')}</button>
			</div>
			{#if draft.enabled && !myIpCovered}
				<div class="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12.5px]"><TriangleAlert size={14} class="mt-0.5 shrink-0" />{t('Your current address {ip} is not covered by these rules.', { ip: allow.your_ip })}</div>
			{/if}
			<div class="flex items-start gap-2 rounded-md px-3 py-2 text-[12px]" style="background: var(--surface-2)">
				<ShieldAlert size={14} class="mt-0.5 shrink-0" />
				<span>{t('Locked out? As root on the server run')} <span class="font-mono">neximus admin --allow-ip-reset</span> {t('to switch the allowlist off.')}</span>
			</div>
			{#if allowErr}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{allowErr}</div>{/if}
			<div class="flex justify-end"><button class="btn btn-primary" onclick={saveAllow} disabled={busy || !changed || session.readOnly || !!allow.pending}><Save size={15} /> {t('Apply')}</button></div>
		{:else}
			<div class="skeleton h-40"></div>
		{/if}
	</div>

	<div class="card lg:col-span-2">
		<div class="card-head"><span class="card-title">{t('Sign-in activity')}</span></div>
		<DataTable key="login-activity" rows={events} rowId={(e) => e.id} columns={cols} {filters} defaultSort={{ key: 'ts', dir: 'desc' }} search={(e) => [e.username, e.ip, e.device, e.event]} placeholder={t('Search user, IP, device')}>
			{#snippet row(e)}
				<td data-label={t('When')} class="whitespace-nowrap muted" title={date(e.ts)}>{ago(e.ts)}</td>
				<td data-label={t('User')} class="font-medium">{e.username ?? '—'}</td>
				<td data-label={t('Result')}>
					<span class="inline-flex items-center gap-1 {e.success ? 'text-[var(--green)]' : 'text-[var(--red)]'}">{#if e.success}<CircleCheck size={13} />{:else}<CircleX size={13} />{/if}{eventLabel(e.event)}</span>
					{#if e.new_device}<span class="pill pill-amber ml-1">{t('new device')}</span>{/if}
				</td>
				<td data-label={t('Method')}>{methodLabel(e.method)}</td>
				<td data-label={t('IP')} class="font-mono text-[12px]">{e.ip ?? '—'}</td>
				<td data-label={t('Device')} class="max-w-[16rem] truncate" title={e.device ?? ''}>{e.device ?? '—'}</td>
				<td class="text-right">
					{#if userId(e.username)}<button class="btn btn-ghost btn-icon btn-sm" title={t('Log out this user everywhere')} aria-label={t('Log out this user everywhere')} disabled={session.readOnly} onclick={() => revokeUser(userId(e.username)!, e.username!)}><LogOut size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
	</div>
</div>
