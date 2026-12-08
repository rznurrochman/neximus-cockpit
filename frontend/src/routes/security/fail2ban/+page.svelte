<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, platformInfo } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import { F2B_JAILS, type Fail2ban, type F2bSettings, type F2bJail, type PlatformFamily } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import ListEditor from '#lib/components/ListEditor.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { Save, RefreshCw, Download, ShieldBan, Ban, Undo2 } from '@lucide/svelte';

	let st = $state<Fail2ban | null>(null);
	let s = $state<F2bSettings | null>(null);
	let busy = $state(false);
	let banOpen = $state(false);
	let banForm = $state({ jail: 'sshd', ip: '' });

	const jailInfo: Record<string, string> = {
		sshd: t('SSH logins'),
		'neximus-panel': t('Failed logins to this panel'),
		'neximus-waf': t('IPs the WAF keeps blocking'),
		'nginx-limit-req': t('IPs hitting rate limits'),
		'nginx-botsearch': t('Bots probing for admin pages and exploits'),
		'pure-ftpd': t('FTP logins'),
		postfix: t('Mail sending (SMTP auth)'),
		dovecot: t('Mailbox logins (IMAP/POP3)'),
		recidive: t('Repeat offenders: long ban after several bans')
	};

	function normalize(x: F2bSettings): F2bSettings {
		const jails: F2bJail[] = F2B_JAILS.map((name) => x.jails.find((j) => j.name === name) ?? { name, enabled: false });
		return { ...x, jails };
	}

	async function load() {
		try {
			st = await api.security.fail2ban();
			s = normalize($state.snapshot(st.settings));
		} catch (e) {
			toasts.error(e);
		}
	}
	// where bans go (agent security.rs / proto f2b_platform): Debian keeps the distribution's banaction
	let family = $state<PlatformFamily>('debian');
	onMount(() => {
		load();
		platformInfo()
			.then((p) => (family = p.family))
			.catch(() => {});
	});
	const banBackend = $derived(
		family === 'rhel'
			? t('Bans are firewalld rich rules (runtime only): they are not listed on the Firewall page and a firewall change from the panel keeps them.')
			: family === 'arch'
				? t('Bans are nftables rules (table f2b-table, next to ufw): they are not listed on the Firewall page.')
				: ''
	);

	async function save() {
		if (!s) return;
		busy = true;
		try {
			const body = $state.snapshot(s);
			body.jails = body.jails.map((j) => ({ ...j, maxretry: j.maxretry || null, findtime: j.findtime || null, bantime: j.bantime || null }));
			st = await api.security.saveFail2ban(body);
			s = normalize($state.snapshot(st.settings));
			toasts.ok(t('Fail2ban settings applied'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}

	async function install() {
		await runJob(() => api.security.installFail2ban(), t('Install Fail2ban'));
		load();
	}

	async function unban(ip: string, jail?: string) {
		if (!(await dialogs.confirm({ title: t('Unban {ip}?', { ip }), confirm: t('Unban') }))) return;
		try {
			await api.security.unban(ip, jail);
			toasts.ok(t('{ip} unbanned', { ip }));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}

	async function ban(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api.security.ban(banForm.jail, banForm.ip.trim());
			banOpen = false;
			toasts.ok(t('{ip} banned', { ip: banForm.ip.trim() }));
			banForm.ip = '';
			load();
		} catch (err) {
			toasts.error(err);
		}
	}

	const jailState = (name: string) => st?.jails.find((j) => j.name === name);
	const banned = $derived((st?.jails ?? []).flatMap((j) => j.banned_ips.map((ip) => ({ ip, jail: j.name }))));
	const fmtBan = (n: number) => (n === -1 ? t('forever') : n >= 86400 ? t('{n} d', { n: Math.round(n / 86400) }) : n >= 3600 ? t('{n} h', { n: Math.round(n / 3600) }) : t('{n} min', { n: Math.round(n / 60) }));

	type Banned = { ip: string; jail: string };
	const banColumns: Col<Banned>[] = [
		{ key: 'ip', label: 'IP', sort: (b) => b.ip },
		{ key: 'jail', label: t('Jail'), sort: (b) => b.jail },
		{ key: 'actions', label: '' }
	];
	const banFilters: Filter<Banned>[] = $derived([
		{ key: 'jail', label: t('Jail'), options: [...new Set(banned.map((b) => b.jail))].sort().map((j) => ({ value: j, label: j, test: (b: Banned) => b.jail === j })) }
	]);
	const banBulk: BulkAction<Banned>[] = [
		{
			label: t('Unban'),
			icon: Undo2,
			run: async (rows) => {
				await runBulk(rows, { label: t('Unban'), name: (b) => `${b.ip} (${b.jail})`, confirm: true, danger: false, run: (b) => api.security.unban(b.ip, b.jail) });
				load();
			}
		}
	];
</script>

<svelte:head><title>Fail2ban · Cockpit</title></svelte:head>

<PageHeader title="Fail2ban" subtitle={t('Bans IP addresses that keep failing logins or attacking')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t('Refresh')}><RefreshCw size={15} /></button>
		{#if st?.installed}
			<button class="btn" onclick={() => (banOpen = true)}><Ban size={15} /> {t('Ban an IP')}</button>
			<button class="btn btn-primary" onclick={save} disabled={busy}><Save size={15} /> {t('Save')}</button>
		{/if}
	{/snippet}
</PageHeader>

{#if !st}
	<Loading />
{:else if !st.installed}
	<div class="card">
		<Empty icon={ShieldBan} title={t('Fail2ban is not installed')} text={t('Installs fail2ban with jails for SSH, this panel, the WAF, nginx, FTP and mail.')}>
			<button class="btn btn-primary" onclick={install}><Download size={15} /> {t('Install Fail2ban')}</button>
		</Empty>
	</div>
{:else if s}
	<div class="mb-3 flex flex-wrap items-center gap-3">
		<span class="pill pill-dot {st.running ? 'pill-green' : 'pill-red'}">{st.running ? t('Running') : t('Not running')}</span>
		{#if banBackend}<span class="text-[12px] muted">{banBackend}</span>{/if}
	</div>

	<div class="mb-3 grid gap-3 lg:grid-cols-3">
		<div class="card lg:col-span-1">
			<div class="card-head"><span class="card-title">{t('Defaults')}</span></div>
			<div class="space-y-3 p-4">
				<div>
					<label class="label" for="bt">{t('Ban time (seconds, -1 = forever)')}</label>
					<input id="bt" class="input" type="number" min="-1" bind:value={s.bantime} />
					<p class="hint">{fmtBan(s.bantime)}</p>
				</div>
				<div class="grid grid-cols-2 gap-3">
					<div><label class="label" for="ft">{t('Find time (s)')}</label><input id="ft" class="input" type="number" min="60" bind:value={s.findtime} /></div>
					<div><label class="label" for="mr">{t('Max retries')}</label><input id="mr" class="input" type="number" min="1" max="100" bind:value={s.maxretry} /></div>
				</div>
				<p class="hint">{t('An IP is banned after max retries failures within the find time.')}</p>
				<div>
					<label class="label" for="ig">{t('Never ban')}</label>
					<ListEditor id="ig" bind:value={s.ignoreip} rows={4} placeholder={'127.0.0.1/8\n203.0.113.10'} />
					<p class="hint">{t('Add your own IP so you never lock yourself out.')}</p>
				</div>
			</div>
		</div>

		<div class="card lg:col-span-2">
			<div class="card-head"><span class="card-title">{t('Jails')}</span></div>
			<table class="tbl">
				<thead><tr><th>{t('Jail')}</th><th>{t('On')}</th><th>{t('Max retries')}</th><th>{t('Find time (s)')}</th><th>{t('Ban time (s)')}</th><th>{t('Banned')}</th></tr></thead>
				<tbody>
					{#each s.jails as j (j.name)}
						<tr>
							<td data-label={t('Jail')}><div class="mono text-[12.5px]">{j.name}</div><div class="text-xs muted">{jailInfo[j.name] ?? ''}</div></td>
							<td data-label={t('On')}><Toggle bind:checked={j.enabled} /></td>
							<td data-label={t('Max retries')}><input class="input w-20" type="number" min="1" max="100" placeholder={String(s.maxretry)} bind:value={j.maxretry} /></td>
							<td data-label={t('Find time (s)')}><input class="input w-24" type="number" min="60" placeholder={String(s.findtime)} bind:value={j.findtime} /></td>
							<td data-label={t('Ban time (s)')}><input class="input w-24" type="number" min="-1" placeholder={String(s.bantime)} bind:value={j.bantime} /></td>
							<td data-label={t('Banned')} class="tabular-nums">{jailState(j.name)?.currently_banned ?? 0} <span class="muted">/ {jailState(j.name)?.total_banned ?? 0}</span></td>
						</tr>
					{/each}
				</tbody>
			</table>
			<p class="hint px-4 pb-3">{t('Empty fields use the defaults. Banned = now / total since start.')}</p>
		</div>
	</div>

	<div class="card">
		<div class="card-head"><span class="card-title">{t('Banned IPs')}</span></div>
		<DataTable
			key="f2b-banned"
			rows={banned}
			rowId={(b) => b.jail + ' ' + b.ip}
			columns={banColumns}
			filters={banFilters}
			bulk={banBulk}
			search={(b) => [b.ip, b.jail]}
			placeholder={t('Search IP')}
		>
			{#snippet empty()}<p class="p-4 text-[13px] muted">{t('No IP is banned right now.')}</p>{/snippet}
			{#snippet row(b)}
				<td data-label="IP" class="mono">{b.ip}</td>
				<td data-label={t('Jail')} class="mono text-[12.5px]">{b.jail}</td>
				<td class="cell-actions text-right"><button class="btn btn-sm" onclick={() => unban(b.ip, b.jail)}><Undo2 size={13} /> {t('Unban')}</button></td>
			{/snippet}
		</DataTable>
	</div>
{/if}

<Modal bind:open={banOpen} title={t('Ban an IP')} size="sm">
	<form id="bf" class="space-y-3" onsubmit={ban}>
		<div><label class="label" for="bip">{t('IP address or network')}</label><input id="bip" class="input mono" bind:value={banForm.ip} required placeholder="198.51.100.7" /></div>
		<div>
			<label class="label" for="bj">{t('Jail')}</label>
			<select id="bj" class="select" bind:value={banForm.jail}>{#each F2B_JAILS as j (j)}<option value={j}>{j}</option>{/each}</select>
		</div>
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (banOpen = false)}>{t('Cancel')}</button>
		<button class="btn btn-danger" form="bf">{t('Ban')}</button>
	{/snippet}
</Modal>
