<script lang="ts">
	// WAF settings of one website or proxy (light nginx WAF + optional ModSecurity), and its recent blocks.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { CRS_EXCLUSIONS, type WafSite, type WafMode, type WafEvent } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import ListEditor from './ListEditor.svelte';
	import DataTable, { type Col } from './DataTable.svelte';
	import { keyed } from '#lib/bulk.svelte.ts';
	import { RefreshCw } from '@lucide/svelte';

	let { value = $bindable(), site }: { value: WafSite; site: string } = $props();

	const modes: [WafMode, string, string][] = [
		['off', t('Off'), t('No filtering.')],
		['log', t('Log only'), t('Suspicious requests are logged, nothing is blocked. Good for testing first.')],
		['block', t('Block'), t('Suspicious requests get 403 and are logged.')]
	];

	let rules = $state(value.disabled_rules.map(String));
	$effect(() => {
		const next = rules.map((r) => Number(r)).filter((n) => Number.isInteger(n) && n > 0);
		if (next.join(',') !== value.disabled_rules.join(',')) value.disabled_rules = next;
	});

	function toggleExcl(name: string) {
		value.app_exclusions = value.app_exclusions.includes(name) ? value.app_exclusions.filter((x) => x !== name) : [...value.app_exclusions, name];
	}

	let events = $state<WafEvent[] | null>(null);
	async function loadEvents() {
		try {
			events = await api.security.events({ site, lines: 100 });
		} catch (e) {
			events = [];
			toasts.error(e);
		}
	}
	type Ev = WafEvent & { _k: string };
	const evRows = $derived(keyed(events, (e) => `${e.time}|${e.ip}|${e.method} ${e.uri}`));
	const evColumns: Col<Ev>[] = [
		{ key: 'time', label: t('Time'), sort: (e) => e.time },
		{ key: 'ip', label: t('IP'), sort: (e) => e.ip },
		{ key: 'request', label: t('Request'), sort: (e) => e.uri },
		{ key: 'reason', label: t('Reason'), sort: (e) => e.reason },
		{ key: 'status', label: t('Status'), sort: (e) => e.status }
	];
</script>

<div class="grid max-w-4xl gap-5 lg:grid-cols-2">
	<section class="space-y-3">
		<h3 class="text-[13px] font-semibold">{t('Light WAF (nginx rules)')}</h3>
		<div class="grid gap-2">
			{#each modes as [m, label, hint] (m)}
				<label class="flex cursor-pointer items-start gap-2 rounded-md border p-2.5 text-[13px] {value.mode === m ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 dark:border-zinc-700'}">
					<input type="radio" class="mt-0.5" name="waf-mode-{site}" value={m} bind:group={value.mode} />
					<span><b class="font-medium">{label}</b><span class="block text-xs muted">{hint}</span></span>
				</label>
			{/each}
		</div>
		<p class="hint">{t('Blocks SQL injection, XSS, path traversal, scanners and requests for sensitive files. The rule groups are set server-wide in Security → WAF.')}</p>
		<div class="grid grid-cols-2 gap-3">
			<div>
				<label class="label" for="rl-{site}">{t('Rate limit (requests/s per IP)')}</label>
				<input id="rl-{site}" class="input" type="number" min="0" max="10000" bind:value={value.rate_limit_rps} />
				<p class="hint">{t('0 = no limit')}</p>
			</div>
			<div>
				<label class="label" for="bu-{site}">{t('Burst')}</label>
				<input id="bu-{site}" class="input" type="number" min="0" max="100000" bind:value={value.burst} disabled={!value.rate_limit_rps} />
			</div>
		</div>
		<div>
			<label class="label" for="al-{site}">{t('Allow only these IPs / networks')}</label>
			<ListEditor id="al-{site}" bind:value={value.allow} placeholder={'203.0.113.10\n10.0.0.0/8'} rows={3} />
			<p class="hint">{t('Empty = everyone may connect. One per line.')}</p>
		</div>
		<div>
			<label class="label" for="de-{site}">{t('Block these IPs / networks')}</label>
			<ListEditor id="de-{site}" bind:value={value.deny} placeholder="198.51.100.0/24" rows={3} />
		</div>
	</section>

	<section class="space-y-3">
		<h3 class="text-[13px] font-semibold">{t('ModSecurity + OWASP CRS')}</h3>
		<div class="grid gap-2">
			{#each modes as [m, label] (m)}
				<label class="flex cursor-pointer items-center gap-2 text-[13px]">
					<input type="radio" name="modsec-{site}" value={m} bind:group={value.modsecurity} />
					{label}
				</label>
			{/each}
		</div>
		<p class="hint">{t('Full rule set, heavier than the light WAF. Needs the ModSecurity module (an administrator installs it in Security → WAF).')}</p>
		{#if value.modsecurity !== 'off'}
			<div>
				<label class="label" for="pl-{site}">{t('Paranoia level')}</label>
				<select id="pl-{site}" class="select" bind:value={value.paranoia}>
					<option value={1}>{t('1 — few false positives (recommended)')}</option>
					<option value={2}>{t('2 — stricter')}</option>
					<option value={3}>{t('3 — strict, expect tuning')}</option>
					<option value={4}>{t('4 — paranoid')}</option>
				</select>
			</div>
			<div>
				<div class="label">{t('Application exclusions')}</div>
				<div class="flex flex-wrap gap-2">
					{#each CRS_EXCLUSIONS as name (name)}
						<label class="flex items-center gap-1.5 rounded-md border border-zinc-200 px-2 py-1 text-[12.5px] dark:border-zinc-700">
							<input type="checkbox" class="checkbox" checked={value.app_exclusions.includes(name)} onchange={() => toggleExcl(name)} />
							{name}
						</label>
					{/each}
				</div>
				<p class="hint">{t('Turn on the one matching this site to avoid false positives.')}</p>
			</div>
			<div>
				<label class="label" for="dr-{site}">{t('Disabled rule IDs')}</label>
				<ListEditor id="dr-{site}" bind:value={rules} placeholder="942100" rows={2} />
				<p class="hint">{t('CRS rules switched off for this site (from the blocked events).')}</p>
			</div>
		{/if}
	</section>

	<section class="lg:col-span-2">
		<div class="mb-2 flex items-center gap-2">
			<h3 class="text-[13px] font-semibold">{t('Recent blocks')}</h3>
			<button class="btn btn-sm" type="button" onclick={loadEvents}><RefreshCw size={13} /> {events === null ? t('Load') : t('Refresh')}</button>
		</div>
		{#if events !== null}
			{#if !events.length}
				<p class="text-[13px] muted">{t('Nothing blocked yet.')}</p>
			{:else}
				<div class="rounded-md border border-zinc-200 dark:border-zinc-800">
					<DataTable
						key="waf-site-events"
						rows={evRows}
						rowId={(e) => e._k}
						columns={evColumns}
						search={(e) => [e.ip, e.uri, e.reason]}
						placeholder={t('Search IP, URL, reason')}
					>
						{#snippet row(e)}
							<td data-label={t('Time')} class="whitespace-nowrap">{date(e.time)}</td>
							<td data-label={t('IP')} class="mono text-[12px]">{e.ip}</td>
							<td data-label={t('Request')} class="mono max-w-[28rem] truncate text-[12px]" title={e.uri}>{e.method} {e.uri}</td>
							<td data-label={t('Reason')}><span class="pill pill-red">{e.reason}</span></td>
							<td data-label={t('Status')} class="tabular-nums">{e.status}</td>
						{/snippet}
					</DataTable>
				</div>
			{/if}
		{/if}
	</section>
</div>
