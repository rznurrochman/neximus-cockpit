<script lang="ts">
	// Phase 12 F11: Trivy result of one image (severity counts + CVE list) and "scan now".
	import DataTable, { type Col, type Filter } from '#lib/components/DataTable.svelte';
	import { t } from '#lib/i18n.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { runJob, toasts } from '#lib/ui.svelte.ts';
	import type { ScanSummary, Vuln } from '#lib/types.ts';
	import { date } from '#lib/format.ts';
	import { SEVERITIES, sevPill, sevRank } from '#lib/imgupd.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { ScanSearch, ExternalLink } from '@lucide/svelte';

	let {
		open = $bindable(false),
		image = '',
		label = '',
		canScan = false,
		trivyInstalled = true,
		onscanned
	}: { open?: boolean; image?: string; label?: string; canScan?: boolean; trivyInstalled?: boolean; onscanned?: () => void } = $props();

	let summary = $state<ScanSummary | null>(null);
	let vulns = $state<Vuln[] | null>(null);
	let busy = $state(false);

	async function load() {
		vulns = null;
		summary = null;
		try {
			const r = await api.dockerUpdates.scanResult(image);
			summary = r.summary;
			vulns = r.vulns ?? [];
		} catch (e) {
			if (!(e instanceof ApiError && e.status === 404)) toasts.error(e);
			vulns = [];
		}
	}
	$effect(() => {
		if (open && image) load();
	});

	async function scan() {
		busy = true;
		const j = await runJob(() => api.dockerUpdates.scan(image), t('Scan {image}', { image: label || image }));
		busy = false;
		if (j?.status === 'done') {
			load();
			onscanned?.();
		}
	}

	const cols: Col<Vuln>[] = [
		{ key: 'sev', label: t('Severity'), sort: (v) => sevRank(v.severity) },
		{ key: 'id', label: 'CVE', sort: (v) => v.id },
		{ key: 'pkg', label: t('Package'), sort: (v) => v.pkg },
		{ key: 'inst', label: t('Installed') },
		{ key: 'fixed', label: t('Fixed in'), sort: (v) => (v.fixed ? 0 : 1) },
		{ key: 'title', label: t('Description') }
	];
	const filters: Filter<Vuln>[] = [
		{ key: 'sev', label: t('Severity'), options: SEVERITIES.map((s) => ({ value: s, label: s, test: (v: Vuln) => v.severity.toUpperCase() === s })) },
		{
			key: 'fix',
			label: t('Fix'),
			options: [
				{ value: 'yes', label: t('Fix available'), test: (v) => !!v.fixed },
				{ value: 'no', label: t('No fix yet'), test: (v) => !v.fixed }
			]
		}
	];
</script>

<Modal bind:open title={t('Vulnerabilities · {image}', { image: label || image })} size="full">
	<div class="mb-3 flex flex-wrap items-center gap-2 text-[13px]">
		{#if summary}
			{#each [['CRITICAL', summary.critical], ['HIGH', summary.high], ['MEDIUM', summary.medium], ['LOW', summary.low], ['UNKNOWN', summary.unknown]] as [s, n] (s)}
				<span class="pill {sevPill(String(s))}">{s} <b class="ml-1 font-mono">{n}</b></span>
			{/each}
			<span class="text-xs muted">{t('Scanned {when}', { when: date(summary.scanned_at) })}</span>
			{#if summary.error}<span class="text-xs text-[var(--red)]">{summary.error}</span>{/if}
		{:else if vulns}
			<span class="muted">{t('This image has not been scanned yet.')}</span>
		{/if}
		<button class="btn btn-sm ml-auto" onclick={scan} disabled={busy || !canScan || !trivyInstalled} title={!trivyInstalled ? t('Install Trivy first (Security tab).') : canScan ? '' : t('Scanning needs Operator access to a container using this image.')}>
			<ScanSearch size={13} /> {t('Scan now')}
		</button>
	</div>
	<DataTable key="vulns" rows={vulns} rowId={(v) => `${v.id}|${v.pkg}|${v.target}`} columns={cols} {filters} search={(v) => [v.id, v.pkg, v.title, v.target]} placeholder={t('Search CVE or package')} defaultSort={{ key: 'sev', dir: 'asc' }} bare>
		{#snippet empty()}<p class="p-4 text-[13px] muted">{summary ? t('No known vulnerabilities.') : t('No scan result yet.')}</p>{/snippet}
		{#snippet row(v)}
			<td data-label={t('Severity')}><span class="pill {sevPill(v.severity)}">{v.severity}</span></td>
			<td data-label="CVE" class="whitespace-nowrap font-mono text-[12px]">{#if v.url}<a class="link inline-flex items-center gap-1" href={v.url} target="_blank" rel="noreferrer">{v.id}<ExternalLink size={11} /></a>{:else}{v.id}{/if}</td>
			<td data-label={t('Package')} class="font-mono text-[12px]">{v.pkg}<div class="text-[11px] muted">{v.target}</div></td>
			<td data-label={t('Installed')} class="font-mono text-[12px]">{v.installed}</td>
			<td data-label={t('Fixed in')} class="font-mono text-[12px]">{v.fixed ?? '—'}</td>
			<td data-label={t('Description')} class="max-w-[28rem] text-[12.5px]"><div class="line-clamp-2" title={v.title ?? ''}>{v.title ?? ''}</div></td>
		{/snippet}
	</DataTable>
</Modal>
