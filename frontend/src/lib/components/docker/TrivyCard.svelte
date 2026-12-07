<script lang="ts">
	// Phase 12 F11: Trivy (vulnerability scanner) status, install and database update.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { dialogs, runJob } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { TrivyStatus } from '#lib/types.ts';
	import { ago, date } from '#lib/format.ts';
	import { ShieldCheck, Download, RefreshCw } from '@lucide/svelte';

	let { status = null, onchange }: { status?: TrivyStatus | null; onchange?: () => void } = $props();
	let busy = $state(false);

	async function install() {
		if (
			!(await dialogs.confirm({
				title: t('Install Trivy?'),
				body: t('Downloads the latest Trivy release from GitHub, checks its SHA-256 and installs /usr/local/bin/trivy. Images are scanned locally; nothing is uploaded.'),
				confirm: t('Install')
			}))
		)
			return;
		busy = true;
		await runJob(() => api.dockerUpdates.installTrivy(), t('Install Trivy'));
		busy = false;
		onchange?.();
	}
	async function db() {
		busy = true;
		await runJob(() => api.dockerUpdates.trivyDb(), t('Update the vulnerability database'));
		busy = false;
		onchange?.();
	}
</script>

<div class="card">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><ShieldCheck size={15} class="muted" />Trivy</span>
		{#if status}<span class="pill ml-auto {status.installed ? 'pill-green' : 'pill-zinc'}">{status.installed ? status.version : t('Not installed')}</span>{/if}
	</div>
	<div class="space-y-3 p-4 text-[13px]">
		<p class="muted">{t('Scans the images in use for known vulnerabilities (CVE). The weekly scan runs by itself; you can scan one image any time.')}</p>
		{#if status}
			<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12.5px]">
				<dt class="muted">{t('Program')}</dt><dd class="font-mono">{status.path}</dd>
				<dt class="muted">{t('Database')}</dt>
				<dd>{status.db_updated_at ? `${ago(status.db_updated_at)} (${date(status.db_updated_at)})` : t('not downloaded yet')}</dd>
			</dl>
			<div class="flex flex-wrap gap-2">
				{#if !status.installed}
					<button class="btn btn-primary" onclick={install} disabled={busy || !session.isAdmin || session.readOnly} title={session.isAdmin ? '' : t('Only administrators can install Trivy.')}><Download size={14} /> {t('Install Trivy')}</button>
				{:else}
					<button class="btn" onclick={db} disabled={busy || !session.isAdmin || session.readOnly}><RefreshCw size={14} /> {t('Update the database')}</button>
					<button class="btn btn-ghost" onclick={install} disabled={busy || !session.isAdmin || session.readOnly}>{t('Reinstall / upgrade')}</button>
				{/if}
			</div>
			{#if session.isAdmin}<p class="hint">{t('Installing refuses API tokens: use it from a logged-in session.')}</p>{/if}
		{:else}
			<p class="muted">{t('Loading…')}</p>
		{/if}
	</div>
</div>
