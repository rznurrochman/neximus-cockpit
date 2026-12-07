<script lang="ts">
	// Admin: container resource alerts (Telegram event "container_resource"): default thresholds and per-container
	// overrides (other limits, or off).
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { ContainerAlerts, AlertOverride } from '#lib/types.ts';
	import Toggle from './Toggle.svelte';
	import { Save, Plus, Trash2, Box } from '@lucide/svelte';

	let cfg = $state<ContainerAlerts | null>(null);
	let names = $state<string[]>([]);
	let pick = $state('');
	let busy = $state(false);
	let failed = $state(false);

	onMount(async () => {
		try {
			const c = await api.docker.alerts();
			cfg = {
				enabled: !!c.enabled,
				defaults: Object.assign({ cpu_pct: 90, mem_pct: 90, minutes: 5, restarts: 3, restarts_window_min: 10, oom: true }, c.defaults ?? {}),
				overrides: c.overrides ?? {}
			};
		} catch {
			failed = true;
		}
		try {
			names = ((await api.docker.monitor()).containers ?? []).map((c) => c.name).sort();
		} catch {
			names = [];
		}
	});

	const overrideRows = $derived(Object.entries(cfg?.overrides ?? {}) as [string, AlertOverride][]);
	function addOverride() {
		if (!cfg || !pick || cfg.overrides[pick]) return;
		cfg.overrides[pick] = { cpu_pct: null, mem_pct: null, disabled: false };
		pick = '';
	}
	function removeOverride(n: string) {
		if (!cfg) return;
		const o = { ...cfg.overrides };
		delete o[n];
		cfg.overrides = o;
	}
	const num = (v: unknown) => (v === '' || v === null || v === undefined ? null : Number(v));

	async function save() {
		if (!cfg) return;
		busy = true;
		try {
			const snap = $state.snapshot(cfg) as ContainerAlerts;
			for (const o of Object.values(snap.overrides)) {
				o.cpu_pct = num(o.cpu_pct);
				o.mem_pct = num(o.mem_pct);
			}
			cfg = await api.docker.saveAlerts(snap);
			cfg.overrides ??= {};
			toasts.ok(t('Container alerts saved'));
		} catch (e) {
			toasts.error(e);
		} finally {
			busy = false;
		}
	}
</script>

<div class="card mt-3">
	<div class="card-head">
		<span class="card-title flex items-center gap-2"><Box size={14} class="text-orange-500" /> {t('Container alerts')}</span>
		{#if cfg}<div class="ml-auto"><Toggle bind:checked={cfg.enabled} label={t('Enabled')} /></div>{/if}
	</div>
	{#if failed}
		<p class="p-4 text-[13px] muted">{t('Container alerts are not available on this server yet.')}</p>
	{:else if !cfg}
		<p class="p-4 text-[13px] muted">{t('Loading…')}</p>
	{:else}
		<div class="grid gap-3 p-4 sm:grid-cols-3 lg:grid-cols-6">
			<div><label class="label" for="ca-cpu">{t('CPU ≥ (%)')}</label><input id="ca-cpu" class="input" type="number" min="1" max="1000" bind:value={cfg.defaults.cpu_pct} /></div>
			<div><label class="label" for="ca-mem">{t('RAM ≥ (% of limit)')}</label><input id="ca-mem" class="input" type="number" min="1" max="100" bind:value={cfg.defaults.mem_pct} /></div>
			<div><label class="label" for="ca-min">{t('For (minutes)')}</label><input id="ca-min" class="input" type="number" min="1" max="120" bind:value={cfg.defaults.minutes} /></div>
			<div><label class="label" for="ca-rs">{t('Restarts ≥')}</label><input id="ca-rs" class="input" type="number" min="1" max="100" bind:value={cfg.defaults.restarts} /></div>
			<div><label class="label" for="ca-rw">{t('Within (minutes)')}</label><input id="ca-rw" class="input" type="number" min="1" max="1440" bind:value={cfg.defaults.restarts_window_min} /></div>
			<div class="flex items-end pb-1"><Toggle bind:checked={cfg.defaults.oom} label={t('Out of memory (OOM)')} /></div>
		</div>
		<div class="border-t border-zinc-200 px-4 pt-3 pb-1 text-[13px] font-medium dark:border-zinc-800">{t('Per-container overrides')}</div>
		<div class="flex flex-wrap items-center gap-2 px-4 pb-2">
			<select class="select h-8 w-auto min-w-56" bind:value={pick}>
				<option value="">{t('Choose a container…')}</option>
				{#each names.filter((n) => !cfg?.overrides[n]) as n (n)}<option value={n}>{n}</option>{/each}
			</select>
			<button class="btn btn-sm" disabled={!pick} onclick={addOverride}><Plus size={13} /> {t('Add')}</button>
		</div>
		{#if overrideRows.length}
			<table class="tbl">
				<thead><tr><th>{t('Container')}</th><th>{t('CPU ≥ (%)')}</th><th>{t('RAM ≥ (%)')}</th><th>{t('Alerts off')}</th><th></th></tr></thead>
				<tbody>
					{#each overrideRows as [n, o] (n)}
						<tr data-row>
							<td data-label={t('Container')} class="mono">{n}</td>
							<td data-label={t('CPU ≥ (%)')}><input class="input h-8 w-24" type="number" min="1" placeholder={String(cfg.defaults.cpu_pct)} bind:value={cfg.overrides[n].cpu_pct} disabled={o.disabled} /></td>
							<td data-label={t('RAM ≥ (%)')}><input class="input h-8 w-24" type="number" min="1" max="100" placeholder={String(cfg.defaults.mem_pct)} bind:value={cfg.overrides[n].mem_pct} disabled={o.disabled} /></td>
							<td data-label={t('Alerts off')}><input type="checkbox" class="checkbox" bind:checked={cfg.overrides[n].disabled} /></td>
							<td class="cell-actions"><button class="btn btn-ghost btn-icon btn-sm" title={t('Remove')} onclick={() => removeOverride(n)}><Trash2 size={14} /></button></td>
						</tr>
					{/each}
				</tbody>
			</table>
		{:else}
			<p class="px-4 pb-3 text-[12px] muted">{t('No overrides: every container uses the defaults.')}</p>
		{/if}
		<div class="flex items-center justify-between gap-2 border-t border-zinc-200 p-3 dark:border-zinc-800">
			<span class="text-[11px] muted">{t('Sent to Telegram once per container and kind per hour, plus a "back to normal" message.')}</span>
			<button class="btn btn-primary btn-sm" disabled={busy} onclick={save}><Save size={13} /> {t('Save')}</button>
		</div>
	{/if}
</div>
