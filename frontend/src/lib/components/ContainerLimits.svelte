<script lang="ts">
	// CPU / RAM limits of a container (docker update). Empty = no limit.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { bytes } from '#lib/format.ts';
	import { Save, TriangleAlert } from '@lucide/svelte';

	let { id, nanoCpus = 0, memory = 0, onsaved }: { id: string; nanoCpus?: number | null; memory?: number | null; onsaved?: () => void } = $props();

	const curCpus = $derived(nanoCpus ? nanoCpus / 1e9 : null);
	const curMem = $derived(memory ? memory : null);
	let cpus = $state<string | number>('');
	let mem = $state<string | number>('');
	let busy = $state(false);
	let warning = $state<string | null>(null);
	$effect(() => {
		cpus = curCpus ?? '';
		mem = curMem ? Math.round(curMem / 1048576) : '';
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		warning = null;
		try {
			const c = cpus === '' || cpus === null ? null : Number(cpus);
			const m = mem === '' || mem === null ? null : Number(mem);
			if ((c !== null && (!isFinite(c) || c < 0)) || (m !== null && (!isFinite(m) || m < 0))) throw new Error(t('Limits must be positive numbers.'));
			const r = await api.docker.setLimits(id, { cpus: c || null, memory_mb: m || null });
			warning = r.warning ?? null;
			toasts.ok(t('Limits updated'));
			onsaved?.();
		} catch (err) {
			toasts.error(err);
		} finally {
			busy = false;
		}
	}
</script>

<form class="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800" onsubmit={save}>
	<div class="mb-2 flex items-center justify-between">
		<div class="text-[13px] font-medium">{t('Limits')}</div>
		<div class="text-xs muted">{t('now')}: {curCpus ? t('{n} CPU', { n: curCpus }) : t('no CPU limit')} · {curMem ? bytes(curMem) : t('no RAM limit')}</div>
	</div>
	<div class="grid gap-3 sm:grid-cols-2">
		<div>
			<label class="label" for="lim-cpu">{t('CPU (cores)')}</label>
			<input id="lim-cpu" class="input" type="number" min="0" step="0.1" placeholder={t('no limit')} bind:value={cpus} disabled={session.readOnly} />
		</div>
		<div>
			<label class="label" for="lim-mem">{t('RAM (MB)')}</label>
			<input id="lim-mem" class="input" type="number" min="0" step="64" placeholder={t('no limit')} bind:value={mem} disabled={session.readOnly} />
		</div>
	</div>
	{#if warning}<p class="mt-2 flex gap-1.5 text-xs text-amber-600 dark:text-amber-400"><TriangleAlert size={13} class="mt-0.5 shrink-0" /> {warning}</p>{/if}
	<div class="mt-3 flex items-center justify-between gap-2">
		<span class="text-[11px] muted">{t('Empty = no limit. Applied live with docker update.')}</span>
		<button class="btn btn-sm btn-primary" disabled={busy || session.readOnly}><Save size={13} /> {t('Save limits')}</button>
	</div>
</form>
