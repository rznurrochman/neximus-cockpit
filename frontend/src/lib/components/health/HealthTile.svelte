<script lang="ts">
	// Dashboard bento tile (admin): health score and the most important open items.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import type { Health } from '#lib/types.ts';
	import { Stethoscope, ArrowRight, CircleAlert, TriangleAlert } from '@lucide/svelte';

	let h = $state<Health | null>(null);
	let failed = $state(false);
	onMount(async () => {
		try {
			h = await api.health.get();
		} catch {
			failed = true;
		}
	});
	const issues = $derived((h?.checks ?? []).filter((c) => c.level !== 'ok').sort((a, b) => (a.level === b.level ? 0 : a.level === 'error' ? -1 : 1)));
	const color = $derived(!h ? 'var(--muted)' : h.score >= 85 ? 'var(--green)' : h.score >= 70 ? 'var(--amber)' : 'var(--red)');
</script>

{#if !failed}
	<section class="card t-health-score" aria-label={t('Health center')}>
		<div class="th">
			<h2><Stethoscope size={15} class="muted" />{t('Health center')}</h2>
			{#if h?.server.reboot_required}<span class="pill pill-amber">{t('reboot needed')}</span>{/if}
		</div>
		<div class="tb">
			{#if !h}
				<div class="skeleton h-16"></div>
			{:else}
				<div class="flex items-center gap-3">
					<div class="ring" style="--c: {color}; --p: {h.score}"><span class="font-mono text-[18px] font-bold">{h.score}</span></div>
					<div class="text-[12.5px] muted">{issues.length ? t('{n} items need attention', { n: issues.length }) : t('All good')}</div>
				</div>
				<ul class="mt-3 space-y-1.5">
					{#each issues.slice(0, 4) as c (c.id)}
						<li class="flex items-center gap-2 text-[12.5px]">
							{#if c.level === 'error'}<CircleAlert size={13} class="shrink-0 text-[var(--red)]" />{:else}<TriangleAlert size={13} class="shrink-0 text-[var(--amber)]" />{/if}
							<span class="min-w-0 truncate" title={c.detail}>{c.title}</span>
						</li>
					{/each}
				</ul>
				<a href="/health" class="mt-2 inline-flex items-center gap-1 text-xs link">{t('Open health center')} <ArrowRight size={12} /></a>
			{/if}
		</div>
	</section>
{/if}

<style>
	.th {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 10px;
		padding: 14px 16px 0;
	}
	.th h2 {
		display: flex;
		align-items: center;
		gap: 8px;
		margin: 0;
		font-size: 13px;
		font-weight: 600;
	}
	.tb {
		padding: 14px 16px 16px;
	}
	.ring {
		flex: none;
		display: grid;
		place-items: center;
		width: 56px;
		height: 56px;
		border-radius: 50%;
		background:
			radial-gradient(closest-side, var(--surface) 76%, transparent 77% 100%),
			conic-gradient(var(--c) calc(var(--p) * 1%), var(--border) 0);
	}
</style>
