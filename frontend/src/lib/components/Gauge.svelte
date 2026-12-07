<script lang="ts">
	// Ring gauge of the dashboard (CPU / RAM / Disk): value 0-100, coloured stroke, value in the middle.
	let { value, label, sub = '', color = 'var(--accent)' }: { value: number | null; label: string; sub?: string; color?: string } = $props();
	const R = 40;
	const C = 2 * Math.PI * R;
	const v = $derived(value === null || !Number.isFinite(value) ? null : Math.max(0, Math.min(100, value)));
	// warn colours override the given one when the value runs high
	const stroke = $derived(v === null ? 'var(--faint)' : v >= 90 ? 'var(--red)' : v >= 75 ? 'var(--amber)' : color);
</script>

<div class="gauge" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={v ?? undefined}>
	<svg viewBox="0 0 100 100" aria-hidden="true">
		<circle cx="50" cy="50" r={R} fill="none" stroke="var(--surface-3)" stroke-width="9" />
		<circle
			cx="50"
			cy="50"
			r={R}
			fill="none"
			stroke={stroke}
			stroke-width="9"
			stroke-linecap="round"
			stroke-dasharray="{((v ?? 0) / 100) * C} {C}"
			transform="rotate(-90 50 50)"
			style="transition: stroke-dasharray 0.6s ease"
		/>
	</svg>
	<div class="v">{v === null ? '—' : `${Math.round(v)}%`}</div>
	<div class="lbl">{label}</div>
	{#if sub}<div class="sub">{sub}</div>{/if}
</div>

<style>
	.gauge {
		display: grid;
		justify-items: center;
		text-align: center;
		padding: 10px 4px;
		border-radius: 12px;
		background: var(--surface-2);
		border: 1px solid var(--border);
		min-width: 0;
	}
	svg {
		width: 92px;
		height: 92px;
		max-width: 100%;
	}
	.v {
		font: 700 19px var(--font-mono);
		margin-top: -60px;
		height: 60px;
		color: var(--text);
	}
	.lbl {
		font-size: 12px;
		color: var(--muted);
		margin-top: 2px;
	}
	.sub {
		font: 11px var(--font-mono);
		color: var(--faint);
		max-width: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
</style>
