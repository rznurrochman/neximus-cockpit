<script lang="ts">
	// One database setting as a type-aware input (size with unit, number, on/off, select, text).
	import { t } from '#lib/i18n.svelte.ts';
	import type { DbEngine, DbSetting } from '#lib/types.ts';
	import Toggle from '../Toggle.svelte';
	import { splitSize, joinSize, truthy, type Unit } from './units.ts';

	let { s, value, engine, disabled = false, onchange }: { s: DbSetting; value: string; engine: DbEngine; disabled?: boolean; onchange: (v: string) => void } =
		$props();

	const sz = $derived(splitSize(value));
	const on = (b: boolean) => (engine === 'postgres' ? (b ? 'on' : 'off') : b ? 'ON' : 'OFF');
</script>

{#if s.type === 'bool'}
	<Toggle checked={truthy(value)} {disabled} label={truthy(value) ? t('On') : t('Off')} onchange={(v) => onchange(on(v))} />
{:else if s.type === 'select'}
	<select class="select" {disabled} {value} onchange={(e) => onchange(e.currentTarget.value)}>
		{#if !(s.options ?? []).some((o) => o.toLowerCase() === value.toLowerCase())}<option {value}>{value || '—'}</option>{/if}
		{#each s.options ?? [] as o (o)}<option value={o}>{o}</option>{/each}
	</select>
{:else if s.type === 'size'}
	<div class="flex gap-1">
		<input class="input mono" type="number" min="0" step="any" {disabled} value={sz.n} oninput={(e) => onchange(joinSize(e.currentTarget.value, sz.u, engine))} />
		<select class="select w-20" {disabled} value={sz.u} onchange={(e) => onchange(joinSize(sz.n, e.currentTarget.value as Unit, engine))}>
			<option value="">B</option><option value="K">K</option><option value="M">M</option><option value="G">G</option>
		</select>
	</div>
{:else if s.type === 'int' || s.type === 'float'}
	<input class="input mono" type="number" step={s.type === 'float' ? 'any' : 1} min={s.min ?? undefined} max={s.max ?? undefined} {disabled} {value} oninput={(e) => onchange(e.currentTarget.value)} />
{:else}
	<input class="input mono" type="text" {disabled} {value} placeholder={s.type === 'duration' ? t('e.g. 2s, 500ms, 1min') : ''} oninput={(e) => onchange(e.currentTarget.value)} />
{/if}
