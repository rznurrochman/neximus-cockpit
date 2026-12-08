<script lang="ts">
	// Extensions of one PHP version: enable/disable (Debian phpenmod/phpdismod; RHEL/Remi and Arch: the module's
	// extension= line) + reload, install missing ones with the system's package manager.
	import DataTable, { type Col, type Filter, type BulkAction } from '../DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, runJob } from '#lib/ui.svelte.ts';
	import type { PhpExtension, PhpFlavor } from '#lib/types.ts';
	import Toggle from '../Toggle.svelte';
	import { PackagePlus, Power, PowerOff, Lock } from '@lucide/svelte';

	let { version, flavor = 'fpm', sharedCli = false }: { version: string; flavor?: PhpFlavor; sharedCli?: boolean } = $props();

	let list = $state<PhpExtension[] | null>(null);
	let cliToo = $state(true);
	let busy = $state<string | null>(null);

	async function load(v: string) {
		list = null;
		try {
			list = await api.php.extensions(v, flavor);
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	$effect(() => {
		load(version);
	});

	function replace(row: PhpExtension) {
		if (list) list = list.map((x) => (x.name === row.name ? row : x));
	}
	async function toggle(x: PhpExtension, enabled: boolean) {
		busy = x.name;
		try {
			replace(await api.php.toggleExt(version, x.name, enabled, flavor === 'lsphp' ? false : cliToo, flavor));
			toasts.ok(t('{name}: {state}', { name: x.name, state: enabled ? t('enabled') : t('disabled') }));
		} catch (e) {
			toasts.error(e);
			load(version);
		} finally {
			busy = null;
		}
	}
	async function install(x: PhpExtension) {
		await runJob(() => api.php.installExt(version, x.name, flavor), t('PHP {v}: install {name}', { v: version, name: x.name }));
		load(version);
	}

	const canToggle = (x: PhpExtension) => x.installed && !x.bundled;
	const columns: Col<PhpExtension>[] = [
		{ key: 'name', label: t('Extension'), sort: (x) => x.name },
		{ key: 'status', label: t('Status'), sort: (x) => (x.installed ? (x.enabled_fpm ? 0 : 1) : 2) },
		{ key: 'fpm', label: t('Web (FPM)'), sort: (x) => x.enabled_fpm },
		{ key: 'cli', label: t('CLI'), sort: (x) => x.enabled_cli },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<PhpExtension>[] = [
		{
			key: 'state',
			label: t('Status'),
			options: [
				{ value: 'installed', label: t('Installed'), test: (x) => x.installed },
				{ value: 'enabled', label: t('Enabled'), test: (x) => x.installed && x.enabled_fpm },
				{ value: 'disabled', label: t('Disabled'), test: (x) => x.installed && !x.enabled_fpm && !x.bundled },
				{ value: 'available', label: t('Available to install'), test: (x) => !x.installed && !!x.package }
			]
		}
	];
	const bulk: BulkAction<PhpExtension>[] = [
		{
			label: t('Enable'),
			icon: Power,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Enable'), name: (x) => x.name, skip: (x) => (!canToggle(x) ? t('not toggleable') : x.enabled_fpm ? t('already enabled') : ''), run: (x) => api.php.toggleExt(version, x.name, true, flavor === 'lsphp' ? false : cliToo, flavor) });
				load(version);
			}
		},
		{
			label: t('Disable'),
			icon: PowerOff,
			danger: true,
			mutating: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Disable'), name: (x) => x.name, confirm: true, skip: (x) => (!canToggle(x) ? t('not toggleable') : !x.enabled_fpm ? t('already disabled') : ''), run: (x) => api.php.toggleExt(version, x.name, false, flavor === 'lsphp' ? false : cliToo, flavor) });
				load(version);
			}
		},
		{
			label: t('Install'),
			icon: PackagePlus,
			mutating: true,
			show: (rows) => rows.some((x) => !x.installed && !!x.package),
			run: async (rows) => {
				await runBulk(rows, {
					label: t('Install'),
					name: (x) => x.name,
					skip: (x) => (x.installed ? t('installed') : !x.package ? t('no package') : ''),
					run: (x) => runJob(() => api.php.installExt(version, x.name, flavor), t('PHP {v}: install {name}', { v: version, name: x.name }))
				});
				load(version);
			}
		}
	];
</script>

<div class="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
	<p class="text-xs muted">{flavor === 'lsphp' ? t('Enabling or disabling restarts OpenLiteSpeed gracefully (LSPHP {v}).', { v: version }) : t('Enabling or disabling reloads PHP-FPM {v}.', { v: version })}</p>
	{#if flavor !== 'lsphp' && !sharedCli}<Toggle bind:checked={cliToo} disabled={session.readOnly} label={t('Apply also to PHP CLI')} />{/if}
</div>
<DataTable
	key="php-extensions"
	rows={list}
	rowId={(x) => x.name}
	{columns}
	{filters}
	{bulk}
	search={(x) => [x.name, x.description, x.package]}
	placeholder={t('Search extension')}
	defaultSort={{ key: 'name', dir: 'asc' }}
>
	{#snippet row(x)}
		<td data-label={t('Extension')}>
			<div class="mono text-[13px] font-medium">{x.name}</div>
			{#if x.description}<div class="text-xs muted">{x.description}</div>{/if}
		</td>
		<td data-label={t('Status')}>
			{#if x.bundled}<span class="pill pill-zinc"><Lock size={10} /> {t('built-in')}</span>
			{:else if !x.installed}<span class="pill pill-zinc">{t('Not installed')}</span>
			{:else if x.enabled_fpm}<span class="pill pill-green">{t('enabled')}</span>
			{:else}<span class="pill pill-amber">{t('disabled')}</span>{/if}
		</td>
		<td data-label={t('Web (FPM)')}>
			{#if canToggle(x)}
				<Toggle checked={x.enabled_fpm} disabled={session.readOnly || busy === x.name} onchange={(v) => toggle(x, v)} />
			{:else}<span class="muted">{x.bundled || (x.installed && x.enabled_fpm) ? '✓' : '—'}</span>{/if}
		</td>
		<td data-label={t('CLI')}><span class={x.enabled_cli ? 'text-emerald-600 dark:text-emerald-400' : 'muted'}>{x.enabled_cli ? '✓' : '—'}</span></td>
		<td class="cell-actions text-right whitespace-nowrap">
			{#if !x.installed && x.package}
				<button class="btn btn-sm" disabled={session.readOnly} onclick={() => install(x)}><PackagePlus size={13} /> {t('Install')}</button>
			{/if}
		</td>
	{/snippet}
</DataTable>
