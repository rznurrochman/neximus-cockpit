<script lang="ts">
	// "Install software": what is installed (version, upgrade available, held by apt-mark / dnf versionlock), with Install / Upgrade /
	// Uninstall. Uninstall must be confirmed by typing the label and is disabled while the software is in use.
	import DataTable, { type Col, type Filter, type BulkAction } from './DataTable.svelte';
	import { runBulk } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api, platformInfo } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { PackageRow } from '#lib/types.ts';
	import { PackagePlus, CircleArrowUp, PackageMinus, RefreshCw, TriangleAlert, Lock } from '@lucide/svelte';

	let { onchange }: { onchange?: () => void } = $props();

	let list = $state<PackageRow[] | null>(null);
	// the package manager of this server (apt until known: the texts of release 0.2)
	let pkg = $state<'apt' | 'dnf' | 'pacman'>('apt');
	const removeText = (label: string) =>
		({
			apt: t('apt remove keeps data and configuration. Type "{label}" to confirm.', { label }),
			dnf: t('dnf remove keeps data, configuration and dependencies. Type "{label}" to confirm.', { label }),
			pacman: t('pacman -R keeps data and dependencies (configuration files are saved as .pacsave). Type "{label}" to confirm.', { label })
		})[pkg];
	const heldText = $derived({ apt: t('apt-mark hold: not upgraded with the system'), dnf: t('dnf versionlock: not upgraded with the system'), pacman: t('held: not upgraded with the system') }[pkg]);

	async function load() {
		try {
			list = await api.system.packages();
		} catch (e) {
			toasts.error(e);
			list = [];
		}
	}
	onMount(() => {
		load();
		platformInfo().then((p) => (pkg = p.pkg)).catch(() => {});
	});

	// groups keep PHP-FPM and LSPHP versions together and the web servers side by side
	const GROUPS: [string, string, number][] = [
		['web', t('Web servers'), 0],
		['php', t('PHP-FPM'), 1],
		['lsphp', t('LSPHP (OpenLiteSpeed)'), 2],
		['db', t('Databases'), 3],
		['other', t('Other'), 4]
	];
	function groupOf(p: PackageRow): string {
		const n = p.component.name;
		if (n === 'nginx' || n === 'apache' || n === 'openlitespeed' || n === 'modsecurity') return 'web';
		if (n === 'php') return 'php';
		if (n === 'lsphp') return 'lsphp';
		if (n === 'mariadb' || n === 'postgresql') return 'db';
		return 'other';
	}
	const groupLabel = (p: PackageRow) => GROUPS.find((g) => g[0] === groupOf(p))?.[1] ?? '';
	const groupRank = (p: PackageRow) => GROUPS.find((g) => g[0] === groupOf(p))?.[2] ?? 9;
	// versions sort numerically inside a group (7.4 < 8.0 < … < 8.5)
	const sortKey = (p: PackageRow) => `${groupRank(p)}|${p.component.name}|${(p.component.version ?? '').padStart(5, '0')}|${p.label}`;
	const keyOf = (p: PackageRow) => `${p.component.name}${p.component.version ? ':' + p.component.version : ''}`;
	const warnings = (p: PackageRow) => p.warnings ?? [];
	const inUse = (p: PackageRow) => p.in_use ?? [];

	async function done() {
		await load();
		onchange?.();
	}

	async function install(p: PackageRow) {
		await runJob(() => api.system.install(p.component), t('Install {name}', { name: p.label }));
		done();
	}
	async function upgrade(p: PackageRow) {
		const w = [...warnings(p)];
		// Arch has no partial upgrades: one component means the whole system
		if (pkg === 'pacman') w.push(t('Arch Linux: this upgrades the whole system (pacman -Syu).'));
		const body = [t('{from} → {to}', { from: p.version ?? '?', to: p.candidate ?? '?' }), ...w].join('\n');
		if (!(await dialogs.confirm({ title: t('Upgrade {name}?', { name: p.label }), body, confirm: t('Upgrade'), danger: w.length > 0 }))) return;
		await runJob(() => api.system.upgrade(p.component), t('Upgrade {name}', { name: p.label }));
		done();
	}
	async function uninstall(p: PackageRow) {
		if (inUse(p).length) return;
		const typed = await dialogs.prompt({
			title: t('Uninstall {name}?', { name: p.label }),
			label: removeText(p.label),
			placeholder: p.label,
			confirm: t('Uninstall')
		});
		if (typed === null) return;
		if (typed.trim() !== p.label) {
			toasts.error(t('The text does not match "{label}".', { label: p.label }));
			return;
		}
		await runJob(() => api.system.remove(p.component, typed.trim()), t('Uninstall {name}', { name: p.label }));
		done();
	}

	const columns: Col<PackageRow>[] = [
		{ key: 'name', label: t('Software'), sort: (p) => sortKey(p) },
		{ key: 'group', label: t('Group'), sort: (p) => sortKey(p) },
		{ key: 'status', label: t('Status'), sort: (p) => (p.installed ? (p.upgradable ? 1 : 0) : 2) },
		{ key: 'version', label: t('Version'), sort: (p) => p.version ?? '' },
		{ key: 'notes', label: t('Notes') },
		{ key: 'actions', label: '' }
	];
	const filters: Filter<PackageRow>[] = [
		{
			key: 'group',
			label: t('Group'),
			options: GROUPS.map(([g, l]) => ({ value: g, label: l, test: (p: PackageRow) => groupOf(p) === g }))
		},
		{
			key: 'state',
			label: t('Status'),
			options: [
				{ value: 'installed', label: t('Installed'), test: (p) => p.installed },
				{ value: 'missing', label: t('Not installed'), test: (p) => !p.installed },
				{ value: 'upgradable', label: t('Upgrade available'), test: (p) => p.installed && p.upgradable }
			]
		}
	];
	const bulk: BulkAction<PackageRow>[] = [
		{
			label: t('Install'),
			icon: PackagePlus,
			mutating: true,
			show: (rows) => rows.some((p) => !p.installed),
			run: async (rows) => {
				const todo = rows.filter((p) => !p.installed);
				await runBulk(todo, { label: t('Install'), name: (p) => p.label, run: (p) => runJob(() => api.system.install(p.component), t('Install {name}', { name: p.label })) });
				done();
			}
		},
		{
			label: t('Upgrade'),
			icon: CircleArrowUp,
			mutating: true,
			show: (rows) => rows.some((p) => p.installed && p.upgradable),
			run: async (rows) => {
				const todo = rows.filter((p) => p.installed && p.upgradable);
				const w = todo.flatMap((p) => warnings(p).map((x) => `${p.label}: ${x}`));
				if (pkg === 'pacman') w.push(t('Arch Linux: this upgrades the whole system (pacman -Syu).'));
				if (w.length && !(await dialogs.confirm({ title: t('Upgrade {n} packages?', { n: todo.length }), body: w.join('\n'), confirm: t('Upgrade'), danger: true }))) return;
				await runBulk(todo, { label: t('Upgrade'), name: (p) => p.label, run: (p) => runJob(() => api.system.upgrade(p.component), t('Upgrade {name}', { name: p.label })) });
				done();
			}
		}
	];
</script>

<div class="card">
	<div class="card-head">
		<span class="card-title">{t('Install software')}</span>
		<button class="btn btn-ghost btn-icon btn-sm" title={t('Refresh')} onclick={load}><RefreshCw size={14} /></button>
	</div>
	<DataTable
		key="packages"
		rows={list}
		rowId={keyOf}
		{columns}
		{filters}
		{bulk}
		search={(p) => [p.label, p.component.name, p.version, groupLabel(p)]}
		placeholder={t('Search software')}
		defaultSort={{ key: 'name', dir: 'asc' }}
		bare
	>
		{#snippet row(p)}
			<td data-label={t('Software')} class="font-medium">{p.label}</td>
			<td data-label={t('Group')} class="text-[12px] muted">{groupLabel(p)}</td>
			<td data-label={t('Status')}>
				<span class="flex flex-wrap items-center gap-1">
					{#if p.installed}
						<span class="pill pill-green">{t('Installed')}</span>
						{#if p.upgradable}<span class="pill pill-amber" title={p.candidate ?? ''}><CircleArrowUp size={10} /> {t('Upgrade available')}</span>{/if}
					{:else}
						<span class="pill pill-zinc">{t('Not installed')}</span>
					{/if}
					{#if p.held}<span class="pill pill-zinc" title={heldText}><Lock size={10} /> {t('held')}</span>{/if}
				</span>
			</td>
			<td data-label={t('Version')} class="mono text-[12px]">
				{p.version ?? '—'}{#if p.upgradable && p.candidate}<span class="muted"> → {p.candidate}</span>{/if}
			</td>
			<td data-label={t('Notes')} class="text-[12px]">
				{#each warnings(p) as w (w)}<div class="flex items-start gap-1 text-amber-600 dark:text-amber-400"><TriangleAlert size={12} class="mt-0.5 shrink-0" />{w}</div>{/each}
				{#if p.installed && inUse(p).length}<div class="muted">{t('In use:')} {inUse(p).join('; ')}</div>{/if}
			</td>
			<td class="cell-actions text-right whitespace-nowrap">
				{#if !p.installed}
					<button class="btn btn-sm" disabled={session.readOnly} onclick={() => install(p)}><PackagePlus size={13} /> {t('Install')}</button>
				{:else}
					{#if p.upgradable}
						<button class="btn btn-sm btn-primary" disabled={session.readOnly} onclick={() => upgrade(p)}><CircleArrowUp size={13} /> {t('Upgrade')}</button>
					{/if}
					<button
						class="btn btn-sm btn-ghost text-red-600 dark:text-red-400"
						disabled={session.readOnly || inUse(p).length > 0}
						title={inUse(p).length ? t('In use:') + ' ' + inUse(p).join('; ') : t('Uninstall')}
						onclick={() => uninstall(p)}><PackageMinus size={13} /> {t('Uninstall')}</button
					>
				{/if}
			</td>
		{/snippet}
	</DataTable>
</div>
