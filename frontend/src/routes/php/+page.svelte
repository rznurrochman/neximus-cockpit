<script lang="ts">
	// PHP per version (admin): installed versions (FPM state, sites, CLI default), install/remove a version, then
	// php.ini as a form, the raw php.ini editor and the extensions of the selected version.
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { PhpOverview, PackageRow, PhpFlavor, PhpVersionInfo } from '#lib/types.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Loading from '#lib/components/Loading.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import PhpIniForm from '#lib/components/php/PhpIniForm.svelte';
	import PhpRawEditor from '#lib/components/php/PhpRawEditor.svelte';
	import PhpExtensions from '#lib/components/php/PhpExtensions.svelte';
	import { FileCode, PackagePlus, PackageMinus, RefreshCw, SlidersHorizontal, FileText, Puzzle } from '@lucide/svelte';

	let ov = $state<PhpOverview | null>(null);
	let packages = $state<PackageRow[]>([]);
	let sub = $state<'settings' | 'raw' | 'extensions'>('settings');
	let newVersion = $state('');

	// FPM (nginx/Apache sites) or LSPHP (OpenLiteSpeed sites); older servers only know FPM
	const flavor = $derived<PhpFlavor>(page.url.searchParams.get('flavor') === 'lsphp' ? 'lsphp' : 'fpm');
	const flavorOf = (x: { flavor?: PhpFlavor }) => x.flavor ?? 'fpm';
	const allAvailable = $derived((ov?.available ?? []).map((a) => (typeof a === 'string' ? { version: a, flavor: 'fpm' as PhpFlavor } : a)));
	const hasLsphp = $derived((ov?.versions ?? []).some((x) => flavorOf(x) === 'lsphp') || allAvailable.some((a) => a.flavor === 'lsphp'));
	const versions = $derived<PhpVersionInfo[]>((ov?.versions ?? []).filter((x) => flavorOf(x) === flavor));
	const selected = $derived.by(() => {
		const vs = versions;
		const want = page.url.searchParams.get('v');
		return vs.find((x) => x.version === want)?.version ?? vs.find((x) => x.cli_default)?.version ?? vs[0]?.version ?? null;
	});
	const notInstalled = $derived(
		allAvailable.filter((a) => a.flavor === flavor && !versions.some((x) => x.version === a.version)).map((a) => a.version)
	);
	const pkgName = $derived(flavor === 'lsphp' ? 'lsphp' : 'php');
	// the host's PHP layout (agent): 'sury' (Debian/Ubuntu), 'remi_scl' (RHEL family), 'arch' (php + php-legacy)
	type Layout = { layout?: 'sury' | 'remi_scl' | 'arch' | null; slots?: { id: string; version: string; installed: boolean }[] | null };
	const layout = $derived((ov as (PhpOverview & Layout) | null)?.layout ?? 'sury');
	const sharedCli = $derived(layout === 'remi_scl' || layout === 'arch');
	/** Arch: the package that carries a version (php / php-legacy) */
	const archPackage = (v: string) => {
		const s = ((ov as (PhpOverview & Layout) | null)?.slots ?? []).find((x) => x.version === v);
		return layout === 'arch' && s ? (s.id === 'legacy' ? 'php-legacy' : 'php') : null;
	};
	const pkgOf = (v: string) => packages.find((p) => p.component.name === pkgName && p.component.version === v);
	const label = (v: string) => (flavor === 'lsphp' ? `LSPHP ${v}` : `PHP ${v}`);

	async function load() {
		try {
			ov = await api.php.overview();
		} catch (e) {
			toasts.error(e);
			ov = { versions: [], available: [] };
		}
		api.system.packages().then((p) => (packages = p)).catch(() => {});
	}
	onMount(load);

	function pick(v: string, f: PhpFlavor = flavor) {
		goto(`/php?v=${encodeURIComponent(v)}${f === 'lsphp' ? '&flavor=lsphp' : ''}`, { replaceState: true });
	}
	function setFlavor(f: PhpFlavor) {
		newVersion = '';
		goto(f === 'lsphp' ? '/php?flavor=lsphp' : '/php', { replaceState: true });
	}

	async function installVersion() {
		if (!newVersion) return;
		const v = newVersion;
		const name = pkgName;
		await runJob(() => api.system.install({ name, version: v }), t('Install {name}', { name: label(v) }));
		newVersion = '';
		await load();
		pick(v);
	}
	async function removeVersion(v: string) {
		const p = pkgOf(v);
		const lbl = p?.label ?? label(v);
		const used = p?.in_use ?? [];
		if (used.length) {
			toasts.error(t('PHP {v} is in use: {why}', { v, why: used.join('; ') }));
			return;
		}
		const typed = await dialogs.prompt({
			title: t('Uninstall {name}?', { name: lbl }),
			label:
				layout === 'sury'
					? t('apt remove keeps data and configuration. Type "{label}" to confirm.', { label: lbl })
					: t('The package manager removes the packages and keeps data and configuration. Type "{label}" to confirm.', { label: lbl }),
			placeholder: lbl,
			confirm: t('Uninstall')
		});
		if (typed === null) return;
		if (typed.trim() !== lbl) {
			toasts.error(t('The text does not match "{label}".', { label: lbl }));
			return;
		}
		const name = pkgName;
		await runJob(() => api.system.remove({ name, version: v }, typed.trim()), t('Uninstall {name}', { name: lbl }));
		await load();
	}
</script>

<svelte:head><title>{t('PHP · Cockpit')}</title></svelte:head>

<PageHeader title={t('PHP')} subtitle={t('php.ini, extensions and versions')}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" title={t('Refresh')} onclick={load}><RefreshCw size={15} /></button>
		{#if notInstalled.length}
			<select class="select w-32" bind:value={newVersion} disabled={session.readOnly}>
				<option value="">{t('Version…')}</option>
				{#each notInstalled as v (v)}<option value={v}>{label(v)}{archPackage(v) ? ` (${archPackage(v)})` : ''}</option>{/each}
			</select>
			<button class="btn btn-primary" disabled={!newVersion || session.readOnly} onclick={installVersion}><PackagePlus size={15} /> {t('Install version')}</button>
		{/if}
	{/snippet}
</PageHeader>

{#if ov && layout === 'arch' && flavor === 'fpm'}
	<p class="mb-3 text-xs muted">{t('Arch Linux ships two PHP builds: php (current) and php-legacy. Their versions follow the Arch repositories; a system upgrade can move a site to a newer PHP.')}</p>
{/if}

{#if ov && hasLsphp}
	<div class="mtabs mb-3 w-fit">
		<button class="mtab {flavor === 'fpm' ? 'mtab-active' : ''}" onclick={() => setFlavor('fpm')} title={t('PHP-FPM: nginx and Apache sites')}>PHP-FPM</button>
		<button class="mtab {flavor === 'lsphp' ? 'mtab-active' : ''}" onclick={() => setFlavor('lsphp')} title={t('LSPHP: OpenLiteSpeed sites')}>LSPHP</button>
	</div>
{/if}

{#if !ov}
	<Loading />
{:else if !versions.length}
	<div class="card"><Empty icon={FileCode} title={flavor === 'lsphp' ? t('No LSPHP version installed') : t('No PHP version installed')} text={t('Install one with the button above.')} /></div>
{:else}
	<div class="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
		{#each versions as v (v.version)}
			<div
				class="card cursor-pointer p-3 transition-colors {selected === v.version ? 'border-orange-500/60 ring-1 ring-orange-500/40' : ''}"
				role="button"
				tabindex="0"
				onclick={() => pick(v.version)}
				onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && pick(v.version)}
			>
				<div class="flex items-center justify-between">
					<span class="mono text-lg font-semibold">{label(v.version)}{#if archPackage(v.version)}<span class="ml-1.5 pill pill-zinc align-middle text-[10px] font-normal">{archPackage(v.version)}</span>{/if}</span>
					<span class="flex items-center gap-1.5 text-xs {v.fpm_running ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}">
						<span class="h-1.5 w-1.5 rounded-full {v.fpm_running ? 'bg-emerald-500' : 'bg-red-500'}"></span>{flavor === 'lsphp' ? (v.fpm_running ? t('ready') : t('not ready')) : v.fpm_running ? t('FPM running') : t('FPM stopped')}
					</span>
				</div>
				<div class="mt-1 flex items-center justify-between text-xs muted">
					<span>{t('{n} sites', { n: v.sites ?? 0 })}</span>
					<span class="flex items-center gap-1">
						{#if v.cli_default}<span class="pill pill-blue">{t('CLI default')}</span>{/if}
						<button
							class="btn btn-ghost btn-icon btn-sm text-red-600 dark:text-red-400"
							title={(v.sites ?? 0) > 0 ? t('Used by {n} sites', { n: v.sites }) : t('Uninstall {name}', { name: label(v.version) })}
							disabled={session.readOnly || (v.sites ?? 0) > 0}
							onclick={(e) => {
								e.stopPropagation();
								removeVersion(v.version);
							}}><PackageMinus size={13} /></button
						>
					</span>
				</div>
			</div>
		{/each}
	</div>

	{#if selected}
		<div class="card">
			<div class="tabs px-2">
				<button class="tab {sub === 'settings' ? 'tab-active' : ''}" onclick={() => (sub = 'settings')}><SlidersHorizontal size={13} class="mr-1 inline" />{t('Settings')}</button>
				<button class="tab {sub === 'raw' ? 'tab-active' : ''}" onclick={() => (sub = 'raw')}><FileText size={13} class="mr-1 inline" />{t('php.ini editor')}</button>
				<button class="tab {sub === 'extensions' ? 'tab-active' : ''}" onclick={() => (sub = 'extensions')}><Puzzle size={13} class="mr-1 inline" />{t('Extensions')}</button>
				<span class="ml-auto self-center pr-2 mono text-xs muted">{label(selected)}</span>
			</div>
			{#key `${flavor}:${selected}`}
				{#if sub === 'settings'}
					<PhpIniForm version={selected} {flavor} {sharedCli} />
				{:else if sub === 'raw'}
					<PhpRawEditor version={selected} {flavor} {sharedCli} />
				{:else}
					<PhpExtensions version={selected} {flavor} {sharedCli} />
				{/if}
			{/key}
		</div>
	{/if}
{/if}
