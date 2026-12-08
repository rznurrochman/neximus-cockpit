<script lang="ts">
	// php.ini settings of one PHP version as a form, grouped like the API's `group`. Values Cockpit sets live in a
	// drop-in (99-cockpit.ini); "reset" removes the override so php.ini's own value applies again.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, errorText } from '#lib/ui.svelte.ts';
	import type { PhpIni, PhpIniSetting, PhpIniGroup, PhpFlavor } from '#lib/types.ts';
	import Loading from '../Loading.svelte';
	import Toggle from '../Toggle.svelte';
	import { Save, Undo2, RotateCcw } from '@lucide/svelte';

	// sharedCli: FPM and CLI read one php.ini and scan dir (Remi on RHEL, Arch): the CLI always follows
	let { version, flavor = 'fpm', sharedCli = false }: { version: string; flavor?: PhpFlavor; sharedCli?: boolean } = $props();

	let ini = $state<(PhpIni & { shared_cli?: boolean }) | null>(null);
	const shared = $derived(sharedCli || !!ini?.shared_cli);
	/** key → new value (string) or null (remove the override); absent = unchanged */
	let edits = $state<Record<string, string | null>>({});
	let cliToo = $state(true);
	let busy = $state(false);
	let error = $state('');

	async function load(v: string) {
		ini = null;
		edits = {};
		error = '';
		try {
			ini = await api.php.ini(v, flavor);
			cliToo = ini.cli_follows ?? true;
		} catch (e) {
			toasts.error(e);
		}
	}
	$effect(() => {
		load(version);
	});

	const GROUPS: { id: PhpIniGroup; label: string }[] = [
		{ id: 'resources', label: t('Resources') },
		{ id: 'uploads', label: t('Uploads') },
		{ id: 'errors', label: t('Errors') },
		{ id: 'session', label: t('Session') },
		{ id: 'opcache', label: t('OPcache') },
		{ id: 'security', label: t('Security') },
		{ id: 'misc', label: t('Misc') }
	];
	const byGroup = $derived.by(() => {
		const m = new Map<string, PhpIniSetting[]>();
		for (const s of ini?.settings ?? []) {
			const g = GROUPS.some((x) => x.id === s.group) ? s.group : 'misc';
			m.set(g, [...(m.get(g) ?? []), s]);
		}
		return m;
	});

	/** current value shown in the input: the edit, else the Cockpit override, else the effective value */
	function shown(s: PhpIniSetting): string {
		if (s.key in edits) return edits[s.key] ?? s.value ?? '';
		return s.cockpit ?? s.value ?? '';
	}
	const isOverride = (s: PhpIniSetting) => (s.key in edits ? edits[s.key] !== null : s.cockpit !== null);
	const dirty = $derived(Object.keys(edits).length > 0);
	function set(s: PhpIniSetting, v: string) {
		const base = s.cockpit ?? s.value ?? '';
		if (v === base && s.cockpit !== null) {
			const { [s.key]: _, ...rest } = edits;
			edits = rest;
		} else edits = { ...edits, [s.key]: v };
	}
	function reset(s: PhpIniSetting) {
		if (s.cockpit === null) {
			const { [s.key]: _, ...rest } = edits;
			edits = rest;
		} else edits = { ...edits, [s.key]: null };
	}

	const truthy = (v: string | null | undefined) => /^(on|1|true|yes)$/i.test((v ?? '').trim());

	// size values: number + unit (K/M/G), "-1" means unlimited
	function splitSize(v: string): { n: string; u: string } {
		const m = /^\s*(-?\d+)\s*([kmg]?)\s*$/i.exec(v ?? '');
		return m ? { n: m[1], u: m[2].toUpperCase() } : { n: v ?? '', u: '' };
	}

	async function save() {
		busy = true;
		error = '';
		try {
			ini = await api.php.saveIni(version, $state.snapshot(edits), flavor === 'lsphp' ? false : cliToo, flavor);
			edits = {};
			toasts.ok(flavor === 'lsphp' ? t('LSPHP {v}: settings saved, OpenLiteSpeed restarted', { v: version }) : t('PHP {v}: settings saved, PHP-FPM reloaded', { v: version }));
		} catch (e) {
			error = errorText(e);
		} finally {
			busy = false;
		}
	}
	const keyInError = (k: string) => !!error && error.includes(k);
</script>

{#if !ini}
	<Loading />
{:else}
	<div class="space-y-5 p-4">
		<p class="text-xs muted">
			{t('Changes go to a Cockpit drop-in (99-cockpit.ini, kept across package upgrades); php.ini:')}
			<span class="mono">{ini.php_ini_path}</span>
		</p>
		{#each GROUPS as g (g.id)}
			{#if byGroup.get(g.id)?.length}
				<section>
					<h3 class="mb-2 text-[11px] font-semibold tracking-wider text-zinc-500 uppercase">{g.label}</h3>
					<div class="divide-y divide-zinc-200 rounded-lg border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
						{#each byGroup.get(g.id) ?? [] as s (s.key)}
							<div class="grid gap-2 px-3 py-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,18rem)] sm:items-center {keyInError(s.key) ? 'bg-red-500/5' : ''}">
								<div class="min-w-0">
									<div class="flex flex-wrap items-center gap-1.5">
										<span class="mono text-[13px] font-medium">{s.key}</span>
										{#if isOverride(s)}<span class="pill pill-amber" title={t('Set by Cockpit')}>{t('Cockpit override')}</span>{/if}
										{#if s.key in edits}<span class="pill pill-blue">{t('changed')}</span>{/if}
									</div>
									<p class="text-xs muted">{s.description}</p>
									<p class="text-[11px] muted">{t('Effective:')} <span class="mono">{s.value ?? '—'}</span></p>
								</div>
								<div class="flex items-center gap-2">
									<div class="min-w-0 flex-1">
										{#if s.type === 'bool'}
											<Toggle checked={truthy(shown(s))} disabled={session.readOnly} label={truthy(shown(s)) ? 'On' : 'Off'} onchange={(v) => set(s, v ? 'On' : 'Off')} />
										{:else if s.type === 'select'}
											<select class="select" disabled={session.readOnly} value={shown(s)} onchange={(e) => set(s, e.currentTarget.value)}>
												{#if !(s.options ?? []).includes(shown(s))}<option value={shown(s)}>{shown(s) || '—'}</option>{/if}
												{#each s.options ?? [] as o (o)}<option value={o}>{o}</option>{/each}
											</select>
										{:else if s.type === 'size'}
											{@const sz = splitSize(shown(s))}
											<div class="flex gap-1">
												<input class="input mono" type="number" disabled={session.readOnly} value={sz.n} oninput={(e) => set(s, `${e.currentTarget.value}${sz.u}`)} />
												<select class="select w-20" disabled={session.readOnly} value={sz.u} onchange={(e) => set(s, `${sz.n}${e.currentTarget.value}`)}>
													<option value="">B</option><option value="K">K</option><option value="M">M</option><option value="G">G</option>
												</select>
											</div>
										{:else if s.type === 'int'}
											<input class="input mono" type="number" disabled={session.readOnly} value={shown(s)} oninput={(e) => set(s, e.currentTarget.value)} />
										{:else}
											<input class="input mono" type="text" disabled={session.readOnly} value={shown(s)} oninput={(e) => set(s, e.currentTarget.value)} />
										{/if}
									</div>
									<button class="btn btn-ghost btn-icon btn-sm" title={t('Reset to php.ini')} disabled={session.readOnly || !isOverride(s)} onclick={() => reset(s)}><RotateCcw size={13} /></button>
								</div>
							</div>
						{/each}
					</div>
				</section>
			{/if}
		{/each}

		{#if error}<pre class="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs whitespace-pre-wrap text-red-600 dark:text-red-400">{error}</pre>{/if}

		<div class="flex flex-wrap items-center justify-between gap-3">
			{#if flavor !== 'lsphp' && shared}<span class="text-xs muted">{t('PHP CLI uses the same settings (one php.ini for FPM and CLI on this system).')}</span>
			{:else if flavor !== 'lsphp'}<Toggle bind:checked={cliToo} disabled={session.readOnly} label={t('Apply also to PHP CLI')} hint={t('terminal, cron and composer use the same values')} />{:else}<span></span>{/if}
			<div class="flex gap-2">
				<button class="btn" disabled={!dirty || busy} onclick={() => (edits = {})}><Undo2 size={14} /> {t('Discard')}</button>
				<button class="btn btn-primary" disabled={!dirty || busy || session.readOnly} onclick={save}><Save size={14} /> {t('Save')}</button>
			</div>
		</div>
	</div>
{/if}
