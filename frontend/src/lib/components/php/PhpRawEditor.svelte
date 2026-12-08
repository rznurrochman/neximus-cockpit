<script lang="ts">
	// The whole php.ini (FPM or CLI; one shared file on RHEL/Remi and Arch) as text. The backend tests it (php-fpm -t / php) and restores the previous
	// file when PHP refuses it; its error text is shown here.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts, dialogs, errorText } from '#lib/ui.svelte.ts';
	import CodeEditor from '../CodeEditor.svelte';
	import Loading from '../Loading.svelte';
	import { Save, RefreshCw } from '@lucide/svelte';
	import type { PhpFlavor } from '#lib/types.ts';

	let { version, flavor = 'fpm', sharedCli = false }: { version: string; flavor?: PhpFlavor; sharedCli?: boolean } = $props();

	let sapi = $state<'fpm' | 'cli'>('fpm');
	let path = $state('');
	let content = $state<string | null>(null);
	let original = $state('');
	let busy = $state(false);
	let error = $state('');

	async function load(v: string, s: 'fpm' | 'cli') {
		content = null;
		error = '';
		try {
			const r = await api.php.raw(v, s, flavor);
			path = r.path;
			content = r.content ?? '';
			original = content;
		} catch (e) {
			toasts.error(e);
			content = '';
		}
	}
	$effect(() => {
		load(version, sapi);
	});

	async function save() {
		if (content === null) return;
		const body =
			flavor === 'lsphp'
				? t('LSPHP {v} is tested and OpenLiteSpeed restarted gracefully; on error the previous file is restored.', { v: version })
				: sharedCli
					? t('PHP {v} (FPM and CLI) is tested and reloaded; on error the previous file is restored.', { v: version })
					: t('PHP {v} ({sapi}) is tested and reloaded; on error the previous file is restored.', { v: version, sapi: sapi.toUpperCase() });
		if (!(await dialogs.confirm({ title: t('Save {path}?', { path }), body, confirm: t('Save') }))) return;
		busy = true;
		error = '';
		try {
			await api.php.saveRaw(version, sapi, content, flavor);
			original = content;
			toasts.ok(t('{path} saved', { path }));
		} catch (e) {
			error = errorText(e);
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-3 p-4">
	<div class="flex flex-wrap items-center justify-between gap-2">
		{#if flavor === 'lsphp'}
			<span class="pill pill-violet w-fit">LSPHP · litespeed/php.ini</span>
		{:else if sharedCli}
			<span class="pill pill-zinc w-fit">{t('FPM + CLI')}</span>
		{:else}
			<div class="mtabs w-fit">
				<button class="mtab {sapi === 'fpm' ? 'mtab-active' : ''}" onclick={() => (sapi = 'fpm')}>FPM</button>
				<button class="mtab {sapi === 'cli' ? 'mtab-active' : ''}" onclick={() => (sapi = 'cli')}>CLI</button>
			</div>
		{/if}
		<span class="mono truncate text-xs muted">{path}</span>
	</div>
	{#if content === null}
		<Loading />
	{:else}
		<CodeEditor bind:value={content} height="520px" readonly={session.readOnly} />
		{#if error}<pre class="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs whitespace-pre-wrap text-red-600 dark:text-red-400">{error}</pre>{/if}
		<div class="flex justify-end gap-2">
			<button class="btn" disabled={busy} onclick={() => load(version, sapi)}><RefreshCw size={14} /> {t('Reload')}</button>
			<button class="btn btn-primary" disabled={busy || session.readOnly || content === original} onclick={save}><Save size={14} /> {t('Save')}</button>
		</div>
	{/if}
</div>
