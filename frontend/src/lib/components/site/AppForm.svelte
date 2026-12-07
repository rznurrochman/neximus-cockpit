<script lang="ts">
	// App settings (runtime, start/build commands, env, limits) for "New website" and the App tab.
	import { t } from '#lib/i18n.svelte.ts';
	import type { AppRuntimes } from '#lib/types.ts';
	import { RUNTIMES, runtimeLabel, startPlaceholder, buildPlaceholder, appErrors, socketExample, type AppForm } from '#lib/apps.ts';
	import Toggle from '#lib/components/Toggle.svelte';
	import { Plus, Trash2, KeyRound, ChevronDown } from '@lucide/svelte';

	let {
		value = $bindable(),
		runtimes = null,
		disabled = false,
		idp = 'app'
	}: { value: AppForm; runtimes?: AppRuntimes | null; disabled?: boolean; idp?: string } = $props();

	let advanced = $state(false);
	const nodeInstalled = $derived(runtimes?.node ?? []);
	const nodeChoices = $derived(runtimes?.node_available?.length ? runtimes.node_available : ['18', '20', '22', '24']);
	const pyChoices = $derived(runtimes?.python ?? []);
	const versioned = $derived(value.runtime === 'node' || value.runtime === 'python');
	const missing = $derived.by(() => {
		if (!runtimes) return false;
		if (value.runtime === 'node') return !!value.version && !nodeInstalled.includes(value.version);
		if (value.runtime === 'python') return !!value.version && pyChoices.some((p) => p.version === value.version && !p.venv);
		return false;
	});
	const errors = $derived(appErrors(value));

	function pickRuntime(r: typeof value.runtime) {
		value.runtime = r;
		if (r === 'node') value.version = nodeInstalled[nodeInstalled.length - 1] ?? '22';
		else if (r === 'python') value.version = pyChoices[pyChoices.length - 1]?.version ?? '';
		else value.version = '';
	}
	function addEnv() {
		value.env = [...value.env, { key: '', value: '', secret: false, stored: false }];
	}
	function removeEnv(i: number) {
		value.env = value.env.filter((_, j) => j !== i);
	}
</script>

<div class="space-y-4">
	<div>
		<span class="label">{t('Runtime')}</span>
		<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
			{#each RUNTIMES as r (r)}
				<button type="button" {disabled} class="rounded-md border p-2 text-left transition-colors disabled:opacity-60 {value.runtime === r ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 hover:border-zinc-400 dark:border-zinc-700'}" onclick={() => pickRuntime(r)}>
					<div class="text-[13px] font-medium">{runtimeLabel(r)}</div>
					<div class="text-[11px] muted">
						{#if r === 'node'}{t('npm, Next.js, Express…')}{:else if r === 'python'}{t('venv, uvicorn, gunicorn…')}{:else if r === 'go'}{t('built binary')}{:else}{t('any executable')}{/if}
					</div>
				</button>
			{/each}
		</div>
	</div>
	<div class="grid gap-3 sm:grid-cols-2">
		{#if versioned}
			<div>
				<label class="label" for="{idp}-ver">{t('Version')}</label>
				<select id="{idp}-ver" class="select" bind:value={value.version} {disabled}>
					{#if value.runtime === 'node'}
						{#each nodeChoices as v (v)}<option value={v}>Node.js {v}{nodeInstalled.includes(v) ? '' : ` — ${t('installed on first use')}`}</option>{/each}
					{:else}
						{#each pyChoices as p (p.version)}<option value={p.version}>Python {p.version}{p.venv ? '' : ` — ${t('venv installed on first use')}`}</option>{/each}
						{#if !pyChoices.length}<option value="">{t('No Python found on the server')}</option>{/if}
					{/if}
				</select>
				{#if missing}<p class="hint text-amber-600 dark:text-amber-400">{t('Not installed yet: a job installs it before the app starts.')}</p>{/if}
			</div>
		{/if}
		<div>
			<label class="label" for="{idp}-wd">{t('Working folder')}</label>
			<input id="{idp}-wd" class="input mono" bind:value={value.workdir} placeholder={t('(site folder)')} {disabled} />
			<p class="hint">{t('Relative to the site folder.')}</p>
		</div>
		<div class="sm:col-span-2">
			<span class="label">{t('Listen on')}</span>
			<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
				{#each [['port', t('Port (default)'), t('127.0.0.1:$PORT given by the panel.')], ['socket', t('Unix socket (recommended)'), t('$SOCKET; no other process can stand in for the app. Needs a framework that can listen on a socket.')]] as [k, l, d] (k)}
					<button type="button" {disabled} class="rounded-md border p-2 text-left transition-colors disabled:opacity-60 {value.listen === k ? 'border-accent-500 bg-accent-500/5' : 'border-zinc-200 hover:border-zinc-400 dark:border-zinc-700'}" onclick={() => (value.listen = k as 'port' | 'socket')}>
						<div class="text-[13px] font-medium">{l}</div>
						<div class="text-[11px] muted">{d}</div>
					</button>
				{/each}
			</div>
			{#if value.listen === 'socket'}
				<p class="hint">{t('Example:')} <code class="mono [overflow-wrap:anywhere]">{socketExample(value.runtime)}</code></p>
			{/if}
		</div>
		<div class="sm:col-span-2">
			<label class="label" for="{idp}-st">{t('Start command')}</label>
			<input id="{idp}-st" class="input mono" bind:value={value.start} placeholder={startPlaceholder(value.runtime)} required {disabled} />
			<div class="mt-2">
				<Toggle bind:checked={value.shell} {disabled} label={t('Run through a shell')} hint={value.shell ? t('/bin/sh -c as the site owner (sandboxed): pipes, &&, variables work.') : value.listen === 'socket' ? t('Split into arguments without a shell (safer). ${SOCKET} is replaced by the panel; the app must listen on that Unix socket.') : t('Split into arguments without a shell (safer). ${PORT} is replaced by the panel; the app must listen on 127.0.0.1:$PORT.')} />
			</div>
		</div>
		<div class="sm:col-span-2">
			<label class="label" for="{idp}-bd">{t('Build command (optional)')}</label>
			<input id="{idp}-bd" class="input mono" bind:value={value.build} placeholder={buildPlaceholder(value.runtime) || t('none')} {disabled} />
			<p class="hint">{t('Runs with /bin/sh -c as the site owner in a sandbox with its own limits (below); Python apps get .venv created first.')}</p>
		</div>
		<div>
			<label class="label" for="{idp}-hp">{t('Health path (optional)')}</label>
			<input id="{idp}-hp" class="input mono" bind:value={value.health_path} placeholder="/health" {disabled} />
		</div>
		<div>
			<label class="label" for="{idp}-rs">{t('Restart')}</label>
			<select id="{idp}-rs" class="select" bind:value={value.restart} {disabled}>
				<option value="always">{t('always')}</option>
				<option value="on-failure">{t('only on failure')}</option>
			</select>
		</div>
	</div>

	<div>
		<div class="mb-1.5 flex items-center gap-2">
			<span class="label mb-0">{t('Environment variables')}</span>
			<span class="text-xs muted">{value.listen === 'socket' ? t('SOCKET, HOME and PATH are set by the panel.') : t('PORT, HOST, HOME and PATH are set by the panel.')}</span>
		</div>
		{#if value.env.length}
			<div class="space-y-1.5">
				{#each value.env as e, i (i)}
					<div class="flex flex-wrap items-center gap-1.5 sm:flex-nowrap">
						<input class="input mono h-8 w-full sm:w-48" bind:value={e.key} placeholder="NAME" aria-label={t('Name')} {disabled} />
						<input
							class="input mono h-8 min-w-0 flex-1"
							type={e.secret ? 'password' : 'text'}
							bind:value={e.value}
							placeholder={e.stored ? t('(unchanged)') : t('value')}
							aria-label={t('Value')}
							autocomplete="off"
							{disabled}
						/>
						<button type="button" class="btn btn-sm {e.secret ? 'btn-primary' : ''}" title={t('Secret: never shown again after saving')} aria-pressed={e.secret} onclick={() => (e.secret = !e.secret)} {disabled}><KeyRound size={13} /></button>
						<button type="button" class="btn btn-ghost btn-icon btn-sm" title={t('Remove')} onclick={() => removeEnv(i)} {disabled}><Trash2 size={13} /></button>
					</div>
				{/each}
			</div>
		{/if}
		<button type="button" class="btn btn-sm mt-1.5" onclick={addEnv} {disabled}><Plus size={13} /> {t('Add variable')}</button>
		<p class="hint">{t('Secret values are write-only: they are stored encrypted and shown as (unchanged); leave empty to keep them.')}</p>
	</div>

	<button type="button" class="flex items-center gap-1 text-[13px] link" onclick={() => (advanced = !advanced)}><ChevronDown size={14} class={advanced ? 'rotate-180' : ''} /> {t('Limits')}</button>
	{#if advanced}
		<div class="grid gap-3 sm:grid-cols-3">
			<div><label class="label" for="{idp}-mm">{t('RAM (MB)')}</label><input id="{idp}-mm" class="input" type="number" min="32" bind:value={value.memory_max_mb} {disabled} /></div>
			<div><label class="label" for="{idp}-cq">{t('CPU (% of one core)')}</label><input id="{idp}-cq" class="input" type="number" min="10" step="10" bind:value={value.cpu_quota} {disabled} /></div>
			<div><label class="label" for="{idp}-tm">{t('Processes/threads')}</label><input id="{idp}-tm" class="input" type="number" min="16" bind:value={value.tasks_max} {disabled} /></div>
			<div><label class="label" for="{idp}-bm">{t('Build RAM (MB)')}</label><input id="{idp}-bm" class="input" type="number" min="64" bind:value={value.build_memory_mb} {disabled} /></div>
			<div><label class="label" for="{idp}-bc">{t('Build CPU (%)')}</label><input id="{idp}-bc" class="input" type="number" min="10" step="10" bind:value={value.build_cpu_quota} {disabled} /></div>
			<div><label class="label" for="{idp}-bt">{t('Build timeout (s)')}</label><input id="{idp}-bt" class="input" type="number" min="30" bind:value={value.build_timeout_s} {disabled} /></div>
		</div>
	{/if}

	{#if errors.length}
		<ul class="list-disc space-y-0.5 pl-5 text-[13px] text-red-600 dark:text-red-400">
			{#each errors as e (e)}<li>{e}</li>{/each}
		</ul>
	{/if}
</div>
