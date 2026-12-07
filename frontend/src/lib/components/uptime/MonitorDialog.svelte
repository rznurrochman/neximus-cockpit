<script lang="ts">
	// Create / edit an uptime monitor. Manual monitors: every field. Auto monitors (one per website/proxy):
	// only enabled, notify, interval and timeout can change.
	import { t } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { toasts, errorText } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import type { UptimeMonitor, MonitorInput, MonitorKind } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import { kindLabel } from '#lib/uptime.ts';

	let {
		open = $bindable(false),
		monitor = null,
		ownCount = 0,
		onsaved
	}: { open?: boolean; monitor?: UptimeMonitor | null; ownCount?: number; onsaved?: (m: UptimeMonitor) => void } = $props();

	const INTERVALS: [number, string][] = [
		[60, t('1 minute')],
		[300, t('5 minutes')],
		[900, t('15 minutes')],
		[3600, t('1 hour')],
		[21600, t('6 hours')],
		[86400, t('1 day')]
	];

	let f = $state<MonitorInput & { enabled: boolean }>(blank());
	let busy = $state(false);
	let error = $state('');

	function blank(): MonitorInput & { enabled: boolean } {
		return { name: '', kind: 'http', target: 'https://', port: null, expect_status: '200-399', keyword: '', interval_s: 60, timeout_s: 10, warn_days: 14, notify: session.isAdmin, enabled: true, owner_id: undefined };
	}
	$effect(() => {
		if (!open) return;
		error = '';
		const m = monitor;
		f = m
			? { name: m.name, kind: m.kind, target: m.target, port: m.port, expect_status: m.expect_status ?? '', keyword: m.keyword ?? '', interval_s: m.interval_s, timeout_s: m.timeout_s, warn_days: m.warn_days ?? 14, notify: m.notify, enabled: m.enabled }
			: blank();
	});

	const auto = $derived(!!monitor?.auto);
	const quota = $derived(session.user?.permissions?.max_monitors ?? 0);
	const overQuota = $derived(!session.isAdmin && !monitor && quota > 0 && ownCount >= quota);

	function setKind(k: MonitorKind) {
		f.kind = k;
		if (k === 'http' && !/^https?:\/\//.test(f.target)) f.target = 'https://' + f.target.replace(/^\w+:\/\//, '');
		if (k !== 'http') f.target = f.target.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
		if (k === 'cert') {
			f.port = f.port || 443;
			if (f.interval_s! < 3600) f.interval_s = 21600;
		}
		if (k === 'tcp' && !f.port) f.port = null;
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			let m: UptimeMonitor;
			if (monitor && auto) {
				m = await api.uptime.update(monitor.id, { enabled: f.enabled, notify: f.notify, interval_s: f.interval_s, timeout_s: f.timeout_s });
			} else {
				const b: MonitorInput = {
					name: f.name.trim(),
					kind: f.kind,
					target: f.target.trim(),
					port: f.kind === 'http' ? null : Number(f.port) || null,
					expect_status: f.kind === 'http' ? f.expect_status?.trim() || null : null,
					keyword: f.kind === 'http' ? f.keyword?.trim() || null : null,
					interval_s: Number(f.interval_s),
					timeout_s: Number(f.timeout_s),
					warn_days: f.kind === 'cert' ? Number(f.warn_days) || 14 : null,
					notify: f.notify
				};
				if (monitor) m = await api.uptime.update(monitor.id, { ...b, enabled: f.enabled });
				else m = await api.uptime.create({ ...b, owner_id: session.isAdmin ? f.owner_id : undefined });
			}
			toasts.ok(t('Monitor saved'));
			open = false;
			onsaved?.(m);
		} catch (err) {
			error = errorText(err);
		} finally {
			busy = false;
		}
	}
</script>

<Modal bind:open title={monitor ? (auto ? t('Automatic monitor: {name}', { name: monitor.name }) : t('Edit monitor')) : t('New monitor')}>
	<form id="monitor-form" class="space-y-3" onsubmit={save}>
		{#if auto}
			<p class="text-[13px] muted">{t('Created automatically for {name}; the address follows its first domain. You can switch it off (it will not come back) or change how often it is checked.', { name: monitor?.resource_name ?? monitor?.name ?? '' })}</p>
			<div class="rounded-md border px-3 py-2 font-mono text-[12px]" style="border-color: var(--border)">{monitor?.target}</div>
		{:else}
			{#if overQuota}
				<div class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[13px]">{t('You have reached your quota of {n} monitors.', { n: quota })}</div>
			{/if}
			<div>
				<label class="label" for="mn">{t('Name')}</label>
				<input id="mn" class="input" bind:value={f.name} maxlength="100" required placeholder={t('e.g. Shop checkout')} />
			</div>
			<div>
				<span class="label">{t('Type')}</span>
				<div class="flex flex-wrap gap-1.5">
					{#each ['http', 'tcp', 'cert'] as k (k)}
						<button type="button" class="chip {f.kind === k ? 'chip-on' : ''}" onclick={() => setKind(k as MonitorKind)}>{kindLabel(k)}</button>
					{/each}
				</div>
			</div>
			<div class="grid gap-3 sm:grid-cols-[1fr_7rem]">
				<div class={f.kind === 'http' ? 'sm:col-span-2' : ''}>
					<label class="label" for="mt">{f.kind === 'http' ? t('URL') : t('Host name or IP')}</label>
					<input id="mt" class="input font-mono" bind:value={f.target} required placeholder={f.kind === 'http' ? 'https://example.com/health' : 'example.com'} autocapitalize="off" spellcheck="false" />
				</div>
				{#if f.kind !== 'http'}
					<div>
						<label class="label" for="mp">{t('Port')}</label>
						<input id="mp" class="input font-mono" type="number" min="1" max="65535" bind:value={f.port} required={f.kind === 'tcp'} placeholder={f.kind === 'cert' ? '443' : ''} />
					</div>
				{/if}
			</div>
			{#if f.kind === 'http'}
				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="ms">{t('Expected status')}</label>
						<input id="ms" class="input font-mono" bind:value={f.expect_status} placeholder="200-399" />
						<p class="hint">{t('Codes or ranges, e.g. 200,301 or 200-399')}</p>
					</div>
					<div>
						<label class="label" for="mk">{t('Keyword (optional)')}</label>
						<input id="mk" class="input" bind:value={f.keyword} maxlength="200" placeholder={t('Text that must appear in the page')} />
					</div>
				</div>
			{/if}
			{#if f.kind === 'cert'}
				<div>
					<label class="label" for="mw">{t('Warn when it expires within (days)')}</label>
					<input id="mw" class="input w-28" type="number" min="1" max="90" bind:value={f.warn_days} />
				</div>
			{/if}
		{/if}
		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="mi">{t('Check every')}</label>
				<select id="mi" class="select" bind:value={f.interval_s}>
					{#each INTERVALS as [v, l] (v)}<option value={v}>{l}</option>{/each}
				</select>
			</div>
			<div>
				<label class="label" for="mto">{t('Timeout (seconds)')}</label>
				<input id="mto" class="input w-28" type="number" min="2" max="30" bind:value={f.timeout_s} />
			</div>
		</div>
		{#if session.isAdmin && !monitor}<OwnerSelect bind:value={f.owner_id} />{/if}
		{#if monitor}<Toggle bind:checked={f.enabled} label={t('Enabled')} hint={auto ? t('Off = this site is not monitored (it is not re-created).') : ''} />{/if}
		<Toggle bind:checked={f.notify} label={t('Telegram notifications')} hint={t('A message when it goes down and when it recovers.')} />
		{#if !auto && !session.isAdmin}<p class="hint">{t('Addresses on internal networks cannot be monitored.')}</p>{/if}
		{#if error}<div class="rounded-md border border-red-500/20 bg-red-500/10 px-3 py-2 text-[13px] text-red-600 dark:text-red-400" role="alert">{error}</div>{/if}
	</form>
	{#snippet footer()}
		<button class="btn" type="button" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="monitor-form" disabled={busy || overQuota || session.readOnly}>{t('Save')}</button>
	{/snippet}
</Modal>
