<script lang="ts">
	// Create/edit one Cloudflare DNS record with type-specific fields (phase 12, F7).
	// SRV and CAA are edited as separate fields and sent as the content string the API expects:
	// SRV `weight port target` (+ priority), CAA `flags tag "value"`.
	import { t } from '#lib/i18n.svelte.ts';
	import { api, ApiError } from '#lib/api.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import { CF_RECORD_TYPES, type CfRecordFull, type CfRecordInput } from '#lib/types.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Toggle from '#lib/components/Toggle.svelte';
	import { TriangleAlert } from '@lucide/svelte';

	let {
		open = $bindable(),
		cfId,
		zone,
		zoneName,
		record = null,
		onsaved
	}: { open: boolean; cfId: number; zone: string; zoneName: string; record?: CfRecordFull | null; onsaved?: () => void } = $props();

	const TTLS = [1, 60, 120, 300, 600, 1800, 3600, 7200, 18000, 43200, 86400];
	const CAA_TAGS = ['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc'];
	const PROXIABLE = ['A', 'AAAA', 'CNAME'];

	type Form = {
		type: string;
		name: string;
		content: string;
		ttl: number;
		customTtl: boolean;
		proxied: boolean;
		priority: number;
		comment: string;
		srv: { weight: number; port: number; target: string };
		caa: { flags: number; tag: string; value: string };
	};
	let f = $state<Form>(blank());
	let error = $state('');
	let busy = $state(false);

	function blank(): Form {
		return { type: 'A', name: '', content: '', ttl: 1, customTtl: false, proxied: false, priority: 10, comment: '', srv: { weight: 5, port: 443, target: '' }, caa: { flags: 0, tag: 'issue', value: 'letsencrypt.org' } };
	}
	/** name shown in the form: "@" for the apex, relative inside the zone */
	function relName(n: string): string {
		const z = zoneName.toLowerCase();
		const x = n.toLowerCase().replace(/\.$/, '');
		if (x === z) return '@';
		if (x.endsWith('.' + z)) return n.slice(0, n.length - z.length - 1);
		return n;
	}
	function fromRecord(r: CfRecordFull): Form {
		const b = blank();
		b.type = r.type;
		b.name = relName(r.name);
		b.content = r.content;
		b.ttl = r.ttl;
		b.customTtl = !TTLS.includes(r.ttl);
		b.proxied = r.proxied;
		b.priority = r.priority ?? (r.type === 'MX' ? 10 : 0);
		b.comment = r.comment ?? '';
		if (r.type === 'SRV') {
			const p = r.content.trim().split(/\s+/);
			// "weight port target" or "priority weight port target"
			const parts = p.length >= 4 ? p.slice(1) : p;
			if (p.length >= 4 && r.priority == null) b.priority = Number(p[0]) || 0;
			b.srv = { weight: Number(parts[0]) || 0, port: Number(parts[1]) || 0, target: parts[2] ?? '' };
		}
		if (r.type === 'CAA') {
			const m = r.content.match(/^\s*(\d+)\s+(\S+)\s+"?(.*?)"?\s*$/);
			if (m) b.caa = { flags: Number(m[1]), tag: m[2], value: m[3] };
		}
		return b;
	}

	$effect(() => {
		if (open) {
			f = record ? fromRecord(record) : blank();
			error = '';
		}
	});

	const proxiable = $derived(PROXIABLE.includes(f.type));
	$effect(() => {
		if (!proxiable && f.proxied) f.proxied = false;
	});

	function body(): CfRecordInput {
		const b: CfRecordInput = { type: f.type, name: f.name.trim() || '@', content: f.content.trim(), ttl: f.proxied ? 1 : Number(f.ttl), comment: f.comment.trim() || null };
		if (proxiable) b.proxied = f.proxied;
		if (f.type === 'MX') b.priority = Number(f.priority);
		if (f.type === 'SRV') {
			b.priority = Number(f.priority);
			b.content = `${Number(f.srv.weight)} ${Number(f.srv.port)} ${f.srv.target.trim()}`;
		}
		if (f.type === 'CAA') b.content = `${Number(f.caa.flags)} ${f.caa.tag} "${f.caa.value.trim().replace(/"/g, '')}"`;
		return b;
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		const ttl = Number(f.ttl);
		if (!f.proxied && ttl !== 1 && (ttl < 30 || ttl > 86400)) {
			error = t('TTL: automatic or 30–86400 seconds.');
			return;
		}
		busy = true;
		try {
			if (record) await api.cloudflare.updateRecordFull(cfId, zone, record.id, body());
			else await api.cloudflare.addRecordFull(cfId, zone, body());
			toasts.ok(t('Record saved'));
			open = false;
			onsaved?.();
		} catch (err) {
			// 409 = the CNAME rule (a CNAME cannot share its name with other records), 422 = validation
			error = err instanceof ApiError && err.status === 409 ? t('CNAME conflict: {msg}', { msg: err.message }) : err instanceof Error ? err.message : String(err);
		} finally {
			busy = false;
		}
	}

	const contentHint = $derived(
		({
			A: '203.0.113.10',
			AAAA: '2001:db8::10',
			CNAME: 'target.example.com',
			NS: 'ns1.example.com',
			PTR: 'host.example.com',
			MX: 'mail.example.com',
			TXT: 'v=spf1 mx ~all'
		} as Record<string, string>)[f.type] ?? ''
	);
	const ttlLabel = (s: number) => (s === 1 ? t('Auto') : s < 3600 ? t('{n} min', { n: s / 60 }) : s < 86400 ? t('{n} h', { n: s / 3600 }) : t('1 day'));
</script>

<Modal bind:open title={record ? t('Edit record') : t('Add record')}>
	<form id="cf-rec" class="space-y-4" onsubmit={save}>
		<div class="grid grid-cols-[110px_1fr] gap-2">
			<div>
				<label class="label" for="cr-type">{t('Type')}</label>
				<select id="cr-type" class="select" bind:value={f.type} disabled={!!record}>
					{#each CF_RECORD_TYPES as ty (ty)}<option>{ty}</option>{/each}
				</select>
			</div>
			<div>
				<label class="label" for="cr-name">{t('Name')}</label>
				<input id="cr-name" class="input mono" bind:value={f.name} placeholder={f.type === 'SRV' ? '_sip._tcp' : t('@ or sub')} required />
				<p class="hint">{f.type === 'SRV' ? t('Form: _service._proto (e.g. _sip._tcp) or _service._proto.sub') : t('@ = {zone}; a relative name is completed with the zone.', { zone: zoneName })}</p>
			</div>
		</div>

		{#if f.type === 'SRV'}
			<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
				<div><label class="label" for="srv-p">{t('Priority')}</label><input id="srv-p" class="input" type="number" min="0" max="65535" bind:value={f.priority} required /></div>
				<div><label class="label" for="srv-w">{t('Weight')}</label><input id="srv-w" class="input" type="number" min="0" max="65535" bind:value={f.srv.weight} required /></div>
				<div><label class="label" for="srv-port">{t('Port')}</label><input id="srv-port" class="input" type="number" min="0" max="65535" bind:value={f.srv.port} required /></div>
				<div class="col-span-2 sm:col-span-1"><label class="label" for="srv-t">{t('Target')}</label><input id="srv-t" class="input mono" bind:value={f.srv.target} placeholder="sip.example.com" required /></div>
			</div>
		{:else if f.type === 'CAA'}
			<div class="grid grid-cols-[90px_1fr] gap-2 sm:grid-cols-[90px_140px_1fr]">
				<div>
					<label class="label" for="caa-f">{t('Flags')}</label>
					<select id="caa-f" class="select" bind:value={f.caa.flags}><option value={0}>0</option><option value={128}>128 ({t('critical')})</option></select>
				</div>
				<div>
					<label class="label" for="caa-t">{t('Tag')}</label>
					<select id="caa-t" class="select" bind:value={f.caa.tag}>{#each CAA_TAGS as tg (tg)}<option>{tg}</option>{/each}</select>
				</div>
				<div class="col-span-2 sm:col-span-1">
					<label class="label" for="caa-v">{t('Value')}</label>
					<input id="caa-v" class="input mono" bind:value={f.caa.value} placeholder={f.caa.tag === 'iodef' ? 'mailto:security@example.com' : 'letsencrypt.org'} required />
				</div>
			</div>
			<p class="hint">{t('issue/issuewild: the certificate authority allowed to issue (letsencrypt.org); iodef: where to report (mailto: or https: URL).')}</p>
		{:else}
			<div class={f.type === 'MX' ? 'grid grid-cols-[1fr_110px] gap-2' : ''}>
				<div>
					<label class="label" for="cr-content">{f.type === 'MX' ? t('Mail server') : t('Content')}</label>
					{#if f.type === 'TXT'}
						<textarea id="cr-content" class="textarea mono" rows="3" maxlength="2048" bind:value={f.content} placeholder={contentHint} required></textarea>
					{:else}
						<input id="cr-content" class="input mono" bind:value={f.content} placeholder={contentHint} required />
					{/if}
				</div>
				{#if f.type === 'MX'}
					<div><label class="label" for="mx-p">{t('Priority')}</label><input id="mx-p" class="input" type="number" min="0" max="65535" bind:value={f.priority} required /></div>
				{/if}
			</div>
			{#if f.type === 'MX'}<p class="hint">{t('"." with priority 0 = null MX (the domain receives no mail).')}</p>{/if}
			{#if f.type === 'TXT'}<p class="hint">{t('Without quotes; long values are split by Cloudflare automatically.')}</p>{/if}
		{/if}

		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="cr-ttl">{t('TTL')}</label>
				{#if f.customTtl}
					<div class="flex gap-2">
						<input id="cr-ttl" class="input" type="number" min="30" max="86400" bind:value={f.ttl} disabled={f.proxied} />
						<button type="button" class="btn btn-sm" onclick={() => ((f.customTtl = false), (f.ttl = 1))}>{t('Presets')}</button>
					</div>
				{:else}
					<div class="flex gap-2">
						<select id="cr-ttl" class="select" bind:value={f.ttl} disabled={f.proxied}>
							{#each TTLS as s (s)}<option value={s}>{ttlLabel(s)}</option>{/each}
						</select>
						<button type="button" class="btn btn-sm" disabled={f.proxied} onclick={() => (f.customTtl = true)}>{t('Custom')}</button>
					</div>
				{/if}
				{#if f.proxied}<p class="hint">{t('Proxied records always use the automatic TTL.')}</p>{/if}
			</div>
			{#if proxiable}
				<div class="flex items-end pb-1"><Toggle bind:checked={f.proxied} label={t('Proxied (orange cloud)')} /></div>
			{/if}
		</div>
		<div>
			<label class="label" for="cr-c">{t('Comment')}</label>
			<input id="cr-c" class="input" maxlength="100" bind:value={f.comment} placeholder={t('optional, one line')} />
		</div>
		{#if error}
			<div class="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 p-2.5 text-[13px] text-red-700 dark:text-red-300" role="alert">
				<TriangleAlert size={15} class="mt-0.5 shrink-0" /><span class="min-w-0 break-words">{error}</span>
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (open = false)}>{t('Cancel')}</button>
		<button class="btn btn-primary" form="cf-rec" disabled={busy}>{t('Save')}</button>
	{/snippet}
</Modal>
