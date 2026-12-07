<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError } from '../../api';
	import { ui } from '../../ui.svelte';
	import { t } from '../../i18n.svelte';
	import { EMAIL_RE } from '../../format';
	import type { Vacation } from '../../types';

	let v = $state<Vacation | null>(null);
	let extra = $state('');
	let saving = $state(false);
	let error = $state<string | null>(null);

	onMount(async () => {
		try {
			v = await api.vacation();
			extra = v.addresses.join(', ');
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		}
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!v) return;
		const addresses = extra.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
		const bad = addresses.find((x) => !EMAIL_RE.test(x));
		if (bad) return ui.toast(t('"{addr}" is not a valid email address.', { addr: bad }), 'error');
		if (v.enabled && !v.body.trim()) return ui.toast(t('Write the auto-reply message.'), 'error');
		if (v.start && v.end && v.end < v.start) return ui.toast(t('The end date is before the start date.'), 'error');
		saving = true;
		const body = { ...$state.snapshot(v), addresses, days: Math.min(30, Math.max(1, Number(v.days) || 1)) };
		try {
			try {
				v = await api.saveVacation(body);
			} catch (e) {
				if (!(e instanceof ApiError && e.status === 409 && e.body.foreign)) throw e;
				const ok = await ui.confirm({
					title: t('Replace the existing filter script?'),
					message: t('Another program created the active filter script. Saving here deactivates it (it is kept).'),
					ok: t('Replace'),
					danger: true
				});
				if (!ok) return;
				v = await api.saveVacation(body, true);
			}
			extra = v.addresses.join(', ');
			ui.toast(t('Auto-reply saved'), 'success');
		} catch (err) {
			ui.error(err);
		} finally {
			saving = false;
		}
	}
</script>

<h2 class="text-lg font-semibold">{t('Auto-reply')}</h2>
<p class="hint">{t('Automatically answer incoming mail, e.g. while you are on leave. Each sender gets the reply at most once per interval.')}</p>

{#if error}
	<p class="mt-4 text-sm text-red-600">{error}</p>
{:else if !v}
	<div class="mt-4 space-y-3"><div class="skeleton h-9"></div><div class="skeleton h-32"></div></div>
{:else}
	<form class="mt-4 space-y-4" onsubmit={save}>
		<label class="card flex items-center justify-between gap-3 p-4">
			<span>
				<span class="block font-medium">{t('Send automatic replies')}</span>
				<span class="hint">{v.enabled ? t('On') : t('Off')}</span>
			</span>
			<input type="checkbox" class="checkbox h-5 w-5" bind:checked={v.enabled} />
		</label>
		<fieldset class="space-y-4" disabled={!v.enabled}>
			<div class="grid gap-4 sm:grid-cols-3">
				<div>
					<label class="label" for="v-start">{t('From date (optional)')}</label>
					<input id="v-start" class="input" type="date" value={v.start ?? ''} onchange={(e) => v && (v.start = e.currentTarget.value || null)} />
				</div>
				<div>
					<label class="label" for="v-end">{t('Until date (optional)')}</label>
					<input id="v-end" class="input" type="date" value={v.end ?? ''} onchange={(e) => v && (v.end = e.currentTarget.value || null)} />
				</div>
				<div>
					<label class="label" for="v-days">{t('Reply again after (days)')}</label>
					<input id="v-days" class="input" type="number" min="1" max="30" bind:value={v.days} />
				</div>
			</div>
			<div>
				<label class="label" for="v-subj">{t('Subject')}</label>
				<input id="v-subj" class="input" bind:value={v.subject} />
			</div>
			<div>
				<label class="label" for="v-body">{t('Message')}</label>
				<textarea id="v-body" class="textarea" rows="6" bind:value={v.body}></textarea>
			</div>
			<div>
				<label class="label" for="v-addr">{t('Also for these addresses (aliases, optional)')}</label>
				<input id="v-addr" class="input" bind:value={extra} placeholder="info@domain.com, cs@domain.com" />
			</div>
		</fieldset>
		<button class="btn btn-primary" disabled={saving}>{t('Save')}</button>
	</form>
{/if}
