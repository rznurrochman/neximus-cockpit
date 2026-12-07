<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { dialogs } from '#lib/ui.svelte.ts';
	import Modal from './Modal.svelte';

	let checked = $state(false);
	let value = $state('');
	let cOpen = $state(false);
	let pOpen = $state(false);

	$effect(() => {
		if (dialogs.confirmReq) {
			checked = false;
			cOpen = true;
		}
	});
	$effect(() => {
		if (dialogs.promptReq) {
			value = dialogs.promptReq.value ?? '';
			pOpen = true;
		}
	});

	function answer(ok: boolean) {
		const r = dialogs.confirmReq;
		dialogs.confirmReq = null;
		cOpen = false;
		r?.resolve({ ok, checked });
	}
	function promptAnswer(v: string | null) {
		const r = dialogs.promptReq;
		dialogs.promptReq = null;
		pOpen = false;
		r?.resolve(v);
	}
</script>

{#if dialogs.confirmReq}
	{@const c = dialogs.confirmReq}
	<Modal bind:open={cOpen} title={c.title} size="sm" onclose={() => answer(false)}>
		{#if c.body}<p class="text-[13px] whitespace-pre-line text-zinc-600 dark:text-zinc-300">{c.body}</p>{/if}
		{#if c.check}
			<label class="mt-3 flex items-center gap-2 text-[13px]"><input type="checkbox" class="checkbox" bind:checked /> {c.check}</label>
		{/if}
		{#snippet footer()}
			<button class="btn" onclick={() => answer(false)}>{t("Cancel")}</button>
			<button class="btn {c.danger ? 'btn-danger' : 'btn-primary'}" onclick={() => answer(true)}>{c.confirm ?? t('Confirm')}</button>
		{/snippet}
	</Modal>
{/if}

{#if dialogs.promptReq}
	{@const p = dialogs.promptReq}
	<Modal bind:open={pOpen} title={p.title} size="sm" onclose={() => promptAnswer(null)}>
		<form
			id="prompt-form"
			onsubmit={(e) => {
				e.preventDefault();
				promptAnswer(value);
			}}
		>
			{#if p.label}<label class="label" for="prompt-input">{p.label}</label>{/if}
			<!-- svelte-ignore a11y_autofocus -->
			<input id="prompt-input" class="input" type={p.type ?? 'text'} bind:value placeholder={p.placeholder} autofocus />
		</form>
		{#snippet footer()}
			<button class="btn" onclick={() => promptAnswer(null)}>{t("Cancel")}</button>
			<button class="btn btn-primary" type="submit" form="prompt-form">{p.confirm ?? 'OK'}</button>
		{/snippet}
	</Modal>
{/if}
