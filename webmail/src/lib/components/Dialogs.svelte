<script lang="ts">
	import { ui } from '../ui.svelte';
	import { t } from '../i18n.svelte';
	import Modal from './Modal.svelte';

	function close(v: boolean) {
		const d = ui.dialog;
		if (!d) return;
		ui.dialog = null;
		if (d.kind === 'confirm') d.resolve(v);
		else d.resolve(v ? d.value.trim() || null : null);
	}
</script>

{#if ui.dialog}
	{@const d = ui.dialog}
	<Modal title={d.title} onclose={() => close(false)}>
		{#if d.message}<p class="text-[13.5px] text-zinc-600 dark:text-zinc-300">{d.message}</p>{/if}
		{#if d.kind === 'prompt'}
			<form id="dlg-form" onsubmit={(e) => (e.preventDefault(), close(true))}>
				<input class="input mt-2" bind:value={d.value} placeholder={d.placeholder} aria-label={d.title} />
			</form>
		{/if}
		{#snippet footer()}
			<button class="btn" onclick={() => close(false)}>{t('Cancel')}</button>
			{#if d.kind === 'prompt'}
				<button class="btn btn-primary" type="submit" form="dlg-form">{d.ok ?? t('OK')}</button>
			{:else}
				<button class="btn {d.danger ? 'btn-danger' : 'btn-primary'}" onclick={() => close(true)}>{d.ok ?? t('OK')}</button>
			{/if}
		{/snippet}
	</Modal>
{/if}
