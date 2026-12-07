<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { Copy, Check } from '@lucide/svelte';
	let { text, label = '' }: { text: string; label?: string } = $props();
	let done = $state(false);
	async function copy() {
		try {
			await navigator.clipboard.writeText(text);
		} catch {
			const t = document.createElement('textarea');
			t.value = text;
			document.body.appendChild(t);
			t.select();
			document.execCommand('copy');
			t.remove();
		}
		done = true;
		setTimeout(() => (done = false), 1200);
	}
</script>

<button type="button" class="btn btn-ghost btn-sm {label ? '' : 'btn-icon'}" onclick={copy} title={t("Copy")}>
	{#if done}<Check size={14} class="text-emerald-500" />{:else}<Copy size={14} />{/if}{label}
</button>
