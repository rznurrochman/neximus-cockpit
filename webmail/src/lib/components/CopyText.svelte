<script lang="ts">
	import { Copy, Check } from '@lucide/svelte';
	import { t } from '../i18n.svelte';
	let { text }: { text: string } = $props();
	let done = $state(false);
	async function copy() {
		try {
			await navigator.clipboard.writeText(text);
			done = true;
			setTimeout(() => (done = false), 1500);
		} catch {
			/* clipboard blocked */
		}
	}
</script>

<div class="flex items-center gap-2">
	<code class="code min-w-0 flex-1 truncate py-1.5 select-all">{text}</code>
	<button type="button" class="icon-btn" onclick={copy} aria-label={t('Copy')} title={t('Copy')}>{#if done}<Check size={15} class="text-emerald-500" />{:else}<Copy size={15} />{/if}</button>
</div>
