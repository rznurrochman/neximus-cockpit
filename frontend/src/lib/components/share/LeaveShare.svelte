<script lang="ts">
	// A collaborator leaves a resource shared with them (DELETE /api/shares/{id} on their own share).
	import { t } from '#lib/i18n.svelte.ts';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs } from '#lib/ui.svelte.ts';
	import { session } from '#lib/session.svelte.ts';
	import { isShared } from '#lib/access.ts';
	import type { ResourceType, Shareable } from '#lib/types.ts';
	import { LogOut } from '@lucide/svelte';

	let { item, type, id, name, back, onleft }: { item: Shareable | null | undefined; type: ResourceType; id: number | string; name: string; back: string; onleft?: () => void } = $props();
	const share = $derived(session.shared.find((s) => s.resource_type === type && String(s.resource_id) === String(id)));
	const shareId = $derived(share?.share_id ?? share?.id);

	async function leave() {
		if (!shareId) return;
		if (!(await dialogs.confirm({ title: t('Leave {name}?', { name }), body: t('You lose access until the owner or an administrator shares it again.'), confirm: t('Leave'), danger: true }))) return;
		try {
			await api.shares.remove(shareId);
			session.shared = session.shared.filter((s) => s !== share);
			toasts.ok(t('You left {name}', { name }));
			if (onleft) onleft();
			else goto(back);
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

{#if isShared(item) && shareId && !session.readOnly}
	<button class="btn" onclick={leave} title={t('Remove your own access')}><LogOut size={15} /> {t('Leave')}</button>
{/if}
