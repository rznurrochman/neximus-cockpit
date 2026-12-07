<script lang="ts">
	// Role of a collaborator on a shared resource ("Operator · shared by budi"); nothing for owners and admins.
	import { t } from '#lib/i18n.svelte.ts';
	import { accessOf, isShared, roleLabel, rolePill } from '#lib/access.ts';
	import type { Shareable } from '#lib/types.ts';
	import { Share2 } from '@lucide/svelte';

	let { item, owner = '', compact = false }: { item: Shareable | null | undefined; owner?: string | null; compact?: boolean } = $props();
	const a = $derived(accessOf(item));
</script>

{#if isShared(item)}
	<span class="pill {rolePill(a)} ml-1.5 inline-flex items-center gap-1" title={owner ? t('Shared with you by {owner} as {role}', { owner, role: roleLabel(a) }) : roleLabel(a)}>
		<Share2 size={11} />{roleLabel(a)}{#if owner && !compact}<span class="opacity-70">· {t('shared by {owner}', { owner })}</span>{/if}
	</span>
{/if}
