<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	// Admins create things for another user; others never see this.
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';

	let { value = $bindable<number | undefined>(undefined), label = t('Owner') }: { value?: number; label?: string } = $props();
	let users = $state<{ id: number; username: string }[]>([]);
	onMount(async () => {
		if (!session.isAdmin) return;
		try {
			users = (await api.admin.users()).map((u) => ({ id: u.id, username: u.username }));
		} catch {
			/* ignore */
		}
	});
</script>

{#if session.isAdmin && users.length > 1}
	<div>
		<label class="label" for="owner-select">{label}</label>
		<select id="owner-select" class="select" bind:value>
			<option value={undefined}>{t("Me ({username})", { username: session.user?.username })}</option>
			{#each users.filter((u) => u.id !== session.user?.id) as u (u.id)}<option value={u.id}>{u.username}</option>{/each}
		</select>
	</div>
{/if}
