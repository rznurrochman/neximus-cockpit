<script lang="ts">
	// Folder picker used by "Move to…": a searchable list of folders other than the current one.
	import { FolderInput } from '@lucide/svelte';
	import { app } from '../app.svelte';
	import { t } from '../i18n.svelte';
	import Popover from './Popover.svelte';

	let { onpick, label = true, align = 'left' as 'left' | 'right', btnClass = 'icon-btn' }: { onpick: (path: string) => void; label?: boolean; align?: 'left' | 'right'; btnClass?: string } = $props();
	let open = $state(false);
	let q = $state('');
	const list = $derived(app.selectableFolders.filter((f) => f.path !== app.folder && (!q || app.folderLabel(f).toLowerCase().includes(q.toLowerCase()) || f.path.toLowerCase().includes(q.toLowerCase()))));
</script>

<div class="relative">
	<button class={btnClass} onclick={() => ((open = !open), (q = ''))} aria-haspopup="menu" aria-expanded={open} title={t('Move to…')} aria-label={t('Move to…')}>
		<FolderInput size={16} aria-hidden="true" />{#if label}<span class="hidden xl:inline">{t('Move')}</span>{/if}
	</button>
	<Popover bind:open {align} cls="w-60">
		<div class="px-2 pb-1">
			<!-- svelte-ignore a11y_autofocus -->
			<input class="input h-8" placeholder={t('Find folder')} bind:value={q} autofocus aria-label={t('Find folder')} />
		</div>
		<div class="max-h-72 overflow-y-auto">
			{#each list as f (f.path)}
				<button class="menu-item" role="menuitem" onclick={() => ((open = false), onpick(f.path))}>
					<span class="truncate" style:padding-left={`${(f.path.split(f.delimiter).length - 1) * 0.75}rem`}>{app.folderLabel(f)}</span>
				</button>
			{:else}
				<p class="muted px-3 py-2 text-xs">{t('No folders')}</p>
			{/each}
		</div>
	</Popover>
</div>
