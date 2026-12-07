<script lang="ts">
	// Grouped multi-select of log sources (journal, /var/log files, websites, containers, audit) with search.
	import { t } from '#lib/i18n.svelte.ts';
	import type { LogSource, LogSourceKind } from '#lib/types.ts';
	import { bytes } from '#lib/format.ts';
	import { MAX_SOURCES, sourceColor } from '#lib/logs.ts';
	import { Search, Server, FileText, Globe, Box, ScrollText, X } from '@lucide/svelte';
	import type { Component } from 'svelte';

	let {
		sources,
		selected = $bindable([]),
		max = MAX_SOURCES,
		compact = false
	}: { sources: LogSource[] | null; selected?: string[]; max?: number; compact?: boolean } = $props();

	let q = $state('');
	const GROUPS: { kind: LogSourceKind; label: string; icon: Component<{ size?: number; class?: string }> }[] = [
		{ kind: 'journal', label: 'Services', icon: Server },
		{ kind: 'file', label: 'Files /var/log', icon: FileText },
		{ kind: 'site', label: 'Websites', icon: Globe },
		{ kind: 'container', label: 'Containers', icon: Box },
		{ kind: 'audit', label: 'Audit', icon: ScrollText }
	];

	const filtered = $derived.by(() => {
		const s = q.trim().toLowerCase();
		const list = sources ?? [];
		return s ? list.filter((x) => `${x.label} ${x.id} ${x.group}`.toLowerCase().includes(s)) : list;
	});
	const byKind = $derived(GROUPS.map((g) => ({ ...g, items: filtered.filter((x) => x.kind === g.kind) })).filter((g) => g.items.length));
	const full = $derived(selected.length >= max);

	function toggle(id: string) {
		if (selected.includes(id)) selected = selected.filter((x) => x !== id);
		else if (!full) selected = [...selected, id];
	}
	function setGroup(items: LogSource[], on: boolean) {
		const ids = items.filter((x) => x.available).map((x) => x.id);
		if (on) {
			const next = [...selected];
			for (const id of ids) if (!next.includes(id) && next.length < max) next.push(id);
			selected = next;
		} else selected = selected.filter((x) => !ids.includes(x));
	}
</script>

<div class="flex min-h-0 flex-col gap-2">
	<div class="relative">
		<Search size={14} class="absolute top-2.5 left-2.5 faint" />
		<input class="input h-8 pl-8" type="search" placeholder={t('Find a source')} bind:value={q} aria-label={t('Find a source')} />
	</div>
	<div class="flex items-center justify-between text-xs muted">
		<span class="tabular-nums" class:text-amber-500={full}>{t('{n} of {max} selected', { n: selected.length, max })}</span>
		{#if selected.length}<button class="link inline-flex items-center gap-1" onclick={() => (selected = [])}><X size={11} /> {t('Clear')}</button>{/if}
	</div>
	<div class="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1 {compact ? 'max-h-[60dvh]' : ''}">
		{#if sources === null}
			{#each Array(6) as _, i (i)}<div class="h-6 animate-pulse rounded bg-zinc-100 dark:bg-zinc-900"></div>{/each}
		{:else if !byKind.length}
			<p class="py-4 text-center text-[13px] muted">{q ? t('No source matches.') : t('No log sources you can read.')}</p>
		{/if}
		{#each byKind as g (g.kind)}
			{@const Icon = g.icon}
			{@const allOn = g.items.filter((x) => x.available).every((x) => selected.includes(x.id))}
			<div role="group" aria-label={t(g.label)}>
				<div class="mb-1 flex items-center justify-between">
					<span class="flex items-center gap-1.5 text-[11px] font-semibold tracking-wider uppercase muted"><Icon size={12} /> {t(g.label)}</span>
					{#if g.items.length > 1}<button class="text-[11px] link" onclick={() => setGroup(g.items, !allOn)}>{allOn ? t('none') : t('all')}</button>{/if}
				</div>
				<ul class="space-y-0.5">
					{#each g.items as s (s.id)}
						{@const on = selected.includes(s.id)}
						<li>
							<label
								class="flex cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 text-[13px] hover:bg-zinc-100 dark:hover:bg-zinc-900 {!s.available || (full && !on) ? 'cursor-not-allowed opacity-50' : ''} {on ? 'bg-[var(--accent-soft)]' : ''}"
								title={s.available ? (s.path ?? s.id) : t('Not available on this server')}
							>
								<input type="checkbox" class="checkbox" checked={on} disabled={!s.available || (full && !on)} onchange={() => toggle(s.id)} />
								<span class="h-2 w-2 shrink-0 rounded-full" style="background: {sourceColor(s.id)}"></span>
								<span class="min-w-0 flex-1 truncate">{s.label}</span>
								{#if s.size}<span class="mono shrink-0 text-[11px] faint">{bytes(s.size)}</span>{/if}
							</label>
						</li>
					{/each}
				</ul>
			</div>
		{/each}
	</div>
</div>
