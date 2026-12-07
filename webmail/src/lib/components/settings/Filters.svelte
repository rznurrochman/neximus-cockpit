<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Trash2, ArrowUp, ArrowDown, Pencil, TriangleAlert, X } from '@lucide/svelte';
	import { api, ApiError } from '../../api';
	import { app } from '../../app.svelte';
	import { ui } from '../../ui.svelte';
	import { t } from '../../i18n.svelte';
	import { EMAIL_RE } from '../../format';
	import type { FilterRule, FilterCondition, FilterAction, Filters } from '../../types';

	let data = $state<Filters | null>(null);
	let rules = $state<FilterRule[]>([]);
	let edit = $state<FilterRule | null>(null);
	let editIndex = $state<number | null>(null);
	let saving = $state(false);
	let error = $state<string | null>(null);

	const fields: [FilterCondition['field'], string][] = [
		['from', 'From'],
		['to', 'To'],
		['cc', 'Cc'],
		['subject', 'Subject'],
		['body', 'Body'],
		['size', 'Size (KB)'],
		['header', 'Header']
	];
	const textOps: [FilterCondition['op'], string][] = [
		['contains', 'contains'],
		['not_contains', 'does not contain'],
		['is', 'is exactly'],
		['matches', 'matches (* and ?)']
	];
	const sizeOps: [FilterCondition['op'], string][] = [
		['over', 'is larger than'],
		['under', 'is smaller than']
	];
	const actions: [FilterAction['type'], string][] = [
		['move', 'Move to folder'],
		['copy', 'Copy to folder'],
		['mark_read', 'Mark as read'],
		['flag', 'Flag'],
		['forward', 'Forward to'],
		['redirect_copy', 'Send a copy to'],
		['discard', 'Delete'],
		['reject', 'Reject with message'],
		['stop', 'Stop processing rules']
	];
	const needsFolder = (a: FilterAction['type']) => a === 'move' || a === 'copy';
	const needsValue = (a: FilterAction['type']) => a === 'forward' || a === 'redirect_copy' || a === 'reject';

	onMount(async () => {
		if (!app.folders.length) app.loadFolders();
		try {
			data = await api.filters();
			rules = data.rules;
		} catch (e) {
			error = e instanceof Error ? e.message : String(e);
		}
	});

	function newRule() {
		editIndex = null;
		edit = { id: crypto.randomUUID?.() ?? String(Date.now()), name: '', enabled: true, match: 'all', conditions: [{ field: 'from', op: 'contains', value: '' }], actions: [{ type: 'move', value: app.selectableFolders.find((f) => !f.special)?.path ?? 'INBOX' }] };
	}
	function editRule(i: number) {
		editIndex = i;
		edit = structuredClone($state.snapshot(rules[i]));
	}

	function check(r: FilterRule): string | null {
		if (!r.name.trim()) return t('Give the rule a name.');
		if (!r.conditions.length || !r.actions.length) return t('A rule needs at least one condition and one action.');
		for (const c of r.conditions) {
			if (!c.value.trim()) return t('Fill in every condition.');
			if (c.field === 'size' && !/^\d+$/.test(c.value.trim())) return t('Size must be a number of kilobytes.');
			if (c.field === 'header' && !/^[A-Za-z0-9-]+$/.test(c.header ?? '')) return t('Enter a valid header name.');
		}
		for (const a of r.actions) {
			if (needsFolder(a.type) && !a.value) return t('Choose a folder.');
			if ((a.type === 'forward' || a.type === 'redirect_copy') && !EMAIL_RE.test(a.value ?? '')) return t('Enter a valid email address to forward to.');
			if (a.type === 'reject' && !a.value?.trim()) return t('Enter the rejection message.');
		}
		return null;
	}

	const askReplace = () =>
		ui.confirm({ title: t('Replace the existing filter script?'), message: t('Another program created the active filter script. Saving here deactivates it (it is kept).'), ok: t('Replace'), danger: true });

	async function persist(next: FilterRule[]) {
		let replace = false;
		if (data?.foreign_script) {
			replace = await askReplace();
			if (!replace) return false;
		}
		saving = true;
		try {
			try {
				data = await api.saveFilters($state.snapshot(next) as FilterRule[], replace);
			} catch (e) {
				// 409 {foreign: true}: another script became active meanwhile
				if (!(e instanceof ApiError && e.status === 409 && e.body.foreign) || replace) throw e;
				if (data) data.foreign_script = String(e.body.foreign_script ?? '');
				if (!(await askReplace())) return false;
				data = await api.saveFilters($state.snapshot(next) as FilterRule[], true);
			}
			rules = data.rules;
			ui.toast(t('Filters saved'), 'success');
			return true;
		} catch (e) {
			ui.error(e);
			return false;
		} finally {
			saving = false;
		}
	}

	async function saveRule(e: SubmitEvent) {
		e.preventDefault();
		if (!edit) return;
		const err = check(edit);
		if (err) return ui.toast(err, 'error');
		const next = [...rules];
		if (editIndex === null) next.push(edit);
		else next[editIndex] = edit;
		if (await persist(next)) edit = null;
	}
	async function removeRule(i: number) {
		if (!(await ui.confirm({ title: t('Delete rule "{name}"?', { name: rules[i].name }), ok: t('Delete'), danger: true }))) return;
		await persist(rules.filter((_, j) => j !== i));
	}
	async function moveRule(i: number, d: -1 | 1) {
		const next = [...rules];
		[next[i], next[i + d]] = [next[i + d], next[i]];
		await persist(next);
	}
	async function toggle(i: number) {
		const next = rules.map((r, j) => (j === i ? { ...r, enabled: !r.enabled } : r));
		await persist(next);
	}

	function describe(r: FilterRule) {
		const c = r.conditions.map((x) => `${t(fields.find((f) => f[0] === x.field)?.[1] ?? x.field)}${x.field === 'header' ? ` ${x.header}` : ''} ${t([...textOps, ...sizeOps].find((o) => o[0] === x.op)?.[1] ?? x.op)} "${x.value}"`);
		const a = r.actions.map((x) => `${t(actions.find((y) => y[0] === x.type)?.[1] ?? x.type)}${x.value && x.type !== 'reject' ? ` ${x.value}` : ''}`);
		return `${c.join(r.match === 'all' ? ` ${t('and')} ` : ` ${t('or')} `)} → ${a.join(', ')}`;
	}
</script>

<div class="flex items-center justify-between gap-2">
	<div>
		<h2 class="text-lg font-semibold">{t('Filters')}</h2>
		<p class="hint">{t('Rules run on the server for every incoming message, top to bottom — even when webmail is closed.')}</p>
	</div>
	{#if data?.supported && !edit}<button class="btn btn-primary shrink-0" onclick={newRule}><Plus size={15} />{t('New rule')}</button>{/if}
</div>

{#if error}
	<p class="mt-4 text-sm text-red-600">{error}</p>
{:else if !data}
	<div class="mt-4 space-y-2"><div class="skeleton h-14"></div><div class="skeleton h-14"></div></div>
{:else if !data.supported}
	<p class="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300">{t('Filters are not available on this server yet. Ask the administrator to enable ManageSieve.')}</p>
{:else}
	{#if data.foreign_script}
		<details class="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[13px] text-amber-800 dark:text-amber-300">
			<summary class="flex cursor-pointer items-center gap-2"><TriangleAlert size={15} />{t('An existing filter script made by another program is active.')}</summary>
			<pre class="mt-2 max-h-60 overflow-auto rounded bg-white/70 p-2 font-mono text-xs text-zinc-800 dark:bg-black/30 dark:text-zinc-200">{data.foreign_script}</pre>
		</details>
	{/if}

	{#if edit}
		<form class="card mt-4 space-y-4 p-4" onsubmit={saveRule}>
			<div class="grid gap-3 sm:grid-cols-[1fr_auto]">
				<div>
					<label class="label" for="f-name">{t('Rule name')}</label>
					<input id="f-name" class="input" bind:value={edit.name} />
				</div>
				<label class="flex items-center gap-2 self-end pb-2 text-[13px]"><input type="checkbox" class="checkbox" bind:checked={edit.enabled} />{t('Enabled')}</label>
			</div>
			<fieldset>
				<legend class="label flex items-center gap-2">
					{t('When a message matches')}
					<select class="select h-7 w-auto py-0 text-xs" bind:value={edit.match} aria-label={t('Match')}>
						<option value="all">{t('all of these')}</option>
						<option value="any">{t('any of these')}</option>
					</select>
				</legend>
				<div class="space-y-2">
					{#each edit.conditions as c, i (i)}
						<div class="flex flex-wrap gap-2 rounded-lg bg-zinc-50 p-2 sm:flex-nowrap dark:bg-zinc-900">
							<select class="select sm:w-36" bind:value={c.field} onchange={() => (c.op = c.field === 'size' ? 'over' : c.op === 'over' || c.op === 'under' ? 'contains' : c.op)} aria-label={t('Field')}>
								{#each fields as [k, l] (k)}<option value={k}>{t(l)}</option>{/each}
							</select>
							{#if c.field === 'header'}<input class="input sm:w-36" placeholder="X-Header" value={c.header ?? ''} oninput={(e) => (c.header = e.currentTarget.value)} aria-label={t('Header name')} />{/if}
							<select class="select sm:w-44" bind:value={c.op} aria-label={t('Operator')}>
								{#each c.field === 'size' ? sizeOps : textOps as [k, l] (k)}<option value={k}>{t(l)}</option>{/each}
							</select>
							<input class="input min-w-0 flex-1" bind:value={c.value} inputmode={c.field === 'size' ? 'numeric' : 'text'} aria-label={t('Value')} />
							<button type="button" class="icon-btn" disabled={edit.conditions.length < 2} onclick={() => edit && (edit.conditions = edit.conditions.filter((_, j) => j !== i))} aria-label={t('Remove condition')}><X size={15} /></button>
						</div>
					{/each}
					<button type="button" class="link text-xs" onclick={() => edit && (edit.conditions = [...edit.conditions, { field: 'subject', op: 'contains', value: '' }])}>+ {t('Add condition')}</button>
				</div>
			</fieldset>
			<fieldset>
				<legend class="label">{t('Do the following')}</legend>
				<div class="space-y-2">
					{#each edit.actions as a, i (i)}
						<div class="flex flex-wrap gap-2 rounded-lg bg-zinc-50 p-2 sm:flex-nowrap dark:bg-zinc-900">
							<select class="select sm:w-56" bind:value={a.type} onchange={() => (a.value = needsFolder(a.type) ? (app.selectableFolders[0]?.path ?? 'INBOX') : '')} aria-label={t('Action')}>
								{#each actions as [k, l] (k)}<option value={k}>{t(l)}</option>{/each}
							</select>
							{#if needsFolder(a.type)}
								<select class="select min-w-0 flex-1" bind:value={a.value} aria-label={t('Folder')}>
									{#each app.selectableFolders as f (f.path)}<option value={f.path}>{app.folderLabel(f)}{f.parent ? ` (${f.path})` : ''}</option>{/each}
								</select>
							{:else if needsValue(a.type)}
								<input class="input min-w-0 flex-1" bind:value={a.value} type={a.type === 'reject' ? 'text' : 'email'} placeholder={a.type === 'reject' ? t('Reason shown to the sender') : 'nama@domain.com'} aria-label={t('Value')} />
							{:else}
								<span class="flex-1"></span>
							{/if}
							<button type="button" class="icon-btn" disabled={edit.actions.length < 2} onclick={() => edit && (edit.actions = edit.actions.filter((_, j) => j !== i))} aria-label={t('Remove action')}><X size={15} /></button>
						</div>
					{/each}
					<button type="button" class="link text-xs" onclick={() => edit && (edit.actions = [...edit.actions, { type: 'mark_read' }])}>+ {t('Add action')}</button>
				</div>
			</fieldset>
			<div class="flex gap-2">
				<button class="btn btn-primary" disabled={saving}>{t('Save rule')}</button>
				<button type="button" class="btn" onclick={() => (edit = null)}>{t('Cancel')}</button>
			</div>
		</form>
	{:else}
		<ol class="mt-4 space-y-2">
			{#each rules as r, i (r.id)}
				<li class="card flex items-center gap-3 p-3 {r.enabled ? '' : 'opacity-60'}">
					<input type="checkbox" class="checkbox" checked={r.enabled} onchange={() => toggle(i)} aria-label={t('Enabled')} disabled={saving} />
					<div class="min-w-0 flex-1">
						<p class="truncate text-[13.5px] font-medium">{r.name}</p>
						<p class="truncate text-xs text-zinc-500" title={describe(r)}>{describe(r)}</p>
					</div>
					<div class="flex shrink-0">
						<button class="icon-btn" disabled={i === 0 || saving} onclick={() => moveRule(i, -1)} aria-label={t('Move up')}><ArrowUp size={15} /></button>
						<button class="icon-btn" disabled={i === rules.length - 1 || saving} onclick={() => moveRule(i, 1)} aria-label={t('Move down')}><ArrowDown size={15} /></button>
						<button class="icon-btn" onclick={() => editRule(i)} aria-label={t('Edit')}><Pencil size={15} /></button>
						<button class="icon-btn text-red-600" onclick={() => removeRule(i)} aria-label={t('Delete')}><Trash2 size={15} /></button>
					</div>
				</li>
			{:else}
				<li class="rounded-lg border border-dashed border-zinc-300 p-8 text-center text-sm text-zinc-500 dark:border-zinc-700">{t('No rules yet.')}</li>
			{/each}
		</ol>
	{/if}
{/if}
