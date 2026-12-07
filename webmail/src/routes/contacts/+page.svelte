<script lang="ts">
	import { onMount } from 'svelte';
	import { UserPlus, Upload, Download, Search, Mail, Pencil, Trash2, ArrowLeft, Users, Plus, X, Phone, Building2, StickyNote, Tag } from '@lucide/svelte';
	import { api } from '#lib/api.ts';
	import { app } from '#lib/app.svelte.ts';
	import { ui } from '#lib/ui.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { EMAIL_RE } from '#lib/format.ts';
	import type { Contact, ContactGroup } from '#lib/types.ts';
	import Shell from '#lib/components/Shell.svelte';
	import Avatar from '#lib/components/Avatar.svelte';

	let contacts = $state<Contact[]>([]);
	let groups = $state<ContactGroup[]>([]);
	let loading = $state(true);
	let q = $state('');
	let group = $state<number | null>(null);
	let current = $state<Contact | null>(null);
	let editing = $state<(Omit<Contact, 'id' | 'created_at'> & { id?: number }) | null>(null);
	let selected = $state<Set<number>>(new Set());
	let saving = $state(false);
	let fileInput: HTMLInputElement | undefined = $state();

	const shown = $derived(
		contacts
			.filter((c) => (group === null || c.groups.includes(group)) && (!q || (c.name + ' ' + c.emails.join(' ') + ' ' + (c.org ?? '')).toLowerCase().includes(q.toLowerCase())))
			.sort((a, b) => (a.name || a.emails[0] || '').localeCompare(b.name || b.emails[0] || ''))
	);

	async function load() {
		loading = true;
		try {
			[contacts, groups] = await Promise.all([api.contacts(), api.groups()]);
			if (current) current = contacts.find((c) => c.id === current!.id) ?? null;
		} catch (e) {
			ui.error(e);
		} finally {
			loading = false;
		}
	}
	onMount(load);

	function startNew() {
		current = null;
		editing = { name: '', emails: [''], phones: [], org: null, note: null, groups: group !== null ? [group] : [] };
	}
	function startEdit(c: Contact) {
		editing = { ...$state.snapshot(c), emails: c.emails.length ? [...c.emails] : [''], phones: [...c.phones], groups: [...c.groups] };
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		if (!editing) return;
		const emails = editing.emails.map((x) => x.trim()).filter(Boolean);
		const bad = emails.find((x) => !EMAIL_RE.test(x));
		if (bad) return ui.toast(t('"{addr}" is not a valid email address.', { addr: bad }), 'error');
		if (!editing.name.trim() && !emails.length) return ui.toast(t('Enter a name or an email address.'), 'error');
		const body = { ...editing, name: editing.name.trim(), emails, phones: editing.phones.map((x) => x.trim()).filter(Boolean), org: editing.org?.trim() || null, note: editing.note?.trim() || null };
		saving = true;
		try {
			const saved = editing.id ? await api.updateContact(editing.id, body) : await api.createContact(body);
			editing = null;
			await load();
			current = contacts.find((c) => c.id === saved.id) ?? saved;
			ui.toast(t('Contact saved'), 'success');
		} catch (err) {
			ui.error(err);
		} finally {
			saving = false;
		}
	}

	async function remove(ids: number[]) {
		const ok = await ui.confirm({ title: t('Delete {n} contact(s)?', { n: ids.length }), ok: t('Delete'), danger: true });
		if (!ok) return;
		try {
			for (const id of ids) await api.deleteContact(id);
			if (current && ids.includes(current.id)) current = null;
			selected = new Set();
			await load();
		} catch (e) {
			ui.error(e);
		}
	}

	async function importFile(f: File | undefined) {
		if (!f) return;
		try {
			const r = await api.importContacts(f);
			ui.toast(
				r?.imported !== undefined
					? r.skipped
						? t('{n} contact(s) imported, {m} skipped (already in your address book)', { n: r.imported, m: r.skipped })
						: t('{n} contact(s) imported', { n: r.imported })
					: t('Contacts imported'),
				'success'
			);
			await load();
		} catch (e) {
			ui.error(e);
		}
	}

	async function newGroup() {
		const name = await ui.prompt({ title: t('New group'), placeholder: t('Group name'), ok: t('Create') });
		if (!name) return;
		try {
			const g = await api.createGroup(name, [...selected]);
			selected = new Set();
			await load();
			group = g.id;
		} catch (e) {
			ui.error(e);
		}
	}
	async function renameGroup(g: ContactGroup) {
		const name = await ui.prompt({ title: t('Rename group'), value: g.name, ok: t('Rename') });
		if (!name || name === g.name) return;
		try {
			await api.updateGroup(g.id, { name, members: g.members });
			await load();
		} catch (e) {
			ui.error(e);
		}
	}
	async function deleteGroup(g: ContactGroup) {
		if (!(await ui.confirm({ title: t('Delete group "{name}"?', { name: g.name }), message: t('Contacts in it are kept.'), ok: t('Delete'), danger: true }))) return;
		try {
			await api.deleteGroup(g.id);
			group = null;
			await load();
		} catch (e) {
			ui.error(e);
		}
	}

	function mailTo(cs: Contact[]) {
		const to = cs.filter((c) => c.emails[0]).map((c) => ({ name: c.name || null, email: c.emails[0] }));
		if (to.length) app.compose({ to });
	}

	function toggle(id: number) {
		const s = new Set(selected);
		if (s.has(id)) s.delete(id);
		else s.add(id);
		selected = s;
	}
	const detailOpen = $derived(!!current || !!editing);
</script>

<svelte:head><title>{t('Contacts')} · Webmail</title></svelte:head>

<Shell>
	<div class="flex min-w-0 flex-1 bg-white dark:bg-obsidian-900">
		<!-- list -->
		<section class="flex w-full flex-col border-r border-zinc-200 md:w-[22rem] md:shrink-0 dark:border-zinc-800/80 {detailOpen ? 'hidden md:flex' : 'flex'}" aria-label={t('Contacts')}>
			<div class="flex h-12 shrink-0 items-center gap-1 border-b border-zinc-200 px-3 dark:border-zinc-800/80">
				<h1 class="text-[15px] font-semibold">{t('Contacts')}</h1>
				<span class="ml-1 font-mono text-[11px] text-zinc-500">{contacts.length}</span>
				<div class="ml-auto flex">
					<input bind:this={fileInput} type="file" accept=".vcf,text/vcard,text/x-vcard" class="hidden" onchange={(e) => (importFile(e.currentTarget.files?.[0]), (e.currentTarget.value = ''))} />
					<button class="icon-btn" onclick={() => fileInput?.click()} title={t('Import vCard')} aria-label={t('Import vCard')}><Upload size={16} /></button>
					<a class="icon-btn" href={api.exportContactsUrl()} download="contacts.vcf" title={t('Export vCard')} aria-label={t('Export vCard')}><Download size={16} /></a>
					<button class="icon-btn text-orange-600 dark:text-orange-400" onclick={startNew} title={t('New contact')} aria-label={t('New contact')}><UserPlus size={17} /></button>
				</div>
			</div>
			<div class="space-y-2 border-b border-zinc-200 p-3 dark:border-zinc-800/80">
				<div class="relative">
					<Search size={15} class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-zinc-400" aria-hidden="true" />
					<input class="input pl-9" type="search" placeholder={t('Search contacts')} aria-label={t('Search contacts')} bind:value={q} />
				</div>
				<div class="no-scrollbar flex gap-1.5 overflow-x-auto" role="toolbar" aria-label={t('Groups')}>
					<button class="chip {group === null ? 'chip-on' : ''}" onclick={() => (group = null)}>{t('All')}</button>
					{#each groups as g (g.id)}
						<button class="chip {group === g.id ? 'chip-on' : ''}" onclick={() => (group = g.id)} ondblclick={() => renameGroup(g)} title={t('Double-click to rename')}>{g.name} <span class="font-mono text-[10px] opacity-70">{g.members.length}</span></button>
					{/each}
					<button class="chip" onclick={newGroup} aria-label={t('New group')}><Plus size={13} />{t('Group')}</button>
				</div>
				{#if group !== null}
					{@const g = groups.find((x) => x.id === group)}
					{#if g}
						<div class="flex gap-1 text-xs">
							<button class="link" onclick={() => mailTo(shown)}>{t('Email this group')}</button>
							<span class="text-zinc-400">·</span>
							<button class="link" onclick={() => renameGroup(g)}>{t('Rename')}</button>
							<span class="text-zinc-400">·</span>
							<button class="text-red-600 hover:underline dark:text-red-400" onclick={() => deleteGroup(g)}>{t('Delete group')}</button>
						</div>
					{/if}
				{/if}
			</div>
			{#if selected.size}
				<div class="flex items-center gap-1 border-b border-zinc-200 bg-orange-50 px-3 py-1.5 text-[13px] dark:border-zinc-800/80 dark:bg-orange-500/10">
					<span class="font-semibold">{t('{n} selected', { n: selected.size })}</span>
					<div class="ml-auto flex">
						<button class="icon-btn" onclick={() => mailTo(contacts.filter((c) => selected.has(c.id)))} title={t('Write email')} aria-label={t('Write email')}><Mail size={15} /></button>
						<button class="icon-btn" onclick={newGroup} title={t('New group from selection')} aria-label={t('New group from selection')}><Users size={15} /></button>
						<button class="icon-btn text-red-600" onclick={() => remove([...selected])} title={t('Delete')} aria-label={t('Delete')}><Trash2 size={15} /></button>
						<button class="icon-btn" onclick={() => (selected = new Set())} aria-label={t('Clear selection')}><X size={15} /></button>
					</div>
				</div>
			{/if}
			<ul class="min-h-0 flex-1 overflow-y-auto" aria-busy={loading}>
				{#if loading && !contacts.length}
					{#each Array(6) as _, i (i)}<li class="flex gap-3 px-4 py-3"><div class="skeleton h-9 w-9 rounded-full"></div><div class="flex-1 space-y-2"><div class="skeleton h-3 w-1/2"></div><div class="skeleton h-3 w-2/3"></div></div></li>{/each}
				{:else}
					{#each shown as c, i (c.id)}
						{@const letter = (c.name || c.emails[0] || '#')[0].toUpperCase()}
						{#if i === 0 || (shown[i - 1].name || shown[i - 1].emails[0] || '#')[0].toUpperCase() !== letter}
							<li class="sticky top-0 bg-zinc-50/95 px-4 py-0.5 text-[11px] font-semibold text-zinc-500 dark:bg-obsidian-925/95" aria-hidden="true">{letter}</li>
						{/if}
						<li class="group flex items-center gap-3 px-3 py-2 {current?.id === c.id ? 'bg-orange-50 dark:bg-orange-500/10' : 'hover:bg-zinc-50 dark:hover:bg-zinc-900/60'}">
							<div class="relative h-9 w-9 shrink-0">
								<div class={selected.size || selected.has(c.id) ? 'invisible' : 'group-hover:invisible'}><Avatar addr={{ name: c.name, email: c.emails[0] ?? c.name }} /></div>
								<input type="checkbox" class="checkbox absolute inset-0 m-auto {selected.size || selected.has(c.id) ? '' : 'invisible group-hover:visible'}" checked={selected.has(c.id)} onchange={() => toggle(c.id)} aria-label={t('Select {who}', { who: c.name || c.emails[0] })} />
							</div>
							<button class="min-w-0 flex-1 text-left" onclick={() => ((current = c), (editing = null))}>
								<span class="block truncate text-[13.5px] font-medium">{c.name || c.emails[0]}</span>
								<span class="block truncate text-xs text-zinc-500">{c.name ? c.emails[0] ?? '' : c.org ?? ''}</span>
							</button>
						</li>
					{:else}
						<li class="p-8 text-center text-sm text-zinc-500">{q ? t('No contacts match your search.') : t('No contacts yet.')}</li>
					{/each}
				{/if}
			</ul>
		</section>

		<!-- detail / edit -->
		<section class="min-w-0 flex-1 overflow-y-auto {detailOpen ? 'block' : 'hidden md:block'}" aria-label={t('Contact details')}>
			{#if editing}
				<form class="mx-auto max-w-xl space-y-4 p-4 sm:p-6" onsubmit={save}>
					<div class="flex items-center gap-2">
						<button type="button" class="icon-btn md:hidden" onclick={() => (editing = null)} aria-label={t('Back')}><ArrowLeft size={18} /></button>
						<h2 class="text-lg font-semibold">{editing.id ? t('Edit contact') : t('New contact')}</h2>
					</div>
					<div>
						<label class="label" for="c-name">{t('Name')}</label>
						<input id="c-name" class="input" bind:value={editing.name} autocomplete="off" />
					</div>
					<fieldset class="space-y-2">
						<legend class="label">{t('Email addresses')}</legend>
						{#each editing.emails as _, i (i)}
							<div class="flex gap-2">
								<input class="input" type="email" bind:value={editing.emails[i]} aria-label={t('Email address')} />
								<button type="button" class="icon-btn" onclick={() => editing && (editing.emails = editing.emails.filter((_, j) => j !== i))} aria-label={t('Remove')}><X size={15} /></button>
							</div>
						{/each}
						<button type="button" class="link text-xs" onclick={() => editing && (editing.emails = [...editing.emails, ''])}>+ {t('Add email')}</button>
					</fieldset>
					<fieldset class="space-y-2">
						<legend class="label">{t('Phone numbers')}</legend>
						{#each editing.phones as _, i (i)}
							<div class="flex gap-2">
								<input class="input" type="tel" bind:value={editing.phones[i]} aria-label={t('Phone')} />
								<button type="button" class="icon-btn" onclick={() => editing && (editing.phones = editing.phones.filter((_, j) => j !== i))} aria-label={t('Remove')}><X size={15} /></button>
							</div>
						{/each}
						<button type="button" class="link text-xs" onclick={() => editing && (editing.phones = [...editing.phones, ''])}>+ {t('Add phone')}</button>
					</fieldset>
					<div>
						<label class="label" for="c-org">{t('Organization')}</label>
						<input id="c-org" class="input" value={editing.org ?? ''} oninput={(e) => editing && (editing.org = e.currentTarget.value)} />
					</div>
					<div>
						<label class="label" for="c-note">{t('Note')}</label>
						<textarea id="c-note" class="textarea" rows="3" value={editing.note ?? ''} oninput={(e) => editing && (editing.note = e.currentTarget.value)}></textarea>
					</div>
					{#if groups.length}
						<fieldset>
							<legend class="label">{t('Groups')}</legend>
							<div class="flex flex-wrap gap-3">
								{#each groups as g (g.id)}
									<label class="flex items-center gap-1.5 text-[13px]">
										<input type="checkbox" class="checkbox" checked={editing.groups.includes(g.id)} onchange={(e) => editing && (editing.groups = e.currentTarget.checked ? [...editing.groups, g.id] : editing.groups.filter((x) => x !== g.id))} />{g.name}
									</label>
								{/each}
							</div>
						</fieldset>
					{/if}
					<div class="flex gap-2 pt-2">
						<button class="btn btn-primary" disabled={saving}>{t('Save')}</button>
						<button type="button" class="btn" onclick={() => (editing = null)}>{t('Cancel')}</button>
					</div>
				</form>
			{:else if current}
				{@const c = current}
				<div class="mx-auto max-w-xl p-4 sm:p-6">
					<button class="icon-btn mb-2 md:hidden" onclick={() => (current = null)} aria-label={t('Back')}><ArrowLeft size={18} /></button>
					<div class="flex items-center gap-4">
						<Avatar addr={{ name: c.name, email: c.emails[0] ?? c.name }} size={48} />
						<div class="min-w-0">
							<h2 class="truncate text-xl font-semibold">{c.name || c.emails[0]}</h2>
							{#if c.org}<p class="text-sm text-zinc-500">{c.org}</p>{/if}
						</div>
					</div>
					<div class="mt-4 flex flex-wrap gap-2">
						{#if c.emails[0]}<button class="btn btn-primary" onclick={() => mailTo([c])}><Mail size={15} />{t('Write email')}</button>{/if}
						<button class="btn" onclick={() => startEdit(c)}><Pencil size={15} />{t('Edit')}</button>
						<button class="btn text-red-600 dark:text-red-400" onclick={() => remove([c.id])}><Trash2 size={15} />{t('Delete')}</button>
					</div>
					<dl class="card mt-6 divide-y divide-zinc-100 dark:divide-zinc-800">
						{#each c.emails as e (e)}
							<div class="flex items-center gap-3 px-4 py-3"><dt class="sr-only">{t('Email')}</dt><Mail size={16} class="text-zinc-400" aria-hidden="true" /><dd class="min-w-0 flex-1 truncate"><button class="link" onclick={() => app.compose({ to: [{ name: c.name || null, email: e }] })}>{e}</button></dd></div>
						{/each}
						{#each c.phones as p (p)}
							<div class="flex items-center gap-3 px-4 py-3"><dt class="sr-only">{t('Phone')}</dt><Phone size={16} class="text-zinc-400" aria-hidden="true" /><dd><a class="link" href={`tel:${p.replace(/[^+\d]/g, '')}`}>{p}</a></dd></div>
						{/each}
						{#if c.org}<div class="flex items-center gap-3 px-4 py-3"><dt class="sr-only">{t('Organization')}</dt><Building2 size={16} class="text-zinc-400" aria-hidden="true" /><dd>{c.org}</dd></div>{/if}
						{#if c.groups.length}<div class="flex items-center gap-3 px-4 py-3"><dt class="sr-only">{t('Groups')}</dt><Tag size={16} class="text-zinc-400" aria-hidden="true" /><dd class="flex flex-wrap gap-1">{#each c.groups as gid (gid)}<span class="pill pill-zinc">{groups.find((g) => g.id === gid)?.name ?? gid}</span>{/each}</dd></div>{/if}
						{#if c.note}<div class="flex gap-3 px-4 py-3"><dt class="sr-only">{t('Note')}</dt><StickyNote size={16} class="mt-0.5 text-zinc-400" aria-hidden="true" /><dd class="whitespace-pre-wrap">{c.note}</dd></div>{/if}
					</dl>
				</div>
			{:else}
				<div class="flex h-full flex-col items-center justify-center gap-3 text-zinc-400">
					<Users size={52} strokeWidth={1} aria-hidden="true" />
					<p class="text-sm">{t('Select a contact')}</p>
				</div>
			{/if}
		</section>
	</div>
</Shell>
