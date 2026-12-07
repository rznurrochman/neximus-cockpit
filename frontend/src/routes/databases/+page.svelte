<script lang="ts">
	import DataTable, { type Col, type Filter, type BulkAction } from '#lib/components/DataTable.svelte';
	import { runBulk, jobStep } from '#lib/bulk.svelte.ts';
	import { t } from '#lib/i18n.svelte.ts';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.ts';
	import { toasts, dialogs, runJob } from '#lib/ui.svelte.ts';
	import type { Database, DbEngine, DbEngineInfo } from '#lib/types.ts';
	import { session } from '#lib/session.svelte.ts';
	import { bytes, day } from '#lib/format.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Empty from '#lib/components/Empty.svelte';
	import CopyButton from '#lib/components/CopyButton.svelte';
	import OwnerSelect from '#lib/components/OwnerSelect.svelte';
	import RoleBadge from '#lib/components/share/RoleBadge.svelte';
	import TransferDialog, { type TransferItem } from '#lib/components/share/TransferDialog.svelte';
	import { allowed, isShared, sharedFilter } from '#lib/access.ts';
	import { Plus, Database as DbIcon, Trash2, Download, Upload, TerminalSquare, Users, RefreshCw, ArrowRightLeft } from '@lucide/svelte';
	let transferItems = $state<TransferItem[]>([]);
	let transferOpen = $state(false);
	const noRole = (need: 'manager' | 'owner') => (d: Database) => (allowed(d, need) ? null : t('your role does not allow this'));

	let dbs = $state<Database[] | null>(null);
	let engines = $state<DbEngineInfo[]>([]);
	let dbOpen = $state(false);
	let secret = $state<{ title: string; user: string; password: string } | null>(null);
	let secretOpen = $state(false);
	let fileInput: HTMLInputElement | undefined = $state();
	let importTarget = $state<Database | null>(null);

	let fd = $state({ engine: 'mariadb' as DbEngine, name: '', createUser: true, username: '', password: '', owner_id: undefined as number | undefined });

	async function load() {
		try {
			dbs = await api.databases.list();
		} catch (e) {
			toasts.error(e);
			dbs ??= [];
		}
	}
	onMount(() => {
		load();
		api.databases.engines().then((e) => {
			engines = e;
			const first = e.find((x) => x.installed);
			if (first) fd.engine = first.engine;
		}).catch(() => {});
	});

	const label = (e: DbEngine) => (e === 'mariadb' ? 'MariaDB' : t('PostgreSQL'));

	function startDb() {
		fd = { ...fd, name: '', username: '', password: '', createUser: true, owner_id: undefined };
		dbOpen = true;
	}
	async function createDb(e: SubmitEvent) {
		e.preventDefault();
		try {
			const r = await api.databases.create({
				engine: fd.engine,
				name: fd.name.trim(),
				user: fd.createUser ? { username: (fd.username || fd.name).trim(), password: fd.password || undefined } : undefined,
				owner_id: fd.owner_id
			});
			dbOpen = false;
			toasts.ok(t("Database {name} created", { name: r.database.name }));
			if (r.user && r.password) {
				secret = { title: t('Database user created'), user: r.user.username, password: r.password };
				secretOpen = true;
			}
			load();
		} catch (err) {
			toasts.error(err);
		}
	}
	async function removeDb(d: Database) {
		if (!(await dialogs.confirm({ title: t("Drop {name}?", { name: d.name }), body: t('All tables and data are deleted. Make a backup first if unsure.'), confirm: t('Drop database'), danger: true }))) return;
		try {
			await api.databases.remove(d.id);
			toasts.ok(t('Database dropped'));
			load();
		} catch (e) {
			toasts.error(e);
		}
	}
	function pickImport(d: Database) {
		importTarget = d;
		fileInput?.click();
	}
	async function doImport(e: Event) {
		const file = (e.target as HTMLInputElement).files?.[0];
		(e.target as HTMLInputElement).value = '';
		if (!file || !importTarget) return;
		const d = importTarget;
		if (!(await dialogs.confirm({ title: t("Import into {name}?", { name: d.name }), body: t("{name} ({v}) is run against the database.", { name: file.name, v: bytes(file.size) }), confirm: t('Import') }))) return;
		toasts.info(t('Uploading…'));
		await runJob(() => api.databases.importFile(d.id, file), t("Import into {name}", { name: d.name }));
		load();
	}


	const engineFilter = <X extends { engine: DbEngine }>(): Filter<X> => ({
		key: 'engine',
		label: t('Engine'),
		options: [
			{ value: 'mariadb', label: 'MariaDB', test: (x) => x.engine === 'mariadb' },
			{ value: 'postgres', label: t('PostgreSQL'), test: (x) => x.engine !== 'mariadb' }
		]
	});
	const dbColumns: Col<Database>[] = [
		{ key: 'name', label: t('Name'), sort: (d) => d.name },
		{ key: 'engine', label: t('Engine'), sort: (d) => d.engine },
		{ key: 'size', label: t('Size'), sort: (d) => d.size_bytes },
		{ key: 'users', label: t('Users'), sort: (d) => d.users.length },
		{ key: 'owner', label: t('Owner'), sort: (d) => d.owner },
		{ key: 'created', label: t('Created'), sort: (d) => d.created_at },
		{ key: 'actions', label: '' }
	];
	const dbFilters: Filter<Database>[] = $derived([...((dbs ?? []).some((d) => isShared(d)) ? [sharedFilter<Database>()] : []), engineFilter<Database>()]);
	const dbBulk: BulkAction<Database>[] = [
		...(session.isAdmin
			? [
					{
						label: t('Transfer owner'),
						icon: ArrowRightLeft,
						run: (rows: Database[]) => {
							transferItems = rows.map((d) => ({ type: 'database' as const, id: d.id, name: d.name, owner: d.owner, owner_id: d.owner_id }));
							transferOpen = true;
						}
					}
				]
			: []),
		{
			label: t('Backup'),
			icon: Download,
			danger: false,
			run: (rows) => runBulk(rows, { label: t('Backup'), name: (d) => d.name, skip: noRole('manager'), run: (d) => jobStep(() => api.databases.backup(d.id), t('Backup {name}', { name: d.name })) })
		},
		{
			label: t('Delete'),
			icon: Trash2,
			danger: true,
			run: async (rows) => {
				await runBulk(rows, { label: t('Delete'), name: (d) => d.name, confirm: true, skip: noRole('owner'), run: (d) => api.databases.remove(d.id) });
				load();
			}
		}
	];
</script>

<svelte:head><title>{t("Databases · Cockpit")}</title></svelte:head>

<input type="file" class="hidden" accept=".sql,.gz,.sql.gz" bind:this={fileInput} onchange={doImport} />

<PageHeader title={t("Databases")} subtitle={t("MariaDB and PostgreSQL")}>
	{#snippet actions()}
		<button class="btn btn-ghost btn-icon" onclick={load} title={t("Refresh")}><RefreshCw size={15} /></button>
		<a class="btn" href="/databases/users"><Users size={15} /> {t("Users")}</a>
		<button class="btn btn-primary" disabled={session.readOnly} onclick={startDb}><Plus size={15} /> {t("New database")}</button>
	{/snippet}
</PageHeader>

{#if engines.length}
	<div class="mb-3 flex flex-wrap gap-2">
		{#each engines as e (e.engine)}
			<span class="pill {e.running ? 'pill-green' : e.installed ? 'pill-amber' : 'pill-zinc'} pill-dot">{label(e.engine)} {e.version ?? ''} · {e.running ? 'running' : e.installed ? 'stopped' : t('not installed')}</span>
		{/each}
	</div>
{/if}

<div class="card">
		<DataTable
			key="databases"
			rows={dbs}
			rowId={(d) => d.id}
			columns={dbColumns}
			filters={dbFilters}
			bulk={dbBulk}
			search={(d) => [d.name, d.owner, d.note, ...d.users.map((u) => u.username)]}
			placeholder={t("Search name, user, owner")}
		>
			{#snippet empty()}
				<Empty icon={DbIcon} title={t("No databases")} text={t("Create a database with its own user in one step.")}>
					<button class="btn btn-primary" onclick={startDb}><Plus size={15} /> {t("New database")}</button>
				</Empty>
			{/snippet}
			{#snippet row(d)}
				<td data-label={t("Name")}><a href="/databases/{d.id}" class="font-medium link mono">{d.name}</a><RoleBadge item={d} owner={d.owner} compact /></td>
				<td data-label={t("Engine")}><span class="pill {d.engine === 'mariadb' ? 'pill-blue' : 'pill-violet'}">{label(d.engine)}</span></td>
				<td data-label={t("Size")}>{bytes(d.size_bytes)}</td>
				<td data-label={t("Users")} class="text-xs">{d.users.map((u) => u.username).join(', ') || '—'}</td>
				<td data-label={t("Owner")} class="muted">{d.owner}</td>
				<td data-label={t("Created")} class="muted">{day(d.created_at)}</td>
				<td class="cell-actions text-right whitespace-nowrap">
					<a class="btn btn-ghost btn-icon btn-sm" href="/databases/{d.id}" title={t("SQL console")}><TerminalSquare size={14} /></a>
					{#if allowed(d, 'manager')}
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Backup")} onclick={() => runJob(() => api.databases.backup(d.id), t("Backup {name}", { name: d.name }))}><Download size={14} /></button>
						<button class="btn btn-ghost btn-icon btn-sm" title={t("Import .sql")} onclick={() => pickImport(d)}><Upload size={14} /></button>
					{/if}
					{#if allowed(d, 'owner')}<button class="btn btn-ghost btn-icon btn-sm" title={t("Drop")} onclick={() => removeDb(d)}><Trash2 size={14} /></button>{/if}
				</td>
			{/snippet}
		</DataTable>
</div>

<Modal bind:open={dbOpen} title={t("New database")}>
	<form id="dbf" class="space-y-4" onsubmit={createDb}>
		<div class="grid grid-cols-2 gap-3">
			<div>
				<label class="label" for="en">{t("Engine")}</label>
				<select id="en" class="select" bind:value={fd.engine}>
					<option value="mariadb">{t("MariaDB")}</option>
					<option value="postgres">{t("PostgreSQL")}</option>
				</select>
			</div>
			<div>
				<label class="label" for="dn">{t("Database name")}</label>
				<input id="dn" class="input mono" bind:value={fd.name} pattern="[A-Za-z][A-Za-z0-9_]*" maxlength="48" required />
			</div>
		</div>
		<label class="flex items-center gap-2 text-[13px]"><input type="checkbox" class="checkbox" bind:checked={fd.createUser} /> {t("Create a user with full access")}</label>
		{#if fd.createUser}
			<div class="grid grid-cols-2 gap-3">
				<div><label class="label" for="du">{t("Username")}</label><input id="du" class="input mono" bind:value={fd.username} placeholder={fd.name || t('same as database')} /></div>
				<div><label class="label" for="dp">{t("Password")}</label><input id="dp" class="input mono" type="text" bind:value={fd.password} placeholder={t("generate")} autocomplete="off" /></div>
			</div>
		{/if}
		<OwnerSelect bind:value={fd.owner_id} />
	</form>
	{#snippet footer()}
		<button class="btn" onclick={() => (dbOpen = false)}>{t("Cancel")}</button>
		<button class="btn btn-primary" form="dbf">{t("Create")}</button>
	{/snippet}
</Modal>

<Modal bind:open={secretOpen} title={secret?.title ?? ''} size="sm">
	{#if secret}
		<div class="space-y-3 text-[13px]">
			<div><div class="label">{t("Username")}</div><div class="flex items-center gap-1"><span class="code">{secret.user}</span><CopyButton text={secret.user} /></div></div>
			<div><div class="label">{t("Password")}</div><div class="flex items-center gap-1"><span class="code break-all">{secret.password}</span><CopyButton text={secret.password} /></div></div>
			<p class="text-xs muted">{t("Host: localhost (127.0.0.1)")}</p>
		</div>
	{/if}
	{#snippet footer()}<button class="btn btn-primary" onclick={() => (secretOpen = false)}>{t("Done")}</button>{/snippet}
</Modal>

<TransferDialog bind:open={transferOpen} items={transferItems} ondone={load} />
