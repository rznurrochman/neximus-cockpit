<script lang="ts">
	// How to reach a database user from another machine: host, port, user, SSL, the CA download and ready-made
	// connection strings (mysql/psql CLI, PHP PDO, DBeaver).
	import { t } from '#lib/i18n.svelte.ts';
	import type { DbEngine, DbUser } from '#lib/types.ts';
	import CopyButton from '../CopyButton.svelte';
	import { downloadCa } from './ca.ts';
	import { Download, ShieldCheck } from '@lucide/svelte';

	let { user, engine, database = '' }: { user: Pick<DbUser, 'username' | 'connection'> & { username: string }; engine: DbEngine; database?: string } = $props();

	const host = $derived(user.connection?.host || (typeof location !== 'undefined' ? location.hostname : 'SERVER'));
	const port = $derived(user.connection?.port || (engine === 'mariadb' ? 3306 : 5432));
	const ca = $derived(`cockpit-${engine}-ca.pem`);
	const db = $derived(database || (engine === 'mariadb' ? 'DATABASE' : 'DATABASE'));
	let tab = $state<'cli' | 'php' | 'dbeaver'>('cli');

	const cli = $derived(
		engine === 'mariadb'
			? `mysql -h ${host} -P ${port} -u ${user.username} -p --ssl --ssl-ca=${ca} ${db}`
			: `psql "host=${host} port=${port} user=${user.username} dbname=${db} sslmode=verify-ca sslrootcert=${ca}"`
	);
	const php = $derived(
		engine === 'mariadb'
			? `$pdo = new PDO('mysql:host=${host};port=${port};dbname=${db};charset=utf8mb4', '${user.username}', $password, [\n    PDO::MYSQL_ATTR_SSL_CA => '/path/to/${ca}',\n]);`
			: `$pdo = new PDO('pgsql:host=${host};port=${port};dbname=${db};sslmode=verify-ca;sslrootcert=/path/to/${ca}', '${user.username}', $password);`
	);
	const dbeaver = $derived(
		[
			`${t('Main')}: Host = ${host}, Port = ${port}, ${t('Database')} = ${db}, ${t('Username')} = ${user.username}`,
			engine === 'mariadb'
				? `SSL: ✔ Use SSL, ✔ Require SSL, CA Certificate = ${ca}`
				: `SSL: ✔ Use SSL, SSL mode = verify-ca, Root certificate = ${ca}`
		].join('\n')
	);
	const shown = $derived(tab === 'cli' ? cli : tab === 'php' ? php : dbeaver);
</script>

<div class="space-y-3 rounded-lg border border-zinc-200 p-3 text-[13px] dark:border-zinc-800">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex items-center gap-1.5 font-medium"><ShieldCheck size={14} class="text-emerald-500" /> {t('Remote connection')}</div>
		<button type="button" class="btn btn-sm" onclick={() => downloadCa(engine)}><Download size={13} /> {t('Download CA')}</button>
	</div>
	<div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
		<div><div class="label">{t('Host')}</div><div class="flex items-center gap-1"><span class="mono truncate">{host}</span><CopyButton text={host} /></div></div>
		<div><div class="label">{t('Port')}</div><span class="mono">{port}</span></div>
		<div><div class="label">{t('User')}</div><span class="mono truncate">{user.username}</span></div>
		<div><div class="label">SSL</div><span class="pill pill-green">{t('required')}</span></div>
	</div>
	<div>
		<div class="mtabs mb-2 w-fit">
			<button type="button" class="mtab {tab === 'cli' ? 'mtab-active' : ''}" onclick={() => (tab = 'cli')}>{engine === 'mariadb' ? 'mysql' : 'psql'}</button>
			<button type="button" class="mtab {tab === 'php' ? 'mtab-active' : ''}" onclick={() => (tab = 'php')}>PHP PDO</button>
			<button type="button" class="mtab {tab === 'dbeaver' ? 'mtab-active' : ''}" onclick={() => (tab = 'dbeaver')}>DBeaver</button>
		</div>
		<div class="relative">
			<pre class="code overflow-x-auto pr-9 text-xs whitespace-pre-wrap">{shown}</pre>
			<span class="absolute top-1 right-1"><CopyButton text={shown} /></span>
		</div>
	</div>
</div>
