<script lang="ts">
	// After the first remote host the database must restart once (listen address / TLS). Admins choose restart now,
	// 01:00 WIB or later; tenants are told the administrator applies it.
	import { t, i18n } from '#lib/i18n.svelte.ts';
	import { api } from '#lib/api.ts';
	import { session } from '#lib/session.svelte.ts';
	import { toasts } from '#lib/ui.svelte.ts';
	import type { DbEngine, DbRestartWhen } from '#lib/types.ts';
	import RestartDialog from './RestartDialog.svelte';

	let open = $state(false);
	let engine = $state<DbEngine>('mariadb');

	/** call with the API answer's `restart_required` */
	export function ask(e: DbEngine, required: boolean | undefined) {
		if (!required) return;
		if (!session.isAdmin) {
			toasts.info(t('Remote connections start working after the administrator restarts the database server.'));
			return;
		}
		engine = e;
		open = true;
	}
	async function choose(w: DbRestartWhen) {
		if (w === 'none') {
			toasts.info(t('Remote connections start working after the next restart (Database → Remote access).'));
			return;
		}
		try {
			const r = await api.databases.restart(engine, w);
			if (w === 'now') toasts.ok(t('{engine} restarted', { engine: engine === 'mariadb' ? 'MariaDB' : 'PostgreSQL' }));
			else toasts.ok(t('Restart scheduled at {at}', { at: r.scheduled_at ? new Date(r.scheduled_at * 1000).toLocaleString(i18n.locale) : '01:00 WIB' }));
		} catch (e) {
			toasts.error(e);
		}
	}
</script>

<RestartDialog bind:open title={t('Restart needed for remote access')} restart={['bind-address', 'ssl']} onchoose={choose} />
