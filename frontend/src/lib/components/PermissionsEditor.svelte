<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import type { Permissions } from '#lib/types.ts';
	import Toggle from './Toggle.svelte';

	let { value = $bindable() }: { value: Permissions } = $props();

	const flags: [keyof Permissions, string, string][] = [
		['can_manage_web_hosting', t('Web hosting'), t('Static & PHP websites')],
		['can_manage_proxy_ssl', t('Proxy & SSL'), t('Reverse proxy, certificates, Cloudflare')],
		['can_manage_dbms', t('Databases'), t('MariaDB / PostgreSQL + SQL console')],
		['can_db_remote', t('Database remote access'), t('Allow IP-whitelisted remote hosts on own database users')],
		['can_manage_ftp', 'FTP', t('Pure-FTPd accounts')],
		['can_manage_files', t('File manager'), t('Files in their home')],
		['can_manage_docker', t('Docker'), t('Containers, stacks, images')],
		['can_use_terminal', t('Terminal'), t('Shell as their Linux user')],
		['can_manage_cron', t('Cron jobs'), ''],
		['can_manage_backups', t('Backups'), ''],
		['can_manage_mail', 'Mail', t('Mail domains and mailboxes')]
	];
	const quotas: [keyof Permissions, string, number?][] = [
		['max_websites', t('Websites + proxy hosts')],
		['max_databases', t('Databases')],
		['max_ftp_accounts', t('FTP accounts')],
		['max_containers', t('Containers')],
		['max_mail_domains', t('Mail domains')],
		['max_db_remote_hosts', t('DB remote hosts')],
		['max_monitors', t('Uptime monitors')],
		['max_apps', t('App sites (Node.js/Python/Go)')],
		['disk_quota_mb', t('Disk (MB)')],
		['docker_cpu_limit', t('CPUs per container'), 0.1],
		['docker_mem_limit_mb', t('RAM per container (MB)')]
	];
</script>

<div class="space-y-5">
	<div>
		<div class="mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Features")}</div>
		<div class="grid gap-3 sm:grid-cols-2">
			{#each flags as [k, l, h] (k)}
				<Toggle checked={!!value[k]} onchange={(v) => ((value as Record<string, unknown>)[k] = v)} label={l} hint={h} />
			{/each}
		</div>
	</div>
	<div>
		<div class="mb-2 text-xs font-semibold tracking-wide uppercase muted">{t("Quotas")} <span class="font-normal normal-case">{t("(0 = unlimited)")}</span></div>
		<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
			{#each quotas as [k, l, step] (k)}
				<div><label class="label" for="q-{k}">{l}</label><input id="q-{k}" class="input" type="number" min="0" step={step ?? 1} value={(value[k] as number | undefined) ?? 0} oninput={(e) => ((value as Record<string, unknown>)[k] = Number(e.currentTarget.value))} /></div>
			{/each}
		</div>
	</div>
</div>
