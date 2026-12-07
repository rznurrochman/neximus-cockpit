import type { Permissions } from './types';

export function defaultPermissions(): Permissions {
	return {
		can_manage_web_hosting: true,
		can_manage_ftp: true,
		can_manage_dbms: true,
		can_manage_docker: false,
		can_manage_proxy_ssl: true,
		can_manage_files: true,
		can_use_terminal: false,
		can_manage_cron: true,
		can_manage_backups: true,
		can_manage_mail: false,
		can_db_remote: false,
		max_websites: 5,
		max_databases: 5,
		max_ftp_accounts: 5,
		max_containers: 5,
		max_mail_domains: 0,
		docker_cpu_limit: 1,
		docker_mem_limit_mb: 1024,
		disk_quota_mb: 10240,
		max_db_remote_hosts: 3,
		max_monitors: 10,
		max_apps: 3
	};
}
