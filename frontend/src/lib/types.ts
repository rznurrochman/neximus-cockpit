// Shapes from docs/API.md.

export type Permissions = {
	can_manage_web_hosting: boolean;
	can_manage_ftp: boolean;
	can_manage_dbms: boolean;
	can_manage_docker: boolean;
	can_manage_proxy_ssl: boolean;
	can_manage_files: boolean;
	can_use_terminal: boolean;
	can_manage_cron: boolean;
	can_manage_backups: boolean;
	can_manage_mail: boolean;
	/** may add remote (IP whitelisted) hosts to own database users */
	can_db_remote?: boolean;
	max_websites: number;
	max_databases: number;
	max_ftp_accounts: number;
	max_containers: number;
	max_mail_domains: number;
	docker_cpu_limit: number;
	docker_mem_limit_mb: number;
	disk_quota_mb: number;
	/** remote hosts over all own database users (0 = unlimited) */
	max_db_remote_hosts?: number;
	/** manual uptime monitors (phase 12 F2), 0 = unlimited */
	max_monitors?: number;
	/** app sites (phase 12 F9), 0 = unlimited */
	max_apps?: number;
};

export type FeatureKey = Extract<keyof Permissions, `can_${string}`>;

export type User = {
	id: number;
	username: string;
	email: string | null;
	role: 'admin' | 'user';
	active: boolean;
	totp_enabled: boolean;
	created_at: number;
	last_login_at: number | null;
	permissions: Permissions;
};

export type Usage = {
	websites: number;
	databases: number;
	ftp_accounts: number;
	containers: number;
	mail_domains: number;
	disk_mb: number;
};

/** phase 9: what the caller may do with a resource (absent on older servers = owner/admin as before) */
export type Access = 'admin' | 'owner' | 'manager' | 'operator' | 'viewer';
export type ShareRole = 'viewer' | 'operator' | 'manager';
export type ResourceType = 'website' | 'proxy' | 'stack' | 'container' | 'database' | 'mail_domain';
export type Share = {
	share_id: number;
	/** some answers use `id` */
	id?: number;
	user_id: number;
	username: string;
	role: ShareRole;
	active?: boolean;
	inactive_reason?: string | null;
	granted_by?: string | null;
	created_at?: number;
};
export type Shareable = { access?: Access; shared_with?: Share[] };
export type SharedResource = { share_id?: number; id?: number; resource_type: ResourceType; resource_id: number | string; name: string; owner: string; role: ShareRole; href?: string | null; active?: boolean; inactive_reason?: string | null };
export type UserShare = SharedResource & { share_id: number; id?: number; created_at?: number };
export type TransferCheck = { level: 'ok' | 'warn' | 'error'; message: string };
export type TransferPreflight = {
	ok: boolean;
	checks: TransferCheck[];
	moves: { what: string; from: string; to: string }[];
	needs_restart: boolean;
	restart_reason: string | null;
	linked: { ftp?: unknown[]; cron?: unknown[]; certificates?: unknown[]; backups?: number; db_users?: unknown[] };
};
export type TransferOptions = {
	move_ftp: boolean;
	move_cron: boolean;
	move_backups: boolean;
	move_db_users: boolean;
	move_certificates: boolean;
	keep_old_owner_as: 'none' | ShareRole;
	allow_restart: boolean;
};

export type Owned = { id: number; owner_id: number; owner: string } & Shareable;

export type PhpSettings = {
	upload_max_mb: number;
	memory_limit_mb: number;
	max_execution_time: number;
	max_children: number;
	display_errors: boolean;
	open_basedir: boolean;
	/** phase 5: per-site overrides */
	max_input_vars?: number;
	timezone?: string | null;
	/** curated php.ini keys → value (php_admin_value/flag in the pool) */
	custom?: Record<string, string>;
};

export type Preset = 'none' | 'spa' | 'laravel' | 'wordpress' | 'codeigniter' | 'drupal' | 'joomla';

export type Website = Owned & {
	name: string;
	/** phase 12 F9: 'app' = Node.js/Python/Go app behind nginx */
	kind: 'static' | 'php' | 'app';
	/** phase 12 F9: app settings (kind 'app' only) */
	app?: AppSettings | null;
	/** phase 12 F8: id of the production site this one is a staging copy of */
	staging_of?: number | null;
	/** phase 12 F8/F10: nginx hardening flags */
	hardening?: SiteHardening;
	/** phase 12 F9: job installing a missing runtime before the app is written (create answer) */
	runtime_job_id?: string;
	domains: string[];
	web_root: string;
	php_version: string | null;
	preset: Preset;
	php: PhpSettings;
	cert_id: number | null;
	cert_name: string | null;
	force_https: boolean;
	http2: boolean;
	hsts: boolean;
	rewrite: string;
	client_max_body_mb: number | null;
	enabled: boolean;
	source: 'panel' | 'aapanel';
	path: string;
	created_at: number;
	updated_at: number;
	job_id?: string;
	waf?: WafSite;
	/** phase 8: web engine behind nginx (absent on older servers = nginx) */
	engine?: WebEngineName;
	/** LSCache (OpenLiteSpeed only) */
	lscache?: boolean;
};

export type ProxyHost = Owned & {
	name: string;
	domains: string[];
	target_kind: 'port' | 'container';
	scheme: 'http' | 'https';
	upstream_host: string;
	upstream_port: number;
	container_name: string | null;
	container_port: number | null;
	websocket: boolean;
	block_exploits: boolean;
	streaming?: boolean;
	read_timeout?: number | null;
	cert_id: number | null;
	cert_name: string | null;
	force_https: boolean;
	http2: boolean;
	hsts: boolean;
	client_max_body_mb: number | null;
	cf_config_id: number | null;
	cf_proxied: boolean;
	enabled: boolean;
	source: string;
	created_at: number;
	updated_at: number;
	job_id?: string;
	waf?: WafSite;
};

export type ProxyTarget = {
	container: string;
	owner: string;
	ports: { private: number; public: number | null; ip: string | null }[];
	ip: string | null;
};

export type Certificate = Owned & {
	name: string;
	domains: string[];
	kind: 'letsencrypt' | 'custom';
	challenge: 'http01' | 'dns01' | null;
	cf_config_id: number | null;
	expires_at: number | null;
	status: 'pending' | 'valid' | 'expired' | 'error';
	last_error: string | null;
	auto_renew: boolean;
	used_by: { type: 'website' | 'proxy'; id: number; name: string }[];
	/** host names of the sites/proxies using it that it does not cover (wrong name) */
	uncovered?: string[];
};

export type CloudflareConfig = Owned & {
	label: string;
	account_id: string | null;
	created_at: number;
	token_hint: string;
};

export type CfZone = { id: string; name: string; status: string; name_servers: string[] };
export type CfRecord = {
	id: string;
	type: string;
	name: string;
	content: string;
	proxied: boolean;
	ttl: number;
	comment: string | null;
};

export type DbEngine = 'mariadb' | 'postgres';
export type DbPrivileges = 'all' | 'readwrite' | 'readonly' | 'custom';

export type Database = Owned & {
	engine: DbEngine;
	name: string;
	note: string | null;
	size_bytes: number | null;
	users: { id: number; username: string; privileges: DbPrivileges }[];
	created_at: number;
};

export type DbGrantRow = { db_user_id: number; username: string; privileges: DbPrivileges | null; custom: string[] };
export type DbGrant = { database_id: number; database: string; privileges: DbPrivileges; custom?: string[] };
export type DbLimits = {
	max_user_connections: number;
	max_queries_per_hour: number;
	max_updates_per_hour: number;
	max_connections_per_hour: number;
};
export type DbRemoteHost = { host: string; note: string | null; created_at: number };
export type DbUser = Owned & {
	engine: DbEngine;
	username: string;
	host: string;
	locked?: boolean;
	remote_hosts?: DbRemoteHost[];
	limits?: DbLimits;
	grants: DbGrant[];
	connection?: { host: string | null; port: number; ssl_required: boolean } | null;
	/** on create / add host: the server must restart once before remote clients can connect */
	restart_required?: boolean;
	created_at: number;
};
export type DbPrivilegeDef = { name: string; group: 'data' | 'structure' | 'admin'; description: string };
export type DbSettingType = 'size' | 'int' | 'float' | 'bool' | 'select' | 'string' | 'duration';
export type DbSetting = {
	key: string;
	value: string | null;
	configured: string | null;
	default: string | null;
	type: DbSettingType;
	options?: string[] | null;
	group: string;
	dynamic: boolean;
	description: string;
	recommended: string | null;
	/** bytes for sizes */
	min?: number | null;
	max?: number | null;
};
export type DbProfile = { id: string; label: string; description: string; values: Record<string, string> };
export type DbTuning = {
	engine: DbEngine;
	version: string | null;
	running: boolean;
	server: { ram_mb: number; cpus: number };
	profiles: DbProfile[];
	recommended: string | null;
	settings: DbSetting[];
	restart_pending: string[];
	scheduled_restart: number | null;
	dropin_path: string;
};
export type DbRestartWhen = 'now' | 'schedule' | 'none';
export type DbTuningResult = { applied_live: string[]; needs_restart: string[]; restarted: boolean; scheduled_at: number | null };
export type DbAdvice = { level: 'info' | 'warn'; key: string | null; message: string; suggestion: string };
export type DbStatus = {
	engine: DbEngine;
	version: string | null;
	uptime_s: number;
	/** PostgreSQL leaves the MariaDB-only fields null */
	connections: { current: number; max_used: number | null; max: number | null; aborted_connects: number | null; refused: number | null };
	threads_running: number;
	qps: number;
	slow_queries: number | null;
	/** percentages 0–100 */
	buffer_pool: { size_bytes: number | null; used_pct: number | null; hit_rate: number | null } | null;
	tmp_disk_pct: number | null;
	open_tables_pct: number | null;
	cache_hit_rate?: number | null;
	deadlocks: number | null;
	bytes_received: number | null;
	bytes_sent: number | null;
	advice: DbAdvice[];
};
export type DbSlowEntry = {
	time: number | null;
	time_text?: string | null;
	user: string | null;
	host: string | null;
	db: string | null;
	query_time: number;
	lock_time: number | null;
	rows_sent: number | null;
	rows_examined: number | null;
	sql: string;
};
export type DbSlowLog = { enabled: boolean; path: string | null; entries: DbSlowEntry[]; note?: string };
export type DbRemote = {
	engine: DbEngine;
	port: number;
	bind_address: string | null;
	listening_public: boolean;
	tls: { enabled: boolean; ca_fingerprint: string | null };
	rules: { source: string; users: string[] }[];
	firewall_ok: boolean;
	firewall_active?: boolean;
	firewall_backend?: 'ufw' | 'firewalld';
	public_host?: string | null;
	restart_required: boolean;
};
export type DbProcess = {
	id: number;
	user: string | null;
	host: string | null;
	db: string | null;
	/** MariaDB: Query / Sleep …; PostgreSQL: activity state (active / idle / idle in transaction) */
	command: string | null;
	time_s: number;
	/** MariaDB: thread state; PostgreSQL: wait event */
	state: string | null;
	info: string | null;
};

export type DbEngineInfo = { engine: DbEngine; installed: boolean; running: boolean; version: string | null };
export type DbTable = { name: string; rows: number | null; size_bytes: number | null };
export type QueryResult = {
	results: { columns: string[]; rows: unknown[][]; affected: number | null; truncated: boolean }[];
	elapsed_ms: number;
};

export type FtpAccount = Owned & {
	login: string;
	dir: string;
	enabled: boolean;
	note: string | null;
	created_at: number;
};

export type CronJob = Owned & {
	name: string;
	schedule: string;
	command: string;
	enabled: boolean;
	created_at: number;
	next_runs: number[];
};

export type BackupKind = 'site' | 'database' | 'stack' | 'files';
export type Backup = Owned & {
	kind: BackupKind;
	target_id: number | null;
	target_name: string;
	file_name: string;
	size: number;
	status: 'running' | 'done' | 'error';
	error: string | null;
	created_at: number;
};
export type BackupSchedule = Owned & {
	kind: 'site' | 'database' | 'stack';
	target_id: number;
	target_name?: string;
	schedule: string;
	keep: number;
	enabled: boolean;
	last_run_at: number | null;
	created_at: number;
};

export type Job = {
	id: string;
	kind: string;
	status: 'running' | 'done' | 'error';
	lines: string[];
	next: number;
	error: string | null;
	result: unknown;
};

export type Disk = { mount: string; fs: string; total: number; used: number; pct: number };
export type Stats = {
	time: number;
	cpu: { pct: number; cores: number[] };
	mem: { total: number; used: number; available: number; cached: number; pct: number };
	swap: { total: number; used: number; pct: number };
	load: [number, number, number];
	uptime: number;
	net: { rx_rate: number; tx_rate: number };
	disk_io: { read_rate: number; write_rate: number };
	disks: Disk[];
};

export type Service = {
	/** logical name (stable across distributions): nginx, php8.3-fpm, firewall, redis-server ... */
	name: string;
	label: string;
	/** the real systemd unit on this server (firewalld, php83-php-fpm, valkey ...) */
	unit?: string;
	active: 'active' | 'inactive' | 'failed' | 'missing';
	enabled: boolean;
	controllable: boolean;
};

// ---- platform (GET /api/system/platform; backend/crates/proto/src/platform.rs, docs/PLATFORMS.md)

export type PlatformFamily = 'debian' | 'rhel' | 'arch';
export type PlatformFeature =
	| 'redis_migration'
	| 'openlitespeed'
	| 'lsphp'
	| 'apache'
	| 'firewall_limit'
	| 'aapanel_in_place'
	| 'auto_security_updates'
	| 'selinux'
	| 'ftp_native'
	| 'php_any_version'
	| 'package_hold';
export type SelinuxMode = 'disabled' | 'permissive' | 'enforcing';
/** an installed PHP build: id = version (Debian/RHEL) or "current" | "legacy" (Arch), version = real x.y */
export type PhpSlot = { id: string; version: string };
export type HostFacts = { systemd: number; selinux: SelinuxMode; cgroup_v2: boolean; php_slots: PhpSlot[]; kernel: string };
export type FtpMode =
	| { mode: 'native'; unit: string; conf: 'debian_conf_dir' | 'single_file' }
	| { mode: 'container'; unit: string; image: string; conf: 'debian_conf_dir' | 'single_file' };
export type PlatformInfo = {
	family: PlatformFamily;
	/** ubuntu, debian, rocky, almalinux, rhel, centos, arch */
	id: string;
	id_like: string[];
	version_id: string;
	major: number;
	codename: string | null;
	/** CentOS Stream */
	stream: boolean;
	pretty: string;
	/** false: an unsupported distribution forced at install time (or not recognised) */
	supported: boolean;
	unsupported_reason: string | null;
	pkg: 'apt' | 'dnf' | 'pacman';
	firewall: 'ufw' | 'firewalld';
	auto_updates: 'unattended' | 'dnf_automatic' | 'notify_only';
	php: 'sury' | 'remi_scl' | 'arch';
	ftp: FtpMode;
	web_user: string;
	selinux_applicable: boolean;
	features: Record<PlatformFeature, boolean>;
	/** logical service name → systemd unit */
	units: Record<string, string>;
	/** PHP versions offered on this platform (Arch: the installed slots) */
	php_versions: string[];
	/** probed by the root agent; null while it has not answered */
	facts: HostFacts | null;
};

export type Dashboard = {
	stats: Stats;
	usage: Usage;
	counts: {
		websites: number;
		proxies: number;
		certificates: number;
		databases: number;
		ftp: number;
		containers_running: number;
		containers_total: number;
		stacks: number;
		cron: number;
	};
	expiring_certs: Certificate[];
	services?: Service[];
};

export type SystemInfo = {
	hostname: string;
	os: string;
	kernel: string;
	uptime: number;
	cpu_model: string;
	cores: number;
	versions: {
		nginx: string | null;
		php: string[];
		mariadb: string | null;
		postgres: string | null;
		pure_ftpd: string | null;
		docker: string | null;
		certbot: string | null;
	};
	public_ipv4: string | null;
	public_ipv6: string | null;
	panel_version: string;
	/** memory of the panel process and whether the root agent answers */
	panel?: { rss_bytes: number; agent_ok: boolean };
};

/** an admin viewing the panel as a tenant (read-only) */
export type ViewAs = { admin_id: number; admin: string; read_only: boolean };

export type SearchHit = {
	type: 'website' | 'proxy' | 'certificate' | 'database' | 'ftp' | 'cron' | 'mail' | 'stack' | 'container' | 'user' | string;
	label: string;
	sub: string;
	href: string;
};

export type Activity = { id: number; action: string; target: string | null; detail: string | null; ip: string | null; created_at: number };

export type FileEntry = {
	name: string;
	kind: 'file' | 'dir' | 'link';
	size: number;
	mode: string;
	mtime: number;
	owner: string;
	target?: string;
};

export type ContainerPort = { private: number; public: number | null; type: string; ip: string | null };
export type Container = Shareable & {
	id: string;
	name: string;
	image: string;
	state: string;
	status: string;
	created: number;
	ports: ContainerPort[];
	owner: string | null;
	stack: string | null;
	cpu_pct?: number;
	mem?: number;
};

export type ContainerStats = {
	cpu_pct: number;
	mem_used: number;
	mem_limit: number;
	mem_pct: number;
	net_rx: number;
	net_tx: number;
	blk_read: number;
	blk_write: number;
	pids: number;
};

export type DockerImage = {
	id: string;
	tags: string[];
	size: number;
	created: number;
	containers?: number;
	owner?: string | null;
};
export type DockerVolume = {
	name: string;
	driver: string;
	mountpoint: string;
	created: string | number | null;
	owner?: string | null;
	in_use?: boolean;
	size?: number | null;
};
export type DockerNetwork = {
	id: string;
	name: string;
	driver: string;
	scope: string;
	subnet?: string | null;
	containers?: number;
	owner?: string | null;
	internal?: boolean;
};

export type Stack = Shareable & {
	id: number;
	name: string;
	owner: string;
	owner_id?: number;
	dir: string;
	external: boolean;
	status: 'running' | 'partial' | 'stopped';
	services: { name: string; container: string; state: string }[];
};

export type MailDomain = Shareable & {
	domain: string;
	owner: string;
	active: boolean;
	mailboxes: number;
	aliases: number;
	quota_mb: number;
	mailbox_quota_mb: number;
	dns?: { mx: boolean; spf: boolean; dkim: boolean; dmarc: boolean };
};
export type Mailbox = {
	address: string;
	full_name: string;
	quota_mb: number;
	used_bytes: number;
	active: boolean;
};
export type WebmailDomain = {
	domain: string;
	mail_domain: string;
	cert_id: number | null;
	cert_status: string | null;
	url: string;
	enabled: boolean;
	/** website disabled when webmail took over the host (not re-enabled on removal) */
	replaced_website_id?: number | null;
};
export type WebmailOverview = {
	installed: boolean;
	running: boolean;
	version: string | null;
	checks: { imap_ok: boolean; smtp_ok: boolean; sieve_ok: boolean } | null;
	managesieve: boolean;
	domains: WebmailDomain[];
	candidates: string[];
	roundcube: { website_id: number; name: string; users: number | null; identities: number | null; contacts: number | null; imported: boolean } | null;
};
export type MailAlias = { address: string; goto: string[]; active: boolean };
export type MailDnsRecord = { type: string; name: string; content: string; present: boolean };

/** `id` (firewalld): send it back with the number when deleting; ufw rules may have none */
export type FirewallRule = { number: number; id?: string; to: string; action: string; from: string; comment: string | null };
/** `backend` / `supports_limit` come with the firewalld port (absent = ufw) */
export type Firewall = { installed: boolean; active: boolean; rules: FirewallRule[]; backend?: 'ufw' | 'firewalld'; supports_limit?: boolean };

export type AuditEntry = {
	id: number;
	user_id: number | null;
	username: string | null;
	action: string;
	target: string | null;
	detail: string | null;
	ip: string | null;
	created_at: number;
};

export type Session = { id: number; created_at: number; user_agent: string | null; ip: string | null; current: boolean };

export type Settings = {
	panel_name?: string;
	letsencrypt_email?: string;
	public_ipv4?: string;
	public_ipv6?: string;
	default_php?: string;
	backup_keep_days?: number;
	/** phase 9: owners may add collaborators to their own resources */
	owners_can_share?: boolean | string;
	[key: string]: unknown;
};

// ---------- phase 2 ----------

export type WafMode = 'off' | 'log' | 'block';
export type WafSite = {
	mode: WafMode;
	rate_limit_rps: number;
	burst: number;
	allow: string[];
	deny: string[];
	modsecurity: WafMode;
	paranoia: 1 | 2 | 3 | 4;
	app_exclusions: string[];
	disabled_rules: number[];
};
export const CRS_EXCLUSIONS = ['wordpress', 'nextcloud', 'drupal', 'phpmyadmin', 'xenforo', 'cpanel', 'dokuwiki'] as const;
export function defaultWaf(): WafSite {
	return { mode: 'off', rate_limit_rps: 0, burst: 20, allow: [], deny: [], modsecurity: 'off', paranoia: 1, app_exclusions: [], disabled_rules: [] };
}
export type WafGlobal = {
	blacklist: string[];
	whitelist: string[];
	block_sqli: boolean;
	block_xss: boolean;
	block_traversal: boolean;
	block_sensitive_files: boolean;
	block_scanners: boolean;
	block_rce: boolean;
};
export type ModsecStatus = { installed: boolean; module_loaded: boolean; crs_version: string | null; nginx_version: string | null };
export type WafOverview = {
	global: WafGlobal;
	modsecurity: ModsecStatus;
	today: { blocked: number; by_reason: { reason: string; count: number }[]; by_site: { site: string; count: number }[] };
	last_7_days: { day: string; blocked: number }[];
};
export type WafEvent = { time: number; ip: string; site: string; host: string; method: string; uri: string; reason: string; status: number; ua: string };

export const F2B_JAILS = ['sshd', 'neximus-panel', 'neximus-waf', 'nginx-limit-req', 'nginx-botsearch', 'pure-ftpd', 'postfix', 'dovecot', 'recidive'] as const;
export type F2bJail = { name: string; enabled: boolean; maxretry?: number | null; findtime?: number | null; bantime?: number | null };
export type F2bSettings = { bantime: number; findtime: number; maxretry: number; ignoreip: string[]; jails: F2bJail[] };
export type F2bJailState = { name: string; enabled: boolean; currently_banned: number; total_banned: number; banned_ips: string[] };
export type Fail2ban = { installed: boolean; running: boolean; settings: F2bSettings; jails: F2bJailState[] };

export type MailTls = { hostname: string; cert_file: string | null; self_signed: boolean; expires_at: number | null; domains: string[]; cert_id: number | null };
export type Dkim = { selector: string; public_record: string | null; exists: boolean };

export type NotifyEvents = {
	cert_expiry: boolean;
	cert_failed: boolean;
	service_down: boolean;
	disk_full: boolean;
	memory_high: boolean;
	backup_failed: boolean;
	login_failed_burst: boolean;
	login_new_ip: boolean;
	container_down: boolean;
	waf_attack: boolean;
	fail2ban_ban: boolean;
	panel_update: boolean;
	migration: boolean;
	container_resource?: boolean;
};
export type NotifyThresholds = { disk_pct: number; cert_days: number; login_failures: number; waf_blocks_per_10min: number; mem_pct: number; load_per_core: number };
export type NotifySettings = {
	telegram: { configured: boolean; bot_saved: boolean; recipients: number; bot_username: string | null; chat_id: string; bot_hint: string };
	events: NotifyEvents;
	thresholds: NotifyThresholds;
	quiet: { from: string; to: string };
};
export type NotifyLog = { id: number; event: string; title: string; body: string; status: 'sent' | 'error' | 'muted'; error: string | null; created_at: number };

export type Range = '1h' | '6h' | '24h' | '7d' | '30d';
export type HostPoint = { t: number; cpu: number; mem_pct: number; load1: number; net_rx: number; net_tx: number; disk_read: number; disk_write: number; disk_pct: number };
export type ContainerPoint = { t: number; cpu: number; mem: number };
/** container / stack resource history (per minute ≤ 24 h, 15-minute averages up to 30 days) */
export type ResourcePoint = {
	t: number;
	cpu: number;
	mem: number;
	mem_limit?: number | null;
	disk_read?: number | null;
	disk_write?: number | null;
	net_rx?: number | null;
	net_tx?: number | null;
};
/** live resource sample of one container (every 5 s) */
export type MonContainer = {
	id: string;
	name: string;
	stack: string | null;
	owner: string | null;
	state: string;
	uptime_s: number | null;
	restarts: number | null;
	cpu_pct: number | null;
	cpu_limit_cores: number | null;
	mem_bytes: number | null;
	mem_limit_bytes: number | null;
	mem_pct: number | null;
	disk_read_bps: number | null;
	disk_write_bps: number | null;
	net_rx_bps: number | null;
	net_tx_bps: number | null;
	net_host: boolean;
	pids: number | null;
	spark?: { cpu?: number[]; mem?: number[] } | null;
};
export type MonStack = {
	name: string;
	containers: number;
	running: number;
	cpu_pct: number | null;
	mem_bytes: number | null;
	disk_read_bps: number | null;
	disk_write_bps: number | null;
	net_rx_bps: number | null;
	net_tx_bps: number | null;
};
export type Monitor = {
	interval: number;
	time: number;
	host: { cores: number; mem_total: number };
	containers: MonContainer[];
	stacks: MonStack[];
	/** cgroup v1 host: why CPU/memory/disk/process figures are missing (English text, translated by the UI) */
	metrics_unavailable?: string;
};
export type AlertOverride = { cpu_pct?: number | null; mem_pct?: number | null; disabled?: boolean };
export type ContainerAlerts = {
	enabled: boolean;
	defaults: { cpu_pct: number; mem_pct: number; minutes: number; restarts: number; restarts_window_min: number; oom: boolean };
	overrides: Record<string, AlertOverride>;
};
export type TrafficPoint = { t: number; requests: number; bytes: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number };
export type TopItem = { key: string; count: number };
export type Traffic = {
	series: TrafficPoint[];
	totals: { requests: number; bytes: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; waf_blocked: number };
	top: { paths: TopItem[]; ips: TopItem[]; statuses: TopItem[]; user_agents: TopItem[] };
};
export type TrafficSite = { site: string; kind: 'website' | 'proxy'; id: number; requests: number; bytes: number; s5xx: number };

export type ApiToken = { id: number; name: string; prefix: string; expires_at: number | null; last_used_at: number | null; last_used_ip: string | null; created_at: number };

export type AppField = { key: string; label: string; type: 'text' | 'password' | 'domain' | 'number' | 'select'; default?: string | number; required: boolean; options?: string[] };
export type AppDef = { id: string; name: string; kind: 'site' | 'stack'; category: string; description: string; icon: string; fields: AppField[] };
export type AppInstallResult = {
	job_id: string;
	website_id?: number;
	proxy_id?: number;
	stack_id?: number;
	database_id?: number;
	credentials?: Record<string, string>;
};

// ---------- phase 3: recreate certificates, panel domain ----------
export type DnsCheck = { domain: string; ips: string[]; points_here: boolean | null; cloudflare: boolean; ok: boolean; note: string };
export type RecreatePlan = {
	certificate: Certificate;
	current_domains: string[];
	host_domains: string[];
	suggested_domains: string[];
	uncovered: string[];
	used_by: { type: 'website' | 'proxy'; id: number; name: string }[];
	challenge: 'http01' | 'dns01';
	needs_dns01: boolean;
	cloudflare_configs: { id: number; label: string }[];
	dns: DnsCheck[];
	port80: { listening: boolean; firewall_active: boolean; firewall_allows: boolean; ok: boolean };
	rate_limit: { issued_last_7_days: number; limit: number; ok: boolean };
	replaces_imported: boolean;
};
export type RecreateItem = { id: number; domains?: string[]; challenge?: 'auto' | 'http01' | 'dns01'; cf_config_id?: number | null };
export type PanelDomain = {
	domain: string;
	url: string | null;
	basic_auth: { enabled: boolean; user: string };
	waf: boolean;
	certificate: { id: number; domains: string[]; status: string; expires_at: number | null } | null;
	dns: DnsCheck | null;
	fallback: string;
};

// ---------- software packages & PHP settings (phase 5)

export type PackageComponent = { name: string; version?: string };
export type PackageRow = {
	component: PackageComponent;
	label: string;
	installed: boolean;
	version: string | null;
	candidate: string | null;
	upgradable: boolean;
	held: boolean;
	/** why it cannot be removed */
	in_use: string[];
	warnings: string[];
};

export type PhpFlavor = 'fpm' | 'lsphp';
export type PhpVersionInfo = { version: string; fpm_running: boolean; sites: number; cli_default: boolean; flavor?: PhpFlavor };
/** `available` was string[] before phase 8, now {version, flavor}[] */
export type PhpOverview = { versions: PhpVersionInfo[]; available: (string | { version: string; flavor: PhpFlavor })[] };

export type PhpIniGroup = 'resources' | 'errors' | 'uploads' | 'session' | 'opcache' | 'security' | 'misc';
export type PhpIniSetting = {
	key: string;
	/** effective FPM value */
	value: string | null;
	/** value set by Cockpit (99-cockpit.ini) */
	cockpit: string | null;
	type: 'size' | 'int' | 'bool' | 'string' | 'select';
	options?: string[];
	group: PhpIniGroup;
	description: string;
};
export type PhpIni = { version: string; settings: PhpIniSetting[]; cli_follows: boolean; php_ini_path: string };
export type PhpExtension = {
	name: string;
	installed: boolean;
	enabled_fpm: boolean;
	enabled_cli: boolean;
	/** apt package to install */
	package: string | null;
	/** compiled in: cannot be toggled */
	bundled: boolean;
	description: string;
};

// ---------- web engines (phase 8)

export type WebEngineName = 'nginx' | 'apache' | 'ols';
export type WebEngine = {
	engine: WebEngineName;
	installed: boolean;
	running: boolean;
	version: string | null;
	listen: string | null;
	sites: number;
	status: { workers_busy?: number | null; workers_idle?: number | null; requests_per_sec?: number | null; connections?: number | null } | null;
};
export type Htaccess = { path: string; content: string; exists: boolean; engine_reads_it: boolean };

// ---------- full server backup (phase 7)

export type GfsRetention = { daily: number; weekly: number; monthly: number };
export type BackupScope = { sites: boolean; databases: boolean; docker: boolean; volumes: boolean; mail: boolean; config: boolean };
export type BackupDestination = {
	id: number | string;
	kind: 's3' | 'sftp';
	label: string;
	enabled: boolean;
	s3?: { endpoint: string; region: string; bucket: string; prefix: string; access_key: string; secret_hint?: string | null; path_style?: boolean };
	sftp?: { host: string; port: number; user: string; path: string; public_key?: string | null; host_key_fp?: string | null };
	last_ok_at?: number | null;
	last_error?: string | null;
};
export type FullBackupConfig = {
	enabled: boolean;
	schedule: string;
	timezone: string;
	scope: BackupScope;
	exclude: { sites: string[]; stacks: string[]; volumes: string[] };
	retention: GfsRetention;
	local_retention: GfsRetention;
	encryption: boolean;
	destinations: BackupDestination[];
	notify: { success: boolean; failure: boolean };
	verify_schedule: string;
	estimate?: { bytes_last: number | null; free_bytes: number | null } | null;
	/** next run times (unix, WIB schedule) when enabled */
	next_runs?: number[];
	next_verify?: number | null;
	passphrase_set?: boolean;
	/** only in the PUT answer that generated it: shown once */
	passphrase_generated?: string | null;
	ssh_public_key?: string | null;
	running?: boolean;
	job_id?: string | null;
	last_success_at?: number | null;
	/** zstd level 1-19 / threads 1-16 */
	level?: number;
	threads?: number;
};
export type BackupSetStatus = 'ok' | 'partial' | 'error' | 'running';
export type BackupUpload = { destination_id: number | string; ok: boolean; at: number | null; error: string | null };
export type BackupSet = {
	id: string;
	started_at: number;
	finished_at: number | null;
	status: BackupSetStatus;
	total_size: number;
	items_ok: number;
	items_failed: number;
	uploaded: BackupUpload[];
	verified_at: number | null;
	verify_ok: boolean | null;
	local?: boolean;
	/** only on a destination: fetched before browsing (restore/extract fetch it themselves) */
	remote_only?: boolean;
	trigger?: string;
};
/** GET /api/backup-full/sets/{id}: the set row with its manifest (null while it is only on a destination) */
export type BackupSetDetail = BackupSet & { manifest: BackupManifest | null; verify_detail?: unknown };
export type BackupItemKind = 'site' | 'database' | 'db-globals' | 'stack' | 'volume' | 'container-db' | 'mail-vmail' | 'mail-db' | 'mail-config' | 'config' | string;
export type BackupItem = {
	kind: BackupItemKind;
	name: string;
	file: string;
	size: number;
	sha256?: string;
	ok: boolean;
	error: string | null;
	consistent: boolean;
	meta?: Record<string, unknown>;
};
export type BackupManifest = {
	version?: number;
	id: string;
	hostname?: string;
	public_ipv4?: string | null;
	cockpit_version?: string;
	started_at: number;
	finished_at: number | null;
	status: BackupSetStatus;
	items: BackupItem[];
	total_size: number;
	encrypted?: boolean;
	uploaded?: BackupUpload[];
	verified_at?: number | null;
	verify_ok?: boolean | null;
};
export type BackupTreeEntry = { name: string; path: string; type: 'file' | 'dir' | 'link'; size: number; mtime: number | null };

// ---------- phase 11: logs system ----------
export type LogSourceKind = 'journal' | 'file' | 'site' | 'container' | 'audit';
export type LogSource = { id: string; kind: LogSourceKind; label: string; group: string; available: boolean; size: number | null; path?: string };
export type LogLevel = 'error' | 'warn' | 'info' | 'debug';
export type LogEntry = { ts: number; source: string; level: LogLevel; unit: string | null; message: string };
export type LogQuery = {
	sources: string;
	since?: number;
	until?: number;
	level?: string;
	q?: string;
	regex?: 0 | 1;
	case?: 0 | 1;
	limit?: number;
	before?: string;
};
export type LogPage = { entries: LogEntry[]; cursor: string | null; truncated: boolean; scanned_bytes?: number };
export type AuditRow = { id: number; ts: number; username: string | null; action: string; target: string | null; detail: string | null; ip: string | null };
export type AuditPage = { total: number; page?: number; size?: number; items: AuditRow[] };
export type LogAlertTest = { scanned: number; count: number; would_fire_now: boolean; matches: LogEntry[] };
export type LogAlert = {
	id: number;
	name: string;
	sources: string[];
	pattern: string;
	level: string | null;
	threshold: { count: number; window_s: number };
	cooldown_s: number;
	enabled: boolean;
	last_fired_at: number | null;
	preset?: boolean;
	created_at?: number;
};
export type LogAlertIn = Omit<LogAlert, 'id' | 'last_fired_at' | 'preset' | 'created_at'>;

// ---------- phase 11: container file manager ----------
export type CMount = { kind: 'volume' | 'bind' | 'tmpfs' | 'image'; name: string | null; persistent: boolean; destination?: string | null; rw?: boolean };
export type CFileType = 'file' | 'dir' | 'link' | 'other';
export type CFile = { name: string; type: CFileType; size: number; mtime: number; mode: string | number; uid: number; gid: number; link_target: string | null };
export type CDir = { path: string; running: boolean; mount: CMount; entries: CFile[]; resolved?: string | null; truncated?: boolean; via?: 'find' | 'stat' | 'archive' };
export type CFileContent = { path: string; content: string; encoding: 'utf8' | 'base64'; size: number; mode: string | number; mount: CMount; resolved?: string | null; uid?: number; gid?: number; mtime?: number };


// ---- Phase 12 F2: uptime monitors & status pages (docs/API.md "Phase 12 — F2 Uptime")
export type MonitorKind = 'http' | 'tcp' | 'cert';
export type MonitorStatus = 'pending' | 'up' | 'down' | 'paused' | 'disabled';
export type MonitorCause = 'site_down' | 'unreachable' | 'certificate' | 'timeout' | 'status' | 'keyword' | 'refused' | 'dns' | 'blocked' | string;
export type Incident = { id: number; monitor_id: number; monitor_name: string; started_at: number; ended_at: number | null; duration_s: number | null; cause: string | null; error: string | null };
export type UptimeMonitor = {
	id: number;
	owner_id: number;
	owner: string;
	name: string;
	kind: MonitorKind;
	target: string;
	port: number | null;
	expect_status: string | null;
	keyword: string | null;
	interval_s: number;
	timeout_s: number;
	warn_days: number | null;
	auto: boolean;
	resource_type: 'website' | 'proxy' | null;
	resource_id: number | null;
	resource_name: string | null;
	enabled: boolean;
	notify: boolean;
	paused_until: number | null;
	status: MonitorStatus;
	last_check_at: number | null;
	last_latency_ms: number | null;
	last_status: number | null;
	last_error: string | null;
	last_cause: MonitorCause | null;
	uptime_24h: number | null;
	uptime_30d: number | null;
	recent: { t: number; ok: boolean; ms: number | null }[];
	open_incident: Incident | null;
	access?: Access;
	created_at?: number;
	updated_at?: number;
};
export type MonitorInput = {
	name: string;
	kind: MonitorKind;
	target: string;
	port?: number | null;
	expect_status?: string | null;
	keyword?: string | null;
	interval_s?: number;
	timeout_s?: number;
	warn_days?: number | null;
	resource_type?: 'website' | 'proxy' | null;
	resource_id?: number | null;
	notify?: boolean;
	owner_id?: number;
	enabled?: boolean;
};
export type MonitorRange = '24h' | '7d' | '30d' | '90d';
export type MonitorHistory = { range: MonitorRange; bucket_s: number; points: { t: number; checks: number; ok: number; uptime: number | null; avg_ms: number | null }[] };
export type MonitorCheckResult = { ok: boolean; latency_ms: number | null; status: number | null; error: string | null; cause: string | null };
export type UptimeSummary = { total: number; up: number; down: number; paused: number; disabled: number; pending: number; open_incidents: Incident[] };
export type StatusPageEntry = { monitor_id: number; label: string };
export type StatusPage = { id: number; slug: string; title: string; description: string | null; entries: StatusPageEntry[]; public: boolean; domain: string | null; cert_name: string | null; url: string | null; created_at?: number; updated_at?: number };

// ---- Phase 12 F4: login security (docs/API.md "Phase 12 — F4 Login security")
export type AuthMethods = { passkeys: { available: boolean; rp_id: string | null; reason: string | null } };
export type Passkey = { id: number; name: string; rp_id: string; created_at: number; last_used_at: number | null; backup_eligible: boolean; backed_up: boolean; transports: string[] };
export type PasskeyList = { available: boolean; rp_id: string | null; reason: string | null; items: Passkey[] };
export type LoginDevice = { id: number; label: string; first_ip: string | null; last_ip: string | null; first_seen: number; last_seen: number; current: boolean };
export type LoginEvent = { id: number; ts: number; success: boolean; event: string; method: string | null; ip: string | null; device: string | null; new_device: boolean; username?: string };
export type LoginPolicy = { require_2fa: 'none' | 'admins' | 'all'; min_password_length: number; session_ttl_hours: number };
export type AllowRule = { cidr: string; note: string | null; user_id: number | null; username?: string | null };
export type Allowlist = {
	enabled: boolean;
	rules: AllowRule[];
	pending: { deadline: number; by: string | null; previous: { enabled: boolean; rules: AllowRule[] } } | null;
	your_ip: string;
	you_allowed: boolean;
};
export type LoginResult = { access_token: string; expires_in: number; user: User; setup_2fa_required?: boolean };

// ---- Phase 12 F1/F14: health center, disk cleanup, Redis migration (docs/API.md "Phase 12 — F1 Health & F14 Cleanup/Redis")
export type HealthLevel = 'ok' | 'warn' | 'error';
export type HealthFix = { href: string } | { action: 'updates_run' | 'reboot' | 'redis_migrate' } | null;
export type HealthCheck = { id: string; group: 'setup' | 'security' | 'reliability' | 'updates'; level: HealthLevel; title: string; detail: string; fix: HealthFix };
export type Health = {
	score: number;
	level: HealthLevel;
	generated_at: number;
	server: { uptime_s: number; boot_id: string; reboot_required: boolean; reboot_packages: string[] };
	checks: HealthCheck[];
};
export type RebootLast = { at: number; status: 'done' | 'failed' | 'postponed' | 'skipped'; detail?: string | null };
export type RebootState = { auto_enabled: boolean; time: string; required: boolean; packages: string[]; scheduled_at: number | null; last: RebootLast | null };
export type HealthUpdates = {
	unattended: { installed: boolean; enabled: boolean; dropin: boolean; blacklist: string[]; default_blacklist: string[] };
	pending: { package: string; version: string; suites: string; security: boolean; held: boolean }[];
	reboot: RebootState;
	apt_busy: boolean;
};
export type CleanupItem = { id: string; label: string; bytes: number; path: string | null; command: string };
export type CleanupCategory = { id: string; label: string; description: string; bytes: number; safe: boolean; default_selected: boolean; refuse_token: boolean; items: CleanupItem[] };
export type CleanupScan = {
	generated_at: number;
	total_bytes: number;
	categories: CleanupCategory[];
	largest_files: { path: string; bytes: number; mtime: number }[];
	tenants: { username: string; bytes: number }[];
	docker: { images_bytes: number; build_cache_bytes: number; volumes_bytes: number };
};
export type CleanupSchedule = { enabled: boolean; time: string; items: string[] };
export type RedisMigrationState = 'idle' | 'scheduled' | 'running' | 'done' | 'failed' | 'rolled_back';
export type RedisStatus = {
	old: { present: boolean; running: boolean; version: string | null; port: number | null; dir: string | null; path: string | null };
	new: { installed: boolean; version: string | null; running: boolean };
	migration: {
		state: RedisMigrationState;
		scheduled_at: number | null;
		started_at: number | null;
		finished_at: number | null;
		error: string | null;
		job_id: string | null;
		keys_before: number | null;
		keys_after: number | null;
		version: string | null;
		old_removed_at: number | null;
		old_backup: string | null;
	};
	window: { from: string; to: string };
};

// ---------- phase 12 F3: Telegram bot (docs/API.md "Phase 12 — F3 Telegram bot") ----------
export type TgAction = 'container' | 'web_service' | 'backup' | 'ip_block' | 'monitor';
export type TelegramBot = {
	configured: boolean;
	enabled: boolean;
	bot_username: string | null;
	polling: { running: boolean; last_ok_at: number | null; last_error: string | null };
	actions: TgAction[];
	summary_enabled: boolean;
	summary_time: string;
	links: number;
};
export type TelegramPairing = { id: string; code: string; deep_link: string; bot_username?: string; expires_at: number };
export type TelegramPairingStatus = {
	status: 'pending' | 'linked' | 'expired';
	expires_at: number;
	link: { id: number; tg_username: string | null; first_name: string | null; linked_at: number } | null;
};
export type TelegramLink = {
	id: number;
	user_id: number;
	username: string;
	chat_id: number | string;
	tg_username: string | null;
	first_name: string | null;
	linked_at: number;
	last_used_at: number | null;
};

// ---------- phase 12 F11: Docker image updates & Trivy ----------
export type ImageUpdateStatus = 'up_to_date' | 'update_available' | 'local_build' | 'pinned' | 'error' | 'rate_limited' | 'unchecked';
export type ScanSummary = { image_id: string; scanned_at: number; critical: number; high: number; medium: number; low: number; unknown: number; error: string | null };
export type ImageUpdate = {
	image: string;
	display: string;
	status: ImageUpdateStatus;
	local_id: string | null;
	local_digest: string | null;
	remote_digest: string | null;
	error: string | null;
	checked_at: number | null;
	containers: { name: string; stack: string | null; service: string | null; owner: string | null; access: Access; running?: boolean }[];
	scan: ScanSummary | null;
};
export type Vuln = { id: string; pkg: string; installed: string; fixed: string | null; severity: string; title: string | null; url: string | null; target: string };
export type DockerUpdateSettings = { check_enabled: boolean; check_time: string; scan_enabled: boolean; scan_weekday: number; scan_time: string; notify: boolean };
export type UpdateRun = {
	id: number;
	kind: 'container' | 'stack';
	target: string;
	action?: string;
	username: string | null;
	started_at: number;
	finished_at: number | null;
	status: 'running' | 'ok' | 'rolled_back' | 'failed';
	old_image: string | null;
	new_image: string | null;
	rollback_tag: string | null;
	error: string | null;
};
export type RollbackTag = { tag: string; created_at: number; image_id: string; size?: number; service?: string };
export type DockerRegistry = { id: number; owner_id: number; owner: string; registry: string; username: string; created_at: number };
export type TrivyStatus = { installed: boolean; version: string | null; path: string; cache_dir: string; db_updated_at: number | null };

// ---------- phase 12 F6: per-site protection ----------
export type CountryMode = 'off' | 'block' | 'allow';
export type PathLimit = { pattern: string; rpm: number; burst: number };
export type ProtectedUser = { name: string; password?: string; has_password?: boolean };
export type Protection = {
	countries: { mode: CountryMode; list: string[] };
	bots: { block_bad: boolean; block_empty_ua: boolean; custom_ua: string[]; allow_verified_search_only: boolean };
	path_limits: PathLimit[];
	hotlink: { enabled: boolean; extensions: string[]; allowed_referers: string[] };
	protected_paths: { path: string; users: ProtectedUser[] }[];
};
export type GeoStatus = {
	available: boolean;
	updated_at?: number | null;
	source_month?: string | null;
	ranges_v4?: number;
	ranges_v6?: number;
	countries?: number;
	countries_in_use?: string[];
	search_ranges?: { updated_at: number; prefixes: number } | null;
	attribution?: { text: string; url: string };
};
export type ProtectionView = { protection: Protection; geo: GeoStatus };
export type ProtectionDefaults = {
	preset: Protection;
	bad_bots: string[];
	search_bots: string[];
	countries: string[];
	hotlink_extensions: string[];
	path_presets: { wordpress: PathLimit[]; api: PathLimit[] };
	attribution?: { text: string; url: string };
};

// ---------- phase 12 F13: traffic analytics ----------
export type AnalyticsRange = '1h' | '24h' | '7d' | '30d' | '90d' | '1y';
export type TopRow = { key: string; count: number };
export type Analytics = {
	range: string;
	bucket: number;
	series: { t: number; requests: number; bytes: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; bots: number; avg_ms: number | null; p95_ms: number | null }[];
	totals: {
		requests: number;
		bytes: number;
		s2xx: number;
		s3xx: number;
		s4xx: number;
		s5xx: number;
		bots: number;
		humans: number;
		bot_ratio: number;
		uniques: number;
		avg_ms: number | null;
		p95_ms: number | null;
		waf_blocked: number;
	};
	top: Partial<Record<'paths' | 'referrers' | 'countries' | 'bots' | 'statuses' | 'methods' | 'exts' | 'user_agents' | 'ips', TopRow[]>>;
	geo?: { available: boolean; attribution?: { text: string; url: string } };
};
export type AnalyticsSite = {
	kind: 'website' | 'proxy';
	id: number;
	site: string;
	owner: string;
	requests: number;
	bytes: number;
	uniques: number;
	bots: number;
	bot_ratio: number;
	s4xx: number;
	s5xx: number;
	error_rate: number;
	p95_ms: number | null;
};
export type EngineTraffic = { engine: 'nginx' | 'apache' | 'ols' | 'proxy'; sites: number; requests: number; s5xx: number; p95_ms: number | null };

// ---------- phase 12: F7 DNS (Cloudflare editor + email DNS wizard) ----------
export const CF_RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'CAA', 'PTR'] as const;
export type CfRecordType = (typeof CF_RECORD_TYPES)[number];
/** a record as listed by the panel (priority/warnings since phase 12) */
export type CfRecordFull = CfRecord & { priority: number | null; warnings?: string[] };
export type CfRecordInput = { type: string; name: string; content: string; proxied?: boolean; ttl?: number; priority?: number | null; comment?: string | null };
export type CfConflict = { level: 'error' | 'warn'; code: string; name: string; message: string; ids: string[] };
export type CfBulkOp =
	| { op: 'create'; record: CfRecordInput }
	| { op: 'update'; id: string; record: CfRecordInput }
	| { op: 'patch'; id: string; proxied?: boolean; ttl?: number }
	| { op: 'delete'; id: string };
export type CfBulkResult = { results: { index: number; ok: boolean; error: string | null; record?: CfRecordFull }[]; applied: number; failed: number };
export type CfImportLine = { line: number; message: string };
export type CfImportPlan = {
	create: CfRecordInput[];
	update: { id: string; from: CfRecordFull; to: CfRecordInput }[];
	delete: CfRecordFull[];
	unchanged: number;
};
export type CfImportResult = {
	zone: string;
	parsed: number;
	ignored: CfImportLine[];
	errors: CfImportLine[];
	plan: CfImportPlan;
	results?: { action: string; name: string; type: string; ok: boolean; error: string | null }[];
	applied?: number;
	failed?: number;
};
export type CfHistoryEntry = { created_at: number; username: string | null; action: string; target: string; detail: string; ip: string | null };
export type CfZoneMatch = { cf_config_id: number; label: string; zone_id: string; zone_name: string };

export type MailDnsCheckId = 'mx' | 'mail_host' | 'spf' | 'dkim' | 'dmarc' | 'ptr4' | 'ptr6' | 'helo';
export type MailDnsStatus = 'ok' | 'warn' | 'error' | 'info' | 'unknown';
export type MailDnsCheck = {
	id: MailDnsCheckId;
	status: MailDnsStatus;
	title: string;
	detail: string;
	found: string[];
	recommended: { type: string; name: string; content: string; priority?: number | null } | null;
	replaces: string | null;
	fixable: boolean;
};
export type MailDnsReport = {
	domain: string;
	server: { ipv4: string | null; ipv6: string | null; helo: string };
	cloudflare: CfZoneMatch | null;
	checks: MailDnsCheck[];
	dmarc_stage: { current: 'missing' | 'none' | 'quarantine' | 'reject' | 'invalid'; next: string | null; next_record: string | null; explanation: string };
	spf_lookups: number | null;
	summary: Record<MailDnsStatus, number>;
};
export type MailDnsFixResult = {
	applied: { id: string; action: 'created' | 'updated'; record: CfRecordFull | Record<string, unknown> }[];
	skipped: { id: string; reason: string }[];
};

// ---------- phase 12: F5 malware scanner ----------
export type MalwareSettings = { schedule_enabled: boolean; day: number; time: string; heuristics: boolean; auto_quarantine: boolean; maildir: boolean };
export type MalwareRun = {
	id: number;
	started_at: number;
	finished_at: number | null;
	status: 'running' | 'done' | 'error' | 'cancelled';
	scope: 'site' | 'all' | 'maildir';
	website_id: number | null;
	website?: string | null;
	files_scanned: number;
	definite: number;
	heuristic: number;
	quarantined: number;
	error: string | null;
	triggered_by: string | null;
};
export type MalwareStatus = {
	clamav: { installed: boolean; version: string | null; db_version: string | null; db_date: string | null; freshclam_active: boolean; db_present: boolean };
	settings: MalwareSettings;
	running: { run_id: number; job_id: string } | null;
	last_run: MalwareRun | null;
	next_run: number | null;
};
export type MalwareFindingStatus = 'open' | 'quarantined' | 'restored' | 'deleted' | 'ignored';
export type MalwareFinding = {
	id: number;
	run_id: number;
	website_id: number | null;
	website: string | null;
	target: 'site' | 'maildir';
	path: string;
	signature: string;
	kind: 'definite' | 'heuristic';
	sha256: string;
	size: number;
	status: MalwareFindingStatus;
	quarantine_id: string | null;
	created_at: number;
	updated_at: number;
	acted_by: string | null;
};
export type MalwareAction = 'quarantine' | 'restore' | 'delete' | 'ignore' | 'reopen';
export type MalwareAllow = { sha256: string; note: string | null; created_by: string | null; created_at: number };

// ---------- phase 12: F12 mail operations ----------
export type MailQueueEntry = {
	id: string;
	queue: 'active' | 'deferred' | 'hold' | 'incoming' | string;
	arrival: number;
	size: number;
	sender: string;
	recipients: { address: string; reason: string | null }[];
	age_s: number;
};
export type MailQueue = { entries: MailQueueEntry[]; counts: Record<string, number> };
export type SpamRow = {
	time: number;
	message_id: string | null;
	sender: string | null;
	rcpt: string[];
	subject: string | null;
	action: string;
	score: number;
	required: number | null;
	symbols: { name: string; score: number }[];
	ip: string | null;
	size: number | null;
};
export type DeliverabilityPtr = { names: string[]; matches_hostname: boolean; forward_confirmed: boolean };
export type Deliverability = {
	checked_at: number;
	ipv4: string | null;
	ipv6: string | null;
	hostname: string;
	dnsbl: { zone: string; ip: string; listed: boolean | null; codes: string[]; note: string | null }[];
	ptr: { ipv4?: DeliverabilityPtr; ipv6?: DeliverabilityPtr };
	ptr_ok: boolean;
	helo: { hostname: string; resolves_to_server: boolean };
	tls: { starttls: boolean; subject?: string | null; names?: string[]; not_after?: string | null; matches_hostname?: boolean };
	port25_out: { ok: boolean; error: string | null };
	score: number;
	advice: string[];
};

// ---- phase 12 F8 / F9 / F10: staging, apps, WordPress (docs/API.md "Phase 12 — F8 Staging & F10 WordPress", "F9 Apps")

export type SiteHardening = { noindex: boolean; block_xmlrpc: boolean; deny_uploads_php: boolean; deny_sensitive: boolean };

export type SiteProbe = { domain: string; status: number; size?: number | null };
export type StagingInfo = {
	staging_of: { id: number; name: string; domains: string[] } | null;
	stagings: { id: number; name: string; domains: string[]; created_at: number }[];
};
export type CloneResult = {
	website_id: number;
	name: string;
	url: string;
	database: { id: number; name: string; user_id: number; username: string } | null;
	replaced: number | null;
	cert_id?: number;
	cert_job_id?: string;
};
export type PushResult = { backups?: { site: number | null; database: number | null }; before?: SiteProbe[]; after?: SiteProbe[]; rolled_back?: boolean; ok?: boolean; error?: string };

export type AppRuntime = 'node' | 'python' | 'go' | 'binary';
export type AppEnvVar = { key: string; value: string | null; secret: boolean };
export type AppSettings = {
	runtime: AppRuntime;
	version: string | null;
	start: string;
	shell: boolean;
	workdir: string;
	port: number;
	/** 'socket': the app listens on $SOCKET = /run/neximus-apps/<site>/app.sock (no port to hijack) */
	listen?: 'port' | 'socket';
	env: AppEnvVar[];
	build: string | null;
	health_path: string | null;
	memory_max_mb: number;
	cpu_quota: number;
	tasks_max: number;
	restart: 'always' | 'on-failure';
	build_memory_mb: number;
	build_cpu_quota: number;
	build_timeout_s: number;
	last_build_at: number | null;
	last_build_ok: boolean | null;
	created_at: number;
	logs_source: string;
	/** set by the 60 s port check: "app:<site>" | "other:<unit>" | null */
	port_conflict?: string | null;
	unit?: string;
};
/** body of create (`app`) and PUT /api/websites/{id}/app; env = the whole list, value null/omitted keeps a stored secret */
export type AppInput = Partial<Omit<AppSettings, 'port' | 'env' | 'last_build_at' | 'last_build_ok' | 'created_at' | 'logs_source' | 'port_conflict' | 'unit'>> & {
	env?: { key: string; value?: string | null; secret: boolean }[];
};
export type AppPortOwner = { owner: 'none' } | { owner: 'app' } | { owner: 'other_app'; site: string } | { owner: 'other'; unit: string | null };
export type AppLive = {
	installed?: boolean;
	active?: boolean;
	state?: string;
	sub?: string;
	enabled?: boolean;
	pid?: number | null;
	memory?: number | null;
	restarts?: number;
	since?: string | null;
	exit_status?: number | null;
	port?: number;
	listening?: boolean;
	port_owner?: AppPortOwner;
	health?: number | null;
	error?: string;
};
export type AppInfo = { app: AppSettings; status: AppLive; enabled: boolean; logs_source: string };
export type AppRuntimes = { node: string[]; node_available: string[]; python: { version: string; venv: boolean }[]; arch: string };

export type WpItem = { name: string; title?: string; status: string; version: string; update: string; update_version?: string | null };
export type WpInfo = {
	website_id?: number;
	detected: boolean;
	wp_cli?: boolean;
	version?: string;
	core_updates?: { version: string; update_type: string }[];
	plugins?: WpItem[];
	themes?: WpItem[];
	admins?: { id: number; login: string; email: string }[];
	home?: string | null;
	siteurl?: string | null;
	debug?: boolean;
	maintenance?: boolean;
	db_size_bytes?: number | null;
	auto_update?: 'minor' | 'none' | 'all';
	disallow_file_edit?: boolean;
	hardening?: SiteHardening;
};
export type WpSite = { website_id: number; name: string; owner: string; domains: string[]; version: string; access?: Access; staging_of: number | null; enabled?: boolean };
export type WpUpdateResult = { backups?: unknown; before?: SiteProbe[]; after?: SiteProbe[]; rolled_back?: boolean; ok?: boolean; error?: string; updated?: { core?: unknown; plugins?: unknown; themes?: unknown } };
export type WpBulkResult = { sites: { website_id: number; ok: boolean; rolled_back?: boolean; error?: string | null }[] };
