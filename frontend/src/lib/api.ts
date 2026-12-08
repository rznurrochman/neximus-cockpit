// Typed client of docs/API.md. Every call goes through `request`, which adds the access token and retries once
// after refreshing it on 401.
import { session } from './session.svelte';
import type * as T from './types';
import { t } from './i18n.svelte';

export class ApiError extends Error {
	status: number;
	data: Record<string, unknown>;
	constructor(status: number, message: string, data: Record<string, unknown> = {}) {
		super(message);
		this.status = status;
		this.data = data;
	}
}

type Query = Record<string, string | number | boolean | null | undefined>;

function qs(q?: Query): string {
	if (!q) return '';
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
	const s = p.toString();
	return s ? `?${s}` : '';
}

let refreshing: Promise<boolean> | null = null;
let onAuthLost: (() => void) | null = null;
export function setAuthLostHandler(fn: () => void) {
	onAuthLost = fn;
}

/** POST /api/auth/refresh once at a time; true when a new access token was stored. */
export function refresh(): Promise<boolean> {
	if (!refreshing) {
		refreshing = (async () => {
			try {
				const r = await fetch('/api/auth/refresh', { method: 'POST', credentials: 'same-origin' });
				if (!r.ok) return false;
				const d = await r.json();
				session.setToken(d.access_token);
				if (d.user) session.user = d.user;
				return true;
			} catch {
				return false;
			} finally {
				setTimeout(() => (refreshing = null), 0);
			}
		})();
	}
	return refreshing;
}

async function raw(method: string, path: string, body?: unknown, retry = true, isForm = false): Promise<Response> {
	const headers: Record<string, string> = {};
	// X-Cockpit-Token, not Authorization: a basic auth gate in front of the panel keeps that header
	if (session.token) headers['X-Cockpit-Token'] = session.token;
	let payload: BodyInit | undefined;
	if (body !== undefined) {
		if (isForm) payload = body as FormData;
		else {
			headers['Content-Type'] = 'application/json';
			payload = JSON.stringify(body);
		}
	}
	const r = await fetch(path, { method, headers, body: payload, credentials: 'same-origin' });
	if (r.status === 401 && retry && !path.startsWith('/api/auth/login')) {
		if (session.viewAs) {
			// the read-only "view as" token expired: back to the admin's own session
			session.endView();
			// the page still shows the tenant's menus: reload as the admin
			setTimeout(() => location.reload(), 50);
			// only a read is repeated as the admin: a change asked under the read-only view is never replayed
			if (method === 'GET' && session.token) return raw(method, path, body, false, isForm);
			return r;
		}
		if (await refresh()) return raw(method, path, body, false, isForm);
		session.clear();
		onAuthLost?.();
	}
	return r;
}

async function parse<R>(r: Response): Promise<R> {
	if (r.status === 204) return undefined as R;
	const text = await r.text();
	let data: unknown = undefined;
	if (text) {
		try {
			data = JSON.parse(text);
		} catch {
			data = text;
		}
	}
	if (!r.ok) {
		const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
		const msg = (d.error as string) || (typeof data === 'string' && data) || `${r.status} ${r.statusText}`;
		throw new ApiError(r.status, msg, d);
	}
	return data as R;
}

export async function request<R = unknown>(method: string, path: string, body?: unknown, q?: Query): Promise<R> {
	return parse<R>(await raw(method, path + qs(q), body));
}

const get = <R>(p: string, q?: Query) => request<R>('GET', p, undefined, q);
const post = <R>(p: string, b?: unknown, q?: Query) => request<R>('POST', p, b ?? {}, q);
const put = <R>(p: string, b?: unknown) => request<R>('PUT', p, b ?? {});
const del = <R = void>(p: string, q?: Query) => request<R>('DELETE', p, undefined, q);
const enc = encodeURIComponent;

type JobStart = { job_id: string };
type GrantIn = { database_id: number; privileges: T.DbPrivileges; custom?: string[] };

/** Multipart upload with progress (XMLHttpRequest: fetch has no upload progress). */
export function upload<R = unknown>(path: string, files: File[] | FormData, onProgress?: (pct: number) => void, field = 'file'): Promise<R> {
	const form = files instanceof FormData ? files : (() => {
		const f = new FormData();
		for (const file of files) f.append(field, file, file.name);
		return f;
	})();
	const send = (retry: boolean): Promise<R> =>
		new Promise((resolve, reject) => {
			const x = new XMLHttpRequest();
			x.open('POST', path);
			if (session.token) x.setRequestHeader('X-Cockpit-Token', session.token);
			x.upload.onprogress = (e) => e.lengthComputable && onProgress?.(Math.round((e.loaded / e.total) * 100));
			x.onload = async () => {
				if (x.status === 401 && retry && (await refresh())) return send(false).then(resolve, reject);
				let d: Record<string, unknown> = {};
				try {
					d = x.responseText ? JSON.parse(x.responseText) : {};
				} catch {
					/* not json */
				}
				if (x.status >= 200 && x.status < 300) resolve(d as R);
				else reject(new ApiError(x.status, (d.error as string) || t('Upload failed ({status})', { status: x.status }), d));
			};
			x.onerror = () => reject(new ApiError(0, t('Network error during upload')));
			x.send(form);
		});
	return send(true);
}

/** Fetch with the token and save the answer as a file. */
/** Streams a download straight to the browser's download manager (no in-memory blob, so large backups work):
 *  the server accepts the access token as ?token= on `.../download` endpoints. A cheap authenticated call first
 *  refreshes the token when it expired. */
export async function download(path: string, q?: Query, fallbackName = 'download') {
	const check = await raw('GET', '/api/auth/me');
	if (!check.ok) await parse(check);
	const a = document.createElement('a');
	a.href = path + qs({ ...(q || {}), token: session.token || '' });
	a.download = fallbackName;
	a.rel = 'noopener';
	document.body.appendChild(a);
	a.click();
	a.remove();
}

/** ws(s):// URL of an /api/ws/* endpoint with the access token. */
export function wsUrl(path: string, q?: Query): string {
	const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
	return `${proto}//${location.host}${path}${qs({ ...(q || {}), token: session.token || '' })}`;
}

/** `flavor` is only sent for LSPHP, so servers without phase 8 keep working */
const fl = (f: T.PhpFlavor) => (f === 'fpm' ? undefined : f);

// ---------- endpoints ----------

let platformCache: Promise<T.PlatformInfo> | null = null;

/** GET /api/system/platform once per page load (the distribution does not change under a running panel);
 *  `reload` asks again, e.g. after a PHP build was installed. A failed request is not cached. */
export function platformInfo(reload = false): Promise<T.PlatformInfo> {
	if (!platformCache || reload) {
		platformCache = api.system.platform().catch((e) => {
			platformCache = null;
			throw e;
		});
	}
	return platformCache;
}

/** A feature flag of the platform; `fallback` while it is unknown (request failed). */
export async function platformSupports(f: T.PlatformFeature, fallback = true): Promise<boolean> {
	try {
		return (await platformInfo()).features[f] ?? fallback;
	} catch {
		return fallback;
	}
}

export const api = {
	auth: {
		login: (b: { username: string; password: string; totp?: string }) => post<T.LoginResult>('/api/auth/login', b),
		methods: () => get<T.AuthMethods>('/api/auth/methods'),
		passkeyStart: (login_ticket?: string) =>
			post<{ challenge_id: string; mode: 'passwordless' | 'second_factor'; options: Record<string, unknown> }>('/api/auth/passkey/start', login_ticket ? { login_ticket } : {}),
		passkeyFinish: (challenge_id: string, credential: unknown) => post<T.LoginResult>('/api/auth/passkey/finish', { challenge_id, credential }),
		logout: () => post<void>('/api/auth/logout'),
		me: () => get<{ user: T.User; usage: T.Usage; view_as?: T.ViewAs | null }>('/api/auth/me')
	},
	account: {
		password: (current: string, next: string) => put<{ passkeys?: { id: number; name: string }[] } | undefined>('/api/account/password', { current, new: next }),
		totpSetup: () => post<{ secret: string; otpauth_url: string }>('/api/account/totp/setup'),
		totpEnable: (code: string) => post<void>('/api/account/totp/enable', { code }),
		totpDisable: (code: string) => post<void>('/api/account/totp/disable', { code }),
		sessions: () => get<T.Session[]>('/api/account/sessions'),
		revokeSession: (id: number) => del(`/api/account/sessions/${id}`),
		tokens: () => get<T.ApiToken[]>('/api/account/tokens'),
		createToken: (name: string, expires_days?: number | null) =>
			post<T.ApiToken & { token: string }>('/api/account/tokens', { name, expires_days: expires_days || undefined }),
		revokeToken: (id: number) => del(`/api/account/tokens/${id}`),
		activity: () => get<T.Activity[]>('/api/account/activity'),
		passkeys: () => get<T.PasskeyList>('/api/account/passkeys'),
		passkeyRegisterStart: (b: { name?: string; password?: string; totp?: string }) => post<{ challenge_id: string; options: Record<string, unknown> }>('/api/account/passkeys/register/start', b),
		passkeyRegisterFinish: (challenge_id: string, name: string, credential: unknown) =>
			post<T.Passkey>('/api/account/passkeys/register/finish', { challenge_id, name, credential }),
		passkeyRename: (id: number, name: string) => request<T.Passkey>('PATCH', `/api/account/passkeys/${id}`, { name }),
		passkeyRemove: (id: number) => del(`/api/account/passkeys/${id}`),
		devices: () => get<T.LoginDevice[]>('/api/account/devices'),
		forgetDevice: (id: number) => del(`/api/account/devices/${id}`),
		loginActivity: (limit = 50) => get<T.LoginEvent[]>('/api/account/login-activity', { limit }),
		revokeAll: (keep_current: boolean) => post<{ revoked: number; passkeys?: { id: number; name: string }[] }>('/api/account/sessions/revoke-all', { keep_current })
	},
	loginSecurity: {
		policy: () => get<T.LoginPolicy>('/api/security/login/policy'),
		setPolicy: (b: T.LoginPolicy) => put<T.LoginPolicy>('/api/security/login/policy', b),
		allowlist: () => get<T.Allowlist>('/api/security/login/allowlist'),
		setAllowlist: (b: { enabled: boolean; rules: T.AllowRule[] }) => put<T.Allowlist>('/api/security/login/allowlist', b),
		confirmAllowlist: () => post<T.Allowlist>('/api/security/login/allowlist/confirm'),
		cancelAllowlist: () => post<T.Allowlist>('/api/security/login/allowlist/cancel'),
		activity: (q: { user_id?: number; failed?: 0 | 1; limit?: number } = {}) => get<T.LoginEvent[]>('/api/security/login/activity', q),
		revokeUser: (id: number) => post<{ revoked: number }>(`/api/security/login/users/${id}/revoke-sessions`)
	},
	health: {
		get: () => get<T.Health>('/api/health'),
		updates: () => get<T.HealthUpdates>('/api/health/updates'),
		setUpdates: (b: { enabled: boolean; blacklist: string[] }) => put<T.HealthUpdates>('/api/health/updates', b),
		runUpdates: () => post<JobStart>('/api/health/updates/run'),
		reboot: () => get<T.RebootState>('/api/health/reboot'),
		setReboot: (b: { auto_enabled: boolean; time: string }) => put<T.RebootState>('/api/health/reboot', b),
		rebootNow: (delay_minutes = 5) => post<{ scheduled_at: number }>('/api/health/reboot', { confirm: 'reboot', delay_minutes }),
		cancelReboot: () => del('/api/health/reboot')
	},
	maintenance: {
		cleanupScan: () => get<T.CleanupScan>('/api/maintenance/cleanup'),
		cleanupRun: (items: string[]) => post<JobStart>('/api/maintenance/cleanup', { items }),
		cleanupSchedule: () => get<T.CleanupSchedule>('/api/maintenance/cleanup/schedule'),
		setCleanupSchedule: (b: T.CleanupSchedule) => put<T.CleanupSchedule>('/api/maintenance/cleanup/schedule', b),
		redis: () => get<T.RedisStatus>('/api/maintenance/redis'),
		redisSchedule: (at?: number) => post<T.RedisStatus>('/api/maintenance/redis/schedule', at ? { at } : {}),
		redisUnschedule: () => del('/api/maintenance/redis/schedule'),
		redisRun: () => post<JobStart>('/api/maintenance/redis/run', { confirm: 'redis' }),
		redisRollback: () => post<JobStart>('/api/maintenance/redis/rollback', { confirm: 'redis' })
	},
	uptime: {
		list: (q: { resource_type?: string; resource_id?: number; kind?: string; status?: string; auto?: 0 | 1 } = {}) => get<T.UptimeMonitor[]>('/api/monitors', q),
		get: (id: number) => get<T.UptimeMonitor>(`/api/monitors/${id}`),
		create: (b: T.MonitorInput) => post<T.UptimeMonitor>('/api/monitors', b),
		update: (id: number, b: Partial<T.MonitorInput>) => put<T.UptimeMonitor>(`/api/monitors/${id}`, b),
		remove: (id: number) => del(`/api/monitors/${id}`),
		pause: (id: number, minutes?: number) => post<T.UptimeMonitor>(`/api/monitors/${id}/pause`, minutes ? { minutes } : {}),
		resume: (id: number) => post<T.UptimeMonitor>(`/api/monitors/${id}/resume`),
		check: (id: number) => post<T.MonitorCheckResult>(`/api/monitors/${id}/check`),
		history: (id: number, range: T.MonitorRange) => get<T.MonitorHistory>(`/api/monitors/${id}/history`, { range }),
		incidents: (q: { monitor_id?: number; open?: 1; since?: number; limit?: number } = {}) => get<T.Incident[]>('/api/incidents', q),
		summary: () => get<T.UptimeSummary>('/api/uptime/summary')
	},
	statusPages: {
		list: () => get<T.StatusPage[]>('/api/status-pages'),
		create: (b: Partial<T.StatusPage>) => post<T.StatusPage>('/api/status-pages', b),
		update: (id: number, b: Partial<T.StatusPage>) => put<T.StatusPage>(`/api/status-pages/${id}`, b),
		remove: (id: number) => del(`/api/status-pages/${id}`),
		bindDomain: (id: number, domain: string) => post<JobStart>(`/api/status-pages/${id}/domain`, { domain }),
		unbindDomain: (id: number) => del(`/api/status-pages/${id}/domain`)
	},
	system: {
		info: () => get<T.SystemInfo>('/api/system/info'),
		/** the distribution and what it supports; prefer `platformInfo()` (cached) in components */
		platform: () => get<T.PlatformInfo>('/api/system/platform'),
		stats: () => get<T.Stats>('/api/system/stats'),
		dashboard: () => get<T.Dashboard>('/api/dashboard'),
		services: () => get<T.Service[]>('/api/system/services'),
		service: (name: string, action: 'start' | 'stop' | 'restart' | 'reload' | 'enable' | 'disable') =>
			post<void>(`/api/system/services/${enc(name)}/${action}`),
		install: (component: { name: string; version?: string }) => post<JobStart>('/api/system/packages', { component }),
		packages: () => get<T.PackageRow[]>('/api/system/packages'),
		upgrade: (component: T.PackageComponent) => post<JobStart>('/api/system/packages/upgrade', { component }),
		remove: (component: T.PackageComponent, confirm: string) => post<JobStart>('/api/system/packages/remove', { component, confirm }),
		update: (upgrade: boolean) => post<JobStart>('/api/system/update', { upgrade })
	},
	php: {
		overview: () => get<T.PhpOverview>('/api/php'),
		ini: (v: string, flavor: T.PhpFlavor = 'fpm') => get<T.PhpIni>(`/api/php/${enc(v)}/ini`, { flavor: fl(flavor) }),
		saveIni: (v: string, values: Record<string, string | null>, cli_too: boolean, flavor: T.PhpFlavor = 'fpm') =>
			put<T.PhpIni>(`/api/php/${enc(v)}/ini${qs({ flavor: fl(flavor) })}`, { values, cli_too }),
		raw: (v: string, sapi: 'fpm' | 'cli', flavor: T.PhpFlavor = 'fpm') => get<{ path: string; content: string }>(`/api/php/${enc(v)}/ini/raw`, { sapi, flavor: fl(flavor) }),
		saveRaw: (v: string, sapi: 'fpm' | 'cli', content: string, flavor: T.PhpFlavor = 'fpm') =>
			put<{ ok: boolean }>(`/api/php/${enc(v)}/ini/raw${qs({ flavor: fl(flavor) })}`, { sapi, content }),
		extensions: (v: string, flavor: T.PhpFlavor = 'fpm') => get<T.PhpExtension[]>(`/api/php/${enc(v)}/extensions`, { flavor: fl(flavor) }),
		toggleExt: (v: string, name: string, enabled: boolean, cli_too: boolean, flavor: T.PhpFlavor = 'fpm') =>
			post<T.PhpExtension>(`/api/php/${enc(v)}/extensions/${enc(name)}${qs({ flavor: fl(flavor) })}`, { enabled, cli_too }),
		installExt: (v: string, name: string, flavor: T.PhpFlavor = 'fpm') => post<JobStart>(`/api/php/${enc(v)}/extensions/${enc(name)}/install${qs({ flavor: fl(flavor) })}`)
	},
	jobs: {
		get: (id: string, since = 0) => get<T.Job>(`/api/jobs/${enc(id)}`, { since })
	},
	search: (q: string) => get<T.SearchHit[]>('/api/search', { q }),
	shares: {
		list: (resource_type: T.ResourceType, resource_id: number | string) => get<T.Share[]>('/api/shares', { resource_type, resource_id }),
		add: (b: { resource_type: T.ResourceType; resource_id: number | string; user_id: number; role: T.ShareRole }) => post<T.Share>('/api/shares', b),
		update: (id: number, role: T.ShareRole) => put<T.Share>(`/api/shares/${id}`, { role }),
		remove: (id: number) => del(`/api/shares/${id}`),
		mine: () => get<T.SharedResource[]>('/api/shares/mine'),
		ofUser: (userId: number) => get<T.UserShare[]>(`/api/admin/users/${userId}/shares`)
	},
	transfer: {
		preflight: (resource_type: T.ResourceType, resource_id: number | string, new_owner_id: number) =>
			get<T.TransferPreflight>('/api/transfer/preflight', { resource_type, resource_id, new_owner_id }),
		start: (b: { resource_type: T.ResourceType; resource_id: number | string; new_owner_id: number; options: T.TransferOptions }) => post<JobStart>('/api/transfer', b)
	},
	admin: {
		users: () => get<(T.User & { usage: T.Usage })[]>('/api/admin/users'),
		user: (id: number) => get<T.User & { usage?: T.Usage }>(`/api/admin/users/${id}`),
		createUser: (b: { username: string; email?: string; password: string; role: 'admin' | 'user'; permissions?: Partial<T.Permissions> }) =>
			post<T.User>('/api/admin/users', b),
		updateUser: (id: number, b: { email?: string | null; role?: 'admin' | 'user'; active?: boolean }) => put<T.User>(`/api/admin/users/${id}`, b),
		deleteUser: (id: number, removeFiles: boolean) => del(`/api/admin/users/${id}`, { remove_files: removeFiles }),
		permissions: (id: number, p: Partial<T.Permissions>) => put<T.User>(`/api/admin/users/${id}/permissions`, p),
		password: (id: number, password: string) => post<void>(`/api/admin/users/${id}/password`, { password }),
		viewAs: (id: number) => post<{ access_token: string; expires_in: number; user: T.User; read_only: boolean }>(`/api/admin/users/${id}/view-as`),
		audit: (q: { limit?: number; before?: number; user_id?: number; action?: string }) => get<T.AuditEntry[]>('/api/admin/audit', q),
		settings: () => get<T.Settings>('/api/admin/settings'),
		saveSettings: (s: T.Settings) => put<T.Settings>('/api/admin/settings', s),
		panelDomain: () => get<T.PanelDomain>('/api/admin/panel-domain'),
		setPanelDomain: (b: { domain: string; waf: boolean; basic_auth: { enabled: boolean; user: string; password?: string } }) =>
			put<JobStart>('/api/admin/panel-domain', b)
	},
	websites: {
		list: (owner_id?: number) => get<T.Website[]>('/api/websites', { owner_id }),
		get: (id: number) => get<T.Website>(`/api/websites/${id}`),
		create: (b: Record<string, unknown>) => post<T.Website>('/api/websites', b),
		update: (id: number, b: Record<string, unknown>) => put<T.Website>(`/api/websites/${id}`, b),
		remove: (id: number, removeFiles: boolean) => del(`/api/websites/${id}`, { remove_files: removeFiles }),
		enable: (id: number) => post<T.Website>(`/api/websites/${id}/enable`),
		disable: (id: number) => post<T.Website>(`/api/websites/${id}/disable`),
		config: (id: number) => get<{ text: string }>(`/api/websites/${id}/config`),
		logs: (id: number, kind: 'access' | 'error' | 'php', lines = 200, source?: T.WebEngineName) =>
			get<{ text: string }>(`/api/websites/${id}/logs`, { kind, lines, source: source === 'nginx' ? undefined : source }),
		switchEngine: (id: number, engine: T.WebEngineName, php_version?: string | null) => post<JobStart>(`/api/websites/${id}/engine`, { engine, php_version: php_version || undefined }),
		htaccess: (id: number) => get<T.Htaccess>(`/api/websites/${id}/htaccess`),
		saveHtaccess: (id: number, content: string) => put<Partial<T.Htaccess>>(`/api/websites/${id}/htaccess`, { content }),
		lscache: (id: number, enabled: boolean) => put<{ lscache: boolean }>(`/api/websites/${id}/lscache`, { enabled }),
		purgeCache: (id: number) => post<{ ok: boolean }>(`/api/websites/${id}/lscache/purge`),
		/** phase 9: FTP accounts limited to the site folder (manager; owned by the site owner) */
		ftp: (id: number) => get<T.FtpAccount[]>(`/api/websites/${id}/ftp`),
		createFtp: (id: number, b: { login: string; password: string; dir?: string; note?: string }) => post<T.FtpAccount>(`/api/websites/${id}/ftp`, b),
		php: () => get<{ installed: string[]; available: string[]; lsphp_installed?: string[]; lsphp_available?: string[] }>('/api/php/versions'),
		rewriteTemplates: () => get<Record<string, string>>('/api/websites/rewrite-templates'),
		/** phase 12 F8: clone / staging (owner), push staging → production (owner of both), hardening (manager) */
		clone: (id: number, b: Record<string, unknown>) => post<{ job_id: string; website_id: number }>(`/api/websites/${id}/clone`, b),
		push: (id: number, b: { files: boolean; database: boolean; exclude: string[]; delete: boolean }) => post<JobStart>(`/api/websites/${id}/push`, b),
		staging: (id: number) => get<T.StagingInfo>(`/api/websites/${id}/staging`),
		hardening: (id: number, b: Partial<T.SiteHardening>) => put<T.Website>(`/api/websites/${id}/hardening`, b),
		/** phase 12 F9: app sites */
		app: (id: number) => get<T.AppInfo>(`/api/websites/${id}/app`),
		updateApp: (id: number, b: T.AppInput) => put<{ app: T.AppSettings; job_id?: string }>(`/api/websites/${id}/app`, b),
		appAction: (id: number, action: 'start' | 'stop' | 'restart') => post<{ action: string; active: boolean; log?: string }>(`/api/websites/${id}/app/${action}`),
		appBuild: (id: number) => post<JobStart>(`/api/websites/${id}/app/build`)
	},
	/** phase 12 F9: Node.js / Python runtimes for app sites */
	appRuntimes: {
		list: () => get<T.AppRuntimes>('/api/apps/runtimes'),
		install: (runtime: 'node' | 'python', version: string) => post<JobStart>('/api/apps/runtimes', { runtime, version })
	},
	/** phase 12 F10: WordPress toolkit */
	wordpress: {
		list: () => get<T.WpSite[]>('/api/wordpress'),
		cli: () => get<{ installed: boolean; version: string | null }>('/api/wordpress/wp-cli'),
		installCli: () => post<JobStart>('/api/wordpress/wp-cli'),
		bulkUpdate: (b: { website_ids: number[]; core: 'none' | 'minor' | 'latest'; plugins: string[]; themes: string[] }) => post<JobStart>('/api/wordpress/bulk-update', b),
		info: (id: number, check_updates = true) => get<T.WpInfo>(`/api/websites/${id}/wordpress`, { check_updates: check_updates ? undefined : 'false' }),
		update: (id: number, b: { core: 'none' | 'minor' | 'latest'; plugins: string[]; themes: string[] }) => post<JobStart>(`/api/websites/${id}/wordpress/update`, b),
		settings: (id: number, b: { auto_update?: 'minor' | 'none'; disallow_file_edit?: boolean; hardening?: Partial<T.SiteHardening> }) =>
			put<T.WpInfo>(`/api/websites/${id}/wordpress/settings`, b),
		login: (id: number, user_id?: number) => post<{ url: string; expires_at: number }>(`/api/websites/${id}/wordpress/login`, user_id ? { user_id } : {}),
		maintenance: (id: number, enabled: boolean) => post<{ maintenance: boolean }>(`/api/websites/${id}/wordpress/maintenance`, { enabled }),
		password: (id: number, user_id: number) => post<{ user_id: number; login: string; password: string }>(`/api/websites/${id}/wordpress/password`, { user_id }),
		searchReplace: (id: number, b: { from: string; to: string; dry_run: boolean }) => post<JobStart>(`/api/websites/${id}/wordpress/search-replace`, b),
		fixPermissions: (id: number) => post<JobStart>(`/api/websites/${id}/wordpress/fix-permissions`)
	},
	proxies: {
		list: (owner_id?: number) => get<T.ProxyHost[]>('/api/proxies', { owner_id }),
		get: (id: number) => get<T.ProxyHost>(`/api/proxies/${id}`),
		create: (b: Record<string, unknown>) => post<T.ProxyHost>('/api/proxies', b),
		update: (id: number, b: Record<string, unknown>) => put<T.ProxyHost>(`/api/proxies/${id}`, b),
		remove: (id: number) => del(`/api/proxies/${id}`),
		/** phase 9: operator */
		enable: (id: number) => post<T.ProxyHost>(`/api/proxies/${id}/enable`),
		disable: (id: number) => post<T.ProxyHost>(`/api/proxies/${id}/disable`),
		targets: () => get<T.ProxyTarget[]>('/api/proxies/targets')
	},
	certs: {
		list: () => get<T.Certificate[]>('/api/certificates'),
		issue: (b: { name?: string; domains: string[]; challenge: 'http01' | 'dns01'; cf_config_id?: number | null }) =>
			post<{ certificate: T.Certificate; job_id: string }>('/api/certificates', b),
		import: (b: { name: string; cert_pem: string; key_pem: string }) => post<T.Certificate>('/api/certificates/import', b),
		renew: (id: number) => post<JobStart>(`/api/certificates/${id}/renew`),
		update: (id: number, b: { auto_renew: boolean }) => put<T.Certificate>(`/api/certificates/${id}`, b),
		remove: (id: number) => del(`/api/certificates/${id}`),
		recreatePlan: (id: number) => get<T.RecreatePlan>(`/api/certificates/${id}/recreate-plan`),
		recreate: (items: T.RecreateItem[]) => post<JobStart>('/api/certificates/recreate', { items })
	},
	cloudflare: {
		list: () => get<T.CloudflareConfig[]>('/api/cloudflare'),
		add: (label: string, api_token: string) => post<T.CloudflareConfig>('/api/cloudflare', { label, api_token }),
		remove: (id: number) => del(`/api/cloudflare/${id}`),
		zones: (id: number) => get<T.CfZone[]>(`/api/cloudflare/${id}/zones`),
		addZone: (id: number, name: string) => post<T.CfZone>(`/api/cloudflare/${id}/zones`, { name }),
		records: (id: number, zone: string) => get<T.CfRecord[]>(`/api/cloudflare/${id}/zones/${enc(zone)}/records`),
		addRecord: (id: number, zone: string, r: Partial<T.CfRecord>) => post<T.CfRecord>(`/api/cloudflare/${id}/zones/${enc(zone)}/records`, r),
		updateRecord: (id: number, zone: string, rid: string, r: Partial<T.CfRecord>) =>
			put<T.CfRecord>(`/api/cloudflare/${id}/zones/${enc(zone)}/records/${enc(rid)}`, r),
		removeRecord: (id: number, zone: string, rid: string) => del(`/api/cloudflare/${id}/zones/${enc(zone)}/records/${enc(rid)}`),
		// phase 12 (F7)
		recordsFull: (id: number, zone: string, q?: { q?: string; type?: string }) => get<T.CfRecordFull[]>(`/api/cloudflare/${id}/zones/${enc(zone)}/records`, q),
		addRecordFull: (id: number, zone: string, r: T.CfRecordInput) => post<T.CfRecordFull>(`/api/cloudflare/${id}/zones/${enc(zone)}/records`, r),
		updateRecordFull: (id: number, zone: string, rid: string, r: T.CfRecordInput) => put<T.CfRecordFull>(`/api/cloudflare/${id}/zones/${enc(zone)}/records/${enc(rid)}`, r),
		conflicts: (id: number, zone: string) => get<T.CfConflict[]>(`/api/cloudflare/${id}/zones/${enc(zone)}/records/conflicts`),
		bulk: (id: number, zone: string, ops: T.CfBulkOp[]) => post<T.CfBulkResult>(`/api/cloudflare/${id}/zones/${enc(zone)}/records/bulk`, { ops }),
		/** BIND text of the zone (fetched with the token header: the export path takes no ?token=) */
		exportZone: (id: number, zone: string) => request<string>('GET', `/api/cloudflare/${id}/zones/${enc(zone)}/export`),
		importZone: (id: number, zone: string, b: { content: string; delete_missing?: boolean; apply?: boolean }) =>
			post<T.CfImportResult>(`/api/cloudflare/${id}/zones/${enc(zone)}/import`, b),
		history: (id: number, zone: string, limit = 100) => get<T.CfHistoryEntry[]>(`/api/cloudflare/${id}/zones/${enc(zone)}/history`, { limit }),
		match: (domain: string) => get<T.CfZoneMatch | null>('/api/cloudflare/match', { domain }),
		point: (b: { domains: string[]; proxied?: boolean; cf_config_id?: number }) =>
			post<{ pointed: { domain: string; cf_config_id: number; zone_name: string }[] }>('/api/cloudflare/point', b)
	},
	databases: {
		list: () => get<T.Database[]>('/api/databases'),
		create: (b: { engine: T.DbEngine; name: string; user?: { username: string; password?: string }; owner_id?: number }) =>
			post<{ database: T.Database; user?: T.DbUser; password?: string }>('/api/databases', b),
		remove: (id: number) => del(`/api/databases/${id}`),
		tables: (id: number) => get<T.DbTable[]>(`/api/databases/${id}/tables`),
		/** phase 9: grants of the owner's users on one database (manager) */
		grants: (id: number) => get<T.DbGrantRow[]>(`/api/databases/${id}/grants`),
		setGrant: (id: number, b: { db_user_id: number; privileges: T.DbPrivileges | null; custom: string[] }) => put<T.DbGrantRow[] | T.DbGrantRow>(`/api/databases/${id}/grants`, b),
		query: (id: number, sql: string, limit = 1000) => post<T.QueryResult>(`/api/databases/${id}/query`, { sql, limit }),
		backup: (id: number) => post<JobStart>(`/api/databases/${id}/backup`),
		importFile: (id: number, file: File, onProgress?: (p: number) => void) => upload<JobStart>(`/api/databases/${id}/import`, [file], onProgress),
		engines: () => get<T.DbEngineInfo[]>('/api/databases/engines'),
		users: () => get<T.DbUser[]>('/api/database-users'),
		createUser: (b: {
			engine: T.DbEngine;
			username: string;
			password?: string;
			grants: GrantIn[];
			locked?: boolean;
			limits?: T.DbLimits;
			remote_hosts?: { host: string; note?: string | null }[];
			owner_id?: number;
		}) => post<T.DbUser & { password?: string }>('/api/database-users', b),
		updateUser: (id: number, b: { password?: string; grants?: GrantIn[]; locked?: boolean; limits?: T.DbLimits }) =>
			put<T.DbUser>(`/api/database-users/${id}`, b),
		userPassword: (id: number) => get<{ password: string }>(`/api/database-users/${id}/password`),
		removeUser: (id: number) => del(`/api/database-users/${id}`),
		addHost: (id: number, host: string, note?: string, allowAny = false) =>
			post<T.DbUser>(`/api/database-users/${id}/hosts`, { host, note: note || undefined, allow_any: allowAny || undefined }),
		removeHost: (id: number, host: string) => del(`/api/database-users/${id}/hosts/${enc(host)}`),
		privileges: (engine: T.DbEngine) => get<T.DbPrivilegeDef[]>('/api/databases/privileges', { engine }),
		tuning: (engine: T.DbEngine) => get<T.DbTuning>('/api/databases/tuning', { engine }),
		saveTuning: (engine: T.DbEngine, values: Record<string, string | null>, restart: T.DbRestartWhen) =>
			put<T.DbTuningResult>('/api/databases/tuning', { engine, values, restart }),
		tuningRaw: (engine: T.DbEngine) => get<{ engine?: T.DbEngine; content: string; path?: string }>('/api/databases/tuning/raw', { engine }),
		saveTuningRaw: (engine: T.DbEngine, content: string, restart: T.DbRestartWhen) =>
			put<{ restarted: boolean; scheduled_at: number | null; restart_pending: string[]; content: string }>('/api/databases/tuning/raw', { engine, content, restart }),
		restart: (engine: T.DbEngine, when: 'now' | 'schedule') => post<{ restarted?: boolean; scheduled_at?: number | null }>('/api/databases/restart', { engine, when }),
		cancelRestart: (engine: T.DbEngine) => del<{ scheduled_at: null }>('/api/databases/restart', { engine }),
		status: (engine: T.DbEngine) => get<T.DbStatus>('/api/databases/status', { engine }),
		slowLog: (engine: T.DbEngine, limit = 100) => get<T.DbSlowLog>('/api/databases/slow-log', { engine, limit }),
		remote: (engine: T.DbEngine) => get<T.DbRemote>('/api/databases/remote', { engine }),
		/** the CA certificate (PEM text) clients use to verify the server */
		caPem: (engine: T.DbEngine) => request<string>('GET', '/api/databases/remote/ca.pem', undefined, { engine }),
		processes: (engine: T.DbEngine) => get<T.DbProcess[]>('/api/databases/processes', { engine }),
		kill: (engine: T.DbEngine, id: number, mode: 'query' | 'connection') => del(`/api/databases/processes/${id}`, { engine, mode })
	},
	ftp: {
		list: () => get<T.FtpAccount[]>('/api/ftp'),
		info: () => get<{ host: string; port: number; passive_ports: string }>('/api/ftp/info'),
		create: (b: { login: string; password: string; dir: string; owner_id?: number }) => post<T.FtpAccount>('/api/ftp', b),
		update: (id: number, b: { password?: string; dir?: string; enabled?: boolean; note?: string }) => put<T.FtpAccount>(`/api/ftp/${id}`, b),
		remove: (id: number) => del(`/api/ftp/${id}`)
	},
	files: {
		list: (path: string, scope?: string) => get<{ path: string; entries: T.FileEntry[] }>('/api/files', { path, scope }),
		read: (path: string, scope?: string) => get<{ path: string; content: string; size: number; binary: boolean }>('/api/files/content', { path, scope }),
		write: (path: string, content: string, scope?: string) => request<void>('PUT', '/api/files/content' + qs({ scope }), { path, content }),
		mkdir: (path: string, scope?: string) => post<void>('/api/files/mkdir', { path }, { scope }),
		remove: (paths: string[], scope?: string) => post<void>('/api/files/delete', { paths }, { scope }),
		rename: (from: string, to: string, scope?: string) => post<void>('/api/files/rename', { from, to }, { scope }),
		copy: (from: string, to: string, scope?: string) => post<void>('/api/files/copy', { from, to }, { scope }),
		chmod: (path: string, mode: string, recursive: boolean, scope?: string) => post<void>('/api/files/chmod', { path, mode, recursive }, { scope }),
		extract: (path: string, dest: string, scope?: string) => post<void>('/api/files/extract', { path, dest }, { scope }),
		compress: (paths: string[], dest: string, format: 'zip' | 'tar_gz' | 'tar_zst', scope?: string) =>
			post<void>('/api/files/compress', { paths, dest, format }, { scope }),
		upload: (dir: string, files: File[], onProgress?: (p: number) => void, scope?: string) =>
			upload<void>('/api/files/upload' + qs({ path: dir, scope }), files, onProgress),
		download: (path: string, scope?: string) => download('/api/files/download', { path, scope }, path.split('/').pop() || 'file')
	},
	logs: {
		sources: () => get<T.LogSource[]>('/api/logs/sources'),
		query: (q: T.LogQuery) => get<T.LogPage>('/api/logs/query', q),
		/** live tail WebSocket URL (same filters as query) */
		streamUrl: (q: Omit<T.LogQuery, 'limit' | 'before' | 'until'>) => wsUrl('/api/logs/stream', q),
		download: (q: Omit<T.LogQuery, 'limit' | 'before'> & { format: 'log' | 'gz' }) => download('/api/logs/download', q, `logs.${q.format === 'gz' ? 'log.gz' : 'log'}`),
		alerts: () => get<T.LogAlert[]>('/api/logs/alerts'),
		createAlert: (b: T.LogAlertIn) => post<T.LogAlert>('/api/logs/alerts', b),
		updateAlert: (id: number, b: Partial<T.LogAlertIn>) => put<T.LogAlert>(`/api/logs/alerts/${id}`, b),
		removeAlert: (id: number) => del(`/api/logs/alerts/${id}`),
		testAlert: (id: number) => post<T.LogAlertTest>(`/api/logs/alerts/${id}/test`)
	},
	audit: {
		/** since/until: unix milliseconds */
		list: (q: { user?: string; action?: string; target?: string; since?: number; until?: number; q?: string; page?: number; size?: number }) =>
			get<T.AuditPage>('/api/audit', q),
		export: (q: { user?: string; action?: string; target?: string; since?: number; until?: number; q?: string }) =>
			download('/api/audit/export', { ...q, format: 'csv' }, 'audit.csv')
	},
	cfiles: {
		list: (id: string, path: string) => get<T.CDir>(`/api/docker/containers/${enc(id)}/files`, { path }),
		read: (id: string, path: string) => get<T.CFileContent>(`/api/docker/containers/${enc(id)}/files/content`, { path }),
		write: (id: string, b: { path: string; content: string; encoding: 'utf8' | 'base64'; create?: boolean }) =>
			put<void>(`/api/docker/containers/${enc(id)}/files/content`, b),
		upload: (id: string, dir: string, files: File[], overwrite: boolean, onProgress?: (pct: number) => void) =>
			upload<{ uploaded?: number }>(`/api/docker/containers/${enc(id)}/files/upload${qs({ path: dir, overwrite: overwrite ? 1 : 0 })}`, files, onProgress),
		mkdir: (id: string, path: string) => post<void>(`/api/docker/containers/${enc(id)}/files/mkdir`, { path }),
		rename: (id: string, from: string, to: string) => post<void>(`/api/docker/containers/${enc(id)}/files/rename`, { from, to }),
		extract: (id: string, path: string, dest: string) =>
			post<{ dest: string; files: number; bytes: number }>(`/api/docker/containers/${enc(id)}/files/extract`, { path, dest }),
		remove: (id: string, path: string, recursive: boolean) => del(`/api/docker/containers/${enc(id)}/files`, { path, recursive: recursive ? 1 : 0 }),
		download: (id: string, path: string, name: string) => download(`/api/docker/containers/${enc(id)}/files/download`, { path }, name)
	},
	docker: {
		info: () => get<Record<string, unknown>>('/api/docker/info'),
		containers: () => get<T.Container[]>('/api/docker/containers'),
		create: (b: Record<string, unknown>) => post<{ id: string }>('/api/docker/containers', b),
		inspect: (id: string) => get<Record<string, unknown>>(`/api/docker/containers/${enc(id)}`),
		action: (id: string, a: 'start' | 'stop' | 'restart' | 'kill' | 'pause' | 'unpause') => post<void>(`/api/docker/containers/${enc(id)}/${a}`),
		remove: (id: string, force = true, volumes = false) => del(`/api/docker/containers/${enc(id)}`, { force, volumes }),
		images: () => get<T.DockerImage[]>('/api/docker/images'),
		pull: (image: string) => post<JobStart>('/api/docker/images/pull', { image }),
		removeImage: (id: string, force = false) => del(`/api/docker/images/${enc(id)}`, { force }),
		pruneImages: () => post<{ reclaimed?: number }>('/api/docker/images/prune'),
		volumes: () => get<T.DockerVolume[]>('/api/docker/volumes'),
		createVolume: (name: string) => post<T.DockerVolume>('/api/docker/volumes', { name }),
		removeVolume: (name: string) => del(`/api/docker/volumes/${enc(name)}`),
		pruneVolumes: () => post<{ reclaimed?: number }>('/api/docker/volumes/prune'),
		networks: () => get<T.DockerNetwork[]>('/api/docker/networks'),
		createNetwork: (name: string, driver?: string) => post<T.DockerNetwork>('/api/docker/networks', { name, driver }),
		removeNetwork: (id: string) => del(`/api/docker/networks/${enc(id)}`),
		stacks: () => get<T.Stack[]>('/api/docker/stacks'),
		stack: (id: number) => get<{ stack: T.Stack; compose: string; env: string }>(`/api/docker/stacks/${id}`),
		createStack: (b: { name: string; compose: string; env?: string; owner_id?: number }) => post<T.Stack>('/api/docker/stacks', b),
		updateStack: (id: number, b: { compose: string; env?: string }) => put<T.Stack>(`/api/docker/stacks/${id}`, b),
		stackAction: (id: number, a: 'up' | 'down' | 'restart' | 'pull' | 'start' | 'stop') => post<JobStart>(`/api/docker/stacks/${id}/${a}`),
		removeStack: (id: number) => del(`/api/docker/stacks/${id}`),
		monitor: () => get<T.Monitor>('/api/docker/monitor'),
		alerts: () => get<T.ContainerAlerts>('/api/docker/monitor/alerts'),
		saveAlerts: (b: T.ContainerAlerts) => put<T.ContainerAlerts>('/api/docker/monitor/alerts', b),
		setLimits: (id: string, b: { cpus: number | null; memory_mb: number | null }) =>
			post<{ nano_cpus: number; memory: number; warning?: string | null }>(`/api/docker/containers/${enc(id)}/limits`, b)
	},
	cron: {
		list: () => get<T.CronJob[]>('/api/cron'),
		create: (b: { name: string; schedule: string; command: string; enabled?: boolean; owner_id?: number }) => post<T.CronJob>('/api/cron', b),
		update: (id: number, b: Partial<{ name: string; schedule: string; command: string; enabled: boolean }>) => put<T.CronJob>(`/api/cron/${id}`, b),
		remove: (id: number) => del(`/api/cron/${id}`),
		run: (id: number) => post<JobStart>(`/api/cron/${id}/run`)
	},
	webEngines: {
		list: () => get<T.WebEngine[]>('/api/web-engines'),
		restart: (engine: T.WebEngineName) => post<void>(`/api/web-engines/${engine}/restart`)
	},
	backupFull: {
		config: () => get<T.FullBackupConfig>('/api/backup-full/config'),
		saveConfig: (b: Record<string, unknown>) => put<T.FullBackupConfig>('/api/backup-full/config', b),
		testDestination: (id: number | string) => post<{ ok: boolean; error: string | null; latency_ms: number | null; host_key_fp?: string | null }>(`/api/backup-full/destinations/${enc(String(id))}/test`),
		revealPassphrase: (password: string) => post<{ passphrase: string }>('/api/backup-full/passphrase/reveal', { password }),
		run: (scope?: Partial<T.BackupScope>) => post<JobStart>('/api/backup-full/run', scope ? { scope } : {}),
		/** remote: also list what the destinations hold (slower) */
		sets: (remote = false) => get<T.BackupSet[]>('/api/backup-full/sets', { remote: remote ? 1 : undefined }),
		set: (id: string) => get<T.BackupSetDetail>(`/api/backup-full/sets/${enc(id)}`),
		fetch: (id: string) => post<JobStart>(`/api/backup-full/sets/${enc(id)}/fetch`),
		removeSet: (id: string, remote: boolean) => del(`/api/backup-full/sets/${enc(id)}`, { remote: remote ? 1 : undefined }),
		download: (id: string, file: string) => download(`/api/backup-full/sets/${enc(id)}/items/${enc(file)}/download`, undefined, file),
		tree: (id: string, file: string, path = '') => get<T.BackupTreeEntry[]>(`/api/backup-full/sets/${enc(id)}/items/${enc(file)}/tree`, { path }),
		extract: (id: string, file: string, b: { paths: string[]; to: 'download' | 'original' | 'folder'; folder?: string; owner?: string }) =>
			post<JobStart>(`/api/backup-full/sets/${enc(id)}/items/${enc(file)}/extract`, b),
		restore: (b: { set_id: string; file: string; mode: 'original' | 'new'; new_name?: string; mailbox?: string; confirm: string }) =>
			post<JobStart>('/api/backup-full/restore', b),
		verify: (set_id?: string) => post<JobStart>('/api/backup-full/verify', set_id ? { set_id } : {})
	},
	backups: {
		list: () => get<T.Backup[]>('/api/backups'),
		create: (kind: T.BackupKind, target_id: number) => post<JobStart>('/api/backups', { kind, target_id }),
		download: (b: T.Backup) => download(`/api/backups/${b.id}/download`, undefined, b.file_name),
		restore: (id: number) => post<JobStart>(`/api/backups/${id}/restore`),
		remove: (id: number) => del(`/api/backups/${id}`),
		schedules: () => get<T.BackupSchedule[]>('/api/backups/schedules'),
		addSchedule: (b: { kind: string; target_id: number; schedule: string; keep: number }) => post<T.BackupSchedule>('/api/backups/schedules', b),
		removeSchedule: (id: number) => del(`/api/backups/schedules/${id}`)
	},
	mail: {
		overview: () => get<{ installed: boolean; domains: T.MailDomain[] }>('/api/mail'),
		addDomain: (b: { domain: string; active?: boolean; quota_mb?: number; mailbox_quota_mb?: number }) => post<T.MailDomain>('/api/mail/domains', b),
		updateDomain: (domain: string, b: { active?: boolean; quota_mb?: number; mailbox_quota_mb?: number }) => put<T.MailDomain>(`/api/mail/domains/${enc(domain)}`, b),
		removeDomain: (domain: string) => del(`/api/mail/domains/${enc(domain)}`),
		mailboxes: (domain: string) => get<T.Mailbox[]>(`/api/mail/domains/${enc(domain)}/mailboxes`),
		addMailbox: (b: { address: string; password: string; full_name: string; quota_mb: number; active: boolean }) => post<T.Mailbox>('/api/mail/mailboxes', b),
		updateMailbox: (address: string, b: { password?: string; full_name?: string; quota_mb?: number; active?: boolean }) =>
			put<T.Mailbox>(`/api/mail/mailboxes/${enc(address)}`, b),
		removeMailbox: (address: string) => del(`/api/mail/mailboxes/${enc(address)}`),
		aliases: (domain: string) => get<T.MailAlias[]>(`/api/mail/domains/${enc(domain)}/aliases`),
		addAlias: (b: T.MailAlias) => post<T.MailAlias>('/api/mail/aliases', b),
		updateAlias: (address: string, b: Partial<T.MailAlias>) => put<T.MailAlias>(`/api/mail/aliases/${enc(address)}`, b),
		removeAlias: (address: string) => del(`/api/mail/aliases/${enc(address)}`),
		dns: (domain: string) => get<T.MailDnsRecord[]>(`/api/mail/domains/${enc(domain)}/dns`),
		publishDns: (domain: string, cf_config_id: number) =>
			post<{ created: string[]; skipped: string[] }>(`/api/mail/domains/${enc(domain)}/dns/cloudflare`, { cf_config_id }),
		tls: () => get<T.MailTls>('/api/mail/tls'),
		setTls: (cert_id: number) => put<T.MailTls>('/api/mail/tls', { cert_id }),
		issueTls: (b: { challenge?: 'http01' | 'dns01'; cf_config_id?: number | null }) =>
			post<{ certificate_id: number; job_id: string }>('/api/mail/tls/issue', b),
		webmail: () => get<T.WebmailOverview>('/api/mail/webmail'),
		addWebmailDomain: (mail_domain: string, replace_website = false) =>
			post<JobStart>('/api/mail/webmail/domains', { mail_domain, replace_website: replace_website || undefined }),
		removeWebmailDomain: (domain: string, deleteCert = false) => del(`/api/mail/webmail/domains/${enc(domain)}`, { delete_cert: deleteCert ? 1 : undefined }),
		installManageSieve: (restart = false) => post<JobStart>('/api/mail/webmail/managesieve', restart ? { restart: true } : {}),
		importRoundcube: (website_id?: number) => post<JobStart>('/api/mail/webmail/import-roundcube', { website_id }),
		dkim: (domain: string) => get<T.Dkim>(`/api/mail/domains/${enc(domain)}/dkim`),
		generateDkim: (domain: string, force = false) => post<T.Dkim>(`/api/mail/domains/${enc(domain)}/dkim`, { force }),
		// phase 12 (F7): email DNS wizard
		dnsCheck: (domain: string) => get<T.MailDnsReport>(`/api/mail/domains/${enc(domain)}/dns/check`),
		dnsFix: (domain: string, checks: string[], cf_config_id?: number) =>
			post<T.MailDnsFixResult>(`/api/mail/domains/${enc(domain)}/dns/fix`, { checks, cf_config_id }),
		// phase 12 (F12): mail operations
		queue: () => get<T.MailQueue>('/api/mail/queue'),
		queueHeaders: (id: string) => get<{ id: string; headers: { name: string; value: string }[] }>(`/api/mail/queue/${enc(id)}/headers`),
		queueFlush: () => post<{ flushed: boolean }>('/api/mail/queue/flush'),
		queueDelete: (b: { ids?: string[]; sender?: string; domain?: string }) => post<{ deleted: number }>('/api/mail/queue/delete', b),
		spamHistory: (limit = 200) => get<T.SpamRow[]>('/api/mail/spam/history', { limit }),
		spamStat: () => get<Record<string, unknown>>('/api/mail/spam/stat'),
		spamLearn: (file: File, spam: boolean) => {
			const f = new FormData();
			f.append('spam', spam ? '1' : '0');
			f.append('file', file, file.name);
			return upload<{ learned: boolean; message: string }>('/api/mail/spam/learn', f);
		},
		deliverability: () => get<T.Deliverability | null>('/api/mail/deliverability'),
		deliverabilityCheck: () => post<T.Deliverability>('/api/mail/deliverability/check'),
		importMailbox: (b: { mailbox: string; host: string; port: number; security: 'ssl' | 'starttls'; username: string; password: string }) =>
			post<JobStart>('/api/mail/import', b),
		delivery: (address: string, q?: { since?: number; until?: number; limit?: number }) =>
			get<{ address: string; entries: T.LogEntry[]; truncated: boolean }>('/api/mail/delivery', { address, ...(q || {}) })
	},
	firewall: {
		get: () => get<T.Firewall>('/api/firewall'),
		add: (b: { action: 'allow' | 'deny' | 'limit'; port: string; proto: 'tcp' | 'udp' | 'any'; from?: string; comment?: string }) =>
			post<void>('/api/firewall/rules', b),
		remove: (n: number) => del(`/api/firewall/rules/${n}`),
		enable: (enabled: boolean) => post<void>('/api/firewall/enable', { enabled })
	},
	security: {
		waf: () => get<T.WafOverview>('/api/security/waf'),
		saveWaf: (g: T.WafGlobal) => put<T.WafOverview>('/api/security/waf', g),
		events: (q: { site?: string; lines?: number }) => get<T.WafEvent[]>('/api/security/waf/events', q),
		installModsec: () => post<JobStart>('/api/security/modsecurity/install'),
		fail2ban: () => get<T.Fail2ban>('/api/security/fail2ban'),
		saveFail2ban: (s: T.F2bSettings) => put<T.Fail2ban>('/api/security/fail2ban', s),
		ban: (jail: string, ip: string) => post<void>('/api/security/fail2ban/ban', { jail, ip }),
		unban: (ip: string, jail?: string) => post<void>('/api/security/fail2ban/unban', { jail, ip }),
		installFail2ban: () => post<JobStart>('/api/security/fail2ban/install')
	},
	notifications: {
		settings: () => get<T.NotifySettings>('/api/notifications/settings'),
		save: (b: {
			telegram_bot_token?: string;
			telegram_chat_id?: string;
			events?: Partial<T.NotifyEvents>;
			thresholds?: Partial<T.NotifyThresholds>;
			quiet?: { from: string; to: string };
		}) => put<T.NotifySettings>('/api/notifications/settings', b),
		test: () => post<{ ok: boolean }>('/api/notifications/test'),
		log: (limit = 100) => get<T.NotifyLog[]>('/api/notifications/log', { limit })
	},
	metrics: {
		host: (range: T.Range) => get<{ points: T.HostPoint[] }>('/api/metrics/host', { range }),
		containers: (range: T.Range = '1h') => get<{ containers: { name: string; cpu: number; mem: number }[] }>('/api/metrics/containers', { range }),
		container: (name: string, range: T.Range) => get<{ bucket?: number; points: T.ResourcePoint[] }>(`/api/metrics/containers/${enc(name)}`, { range }),
		stack: (name: string, range: T.Range) => get<{ bucket?: number; points: T.ResourcePoint[] }>(`/api/metrics/stacks/${enc(name)}`, { range }),
		websiteTraffic: (id: number, range: T.Range) => get<T.Traffic>(`/api/websites/${id}/traffic`, { range }),
		proxyTraffic: (id: number, range: T.Range) => get<T.Traffic>(`/api/proxies/${id}/traffic`, { range }),
		traffic: (range: T.Range) => get<{ sites: T.TrafficSite[] }>('/api/metrics/traffic', { range })
	},
	telegram: {
		bot: () => get<T.TelegramBot>('/api/telegram/bot'),
		saveBot: (b: Partial<Pick<T.TelegramBot, 'enabled' | 'actions' | 'summary_enabled' | 'summary_time'>>) => put<T.TelegramBot>('/api/telegram/bot', b),
		pair: () => post<T.TelegramPairing>('/api/telegram/pairing'),
		pairing: (id: string) => get<T.TelegramPairingStatus>(`/api/telegram/pairing/${enc(id)}`),
		links: (all = false) => get<T.TelegramLink[]>('/api/telegram/links', all ? { all: 1 } : undefined),
		unlink: (id: number) => del(`/api/telegram/links/${id}`)
	},
	dockerUpdates: {
		list: () => get<T.ImageUpdate[]>('/api/docker/updates'),
		check: (images?: string[]) => post<JobStart>('/api/docker/updates/check', images ? { images } : {}),
		settings: () => get<T.DockerUpdateSettings>('/api/docker/updates/settings'),
		saveSettings: (s: T.DockerUpdateSettings) => put<T.DockerUpdateSettings>('/api/docker/updates/settings', s),
		runs: (target?: string) => get<T.UpdateRun[]>('/api/docker/update-runs', target ? { target } : undefined),
		updateContainer: (id: string, backup_volumes: boolean) => post<JobStart>(`/api/docker/containers/${enc(id)}/update`, { backup_volumes }),
		containerRollbacks: (id: string) => get<T.RollbackTag[]>(`/api/docker/containers/${enc(id)}/rollbacks`),
		rollbackContainer: (id: string, tag: string) => post<JobStart>(`/api/docker/containers/${enc(id)}/rollback`, { tag }),
		updateStack: (id: number, b: { services?: string[]; backup_volumes: boolean }) => post<JobStart>(`/api/docker/stacks/${id}/update`, b),
		stackRollbacks: (id: number) => get<T.RollbackTag[]>(`/api/docker/stacks/${id}/rollbacks`),
		rollbackStack: (id: number, service: string, tag: string) => post<JobStart>(`/api/docker/stacks/${id}/rollback`, { service, tag }),
		registries: () => get<T.DockerRegistry[]>('/api/docker/registries'),
		addRegistry: (b: { registry: string; username: string; password: string; owner_id?: number }) => post<unknown>('/api/docker/registries', b),
		removeRegistry: (id: number) => del(`/api/docker/registries/${id}`),
		trivy: () => get<T.TrivyStatus>('/api/docker/trivy'),
		installTrivy: () => post<JobStart>('/api/docker/trivy/install', {}),
		trivyDb: () => post<JobStart>('/api/docker/trivy/db-update'),
		scan: (image: string) => post<JobStart>('/api/docker/images/scan', { image }),
		scanResult: (image: string) => get<{ summary: T.ScanSummary | null; vulns: T.Vuln[] }>('/api/docker/images/scan', { image })
	},
	protection: {
		get: (kind: 'website' | 'proxy', id: number) => get<T.ProtectionView>(`/api/${kind === 'website' ? 'websites' : 'proxies'}/${id}/protection`),
		save: (kind: 'website' | 'proxy', id: number, protection: T.Protection) =>
			put<T.ProtectionView>(`/api/${kind === 'website' ? 'websites' : 'proxies'}/${id}/protection`, { protection }),
		defaults: () => get<T.ProtectionDefaults>('/api/security/protection/defaults'),
		geo: () => get<T.GeoStatus>('/api/security/geo'),
		geoUpdate: () => post<JobStart>('/api/security/geo/update')
	},
	analytics: {
		site: (kind: 'website' | 'proxy', id: number, range: T.AnalyticsRange) => get<T.Analytics>(`/api/${kind === 'website' ? 'websites' : 'proxies'}/${id}/analytics`, { range }),
		export: (kind: 'website' | 'proxy', id: number, range: T.AnalyticsRange, name: string) =>
			download(`/api/${kind === 'website' ? 'websites' : 'proxies'}/${id}/analytics/export`, { range }, `${name}-${range}.csv`),
		summary: (range: T.AnalyticsRange) => get<{ sites: T.AnalyticsSite[] }>('/api/analytics/summary', { range }),
		engines: (range: '1h' | '24h' = '24h') => get<{ engines: T.EngineTraffic[] }>('/api/analytics/engines', { range })
	},
	malware: {
		status: () => get<T.MalwareStatus>('/api/malware/status'),
		install: () => post<JobStart>('/api/malware/install'),
		settings: () => get<T.MalwareSettings>('/api/malware/settings'),
		saveSettings: (b: T.MalwareSettings) => put<T.MalwareSettings>('/api/malware/settings', b),
		scan: (b: { website_id?: number; all?: boolean; maildir?: boolean }) => post<{ job_id: string; run_id: number }>('/api/malware/scan', b),
		runs: (website_id?: number) => get<T.MalwareRun[]>('/api/malware/runs', { website_id }),
		findings: (q?: { website_id?: number; status?: string; kind?: string; run_id?: number }) => get<T.MalwareFinding[]>('/api/malware/findings', q),
		act: (id: number, action: T.MalwareAction) => post<T.MalwareFinding>(`/api/malware/findings/${id}/${action}`),
		bulk: (ids: number[], action: T.MalwareAction) => post<{ done: number[]; failed: { id: number; error: string }[] }>('/api/malware/findings/bulk', { ids, action }),
		allowlist: () => get<T.MalwareAllow[]>('/api/malware/allowlist'),
		removeAllow: (sha256: string) => del(`/api/malware/allowlist/${enc(sha256)}`)
	},
	apps: {
		list: () => get<T.AppDef[]>('/api/apps'),
		install: (id: string, b: Record<string, unknown>) => post<T.AppInstallResult>(`/api/apps/${enc(id)}/install`, b)
	}
};
