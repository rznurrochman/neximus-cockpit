// Navigation: a short list of modules (sidebar), each with tabs (the bar under the page header).
// Every tab keeps its own URL, so deep links and the browser history work as before.
import type { Component } from 'svelte';
import type { FeatureKey, ResourceType } from './types';
import {
	LayoutDashboard,
	Globe,
	Waypoints,
	ShieldCheck,
	Cloud,
	Database,
	FolderUp,
	FolderOpen,
	Box,
	Layers,
	Disc3,
	HardDrive,
	Network,
	SquareTerminal,
	Clock,
	Archive,
	Mail,
	BrickWall,
	Activity,
	Users,
	ScrollText,
	Settings,
	Shield,
	ShieldBan,
	Store,
	Bell,
	Server,
	ShieldHalf,
	UsersRound,
	HardDriveUpload,
	UserRound,
	FileCode,
	Gauge,
	ChartLine,
	ArchiveRestore,
	Logs,
	HeartPulse,
	PanelsTopLeft,
	KeyRound,
	Stethoscope,
	Eraser,
	PackageCheck,
	ChartNoAxesCombined,
	Blocks,
	Cpu,
	Inbox,
	Bug
} from '@lucide/svelte';

type Icon = Component<{ size?: number; class?: string }>;
export type Perm = FeatureKey | 'admin';
/** share: resource types whose shares (phase 9) also open this tab */
export type NavItem = { href: string; label: string; icon: Icon; perm?: Perm; share?: ResourceType[] };
export type Module = { id: string; label: string; icon: Icon; badge?: string; tabs: NavItem[] };

export const modules: Module[] = [
	{
		id: 'overview',
		label: 'Overview',
		icon: LayoutDashboard,
		tabs: [
			{ href: '/', label: 'Overview', icon: LayoutDashboard },
			{ href: '/health', label: 'Health', icon: Stethoscope, perm: 'admin' },
			{ href: '/uptime', label: 'Uptime', icon: HeartPulse },
			{ href: '/uptime/status-pages', label: 'Status pages', icon: PanelsTopLeft, perm: 'admin' }
		]
	},
	{
		id: 'hosting',
		label: 'Web Hosting',
		icon: Globe,
		badge: 'PHP/Nginx',
		tabs: [
			{ href: '/websites', label: 'Websites', icon: Globe, perm: 'can_manage_web_hosting', share: ['website'] },
			{ href: '/apps', label: 'Apps', icon: Store, perm: 'can_manage_web_hosting' },
			{ href: '/wordpress', label: 'WordPress', icon: Blocks, perm: 'can_manage_web_hosting', share: ['website'] },
			{ href: '/apps-runtimes', label: 'Runtimes', icon: Cpu, perm: 'admin' },
			{ href: '/analytics', label: 'Analytics', icon: ChartNoAxesCombined, perm: 'admin' }
		]
	},
	{
		id: 'edge',
		label: 'Proxy, SSL & DNS',
		icon: ShieldCheck,
		badge: 'CF + LE',
		tabs: [
			{ href: '/proxies', label: 'Reverse Proxy', icon: Waypoints, perm: 'can_manage_proxy_ssl', share: ['proxy'] },
			{ href: '/ssl', label: 'SSL', icon: ShieldCheck, perm: 'can_manage_proxy_ssl' },
			{ href: '/cloudflare', label: 'Cloudflare DNS', icon: Cloud, perm: 'can_manage_proxy_ssl' }
		]
	},
	{
		id: 'dbms',
		label: 'Databases',
		icon: Database,
		badge: 'Maria/PG',
		tabs: [
			{ href: '/databases', label: 'Databases', icon: Database, perm: 'can_manage_dbms', share: ['database'] },
			{ href: '/databases/users', label: 'Users', icon: UsersRound, perm: 'can_manage_dbms' },
			{ href: '/databases/remote', label: 'Remote access', icon: Network, perm: 'can_manage_dbms' },
			{ href: '/databases/sessions', label: 'Sessions', icon: Activity, perm: 'can_manage_dbms' },
			{ href: '/databases/tuning', label: 'Tuning', icon: Gauge, perm: 'admin' },
			{ href: '/databases/status', label: 'Status', icon: ChartLine, perm: 'admin' }
		]
	},
	{
		id: 'files',
		label: 'FTP & Files',
		icon: HardDriveUpload,
		tabs: [
			{ href: '/ftp', label: 'FTP', icon: FolderUp, perm: 'can_manage_ftp' },
			{ href: '/files', label: 'Files', icon: FolderOpen, perm: 'can_manage_files' }
		]
	},
	{
		id: 'docker',
		label: 'Docker Engine',
		icon: Box,
		badge: 'Compose',
		tabs: [
			{ href: '/docker/containers', label: 'Containers', icon: Box, perm: 'can_manage_docker', share: ['container', 'stack'] },
			{ href: '/docker/monitor', label: 'Monitor', icon: Activity, perm: 'can_manage_docker' },
			{ href: '/docker/stacks', label: 'Stacks', icon: Layers, perm: 'can_manage_docker', share: ['stack'] },
			{ href: '/docker/images', label: 'Images', icon: Disc3, perm: 'can_manage_docker' },
			{ href: '/docker/updates', label: 'Updates', icon: PackageCheck, perm: 'can_manage_docker', share: ['container', 'stack'] },
			{ href: '/docker/volumes', label: 'Volumes', icon: HardDrive, perm: 'can_manage_docker' },
			{ href: '/docker/networks', label: 'Networks', icon: Network, perm: 'can_manage_docker' }
		]
	},
	{
		id: 'mail',
		label: 'Mail',
		icon: Mail,
		badge: 'Postfix',
		tabs: [
			{ href: '/mail', label: 'Mail', icon: Mail, perm: 'can_manage_mail', share: ['mail_domain'] },
			{ href: '/mail/ops', label: 'Operations', icon: Inbox, perm: 'can_manage_mail', share: ['mail_domain'] }
		]
	},
	{
		id: 'security',
		label: 'Security',
		icon: ShieldHalf,
		badge: 'WAF',
		tabs: [
			{ href: '/security/waf', label: 'WAF', icon: Shield, perm: 'admin' },
			{ href: '/security/fail2ban', label: 'Fail2ban', icon: ShieldBan, perm: 'admin' },
			{ href: '/security/login', label: 'Login', icon: KeyRound, perm: 'admin' },
			{ href: '/security/malware', label: 'Malware', icon: Bug, perm: 'can_manage_web_hosting', share: ['website'] },
			{ href: '/firewall', label: 'Firewall', icon: BrickWall, perm: 'admin' }
		]
	},
	{
		id: 'system',
		label: 'System',
		icon: Server,
		tabs: [
			{ href: '/services', label: 'Services', icon: Activity, perm: 'admin' },
			{ href: '/php', label: 'PHP', icon: FileCode, perm: 'admin' },
			{ href: '/cron', label: 'Cron', icon: Clock, perm: 'can_manage_cron' },
			{ href: '/backups', label: 'Backups', icon: Archive, perm: 'can_manage_backups' },
			{ href: '/backups/full', label: 'Full backup', icon: ArchiveRestore, perm: 'admin' },
			{ href: '/logs', label: 'Logs', icon: Logs },
			{ href: '/maintenance/cleanup', label: 'Disk cleanup', icon: Eraser, perm: 'admin' },
			{ href: '/terminal', label: 'Terminal', icon: SquareTerminal, perm: 'can_use_terminal' }
		]
	},
	{
		id: 'rbac',
		label: 'Users & RBAC',
		icon: UsersRound,
		badge: 'Admin',
		tabs: [
			{ href: '/admin/users', label: 'Users', icon: Users, perm: 'admin' },
			{ href: '/admin/audit', label: 'Audit log', icon: ScrollText, perm: 'admin' },
			{ href: '/admin/notifications', label: 'Notifications', icon: Bell, perm: 'admin' },
			{ href: '/admin/settings', label: 'Settings', icon: Settings, perm: 'admin' }
		]
	}
];

/** pages reached from the user menu, not the sidebar */
export const extraPages: NavItem[] = [{ href: '/account', label: 'Account', icon: UserRound }];

const allTabs = () => modules.flatMap((m) => m.tabs.map((t) => ({ m, t })));

function matches(path: string, href: string) {
	return href === '/' ? path === '/' : path === href || path.startsWith(href + '/');
}

/** module and tab of a path (longest matching tab href) */
export function locate(path: string): { module: Module | null; tab: NavItem | null } {
	let best: { m: Module; t: NavItem } | null = null;
	for (const x of allTabs()) if (matches(path, x.t.href) && (!best || x.t.href.length > best.t.href.length)) best = x;
	if (best) return { module: best.m, tab: best.t };
	const extra = extraPages.find((p) => matches(path, p.href));
	return { module: null, tab: extra ?? null };
}

/** May the current user open this path? (feature permission, or a share of the tab's resource types) */
export function canOpen(path: string, can: (p: Perm | undefined) => boolean, hasShare: (t: ResourceType[] | undefined) => boolean): boolean {
	if (path === '/') return true;
	const tab = locate(path).tab;
	return can(tab?.perm) || hasShare(tab?.share);
}

/** Permission needed for a path (longest matching tab), for route guarding. */
export function permFor(path: string): Perm | undefined {
	if (path === '/') return undefined;
	return locate(path).tab?.perm;
}
