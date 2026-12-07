// Phase 9: collaborators (viewer / operator / manager) and what each role may do (docs/API.md "Sharing & ownership transfer").
// Every resource answer carries `access`; older servers do not, then the caller is its owner (or an admin) as before.
import { t } from './i18n.svelte';
import { session } from './session.svelte';
import type { Access, FeatureKey, ResourceType, ShareRole, Shareable } from './types';
import type { Filter } from './components/DataTable.svelte';

export const ROLES: ShareRole[] = ['viewer', 'operator', 'manager'];
const RANK: Record<Access, number> = { viewer: 1, operator: 2, manager: 3, owner: 4, admin: 5 };

/** the caller's access to a resource */
export function accessOf(r: Shareable | null | undefined): Access {
	if (r?.access) return r.access;
	return session.isAdmin ? 'admin' : 'owner';
}

/** a collaborator role, not the owner or an admin */
export function isShared(r: Shareable | null | undefined): boolean {
	const a = accessOf(r);
	return a === 'viewer' || a === 'operator' || a === 'manager';
}

/** may the caller do something that needs `need`? (owner-only actions: delete, transfer, sharing) */
export function allowed(r: Shareable | null | undefined, need: Access): boolean {
	if (session.readOnly && need !== 'viewer') return false;
	return RANK[accessOf(r)] >= RANK[need];
}

/** tooltip for a button the role does not allow (empty when allowed) */
export function deniedHint(r: Shareable | null | undefined, need: Access): string {
	if (allowed(r, need)) return '';
	if (session.readOnly) return t('Read-only view');
	const a = accessOf(r);
	if (need === 'owner' || need === 'admin') return t('Only the owner or an administrator can do this.');
	return t('Your role ({role}) does not allow this; it needs {need}.', { role: roleLabel(a), need: roleLabel(need) });
}

export function roleLabel(a: Access): string {
	return { admin: t('Administrator'), owner: t('Owner'), manager: t('Manager'), operator: t('Operator'), viewer: t('Viewer') }[a] ?? a;
}
export function rolePill(a: Access): string {
	return a === 'manager' ? 'pill-violet' : a === 'operator' ? 'pill-blue' : a === 'viewer' ? 'pill-zinc' : 'pill-green';
}

export function typeLabel(rt: ResourceType): string {
	return { website: t('Website'), proxy: t('Reverse proxy'), stack: t('Stack'), container: t('Container'), database: t('Database'), mail_domain: t('Mail domain') }[rt] ?? rt;
}

/** feature permission a collaborator needs for the share to work */
export const FEATURE_OF: Record<ResourceType, FeatureKey> = {
	website: 'can_manage_web_hosting',
	proxy: 'can_manage_proxy_ssl',
	stack: 'can_manage_docker',
	container: 'can_manage_docker',
	database: 'can_manage_dbms',
	mail_domain: 'can_manage_mail'
};

/** what each role adds, per resource type (the doc's table; each role also has everything of the roles before it) */
export function roleAbilities(rt: ResourceType): Record<ShareRole, string> {
	switch (rt) {
		case 'website':
			return {
				viewer: t('See details, logs, traffic and PHP info.'),
				operator: t('+ file manager limited to the site folder, .htaccess, purge LSCache.'),
				manager: t('+ settings (domains, PHP, rewrite, engine, WAF, SSL), site backups and restore, an FTP account limited to the site folder.')
			};
		case 'stack':
		case 'container':
			return {
				viewer: t('See details, logs and resource usage.'),
				operator: t('+ start, stop, restart and the container terminal.'),
				manager: t('+ edit compose and .env, redeploy, pull images, resource limits, stack backups.')
			};
		case 'database':
			return {
				viewer: t('See details, size and tables.'),
				operator: t('+ SQL client in read-only mode (SELECT, SHOW, EXPLAIN).'),
				manager: t('+ full SQL client, import, backup and restore, grants of database users on this database.')
			};
		case 'proxy':
			return {
				viewer: t('See details and logs.'),
				operator: t('+ enable and disable.'),
				manager: t('+ edit the proxy and its SSL.')
			};
		case 'mail_domain':
			return {
				viewer: t('See the domain and its mailboxes.'),
				operator: t('+ reset mailbox passwords, aliases, quotas.'),
				manager: t('+ create and delete mailboxes, DKIM and DNS, catch-all.')
			};
	}
}

/** multi-line tooltip of a role for a resource type */
export function roleTooltip(rt: ResourceType, role: ShareRole): string {
	const a = roleAbilities(rt);
	const upto = ROLES.slice(0, ROLES.indexOf(role) + 1);
	return upto.map((r) => `${roleLabel(r)}: ${a[r]}`).join('\n') + '\n' + t('Delete, transfer and sharing stay with the owner and administrators.');
}

/** DataTable quick filter: shared with me / my own (only offered when the list holds shared rows) */
export function sharedFilter<T extends Shareable>(): Filter<T> {
	return {
		key: 'shared',
		label: t('Access'),
		options: [
			{ value: 'shared', label: t('Shared with me'), test: (r) => isShared(r) },
			{ value: 'own', label: session.isAdmin ? t('Not shared with me') : t('My own'), test: (r) => !isShared(r) }
		]
	};
}
