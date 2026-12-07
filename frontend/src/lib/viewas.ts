// "View as tenant": an admin looks at the panel through a tenant's read-only token (POST /api/admin/users/{id}/view-as).
import { goto } from '$app/navigation';
import { api } from './api';
import { session } from './session.svelte';
import { toasts } from './ui.svelte';
import { t } from './i18n.svelte';
import type { User } from './types';

const TENANTS_KEY = 'cockpit.tenants';

/** tenants an admin can view as (cached so the switcher still lists them while viewing) */
export function cachedTenants(): Pick<User, 'id' | 'username'>[] {
	try {
		return JSON.parse(sessionStorage.getItem(TENANTS_KEY) || '[]');
	} catch {
		return [];
	}
}

export async function loadTenants(): Promise<Pick<User, 'id' | 'username'>[]> {
	if (!session.isAdmin || session.readOnly) return cachedTenants();
	try {
		const all = await api.admin.users();
		const list = all.filter((u) => u.role !== 'admin' && u.active).map((u) => ({ id: u.id, username: u.username }));
		try {
			sessionStorage.setItem(TENANTS_KEY, JSON.stringify(list));
		} catch {
			/* private mode */
		}
		return list;
	} catch {
		return cachedTenants();
	}
}

async function reloadMe() {
	const me = await api.auth.me();
	session.user = me.user;
	session.usage = me.usage;
}

export async function viewAs(id: number) {
	try {
		// switching from one tenant to another: start again from the admin's own token
		if (session.viewAs) session.endView();
		const r = await api.admin.viewAs(id);
		session.beginView(r.access_token, r.user);
		await reloadMe();
		toasts.ok(t('Viewing as {user} (read-only)', { user: r.user.username }));
		goto('/');
	} catch (e) {
		toasts.error(e);
	}
}

export async function exitView() {
	session.endView();
	try {
		await reloadMe();
	} catch (e) {
		toasts.error(e);
	}
	goto('/admin/users');
}
