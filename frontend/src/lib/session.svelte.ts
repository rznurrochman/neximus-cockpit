// Who is logged in. The access token lives in memory (and sessionStorage, so a reload keeps it);
// the refresh token is an httpOnly cookie the browser sends to /api/auth/*.
//
// "View as tenant": an admin swaps to a read-only token of a tenant; the admin's own token waits in `viewAs`
// (also in sessionStorage) and comes back on exit or when the view token expires.
import type { FeatureKey, ResourceType, SharedResource, Usage, User } from './types';

const KEY = 'cockpit.at';
const VIEW_KEY = 'cockpit.view';

type ViewState = { username: string; adminToken: string; adminName: string };

function load(): string | null {
	try {
		return sessionStorage.getItem(KEY);
	} catch {
		return null;
	}
}

function loadView(): ViewState | null {
	try {
		const v = sessionStorage.getItem(VIEW_KEY);
		return v ? (JSON.parse(v) as ViewState) : null;
	} catch {
		return null;
	}
}

class Session {
	token = $state<string | null>(typeof sessionStorage !== 'undefined' ? load() : null);
	user = $state<User | null>(null);
	usage = $state<Usage | null>(null);
	ready = $state(false);
	viewAs = $state<ViewState | null>(typeof sessionStorage !== 'undefined' ? loadView() : null);
	/** phase 9: resources other users shared with me (GET /api/shares/mine; empty for admins and older servers) */
	shared = $state<SharedResource[]>([]);

	/** a module tab is reachable through an (active) share even without the feature permission of its own */
	hasShare(types: ResourceType[] | null | undefined): boolean {
		if (!types?.length) return false;
		return this.shared.some((s) => types.includes(s.resource_type) && s.active !== false);
	}

	get isAdmin() {
		return this.user?.role === 'admin';
	}

	/** read-only tenant view of an admin */
	get readOnly() {
		return !!this.viewAs;
	}

	can(f: FeatureKey | 'admin' | null | undefined): boolean {
		if (!f) return true;
		if (!this.user) return false;
		if (this.user.role === 'admin') return true;
		if (f === 'admin') return false;
		return !!this.user.permissions?.[f];
	}

	setToken(t: string | null) {
		this.token = t;
		try {
			if (t) sessionStorage.setItem(KEY, t);
			else sessionStorage.removeItem(KEY);
		} catch {
			/* private mode */
		}
	}

	private saveView() {
		try {
			if (this.viewAs) sessionStorage.setItem(VIEW_KEY, JSON.stringify(this.viewAs));
			else sessionStorage.removeItem(VIEW_KEY);
		} catch {
			/* private mode */
		}
	}

	/** switch to a tenant's read-only token, keeping the admin's own aside */
	beginView(viewToken: string, user: User) {
		const adminToken = this.viewAs?.adminToken ?? this.token;
		const adminName = this.viewAs?.adminName ?? this.user?.username ?? '';
		if (!adminToken) return;
		this.viewAs = { username: user.username, adminToken, adminName };
		this.saveView();
		this.setToken(viewToken);
		this.user = user;
		this.usage = null;
	}

	/** back to the admin's own session (the caller reloads /api/auth/me) */
	endView() {
		if (!this.viewAs) return;
		const t = this.viewAs.adminToken;
		this.viewAs = null;
		this.saveView();
		this.setToken(t);
	}

	/** the server says this is no view (stale state after a reload): keep the token, drop the view record */
	forgetView() {
		this.viewAs = null;
		this.saveView();
	}

	clear() {
		this.viewAs = null;
		this.saveView();
		this.setToken(null);
		this.user = null;
		this.usage = null;
		this.shared = [];
	}
}

export const session = new Session();
