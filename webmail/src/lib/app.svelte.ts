// Global webmail state: session, settings, folders, the current message list, selection and open message.
import { goto } from '$app/navigation';
import { api, ApiError } from './api';
import { i18n, t } from './i18n.svelte';
import { ui } from './ui.svelte';
import { DEFAULT_SETTINGS } from './types';
import type { Folder, Message, MessageSummary, Session, Settings, Compose, KeptAttachment } from './types';

export type ListQuery = {
	q: string;
	scope: 'all' | 'subject' | 'from' | 'to' | 'body';
	filter: '' | 'unread' | 'flagged' | 'attachments';
	sort: 'date' | 'from' | 'subject' | 'size';
	order: 'desc' | 'asc';
};

export type ComposeInit = Partial<Compose> & {
	mode?: 'new' | 'reply' | 'reply_all' | 'forward' | 'draft';
	quote_html?: string;
	/** attachments kept from the source message (forward) or the draft being edited; sent as `forward_attachments` */
	forward_files?: KeptAttachment[];
};
export type ComposeWin = { id: number; init: ComposeInit; minimized: boolean; maximized: boolean };

const SPECIAL_ORDER = ['inbox', 'drafts', 'sent', 'archive', 'junk', 'trash'];
const FAV_KEY = 'webmail.favourites';

function applyTheme(s: Settings) {
	const dark = s.theme === 'dark' || (s.theme === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
	document.documentElement.classList.toggle('dark', dark);
	document.documentElement.classList.toggle('compact', s.density === 'compact');
	try {
		localStorage.setItem('webmail.theme', s.theme);
		localStorage.setItem('webmail.density', s.density);
	} catch {
		/* ignore */
	}
}

class App {
	session = $state<Session | null>(null);
	settings = $state<Settings>({ ...DEFAULT_SETTINGS });
	booted = $state(false);

	folders = $state<Folder[]>([]);
	favourites = $state<string[]>([]);
	folder = $state('INBOX');
	query = $state<ListQuery>({ q: '', scope: 'all', filter: '', sort: 'date', order: 'desc' });

	items = $state<MessageSummary[]>([]);
	total = $state(0);
	page = $state(1);
	loading = $state(false);
	loadingMore = $state(false);
	listError = $state<string | null>(null);

	selected = $state<Set<number>>(new Set());
	anchor: number | null = null;
	openUid = $state<number | null>(null);
	message = $state<Message | null>(null);
	messageLoading = $state(false);

	composers = $state<ComposeWin[]>([]);
	railOpen = $state(false); // mobile drawer
	private composeSeq = 0;
	private listSeq = 0;
	private es: EventSource | null = null;
	private markTimer: ReturnType<typeof setTimeout> | null = null;

	get currentFolder(): Folder | undefined {
		return this.folders.find((f) => f.path === this.folder);
	}
	/** folders messages can be moved into / opened */
	get selectableFolders(): Folder[] {
		return this.orderedFolders.filter((f) => f.selectable !== false);
	}
	get hasMore() {
		return this.items.length < this.total;
	}
	folderBySpecial(s: string): Folder | undefined {
		return this.folders.find((f) => f.special === s);
	}
	folderLabel(f: Folder | undefined): string {
		if (!f) return this.folder;
		const map: Record<string, string> = {
			inbox: 'Inbox',
			sent: 'Sent',
			drafts: 'Drafts',
			junk: 'Junk',
			trash: 'Trash',
			archive: 'Archive'
		};
		return f.special ? t(map[f.special]) : f.name;
	}
	/** Folders in display order: specials first, then the rest alphabetically (tree order kept by path). */
	get orderedFolders(): Folder[] {
		const sp = this.folders
			.filter((f) => f.special && !f.parent)
			.sort((a, b) => SPECIAL_ORDER.indexOf(a.special!) - SPECIAL_ORDER.indexOf(b.special!));
		const rest = this.folders.filter((f) => !sp.includes(f)).sort((a, b) => a.path.localeCompare(b.path));
		return [...sp, ...rest];
	}

	// ---- boot / session ----
	async boot() {
		try {
			const s = await api.session();
			await this.setSession(s);
		} catch (e) {
			if (!(e instanceof ApiError) || e.status !== 401) ui.error(e);
			this.session = null;
		}
		this.booted = true;
	}

	async setSession(s: Session) {
		this.session = s;
		this.settings = { ...DEFAULT_SETTINGS, ...(s.settings ?? {}) };
		applyTheme(this.settings);
		if (this.settings.language !== i18n.lang) await i18n.set(this.settings.language);
		try {
			this.favourites = JSON.parse(localStorage.getItem(FAV_KEY) ?? '[]');
		} catch {
			this.favourites = [];
		}
	}

	async saveSettings(next: Settings) {
		const saved = await api.saveSettings(next);
		this.settings = { ...DEFAULT_SETTINGS, ...(saved ?? next) };
		applyTheme(this.settings);
		if (this.settings.language !== i18n.lang) await i18n.set(this.settings.language);
	}

	previewTheme(s: Settings) {
		applyTheme(s);
	}

	async logout() {
		try {
			await api.logout();
		} catch {
			/* ignore */
		}
		this.reset();
		goto('/login');
	}

	reset() {
		this.stopEvents();
		this.session = null;
		this.folders = [];
		this.items = [];
		this.total = 0;
		this.message = null;
		this.openUid = null;
		this.selected = new Set();
		this.composers = [];
	}

	// ---- folders ----
	async loadFolders() {
		try {
			this.folders = await api.folders();
		} catch (e) {
			ui.error(e);
		}
	}

	toggleFavourite(path: string) {
		this.favourites = this.favourites.includes(path) ? this.favourites.filter((p) => p !== path) : [...this.favourites, path];
		try {
			localStorage.setItem(FAV_KEY, JSON.stringify(this.favourites));
		} catch {
			/* ignore */
		}
	}

	adjustUnread(path: string, delta: number) {
		const f = this.folders.find((x) => x.path === path);
		if (f) f.unread = Math.max(0, f.unread + delta);
	}

	// ---- list ----
	async selectFolder(path: string) {
		const f = this.folders.find((x) => x.path === path);
		if (f && f.selectable === false) return;
		if (path !== this.folder) {
			this.folder = path;
			this.query = { ...this.query, q: '', filter: '' };
		}
		this.closeMessage();
		this.railOpen = false;
		await this.loadList(true);
	}

	async loadList(reset = true) {
		const seq = ++this.listSeq;
		if (reset) {
			this.loading = true;
			this.page = 1;
			this.selected = new Set();
		} else this.loadingMore = true;
		this.listError = null;
		try {
			const r = await api.messages({
				folder: this.folder,
				page: this.page,
				size: this.settings.page_size,
				q: this.query.q || undefined,
				scope: this.query.q ? this.query.scope : undefined,
				filter: this.query.filter || undefined,
				sort: this.query.sort,
				order: this.query.order,
				threads: this.settings.threads && !this.query.q
			});
			if (seq !== this.listSeq) return;
			this.total = r.total;
			this.items = reset ? r.items : [...this.items, ...r.items.filter((m) => !this.items.some((x) => x.uid === m.uid))];
		} catch (e) {
			if (seq !== this.listSeq) return;
			this.listError = e instanceof Error ? e.message : String(e);
		} finally {
			if (seq === this.listSeq) {
				this.loading = false;
				this.loadingMore = false;
			}
		}
	}

	async loadMore() {
		if (this.loadingMore || this.loading || !this.hasMore) return;
		this.page += 1;
		await this.loadList(false);
	}

	setQuery(p: Partial<ListQuery>) {
		this.query = { ...this.query, ...p };
		this.loadList(true);
	}

	// ---- selection ----
	toggleSelect(uid: number, ev?: { shiftKey?: boolean }) {
		const s = new Set(this.selected);
		if (ev?.shiftKey && this.anchor !== null) {
			const a = this.items.findIndex((m) => m.uid === this.anchor);
			const b = this.items.findIndex((m) => m.uid === uid);
			if (a >= 0 && b >= 0) {
				const [lo, hi] = a < b ? [a, b] : [b, a];
				for (let i = lo; i <= hi; i++) s.add(this.items[i].uid);
				this.selected = s;
				return;
			}
		}
		if (s.has(uid)) s.delete(uid);
		else s.add(uid);
		this.anchor = uid;
		this.selected = s;
	}
	selectAll(on: boolean) {
		this.selected = on ? new Set(this.items.map((m) => m.uid)) : new Set();
	}
	/** uids an action applies to: the selection, else the open message; threads expand to all their uids. */
	targetUids(uids?: number[]): number[] {
		const base = uids ?? (this.selected.size ? [...this.selected] : this.openUid !== null ? [this.openUid] : []);
		const out = new Set<number>();
		for (const u of base) {
			const m = this.items.find((x) => x.uid === u);
			for (const x of m?.thread_uids?.length ? m.thread_uids : [u]) out.add(x);
		}
		return [...out];
	}

	// ---- open message ----
	async open(uid: number) {
		this.openUid = uid;
		this.messageLoading = true;
		if (this.markTimer) clearTimeout(this.markTimer);
		const delay = this.settings.mark_read_after_s;
		try {
			const m = await api.message(this.folder, uid, delay !== 0);
			if (this.openUid !== uid) return;
			this.message = m;
			const row = this.items.find((x) => x.uid === uid);
			if (delay === 0 && row && !row.seen) {
				row.seen = true;
				this.adjustUnread(this.folder, -1);
			} else if (delay > 0 && row && !row.seen) {
				this.markTimer = setTimeout(() => {
					if (this.openUid === uid) this.setFlag([uid], 'seen', true);
				}, delay * 1000);
			}
		} catch (e) {
			ui.error(e);
			if (this.openUid === uid) this.openUid = null;
		} finally {
			if (this.openUid === uid) this.messageLoading = false;
		}
	}

	closeMessage() {
		this.openUid = null;
		this.message = null;
		this.messageLoading = false;
	}

	/** Open next/previous row (j/k). */
	step(dir: 1 | -1) {
		if (!this.items.length) return;
		const i = this.items.findIndex((m) => m.uid === this.openUid);
		const n = i < 0 ? 0 : Math.min(this.items.length - 1, Math.max(0, i + dir));
		this.open(this.items[n].uid);
	}

	// ---- actions (optimistic) ----
	async setFlag(uids: number[], flag: 'seen' | 'flagged', on: boolean) {
		const all = this.targetUids(uids);
		if (!all.length) return;
		let unreadDelta = 0;
		for (const m of this.items)
			if (all.includes(m.uid) || m.thread_uids?.some((u) => all.includes(u))) {
				if (flag === 'seen' && m.seen !== on) unreadDelta += on ? -1 : 1;
				m[flag] = on;
			}
		if (this.message && all.includes(this.message.uid)) this.message[flag] = on;
		if (unreadDelta) this.adjustUnread(this.folder, unreadDelta);
		try {
			await api.flags(this.folder, all, on ? [flag] : [], on ? [] : [flag]);
		} catch (e) {
			ui.error(e);
			this.loadList(true);
		}
	}

	private dropRows(all: number[]) {
		const idx = this.items.findIndex((m) => m.uid === this.openUid);
		const removedOpen = this.openUid !== null && all.includes(this.openUid);
		const gone = this.items.filter((m) => all.includes(m.uid));
		const unread = gone.filter((m) => !m.seen).length;
		this.items = this.items.filter((m) => !all.includes(m.uid));
		this.total = Math.max(0, this.total - gone.length);
		if (unread) this.adjustUnread(this.folder, -unread);
		this.selected = new Set();
		if (removedOpen) {
			const next = this.items[Math.min(idx, this.items.length - 1)];
			if (next && this.settings.reading_pane !== 'off' && typeof window !== 'undefined' && window.innerWidth >= 1024)
				this.open(next.uid);
			else this.closeMessage();
		}
		return { unread, count: gone.length };
	}

	async move(to: string, uids?: number[]) {
		const all = this.targetUids(uids);
		if (!all.length || to === this.folder) return;
		if (this.folders.find((f) => f.path === to)?.selectable === false) return;
		const from = this.folder;
		const r = this.dropRows(all);
		this.adjustUnread(to, r.unread);
		const dest = this.folders.find((f) => f.path === to);
		try {
			await api.move(from, all, to);
			ui.toast(t('Moved {n} to {folder}', { n: all.length, folder: this.folderLabel(dest) }), 'success');
		} catch (e) {
			ui.error(e);
			this.loadList(true);
		}
		this.loadFolders();
	}

	async remove(uids?: number[]) {
		const all = this.targetUids(uids);
		if (!all.length) return;
		const sp = this.currentFolder?.special;
		if (sp === 'trash' || sp === 'junk') {
			const ok = await ui.confirm({
				title: t('Delete permanently?'),
				message: t('{n} message(s) will be deleted forever.', { n: all.length }),
				ok: t('Delete'),
				danger: true
			});
			if (!ok) return;
		}
		this.dropRows(all);
		try {
			await api.remove(this.folder, all);
			ui.toast(sp === 'trash' || sp === 'junk' ? t('Deleted') : t('Moved to Trash'), 'success');
		} catch (e) {
			ui.error(e);
			this.loadList(true);
		}
		this.loadFolders();
	}

	async archive(uids?: number[]) {
		const a = this.folderBySpecial('archive');
		if (!a) {
			ui.toast(t('No Archive folder'), 'error');
			return;
		}
		await this.move(a.path, uids);
	}

	async spam(spam: boolean, uids?: number[]) {
		const all = this.targetUids(uids);
		if (!all.length) return;
		this.dropRows(all);
		try {
			await api.spam(this.folder, all, spam);
			ui.toast(spam ? t('Reported as spam') : t('Marked as not spam'), 'success');
		} catch (e) {
			ui.error(e);
			this.loadList(true);
		}
		this.loadFolders();
	}

	// ---- compose windows ----
	compose(init: ComposeInit = {}) {
		const mobile = typeof window !== 'undefined' && window.innerWidth < 768;
		if (this.composers.length >= 3) this.composers = this.composers.slice(1);
		this.composers = [...this.composers.map((c) => ({ ...c, minimized: true })), { id: ++this.composeSeq, init, minimized: false, maximized: mobile }];
	}
	closeCompose(id: number) {
		this.composers = this.composers.filter((c) => c.id !== id);
	}

	// ---- live events (SSE) ----
	startEvents() {
		if (this.es || typeof EventSource === 'undefined') return;
		const es = new EventSource('/api/events', { withCredentials: true });
		this.es = es;
		es.onmessage = (ev) => {
			let d: { type: string; folder?: string; uid?: number; folders?: { path: string; unread: number; total: number }[] };
			try {
				d = JSON.parse(ev.data);
			} catch {
				return;
			}
			if (d.type === 'counts' && d.folders) {
				for (const c of d.folders) {
					const f = this.folders.find((x) => x.path === c.path);
					if (f) {
						f.unread = c.unread;
						f.total = c.total;
					}
				}
			} else if (d.type === 'new' && d.folder) {
				if (d.folder === this.folder && !this.query.q && this.page === 1) this.refreshTop();
				this.notify();
			} else if (d.type === 'changed' && d.folder === this.folder && !this.query.q) {
				this.refreshTop();
			}
		};
		es.onerror = () => {
			// The browser reconnects by itself; a 401 closes it.
			if (es.readyState === EventSource.CLOSED) {
				this.es = null;
				setTimeout(() => this.session && this.startEvents(), 15000);
			}
		};
	}
	stopEvents() {
		this.es?.close();
		this.es = null;
	}

	private refreshing = false;
	/** Merge the first page into the list without losing scroll position / selection. */
	async refreshTop() {
		if (this.refreshing) return;
		this.refreshing = true;
		try {
			const r = await api.messages({
				folder: this.folder,
				page: 1,
				size: this.settings.page_size,
				filter: this.query.filter || undefined,
				sort: this.query.sort,
				order: this.query.order,
				threads: this.settings.threads
			});
			if (this.page === 1 && this.selected.size === 0) {
				// Only one page loaded: the server's first page is the truth (also drops expunged rows).
				this.items = r.items;
			} else {
				const fresh = r.items.filter((m) => !this.items.some((x) => x.uid === m.uid));
				const byUid = new Map(r.items.map((m) => [m.uid, m]));
				this.items = [...fresh, ...this.items.map((m) => byUid.get(m.uid) ?? m)];
			}
			this.total = r.total;
		} catch {
			/* ignore background errors */
		} finally {
			this.refreshing = false;
		}
	}

	private notify() {
		if (!this.settings.notifications || typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
		if (document.visibilityState === 'visible') return;
		try {
			new Notification(t('New mail'), { body: this.session?.email ?? '', icon: '/favicon.svg', tag: 'webmail-new' });
		} catch {
			/* ignore */
		}
	}
}

export const app = new App();
