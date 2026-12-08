// Tiny client for the neximus-webmail API. Cookies (wm_sid / wm_k) are set by the server; every non-GET request
// carries `X-Webmail: 1` (CSRF guard). Errors are `{error}` JSON → ApiError.
import type * as T from './types';

export class ApiError extends Error {
	constructor(
		public status: number,
		message: string,
		public body: Record<string, unknown> = {}
	) {
		super(message);
	}
}

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(f: () => void) {
	onUnauthorized = f;
}

async function req<R>(method: string, path: string, body?: unknown, opts: { raw?: boolean; quiet401?: boolean } = {}): Promise<R> {
	const headers: Record<string, string> = {};
	let payload: BodyInit | undefined;
	if (method !== 'GET') headers['X-Webmail'] = '1';
	if (body instanceof FormData) payload = body;
	else if (body !== undefined) {
		headers['Content-Type'] = 'application/json';
		payload = JSON.stringify(body);
	}
	let res: Response;
	try {
		res = await fetch('/api' + path, { method, headers, body: payload, credentials: 'same-origin' });
	} catch {
		throw new ApiError(0, 'Network error');
	}
	if (!res.ok) {
		let data: Record<string, unknown> = {};
		try {
			data = await res.json();
		} catch {
			/* not json */
		}
		if (res.status === 401 && !opts.quiet401) onUnauthorized?.();
		throw new ApiError(res.status, String(data.error ?? res.statusText ?? 'Error'), data);
	}
	if (opts.raw) return res as unknown as R;
	if (res.status === 204) return undefined as R;
	const ct = res.headers.get('content-type') ?? '';
	if (!ct.includes('json')) return undefined as R;
	return res.json();
}

const get = <R>(p: string) => req<R>('GET', p);
const post = <R>(p: string, b?: unknown) => req<R>('POST', p, b ?? {});
const put = <R>(p: string, b?: unknown) => req<R>('PUT', p, b ?? {});
const patch = <R>(p: string, b?: unknown) => req<R>('PATCH', p, b ?? {});
const del = <R>(p: string) => req<R>('DELETE', p);
const q = (o: Record<string, string | number | boolean | undefined | null>) => {
	const s = new URLSearchParams();
	for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '') s.set(k, String(v));
	const r = s.toString();
	return r ? '?' + r : '';
};
const enc = encodeURIComponent;

export const api = {
	session: () => req<T.Session>('GET', '/session', undefined, { quiet401: true }),
	login: (b: { email: string; password: string; totp?: string; remember?: boolean }) =>
		req<T.Session>('POST', '/login', b, { quiet401: true }),
	logout: () => post('/logout'),

	folders: () => get<T.Folder[]>('/folders'),
	createFolder: (name: string, parent?: string | null) => post('/folders', { name, parent: parent ?? undefined }),
	renameFolder: (path: string, new_name: string, new_parent?: string | null) =>
		patch('/folders', { path, new_name, new_parent: new_parent ?? undefined }),
	deleteFolder: (path: string) => del('/folders' + q({ path })),
	emptyFolder: (path: string) => post('/folders/empty', { path }),

	messages: (p: {
		folder: string;
		page?: number;
		size?: number;
		q?: string;
		scope?: string;
		filter?: string;
		sort?: string;
		order?: string;
		threads?: boolean;
	}) => get<T.ListResult>('/messages' + q({ ...p, threads: p.threads ? 1 : undefined })),
	message: (folder: string, uid: number, peek = false, images = false) =>
		get<T.Message>(`/messages/${uid}` + q({ folder, peek: peek ? 1 : undefined, images: images ? 1 : undefined })),
	attachmentUrl: (folder: string, uid: number, part: string, inline = false) =>
		`/api/messages/${uid}/attachments/${enc(part)}` + q({ folder, inline: inline ? 1 : undefined }),
	rawUrl: (folder: string, uid: number) => `/api/messages/${uid}/raw` + q({ folder }),
	flags: (folder: string, uids: number[], add: string[] = [], remove: string[] = []) =>
		post('/messages/flags', { folder, uids, add, remove }),
	move: (folder: string, uids: number[], to: string) => post('/messages/move', { folder, uids, to }),
	copy: (folder: string, uids: number[], to: string) => post('/messages/copy', { folder, uids, to }),
	remove: (folder: string, uids: number[]) => post('/messages/delete', { folder, uids }),
	spam: (folder: string, uids: number[], spam: boolean) => post('/messages/spam', { folder, uids, spam }),
	allowImages: (sender: string) => post('/messages/allow-images', { sender }),

	upload: (file: File, onProgress?: (pct: number) => void) =>
		new Promise<T.Upload>((resolve, reject) => {
			const x = new XMLHttpRequest();
			x.open('POST', '/api/uploads');
			x.setRequestHeader('X-Webmail', '1');
			x.withCredentials = true;
			x.upload.onprogress = (e) => e.lengthComputable && onProgress?.(Math.round((e.loaded / e.total) * 100));
			x.onload = () => {
				let data: Record<string, unknown> = {};
				try {
					data = JSON.parse(x.responseText);
				} catch {
					/* ignore */
				}
				if (x.status >= 200 && x.status < 300) resolve(data as unknown as T.Upload);
				else reject(new ApiError(x.status, String(data.error ?? 'Upload failed')));
			};
			x.onerror = () => reject(new ApiError(0, 'Network error'));
			const f = new FormData();
			f.append('file', file);
			x.send(f);
		}),
	saveDraft: (c: T.Compose) => post<{ uid: number }>('/drafts', c),
	send: (c: T.Compose) => post<{ ok: boolean; saved?: boolean }>('/send', c),

	contacts: (p: { q?: string; group?: number } = {}) => get<T.Contact[]>('/contacts' + q(p)),
	createContact: (c: Partial<T.Contact>) => post<T.Contact>('/contacts', c),
	updateContact: (id: number, c: Partial<T.Contact>) => put<T.Contact>(`/contacts/${id}`, c),
	deleteContact: (id: number) => del(`/contacts/${id}`),
	importContacts: (file: File) => {
		const f = new FormData();
		f.append('file', file);
		return post<{ imported?: number; skipped?: number }>('/contacts/import', f);
	},
	exportContactsUrl: () => '/api/contacts/export',
	suggest: (term: string) => get<T.Suggestion[]>('/contacts/suggest' + q({ q: term })),
	groups: () => get<T.ContactGroup[]>('/contact-groups'),
	createGroup: (name: string, members: number[] = []) => post<T.ContactGroup>('/contact-groups', { name, members }),
	updateGroup: (id: number, g: Partial<T.ContactGroup>) => put<T.ContactGroup>(`/contact-groups/${id}`, g),
	deleteGroup: (id: number) => del(`/contact-groups/${id}`),

	identities: () => get<T.Identity[]>('/identities'),
	createIdentity: (i: Partial<T.Identity>) => post<T.Identity>('/identities', i),
	updateIdentity: (id: number, i: Partial<T.Identity>) => put<T.Identity>(`/identities/${id}`, i),
	deleteIdentity: (id: number) => del(`/identities/${id}`),

	settings: () => get<T.Settings>('/settings'),
	saveSettings: (s: T.Settings) => put<T.Settings>('/settings', s),
	filters: () => get<T.Filters>('/filters'),
	saveFilters: (rules: T.FilterRule[], replace_foreign = false) => put<T.Filters>('/filters', { rules, replace_foreign }),
	vacation: () => get<T.Vacation>('/vacation'),
	saveVacation: (v: T.Vacation, replace_foreign = false) => put<T.Vacation>('/vacation', { ...v, replace_foreign }),

	totp: () => get<{ enabled: boolean }>('/security/totp'),
	totpSetup: () => post<{ secret: string; otpauth_url: string }>('/security/totp/setup'),
	totpEnable: (code: string) => post('/security/totp/enable', { code }),
	totpDisable: (code: string) => post('/security/totp/disable', { code }),
	sessions: () => get<T.SessionRow[]>('/security/sessions'),
	revokeSession: (id: string) => del(`/security/sessions/${enc(id)}`)
};
