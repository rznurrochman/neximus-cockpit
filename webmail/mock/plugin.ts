// Dev-only fake cockpit-webmail API (vite `apply: 'serve'`): lets `npm run dev` exercise the whole UI without a mail
// server. Login with any address + password "demo" (TOTP 123456 when enabled). Never part of the production build.
import type { Plugin } from 'vite';
import type { IncomingMessage, ServerResponse } from 'node:http';

type Addr = { name: string | null; email: string };
type Msg = {
	uid: number;
	folder: string;
	from: Addr | null;
	to: Addr[];
	cc: Addr[];
	subject: string;
	text: string;
	html: string | null;
	date: number;
	size: number;
	seen: boolean;
	flagged: boolean;
	answered: boolean;
	forwarded: boolean;
	attachments: { part: string; filename: string; mime: string; size: number; inline: boolean; cid: string | null }[];
	thread: string;
	remote_images: number;
};

const NAMES = [
	['Budi Santoso', 'budi@contoh.co.id'],
	['Siti Rahma', 'siti.rahma@gmail.com'],
	['GitHub', 'noreply@github.com'],
	['Tokopedia', 'info@tokopedia.com'],
	['Andi Wijaya', 'andi@example.org'],
	['Dewi Lestari', 'dewi@example.com'],
	['Cloudflare', 'noreply@notify.cloudflare.com'],
	['Rina Kusuma', 'rina.k@yahoo.co.id'],
	['Bank Mandiri', 'notifikasi@bankmandiri.co.id'],
	['Agus Pratama', 'agus@erp-alpha.example']
];
const SUBJECTS = [
	'Rapat mingguan proyek ERP',
	'Invoice #2026-{n} sudah terbit',
	'[GitHub] Pull request #{n} merged',
	'Pesanan Anda sedang dikirim',
	'Laporan bulanan November',
	'Undangan: Review desain webmail',
	'Your Cloudflare certificate was renewed',
	'Pertanyaan tentang hosting',
	'Notifikasi transaksi',
	'Re: Penawaran kerja sama'
];

function makeState(email: string) {
	const me: Addr = { name: 'Halo', email };
	const folders = [
		{ path: 'INBOX', name: 'INBOX', parent: null, delimiter: '.', special: 'inbox', subscribed: true, selectable: true },
		{ path: 'Drafts', name: 'Drafts', parent: null, delimiter: '.', special: 'drafts', subscribed: true, selectable: true },
		{ path: 'Sent', name: 'Sent', parent: null, delimiter: '.', special: 'sent', subscribed: true, selectable: true },
		{ path: 'Archive', name: 'Archive', parent: null, delimiter: '.', special: 'archive', subscribed: true, selectable: true },
		{ path: 'Junk', name: 'Junk', parent: null, delimiter: '.', special: 'junk', subscribed: true, selectable: true },
		{ path: 'Trash', name: 'Trash', parent: null, delimiter: '.', special: 'trash', subscribed: true, selectable: true },
		{ path: 'Proyek', name: 'Proyek', parent: null, delimiter: '.', special: null, subscribed: true, selectable: false },
		{ path: 'Proyek.ERP', name: 'ERP', parent: 'Proyek', delimiter: '.', special: null, subscribed: true, selectable: true },
		{ path: 'Tagihan', name: 'Tagihan', parent: null, delimiter: '.', special: null, subscribed: true, selectable: true }
	];
	const msgs: Msg[] = [];
	let uid = 1;
	const now = Math.floor(Date.now() / 1000);
	for (let i = 0; i < 140; i++) {
		const [n, e] = NAMES[i % NAMES.length];
		const subj = SUBJECTS[(i * 7) % SUBJECTS.length].replace('{n}', String(1000 + i));
		const folder = i < 110 ? 'INBOX' : i < 120 ? 'Sent' : i < 125 ? 'Junk' : i < 130 ? 'Tagihan' : i < 135 ? 'Proyek.ERP' : 'Archive';
		const withAtt = i % 6 === 0;
		const text = `Halo,\n\nIni adalah pesan contoh nomor ${i + 1} untuk mencoba tampilan webmail. ${'Lorem ipsum dolor sit amet. '.repeat(3)}\n\nSalam,\n${n}`;
		msgs.push({
			uid: uid++,
			folder,
			from: folder === 'Sent' ? me : { name: n, email: e },
			to: folder === 'Sent' ? [{ name: n, email: e }] : [me],
			cc: i % 9 === 0 ? [{ name: 'Tim', email: 'tim@contoh.co.id' }] : [],
			subject: subj,
			text,
			html:
				i % 2 === 0
					? `<div style="font-family:Arial;color:#333"><h2 style="color:#f97316">${subj}</h2><p>Halo,</p><p>Ini adalah <b>pesan HTML</b> contoh nomor ${i + 1}. <a href="https://example.com">Tautan</a>.</p>${i % 4 === 0 ? '<p><img data-src="https://picsum.photos/400/120" alt="banner" width="400" height="120"></p>' : ''}<table border="1" cellpadding="6" style="border-collapse:collapse"><tr><td>Item</td><td>Rp 150.000</td></tr></table><blockquote>Kutipan pesan sebelumnya</blockquote></div>`
					: null,
			date: now - i * 3600 * 5 - 120,
			size: 4000 + i * 311,
			seen: i > 6 && i % 5 !== 0,
			flagged: i % 11 === 0,
			answered: i % 13 === 0,
			forwarded: false,
			attachments: withAtt
				? [
						{ part: '2', filename: `laporan-${i}.pdf`, mime: 'application/pdf', size: 182_000, inline: false, cid: null },
						{ part: '3', filename: 'foto.png', mime: 'image/png', size: 2_100, inline: false, cid: null }
					]
				: [],
			thread: i % 10 === 9 ? 'T' + (i - 1) : 'T' + i,
			remote_images: i % 4 === 0 ? 1 : 0
		});
	}
	return {
		me,
		folders,
		msgs,
		nextUid: uid,
		settings: {
			language: 'id',
			theme: 'system',
			density: 'comfortable',
			reading_pane: 'right',
			threads: true,
			page_size: 50,
			mark_read_after_s: 0,
			remote_images: 'ask',
			compose_format: 'html',
			undo_send_s: 5,
			signature_on_reply: true,
			notifications: false
		} as Record<string, unknown>,
		identities: [{ id: 1, name: 'Halo', email, reply_to: null, signature_html: '<div>--<br>Salam hangat,<br><b>Halo</b></div>', is_default: true }],
		contacts: NAMES.slice(0, 6).map(([n, e], i) => ({
			id: i + 1,
			name: n,
			emails: [e],
			phones: i % 2 ? ['+62 812 0000 00' + i] : [],
			org: i % 3 ? 'PT Contoh' : null,
			note: null,
			groups: i < 3 ? [1] : [],
			created_at: now - i * 86400
		})),
		groups: [{ id: 1, name: 'Kantor', members: [1, 2, 3] }],
		filters: {
			supported: true,
			rules: [
				{
					id: 'r1',
					name: 'Tagihan ke folder',
					enabled: true,
					match: 'any',
					conditions: [{ field: 'subject', op: 'contains', value: 'Invoice' }],
					actions: [{ type: 'move', value: 'Tagihan' }]
				}
			],
			foreign_script: null as string | null
		},
		vacation: { enabled: false, subject: 'Sedang cuti', body: 'Saya sedang cuti sampai minggu depan.', start: null, end: null, days: 7, addresses: [] as string[] },
		totp: false,
		allowedSenders: [] as string[],
		uploads: new Map<string, { filename: string; size: number; mime: string }>(),
		nextId: 100
	};
}

type State = ReturnType<typeof makeState>;
let state: State | null = null;
let loggedIn = false;

function send(res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) {
	res.statusCode = status;
	for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
	if (body === undefined) return res.end();
	res.setHeader('Content-Type', 'application/json');
	res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
	const chunks: Buffer[] = [];
	for await (const c of req) chunks.push(c as Buffer);
	return Buffer.concat(chunks);
}

function summary(s: State, m: Msg, threads = false) {
	const preview = m.text.replace(/\s+/g, ' ').slice(0, 160);
	const base = {
		uid: m.uid,
		folder: m.folder,
		from: m.from,
		to: m.to,
		subject: m.subject,
		preview,
		date: m.date,
		size: m.size,
		seen: m.seen,
		flagged: m.flagged,
		answered: m.answered,
		forwarded: m.forwarded,
		has_attachments: m.attachments.length > 0
	};
	if (!threads) return base;
	const th = s.msgs.filter((x) => x.folder === m.folder && x.thread === m.thread);
	return { ...base, thread_count: th.length, thread_uids: th.map((x) => x.uid) };
}

const counts = (s: State) =>
	s.folders.map((f) => {
		const ms = s.msgs.filter((m) => m.folder === f.path);
		return { ...f, unread: ms.filter((m) => !m.seen).length, total: ms.length };
	});

export function mockApi(): Plugin {
	return {
		name: 'webmail-mock-api',
		apply: 'serve',
		configureServer(server) {
			server.middlewares.use(async (req, res, next) => {
				const url = new URL(req.url ?? '/', 'http://x');
				if (!url.pathname.startsWith('/api/')) return next();
				const path = url.pathname.slice(4);
				const method = req.method ?? 'GET';
				if (method !== 'GET' && req.headers['x-webmail'] !== '1') return send(res, 403, { error: 'CSRF header missing' });
				let body: Record<string, any> = {};
				let raw: Buffer = Buffer.alloc(0);
				if (method !== 'GET') {
					raw = await readBody(req);
					if ((req.headers['content-type'] ?? '').includes('json') && raw.length) body = JSON.parse(raw.toString());
				}
				await new Promise((r) => setTimeout(r, 80)); // feel of a network

				if (path === '/login' && method === 'POST') {
					if (body.password !== 'demo') return send(res, 401, { error: 'Alamat email atau password salah.' });
					if (!state || state.me.email !== body.email) state = makeState(String(body.email));
					if (state.totp && body.totp !== '123456') return send(res, 428, { error: 'Kode 2FA diperlukan.', totp_required: true });
					loggedIn = true;
				}
				if (path === '/logout') {
					loggedIn = false;
					return send(res, 200, { ok: true });
				}
				if (!loggedIn || !state) return send(res, 401, { error: 'Not logged in' });
				const s = state;
				const findMsg = (uid: number) => s.msgs.find((m) => m.uid === uid);
				const sp = (sp: string) => s.folders.find((f) => f.special === sp)!.path;

				if (path === '/session' || path === '/login')
					return send(res, 200, {
						email: s.me.email,
						name: s.me.name,
						capabilities: { sieve: true, thread: true, idle: true },
						settings: s.settings,
						quota: { used_kb: 412_000, limit_kb: 1_048_576 }
					});
				if (path === '/events') {
					res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
					res.write(`data: ${JSON.stringify({ type: 'counts', folders: counts(s).map(({ path, unread, total }) => ({ path, unread, total })) })}\n\n`);
					const timer = setInterval(() => res.write(': ping\n\n'), 25000);
					const newMail = setTimeout(() => {
						const m = { ...s.msgs[3], uid: s.nextUid++, subject: 'Email baru masuk (live)', date: Math.floor(Date.now() / 1000), seen: false, folder: 'INBOX', thread: 'N' + Date.now() };
						s.msgs.push(m);
						res.write(`data: ${JSON.stringify({ type: 'new', folder: 'INBOX', uid: m.uid })}\n\n`);
						res.write(`data: ${JSON.stringify({ type: 'counts', folders: counts(s).map(({ path, unread, total }) => ({ path, unread, total })) })}\n\n`);
					}, 45000);
					req.on('close', () => {
						clearInterval(timer);
						clearTimeout(newMail);
					});
					return;
				}
				if (path === '/folders') {
					if (method === 'GET') return send(res, 200, counts(s));
					if (method === 'POST') {
						const p = body.parent ? `${body.parent}.${body.name}` : body.name;
						s.folders.push({ path: p, name: body.name, parent: body.parent ?? null, delimiter: '.', special: null, subscribed: true, selectable: true });
						return send(res, 200, { ok: true });
					}
					if (method === 'PATCH') {
						const f = s.folders.find((x) => x.path === body.path);
						if (!f) return send(res, 404, { error: 'Folder not found' });
						const np = f.parent ? `${f.parent}.${body.new_name}` : body.new_name;
						for (const m of s.msgs) if (m.folder === f.path) m.folder = np;
						f.path = np;
						f.name = body.new_name;
						return send(res, 200, { ok: true });
					}
					if (method === 'DELETE') {
						const p = url.searchParams.get('path');
						s.folders = s.folders.filter((x) => x.path !== p && x.parent !== p);
						s.msgs = s.msgs.filter((m) => m.folder !== p);
						return send(res, 200, { ok: true });
					}
				}
				if (path === '/folders/empty') {
					s.msgs = s.msgs.filter((m) => m.folder !== body.path);
					return send(res, 200, { ok: true });
				}
				if (path === '/messages' && method === 'GET') {
					const folder = url.searchParams.get('folder') ?? 'INBOX';
					const q = (url.searchParams.get('q') ?? '').toLowerCase();
					const filter = url.searchParams.get('filter');
					const sort = url.searchParams.get('sort') ?? 'date';
					const order = url.searchParams.get('order') ?? 'desc';
					const threads = url.searchParams.get('threads') === '1';
					const page = Number(url.searchParams.get('page') ?? 1);
					const size = Number(url.searchParams.get('size') ?? 50);
					let ms = s.msgs.filter((m) => m.folder === folder);
					if (q) ms = ms.filter((m) => (m.subject + ' ' + m.text + ' ' + (m.from?.email ?? '') + ' ' + (m.from?.name ?? '')).toLowerCase().includes(q));
					if (filter === 'unread') ms = ms.filter((m) => !m.seen);
					if (filter === 'flagged') ms = ms.filter((m) => m.flagged);
					if (filter === 'attachments') ms = ms.filter((m) => m.attachments.length);
					const key = (m: Msg) => (sort === 'from' ? (m.from?.name ?? '') : sort === 'subject' ? m.subject : sort === 'size' ? m.size : m.date);
					ms.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0) * (order === 'asc' ? 1 : -1));
					if (threads) {
						const seen = new Set<string>();
						ms = ms.filter((m) => (seen.has(m.thread) ? false : (seen.add(m.thread), true)));
					}
					return send(res, 200, { total: ms.length, page, items: ms.slice((page - 1) * size, page * size).map((m) => summary(s, m, threads)) });
				}
				const att = path.match(/^\/messages\/(\d+)\/attachments\/(.+)$/);
				if (att) {
					const m = findMsg(Number(att[1]));
					const a = m?.attachments.find((x) => x.part === decodeURIComponent(att[2]));
					if (!a) return send(res, 404, { error: 'Not found' });
					res.setHeader('Content-Disposition', `${url.searchParams.get('inline') ? 'inline' : 'attachment'}; filename="${a.filename}"`);
					if (a.mime === 'image/png') {
						res.setHeader('Content-Type', 'image/png');
						return res.end(
							Buffer.from(
								'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAKElEQVQ4T2P8z8Dwn4EIwDiqYdQwDAMDw8jAxkhMGI8aRrXQ0DAMAADZ/xAR3gN5DgAAAABJRU5ErkJggg==',
								'base64'
							)
						);
					}
					res.setHeader('Content-Type', 'text/plain');
					return res.end('Contoh lampiran (mock).');
				}
				const rawm = path.match(/^\/messages\/(\d+)\/raw$/);
				if (rawm) {
					res.setHeader('Content-Type', 'message/rfc822');
					res.setHeader('Content-Disposition', 'attachment; filename="message.eml"');
					return res.end('Subject: mock\r\n\r\nmock');
				}
				const one = path.match(/^\/messages\/(\d+)$/);
				if (one && method === 'GET') {
					const m = findMsg(Number(one[1]));
					if (!m) return send(res, 404, { error: 'Pesan tidak ditemukan.' });
					if (!url.searchParams.get('peek')) m.seen = true;
					const th = s.msgs.filter((x) => x.thread === m.thread && x.uid !== m.uid && x.folder === m.folder).sort((a, b) => a.date - b.date).slice(0, 50);
					const images = url.searchParams.get('images') === '1' || s.allowedSenders.includes(m.from?.email ?? '') || s.settings.remote_images === 'always';
					return send(res, 200, {
						...summary(s, m),
						message_id: `<${m.uid}@mock>`,
						in_reply_to: null,
						references: [],
						cc: m.cc,
						bcc: [],
						reply_to: [],
						html: images && m.html ? m.html.replace(/ data-src=/g, ' src=') : m.html,
						text: m.text,
						attachments: m.attachments,
						remote_images: m.remote_images,
						images_allowed: images,
						list_unsubscribe: m.from?.email.includes('noreply') ? 'https://example.com/unsubscribe' : null,
						auth: { spf: 'pass', dkim: m.uid % 3 ? 'pass' : 'none', dmarc: m.uid % 3 ? 'pass' : 'fail' },
						spam_score: m.folder === 'Junk' ? 9.4 : 1.2,
						read_receipt_to: null,
						thread: th.map((x) => summary(s, x))
					});
				}
				if (path === '/messages/flags') {
					for (const u of body.uids) {
						const m = findMsg(u);
						if (!m) continue;
						for (const f of body.add ?? []) (m as any)[f] = true;
						for (const f of body.remove ?? []) (m as any)[f] = false;
					}
					return send(res, 200, { ok: true });
				}
				if (path === '/messages/move' || path === '/messages/copy') {
					for (const u of body.uids) {
						const m = findMsg(u);
						if (!m) continue;
						if (path.endsWith('move')) m.folder = body.to;
						else s.msgs.push({ ...m, uid: s.nextUid++, folder: body.to });
					}
					return send(res, 200, { ok: true });
				}
				if (path === '/messages/delete') {
					const trash = sp('trash');
					if (body.folder === trash || body.folder === sp('junk')) s.msgs = s.msgs.filter((m) => !body.uids.includes(m.uid));
					else for (const m of s.msgs) if (body.uids.includes(m.uid)) m.folder = trash;
					return send(res, 200, { ok: true });
				}
				if (path === '/messages/spam') {
					for (const m of s.msgs) if (body.uids.includes(m.uid)) m.folder = body.spam ? sp('junk') : 'INBOX';
					return send(res, 200, { ok: true });
				}
				if (path === '/messages/allow-images') {
					s.allowedSenders.push(String(body.sender));
					return send(res, 200, { ok: true });
				}
				if (path === '/uploads') {
					const name = /filename="([^"]+)"/.exec(raw.toString('latin1'))?.[1] ?? 'file';
					const up = { id: 'up' + s.nextId++, filename: name, size: raw.length, mime: 'application/octet-stream' };
					s.uploads.set(up.id, up);
					return send(res, 200, up);
				}
				if (path === '/drafts') {
					const drafts = sp('drafts');
					// collect attachments before the old draft disappears (like the real server)
					const kept: Msg['attachments'] = [];
					for (const f of body.forward_attachments ?? []) {
						const a = findMsg(f.uid)?.attachments.find((x) => x.part === f.part);
						if (!a) return send(res, 422, { error: `Attachment ${f.folder}/${f.uid}/${f.part} not found.` });
						kept.push({ ...a });
					}
					for (const id of body.attachments ?? []) {
						const u = s.uploads.get(id);
						if (!u) return send(res, 422, { error: 'Upload expired.' });
						kept.push({ part: '', filename: u.filename, mime: u.mime, size: u.size, inline: false, cid: null });
					}
					kept.forEach((a, i) => (a.part = String(i + 2)));
					if (body.draft_uid) s.msgs = s.msgs.filter((m) => m.uid !== body.draft_uid);
					const uid = s.nextUid++;
					s.msgs.push({
						uid,
						folder: drafts,
						from: s.me,
						to: body.to ?? [],
						cc: body.cc ?? [],
						subject: body.subject || '(tanpa subjek)',
						text: body.text ?? '',
						html: body.html,
						date: Math.floor(Date.now() / 1000),
						size: 1000,
						seen: true,
						flagged: false,
						answered: false,
						forwarded: false,
						attachments: kept,
						thread: 'D' + uid,
						remote_images: 0
					});
					return send(res, 200, { uid });
				}
				if (path === '/send') {
					if (!body.to?.length && !body.cc?.length && !body.bcc?.length) return send(res, 422, { error: 'Tidak ada penerima.' });
					if (body.draft_uid) s.msgs = s.msgs.filter((m) => m.uid !== body.draft_uid);
					const uid = s.nextUid++;
					s.msgs.push({
						uid,
						folder: sp('sent'),
						from: s.me,
						to: body.to,
						cc: body.cc ?? [],
						subject: body.subject,
						text: body.text ?? '',
						html: body.html,
						date: Math.floor(Date.now() / 1000),
						size: 2000,
						seen: true,
						flagged: false,
						answered: false,
						forwarded: false,
						attachments: [],
						thread: 'S' + uid,
						remote_images: 0
					});
					for (const id of body.attachments ?? []) s.uploads.delete(id);
					return send(res, 200, { ok: true, saved: true });
				}
				if (path === '/contacts/suggest') {
					const q = (url.searchParams.get('q') ?? '').toLowerCase();
					const out = s.contacts
						.flatMap((c) => c.emails.map((e) => ({ name: c.name, email: e, source: 'contact' })))
						.concat(NAMES.slice(6).map(([n, e]) => ({ name: n, email: e, source: 'collected' })))
						.filter((x) => (x.name + x.email).toLowerCase().includes(q))
						.slice(0, 10);
					return send(res, 200, out);
				}
				if (path === '/contacts/export') {
					res.setHeader('Content-Type', 'text/vcard');
					res.setHeader('Content-Disposition', 'attachment; filename="contacts.vcf"');
					return res.end(s.contacts.map((c) => `BEGIN:VCARD\r\nVERSION:3.0\r\nFN:${c.name}\r\n${c.emails.map((e) => `EMAIL:${e}\r\n`).join('')}END:VCARD\r\n`).join(''));
				}
				if (path === '/contacts/import') return send(res, 200, { imported: 0, skipped: 0 });
				if (path === '/contacts') {
					if (method === 'GET') {
						const q = (url.searchParams.get('q') ?? '').toLowerCase();
						const g = url.searchParams.get('group');
						return send(res, 200, s.contacts.filter((c) => (!q || (c.name + c.emails.join()).toLowerCase().includes(q)) && (!g || c.groups.includes(Number(g)))));
					}
					const c = { id: s.nextId++, name: '', emails: [], phones: [], org: null, note: null, groups: [], created_at: Math.floor(Date.now() / 1000), ...body };
					s.contacts.push(c);
					return send(res, 200, c);
				}
				const cm = path.match(/^\/contacts\/(\d+)$/);
				if (cm) {
					const id = Number(cm[1]);
					if (method === 'DELETE') {
						s.contacts = s.contacts.filter((c) => c.id !== id);
						return send(res, 200, { ok: true });
					}
					const c = s.contacts.find((x) => x.id === id);
					if (!c) return send(res, 404, { error: 'Not found' });
					Object.assign(c, body, { id });
					return send(res, 200, c);
				}
				if (path === '/contact-groups') {
					if (method === 'GET') return send(res, 200, s.groups);
					const g = { id: s.nextId++, name: body.name, members: body.members ?? [] };
					s.groups.push(g);
					return send(res, 200, g);
				}
				const gm = path.match(/^\/contact-groups\/(\d+)$/);
				if (gm) {
					const id = Number(gm[1]);
					if (method === 'DELETE') {
						s.groups = s.groups.filter((g) => g.id !== id);
						return send(res, 200, { ok: true });
					}
					const g = s.groups.find((x) => x.id === id)!;
					Object.assign(g, body, { id });
					return send(res, 200, g);
				}
				if (path === '/identities') {
					if (method === 'GET') return send(res, 200, s.identities);
					const i = { id: s.nextId++, name: '', reply_to: null, signature_html: '', is_default: false, ...body, email: s.me.email };
					s.identities.push(i);
					return send(res, 200, i);
				}
				const im = path.match(/^\/identities\/(\d+)$/);
				if (im) {
					const id = Number(im[1]);
					if (method === 'DELETE') {
						if (s.identities.length === 1) return send(res, 409, { error: 'Minimal satu identitas.' });
						s.identities = s.identities.filter((x) => x.id !== id);
						return send(res, 200, { ok: true });
					}
					const i = s.identities.find((x) => x.id === id)!;
					if (body.is_default) for (const x of s.identities) x.is_default = false;
					Object.assign(i, body, { id, email: s.me.email });
					return send(res, 200, i);
				}
				if (path === '/settings') {
					if (method === 'PUT') s.settings = { ...s.settings, ...body };
					return send(res, 200, s.settings);
				}
				if (path === '/filters') {
					if (method === 'PUT') {
						if (s.filters.foreign_script && !body.replace_foreign) return send(res, 409, { error: 'Another filter script is active.', foreign: true, foreign_script: s.filters.foreign_script });
						s.filters = { ...s.filters, rules: body.rules, foreign_script: null };
					}
					return send(res, 200, s.filters);
				}
				if (path === '/vacation') {
					if (method === 'PUT') {
						if (s.filters.foreign_script && !body.replace_foreign) return send(res, 409, { error: 'Another filter script is active.', foreign: true, foreign_script: s.filters.foreign_script });
						const { replace_foreign: _r, ...v } = body;
						s.vacation = { ...(v as State['vacation']), addresses: v.addresses?.length ? v.addresses : [s.me.email] };
						s.filters.foreign_script = null;
					}
					return send(res, 200, s.vacation);
				}
				if (path === '/security/totp') return send(res, 200, { enabled: s.totp });
				if (path === '/security/totp/setup')
					return send(res, 200, { secret: 'JBSWY3DPEHPK3PXP', otpauth_url: `otpauth://totp/Webmail:${s.me.email}?secret=JBSWY3DPEHPK3PXP&issuer=Webmail` });
				if (path === '/security/totp/enable' || path === '/security/totp/disable') {
					if (body.code !== '123456') return send(res, 422, { error: 'Kode salah.' });
					s.totp = path.endsWith('enable');
					return send(res, 200, { ok: true });
				}
				if (path === '/security/sessions')
					return send(res, 200, [
						{ id: 'cur', current: true, ip: '127.0.0.1', user_agent: req.headers['user-agent'] ?? '', created_at: Math.floor(Date.now() / 1000) - 3600, last_seen: Math.floor(Date.now() / 1000) },
						{ id: 'old', current: false, ip: '36.80.1.2', user_agent: 'Mozilla/5.0 (iPhone)', created_at: Math.floor(Date.now() / 1000) - 86400 * 3, last_seen: Math.floor(Date.now() / 1000) - 7200 }
					]);
				if (path.startsWith('/security/sessions/') && method === 'DELETE') return send(res, 200, { ok: true });
				return send(res, 404, { error: `mock: no route ${method} ${path}` });
			});
		}
	};
}
