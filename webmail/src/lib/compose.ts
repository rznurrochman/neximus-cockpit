// Builds compose windows for reply / reply-all / forward from an opened message.
import type { ComposeInit } from './app.svelte';
import type { Addr, Message } from './types';
import { escapeHtml, longDate, addrFull } from './format';
import { t } from './i18n.svelte';

const same = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

function prefixed(subject: string, p: 'Re' | 'Fwd'): string {
	const re = p === 'Re' ? /^\s*(re|aw|bls)\s*:/i : /^\s*(fwd?|tr|wg)\s*:/i;
	return re.test(subject) ? subject : `${p}: ${subject}`;
}

function bodyHtml(m: Message): string {
	if (m.html) return m.html.replace(/\sdata-src=/g, ' data-blocked-src=');
	return `<div style="white-space:pre-wrap">${escapeHtml(m.text ?? '')}</div>`;
}

function uniq(list: Addr[], me: string): Addr[] {
	const out: Addr[] = [];
	for (const a of list) if (!same(a.email, me) && !out.some((x) => same(x.email, a.email))) out.push(a);
	return out;
}

export function replyInit(m: Message, me: string, all: boolean): ComposeInit {
	const primary = m.reply_to.length ? m.reply_to : m.from ? [m.from] : [];
	// Replying to our own sent message → reply to its recipients.
	const fromMe = m.from && same(m.from.email, me);
	let to = fromMe ? m.to : primary;
	let cc: Addr[] = [];
	if (all) {
		to = uniq([...to, ...(fromMe ? [] : m.to)], me);
		cc = uniq(m.cc, me).filter((a) => !to.some((x) => same(x.email, a.email)));
	}
	const who = m.from ? addrFull(m.from) : '';
	const quote =
		`<p><br></p><div>${escapeHtml(t('On {date}, {who} wrote:', { date: longDate(m.date), who }))}</div>` +
		`<blockquote type="cite">${bodyHtml(m)}</blockquote>`;
	return {
		mode: all ? 'reply_all' : 'reply',
		to: uniq(to, fromMe ? '' : me),
		cc,
		bcc: [],
		subject: prefixed(m.subject, 'Re'),
		in_reply_to: { folder: m.folder, uid: m.uid },
		quote_html: quote
	};
}

export function forwardInit(m: Message): ComposeInit {
	const rows = [
		[t('From'), m.from ? addrFull(m.from) : ''],
		[t('Date'), longDate(m.date)],
		[t('Subject'), m.subject],
		[t('To'), m.to.map(addrFull).join(', ')],
		...(m.cc.length ? [[t('Cc'), m.cc.map(addrFull).join(', ')]] : [])
	];
	const head = rows.map(([k, v]) => `<div><b>${escapeHtml(k)}:</b> ${escapeHtml(v)}</div>`).join('');
	return {
		mode: 'forward',
		to: [],
		cc: [],
		bcc: [],
		subject: prefixed(m.subject, 'Fwd'),
		forward_of: { folder: m.folder, uid: m.uid },
		forward_files: m.attachments.filter((a) => !a.inline).map((a) => ({ ...a, folder: m.folder, uid: m.uid })),
		quote_html: `<p><br></p><div>---------- ${escapeHtml(t('Forwarded message'))} ----------</div>${head}<br>${bodyHtml(m)}`
	};
}
