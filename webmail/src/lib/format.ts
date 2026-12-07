import { i18n } from './i18n.svelte';
import type { Addr } from './types';

const DAY = 86400_000;

/** List date: time today, weekday this week, "5 Dec" this year, full date otherwise. */
export function shortDate(unix: number): string {
	const d = new Date(unix * 1000);
	const now = new Date();
	const loc = i18n.locale;
	if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' });
	if (now.getTime() - d.getTime() < 6 * DAY && d < now) return d.toLocaleDateString(loc, { weekday: 'short' });
	if (d.getFullYear() === now.getFullYear()) return d.toLocaleDateString(loc, { day: 'numeric', month: 'short' });
	return d.toLocaleDateString(loc, { day: '2-digit', month: '2-digit', year: 'numeric' });
}

export function longDate(unix: number): string {
	return new Date(unix * 1000).toLocaleString(i18n.locale, {
		weekday: 'short',
		day: 'numeric',
		month: 'short',
		year: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	});
}

/** Day bucket label for list grouping. */
export function dayGroup(unix: number): string {
	const d = new Date(unix * 1000);
	const now = new Date();
	const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
	const t = d.getTime();
	if (t >= start) return 'Today';
	if (t >= start - DAY) return 'Yesterday';
	if (t >= start - 6 * DAY) return 'This week';
	if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth()) return 'This month';
	return 'Older';
}

export function bytes(n: number): string {
	if (n < 1024) return `${n} B`;
	const u = ['KB', 'MB', 'GB', 'TB'];
	let v = n / 1024;
	let i = 0;
	while (v >= 1024 && i < u.length - 1) {
		v /= 1024;
		i++;
	}
	return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}

export function addrName(a: Addr | null | undefined): string {
	if (!a) return '';
	return a.name?.trim() || a.email;
}

export function addrFull(a: Addr): string {
	return a.name ? `${a.name} <${a.email}>` : a.email;
}

export function initials(a: Addr | null | undefined): string {
	const s = addrName(a).replace(/[<>"']/g, '').trim();
	if (!s) return '?';
	const parts = s.split(/[\s@._-]+/).filter(Boolean);
	return ((parts[0]?.[0] ?? '') + (parts.length > 1 ? (parts[1]?.[0] ?? '') : '')).toUpperCase() || '?';
}

const PALETTE = [
	'bg-orange-500',
	'bg-sky-500',
	'bg-emerald-500',
	'bg-violet-500',
	'bg-rose-500',
	'bg-amber-500',
	'bg-teal-500',
	'bg-indigo-500',
	'bg-fuchsia-500',
	'bg-lime-600'
];
export function avatarColor(seed: string): string {
	let h = 0;
	for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) | 0;
	return PALETTE[Math.abs(h) % PALETTE.length];
}

export function escapeHtml(s: string): string {
	return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

export function textToHtml(s: string): string {
	return escapeHtml(s)
		.split(/\n/)
		.map((l) => l || '<br>')
		.map((l) => (l === '<br>' ? '<div><br></div>' : `<div>${l}</div>`))
		.join('');
}

/** Very small HTML → text for the plain-text alternative / text mode. */
export function htmlToText(html: string): string {
	const d = document.createElement('div');
	d.innerHTML = html
		.replace(/<br\s*\/?>/gi, '\n')
		.replace(/<\/(p|div|li|h\d|blockquote|tr)>/gi, '\n')
		.replace(/<li[^>]*>/gi, '• ');
	return (d.textContent ?? '').replace(/\n{3,}/g, '\n\n').trim();
}

export const EMAIL_RE = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;

/** Parse "Name <a@b>, c@d" into addresses (invalid parts are returned in `bad`). */
export function parseAddrs(s: string): { ok: Addr[]; bad: string[] } {
	const ok: Addr[] = [];
	const bad: string[] = [];
	for (const raw of s.split(/[,;\n]+/)) {
		const p = raw.trim();
		if (!p) continue;
		const m = p.match(/^"?([^"<]*?)"?\s*<([^>]+)>$/);
		const email = (m ? m[2] : p).trim();
		const name = m ? m[1].trim() || null : null;
		if (EMAIL_RE.test(email)) ok.push({ name, email });
		else bad.push(p);
	}
	return { ok, bad };
}
