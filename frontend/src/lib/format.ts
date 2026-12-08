import { i18n, t } from './i18n.svelte';

export function bytes(n: number | null | undefined, digits = 1): string {
	if (n === null || n === undefined || !isFinite(n)) return '—';
	const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
	let i = 0;
	let v = Math.abs(n);
	while (v >= 1024 && i < u.length - 1) {
		v /= 1024;
		i++;
	}
	return `${n < 0 ? '-' : ''}${v.toFixed(i === 0 ? 0 : digits)} ${u[i]}`;
}

export const rate = (n: number | null | undefined) => `${bytes(n)}/s`;

export function pct(n: number | null | undefined): string {
	return n === null || n === undefined ? '—' : `${n.toFixed(n < 10 ? 1 : 0)}%`;
}

export function date(ts: number | null | undefined): string {
	if (!ts) return '—';
	return new Date(ts * 1000).toLocaleString(i18n.locale, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export function day(ts: number | null | undefined): string {
	if (!ts) return '—';
	return new Date(ts * 1000).toLocaleDateString(i18n.locale, { year: 'numeric', month: 'short', day: '2-digit' });
}

export function ago(ts: number | null | undefined): string {
	if (!ts) return '—';
	const s = Math.round(Date.now() / 1000 - ts);
	if (s < 0) return inDays(ts);
	if (s < 60) return t('just now');
	const n = (v: number, one: string, many: string) => t(v === 1 ? one : many, { n: v });
	if (s < 3600) return n(Math.floor(s / 60), '{n} minute ago', '{n} minutes ago');
	if (s < 86400) return n(Math.floor(s / 3600), '{n} hour ago', '{n} hours ago');
	if (s < 86400 * 30) return n(Math.floor(s / 86400), '{n} day ago', '{n} days ago');
	return day(ts);
}

/** "in 12 days" / "3 days ago" for expiry dates. */
export function inDays(ts: number | null | undefined): string {
	if (!ts) return '—';
	const d = Math.round((ts - Date.now() / 1000) / 86400);
	if (d === 0) return t('today');
	if (d > 0) return t(d === 1 ? 'in {n} day' : 'in {n} days', { n: d });
	return t(d === -1 ? '{n} day ago' : '{n} days ago', { n: -d });
}

export function daysLeft(ts: number | null | undefined): number | null {
	return ts ? Math.floor((ts - Date.now() / 1000) / 86400) : null;
}

export function duration(sec: number): string {
	const d = Math.floor(sec / 86400);
	const h = Math.floor((sec % 86400) / 3600);
	const m = Math.floor((sec % 3600) / 60);
	if (d) return `${d}d ${h}h`;
	if (h) return `${h}h ${m}m`;
	return `${m}m`;
}

/** Split "a.com, b.com\nc.com" into a clean list. */
export function domainList(s: string): string[] {
	return s
		.split(/[\s,;]+/)
		.map((d) => d.trim().toLowerCase().replace(/\.$/, ''))
		.filter(Boolean);
}

export function joinPath(dir: string, name: string): string {
	return [dir, name].filter(Boolean).join('/').replace(/\/+/g, '/').replace(/^\//, '');
}

export function parentPath(p: string): string {
	const parts = p.split('/').filter(Boolean);
	parts.pop();
	return parts.join('/');
}

/** a unix time in Western Indonesia Time (the server's maintenance windows are defined in WIB) */
export function wibTime(ts: number | null | undefined): string {
	if (!ts) return '—';
	return new Date(ts * 1000).toLocaleString(i18n.locale, { timeZone: 'Asia/Jakarta', weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) + ' WIB';
}

/** Panel a website/proxy was imported from (badge text), or '' for ones made in Cockpit. */
export function sourceLabel(source: string | null | undefined): string {
	return ({ aapanel: 'aaPanel', '1panel': '1Panel', cpanel: 'cPanel', plesk: 'Plesk' } as Record<string, string>)[source ?? ''] ?? '';
}
