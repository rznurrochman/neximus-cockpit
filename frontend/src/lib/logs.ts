// Logs system helpers (phase 11): filter state <-> URL, time ranges, match highlighting, source colours.
import type { LogLevel, LogQuery } from './types';

export const LEVELS: LogLevel[] = ['error', 'warn', 'info', 'debug'];
export const RANGES = ['15m', '1h', '24h', '7d', 'custom'] as const;
export type Range = (typeof RANGES)[number];
const RANGE_S: Record<Exclude<Range, 'custom'>, number> = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 604800 };
export const MAX_SOURCES = 10;

export type LogFilters = {
	sources: string[];
	levels: LogLevel[];
	range: Range;
	/** unix seconds, only for range=custom */
	since: number | null;
	until: number | null;
	q: string;
	regex: boolean;
	caseSensitive: boolean;
	live: boolean;
	/** unix ms of a line to jump to (permalink) */
	at: number | null;
};

export function defaultFilters(): LogFilters {
	return { sources: [], levels: [], range: '1h', since: null, until: null, q: '', regex: false, caseSensitive: false, live: false, at: null };
}

/** since/until in unix MILLISECONDS for the current range (the filter keeps custom bounds in seconds for the URL) */
export function timeWindow(f: LogFilters, now = Date.now()): { since?: number; until?: number } {
	if (f.at) return { since: f.at - 86_400_000, until: f.at + 60_000 };
	if (f.range === 'custom') return { since: f.since ? f.since * 1000 : undefined, until: f.until ? f.until * 1000 : undefined };
	return { since: now - RANGE_S[f.range] * 1000 };
}

export function toQuery(f: LogFilters, extra: Partial<LogQuery> = {}): LogQuery {
	const w = timeWindow(f);
	return {
		sources: f.sources.join(','),
		since: w.since,
		until: w.until,
		level: f.levels.length && f.levels.length < LEVELS.length ? f.levels.join(',') : undefined,
		q: f.q.trim() || undefined,
		regex: f.q.trim() && f.regex ? 1 : undefined,
		case: f.q.trim() && f.caseSensitive ? 1 : undefined,
		...extra
	};
}

export function fromParams(p: { get(k: string): string | null }): LogFilters {
	const f = defaultFilters();
	const s = p.get('sources');
	if (s) f.sources = s.split(',').filter(Boolean).slice(0, MAX_SOURCES);
	const l = p.get('level');
	if (l) f.levels = l.split(',').filter((x): x is LogLevel => (LEVELS as string[]).includes(x));
	const r = p.get('range');
	if (r && (RANGES as readonly string[]).includes(r)) f.range = r as Range;
	const num = (k: string) => {
		const v = Number(p.get(k));
		return p.get(k) && Number.isFinite(v) ? v : null;
	};
	f.since = num('since');
	f.until = num('until');
	if (f.since || f.until) f.range = 'custom';
	f.q = p.get('q') ?? '';
	f.regex = p.get('regex') === '1';
	f.caseSensitive = p.get('case') === '1';
	f.live = p.get('live') === '1';
	f.at = num('at');
	return f;
}

export function toParams(f: LogFilters, includeAt = false): URLSearchParams {
	const p = new URLSearchParams();
	if (f.sources.length) p.set('sources', f.sources.join(','));
	if (f.levels.length) p.set('level', f.levels.join(','));
	if (f.range === 'custom') {
		if (f.since) p.set('since', String(f.since));
		if (f.until) p.set('until', String(f.until));
	} else if (f.range !== '1h') p.set('range', f.range);
	if (f.q) p.set('q', f.q);
	if (f.regex) p.set('regex', '1');
	if (f.caseSensitive) p.set('case', '1');
	if (f.live) p.set('live', '1');
	if (includeAt && f.at) p.set('at', String(f.at));
	return p;
}

/** Split a line into [text, isMatch] parts for highlighting (regex errors → no highlight). */
export function highlight(text: string, q: string, regex: boolean, caseSensitive: boolean): [string, boolean][] {
	const needle = q.trim();
	if (!needle) return [[text, false]];
	let re: RegExp;
	try {
		re = new RegExp(regex ? needle : needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), caseSensitive ? 'g' : 'gi');
	} catch {
		return [[text, false]];
	}
	const out: [string, boolean][] = [];
	let last = 0;
	let guard = 0;
	for (const m of text.matchAll(re)) {
		if (m.index === undefined || !m[0].length || guard++ > 200) continue;
		if (m.index > last) out.push([text.slice(last, m.index), false]);
		out.push([m[0], true]);
		last = m.index + m[0].length;
	}
	if (last < text.length) out.push([text.slice(last), false]);
	return out.length ? out : [[text, false]];
}

/** Valid JavaScript regex? (the server uses the Rust regex crate: close enough for a hint) */
export function regexError(q: string): string | null {
	if (!q.trim()) return null;
	try {
		new RegExp(q);
		return null;
	} catch (e) {
		return e instanceof Error ? e.message : String(e);
	}
}

const PALETTE = ['var(--cyan)', 'var(--violet)', 'var(--accent)', 'var(--amber)', 'var(--green)', '#60a5fa', '#f472b6', '#2dd4bf'];
export function sourceColor(id: string): string {
	let h = 0;
	for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) | 0;
	return PALETTE[Math.abs(h) % PALETTE.length];
}

/** short label for a source id (journal:nginx → nginx, site:3:error → site 3 error) */
export function shortSource(id: string, labels: Map<string, string>): string {
	const l = labels.get(id);
	if (l) return l;
	const [, ...rest] = id.split(':');
	return rest.join(' ') || id;
}

export function fmtTs(ms: number): string {
	const d = new Date(ms);
	const pad = (n: number, w = 2) => String(n).padStart(w, '0');
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

/** <input type="datetime-local"> value ↔ unix seconds (local time) */
export function toLocalInput(sec: number | null): string {
	if (!sec) return '';
	const d = new Date(sec * 1000);
	const pad = (n: number) => String(n).padStart(2, '0');
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
export function fromLocalInput(v: string): number | null {
	if (!v) return null;
	const t = Date.parse(v);
	return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}
