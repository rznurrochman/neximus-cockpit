// Minimal 5-field cron helper for the UI: validation, a readable description of common patterns and the next
// run times in a fixed-offset time zone (Asia/Jakarta has no daylight saving). The server stays the authority.
import { t } from './i18n.svelte';

const OFFSETS: Record<string, number> = { 'Asia/Jakarta': 7, 'Asia/Makassar': 8, 'Asia/Jayapura': 9, UTC: 0, 'Etc/UTC': 0 };
const RANGES: [number, number][] = [
	[0, 59],
	[0, 23],
	[1, 31],
	[1, 12],
	[0, 7]
];

function field(src: string, [lo, hi]: [number, number]): Set<number> | null {
	const out = new Set<number>();
	for (const part of src.split(',')) {
		const m = part.match(/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/);
		if (!m) return null;
		let a = lo;
		let b = hi;
		if (m[1] !== '*') {
			const [x, y] = m[1].split('-').map(Number);
			a = x;
			b = y ?? (m[2] ? hi : x);
		}
		const step = m[2] ? Number(m[2]) : 1;
		if (a < lo || b > hi || a > b || step < 1) return null;
		for (let v = a; v <= b; v += step) out.add(v);
	}
	return out;
}

export type Cron = { min: Set<number>; hour: Set<number>; dom: Set<number>; mon: Set<number>; dow: Set<number>; domAny: boolean; dowAny: boolean };

export function parseCron(expr: string): Cron | null {
	const f = expr.trim().split(/\s+/);
	if (f.length !== 5) return null;
	const sets = f.map((x, i) => field(x, RANGES[i]));
	if (sets.some((s) => !s)) return null;
	const dow = sets[4]!;
	if (dow.has(7)) dow.add(0);
	return { min: sets[0]!, hour: sets[1]!, dom: sets[2]!, mon: sets[3]!, dow, domAny: f[2] === '*', dowAny: f[4] === '*' };
}

/** next `n` run times (unix seconds) after now, evaluated in `tz` (fixed offsets; unknown zones use UTC+7) */
export function nextRuns(expr: string, tz = 'Asia/Jakarta', n = 3, from = Date.now()): number[] {
	const c = parseCron(expr);
	if (!c) return [];
	const off = (OFFSETS[tz] ?? 7) * 3600_000;
	const out: number[] = [];
	// walk minutes in the zone's wall clock (as a UTC date shifted by the offset)
	let d = new Date(Math.floor((from + off) / 60_000) * 60_000 + 60_000);
	for (let i = 0; i < 60 * 24 * 400 && out.length < n; i++) {
		const okDay = c.domAny && c.dowAny ? true : c.domAny ? c.dow.has(d.getUTCDay()) : c.dowAny ? c.dom.has(d.getUTCDate()) : c.dom.has(d.getUTCDate()) || c.dow.has(d.getUTCDay());
		if (!c.mon.has(d.getUTCMonth() + 1) || !okDay) {
			d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1));
			continue;
		}
		if (!c.hour.has(d.getUTCHours())) {
			d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), d.getUTCHours() + 1));
			continue;
		}
		if (c.min.has(d.getUTCMinutes())) out.push((d.getTime() - off) / 1000);
		d = new Date(d.getTime() + 60_000);
	}
	return out;
}

const pad = (x: number) => String(x).padStart(2, '0');
const DAYS = () => [t('Sunday'), t('Monday'), t('Tuesday'), t('Wednesday'), t('Thursday'), t('Friday'), t('Saturday')];

/** readable text for the usual patterns, else null */
export function describeCron(expr: string): string | null {
	const f = expr.trim().split(/\s+/);
	if (f.length !== 5 || !parseCron(expr)) return null;
	const [mi, h, dom, mon, dow] = f;
	const at = /^\d+$/.test(mi) && /^\d+$/.test(h) ? `${pad(Number(h))}:${pad(Number(mi))}` : null;
	if (at && dom === '*' && mon === '*' && dow === '*') return t('Every day at {time}', { time: at });
	if (at && dom === '*' && mon === '*' && /^[0-7]$/.test(dow)) return t('Every {day} at {time}', { day: DAYS()[Number(dow) % 7], time: at });
	if (at && /^\d+$/.test(dom) && mon === '*' && dow === '*') return t('Day {d} of every month at {time}', { d: dom, time: at });
	const every = h.match(/^\*\/(\d+)$/);
	if (/^\d+$/.test(mi) && every && dom === '*' && mon === '*' && dow === '*') return t('Every {n} hours at minute {m}', { n: every[1], m: mi });
	return null;
}
