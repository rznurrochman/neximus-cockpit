// Size values of database settings. MariaDB reports bytes and accepts K/M/G suffixes; PostgreSQL uses kB/MB/GB.
import type { DbEngine } from '#lib/types.ts';

export type Unit = '' | 'K' | 'M' | 'G';
const MUL: Record<Unit, number> = { '': 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3 };

/** "134217728" → {n: 128, u: 'M'}; "128MB" / "128M" → {n: 128, u: 'M'}; "8kB" → {n: 8, u: 'K'} */
export function splitSize(v: string | null | undefined): { n: string; u: Unit } {
	const m = /^\s*(\d+(?:\.\d+)?)\s*(b|k|kb|m|mb|g|gb|t|tb)?\s*$/i.exec(v ?? '');
	if (!m) return { n: v ?? '', u: '' };
	let n = Number(m[1]);
	let u = (m[2] ?? '').toUpperCase().replace('B', '') as Unit | 'T' | '';
	if (u === 'T') {
		n *= 1024;
		u = 'G';
	}
	if (u === '') {
		// plain bytes: pick the largest unit that keeps a whole number
		for (const x of ['G', 'M', 'K'] as Unit[]) {
			if (n >= MUL[x] && n % MUL[x] === 0) return { n: String(n / MUL[x]), u: x };
		}
		return { n: String(n), u: '' };
	}
	return { n: String(n), u: u as Unit };
}

export function joinSize(n: string, u: Unit, engine: DbEngine): string {
	if (n.trim() === '') return '';
	if (engine === 'postgres') return u === '' ? n : `${n}${u === 'K' ? 'kB' : `${u}B`}`;
	return `${n}${u}`;
}

export function sizeBytes(v: string | null | undefined): number | null {
	const s = splitSize(v);
	const n = Number(s.n);
	return Number.isFinite(n) && s.n !== '' ? n * MUL[s.u] : null;
}

/** human form of a setting value for comparison lists ("134217728" → "128M") */
export function pretty(v: string | null | undefined, type: string): string {
	if (v === null || v === undefined || v === '') return '—';
	if (type === 'size') {
		const s = splitSize(v);
		return `${s.n}${s.u}`;
	}
	return v;
}

export const truthy = (v: string | null | undefined) => /^(on|1|true|yes)$/i.test((v ?? '').trim());

type Checkable = { type: string; options?: string[] | null; min?: number | null; max?: number | null };
const fmtBytes = (n: number) => {
	const s = splitSize(String(n));
	return `${s.n}${s.u}`;
};

/** Problem with a new value of a setting (type, options, min/max — bytes for sizes), or null when fine. */
export function invalid(s: Checkable, v: string, tr: (k: string, p?: Record<string, string | number>) => string): string | null {
	const x = v.trim();
	if (x === '') return tr('A value is required (use reset to go back to the default).');
	const range = (n: number, show: (n: number) => string) => {
		if (s.min !== null && s.min !== undefined && n < s.min) return tr('At least {min}', { min: show(s.min) });
		if (s.max !== null && s.max !== undefined && n > s.max) return tr('At most {max}', { max: show(s.max) });
		return null;
	};
	switch (s.type) {
		case 'int':
			if (!/^-?\d+$/.test(x)) return tr('Whole number expected');
			return range(Number(x), String);
		case 'float':
			if (!/^-?\d+(\.\d+)?$/.test(x)) return tr('Number expected (e.g. 0.5)');
			return range(Number(x), String);
		case 'size': {
			const b = sizeBytes(x);
			if (b === null) return tr('Size expected (e.g. 512M, 2G)');
			return range(b, fmtBytes);
		}
		case 'duration':
			if (!/^-?\d+\s*(ms|s|min|h|d)?$/.test(x)) return tr('Duration expected (e.g. 500ms, 2s, 1min; -1 = off)');
			return null;
		case 'select':
			if (s.options?.length && !s.options.some((o) => o.toLowerCase() === x.toLowerCase())) return tr('Choose one of: {list}', { list: s.options.join(', ') });
			return null;
		case 'string':
			if (/[\n\r]/.test(x)) return tr('Single line only');
			return null;
		default:
			return null;
	}
}
