// English source strings are the keys: `t('Inbox')` returns Indonesian when the language is `id` (dictionary in
// ./i18n/id.ts, loaded on demand). `{name}` placeholders are replaced from `params`. Missing → English key.
export type Lang = 'id' | 'en';
type Dict = Record<string, string>;
const KEY = 'webmail.lang';

export function detectLang(): Lang {
	try {
		const saved = localStorage.getItem(KEY);
		if (saved === 'id' || saved === 'en') return saved;
	} catch {
		/* private mode */
	}
	if (typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('en')) return 'en';
	return 'id';
}

class I18n {
	lang = $state<Lang>('id');
	dict = $state<Dict>({});
	get locale(): string {
		return this.lang === 'id' ? 'id-ID' : 'en-GB';
	}
	async set(lang: Lang, save = true) {
		this.dict = lang === 'id' ? (await import('./i18n/id.ts')).id : {};
		this.lang = lang;
		document.documentElement.lang = lang;
		if (save) {
			try {
				localStorage.setItem(KEY, lang);
			} catch {
				/* ignore */
			}
		}
	}
}

export const i18n = new I18n();

export function t(key: string, params?: Record<string, string | number | null | undefined>): string {
	let s = i18n.dict[key] ?? key;
	if (params) s = s.replace(/\{(\w+)\}/g, (m, k) => (params[k] === undefined || params[k] === null ? m : String(params[k])));
	return s;
}
