// UI language: English source strings are the keys; `t('Save')` returns the Indonesian text when the language
// is `id` (dictionary in ./i18n/id.ts, loaded on demand so English users never download it). `{name}` in a key
// is replaced from `params`. A missing translation falls back to the English key.
export type Lang = 'id' | 'en';
type Dict = Record<string, string>;

const KEY = 'cockpit.lang';

function detect(): Lang {
	try {
		const saved = localStorage.getItem(KEY);
		if (saved === 'id' || saved === 'en') return saved;
	} catch {
		/* private mode */
	}
	if (typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('id')) return 'id';
	return 'en';
}

class I18n {
	lang = $state<Lang>('en');
	dict = $state<Dict>({});
	ready = $state(false);

	get locale(): string {
		return this.lang === 'id' ? 'id-ID' : 'en-GB';
	}

	async init() {
		await this.set(detect(), false);
		this.ready = true;
	}

	async set(lang: Lang, save = true) {
		if (lang === 'id') {
			const m = await import('./i18n/id.ts');
			this.dict = m.id;
		} else {
			this.dict = {};
		}
		this.lang = lang;
		if (typeof document !== 'undefined') document.documentElement.lang = lang;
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
