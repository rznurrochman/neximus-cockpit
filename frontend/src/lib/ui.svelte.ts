// App-wide UI state: toasts, confirm dialog, prompt dialog, job log viewer, theme, mobile drawer.
import { api, ApiError } from './api';
import type { Job } from './types';
import { t } from './i18n.svelte';

export type Toast = { id: number; kind: 'ok' | 'error' | 'info'; text: string };

class Toasts {
	items = $state<Toast[]>([]);
	#n = 0;
	push(kind: Toast['kind'], text: string, ms = 4000) {
		const id = ++this.#n;
		this.items.push({ id, kind, text });
		setTimeout(() => this.dismiss(id), kind === 'error' ? ms * 2 : ms);
	}
	ok(text: string) {
		this.push('ok', text);
	}
	info(text: string) {
		this.push('info', text);
	}
	error(e: unknown) {
		this.push('error', errorText(e));
	}
	dismiss(id: number) {
		this.items = this.items.filter((x) => x.id !== id);
	}
	/** A toast that stays until done() (bulk progress "3/10…"). */
	sticky(text: string) {
		const id = ++this.#n;
		this.items.push({ id, kind: 'info', text });
		return {
			set: (t: string) => {
				const x = this.items.find((i) => i.id === id);
				if (x) x.text = t;
			},
			done: () => this.dismiss(id)
		};
	}
}
export const toasts = new Toasts();

export function errorText(e: unknown): string {
	if (e instanceof ApiError) return e.message;
	if (e instanceof Error) return e.message;
	return String(e);
}

type ConfirmReq = {
	title: string;
	body?: string;
	confirm?: string;
	danger?: boolean;
	check?: string; // optional checkbox label, its value is returned
	resolve: (v: { ok: boolean; checked: boolean }) => void;
};

type PromptReq = {
	title: string;
	label?: string;
	value?: string;
	placeholder?: string;
	confirm?: string;
	type?: string;
	resolve: (v: string | null) => void;
};

class Dialogs {
	confirmReq = $state<ConfirmReq | null>(null);
	promptReq = $state<PromptReq | null>(null);

	confirm(o: Omit<ConfirmReq, 'resolve' | 'check'>): Promise<boolean> {
		return new Promise((resolve) => (this.confirmReq = { ...o, resolve: (v) => resolve(v.ok) }));
	}
	confirmCheck(o: Omit<ConfirmReq, 'resolve'>): Promise<{ ok: boolean; checked: boolean }> {
		return new Promise((resolve) => (this.confirmReq = { ...o, resolve }));
	}
	prompt(o: Omit<PromptReq, 'resolve'>): Promise<string | null> {
		return new Promise((resolve) => (this.promptReq = { ...o, resolve }));
	}
}
export const dialogs = new Dialogs();

/** Live log of a long task (polls /api/jobs/{id}). */
class JobViewer {
	open = $state(false);
	title = $state('');
	job = $state<Job | null>(null);
	lines = $state<string[]>([]);
	#timer: ReturnType<typeof setTimeout> | null = null;
	#waiters: ((j: Job) => void)[] = [];

	/** Show a job's log; resolves when it ends. */
	watch(id: string, title: string): Promise<Job> {
		this.stop();
		// a job still being watched is superseded: release whoever waits for it
		if (this.#waiters.length) this.#done(this.job ?? { id: '', kind: '', status: 'running', lines: [], next: 0, error: null, result: null });
		this.title = title;
		this.lines = [];
		this.job = null;
		this.open = true;
		let next = 0;
		const tick = async () => {
			try {
				const j = await api.jobs.get(id, next);
				this.lines.push(...j.lines);
				next = j.next;
				this.job = j;
				if (j.status !== 'running') {
					this.#done(j);
					return;
				}
			} catch (e) {
				if (e instanceof ApiError && e.status === 404) {
					this.#done({ id, kind: '', status: 'error', lines: [], next, error: t('Job not found'), result: null });
					return;
				}
			}
			this.#timer = setTimeout(tick, 1000);
		};
		tick();
		return new Promise((res) => this.#waiters.push(res));
	}

	#done(j: Job) {
		this.stop();
		this.job = j;
		const w = this.#waiters;
		this.#waiters = [];
		w.forEach((f) => f(j));
	}

	stop() {
		if (this.#timer) clearTimeout(this.#timer);
		this.#timer = null;
	}

	/** Hide the log; polling goes on until the job ends (so callers waiting on it still finish). */
	close() {
		this.open = false;
	}
}
export const jobs = new JobViewer();

/** Run a call that answers {job_id}; show its log; toast the result. */
export async function runJob(start: () => Promise<{ job_id: string }>, title: string): Promise<Job | null> {
	try {
		const { job_id } = await start();
		const j = await jobs.watch(job_id, title);
		if (j.status === 'done') toasts.ok(t('{title}: done', { title }));
		else toasts.push('error', t('{title}: {error}', { title, error: j.error || t('failed') }));
		return j;
	} catch (e) {
		toasts.error(e);
		return null;
	}
}

class Theme {
	dark = $state(true);
	init() {
		let saved: string | null = null;
		try {
			saved = localStorage.getItem('cockpit.theme');
		} catch {
			/* ignore */
		}
		// dark is the panel's default look; light only when chosen
		this.dark = saved ? saved === 'dark' : true;
		this.apply();
	}
	toggle() {
		this.dark = !this.dark;
		try {
			localStorage.setItem('cockpit.theme', this.dark ? 'dark' : 'light');
		} catch {
			/* ignore */
		}
		this.apply();
	}
	apply() {
		document.documentElement.classList.toggle('dark', this.dark);
	}
}
export const theme = new Theme();

class Layout {
	drawer = $state(false);
}
export const layout = new Layout();

/** Command palette (⌘K): opened from the header bar, the floating button on phones, or the keyboard. */
class Palette {
	open = $state(false);
	/** set once the palette code has been loaded (it is lazy) */
	used = $state(false);
	show() {
		this.used = true;
		this.open = true;
	}
	hide() {
		this.open = false;
	}
}
export const palette = new Palette();
