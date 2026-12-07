// Toasts + promise-based confirm/prompt dialogs rendered by components/Dialogs.svelte.
export type Toast = { id: number; text: string; kind: 'info' | 'error' | 'success'; action?: { label: string; run: () => void }; ms: number };
type DialogBase = { title: string; message?: string; ok?: string; danger?: boolean };
export type Dialog =
	| (DialogBase & { kind: 'confirm'; resolve: (v: boolean) => void })
	| (DialogBase & { kind: 'prompt'; value: string; placeholder?: string; resolve: (v: string | null) => void });

let seq = 0;
class Ui {
	toasts = $state<Toast[]>([]);
	dialog = $state<Dialog | null>(null);
	shortcutsOpen = $state(false);

	toast(text: string, kind: Toast['kind'] = 'info', action?: Toast['action'], ms = 4000) {
		const id = ++seq;
		this.toasts = [...this.toasts, { id, text, kind, action, ms }];
		setTimeout(() => this.dismiss(id), ms);
		return id;
	}
	error(e: unknown) {
		this.toast(e instanceof Error ? e.message : String(e), 'error', undefined, 6000);
	}
	dismiss(id: number) {
		this.toasts = this.toasts.filter((x) => x.id !== id);
	}
	confirm(d: DialogBase): Promise<boolean> {
		return new Promise((resolve) => (this.dialog = { ...d, kind: 'confirm', resolve }));
	}
	prompt(d: DialogBase & { value?: string; placeholder?: string }): Promise<string | null> {
		return new Promise((resolve) => (this.dialog = { ...d, kind: 'prompt', value: d.value ?? '', resolve }));
	}
}
export const ui = new Ui();
