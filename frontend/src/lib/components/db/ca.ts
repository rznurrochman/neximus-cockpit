// Download the database CA certificate (PEM) that remote clients use to verify the server.
import { api } from '#lib/api.ts';
import { toasts } from '#lib/ui.svelte.ts';
import type { DbEngine } from '#lib/types.ts';

export async function downloadCa(engine: DbEngine) {
	try {
		const pem = await api.databases.caPem(engine);
		const blob = new Blob([typeof pem === 'string' ? pem : String(pem)], { type: 'application/x-pem-file' });
		const a = document.createElement('a');
		a.href = URL.createObjectURL(blob);
		a.download = `cockpit-${engine}-ca.pem`;
		document.body.appendChild(a);
		a.click();
		a.remove();
		setTimeout(() => URL.revokeObjectURL(a.href), 1000);
	} catch (e) {
		toasts.error(e);
	}
}

/** 01:00 Asia/Jakarta as a readable local time */
export function restartAt(ts: number | null | undefined, locale: string): string {
	if (!ts) return '';
	return new Date(ts * 1000).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
}
