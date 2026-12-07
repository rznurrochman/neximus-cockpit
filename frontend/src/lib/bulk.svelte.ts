// Bulk actions on table selections: confirm (listing the items), run one by one with a progress toast,
// continue on errors, then one summary toast. Refused in the read-only "view as" mode.
import { t } from './i18n.svelte';
import { dialogs, toasts, errorText, runJob } from './ui.svelte';
import { session } from './session.svelte';

export type BulkOpts<T> = {
	/** verb shown in the toast and on the confirm button ("Delete", "Start") */
	label: string;
	name: (x: T) => string;
	run: (x: T, checked: boolean) => Promise<unknown>;
	/** ask first (destructive actions) */
	confirm?: boolean;
	danger?: boolean;
	/** optional checkbox in the confirm dialog; its value is passed to run */
	check?: string;
	/** items to leave out, with the reason shown in the summary */
	skip?: (x: T) => string | null;
	/** reading actions (download...) are allowed in "view as" */
	readOnlyOk?: boolean;
};

export type BulkResult = { done: number; failed: { name: string; error: string }[]; skipped: { name: string; reason: string }[] };

export async function runBulk<T>(items: T[], o: BulkOpts<T>): Promise<BulkResult | null> {
	if (!items.length) return null;
	if (session.readOnly && !o.readOnlyOk) {
		toasts.push('error', t('Read-only view: switch back to your own account to make changes.'));
		return null;
	}
	const skipped: BulkResult['skipped'] = [];
	const todo: T[] = [];
	for (const x of items) {
		const why = o.skip?.(x);
		if (why) skipped.push({ name: o.name(x), reason: why });
		else todo.push(x);
	}
	if (!todo.length) {
		toasts.push('error', t('Nothing to do: {list}', { list: skipped.map((s) => `${s.name} (${s.reason})`).join(', ') }));
		return null;
	}
	let checked = false;
	if (o.confirm) {
		const names = todo.map(o.name);
		const shown = names.slice(0, 12).join(', ') + (names.length > 12 ? t(' and {n} more', { n: names.length - 12 }) : '');
		const r = await dialogs.confirmCheck({
			title: t('{label} {n} item(s)?', { label: o.label, n: todo.length }),
			body: shown + (skipped.length ? '\n' + t('Skipped: {list}', { list: skipped.map((s) => `${s.name} (${s.reason})`).join(', ') }) : ''),
			check: o.check,
			confirm: o.label,
			danger: o.danger ?? true
		});
		if (!r.ok) return null;
		checked = r.checked;
	}
	const progress = toasts.sticky(`${o.label} 0/${todo.length}…`);
	const failed: BulkResult['failed'] = [];
	let done = 0;
	for (let i = 0; i < todo.length; i++) {
		progress.set(`${o.label} ${i + 1}/${todo.length}: ${o.name(todo[i])}…`);
		try {
			await o.run(todo[i], checked);
			done++;
		} catch (e) {
			failed.push({ name: o.name(todo[i]), error: errorText(e) });
		}
	}
	progress.done();
	const skipText = skipped.length ? ' ' + t('Skipped: {list}', { list: skipped.map((s) => `${s.name} (${s.reason})`).join(', ') }) : '';
	if (failed.length) {
		toasts.push('error', t('{label}: {done} done, {failed} failed — {list}', { label: o.label, done, failed: failed.length, list: failed.map((f) => `${f.name}: ${f.error}`).join('; ') }) + skipText, 8000);
	} else {
		toasts.push('ok', t('{label}: {done} done', { label: o.label, done }) + skipText);
	}
	return { done, failed, skipped };
}

/** Run a job (answers {job_id}), show its log, wait for it; throws when it fails, so runBulk counts it. */
export async function jobStep(start: () => Promise<{ job_id: string }>, title: string): Promise<void> {
	const j = await runJob(start, title);
	if (!j || j.status !== 'done') throw new Error(j?.error || t('failed'));
}

/** Give rows without an id a stable key (same content → same key; repeats get #2, #3…). */
export function keyed<T>(rows: T[] | null, key: (r: T) => string): (T & { _k: string })[] | null {
	if (!rows) return null;
	const seen = new Map<string, number>();
	return rows.map((r) => {
		const k = key(r);
		const n = (seen.get(k) ?? 0) + 1;
		seen.set(k, n);
		return { ...r, _k: n > 1 ? `${k}#${n}` : k };
	});
}
