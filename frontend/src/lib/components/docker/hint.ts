// Tooltip for an action the caller's role (from an `access` value, not a whole resource) does not allow.
import { t } from '#lib/i18n.svelte.ts';
import { session } from '#lib/session.svelte.ts';
import { roleLabel } from '#lib/access.ts';
import { atLeast } from '#lib/imgupd.ts';
import type { Access } from '#lib/types.ts';

export function deniedHintFor(a: Access | undefined, need: Access): string {
	if (atLeast(a, need)) return '';
	if (session.readOnly) return t('Read-only view');
	return t('Your role ({role}) does not allow this; it needs {need}.', { role: roleLabel(a ?? 'viewer'), need: roleLabel(need) });
}
