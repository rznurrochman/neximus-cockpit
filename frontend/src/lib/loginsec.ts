// Phase 12 F4: labels for sign-in events and methods.
import { t } from './i18n.svelte';

export function eventLabel(e: string): string {
	return (
		{
			login: t('Signed in'),
			login_failed: t('Wrong password'),
			totp_failed: t('Wrong code'),
			passkey_failed: t('Passkey refused'),
			ip_denied: t('IP not allowed'),
			rate_limited: t('Too many attempts')
		}[e] ?? e
	);
}
export function methodLabel(m: string | null | undefined): string {
	if (!m) return '—';
	return ({ password: t('Password'), totp: t('Password + code'), passkey: t('Passkey') }[m] ?? m);
}
