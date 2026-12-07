// Phase 12 F2: shared helpers for uptime monitors (labels, colours, auto-monitor lookup for lists).
import { t } from './i18n.svelte';
import { api } from './api';
import type { UptimeMonitor, MonitorStatus } from './types';

export function statusLabel(s: MonitorStatus): string {
	return { pending: t('Pending'), up: t('Up'), down: t('Down'), paused: t('Paused'), disabled: t('Disabled') }[s] ?? s;
}
export function statusPill(s: MonitorStatus): string {
	return s === 'up' ? 'pill-green' : s === 'down' ? 'pill-red' : s === 'paused' ? 'pill-amber' : 'pill-zinc';
}
export function causeLabel(c: string | null | undefined): string {
	if (!c) return '';
	return (
		{
			site_down: t('Site down (also fails on the server)'),
			unreachable: t('Unreachable from outside (DNS, firewall or network)'),
			certificate: t('Certificate problem'),
			timeout: t('Timeout'),
			status: t('Unexpected HTTP status'),
			keyword: t('Keyword not found'),
			refused: t('Connection refused'),
			dns: t('DNS lookup failed'),
			blocked: t('Blocked address (internal network)')
		}[c] ?? c
	);
}
export function kindLabel(k: string): string {
	return { http: 'HTTP(S)', tcp: 'TCP', cert: t('Certificate') }[k] ?? k;
}
export function uptimeText(v: number | null | undefined): string {
	if (v === null || v === undefined) return '—';
	return v >= 99.995 ? '100%' : `${v.toFixed(v >= 99 ? 2 : 1)}%`;
}
export function uptimeTone(v: number | null | undefined): string {
	if (v === null || v === undefined) return 'muted';
	return v >= 99.5 ? 'text-[var(--green)]' : v >= 95 ? 'text-[var(--amber)]' : 'text-[var(--red)]';
}

/** auto monitors keyed by "website:<id>" / "proxy:<id>" (lists show their state next to each item) */
export async function autoMonitors(): Promise<Map<string, UptimeMonitor>> {
	const m = new Map<string, UptimeMonitor>();
	try {
		for (const x of await api.uptime.list({ auto: 1 })) if (x.resource_type && x.resource_id != null) m.set(`${x.resource_type}:${x.resource_id}`, x);
	} catch {
		/* older server or no access: lists simply show no state */
	}
	return m;
}
