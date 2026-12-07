// Phase 12 F11: labels and helpers for Docker image updates and Trivy scans (docs/API.md "Phase 12 — F11").
import { t } from './i18n.svelte';
import { session } from './session.svelte';
import type { Access, ImageUpdate, ImageUpdateStatus, ScanSummary, Stack } from './types';

const RANK: Record<Access, number> = { viewer: 1, operator: 2, manager: 3, owner: 4, admin: 5 };
export const atLeast = (a: Access | undefined, need: Access) => !session.readOnly && RANK[a ?? (session.isAdmin ? 'admin' : 'owner')] >= RANK[need];

export function statusLabel(s: ImageUpdateStatus): string {
	return (
		{
			up_to_date: t('Up to date'),
			update_available: t('Update available'),
			local_build: t('Built locally'),
			pinned: t('Pinned to a digest'),
			error: t('Check failed'),
			rate_limited: t('Rate limited'),
			unchecked: t('Not checked yet')
		}[s] ?? s
	);
}
export function statusPill(s: ImageUpdateStatus): string {
	return (
		{
			up_to_date: 'pill-green',
			update_available: 'pill-amber pill-dot',
			local_build: 'pill-zinc',
			pinned: 'pill-zinc',
			error: 'pill-red',
			rate_limited: 'pill-violet',
			unchecked: 'pill-zinc'
		}[s] ?? 'pill-zinc'
	);
}
export function statusHint(s: ImageUpdateStatus): string {
	return (
		{
			local_build: t('Built on this server (no registry): there is nothing to compare with.'),
			pinned: t('The container uses an image pinned to a digest; nothing newer can be pulled.'),
			rate_limited: t('Docker Hub limited the checks; they resume automatically.')
		}[s as 'local_build' | 'pinned' | 'rate_limited'] ?? ''
	);
}

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;
export function sevPill(s: string): string {
	return { CRITICAL: 'pill-red', HIGH: 'pill-amber', MEDIUM: 'pill-violet', LOW: 'pill-blue' }[s.toUpperCase()] ?? 'pill-zinc';
}
export function sevRank(s: string): number {
	const i = (SEVERITIES as readonly string[]).indexOf(s.toUpperCase());
	return i < 0 ? 9 : i;
}
export function vulnTotal(s: ScanSummary | null | undefined): number {
	return s ? s.critical + s.high + s.medium + s.low + s.unknown : 0;
}

export const shortDigest = (d: string | null | undefined) => (d ? d.replace(/^sha256:/, '').slice(0, 12) : '—');

/** what an update acts on: a standalone container, or a compose stack with some of its services */
export type UpdTarget =
	| { kind: 'container'; name: string; access: Access; image: string }
	| { kind: 'stack'; id: number; name: string; access: Access; services: string[]; image: string };

export function targetsOf(items: ImageUpdate[], stacks: Stack[]): UpdTarget[] {
	const out: UpdTarget[] = [];
	const stackMap = new Map<string, Extract<UpdTarget, { kind: 'stack' }>>();
	for (const it of items) {
		for (const c of it.containers) {
			if (c.stack) {
				const st = stacks.find((s) => s.name === c.stack);
				if (!st) continue;
				let tg = stackMap.get(st.name);
				if (!tg) {
					tg = { kind: 'stack', id: st.id, name: st.name, access: st.access ?? (session.isAdmin ? 'admin' : 'owner'), services: [], image: it.display };
					stackMap.set(st.name, tg);
					out.push(tg);
				}
				if (c.service && !tg.services.includes(c.service)) tg.services.push(c.service);
			} else if (!out.some((x) => x.kind === 'container' && x.name === c.name)) {
				out.push({ kind: 'container', name: c.name, access: c.access, image: it.display });
			}
		}
	}
	return out;
}

/** may the caller update / scan this image? (Manager / Operator of at least one container using it) */
export const canUpdate = (it: ImageUpdate) => it.status === 'update_available' && it.containers.some((c) => atLeast(c.access, 'manager'));
export const canScan = (it: ImageUpdate) => it.containers.some((c) => atLeast(c.access, 'operator'));

export const WEEKDAYS = () => [t('Sunday'), t('Monday'), t('Tuesday'), t('Wednesday'), t('Thursday'), t('Friday'), t('Saturday')];
