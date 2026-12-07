// Web engines of a website (phase 8): nginx itself, or Apache / OpenLiteSpeed on loopback behind nginx.
import type { WebEngineName, Website } from './types';

export const ENGINE_LABEL: Record<WebEngineName, string> = { nginx: 'nginx', apache: 'Apache', ols: 'OpenLiteSpeed' };
export const ENGINES: WebEngineName[] = ['nginx', 'apache', 'ols'];
export const engineOf = (w: Pick<Website, 'engine'>): WebEngineName => w.engine ?? 'nginx';
export const engineLabel = (e: WebEngineName | null | undefined) => ENGINE_LABEL[e ?? 'nginx'] ?? String(e);
export const enginePill = (e: WebEngineName | null | undefined) => (e === 'apache' ? 'pill-amber' : e === 'ols' ? 'pill-violet' : 'pill-zinc');
