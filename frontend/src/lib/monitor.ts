// Live container resources: WebSocket /api/ws/docker/monitor (a sample every 5 s), falling back to polling
// GET /api/docker/monitor; paused while the browser tab is hidden.
import { api, wsUrl } from './api';
import type { Monitor } from './types';

export function liveMonitor(onData: (m: Monitor) => void, onError?: (e: unknown) => void): () => void {
	let ws: WebSocket | null = null;
	let timer: ReturnType<typeof setInterval> | null = null;
	let stopped = false;
	let wsFailed = false;

	const poll = async () => {
		if (document.hidden) return;
		try {
			onData(await api.docker.monitor());
		} catch (e) {
			onError?.(e);
		}
	};
	const startPolling = () => {
		if (timer) return;
		poll();
		timer = setInterval(poll, 5000);
	};
	const open = () => {
		if (stopped || document.hidden) return;
		if (wsFailed) return startPolling();
		try {
			ws = new WebSocket(wsUrl('/api/ws/docker/monitor'));
		} catch {
			wsFailed = true;
			return startPolling();
		}
		let got = false;
		ws.onmessage = (e) => {
			got = true;
			try {
				onData(JSON.parse(e.data) as Monitor);
			} catch {
				/* ignore a bad frame */
			}
		};
		ws.onclose = () => {
			ws = null;
			if (stopped) return;
			// never got a frame: the server has no WebSocket for this → poll
			if (!got) wsFailed = true;
			setTimeout(open, got ? 2000 : 0);
		};
	};
	const close = () => {
		if (ws) {
			ws.onclose = null;
			ws.close();
			ws = null;
		}
		if (timer) clearInterval(timer);
		timer = null;
	};
	const onVis = () => (document.hidden ? close() : open());
	document.addEventListener('visibilitychange', onVis);
	// first data right away, then live
	poll();
	open();
	return () => {
		stopped = true;
		document.removeEventListener('visibilitychange', onVis);
		close();
	};
}

/** amber from 70 %, red from 90 % */
export function level(p: number | null | undefined): string {
	if (p === null || p === undefined) return '';
	if (p >= 90) return 'text-red-500';
	if (p >= 70) return 'text-amber-500';
	return '';
}
export function barColor(p: number | null | undefined): string {
	if (p === null || p === undefined) return 'bg-zinc-400';
	if (p >= 90) return 'bg-red-500';
	if (p >= 70) return 'bg-amber-500';
	return 'bg-orange-500';
}
