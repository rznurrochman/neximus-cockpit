// Phase 12 F9: app sites (Node.js / Python / Go) — form model shared by "New website" and the website's App tab.
import type { AppInput, AppLive, AppPortOwner, AppRuntime, AppSettings } from './types';
import { t } from './i18n.svelte';

export type EnvRow = { key: string; value: string; secret: boolean; /** a stored secret whose value the UI never received */ stored: boolean };
export type AppForm = {
	runtime: AppRuntime;
	version: string;
	start: string;
	shell: boolean;
	workdir: string;
	listen: 'port' | 'socket';
	build: string;
	health_path: string;
	memory_max_mb: number;
	cpu_quota: number;
	tasks_max: number;
	restart: 'always' | 'on-failure';
	build_memory_mb: number;
	build_cpu_quota: number;
	build_timeout_s: number;
	env: EnvRow[];
};

/** reserved by the panel (docs/API.md "Phase 12 — F9 Apps") */
export const RESERVED_ENV = ['PORT', 'HOST', 'SOCKET', 'HOME', 'PATH', 'USER', 'LOGNAME', 'SHELL'];

/** where a socket-mode app listens (docs/API.md "App port watchdog and Unix-socket mode") */
export const appSocketPath = (site: string) => `/run/cockpit-apps/${site}/app.sock`;

/** one-line examples of listening on $SOCKET */
export function socketExample(r: AppRuntime): string {
	return {
		node: 'server.listen(process.env.SOCKET)',
		python: 'uvicorn main:app --uds $SOCKET  ·  gunicorn --bind unix:$SOCKET app:app',
		go: 'net.Listen("unix", os.Getenv("SOCKET"))',
		binary: './app --socket $SOCKET'
	}[r];
}
export const RUNTIMES: AppRuntime[] = ['node', 'python', 'go', 'binary'];

export function runtimeLabel(r: AppRuntime | string | null | undefined): string {
	return { node: 'Node.js', python: 'Python', go: 'Go', binary: t('Binary') }[r as AppRuntime] ?? String(r ?? '');
}

export function startPlaceholder(r: AppRuntime): string {
	return {
		node: 'node server.js',
		python: '.venv/bin/uvicorn main:app --host 127.0.0.1 --port ${PORT}',
		go: './server',
		binary: './app --port ${PORT}'
	}[r];
}
export function buildPlaceholder(r: AppRuntime): string {
	return {
		node: 'npm ci && npm run build',
		python: '.venv/bin/pip install -r requirements.txt',
		go: 'go build -o server .',
		binary: ''
	}[r];
}

export function appDefaults(): AppForm {
	return {
		runtime: 'node',
		version: '22',
		start: '',
		shell: false,
		workdir: '',
		listen: 'port',
		build: '',
		health_path: '',
		memory_max_mb: 512,
		cpu_quota: 100,
		tasks_max: 512,
		restart: 'always',
		build_memory_mb: 1024,
		build_cpu_quota: 200,
		build_timeout_s: 900,
		env: []
	};
}

export function appFromSettings(a: AppSettings): AppForm {
	return {
		runtime: a.runtime,
		version: a.version ?? '',
		start: a.start ?? '',
		shell: !!a.shell,
		workdir: a.workdir ?? '',
		listen: a.listen === 'socket' ? 'socket' : 'port',
		build: a.build ?? '',
		health_path: a.health_path ?? '',
		memory_max_mb: a.memory_max_mb,
		cpu_quota: a.cpu_quota,
		tasks_max: a.tasks_max,
		restart: a.restart,
		build_memory_mb: a.build_memory_mb,
		build_cpu_quota: a.build_cpu_quota,
		build_timeout_s: a.build_timeout_s,
		env: (a.env ?? []).map((e) => ({ key: e.key, value: e.value ?? '', secret: e.secret, stored: e.secret && e.value === null }))
	};
}

/** body for create (`app`) / PUT …/app; an untouched stored secret is sent as value null (= keep) */
export function appBody(f: AppForm): AppInput {
	const versioned = f.runtime === 'node' || f.runtime === 'python';
	return {
		runtime: f.runtime,
		version: versioned ? f.version || null : null,
		start: f.start.trim(),
		shell: f.shell,
		workdir: f.workdir.trim(),
		listen: f.listen,
		build: f.build.trim() || null,
		health_path: f.health_path.trim() || null,
		memory_max_mb: Number(f.memory_max_mb),
		cpu_quota: Number(f.cpu_quota),
		tasks_max: Number(f.tasks_max),
		restart: f.restart,
		build_memory_mb: Number(f.build_memory_mb),
		build_cpu_quota: Number(f.build_cpu_quota),
		build_timeout_s: Number(f.build_timeout_s),
		env: f.env
			.filter((e) => e.key.trim())
			.map((e) => ({ key: e.key.trim(), secret: e.secret, value: e.secret && e.stored && e.value === '' ? null : e.value }))
	};
}

/** problems the server would refuse anyway, shown before sending */
export function appErrors(f: AppForm): string[] {
	const out: string[] = [];
	if (!f.start.trim()) out.push(t('A start command is required.'));
	const keys = new Set<string>();
	for (const e of f.env) {
		const k = e.key.trim();
		if (!k) continue;
		if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) out.push(t('Invalid variable name: {k}', { k }));
		else if (RESERVED_ENV.includes(k) || k.startsWith('LD_')) out.push(t('{k} is set by the panel.', { k }));
		if (keys.has(k)) out.push(t('{k} is listed twice.', { k }));
		keys.add(k);
	}
	if (f.health_path.trim() && !f.health_path.trim().startsWith('/')) out.push(t('The health path starts with /.'));
	if (f.workdir.includes('..')) out.push(t('The working folder stays inside the site folder.'));
	return out;
}

/** "who holds the port" in words, or null when it's fine */
export function portProblem(owner: AppPortOwner | undefined, conflict: string | null | undefined): string | null {
	if (conflict) {
		const [kind, name] = conflict.split(/:(.*)/s);
		return kind === 'app' ? t('Port taken by the app site "{name}".', { name }) : t('Port taken by another process ({name}).', { name: name || t('unknown') });
	}
	if (!owner) return null;
	if (owner.owner === 'other_app') return t('Port taken by the app site "{name}".', { name: owner.site });
	if (owner.owner === 'other') return t('Port taken by another process ({name}).', { name: owner.unit ?? t('unknown') });
	return null;
}

export function liveState(s: AppLive | undefined): { label: string; pill: string } {
	if (!s || s.error) return { label: t('unknown'), pill: 'pill-zinc' };
	if (s.installed === false) return { label: t('not installed'), pill: 'pill-zinc' };
	if (s.active) return { label: t('running'), pill: 'pill-green' };
	if (s.state === 'activating') return { label: t('starting'), pill: 'pill-amber' };
	if (s.state === 'failed') return { label: t('failed'), pill: 'pill-red' };
	return { label: t('stopped'), pill: 'pill-zinc' };
}
