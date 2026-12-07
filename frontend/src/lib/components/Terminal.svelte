<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	// xterm.js bridged to a terminal WebSocket ({t:"in"|"resize"} up, {t:"out"|"exit"} down). Loaded lazily.
	import { onMount } from 'svelte';
	import { wsUrl } from '#lib/api.ts';

	let { path, query = {}, height = '70dvh' }: { path: string; query?: Record<string, string | number | undefined>; height?: string } = $props();

	let el: HTMLDivElement | undefined = $state();
	let status = $state<'connecting' | 'open' | 'closed'>('connecting');
	let reconnect = $state(0);

	onMount(() => {
		let disposed = false;
		let cleanup = () => {};
		(async () => {
			const [{ Terminal }, { FitAddon }] = await Promise.all([import('@xterm/xterm'), import('@xterm/addon-fit')]);
			await import('@xterm/xterm/css/xterm.css');
			if (disposed || !el) return;
			const term = new Terminal({
				cursorBlink: true,
				fontFamily: 'ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace',
				fontSize: 13,
				scrollback: 5000,
				theme: { background: '#08090b', foreground: '#e8eaef', cursor: '#a3e635', selectionBackground: '#a3e63540' }
			});
			const fit = new FitAddon();
			term.loadAddon(fit);
			term.open(el);
			fit.fit();
			let ws: WebSocket | null = null;
			const send = (o: unknown) => ws && ws.readyState === 1 && ws.send(JSON.stringify(o));
			const connect = () => {
				status = 'connecting';
				ws = new WebSocket(wsUrl(path, { ...query, cols: term.cols, rows: term.rows }));
				ws.onopen = () => {
					status = 'open';
					send({ t: 'resize', cols: term.cols, rows: term.rows });
					term.focus();
				};
				ws.onmessage = (ev) => {
					try {
						const m = JSON.parse(ev.data);
						if (m.t === 'out') term.write(m.d);
						else if (m.t === 'exit') term.write('\r\n\x1b[90m[process exited]\x1b[0m\r\n');
					} catch {
						term.write(String(ev.data));
					}
				};
				ws.onclose = () => {
					status = 'closed';
				};
			};
			connect();
			const d1 = term.onData((d) => send({ t: 'in', d }));
			const d2 = term.onResize(({ cols, rows }) => send({ t: 'resize', cols, rows }));
			const ro = new ResizeObserver(() => {
				try {
					fit.fit();
				} catch {
					/* hidden */
				}
			});
			ro.observe(el);
			const stopWatch = $effect.root(() => {
				$effect(() => {
					if (reconnect > 0) {
						ws?.close();
						term.reset();
						connect();
					}
				});
			});
			cleanup = () => {
				stopWatch();
				ro.disconnect();
				d1.dispose();
				d2.dispose();
				ws?.close();
				term.dispose();
			};
		})();
		return () => {
			disposed = true;
			cleanup();
		};
	});
</script>

<div class="overflow-hidden rounded-lg border border-zinc-800 bg-[#08090b]">
	<div class="flex items-center justify-between border-b border-zinc-800 px-3 py-1.5 text-xs text-zinc-400">
		<span class="flex items-center gap-1.5">
			<span class="h-2 w-2 rounded-full {status === 'open' ? 'bg-emerald-500' : status === 'connecting' ? 'bg-amber-500' : 'bg-zinc-600'}"></span>
			{status === 'open' ? t('Connected') : status === 'connecting' ? t('Connecting…') : t('Disconnected')}
		</span>
		{#if status === 'closed'}
			<button class="text-accent-400 hover:underline" onclick={() => reconnect++}>{t("Reconnect")}</button>
		{/if}
	</div>
	<div bind:this={el} class="p-2" style="height: {height}"></div>
</div>
