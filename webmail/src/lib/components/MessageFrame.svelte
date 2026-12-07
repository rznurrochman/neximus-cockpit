<script lang="ts">
	// Renders already-sanitized message HTML in a sandboxed iframe (no scripts, no forms). `allow-same-origin` (without
	// `allow-scripts`) lets the parent measure the height and lets same-origin attachment images (cid:) load with the
	// session cookie; the srcdoc carries its own CSP: remote images only when the server returned them (images_allowed).
	import { escapeHtml } from '../format';

	let { html, text, allowImages = false, title }: { html: string | null; text: string | null; allowImages?: boolean; title: string } = $props();
	let frame: HTMLIFrameElement | undefined = $state();
	let height = $state(120);

	const doc = $derived.by(() => {
		let body: string;
		if (html) {
			const d = new DOMParser().parseFromString(`<body>${html}</body>`, 'text/html');
			// Blocked remote images arrive as data-src (server side); they never load from here.
			for (const img of d.querySelectorAll<HTMLImageElement>('img[data-src]')) img.removeAttribute('src');
			for (const a of d.querySelectorAll('a[href]')) {
				a.setAttribute('target', '_blank');
				a.setAttribute('rel', 'noopener noreferrer');
			}
			body = d.body.innerHTML;
		} else {
			const linked = escapeHtml(text ?? '').replace(/\bhttps?:\/\/[^\s<>"']+/g, (u) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
			body = `<pre class="plain">${linked}</pre>`;
		}
		const origin = location.origin;
		const img = allowImages ? `data: blob: ${origin} https: http:` : `data: blob: ${origin}`;
		const csp = `default-src 'none'; img-src ${img}; style-src 'unsafe-inline'; font-src data:; media-src 'none'; form-action 'none'`;
		return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base target="_blank"><style>
html,body{margin:0;padding:0;background:#fff;color:#18181b}
body{padding:4px 2px 12px;font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;overflow-wrap:anywhere;overflow-x:auto}
img{max-width:100%;height:auto}
table{max-width:100%}
pre.plain{white-space:pre-wrap;font:inherit;margin:0}
blockquote{margin:8px 0;padding-left:12px;border-left:3px solid #e4e4e7;color:#52525b}
a{color:#ea580c}
</style></head><body>${body}</body></html>`;
	});

	function measure() {
		const d = frame?.contentDocument;
		if (!d?.documentElement) return;
		height = Math.max(60, Math.ceil(d.documentElement.scrollHeight));
	}

	function onload() {
		measure();
		const w = frame?.contentWindow as (Window & typeof globalThis) | null;
		const d = frame?.contentDocument;
		if (!w || !d?.body) return;
		const ro = new w.ResizeObserver(() => measure());
		ro.observe(d.body);
		for (const im of d.images) if (!im.complete) im.addEventListener('load', measure, { once: true });
	}
</script>

<iframe
	bind:this={frame}
	{title}
	srcdoc={doc}
	sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"
	referrerpolicy="no-referrer"
	class="block w-full rounded-lg bg-white"
	style:height={`${height}px`}
	{onload}
></iframe>
