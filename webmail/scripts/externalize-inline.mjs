// The webmail CSP is `script-src 'self'` (no inline scripts). SvelteKit writes its bootstrap as an inline <script> in
// every HTML page, so move each inline script into `_app/boot-<hash>.js` and reference it with <script src>.
// The bootstrap reads `document.currentScript.parentElement`, which also works for a classic external script.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, statSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const dir = process.argv[2] ?? 'build';
let moved = 0;
function walk(d) {
	for (const n of readdirSync(d)) {
		const p = join(d, n);
		if (statSync(p).isDirectory()) walk(p);
		else if (n.endsWith('.html')) fix(p);
	}
}
function fix(file) {
	let html = readFileSync(file, 'utf8');
	html = html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g, (all, attrs = '', body) => {
		if (/\ssrc=/.test(attrs) || !body.trim()) return all;
		if (/type="(?!text\/javascript|module)/.test(attrs)) return all;
		const hash = createHash('sha256').update(body).digest('hex').slice(0, 12);
		mkdirSync(join(dir, '_app'), { recursive: true });
		writeFileSync(join(dir, '_app', `boot-${hash}.js`), body);
		moved++;
		const isModule = /type="module"/.test(attrs);
		return `<script${isModule ? ' type="module"' : ''} src="/_app/boot-${hash}.js"></script>`;
	});
	if (/<script(?![^>]*\ssrc=)[^>]*>\s*\S/.test(html)) throw new Error(`inline script left in ${file}`);
	writeFileSync(file, html);
}
walk(dir);
console.log(`externalized ${moved} inline script(s)`);
