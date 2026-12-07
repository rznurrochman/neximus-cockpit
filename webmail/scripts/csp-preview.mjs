// Dev-only: serve ./build with the production CSP and proxy /api to a running `npm run dev` (mock) server, to catch
// CSP violations. Usage: CSP="..." API=http://localhost:5173 PORT=5192 node scripts/csp-preview.mjs
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const ROOT = new URL('../build/', import.meta.url).pathname;
const API = new URL(process.env.API ?? 'http://localhost:5173');
const CSP =
	process.env.CSP ??
	"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; frame-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };

http
	.createServer(async (req, res) => {
		if (req.url.startsWith('/api/')) {
			const p = http.request({ hostname: API.hostname, port: API.port, path: req.url, method: req.method, headers: { ...req.headers, host: API.host } }, (r) => {
				res.writeHead(r.statusCode, r.headers);
				r.pipe(res);
			});
			req.pipe(p);
			return;
		}
		let file = normalize(join(ROOT, decodeURIComponent(req.url.split('?')[0])));
		if (!file.startsWith(ROOT)) return res.writeHead(403).end();
		let body;
		try {
			body = await readFile(file);
		} catch {
			file = join(ROOT, 'index.html');
			body = await readFile(file);
		}
		res.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream', 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff' });
		res.end(body);
	})
	.listen(Number(process.env.PORT ?? 5192), 'localhost');
