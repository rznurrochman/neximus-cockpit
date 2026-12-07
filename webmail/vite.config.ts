import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import { mockApi } from './mock/plugin.ts';

// `npm run dev` serves a fake mailbox from ./mock (dev only: the plugin has `apply: 'serve'` and is never bundled).
// Set WEBMAIL_API=http://127.0.0.1:7810 to proxy to a real cockpit-webmail instead.
const real = process.env.WEBMAIL_API;

export default defineConfig({
	plugins: [
		tailwindcss(),
		...(real ? [] : [mockApi()]),
		sveltekit({
			adapter: adapter({ pages: 'build', assets: 'build', fallback: 'index.html', precompress: false, strict: false })
		})
	],
	server: real ? { proxy: { '/api': { target: real, changeOrigin: false } } } : {}
});
