// Dev smoke test against `npm run dev` (mock API). Usage:
//   PLAYWRIGHT=/path/to/node_modules/playwright-core CHROME=/usr/bin/google-chrome-stable \
//   URL=http://localhost:5173 SHOTS=/tmp/shots node scripts/smoke.mjs
// Checks: login, open message, compose + send, search, settings, contacts — desktop (1440) and phone (390).
import { createRequire } from 'node:module';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT ?? 'playwright-core');
const URL = process.env.URL ?? 'http://localhost:5173';
const SHOTS = process.env.SHOTS ?? 'smoke-shots';
mkdirSync(SHOTS, { recursive: true });

const browser = await chromium.launch({ executablePath: process.env.CHROME ?? '/usr/bin/google-chrome-stable', headless: true });
const problems = [];
let step = '';

async function run(name, viewport, mobile) {
	const ctx = await browser.newContext({ viewport, isMobile: mobile, hasTouch: mobile, locale: 'id-ID', colorScheme: name.includes('dark') ? 'dark' : 'light' });
	const page = await ctx.newPage();
	page.on('console', (m) => {
		if (m.type() !== 'error') return;
		// the session probe before login answers 401 by design
		if (/status of 401/.test(m.text()) && m.location().url?.includes('/api/session')) return;
		problems.push(`[${name}] console (${step}): ${m.text()} ${m.location().url ?? ''}`);
	});
	page.on('pageerror', (e) => problems.push(`[${name}] pageerror (${step}): ${e.message}`));
	page.on('response', (r) => r.status() >= 500 && problems.push(`[${name}] HTTP ${r.status()} ${r.url()}`));
	const shot = (n) => page.screenshot({ path: join(SHOTS, `${name}-${n}.png`) });

	step = 'logout';
	await page.request.post(`${URL}/api/logout`, { headers: { 'X-Webmail': '1' } });
	step = 'login page (?login= prefill)';
	await page.goto(`${URL}/?login=halo@contoh.id`);
	await page.waitForSelector('#password');
	if ((await page.inputValue('#email')) !== 'halo@contoh.id') problems.push(`[${name}] login prefill missing`);
	if (page.url().includes('login=')) problems.push(`[${name}] login param not removed from URL: ${page.url()}`);
	await shot('1-login');
	await page.fill('#password', 'demo');
	await page.click('button:has-text("Masuk")');
	step = 'inbox';
	await page.waitForSelector('[data-uid]');
	await page.waitForTimeout(300);
	await shot('2-inbox');

	step = 'open message';
	await page.locator('[data-uid]').nth(0).click();
	await page.waitForSelector('article iframe');
	await page.waitForTimeout(400);
	await shot('3-message');
	if (mobile) {
		step = 'back';
		await page.goBack();
		await page.waitForSelector('[data-uid]');
	}

	step = 'compose';
	if (mobile) await page.click('button[aria-label="Pesan baru"]');
	else await page.click('nav button:has-text("Pesan baru")');
	await page.waitForSelector('[data-compose] [contenteditable="true"]');
	const to = page.locator('[data-compose] input[role="combobox"]').first();
	await to.fill('bu');
	await page.waitForSelector('[data-compose] [role="listbox"] button', { timeout: 3000 }).catch(() => problems.push(`[${name}] no autocomplete`));
	await page.keyboard.press('Enter');
	await page.fill('[data-compose] input[placeholder="Subjek"]', 'Uji kirim');
	await page.click('[data-compose] [contenteditable="true"]');
	await page.keyboard.type('Halo, ini pesan uji.');
	const layout = await page.evaluate(() => {
		const ed = document.querySelector('[data-compose] [contenteditable="true"]');
		return { first: ed?.firstElementChild?.textContent ?? '', sig: ed?.querySelector('.wm-signature')?.textContent ?? '' };
	});
	if (layout.first.trim() !== 'Halo, ini pesan uji.') problems.push(`[${name}] typed text not in the first paragraph: "${layout.first}"`);
	if (layout.sig.includes('pesan uji')) problems.push(`[${name}] typed text ended up in the signature`);
	await shot('4-compose');
	await page.click('[data-compose] footer button.btn-primary');
	step = 'send (undo window)';
	await page.waitForSelector('text=Pesan terkirim', { timeout: 10000 }).catch(() => problems.push(`[${name}] send toast missing`));

	step = 'search';
	if (mobile && (await page.locator('header input[type="search"]').count()) === 0) await page.goto(`${URL}/`);
	await page.fill('header input[type="search"]', 'Invoice');
	await page.keyboard.press('Enter');
	await page.waitForSelector('text=Hasil pencarian');
	await page.waitForTimeout(300);
	await shot('5-search');
	const rows = await page.locator('[data-uid]').count();
	if (!rows) problems.push(`[${name}] search returned no rows`);

	step = 'settings';
	await page.goto(`${URL}/settings?tab=filters`);
	await page.waitForSelector('text=Tagihan ke folder');
	await shot('6-filters');
	await page.goto(`${URL}/settings?tab=security`);
	await page.waitForSelector('text=Verifikasi dua langkah');
	await page.click('button:has-text("Aktifkan")');
	await page.waitForSelector('img[alt="Kode QR untuk aplikasi autentikator"]');
	await shot('7-security');
	await page.goto(`${URL}/settings?tab=general`);
	await page.waitForSelector('#p-lang');

	step = 'contacts';
	await page.goto(`${URL}/contacts`);
	await page.waitForSelector('text=Budi Santoso');
	await page.click('text=Budi Santoso');
	await page.waitForSelector('button:has-text("Tulis email")');
	await shot('8-contacts');

	if (!mobile) {
		step = 'container folder';
		if ((await page.locator('nav button:has-text("Proyek")').count()) !== 0) problems.push(`[${name}] non-selectable folder is clickable`);

		step = 'show images once';
		await page.goto(`${URL}/`);
		await page.waitForSelector('[data-uid]');
		await page.locator('[data-uid]', { hasText: 'Rapat mingguan' }).first().click();
		await page.waitForSelector('button:has-text("Tampilkan gambar")');
		await page.click('button:has-text("Tampilkan gambar")');
		await page.waitForFunction(() => !!document.querySelector('#reader-body iframe')?.contentDocument?.querySelector('img[src^="http"]'), null, { timeout: 5000 }).catch(() => problems.push(`[${name}] remote image not shown after "show images"`));

		step = 'draft with attachment re-saved';
		await page.click('nav button:has-text("Pesan baru")');
		await page.waitForSelector('[data-compose] [contenteditable="true"]');
		await page.fill('[data-compose] input[placeholder="Subjek"]', 'Draf lampiran');
		await page.setInputFiles('[data-compose] input[type="file"]', { name: 'catatan.txt', mimeType: 'text/plain', buffer: Buffer.from('isi catatan') });
		await page.waitForSelector('[data-compose] span[title="catatan.txt"] >> text=/B$/', { timeout: 5000 }).catch(() => {});
		await page.keyboard.press('Control+s');
		await page.waitForSelector('[data-compose] >> text=Draf disimpan');
		await page.click('[data-compose] header button[aria-label="Simpan dan tutup"]');
		await page.click('nav button:has-text("Draf")');
		await page.locator('[data-uid]', { hasText: 'Draf lampiran' }).first().click();
		await page.waitForSelector('[data-compose] >> text=catatan.txt');
		await page.fill('[data-compose] input[placeholder="Subjek"]', 'Draf lampiran 2');
		await page.keyboard.press('Control+s');
		await page.waitForTimeout(600);
		await page.keyboard.press('Control+s');
		await page.waitForTimeout(600);
		const errs = await page.locator('[role=alert]').allInnerTexts();
		if (errs.length) problems.push(`[${name}] draft re-save error: ${errs.join(' | ')}`);
		await page.click('[data-compose] header button[aria-label="Simpan dan tutup"]');
		await page.waitForTimeout(400);
		await page.locator('[data-uid]', { hasText: 'Draf lampiran 2' }).first().click();
		await page.waitForSelector('[data-compose] >> text=catatan.txt', { timeout: 5000 }).catch(() => problems.push(`[${name}] draft lost its attachment after re-saving`));
		await page.click('[data-compose] header button[aria-label="Simpan dan tutup"]');
	}

	step = 'shortcuts';
	if (!mobile) {
		await page.goto(`${URL}/`);
		await page.waitForSelector('[data-uid]');
		await page.keyboard.press('j');
		await page.waitForSelector('article iframe');
		await page.keyboard.press('Shift+?');
		await page.waitForSelector('text=Pintasan keyboard');
		await page.keyboard.press('Escape');
	}
	await ctx.close();
}

try {
	await run('desktop', { width: 1440, height: 900 }, false);
	await run('phone', { width: 390, height: 844 }, true);
	await run('desktop-dark', { width: 1280, height: 800 }, false);
} catch (e) {
	problems.push(`fatal at step "${step}": ${e.message}`);
}
await browser.close();
if (problems.length) {
	console.log('SMOKE FAILED\n' + problems.join('\n'));
	process.exit(1);
}
console.log(`SMOKE OK — screenshots in ${SHOTS}`);
