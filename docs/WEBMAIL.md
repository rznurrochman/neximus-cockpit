# Cockpit Webmail (phase 6)

Replaces Roundcube. Mailbox owners log in with their **mailbox address + mailbox password** at `https://webmail.<mail domain>/`.
The panel can bind webmail to any mail domain and links to it ("Open webmail"); the panel admin cannot read mail without the
mailbox password.

## Process & files

- Crate `backend/crates/webmail`, binary **`neximus-webmail`** (does NOT depend on `cockpit-proto`). Runs as system user
  `neximus-webmail` (no shell, no home), unit `packaging/systemd/neximus-webmail.service` (ProtectSystem=strict,
  StateDirectory=neximus-webmail, NoNewPrivileges, PrivateTmp, RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX,
  MemoryMax=512M).
- Listens **127.0.0.1:7810** (nginx vhosts `webmail.<domain>` proxy to it). Serves the SPA (`webmail/` SvelteKit app,
  embedded with rust-embed from `webmail/build`) at `/` and the JSON API at `/api/`.
- Config `/etc/neximus/webmail.toml` (all optional, defaults shown):
  ```toml
  listen = "127.0.0.1:7810"
  imap = "127.0.0.1:993"          # implicit TLS; certificate not verified for loopback only
  smtp = "127.0.0.1:587"          # STARTTLS + AUTH PLAIN as the user (submission)
  sieve = "127.0.0.1:4190"        # ManageSieve (STARTTLS if offered); webmail disables Filters when absent
  max_upload_mb = 25
  session_idle_minutes = 120
  remember_days = 14
  ```
- State `/var/lib/neximus-webmail/webmail.db` (SQLite, migrations embedded): sessions, settings, identities, contacts,
  contact groups, collected addresses, totp, login throttle. Server key `/var/lib/neximus-webmail/server.key` (32 random
  bytes, 0600, created on first start) encrypts TOTP secrets.
- Logs to journald. Failed logins log exactly `webmail auth failed user=<email> ip=<ip>` (fail2ban filter
  `packaging/fail2ban/neximus-webmail.conf`, jail enabled by the panel's Fail2ban page when fail2ban is installed).
- CLI: `neximus-webmail serve` (default) · `neximus-webmail import-roundcube --config <path to config.inc.php>`
  (run as root by the agent: reads db_dsnw, imports identities (name, reply-to, signature html) and contacts (vCard)
  per username into webmail.db, prints JSON `{users, identities, contacts}`, then chowns the DB back) ·
  `neximus-webmail check` (prints JSON `{imap_ok, smtp_ok, sieve_ok, version}` for the panel).

## Security

- Login: `POST /api/login {email, password, totp?, remember}` → IMAP LOGIN over TLS. Throttle: 5 failures / 15 min
  per IP and per account → 429. Optional TOTP per mailbox (`/api/security/totp`).
- Session: cookie `wm_sid` (random 32 bytes, HttpOnly, Secure, SameSite=Strict, Path=/) + cookie `wm_k` (random
  32-byte key, same flags). The DB stores sha256(sid) and the mailbox password encrypted with AES-256-GCM under `wm_k`
  — a stolen DB cannot reveal passwords. Idle timeout and "remember me" from config. `GET /api/security/sessions`,
  `DELETE /api/security/sessions/{id}` (log out other devices).
- CSRF: every non-GET request needs header `X-Webmail: 1` and a matching Origin host.
- Response headers: CSP (`default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:;
  frame-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` — see the SPA notes below for the two
  relaxations), nosniff, Referrer-Policy no-referrer, X-Frame-Options DENY, Permissions-Policy.
- Message HTML: sanitized server-side (ammonia: no scripts, forms, event handlers, `javascript:` URLs, meta refresh;
  style kept, `<a>` gets `target=_blank rel=noopener noreferrer`), rendered by the SPA inside a sandboxed iframe
  (`sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"`, never `allow-scripts`; `srcdoc` with its own CSP). Remote images are rewritten to
  `data-src` and blocked unless the user allows them for this message / this sender / always (setting); `cid:` images map
  to the attachment URL.
- Sending only via authenticated submission as the logged-in user; `From` address must equal the login address
  (identities change display name, reply-to and signature).
- Attachments download with `Content-Disposition: attachment`, original filename sanitized.

## API (`/api`, JSON, errors `{"error"}` like the panel)

| Method | Path | Body / result |
|---|---|---|
| GET | `/session` | `{email, name, capabilities: {sieve: bool, thread: bool, idle: bool}, settings: Settings, quota: {used_kb, limit_kb}|null}` or 401 |
| POST | `/login` | `{email, password, totp?, remember?}` → session, or 401 / 428 `{error, totp_required: true}` / 429 |
| POST | `/logout` | |
| GET | `/folders` | `[{path, name, parent: string|null, delimiter, special: 'inbox'|'sent'|'drafts'|'junk'|'trash'|'archive'|null, unread, total, subscribed, selectable}]` |
| POST | `/folders` | `{name, parent?}` · PATCH `/folders` `{path, new_name, new_parent?}` · DELETE `/folders?path=` (not special) |
| POST | `/folders/empty` | `{path}` (Trash/Junk only) |
| GET | `/messages` | `?folder=&page=1&size=50&q=&scope=all\|subject\|from\|to\|body&filter=unread\|flagged\|attachments&sort=date\|from\|subject\|size&order=desc&threads=1` → `{total, page, items: MessageSummary[]}` |
| GET | `/messages/{uid}?folder=` | `Message` (marks \Seen unless `peek=1`; `images=1` keeps remote image sources for this view) |
| GET | `/messages/{uid}/attachments/{part}?folder=` | file (`inline=1` for images/pdf preview) · `/messages/{uid}/raw?folder=` (.eml) |
| POST | `/messages/flags` | `{folder, uids, add?: ('seen'\|'flagged'\|'answered')[], remove?: [...]}` |
| POST | `/messages/move` | `{folder, uids, to}` · `/messages/copy` same |
| POST | `/messages/delete` | `{folder, uids}` → moves to Trash; in Trash/Junk expunges |
| POST | `/messages/spam` | `{folder, uids, spam: bool}` → move to Junk / back to INBOX (dovecot imapsieve trains rspamd) |
| POST | `/messages/allow-images` | `{sender}` (remember sender) |
| POST | `/uploads` | multipart `file` → `{id, filename, size, mime}` (temp, per session, deleted after 24 h) |
| POST | `/drafts` | `Compose` → `{uid}` (replaces `draft_uid` if given) |
| POST | `/send` | `Compose` → `{ok}`; appends to Sent, deletes the draft, sets \Answered / $Forwarded on the source |
| GET | `/events` | SSE: `{type:'counts', folders:[{path, unread, total}]}`, `{type:'new', folder, uid}`, `{type:'changed', folder}`; IMAP IDLE on INBOX + STATUS poll of other folders every 60 s; heartbeat 25 s |
| GET/POST/PUT/DELETE | `/contacts`, `/contacts/{id}` | `Contact`; `GET /contacts?q=&group=`; `POST /contacts/import` (vCard multipart); `GET /contacts/export` (.vcf) |
| GET | `/contacts/suggest?q=` | `[{name, email, source:'contact'\|'collected'}]` (max 10; senders/recipients are collected automatically) |
| GET/POST/PUT/DELETE | `/contact-groups`, `/contact-groups/{id}` | `{id, name, members: number[]}` |
| GET/POST/PUT/DELETE | `/identities`, `/identities/{id}` | `{id, name, email (= login), reply_to, signature_html, is_default}` |
| GET/PUT | `/settings` | `Settings` |
| GET/PUT | `/filters` | `{supported, rules: FilterRule[], foreign_script: string|null /* active script not made by webmail, read-only */}`; PUT `{rules, replace_foreign?}` → 409 `{error, foreign: true, foreign_script}` while another script is active and `replace_foreign` is not true (replacing only deactivates it; it is kept) |
| GET/PUT | `/vacation` | `{enabled, subject, body, start: 'YYYY-MM-DD'|null, end, days: 1..30, addresses: string[]}` |
| GET | `/security/totp` | `{enabled}` · POST `/security/totp/setup` → `{secret, otpauth_url}` · POST `/security/totp/enable {code}` · POST `/security/totp/disable {code}` |
| GET/DELETE | `/security/sessions`, `/security/sessions/{id}` | `[{id, current, ip, user_agent, created_at, last_seen}]` |

```ts
type Addr = { name: string|null; email: string };
type MessageSummary = { uid: number; folder: string; from: Addr|null; to: Addr[]; subject: string; preview: string /* ≤160 chars */;
  date: number; size: number; seen: boolean; flagged: boolean; answered: boolean; forwarded: boolean; has_attachments: boolean;
  thread_count?: number /* threads=1: number of messages in the thread, newest shown */; thread_uids?: number[] };
type Attachment = { part: string; filename: string; mime: string; size: number; inline: boolean; cid: string|null };
type Message = MessageSummary & { message_id: string|null; in_reply_to: string|null; references: string[]; cc: Addr[]; bcc: Addr[];
  reply_to: Addr[]; html: string|null /* sanitized */; text: string|null; attachments: Attachment[]; remote_images: number;
  images_allowed: boolean; list_unsubscribe: string|null; auth: {spf: string|null, dkim: string|null, dmarc: string|null};
  spam_score: number|null; read_receipt_to: string|null; thread: MessageSummary[] /* other messages of the conversation */ };
type Compose = { identity_id?: number; to: Addr[]; cc: Addr[]; bcc: Addr[]; subject: string; html: string; text?: string;
  attachments: string[] /* upload ids */; forward_attachments?: {folder, uid, part}[]; in_reply_to?: {folder, uid};
  forward_of?: {folder, uid}; draft_uid?: number; priority?: 'high'|'normal'|'low'; read_receipt?: boolean };
type Contact = { id; name; emails: string[]; phones: string[]; org: string|null; note: string|null; groups: number[]; created_at };
type Settings = { language: 'id'|'en'; theme: 'system'|'light'|'dark'; density: 'comfortable'|'compact';
  reading_pane: 'right'|'bottom'|'off'; threads: boolean; page_size: 25|50|100; mark_read_after_s: number /* 0 = immediately, -1 = never */;
  remote_images: 'ask'|'contacts'|'always'; compose_format: 'html'|'text'; undo_send_s: 0|5|10; signature_on_reply: boolean;
  notifications: boolean };
type FilterRule = { id: string; name: string; enabled: boolean; match: 'all'|'any';
  conditions: {field: 'from'|'to'|'cc'|'subject'|'body'|'size'|'header', header?: string, op: 'contains'|'not_contains'|'is'|'matches'|'over'|'under', value: string}[];
  actions: {type: 'move'|'copy'|'mark_read'|'flag'|'forward'|'redirect_copy'|'discard'|'reject'|'stop', value?: string}[] };
```

Filters + vacation are compiled into one Sieve script `cockpit-webmail` (a name stored in every mailbox, so it kept its 0.1 name; rules as JSON in a leading comment so they round
trip), uploaded with PUTSCRIPT/CHECKSCRIPT and activated. If another script is active, the UI shows it read-only and asks
before replacing. Undo send: the SPA delays the `/send` call client-side.

## SPA (`webmail/`)

Separate SvelteKit app (static adapter, same stack/tokens/fonts as the panel, Indonesian + English). Outlook-like:
left rail (folders with unread counts, favourites, compose button), message list (threads, multi-select with
checkboxes / shift-click, swipe actions on mobile, infinite scroll, search bar with scope chips & filters), reading pane
(right / bottom / off), full-screen compose and docked compose windows (rich text editor without heavy deps, attachments
drag & drop, contact autocomplete chips, identities, signature, save draft every 30 s, undo send), contacts, settings
(general, identities, filters, vacation, security). Keyboard shortcuts (c, r, a, f, e/#, j/k, /, Shift+I, ?). Mobile:
single column with back navigation, bottom compose FAB. Light + dark. Desktop notifications for new mail (opt-in).

## Panel integration (`/api/mail/webmail`, admin; tenants with `can_manage_mail` see their own mail domains)

- `GET /api/mail/webmail` → `{installed, running, version, checks: {imap_ok, smtp_ok, sieve_ok}|null, managesieve: boolean,
  domains: [{domain /* webmail.<d> */, mail_domain, cert_id, cert_status, url, enabled}], candidates: string[] /* mail domains
  without webmail */, roundcube: {website_id, name, users, identities, contacts, imported: boolean}|null}`
- `POST /api/mail/webmail/domains` `{mail_domain, replace_website?: boolean}` → `{job_id}`: DNS check (A/AAAA →
  this server), 409 `{error, website}` when a Cockpit website already serves `webmail.<d>` unless `replace_website`
  (that website is then **disabled**, never deleted), nginx vhost proxy to 127.0.0.1:7810 (`/api/events` unbuffered,
  `client_max_body_size` = max_upload + 5 MB, security headers, WAF lite), Let's Encrypt http-01 certificate
  (`webmail-<d>` name), reload. Stored in table `webmail_domains`.
- `DELETE /api/mail/webmail/domains/{domain}` → removes vhost (+ optional `?delete_cert=1`).
- `POST /api/mail/webmail/managesieve` → `{job_id}`: apt install dovecot-managesieved (mail services protected by the
  policy-rc.d guard), write `/etc/dovecot/conf.d/95-cockpit-managesieve.conf` (protocols += sieve, listener 127.0.0.1:4190
  only), `doveconf -n` must pass, then `systemctl reload dovecot`; any failure → remove the drop-in and reload again.
- `POST /api/mail/webmail/import-roundcube` → `{job_id}` (agent runs `neximus-webmail import-roundcube --config …`).
- Mail page shows a "Webmail" card + "Open webmail" link per mailbox domain; the Roundcube website can then be deleted by
  the user from Websites (normal delete).

**As implemented** (`api/src/routes/webmail_admin.rs`, agent `webmail.rs` + `web.rs`):
- Certificate name `wm-<mail domain with dashes>` (e.g. `wm-example-com`), stored in `certificates` (renewed with
  the others). nginx file `/etc/nginx/neximus/http/30-webmail-<host with dashes>.conf`; the login rate-limit zone lives in
  `http/29-webmail-zone.conf` (10 r/min, burst 5 on `POST /api/login`). Before the certificate exists the host answers
  ACME only and 503 for everything else (no password over plain HTTP). `client_max_body_size 30m`.
- When a website is replaced: the certificate is issued first (the old site still answers the ACME challenge), then the
  webmail vhost goes live, then the website is disabled (`enabled = 0`, files and database kept). Failures roll back
  (website re-enabled, vhost removed).
- `GET /api/mail/webmail` also returns per domain `replaced_website_id`, plus `managesieve` (127.0.0.1:4190 listening) and
  `roundcube: {website_id, name, config, db_name, users, identities, contacts, imported} | null` (admin only; counts read
  from the Roundcube database with the panel's MariaDB account).
- `POST /api/mail/webmail/import-roundcube` body `{website_id?}` (default: the first Roundcube found).
- `DELETE …/domains/{domain}?delete_cert=1` also removes the certificate. The replaced website is NOT re-enabled.
- ManageSieve: the drop-in adds `protocols = $protocols sieve` only when the package's own file did not already; refused
  (and rolled back) when dovecot's main file overrides `protocols` after conf.d, when dovecot is not running, or when
  4190 would listen on anything but the loopback. Mail services are held during apt (`policy-rc.d`), dovecot is only reloaded.

## Webmail SPA — implementation notes (for the backend)

- **CSP the server must send** (verified with the production build under `scripts/csp-preview.mjs`):
  `default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; frame-src 'self' blob:;
  object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. Why the two relaxations: a `srcdoc` iframe inherits the
  page's CSP, so mail HTML (inline `style` everywhere) and the frame's own `<style>` need `'unsafe-inline'` styles; and
  "Show images" can only work if the page allows remote `img-src`. Remote images stay blocked by default because the
  server rewrites them to `data-src` and each message frame carries a stricter CSP meta (`img-src data: blob: <origin>`,
  plus `https: http:` only after the user allows images). Scripts stay `'self'` only: the build moves SvelteKit's inline
  bootstrap into `/_app/boot-<hash>.js` (`scripts/externalize-inline.mjs`) and the theme pre-paint script is `/theme.js`.
- The message frame uses `sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"` — **never
  `allow-scripts`** — so the SPA can size the frame to its content and same-origin `cid:` image URLs load with the session
  cookie (an opaque-origin frame would not send the SameSite=Strict cookies).
- Serve the SPA with fallback to `index.html` for any non-`/api` path (routes: `/`, `/login`, `/contacts`, `/settings`);
  `/_app/immutable/*` may be cached forever, `index.html`, `/theme.js` and `/_app/boot-*.js` must not be cached long.
- `GET /session` answering 401 when logged out is expected by the SPA (it then shows `/login`). `/?login=<address>`
  (link from the panel) pre-fills the address on the login page and is removed from the URL.
- `PUT /filters` body is `{rules, replace_foreign: boolean}` — `replace_foreign` is true only after the user confirmed
  replacing an active script not made by webmail.
- `POST /contacts/import` may answer `{imported: n}` (shown to the user); anything else is fine too.
- Attachments: images and PDFs are previewed with `?inline=1` (image tag / iframe on the same origin) — serve other types
  only as `attachment`. Client-side upload limit is 25 MB in total per message (server enforces `max_upload_mb`).
- Dev: `npm run dev` serves a fake mailbox (`mock/plugin.ts`, dev only; any address + password `demo`, TOTP `123456`);
  `WEBMAIL_API=http://127.0.0.1:7810 npm run dev` proxies to a real `neximus-webmail`. `npm run smoke` (env `PLAYWRIGHT`,
  `URL`, `SHOTS`) runs the desktop/phone smoke test.

## Server implementation notes

- Own small IMAP client (`crates/webmail/src/imap`): LITERAL+, UIDPLUS (APPENDUID → draft `uid`), MOVE, SORT,
  THREAD=REFERENCES, LIST-EXTENDED/LIST-STATUS/SPECIAL-USE, IDLE, QUOTA are used when advertised, with fallbacks.
  One IMAP connection per session (closed after 5 min idle); each `/api/events` stream opens its own connection (IDLE on
  INBOX, re-check of all folder counts every 60 s).
- Folders: when several mailboxes share a special use (dovecot here has two `\Sent`), the one with the usual name wins
  (`Sent`, `Drafts`, `Junk`, `Trash`, `Archive`). Missing Sent/Drafts/Trash/Junk folders are created on first use.
  Without SPECIAL-USE attributes, common names are recognised (Sent Items, Spam, Deleted Items, …).
- `/messages?threads=1`: threads are ordered by their newest message (date); the newest message represents the thread.
  `Message.thread` lists the other messages of the conversation in the same folder (max 50, oldest first).
- `filter=attachments` is approximated with `HEADER Content-Type multipart/mixed`; `has_attachments` in summaries comes
  from BODYSTRUCTURE.
- Remote images: allowed when `images=1`, the sender was allowed (`/messages/allow-images`), the setting is `always`, or
  the setting is `contacts` and the sender is in the address book. Otherwise `src` becomes `data-src`.
- Attachment responses: images (not SVG) and PDFs may be `inline`; everything else is `application/octet-stream` +
  `attachment` with `Content-Security-Policy: sandbox`.
- `PUT /vacation` takes the same `replace_foreign` flag; empty `addresses` default to the login address.
- `POST /send` returns `{ok, saved}`; saving to Sent, flagging the source (\Answered / $Forwarded) and deleting the draft
  are best effort after a successful SMTP transaction. Upload ids belong to the session and are deleted after sending
  (and by housekeeping after 24 h). To keep a draft's attachments when re-saving it, send them as
  `forward_attachments: [{folder: 'Drafts', uid, part}]`.
- Contacts import answers `{imported, skipped}`; duplicates (same name and addresses) are skipped.
- `import-roundcube` imports only identities whose address equals the Roundcube username (others are counted in
  `skipped`); output `{users, identities, contacts, skipped}`.
- The unit reads `/etc/neximus/webmail.toml` through `LoadCredential=` (the directory is not readable by the service
  user). `imap_tls = false` exists for tests (plain IMAP is refused unless the server is a loopback address).
- `scripts/install.sh --only-webmail` installs/updates just the service (user, binary, default config, unit, fail2ban
  filter) and checks that `/api/session` answers 401.
- Tests: `cargo test -p cockpit-webmail` (unit) and the end-to-end test against a throwaway dovecot container:
  `docker run -d --name nxtest-mail -p 127.0.0.1:19993:993 -p 127.0.0.1:14190:4190 -v <dovecot.conf>:/etc/dovecot/dovecot.conf:ro dovecot/dovecot:2.3.21`
  then `WEBMAIL_ITEST_IMAP=127.0.0.1:19993 WEBMAIL_ITEST_SIEVE=127.0.0.1:14190 cargo test -p cockpit-webmail itest -- --ignored`.

