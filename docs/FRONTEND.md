# Frontend (SvelteKit SPA)

`frontend/` is a single-page app (SvelteKit 3 + adapter-static, Svelte 5 runes, Tailwind CSS 4, @lucide/svelte).
It talks only to the API in `docs/API.md`. The production build is `frontend/build/`: `index.html` (SPA fallback),
`_app/` and `favicon.svg`, and the Rust binary serves it.

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173, /api and WebSockets proxied to http://127.0.0.1:7800
npm run check    # svelte-check (types)
npm run build    # -> frontend/build
```

## Layout

```
src/app.html, app.css        shell page (theme set before paint), Tailwind theme + component classes (.btn, .tbl, .pill...)
src/lib/api.ts               typed client of every endpoint; 401 -> one /api/auth/refresh -> retry; upload with progress; download; wsUrl
src/lib/types.ts             shapes from docs/API.md
src/lib/session.svelte.ts    access token (memory + sessionStorage), user, permission checks (session.can)
src/lib/ui.svelte.ts         toasts, confirm/prompt dialogs, job log viewer (polls /api/jobs/{id}), theme, mobile drawer
src/lib/nav.ts               sidebar groups + required permission per section (also used for route guarding)
src/lib/i18n.svelte.ts       UI language (id / en): t('English text', {params}), i18n.set(lang), i18n.locale
src/lib/i18n/id.ts           Indonesian dictionary (English key -> Indonesian), loaded on demand
src/lib/components/          Shell (sidebar/topbar), Modal, Toasts, Dialogs, JobLog, Terminal (lazy xterm), LogStream,
                             CodeEditor (dependency-free), Sparkline, Meter, State, Toggle, SslDns, PermissionsEditor,
                             LineChart / BarChart / RangeSelect / TopList (hand-made SVG charts), ListEditor,
                             WafEditor, TrafficPanel, ContainerHistory, DashExtras, MailTlsCard, ApiTokens
src/routes/                  one folder per section (websites, proxies, ssl, cloudflare, apps, databases, ftp, files,
                             terminal, docker/*, cron, backups, mail, firewall, services, security/{waf,fail2ban},
                             admin/{users,audit,notifications,settings}, account, login)
```

Imports use the `#lib/...` subpath (package.json `imports`; SvelteKit 3 removed `$lib`), with the `.ts` extension
for TypeScript modules.

## Notes

- Tables collapse into stacked cards under 768 px (`.tbl` + `data-label`).
- xterm.js (~80 KB gz) loads only on the terminal and container-console pages.
- Dark mode is the default; the choice is kept in localStorage (`cockpit.theme`).

## Languages (Indonesian / English)

- Every visible text goes through `t()` from `#lib/i18n.svelte.ts`. The **English text is the key**:
  `t('Delete {name}?', { name })`. English needs no dictionary; Indonesian lives in `src/lib/i18n/id.ts`
  (a lazy chunk, ~16 KB gzip, downloaded only when the language is `id`). A missing key shows the English text.
- Default: Indonesian when the browser language starts with `id`, else English; the choice (top bar button,
  Account page, login page) is kept in localStorage (`cockpit.lang`).
- Changing the language re-creates the page (`{#key i18n.lang}` in `+layout.svelte`), so texts computed once
  in a component's script (option lists, column labels) follow it. Unsaved form input is lost on a switch.
- Dates use `i18n.locale` (`id-ID` / `en-GB`); `ago()` / `inDays()` in `format.ts` are translated.
- After adding UI text, list what still lacks Indonesian: `python3 scripts/i18n-missing.py`
  (technical words that stay the same, like Docker or nginx, are listed too and may stay missing).

## Phase 2 screens

| Screen | API |
|---|---|
| Security → WAF (`/security/waf`): rule groups, black/white lists, ModSecurity install, today / 7-day stats, blocked requests with “ban IP” | `/api/security/waf*`, `/api/security/modsecurity/install`, `/api/security/fail2ban/ban` |
| Security → Fail2ban (`/security/fail2ban`): install, defaults, jails with per-jail overrides, banned IPs, manual ban/unban | `/api/security/fail2ban*` |
| Website detail → WAF and Traffic tabs; Reverse proxy → WAF tab in the edit dialog, Traffic button per row | `waf` field of websites/proxies, `/api/{websites,proxies}/{id}/traffic` |
| Dashboard: server history (admin), busiest sites, WAF blocked today | `/api/metrics/host`, `/api/metrics/traffic`, `/api/security/waf` |
| Container detail → Stats: CPU / memory history | `/api/metrics/containers/{name}` |
| Mail: TLS certificate card (admin), per domain DKIM + “Publish to Cloudflare” | `/api/mail/tls*`, `/api/mail/domains/{d}/dkim`, `.../dns/cloudflare` |
| Admin → Notifications: Telegram bot token / chat id, events, thresholds, quiet hours, test, log | `/api/notifications/*` |
| Account: language, API tokens (shown once) | `/api/account/tokens` |
| Apps (`/apps`): catalog with categories, install dialog from `fields`, SSL / Cloudflare options, credentials shown once | `/api/apps`, `/api/apps/{id}/install` |

## Redesign (phase 3): modules, tabs and the "obsidian" theme

The look follows the RustPanel mockup: obsidian surfaces, an orange accent, glass cards, Inter + JetBrains Mono,
a sidebar of modules and a tab bar inside each module. The name stays **Neximus Cockpit**.

**Navigation** (`src/lib/nav.ts`: `modules`, `locate(path)`, `permFor(path)`). The sidebar lists modules; the
`Shell` draws the tab bar of the active module (only when it has two or more permitted tabs). Every tab keeps its
own URL, so all old links still work.

| Module (badge) | Tabs → routes |
|---|---|
| Overview | `/` |
| Web Hosting (PHP/Nginx) | Websites `/websites` (+ `/websites/[id]`), Apps `/apps` |
| Proxy, SSL & DNS (CF + LE) | Reverse Proxy `/proxies`, SSL `/ssl`, Cloudflare DNS `/cloudflare` (+ `[id]`) |
| Databases (Maria/PG) | `/databases` (+ `[id]`) |
| FTP & Files | FTP `/ftp`, Files `/files` |
| Docker Engine (Compose) | Containers, Stacks, Images, Volumes, Networks under `/docker/*` |
| Mail (Postfix) | `/mail` (+ `[domain]`) |
| Security (WAF) | WAF `/security/waf`, Fail2ban `/security/fail2ban`, Firewall `/firewall` (admin) |
| System | Services `/services` (admin), Cron `/cron`, Backups `/backups`, Terminal `/terminal` |
| Users & RBAC (Admin) | Users, Audit log, Notifications, Settings under `/admin/*` |
| (user menu) | Account `/account` |

**Shell pieces.**
- *Sidebar:* brand block with the version from `/api/system/info`, a node pill (hostname and OS; red when the API
  or the agent is down), and "Authorized Modules (x/y)". At the bottom, a quota bar: the most used quota of a
  tenant, or "Unlimited" for admins. The footer shows panel memory and API/agent status.
- *Header:* breadcrumb (Console / Module / Tab), global search (`SearchBox.svelte`, `GET /api/search`, Ctrl/Cmd+K),
  the admins' "View as" switcher, language, theme, and the user menu.

**View as tenant** (`src/lib/viewas.ts`, `session.viewAs`).
- The admin's token is set aside while the tenant's read-only token is used.
- An orange banner offers Exit.
- When the view token expires, the client returns to the admin session. Only a GET is replayed; a change is never
  replayed.
- Primary and danger buttons inside `<main>` are greyed out. The backend refuses every write anyway.

**Theme and fonts.**
- Dark is the default; the light theme stays available from the toggle.
- Tokens live in `app.css`: the `accent-*` scale is orange, plus `obsidian-*` colours and the `.card` glass
  gradient in dark mode.
- Inter and JetBrains Mono (latin, variable weight) are served from `static/fonts/*.woff2`, together with their
  OFL licence files. No external font request is made.

## Phase 3b
- The access token travels in `X-Cockpit-Token` (not `Authorization`), so a basic auth gate in front of the panel
  domain keeps `Authorization`; WebSockets and downloads still use `?token=`.
- SSL: "wrong name" pill (`uncovered`), per-row Recreate and bulk recreate (`CertRecreate.svelte`: plans per
  certificate, editable domains, verification method, DNS/port 80/weekly-limit pre-checks, one job).
- Admin → Settings: `PanelDomainCard.svelte` (domain, WAF + login rate limit, basic auth, certificate/DNS status).

## Phase 4: container resource monitor

| Screen | API |
|---|---|
| Docker → **Monitor** (`/docker/monitor`) | WS `/api/ws/docker/monitor` (a sample every 5 s); falls back to polling `GET /api/docker/monitor` every 5 s when the socket gives no frame; both pause while the browser tab is hidden (`src/lib/monitor.ts`) |
| Container detail → **Resources** tab | `GET /api/metrics/containers/{name}?range=` (1h/6h/24h/7d/30d) — CPU, RAM with limit line, disk I/O, network (`ResourceCharts.svelte`); **Limits** card → `POST /api/docker/containers/{id}/limits` (`ContainerLimits.svelte`, shows the compose `warning`, disabled in "view as") |
| Stack detail | `GET /api/metrics/stacks/{name}?range=` (same charts, `kind="stack"`) |
| Dashboard → Top 5 containers (CPU/RAM toggle) | `GET /api/docker/monitor` (only when the user can use Docker; `TopContainers.svelte`) |
| Admin → Notifications | event `container_resource`; **Container alerts** card → `GET/PUT /api/docker/monitor/alerts` (`ContainerAlertsCard.svelte`) |

- Monitor table: Name, Stack, CPU % (sparkline + bar against the CPU limit, or the whole host), RAM (used, % of
  limit or host, sparkline), disk read/write, net rx/tx ("host network" badge when `net_host`), PIDs, restarts,
  uptime. Amber from 70 %, red from 90 %. "Group by stack" shows collapsible groups with the totals from `stacks`.
- `cpu_pct` is per core (100 = one full core), so the summary shows "n cores = n×100 %".
- The old `ContainerHistory.svelte` was replaced by `ResourceCharts.svelte`.

## Tables: `DataTable.svelte` + bulk actions

Every list uses `src/lib/components/DataTable.svelte` (generic over the row type):

```svelte
<DataTable key="websites" rows={list} rowId={(w) => w.id} {columns} {filters} {bulk}
           search={(w) => [w.name, ...w.domains]} placeholder={t('Search name or domain')}>
  {#snippet row(w)}<td data-label={t('Name')}>…</td>…<td class="cell-actions">…</td>{/snippet}
</DataTable>
```

- `columns: Col<T>[]` — `{ key, label, sort?: (r) => value }`; a column without `sort` is not sortable. Clicking a
  header cycles asc → desc → off. Numbers, sizes and timestamps are compared as numbers, text with a natural,
  case-insensitive compare; empty values always go last. The `row` snippet renders the `<td>`s in column order.
- `search` returns the row's main texts; `filters: Filter<T>[]` are quick `<select>` filters (`options[].test`).
- Sort and filters persist per table in localStorage (`cockpit.table.<key>`, try/catch); the search box does not.
- Selection appears when `bulk` is non-empty: row checkboxes, header select-all of the **filtered** rows, shift-click
  for ranges, `selectable(r)` to lock rows (yourself in Admin → Users, built-in Docker networks, uncontrollable
  services). A sticky bar shows "n selected" and the actions; `show(rows)` hides an action (Files → Download only
  for one file). Actions are disabled in "view as" unless `mutating: false`.
- Rows keep `data-row` (the global search `?q=` highlight looks for it). Rows without an id get one from `keyed()`.
- `runBulk(items, { label, name, run, confirm?, check?, skip? })` in `src/lib/bulk.svelte.ts` calls the existing
  per-item endpoint one by one with a sticky progress toast ("Delete 3/10: name…", `toasts.sticky()`), continues on
  errors, then shows one summary toast listing failures and skipped items. Destructive actions confirm first with
  the item list (`check` adds a checkbox such as "force" or "also delete files", passed to `run`). `jobStep()` runs a
  job-returning call (stack up/down/restart/pull, DB backup, cron run) and waits for it, so jobs run one after another.

| Page | Bulk actions |
|---|---|
| Docker containers | Start, Stop, Restart, Kill, Pause, Resume, Delete (force option) |
| Docker monitor | Start, Stop, Restart |
| Docker stacks (now a table) | Up, Down, Restart, Pull (jobs in sequence), Delete (external stacks skipped) |
| Docker images / volumes / networks | Delete (images: force option) |
| Websites | Enable, Disable, Delete (option: delete files) |
| Reverse proxies | Enable, Disable (`PUT enabled`), Delete |
| SSL | Recreate (opens the recreate dialog with the selection), Delete (certificates in use skipped). The old "select expired / wrong name / expiring" buttons are now the "Health" filter + select-all |
| Cloudflare configs / DNS records | Delete |
| Databases / database users | Backup, Delete / Delete |
| FTP | Enable, Disable, Delete |
| Cron | Enable, Disable, Run now, Delete |
| Backups / schedules | Delete |
| Mail domains / mailboxes / aliases | Delete / Enable, Disable, Delete / Delete |
| Firewall | Delete (highest rule number first, so numbers do not shift) |
| Admin users | Enable, Suspend, Delete (own row cannot be selected) |
| Services | Start, Restart, Stop |
| Fail2ban banned IPs | Unban |
| WAF blocked requests | Ban IPs (unique) |
| Files | Download (one file), Compress, Delete |
| Audit log, notification log, per-site WAF events | none (sort, search, filters only) |

Not migrated on purpose (editors, not lists): Fail2ban jail settings, container-alert overrides, the mail DNS
record checklist and the grouped sub-tables of the monitor.

## Software packages & PHP (phase 5)

- **Install software** (`src/lib/components/PackagesCard.svelte`, on `/services`): `GET /api/system/packages` in a DataTable —
  "Installed vX" / "Not installed", "Upgrade available" (candidate), "held", amber warnings, in-use reasons. Actions: Install,
  Upgrade (confirm lists the warnings), Uninstall (prompt: type the exact label; disabled while `in_use` is non-empty). Bulk:
  Install / Upgrade. Every action runs as a job (job log), then the list reloads.
- **PHP** (`/php`, System module tab, admin): version cards (FPM running, sites, CLI default; remove disabled while sites use it),
  "Install version" select. Sub-tabs, each a component in `src/lib/components/php/`:
  - `PhpIniForm` — curated settings grouped by `group`, inputs per `type` (size = number + K/M/G, bool toggle, select, int,
    text), "Cockpit override" pill, reset to php.ini (sends `null`), "Apply also to PHP CLI" (defaults to `cli_follows`), inline
    backend error text.
  - `PhpRawEditor` — whole php.ini (FPM/CLI switch) in CodeEditor, confirm before save, backend error shown below.
  - `PhpExtensions` — DataTable (filters installed/enabled/disabled/available), FPM toggle per row (bundled ones locked),
    CLI state, Install for missing ones; bulk Enable / Disable / Install; "Apply also to PHP CLI".
- **Website → PHP tab**: `max_input_vars`, `timezone` (datalist of common zones, free text), and "Custom overrides" limited to
  the curated keys of the site's PHP version (`GET /api/php/{v}/ini`), stored in `php.custom`.

## Database tuning, remote access & users; webmail card (phase 6)

Database module tabs (`nav.ts`): Databases · Users · Remote access · Sessions · Tuning (admin) · Status (admin). The engine
(MariaDB / PostgreSQL) is picked with `src/lib/components/db/EngineSwitch.svelte` (installed engines only, kept in `?engine=`).

- **Databases** (`/databases`): the database list only; the user list moved to its own tab.
- **Users** (`/databases/users`): DataTable (lock badge, remote host count, limits, grants; filters engine / status / remote;
  bulk Lock, Unlock, Delete). `db/DbUserDialog.svelte`: password (show / generate), Locked toggle, owner (admins), and tabs
  - Access — per database: no access / owner (all) / read-write / read-only / Custom → privilege checkboxes grouped
    data / structure / admin from `GET /api/databases/privileges`;
  - Limits — the four MariaDB limits (PostgreSQL: connection limit only), 0 = unlimited;
  - Remote access (only with `can_db_remote`) — `db/RemoteHosts.svelte` (IP / CIDR, note, "use my current IP" from the current
    session in `/api/account/sessions`, refuses 0.0.0.0/0, confirms wide ranges, quota `max_db_remote_hosts` counted over all
    the tenant's users; for a new user the list is sent in the create body, for a saved user each add/remove calls the API) and
    `db/ConnectionInfo.svelte` (host from `connection.host` or the panel host, port, SSL required, CA download, mysql/psql CLI,
    PHP PDO and DBeaver settings).
- **Remote access** (`/databases/remote`): listening (bind address), TLS + CA fingerprint, firewall in sync, rules table
  (source → users), restart-required banner (admin: restart now / schedule 01:00 WIB), CA download (`db/ca.ts` fetches the PEM
  with the token and saves it as a file).
- **Sessions** (`/databases/sessions`): processes DataTable, refresh every 5 s (toggle, skipped while the tab is hidden),
  filters by user / database / activity, long queries (≥ 10 s) highlighted; Stop query / Close connection per row and in bulk.
- **Tuning** (`/databases/tuning`, admin): server card (version, RAM, CPU, drop-in path); profile cards (recommended badge) →
  dialog with the diff → fills the form (saving stays a separate step). Settings grouped by `group`, `db/SettingInput.svelte`
  per `type` (sizes as number + unit: MariaDB K/M/G, PostgreSQL kB/MB/GB via `db/units.ts`), running / default / recommended
  (click to use), live ⚡ vs restart ↻ icon, "Cockpit" pill when the drop-in sets it, reset to default (`null`). Save opens
  `db/RestartDialog.svelte` listing live keys and restart keys → Restart now / Schedule 01:00 WIB / Later (`restart` of the PUT).
  Banners for a scheduled restart (cancel) and for saved-but-pending keys. Advanced tab: the raw drop-in in CodeEditor with the
  same restart choice. `?key=` scrolls to and highlights one setting (links from Status).
- **Status** (`/databases/status`, admin): KPI tiles (uptime, connections with meter, QPS, slow queries, hit rate — a 0–1 or
  0–100 value is accepted —, buffer pool used, temp tables on disk, open tables), advice with "→ setting" links to Tuning, slow
  log DataTable (expand / copy SQL) or "Enable slow log" (slow_query_log=ON + long_query_time=2, or PostgreSQL
  log_min_duration_statement=2000) when off. Refresh every 10 s.
- **Admin → users**: `PermissionsEditor` gains "Database remote access" (`can_db_remote`) and the quota "DB remote hosts"
  (`max_db_remote_hosts`; defaults false / 3 in `permissions.ts`).

Mail (`src/lib/components/WebmailCard.svelte` on `/mail`): service state + IMAP/SMTP/Sieve checks, "Install ManageSieve"
(admin, job; explains that Dovecot is reloaded, not restarted), webmail addresses (cert status, open, remove with optional
certificate delete), "Add webmail" from `candidates` — a 409 asks to replace the website that serves `webmail.<domain>` (it is
disabled, not deleted) and retries with `replace_website` —, and the Roundcube box (counts, Import job, then a link to delete the
Roundcube website from Websites). Mail domain rows and the domain page (header + each mailbox, with `?login=<address>`) get an
"Open webmail" link when that domain has webmail.

## Full server backup (phase 7) and web engines (phase 8)

Full backup (`/backups/full`, admin, tab "Full backup" of the System module; `?tab=settings|destinations|recovery`):
- **Overview**: last set (status, size, items, duration), next run (`next_runs[0]`, WIB), free disk with a warning when it is
  below twice the last set, off-site destinations + encryption, a size bar chart of the last 14 sets and the sets DataTable
  (status, size, items, per-destination upload pills, verified, "off-site only" for `remote_only` rows; bulk Verify / Delete
  with "also delete the off-site copies"). "Check destinations" reloads with `?remote=1`. "Run now" / "Verify" go through
  `backup/busy.ts`: run, verify and fetch share one server lock, a 409 follows the running job (`config.job_id`) instead of
  failing; while `config.running` a "Running…" button opens its log.
- **Set** (`/backups/full/[id]`): `manifest` of the set row (null while off-site only → "Fetch to this server" job); items
  DataTable with kind icons (site, database, db-globals, stack, volume, container-db, mail-vmail, mail-db, mail-config,
  config), "taken live" for `consistent: false`, per item Download, Browse (`backup/BrowseDialog.svelte`: lazy tree from
  `/tree`, checkboxes, extract to download — job `result.download_url` streamed with the token — / original place / a folder)
  and Restore (`backup/RestoreDialog.svelte`: original vs new copy for site/database/stack/volume, a text per kind of what
  happens, mailbox field for mail-vmail, typed confirm = item name; config and mail-config are download/disaster-script
  only). A site restored as a copy is only files: the dialog then links to `/websites?create=1&name=<new>` (the Websites page
  opens "New website" prefilled).
- **Settings** (`backup/FullBackupSettings.svelte`): schedule + verification cron (presets, readable text and next runs from
  `src/lib/cron.ts`, WIB), scope toggles, excludes as clickable chips (sites, stacks, volumes), GFS retention local and
  off-site, encryption with Show passphrase (password re-auth), New passphrase (`regenerate_passphrase`) and Use my own
  (`passphrase`); a `passphrase_generated` answer opens a must-copy dialog. Destinations are not sent from this tab.
- **Destinations** (`backup/Destinations.svelte`): cards with test (latency / error, SFTP host key pinned), enable toggle,
  edit, remove; dialog for S3 (presets R2, B2, Wasabi, AWS, MinIO/custom; `secret_key` write-only, empty keeps it) or SFTP
  (shows `config.ssh_public_key` for authorized_keys). The whole list is PUT with the config.
- **Disaster recovery** (`backup/RecoveryCard.svelte`): steps + a copyable `scripts/restore-server.sh` command for the chosen
  destination with placeholders for keys (S3 keys as `S3_ACCESS_KEY` / `S3_SECRET_KEY` env, SFTP `--key`).

Web engines (`src/lib/engines.ts` labels/pills):
- Services: `WebEnginesCard.svelte` (nginx / Apache / OpenLiteSpeed: installed, running, version, listen, sites, worker
  metrics for admins, restart). Install software groups rows (Web servers, PHP-FPM, LSPHP, Databases, Other).
- Websites list: Engine column + filter, LSCache pill; "New website" offers the engine (not installed ones disabled) and,
  for OpenLiteSpeed, LSPHP versions (`lsphp_installed` of `/api/php/versions`).
- Website detail: engine pill, "Switch to" (POST `/engine` job; LSPHP/PHP version asked when the current one does not exist
  for the target) with a confirm about the health check and automatic rollback, then a before/after table per domain from
  the job result. `.htaccess` tab (editor; warning on nginx; backend error shown with "previous file restored" and the
  SymLinksIfOwnerMatch hint for Apache), `Cache` tab for OpenLiteSpeed (LSCache toggle, purge), Rewrite rules tab replaced
  by a pointer to `.htaccess` on Apache/OLS sites, logs with a source switch (nginx / the engine).
- PHP page: PHP-FPM / LSPHP switch (`?flavor=lsphp`), every PHP call passes `flavor` for LSPHP only, the CLI options are
  hidden for LSPHP, install/remove use the `lsphp` package component; `available` is `{version, flavor}[]` (old string[]
  still accepted).

## Sharing & ownership transfer (phase 9)

- `src/lib/access.ts`: `accessOf(r)` (the item's `access`, or owner/admin on servers without phase 9), `allowed(r, need)` with the
  rank viewer < operator < manager < owner < admin (the read-only "view as" only passes `viewer`), `deniedHint` for tooltips,
  `isShared`, role labels/pills, the per-type ability texts of docs/API.md (`roleAbilities`, `roleTooltip`) and `sharedFilter()` — a
  DataTable quick filter "Shared with me / My own", added to a list only when it holds shared rows.
- Components in `src/lib/components/share/`:
  - `AccessPanel` — collaborators of one resource (role select with tooltip, inactive reason + link to `/admin/users?edit=<id>`, remove,
    "Add collaborator" dialog: admins pick from active non-admin users (marked when they lack the module permission); owners with
    `owners_can_share` type a username, sent as `username` next to `user_id: 0`).
  - `TransferDialog` — admin only; items `{type, id, name, owner, owner_id}` (one or a bulk selection): pick the new owner → preflight
    of every item in parallel (checks, "what moves", linked FTP/cron/certificates/backups/DB users) → options (move_*, keep old owner as,
    restart checkbox required when any item `needs_restart`) → one job per item through the job log; blocked items are skipped.
  - `RoleBadge` (role · shared by owner), `UserShares` (admin user dialog tab), `SharedWithMe` (dashboard card for tenants).
- Pages: Access tab/button + "Transfer owner" on website, stack, container (standalone only; stack containers point to their stack),
  database, mail domain detail; proxies get Access/Transfer icons per row (they have no detail page). Every list has the shared filter,
  role badges, a "Transfer owner" bulk action for admins, and bulk/row actions skip or hide what the role does not allow (start/stop/
  restart/enable = operator, settings/compose/backup/import/SSL = manager, delete = owner).
- Collaborator experience: settings forms show a "read-only" banner and Save is disabled below manager; the website "Files" button opens
  `/files?site=<id>` (file manager with scope `website:<id>`, root = the site folder); the database console shows tables only for viewers
  and a read-only SQL banner for operators. `session.shared` (GET `/api/shares/mine`, tenants only) makes a module tab visible and routable
  through `nav.ts` `share: ResourceType[]` even without its feature permission (`canOpen`).
- Admin: user dialog has tabs "Permissions & quotas" / "Shared resources" (`/admin/users?edit=<id>&tab=shares` deep link); Settings has
  the "Owners can share" toggle (`owners_can_share`, stored as '1'/'0').
- Aligned with the as-built backend: collaborators can **Leave** (`share/LeaveShare` on detail pages, a per-row icon on proxies, and the
  dashboard card; `DELETE /api/shares/{id}`); managers of a shared website get an **FTP** tab (`share/SiteFtp`, `GET/POST
  /api/websites/{id}/ftp`, edit/delete via `/api/ftp/{id}`) and only attach the owner's existing certificates ("Issue new" is owner/admin);
  database managers get **Grants** (`share/DbGrants`, `GET/PUT /api/databases/{id}/grants`), operators a read-only console; stack
  `compose`/`env` may be null below manager (placeholder shown); stack restart/start/stop = operator, up/down/pull = manager; proxies use
  `POST /api/proxies/{id}/enable|disable`; per-item backups carry `access` (download/restore manager, delete owner); a 422 from
  `POST /api/transfer` shows its failing checks; the restart checkbox only appears when `needs_restart` is true.

## Command Center design (phase 10)

The panel follows mockup B (`docs/mockups/b-command-center.html`), chosen by the user.

- **Tokens** (`src/app.css`): `:root` (light) and `.dark` define `--bg --surface --surface-2 --surface-3 --border --border-2 --text
  --muted --faint --accent --accent-ink --accent-soft --accent-line --cyan --violet --amber --red --green --shadow --radius`. Dark is
  the default (`cockpit.theme`). The Tailwind `zinc` scale is remapped to the design's cool neutrals and the `orange`/`accent`
  scales to lime (brighter values under `.dark`), so pages written with the old utility classes follow without edits. Use the
  tokens (`var(--accent)` etc.) in new code; text on an accent fill is `var(--accent-ink)`.
- **Shell** (`lib/components/Shell.svelte`): 64 px icon rail (≥ 768 px) with fly-out module menus (one fixed panel, so a scrolling
  rail never clips it), sticky header with the ⌘K bar, server pill (live dot = API + agent), tenant quota pill, view-as select,
  language, notifications (expiring certificates, stopped services, agent/API down from `/api/dashboard`), theme toggle, user
  menu. Module tabs render as the segmented switcher above each page. Phones: bottom tab bar (Dashboard, Web, Docker,
  Databases, More → bottom sheet with every module/tab) and a floating ⌘K button.
- **Command palette** (`lib/components/shell/CommandPalette.svelte`, lazy-loaded on first open; state `palette` in
  `ui.svelte.ts`): ⌘K / Ctrl+K, header bar or the floating button. Recent items (`cockpit.palette.recent`), actions (new website,
  restart container… → container list → confirm, recreate certificate… → `/ssl?recreate=<id>`, run full backup, open terminal,
  theme, language, log out — filtered by permission and view-as), pages, and live `GET /api/search` hits grouped by type.
  Combobox/listbox ARIA, ↑ ↓ Enter Esc, Backspace leaves a sub-list, full screen below 640 px. `?q=` row highlighting is kept.
- **Dashboard** (`routes/+page.svelte`): bento grid (12 → 6 → 1 columns): server health (CPU/RAM/disk `Gauge`, load, uptime,
  services, 60 s CPU sparkline), traffic pipeline (24 h requests → nginx/WAF → engines (sites per engine) → 5xx %), top 5
  containers, live audit stream (15 s), certificates, full backup (admin), mail, quick actions, Shared-with-me (tenants);
  `DashExtras` (history, busiest sites, WAF) below. Tenants without host stats get their quota tile instead.
- **Icons**: `static/favicon.svg|ico`, `apple-touch-icon.png`, `icon-192/512.png`, `icon-maskable-512.png`,
  `manifest.webmanifest`; sources in `docs/mockups/icons/`. `shell/Logo.svelte` draws the glyph (lime tile or currentColor).
- Charts take CSS colours (`var(--accent)` …): `LineChart`/`BarChart` apply them through `style`, not presentation attributes.

## Logs system, container files, Dovecot restart (phase 11)

- **Logs** (`/logs`, System group, visible to everyone; the API decides which sources a user may read): tabs Logs / Audit / Alerts
  (alerts admin-only), chosen with `?tab=`.
  - `lib/logs.ts`: filter state ↔ URL (`sources, level, range|since|until, q, regex, case, live, at`), time windows in **milliseconds**
    for the API (custom bounds kept in seconds in the URL), match highlighting, source colours.
  - `components/logs/LogExplorer.svelte`: source picker (`SourcePicker.svelte`, max 10, grouped by `kind`, a sheet on phones), level
    chips, range presets 15m/1h/24h/7d/custom, text or regex (+ match case), debounced search, `GET /api/logs/query` (newest first, shown
    oldest→newest), "Load older" with the opaque cursor, live tail over `WS /api/logs/stream` (pause buffers up to 5000 lines, `gap` /
    `dropped` shown as hints), `.log` / `.gz` download, "copy link" (current view, or a line via `at`). The URL is kept in sync with
    shallow `replaceState`.
  - `LogView.svelte`: virtualized list (22 px rows, overscan 20), follows the bottom like `tail`, scroll-up pauses following, "Jump to
    latest", click a line for the full text + copy line / copy link; a permalink (`at`) scrolls to and opens the closest line.
  - `AuditTab.svelte`: `GET /api/audit` with user / action prefix / target / text / time range filters, server paging (100 per page),
    CSV export (`/api/audit/export?token=`). `AlertsTab.svelte`: presets + custom rules, enable toggles, bulk enable/disable/delete
    (built-ins are not deleted), editor with a live preview of the last 24 h (`/api/logs/query`), an "ignore case" helper that adds
    `(?i)`, cooldown ≥ 60 min (the Telegram gate drops the same title within an hour), "Send a test" (`POST …/test` →
    `{scanned, count, would_fire_now}`), link to Notifications (event `log_alert`).
  - Command palette actions (admin): "Open logs for nginx", "Follow mail logs", "SSH login log", "Errors of the last hour".
- **Container files** (`components/docker/ContainerFiles.svelte`, lazy-loaded in the container's "Files" tab, also `?tab=files` and a
  folder icon in the containers list): breadcrumb + typed path, mount badge (volume / bind / tmpfs / image layer, read-only mount),
  amber banner on non-persistent paths, running/stopped hints (stopped: delete/rename only inside volumes and bind mounts; mkdir,
  writes and uploads work anywhere), symlink `resolved` shown, `truncated` listings flagged. DataTable with bulk download/delete;
  edit text files ≤ 2 MB in CodeEditor (413/binary → download), save with confirm, new file/folder, rename/move, delete (folders
  "with all contents", `recursive=1`), drag & drop upload with progress, overwrite prompt (and a retry with `overwrite=1` on 409),
  folder download as `.tar.gz`. Operators read/download only; writes stay off until the container's access is known.
- **Webmail card**: when the ManageSieve job ends with `result.needs_restart` (status `error`), a "Restart Dovecot & enable" banner
  re-runs the job with `{restart: true}` after a confirmation.

## Phase 12 wave 1: uptime, login security, health center, disk cleanup (F2, F4, F1, F14)

- **Uptime (F2)** — Overview module tabs `/uptime` (everyone; the API filters) and `/uptime/status-pages` (admin).
  - `/uptime`: summary tiles, open-incident banner, DataTable of monitors (state + cause, last 30 checks as ticks, uptime 24 h/30 d,
    response, last check, owner; filters status/type; bulk check now/pause/resume/delete — auto monitors are switched off, never
    deleted), Incidents tab (`?view=incidents`). `MonitorDialog` creates/edits manual monitors (http/tcp/cert, expected status,
    keyword, interval, timeout, notify, owner for admins, tenant quota `max_monitors`); for auto monitors only enabled/notify/interval/
    timeout. Access follows `access` (auto: operator pauses/checks, manager edits; manual: owner/admin).
  - `/uptime/[id]`: state, `HistoryChart` (24h/7d/30d/90d uptime strip + latency `LineChart`), details, toggles, incidents.
  - `/uptime/status-pages`: CRUD (title, slug, description, ordered monitors with public labels, public toggle), open/copy link
    (`/status/<slug>` is served by the API, not the SPA), connect/remove a domain (job).
  - Websites/Proxies lists show `UptimeBadge` (24 h uptime / state / "uptime off") from `autoMonitors()`; website detail has an
    "Uptime" tab (`ResourceUptime`: opt-out, notify, history, linked manual monitors). Dashboard bento: `UptimeTile`.
- **Login security (F4)** — `#lib/webauthn.ts` converts base64url options/credentials for `navigator.credentials`.
  - Login page: second-factor step from `second_factor_required` + `methods` + `login_ticket` (TOTP code and/or passkey),
    passwordless "Sign in with a passkey" when `GET /api/auth/methods` allows it (otherwise the server's reason is shown),
    `ip_denied` message with the `cockpit admin --allow-ip-reset` hint, `setup_2fa_required` → `/account?setup2fa=1` banner.
  - Account: Passkeys card (add needs the current password or TOTP code — server re-authentication; rename, delete), Devices
    (forget, "log out all other devices"), Recent sign-ins. A password change / log-out-everywhere reminds that passkeys stay valid.
  - Admin `/security/login` (Security module tab "Login"): policy (2FA none/admins/all, min password length, session hours), IP
    allowlist editor (global or per-user CIDR rules, "add my address", client-side CIDR check, warning when your own address would be
    refused, pending change countdown with Confirm/Revert), sign-in activity DataTable with "log out this user everywhere".
- **Health center (F1)** — `/health` (Overview tab, admin): score ring, checks grouped security/reliability/updates/setup with
  "Fix" (link, install updates job, reboot dialog, scroll to the Redis card), reboot card (packages, auto reboot + time WIB, manual
  reboot typing `reboot`, cancel, last result), security updates (unattended on/off, exclusion regexes + reset to the default
  critical list, install now job) and the pending list (`manual` = held back by the exclusions). Dashboard: `HealthTile` (admin).
- **Disk cleanup / Redis (F14)** — `/maintenance/cleanup` (System tab "Disk cleanup", admin): scan → categories (risky ones marked
  "check first", "session only" when API tokens are refused) → items with the exact command → run job with a typed summary;
  automatic cleanup schedule (safe categories only); largest files and usage. `RedisMigrationCard` (on `/health`, anchor `#redis`):
  old/new state, schedule next 01:00 WIB / cancel, migrate now (confirm), roll back, old-folder removal date.
- Pages render an error card (not endless skeletons) when the agent is unreachable.

## Phase 12 wave 2: Telegram bot, image updates, protection, analytics

- **Telegram (F3).** `lib/components/telegram/TelegramBotCard.svelte` (Notifications page, admin): enable/answer commands,
  allowed actions (`container`, `web_service`, `backup`, `ip_block`, `monitor`), daily summary + time (WIB), poller status, every
  linked chat (`GET /api/telegram/links?all=1`) with unlink. The legacy Chat ID field is now optional (groups).
  `TelegramConnect.svelte` (Account page, anchor `#telegram`, palette action "Connect Telegram"): `POST /api/telegram/pairing` →
  QR of `deep_link` drawn in the browser (`qrcode-generator`, lazy with the account page) + the key `XXXX-XXXX` (copy `/pair …`),
  countdown to `expires_at`, polls `GET /api/telegram/pairing/{id}` every 2 s (only while the tab is visible) until `linked`, then
  shows "Linked as @user · First name". 409 (bot not set up / off) shows the server text plus a hint (admins: link to Notifications).
- **Image updates (F11).** Docker → Updates (`/docker/updates`, views `?view=runs|security|settings`): image table (status pills
  from `lib/imgupd.ts`, users of the image, severity counts, bulk check/update/scan), `UpdateDialog` (targets grouped per
  standalone container / compose stack with service checkboxes, "back up named volumes first", jobs run one by one; a
  `result.rolled_back` shows a toast), `VulnDialog` (Trivy summary + CVE DataTable), `RollbacksDialog` (saved
  `cockpit-rollback/*` images → roll back), `TrivyCard`, `RegistriesCard` (write-only passwords), schedule settings (admin).
  Container and stack pages show `UpdateBadge` (one cached `GET /api/docker/updates` per page). Access: Operator scans,
  Manager updates/rolls back (from each container's `access`). The update-runs API has no job id, so history shows the stored
  result/error instead of a live log.
- **Protection (F6).** `lib/components/security/ProtectionEditor.svelte`: website tab "Protection" and proxy detail
  (`/proxies/{id}?tab=protection`, new page with Analytics / Protection / Uptime tabs; the list links to it). Countries (needs the
  DB-IP data; names from `Intl.DisplayNames`, no flags), bots (bad list read-only, empty UA, custom UA, verified search bots with
  its inactive state), path limits in **rpm** with WordPress/API presets, hotlink, protected paths (passwords write-only, `has_password`
  shows "unchanged"), "back to the safe preset". `GeoCard.svelte` on Security → WAF (status, update job, DB-IP attribution).
- **Analytics (F13).** `lib/components/analytics/AnalyticsPanel.svelte` (website tab "Analytics" replaces the old Traffic tab;
  proxy detail): ranges 1h–1y, totals incl. unique visitors / bot ratio / avg + p95, request/bot, status, bandwidth and response time
  charts, top paths/referrers/countries/bots (`category:name`)/statuses/methods/extensions/agents/IPs, CSV export
  (`…/analytics/export?token=`). `/analytics` (admin): every site side by side + engine totals. The dashboard pipeline tile uses
  `GET /api/analytics/engines?range=24h` (requests and 5xx per engine, weighted p95) and falls back to site counts.
- `LineChart` ticks are de-duplicated (a 2-point series made a duplicate `each` key and broke the dashboard in dev).

## Phase 12 wave 3 — DNS editor & email DNS wizard (F7), malware scanner (F5), mail operations (F12)

**Cloudflare zone page** (`routes/cloudflare/[id]`): tabs *Records* and *History* plus *Export*/*Import* buttons.
- Records come from `api.cloudflare.recordsFull` (`priority`, `warnings`); the conflicts endpoint is shown as a list above the
  table (error = red, warn = amber) and rows named in an error conflict are tinted. Filters: type, proxy, "with warnings".
- `components/dns/RecordDialog.svelte`: types A/AAAA/CNAME/TXT/MX/NS/SRV/CAA/PTR; SRV is edited as priority/weight/port/target
  and sent as content `weight port target` + `priority`; CAA as flags/tag/value → `flags tag "value"`; MX host + priority;
  TTL presets or custom (30–86400, 1 = automatic); proxied only for A/AAAA/CNAME (forces TTL auto); comment ≤ 100.
  A 409 is shown inline as "CNAME conflict: …", 422 messages likewise. The type is locked while editing.
- Bulk (DataTable selection → `POST …/records/bulk`, chunks of 200): proxy on/off, set TTL (prompt), delete.
- `components/dns/ImportDialog.svelte`: paste or pick a BIND file → preview (`import` without `apply`: counts, create/update/delete
  rows, ignored and error lines) → apply (disabled while there are errors; `delete_missing` has a red warning and a danger confirm).
- Export: `GET …/export` is fetched with the token header and saved as a Blob (`<zone>.zone`) — the export path is not one of the
  API's `?token=` download paths.

**Email DNS wizard** (`components/dns/MailDnsWizard.svelte`, lazy): the mail domain's DNS tab is now "Email DNS" = the DKIM card +
the wizard (the old record table is gone). One card per check with status icon, found values, the recommended record with copy
buttons (and "Replaces …" for SPF/DMARC updates), SPF lookup count `n/10`, the DMARC stage none → quarantine → reject with the
next record and a "Raise DMARC" button (Cloudflare only), PTR cards explain it is set at the VPS provider. Fixable checks are
pre-selected; "Fix with Cloudflare" calls `dns/fix` with the selected ids (and an account picker when the domain's zone isn't
matched). Works without Cloudflare (copy values).

**DNS helper on website/proxy create** (`SslDns.svelte`, now takes `domains`): 500 ms after typing, `GET /api/cloudflare/match` for the
first domain; when a zone matches, the toggle reads "Point DNS to this server", is switched on once and uses account
`0` = automatic (server picks the account holding each zone). `forms.ts` `sslDnsBody` now sends `cf_config_id: 0`.

**Mail operations** (`routes/mail/ops`, Mail module tab "Operations", lazy tab components in `components/mailops/`):
- *Queue*: counts per queue, DataTable (id, queue, sender, recipients, size, age, reason), headers modal (never the body), flush
  (admin), delete selected (bulk) or by sender / domain (tenants: only their domains' entries).
- *Spam*: rspamd stats (admin), history with action/score/symbols detail modal, "Learn from .eml" (spam/ham upload ≤ 10 MB).
- *Deliverability* (admin): score, server/HELO, PTR per family (matches HELO / forward-confirmed), STARTTLS certificate, outbound
  port 25, DNSBL table (listed / not listed / unknown for refused queries such as Spamhaus via public resolvers), advice. Only the
  last result is stored by the API (no history list).
- *Delivery log*: address + period → postfix journal + mail.log lines (green sent, amber deferred, red bounced/rejected), link to
  the Logs page with the same filter. `?tab=delivery&address=` deep-links.
- *Import mailbox* (header button): `POST /api/mail/import` job (remote host/port/SSL|STARTTLS/user/password; the password is cleared
  from the form when the job starts).

**Malware scanner** (`routes/security/malware`, Security module tab "Malware", perm `can_manage_web_hosting` or a website share):
- Admin: ClamAV card (install job, version, signatures, freshclam, last/next scan, running scan log) — an error card when the agent
  is unreachable —, schedule & rules form (weekly day/time WIB, heuristics, auto-quarantine, mailboxes), "Scan all websites",
  "Scan mailboxes" (read-only).
- Site managers: "Scan one website" (sites where `access ≥ manager`). 409 → "a scan or a full backup is already running".
- Tabs: Findings (DataTable: site, file, detection, kind definite/heuristic, status, found; actions quarantine / restore / ignore
  (admin: also allowlists the hash) / reopen / delete with confirm; bulk via `findings/bulk`), Scans (runs), Allowlist (admin).
  `?website_id=` filters to one site. A banner explains: only definite ClamAV detections are auto-quarantined.
- `components/malware/MalwareBadge.svelte` on the website detail header (managers): open findings or "clean", links to the filtered page.

Command palette: "Scan for malware", "Mail queue", "Find a delivery in the mail log", "Check mail deliverability" (admin).
Indonesian strings for this wave live in `src/lib/i18n/id-ops.ts` (merged into `id.ts` like `id-sites.ts`).

## Phase 12 wave 3 — F8 clone & staging, F9 app sites, F10 WordPress (`/websites`, `/wordpress`, `/apps-runtimes`)

- **Components** in `src/lib/components/site/`: `CloneDialog` (clone / "Create staging": domains typed each time, database copy,
  search-replace — disabled with a hint when WP-CLI is missing —, optional basic auth, optional Let's Encrypt), `PushDialog`
  (files / database / delete toggles, exclude list with defaults, confirm, result with per-domain before/after table and
  `rolled_back`), `StagingCard` (above the tabs: "staging copy of X" + Push for owners, list of staging copies), `HardeningCard`
  (PUT /hardening; in the Protection tab and the WordPress tab), `AppForm` + `AppPanel` (F9), `WordPressPanel` (F10),
  `ProbeTable`, `RuntimesCard`. Form model and checks of app sites: `src/lib/apps.ts`.
- **Website detail**: header actions *Create staging* (not on staging copies) and *Clone* (owner/admin); tabs *App* (kind
  `app`; PHP / rewrite / .htaccess / cache / engine are hidden for apps) and *WordPress* (only when `GET /api/wordpress` lists the
  site — cheap detection, no WP-CLI run); both panels are lazy-loaded (`{#await import()}`). `?tab=<name>` opens a tab directly.
- **App tab**: live status (state, pid, memory, restarts, listening, health, unit, last build), refreshed every 10 s;
  red banner from `app.port_conflict` or `status.port_owner` (`other_app` / `other`); start/stop/restart (Operator; a 409 because
  this app holds another app's port is shown as a toast), Build (Manager, job log), settings form (Manager) with write-only secret
  env values (`value: null` keeps the stored secret), logs link `/logs?sources=app:<id>`.
- **New website**: third kind *App (Node.js/Python/Go)* with the same `AppForm`; runtime versions from `GET /api/apps/runtimes`
  (missing ones are installed by `runtime_job_id`, watched after create); quota indicator from `permissions.max_apps` (default 3)
  counted over the list. `/websites?create=1&kind=app` opens it (command palette "New app site").
- **WordPress tab**: version + core update, one-click *Log in to wp-admin* (the tab is opened inside the click to dodge popup
  blockers, then pointed at the 60-second single-use link; admin picker when there are several), maintenance toggle, plugins and
  themes DataTables with per-row and bulk update, update dialog (backup first, rollback) + result modal, automatic core updates
  (minor default / off), DISALLOW_FILE_EDIT, hardening, search-replace (dry run required before Replace), fix permissions,
  administrator password reset (owner/admin only, shown once). Without WP-CLI: an install button for admins, a hint for others.
- **`/wordpress`** (Web Hosting tab, command palette "WordPress updates"): every WordPress site I can view, staging filter, bulk
  update (core none/minor/latest, all plugins/themes) with a per-site result table; WP-CLI status/install for admins.
- **`/apps-runtimes`** (admin): Node.js majors (installed / install) and Python versions (venv / install venv).
- Job results with a table (push, WordPress update, bulk update) close the job log window and show their own result modal.
- Permissions editor: new quota `max_apps`. Indonesian texts of this wave live in `src/lib/i18n/id-sites.ts` (spread into `id.ts`).
