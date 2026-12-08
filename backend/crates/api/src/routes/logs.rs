//! Logs system (phase 11): one place for the journal, the whitelisted files under /var/log, website and container
//! logs and the panel's audit log. Sources are resolved against the caller's access (admins: everything; tenants:
//! websites/containers they can view, and their own audit rows); several sources are merged newest first, with an
//! opaque cursor that remembers each source's position. Live tail and alerts: `log_alerts.rs`.
use crate::access::{self, Kind, Level as Access};
use crate::auth::{CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use bollard::query_parameters::LogsOptionsBuilder;
use cockpit_proto::logs::{self, Filter, Level, LogEntry, LogSrc, Matcher, SiteLog};
use cockpit_proto::Op;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashSet};

/// Sources per request.
pub const MAX_SOURCES: usize = 10;
/// Docker log lines fetched per round when paging backwards.
const DOCKER_FETCH: usize = 1000;
/// Download size cap.
const MAX_DOWNLOAD: usize = 50 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/logs/sources", get(sources))
        .route("/api/logs/query", get(query))
        .route("/api/logs/download", get(download))
        .route("/api/audit", get(audit_list))
        .route("/api/audit/export", get(audit_export))
}

// ---------------------------------------------------------------- sources

#[derive(Debug, Clone, PartialEq)]
pub enum Src {
    /// read by the agent (journal, /var/log file, website log)
    Agent(LogSrc),
    /// a Docker container, by name
    Container(String),
    /// the panel's audit log; Some(user id) = only that user's rows
    Audit(Option<i64>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub id: String,
    pub src: Src,
}

impl Resolved {
    /// Key of the live feed (a tenant's audit feed is their own).
    pub fn feed_key(&self) -> String {
        match &self.src {
            Src::Audit(Some(u)) => format!("audit:u{u}"),
            _ => self.id.clone(),
        }
    }
}

fn container_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 128 && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// A source id → what to read. `user` None = the system itself (alerts made by an admin): no access checks.
pub async fn resolve(state: &AppState, user: Option<&CurrentUser>, id: &str) -> AppResult<Resolved> {
    let admin = user.is_none_or(|u| u.is_admin());
    let unknown = || AppError::bad(format!("Unknown log source \"{id}\"."));
    let system_only = || AppError::forbidden("Only administrators can read the server's system logs.");
    if id == "audit" {
        let scope = if admin { None } else { user.map(|u| u.id) };
        return Ok(Resolved { id: id.into(), src: Src::Audit(scope) });
    }
    let (kind, rest) = id.split_once(':').ok_or_else(unknown)?;
    let src = match kind {
        "journal" => {
            logs::journal_units(rest).ok_or_else(unknown)?;
            if !admin {
                return Err(system_only());
            }
            Src::Agent(LogSrc::Journal { name: rest.to_string() })
        }
        "file" => {
            logs::file_path(rest).ok_or_else(unknown)?;
            if !admin {
                return Err(system_only());
            }
            Src::Agent(LogSrc::File { id: rest.to_string() })
        }
        "site" => {
            let (sid, which) = rest.split_once(':').ok_or_else(unknown)?;
            let sid: i64 = sid.parse().map_err(|_| unknown())?;
            let log = match which {
                "error" => SiteLog::Error,
                "access" => SiteLog::Access,
                _ => return Err(unknown()),
            };
            let row = crate::routes::websites::row(state, sid).await.map_err(|_| AppError::not_found("No such website."))?;
            if let Some(u) = user {
                u.require(Feature::WebHosting)?;
                access::need_id(&state.db, u, Kind::Website, sid, row.owner_id, Access::Viewer).await?;
            }
            let owner = crate::usage::username(state, row.owner_id).await?;
            Src::Agent(LogSrc::Site { owner, site: row.name.clone(), log, engine: row.engine() })
        }
        // an app site's service journal (phase 12 F9): visible to the site's viewers
        "app" => {
            let sid: i64 = rest.parse().map_err(|_| unknown())?;
            let row = crate::routes::websites::row(state, sid).await.map_err(|_| AppError::not_found("No such website."))?;
            if crate::routes::app_sites::row_of(state, sid).await?.is_none() {
                return Err(unknown());
            }
            if let Some(u) = user {
                u.require(Feature::WebHosting)?;
                access::need_id(&state.db, u, Kind::Website, sid, row.owner_id, Access::Viewer).await?;
            }
            Src::Agent(LogSrc::Journal { name: cockpit_proto::apprun::journal_name(&row.name) })
        }
        "container" => {
            if !container_name_ok(rest) {
                return Err(unknown());
            }
            if let Some(u) = user {
                u.require(Feature::Docker)?;
                crate::routes::docker::guard(state, u, rest, Access::Viewer).await?;
            }
            Src::Container(rest.to_string())
        }
        _ => return Err(unknown()),
    };
    Ok(Resolved { id: id.to_string(), src })
}

/// "a,b,c" → resolved sources (deduplicated, 1-10).
pub async fn resolve_all(state: &AppState, user: Option<&CurrentUser>, list: &str) -> AppResult<Vec<Resolved>> {
    let mut seen = HashSet::new();
    let ids: Vec<&str> = list.split(',').map(str::trim).filter(|s| !s.is_empty() && seen.insert(s.to_string())).collect();
    if ids.is_empty() {
        return Err(AppError::bad("Choose at least one log source."));
    }
    if ids.len() > MAX_SOURCES {
        return Err(AppError::bad(format!("At most {MAX_SOURCES} sources at once.")));
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(resolve(state, user, id).await?);
    }
    Ok(out)
}

async fn sources(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    let mut out: Vec<Value> = Vec::new();
    if user.is_admin() {
        let info = state.agent.call(&user.username, Op::LogSources).await.unwrap_or(Value::Null);
        for name in logs::journal_names() {
            let available = info["journal"][&name].as_bool().unwrap_or(false);
            out.push(json!({"id": format!("journal:{name}"), "kind": "journal", "label": name, "group": "services", "available": available, "size": null}));
        }
        for (id, path, label) in logs::files() {
            let size = info["files"][*id].as_u64();
            out.push(json!({"id": format!("file:{id}"), "kind": "file", "label": label, "path": path, "group": "files", "available": size.is_some(), "size": size}));
        }
    }
    // websites the caller can view (owned, all for admins, shared with them)
    if user.is_admin() || user.perms.allows(Feature::WebHosting) {
        let shared = access::shared_ids(&state.db, &user, Kind::Website).await?;
        let rows: Vec<(i64, i64, String)> = sqlx::query_as("SELECT id, owner_id, name FROM websites ORDER BY name").fetch_all(&state.db).await?;
        let apps: HashSet<i64> = sqlx::query_scalar::<_, i64>("SELECT website_id FROM app_sites").fetch_all(&state.db).await?.into_iter().collect();
        for (id, owner_id, name) in rows {
            if !(user.is_admin() || owner_id == user.id || shared.contains_key(&id)) {
                continue;
            }
            for which in ["error", "access"] {
                out.push(json!({"id": format!("site:{id}:{which}"), "kind": "site", "label": format!("{name} · {which}"), "group": "websites", "available": true, "size": null}));
            }
            if apps.contains(&id) {
                out.push(json!({"id": crate::routes::app_sites::source_id(id), "kind": "app", "label": format!("{name} · app"), "group": "websites", "available": true, "size": null}));
            }
        }
    }
    if (user.is_admin() || user.perms.allows(Feature::Docker)) && state.docker.is_some() {
        let mut names: Vec<String> = crate::routes::docker::viewable(&state, &user).await.into_keys().collect();
        names.sort();
        for n in names {
            out.push(json!({"id": format!("container:{n}"), "kind": "container", "label": n, "group": "containers", "available": true, "size": null}));
        }
    }
    out.push(json!({"id": "audit", "kind": "audit", "label": if user.is_admin() { "Panel audit log" } else { "My panel activity" }, "group": "panel", "available": true, "size": null}));
    Ok(Json(Value::Array(out)))
}

// ---------------------------------------------------------------- query

#[derive(Debug, Deserialize, Default, Clone)]
pub struct LogQ {
    pub sources: Option<String>,
    /// unix ms
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// "error,warn"
    pub level: Option<String>,
    pub q: Option<String>,
    pub regex: Option<String>,
    pub case: Option<String>,
    pub limit: Option<u32>,
    pub before: Option<String>,
    pub format: Option<String>,
}

fn flag(v: &Option<String>) -> bool {
    matches!(v.as_deref(), Some("1" | "true" | "yes" | "on"))
}

pub fn filter_of(q: &LogQ) -> AppResult<(Filter, Matcher)> {
    let mut levels = Vec::new();
    for l in q.level.as_deref().unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
        levels.push(Level::parse(l).ok_or_else(|| AppError::bad(format!("Unknown level \"{l}\" (error, warn, info, debug).")))?);
    }
    let f = Filter { q: q.q.clone().filter(|s| !s.is_empty()), regex: flag(&q.regex), case: flag(&q.case), levels };
    let m = f.compile().map_err(AppError::bad)?;
    if let (Some(a), Some(b)) = (q.since, q.until) {
        if a > b {
            return Err(AppError::bad("since is after until."));
        }
    }
    Ok((f, m))
}

/// One source's page, newest first; every entry carries its `pos`.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub id: String,
    pub entries: Vec<LogEntry>,
    pub exhausted: bool,
    /// the position this page started below (None = from the newest entry)
    pub prev: Option<String>,
    pub scanned: u64,
}

/// Where a source continues on the next page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Pos(String),
    Done,
}

/// Merge pages newest first (ties: the earlier source, then the source's own order). Each source contributes a prefix
/// of its page, so its continuation is the position of the last entry taken from it.
pub fn merge(pages: &[Page], limit: usize) -> (Vec<LogEntry>, BTreeMap<String, Next>) {
    let mut idx = vec![0usize; pages.len()];
    let mut out = Vec::new();
    while out.len() < limit {
        let mut best: Option<usize> = None;
        for (p, page) in pages.iter().enumerate() {
            let Some(e) = page.entries.get(idx[p]) else { continue };
            if best.is_none_or(|b| e.ts > pages[b].entries[idx[b]].ts) {
                best = Some(p);
            }
        }
        let Some(b) = best else { break };
        let mut e = pages[b].entries[idx[b]].clone();
        e.source = pages[b].id.clone();
        out.push(e);
        idx[b] += 1;
    }
    let mut next = BTreeMap::new();
    for (p, page) in pages.iter().enumerate() {
        let k = idx[p];
        if k == page.entries.len() && page.exhausted {
            next.insert(page.id.clone(), Next::Done);
        } else if k > 0 {
            match page.entries[k - 1].pos.clone() {
                Some(pos) => next.insert(page.id.clone(), Next::Pos(pos)),
                None => next.insert(page.id.clone(), Next::Done),
            };
        } else if let Some(prev) = &page.prev {
            next.insert(page.id.clone(), Next::Pos(prev.clone()));
        }
    }
    (out, next)
}

#[derive(Serialize, Deserialize)]
struct CursorJson {
    v: u8,
    /// source id → position (null = nothing older)
    p: BTreeMap<String, Option<String>>,
}

pub fn encode_cursor(next: &BTreeMap<String, Next>) -> Option<String> {
    if next.values().all(|n| *n == Next::Done) && !next.is_empty() {
        return None;
    }
    let p = next
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                match v {
                    Next::Pos(s) => Some(s.clone()),
                    Next::Done => None,
                },
            )
        })
        .collect();
    let s = serde_json::to_vec(&CursorJson { v: 1, p }).ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s))
}

pub fn decode_cursor(c: &str) -> AppResult<BTreeMap<String, Next>> {
    let bad = || AppError::bad("Invalid cursor.");
    if c.len() > 16 * 1024 {
        return Err(bad());
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(c).map_err(|_| bad())?;
    let j: CursorJson = serde_json::from_slice(&raw).map_err(|_| bad())?;
    if j.v != 1 {
        return Err(bad());
    }
    Ok(j.p.into_iter().map(|(k, v)| (k, v.map(Next::Pos).unwrap_or(Next::Done))).collect())
}

#[allow(clippy::too_many_arguments)]
async fn fetch(state: &AppState, actor: &str, r: &Resolved, filter: &Filter, m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<String>, limit: usize) -> AppResult<Page> {
    let mut page = match &r.src {
        Src::Agent(src) => {
            let op = Op::LogQuery { src: src.clone(), filter: filter.clone(), since, until, before: before.clone(), limit: limit as u32, max_bytes: logs::MAX_SCAN };
            let v = state.agent.call(actor, op).await?;
            let entries: Vec<LogEntry> = serde_json::from_value(v["entries"].clone()).map_err(|e| AppError::internal(format!("Bad answer from the agent: {e}")))?;
            Page { id: String::new(), entries, exhausted: v["exhausted"].as_bool().unwrap_or(true), prev: None, scanned: v["scanned_bytes"].as_u64().unwrap_or(0) }
        }
        Src::Container(name) => container_page(state, name, m, since, until, before.as_deref(), limit).await?,
        Src::Audit(scope) => audit_page(&state.db, *scope, m, since, until, before.as_deref(), limit).await?,
    };
    page.id = r.id.clone();
    page.prev = before;
    Ok(page)
}

pub struct QueryResult {
    pub entries: Vec<LogEntry>,
    pub cursor: Option<String>,
    pub truncated: bool,
    pub scanned: u64,
}

/// A merged page over `sources`.
#[allow(clippy::too_many_arguments)]
pub async fn run_query(state: &AppState, actor: &str, sources: &[Resolved], filter: &Filter, m: &Matcher, since: Option<i64>, until: Option<i64>, cursor: Option<&str>, limit: usize) -> AppResult<QueryResult> {
    let positions = match cursor {
        Some(c) => decode_cursor(c)?,
        None => BTreeMap::new(),
    };
    let futs = sources.iter().map(|r| {
        let before = positions.get(&r.id).cloned();
        async move {
            match before {
                Some(Next::Done) => Ok(Page { id: r.id.clone(), exhausted: true, ..Default::default() }),
                Some(Next::Pos(p)) => fetch(state, actor, r, filter, m, since, until, Some(p), limit).await,
                None => fetch(state, actor, r, filter, m, since, until, None, limit).await,
            }
        }
    });
    let pages: Vec<Page> = futures_util::future::join_all(futs).await.into_iter().collect::<AppResult<_>>()?;
    let truncated = pages.iter().any(|p| !p.exhausted && p.scanned >= logs::MAX_SCAN);
    let scanned = pages.iter().map(|p| p.scanned).sum();
    let (mut entries, next) = merge(&pages, limit);
    for e in entries.iter_mut() {
        e.pos = None;
    }
    // a source with nothing fetched yet stays absent (= start from its newest entry)
    Ok(QueryResult { entries, cursor: encode_cursor(&next), truncated, scanned })
}

async fn query(State(state): State<AppState>, user: CurrentUser, Query(q): Query<LogQ>) -> AppResult<Json<Value>> {
    let (f, m) = filter_of(&q)?;
    let sources = resolve_all(&state, Some(&user), q.sources.as_deref().unwrap_or("")).await?;
    let limit = q.limit.unwrap_or(500).clamp(1, logs::MAX_LIMIT) as usize;
    let r = run_query(&state, &user.username, &sources, &f, &m, q.since, q.until, q.before.as_deref(), limit).await?;
    Ok(Json(json!({ "entries": r.entries, "cursor": r.cursor, "truncated": r.truncated, "scanned_bytes": r.scanned })))
}

// ---------------------------------------------------------------- containers

fn docker_ts_ns(s: &str) -> Option<i128> {
    chrono::DateTime::parse_from_rfc3339(s).ok().and_then(|d| d.timestamp_nanos_opt()).map(i128::from)
}

/// Lines of a container's log (timestamps on), oldest first: (ns, text).
async fn docker_lines(d: &bollard::Docker, name: &str, opts: bollard::query_parameters::LogsOptions, cap: u64) -> AppResult<(Vec<(i128, String)>, u64)> {
    let mut stream = d.logs(name, Some(opts));
    let mut buf: Vec<u8> = Vec::new();
    let mut lines = Vec::new();
    let mut bytes = 0u64;
    let take = |raw: &[u8], lines: &mut Vec<(i128, String)>| {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(raw);
        if let Some((ts, msg)) = text.split_once(' ') {
            if let Some(ns) = docker_ts_ns(ts) {
                lines.push((ns, msg.to_string()));
            }
        }
    };
    while let Some(item) = stream.next().await {
        let chunk = match item {
            Ok(c) => c.into_bytes(),
            Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => return Err(AppError::not_found("No such container.")),
            Err(e) => return Err(e.into()),
        };
        bytes += chunk.len() as u64;
        buf.extend_from_slice(&chunk);
        while let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            take(&line[..line.len() - 1], &mut lines);
        }
        if bytes > cap {
            break;
        }
    }
    if !buf.is_empty() {
        take(&buf, &mut lines);
    }
    Ok((lines, bytes))
}

#[allow(clippy::too_many_arguments)]
async fn container_page(state: &AppState, name: &str, m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<&str>, limit: usize) -> AppResult<Page> {
    let d = crate::routes::docker::docker(state)?.clone();
    let mut before_ns: Option<i128> = match before {
        Some(b) => Some(b.parse().map_err(|_| AppError::bad("Invalid cursor."))?),
        None => None,
    };
    let (mut out, mut scanned, mut exhausted) = (Vec::new(), 0u64, false);
    for _ in 0..50 {
        let mut b = LogsOptionsBuilder::new().stdout(true).stderr(true).timestamps(true).tail(&DOCKER_FETCH.to_string());
        let until_s = match (before_ns, until) {
            (Some(n), _) => Some((n / 1_000_000_000) as i64 + 1),
            (None, Some(u)) => Some(u.div_euclid(1000) + 1),
            _ => None,
        };
        if let Some(u) = until_s {
            b = b.until(u.clamp(0, i32::MAX as i64) as i32);
        }
        if let Some(s) = since {
            b = b.since(s.div_euclid(1000).clamp(0, i32::MAX as i64) as i32);
        }
        let (lines, bytes) = docker_lines(&d, name, b.build(), 64 * 1024 * 1024).await?;
        scanned += bytes;
        let fetched = lines.len();
        let batch: Vec<(i128, String)> = lines.into_iter().filter(|(ns, _)| before_ns.is_none_or(|b| *ns < b)).collect();
        let oldest = batch.first().map(|x| x.0);
        for (ns, msg) in batch.into_iter().rev() {
            let ts = (ns / 1_000_000) as i64;
            if since.is_some_and(|s| ts < s) {
                exhausted = true;
                break;
            }
            if until.is_some_and(|u| ts > u) {
                continue;
            }
            let level = logs::level_of(&msg, false);
            let e = LogEntry { ts, source: String::new(), level, unit: Some(name.to_string()), message: logs::clip(msg), pos: Some(ns.to_string()) };
            if m.matches(&e) {
                out.push(e);
                if out.len() >= limit {
                    return Ok(Page { entries: out, exhausted: false, scanned, ..Default::default() });
                }
            }
        }
        if exhausted || fetched < DOCKER_FETCH {
            exhausted = true;
            break;
        }
        // more than DOCKER_FETCH lines in one nanosecond window cannot be paged further
        match oldest {
            Some(o) if Some(o) != before_ns => before_ns = Some(o),
            _ => break,
        }
        if scanned >= logs::MAX_SCAN {
            break;
        }
    }
    Ok(Page { entries: out, exhausted, scanned, ..Default::default() })
}

// ---------------------------------------------------------------- audit

type AuditRow = (i64, i64, Option<String>, String, Option<String>, Option<String>, Option<String>);

/// Failed/destructive actions stand out as warnings.
pub fn audit_level(action: &str, detail: &str) -> Level {
    let a = action.to_ascii_lowercase();
    if a.contains("fail") || detail == "failed" || a.ends_with(".delete") || a.ends_with(".remove") || a.contains("ban") || a.contains("restore") {
        Level::Warn
    } else {
        Level::Info
    }
}

fn audit_entry(r: &AuditRow) -> LogEntry {
    let (id, created, username, action, target, detail, ip) = r;
    let mut msg = format!("{} {action}", username.as_deref().unwrap_or("system"));
    for part in [target, detail, ip].into_iter().flatten().filter(|s| !s.is_empty()) {
        msg.push_str(" · ");
        msg.push_str(part);
    }
    LogEntry {
        ts: created * 1000,
        source: String::new(),
        level: audit_level(action, detail.as_deref().unwrap_or("")),
        unit: Some(action.clone()),
        message: logs::clip(msg),
        pos: Some(id.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn audit_page(db: &SqlitePool, scope: Option<i64>, m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<&str>, limit: usize) -> AppResult<Page> {
    let mut before_id: i64 = match before {
        Some(b) => b.parse().map_err(|_| AppError::bad("Invalid cursor."))?,
        None => i64::MAX,
    };
    let mut out = Vec::new();
    loop {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT id, created_at, username, action, target, detail, ip FROM audit_log
             WHERE (?1 IS NULL OR user_id = ?1) AND id < ?2 AND (?3 IS NULL OR created_at >= ?3) AND (?4 IS NULL OR created_at <= ?4)
             ORDER BY id DESC LIMIT 1000",
        )
        .bind(scope)
        .bind(before_id)
        .bind(since.map(|s| s.div_euclid(1000)))
        .bind(until.map(|u| u.div_euclid(1000)))
        .fetch_all(db)
        .await?;
        let n = rows.len();
        for r in &rows {
            before_id = r.0;
            let e = audit_entry(r);
            if m.matches(&e) {
                out.push(e);
                if out.len() >= limit {
                    return Ok(Page { entries: out, exhausted: false, ..Default::default() });
                }
            }
        }
        if n < 1000 {
            break;
        }
    }
    Ok(Page { entries: out, exhausted: true, ..Default::default() })
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditQ {
    pub user: Option<String>,
    /// prefix ("website." / "website.delete")
    pub action: Option<String>,
    /// substring
    pub target: Option<String>,
    /// unix ms
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub q: Option<String>,
    pub page: Option<i64>,
    pub size: Option<i64>,
    pub format: Option<String>,
}

const AUDIT_WHERE: &str = "WHERE (?1 IS NULL OR user_id = ?1)
      AND (?2 IS NULL OR username = ?2)
      AND (?3 IS NULL OR substr(action, 1, length(?3)) = ?3)
      AND (?4 IS NULL OR instr(lower(coalesce(target, '')), lower(?4)) > 0)
      AND (?5 IS NULL OR created_at >= ?5)
      AND (?6 IS NULL OR created_at <= ?6)
      AND (?7 IS NULL OR instr(lower(coalesce(username, '') || ' ' || action || ' ' || coalesce(target, '') || ' ' || coalesce(detail, '') || ' ' || coalesce(ip, '')), lower(?7)) > 0)";

fn non_empty(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|x| !x.is_empty()).map(|x| x.chars().take(200).collect())
}

/// Rows of the audit log matching `q` (`scope` = only this user's rows), newest first.
pub async fn audit_rows(db: &SqlitePool, scope: Option<i64>, q: &AuditQ, offset: i64, limit: i64) -> AppResult<(i64, Vec<(i64, Option<String>, String, Option<String>, Option<String>, Option<String>, i64)>)> {
    let since = q.since.map(|s| s.div_euclid(1000));
    let until = q.until.map(|u| u.div_euclid(1000));
    macro_rules! bind_all {
        ($qq:expr) => {
            $qq.bind(scope).bind(non_empty(&q.user)).bind(non_empty(&q.action)).bind(non_empty(&q.target)).bind(since).bind(until).bind(non_empty(&q.q))
        };
    }
    let total: i64 = bind_all!(sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM audit_log {AUDIT_WHERE}")))).fetch_one(db).await?;
    let rows = bind_all!(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, username, action, target, detail, ip, created_at FROM audit_log {AUDIT_WHERE} ORDER BY id DESC LIMIT ?8 OFFSET ?9"
    ))))
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await?;
    Ok((total, rows))
}

async fn audit_list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<AuditQ>) -> AppResult<Json<Value>> {
    let scope = if user.is_admin() { None } else { Some(user.id) };
    let size = q.size.unwrap_or(50).clamp(1, 200);
    let page = q.page.unwrap_or(1).max(1);
    let (total, rows) = audit_rows(&state.db, scope, &q, (page - 1) * size, size).await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| json!({"id": r.0, "ts": r.6 * 1000, "username": r.1, "action": r.2, "target": r.3, "detail": r.4, "ip": r.5}))
        .collect();
    Ok(Json(json!({ "total": total, "page": page, "size": size, "items": items })))
}

/// One CSV field: quoted when needed; cells that a spreadsheet would run as a formula get a leading quote.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn iso_local(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).to_rfc3339_opts(chrono::SecondsFormat::Millis, false))
        .unwrap_or_default()
}

async fn audit_export(State(state): State<AppState>, user: CurrentUser, Query(q): Query<AuditQ>) -> AppResult<Response> {
    if q.format.as_deref().is_some_and(|f| f != "csv") {
        return Err(AppError::bad("Format: csv."));
    }
    let scope = if user.is_admin() { None } else { Some(user.id) };
    let (_, rows) = audit_rows(&state.db, scope, &q, 0, 100_000).await?;
    let mut out = String::from("id,time,username,action,target,detail,ip\r\n");
    for r in rows {
        let cells = [r.0.to_string(), iso_local(r.6 * 1000), r.1.unwrap_or_default(), r.2, r.3.unwrap_or_default(), r.4.unwrap_or_default(), r.5.unwrap_or_default()];
        out.push_str(&cells.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    let name = format!("audit-{}.csv", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    Ok(attachment(out.into_bytes(), "text/csv; charset=utf-8", &name))
}

fn attachment(body: Vec<u8>, mime: &str, name: &str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// ---------------------------------------------------------------- download

/// One entry as a text line (continuation lines indented).
pub fn format_line(e: &LogEntry) -> String {
    let unit = e.unit.as_deref().map(|u| format!(" {u}:")).unwrap_or_default();
    format!("{} {} {}{} {}\n", iso_local(e.ts), e.source, e.level.as_str().to_ascii_uppercase(), unit, e.message.replace('\n', "\n    "))
}

async fn download(State(state): State<AppState>, user: CurrentUser, Query(q): Query<LogQ>) -> AppResult<Response> {
    let gz = match q.format.as_deref().unwrap_or("log") {
        "log" => false,
        "gz" => true,
        _ => return Err(AppError::bad("Format: log or gz.")),
    };
    let (f, m) = filter_of(&q)?;
    let sources = resolve_all(&state, Some(&user), q.sources.as_deref().unwrap_or("")).await?;
    let mut text = String::new();
    let mut cursor: Option<String> = None;
    loop {
        let r = run_query(&state, &user.username, &sources, &f, &m, q.since, q.until, cursor.as_deref(), logs::MAX_LIMIT as usize).await?;
        for e in &r.entries {
            text.push_str(&format_line(e));
        }
        if text.len() >= MAX_DOWNLOAD {
            text.truncate(text.floor_char_boundary(MAX_DOWNLOAD));
            text.push_str("\n… (cut at 50 MB)\n");
            break;
        }
        match r.cursor {
            Some(c) if !r.entries.is_empty() => cursor = Some(c),
            _ => break,
        }
    }
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    if gz {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(text.as_bytes()).map_err(|e| AppError::internal(e.to_string()))?;
        let body = enc.finish().map_err(|e| AppError::internal(e.to_string()))?;
        Ok(attachment(body, "application/gzip", &format!("logs-{stamp}.log.gz")))
    } else {
        Ok(attachment(text.into_bytes(), "text/plain; charset=utf-8", &format!("logs-{stamp}.log")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(ts: i64, msg: &str, pos: &str) -> LogEntry {
        LogEntry { ts, source: String::new(), level: Level::Info, unit: None, message: msg.into(), pos: Some(pos.into()) }
    }

    fn page(id: &str, entries: Vec<LogEntry>, exhausted: bool, prev: Option<&str>) -> Page {
        Page { id: id.into(), entries, exhausted, prev: prev.map(str::to_string), scanned: 0 }
    }

    #[test]
    fn merge_is_deterministic_and_pages_cleanly() {
        let a = page("a", vec![e(50, "a50", "a1"), e(30, "a30", "a2"), e(10, "a10", "a3")], true, None);
        let b = page("b", vec![e(40, "b40", "b1"), e(30, "b30", "b2"), e(20, "b20", "b3")], false, None);
        let (out, next) = merge(&[a.clone(), b.clone()], 4);
        let msgs: Vec<&str> = out.iter().map(|x| x.message.as_str()).collect();
        // tie at 30: the earlier source first
        assert_eq!(msgs, vec!["a50", "b40", "a30", "b30"]);
        assert!(out.iter().all(|x| !x.source.is_empty()));
        assert_eq!(next["a"], Next::Pos("a2".into()));
        assert_eq!(next["b"], Next::Pos("b2".into()));
        assert_eq!(merge(&[a.clone(), b.clone()], 4), (out.clone(), next.clone()), "same input, same output");
        // everything of an exhausted source taken → done; untouched sources keep their previous position
        let (_, next) = merge(&[a.clone(), b.clone()], 10);
        assert_eq!(next["a"], Next::Done);
        assert_eq!(next["b"], Next::Pos("b3".into()), "b is not exhausted");
        let c = page("c", vec![e(1, "c1", "c1")], false, Some("c0"));
        let (_, next) = merge(&[a.clone(), c], 1);
        assert_eq!(next["c"], Next::Pos("c0".into()));
        let fresh = page("d", vec![e(1, "d1", "d1")], false, None);
        let (_, next) = merge(&[a, fresh], 1);
        assert!(!next.contains_key("d"), "a fresh source stays fresh");
        // an empty exhausted source is done
        let (_, next) = merge(&[page("z", vec![], true, None)], 5);
        assert_eq!(next["z"], Next::Done);
        assert!(encode_cursor(&next).is_none());
    }

    /// Paging over synthetic sources with the cursor returns every entry once, in order.
    #[test]
    fn cursor_pagination_covers_everything() {
        let src_a: Vec<LogEntry> = (0..23).rev().map(|i| e(i * 3, &format!("a{i}"), &format!("{i}"))).collect();
        let src_b: Vec<LogEntry> = (0..17).rev().map(|i| e(i * 4 + 1, &format!("b{i}"), &format!("{i}"))).collect();
        let fetch = |all: &[LogEntry], id: &str, pos: Option<&Next>, limit: usize| -> Page {
            let start = match pos {
                None => 0,
                Some(Next::Done) => return page(id, vec![], true, None),
                Some(Next::Pos(p)) => all.iter().position(|x| x.pos.as_deref() == Some(p)).unwrap() + 1,
            };
            let entries: Vec<LogEntry> = all[start..].iter().take(limit).cloned().collect();
            let exhausted = start + entries.len() >= all.len();
            page(id, entries, exhausted, match pos { Some(Next::Pos(p)) => Some(p), _ => None })
        };
        let mut cursor: Option<String> = None;
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..100 {
            let positions = cursor.as_deref().map(|c| decode_cursor(c).unwrap()).unwrap_or_default();
            let pages = vec![fetch(&src_a, "a", positions.get("a"), 7), fetch(&src_b, "b", positions.get("b"), 7)];
            let (out, next) = merge(&pages, 7);
            seen.extend(out.iter().map(|x| x.message.clone()));
            cursor = encode_cursor(&next);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 40);
        let mut uniq = seen.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), 40, "no duplicates");
        assert!(decode_cursor("not base64 !").is_err());
        assert!(decode_cursor(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"v\":2,\"p\":{}}")).is_err());
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("-1+2"), "'-1+2");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
    }

    #[test]
    fn filters_and_levels() {
        let q = LogQ { level: Some("error, warn".into()), q: Some("x(".into()), ..Default::default() };
        let (f, _) = filter_of(&q).unwrap();
        assert_eq!(f.levels, vec![Level::Error, Level::Warn]);
        assert!(filter_of(&LogQ { level: Some("loud".into()), ..Default::default() }).is_err());
        assert!(filter_of(&LogQ { q: Some("x(".into()), regex: Some("1".into()), ..Default::default() }).is_err());
        assert!(filter_of(&LogQ { since: Some(10), until: Some(5), ..Default::default() }).is_err());
        assert_eq!(audit_level("auth.login_failed", ""), Level::Warn);
        assert_eq!(audit_level("website.delete", ""), Level::Warn);
        assert_eq!(audit_level("webmail.managesieve", "failed"), Level::Warn);
        assert_eq!(audit_level("website.create", ""), Level::Info);
        assert!(container_name_ok("acme-erp-db-1"));
        assert!(!container_name_ok("../x"));
        assert!(!container_name_ok("-x"));
        let line = format_line(&LogEntry { ts: 0, source: "journal:nginx".into(), level: Level::Error, unit: Some("nginx".into()), message: "a\nb".into(), pos: None });
        assert!(line.ends_with(" journal:nginx ERROR nginx: a\n    b\n"), "{line}");
    }

    async fn pool() -> (SqlitePool, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("cockpit-logs-test-{}-{}", std::process::id(), rand_suffix()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        (pool, dir)
    }

    fn rand_suffix() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    #[tokio::test]
    async fn audit_filters_scope_and_pages() {
        let (db, dir) = pool().await;
        for (i, u) in ["andi", "budi"].iter().enumerate() {
            sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, 'x', 'user', 0)").bind(i as i64 + 1).bind(u).execute(&db).await.unwrap();
        }
        let rows = [
            (1, "andi", "website.create", "shop", "", 100),
            (2, "budi", "website.delete", "blog", "files removed", 200),
            (1, "andi", "auth.login_failed", "andi", "", 300),
            (2, "budi", "docker.container.restart", "web-1", "", 400),
            (1, "andi", "website.update", "shop,prod", "=cmd", 500),
        ];
        for (uid, name, action, target, detail, t) in rows {
            sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, '10.0.0.1', ?)")
                .bind(uid)
                .bind(name)
                .bind(action)
                .bind(target)
                .bind(detail)
                .bind(t)
                .execute(&db)
                .await
                .unwrap();
        }
        let q = |f: AuditQ| f;
        let (total, r) = audit_rows(&db, None, &q(AuditQ { action: Some("website.".into()), ..Default::default() }), 0, 10).await.unwrap();
        assert_eq!(total, 3);
        assert_eq!(r[0].2, "website.update", "newest first");
        // tenants only see their own rows
        let (total, _) = audit_rows(&db, Some(2), &AuditQ::default(), 0, 10).await.unwrap();
        assert_eq!(total, 2);
        let (total, _) = audit_rows(&db, None, &q(AuditQ { q: Some("FILES REMOVED".into()), ..Default::default() }), 0, 10).await.unwrap();
        assert_eq!(total, 1);
        let (total, _) = audit_rows(&db, None, &q(AuditQ { since: Some(250_000), until: Some(450_000), ..Default::default() }), 0, 10).await.unwrap();
        assert_eq!(total, 2);
        // LIKE wildcards are plain text here
        let (total, _) = audit_rows(&db, None, &q(AuditQ { action: Some("%".into()), ..Default::default() }), 0, 10).await.unwrap();
        assert_eq!(total, 0);
        let (_, r) = audit_rows(&db, None, &AuditQ::default(), 2, 2).await.unwrap();
        assert_eq!(r.iter().map(|x| x.0).collect::<Vec<_>>(), vec![3, 2]);
        // the audit source pages with the cursor and filters with the matcher
        let m = Matcher::all();
        let p1 = audit_page(&db, None, &m, None, None, None, 2).await.unwrap();
        assert_eq!(p1.entries.len(), 2);
        assert!(!p1.exhausted);
        let last = p1.entries[1].pos.clone().unwrap();
        let p2 = audit_page(&db, None, &m, None, None, Some(&last), 10).await.unwrap();
        assert_eq!(p2.entries.len(), 3);
        assert!(p2.exhausted);
        assert_eq!(p2.entries[0].ts, 300_000);
        assert_eq!(p2.entries[0].level, Level::Warn);
        let warn_only = Filter { levels: vec![Level::Warn], ..Default::default() }.compile().unwrap();
        let p = audit_page(&db, Some(2), &warn_only, None, None, None, 10).await.unwrap();
        assert_eq!(p.entries.len(), 1);
        assert!(p.entries[0].message.starts_with("budi website.delete · blog · files removed"));
        db.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
