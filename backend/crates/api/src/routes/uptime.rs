//! Uptime monitors, incidents and public status pages (phase 12, F2; docs/API.md "Phase 12 — F2 Uptime").
//!
//! Every enabled website and proxy gets an automatic HTTP monitor (reconciled each minute); users add manual
//! HTTP/TCP/certificate monitors. Checks run here, at most 16 at a time. Two failures in a row open an incident
//! (Telegram `monitor_down`), two successes close it (`monitor_up`).
use crate::access::{self, Kind, Level};
use crate::auth::{audit, client_ip, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::probe::{self, Outcome, Spec};
use crate::state::AppState;
use crate::util::{json_list, now, to_json_list};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::uptime as up;
use cockpit_proto::{validate, Challenge, Op};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const RAW_KEEP: i64 = 30 * 86400;
const DAILY_KEEP: i64 = 400 * 86400;
const CONCURRENCY: usize = 16;
const WIB: i64 = 7 * 3600;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/monitors", get(list).post(create))
        .route("/api/monitors/{id}", get(one).put(update).delete(remove))
        .route("/api/monitors/{id}/pause", post(pause))
        .route("/api/monitors/{id}/resume", post(resume))
        .route("/api/monitors/{id}/check", post(check_now))
        .route("/api/monitors/{id}/history", get(history))
        .route("/api/incidents", get(incidents))
        .route("/api/uptime/summary", get(summary_route))
        .route("/api/status-pages", get(pages).post(page_create))
        .route("/api/status-pages/{id}", axum::routing::put(page_update).delete(page_delete))
        .route("/api/status-pages/{id}/domain", post(page_domain_add).delete(page_domain_remove))
        // public, no login
        .route("/status/{file}", get(public_page))
}

// ------------------------------------------------------------------------------------------- rows

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Row {
    pub id: i64,
    pub owner_id: i64,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub port: Option<i64>,
    pub expect_status: Option<String>,
    pub keyword: Option<String>,
    pub interval_s: i64,
    pub timeout_s: i64,
    pub warn_days: i64,
    pub auto: bool,
    pub resource_type: Option<String>,
    pub resource_id: Option<i64>,
    pub enabled: bool,
    pub notify: bool,
    pub paused_until: Option<i64>,
    pub status: String,
    pub fails: i64,
    pub oks: i64,
    pub last_check_at: Option<i64>,
    pub last_latency_ms: Option<i64>,
    pub last_status: Option<i64>,
    pub last_error: Option<String>,
    pub last_cause: Option<String>,
    pub created_by_admin: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    sqlx::query_as("SELECT * FROM monitors WHERE id = ?").bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::not_found("Not found."))
}

fn res_kind(t: Option<&str>) -> Option<Kind> {
    match t {
        Some("website") => Some(Kind::Website),
        Some("proxy") => Some(Kind::Proxy),
        _ => None,
    }
}

async fn resource_owner(state: &AppState, kind: Kind, id: i64) -> AppResult<Option<(i64, String)>> {
    let sql = if kind == Kind::Website { "SELECT owner_id, name FROM websites WHERE id = ?" } else { "SELECT owner_id, name FROM proxy_hosts WHERE id = ?" };
    Ok(sqlx::query_as(sql).bind(id).fetch_optional(&state.db).await?)
}

/// The caller's level on a monitor.
/// Auto monitors follow their website/proxy. Manual ones belong to their owner; a manual monitor linked to a
/// website/proxy is also visible (read-only) to that resource's collaborators.
async fn level(state: &AppState, user: &CurrentUser, m: &Row) -> AppResult<Level> {
    if user.is_admin() {
        return Ok(Level::Admin);
    }
    if !m.auto && m.owner_id == user.id {
        return Ok(Level::Owner);
    }
    let (Some(kind), Some(rid)) = (res_kind(m.resource_type.as_deref()), m.resource_id) else { return Ok(Level::None) };
    let Some((owner, _)) = resource_owner(state, kind, rid).await? else { return Ok(Level::None) };
    let mut l = access::level(&state.db, user, kind, &rid.to_string(), Some(owner)).await?;
    // a share without the module permission is inactive
    if l < Level::Owner && !user.perms.allows(kind.feature()) {
        l = Level::None;
    }
    if !m.auto {
        l = l.min(Level::Viewer);
    }
    Ok(l)
}

fn need(have: Level, need: Level) -> AppResult<()> {
    if have == Level::None {
        return Err(AppError::not_found("Not found."));
    }
    if have < need {
        return Err(AppError::forbidden(format!("Your access to this monitor ({}) does not allow this: it needs {}.", have.as_str(), need.as_str())));
    }
    Ok(())
}

/// Monitors the caller can see, with their level.
pub(crate) async fn visible(state: &AppState, user: &CurrentUser) -> AppResult<Vec<(Row, Level)>> {
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM monitors ORDER BY auto DESC, name").fetch_all(&state.db).await?;
    if user.is_admin() {
        return Ok(rows.into_iter().map(|r| (r, Level::Admin)).collect());
    }
    let mut out = Vec::new();
    for r in rows {
        let l = level(state, user, &r).await?;
        if l > Level::None {
            out.push((r, l));
        }
    }
    Ok(out)
}

fn wib_day(t: i64) -> String {
    chrono::DateTime::from_timestamp(t + WIB, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// (uptime 24h, uptime 30d) in percent, None without checks.
async fn uptimes(state: &AppState, id: i64) -> AppResult<(Option<f64>, Option<f64>)> {
    let t = now();
    let (n24, ok24): (i64, Option<i64>) = sqlx::query_as("SELECT COUNT(*), SUM(ok) FROM monitor_checks WHERE monitor_id = ? AND t >= ?").bind(id).bind(t - 86400).fetch_one(&state.db).await?;
    let (n30, ok30): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT SUM(checks), SUM(ok) FROM monitor_daily WHERE monitor_id = ? AND day >= ?").bind(id).bind(wib_day(t - 30 * 86400)).fetch_one(&state.db).await?;
    let pct = |n: i64, ok: i64| if n > 0 { Some((ok as f64 * 10000.0 / n as f64).round() / 100.0) } else { None };
    Ok((pct(n24, ok24.unwrap_or(0)), pct(n30.unwrap_or(0), ok30.unwrap_or(0))))
}

async fn incident_json(state: &AppState, id: i64) -> AppResult<Option<Value>> {
    let r: Option<(i64, i64, i64, Option<i64>, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT i.id, i.monitor_id, i.started_at, i.ended_at, i.cause, i.error, m.name FROM monitor_incidents i JOIN monitors m ON m.id = i.monitor_id WHERE i.id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    Ok(r.map(incident_value))
}

fn incident_value(r: (i64, i64, i64, Option<i64>, Option<String>, Option<String>, String)) -> Value {
    let (id, mid, start, end, cause, error, name) = r;
    json!({ "id": id, "monitor_id": mid, "monitor_name": name, "started_at": start, "ended_at": end,
        "duration_s": end.unwrap_or_else(now) - start, "cause": cause, "error": error })
}

async fn to_json(state: &AppState, m: &Row, l: Level) -> AppResult<Value> {
    let (u24, u30) = uptimes(state, m.id).await?;
    let recent: Vec<(i64, bool, Option<i64>)> =
        sqlx::query_as("SELECT t, ok, latency_ms FROM monitor_checks WHERE monitor_id = ? ORDER BY t DESC LIMIT 30").bind(m.id).fetch_all(&state.db).await?;
    let recent: Vec<Value> = recent.into_iter().rev().map(|(t, ok, ms)| json!({ "t": t, "ok": ok, "ms": ms })).collect();
    let open: Option<i64> = sqlx::query_scalar("SELECT id FROM monitor_incidents WHERE monitor_id = ? AND ended_at IS NULL ORDER BY id DESC LIMIT 1").bind(m.id).fetch_optional(&state.db).await?;
    let open = match open {
        Some(i) => incident_json(state, i).await?,
        None => None,
    };
    let owner: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(m.owner_id).fetch_optional(&state.db).await?;
    let resource_name = match (res_kind(m.resource_type.as_deref()), m.resource_id) {
        (Some(k), Some(id)) => resource_owner(state, k, id).await?.map(|r| r.1),
        _ => None,
    };
    Ok(json!({
        "id": m.id, "owner_id": m.owner_id, "owner": owner, "name": m.name, "kind": m.kind, "target": m.target, "port": m.port,
        "expect_status": m.expect_status, "keyword": m.keyword, "interval_s": m.interval_s, "timeout_s": m.timeout_s,
        "warn_days": m.warn_days, "auto": m.auto, "resource_type": m.resource_type, "resource_id": m.resource_id,
        "resource_name": resource_name, "enabled": m.enabled, "notify": m.notify, "paused_until": m.paused_until,
        "status": m.status, "last_check_at": m.last_check_at, "last_latency_ms": m.last_latency_ms, "last_status": m.last_status,
        "last_error": m.last_error, "last_cause": m.last_cause, "uptime_24h": u24, "uptime_30d": u30, "recent": recent,
        "open_incident": open, "access": l.as_str(), "created_at": m.created_at, "updated_at": m.updated_at,
    }))
}

// ------------------------------------------------------------------------------------------- list / read

#[derive(Deserialize, Default)]
struct ListQ {
    resource_type: Option<String>,
    resource_id: Option<i64>,
    kind: Option<String>,
    status: Option<String>,
    auto: Option<String>,
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ListQ>) -> AppResult<Json<Value>> {
    let mut out = Vec::new();
    for (m, l) in visible(&state, &user).await? {
        if q.resource_type.as_deref().is_some_and(|t| m.resource_type.as_deref() != Some(t))
            || q.resource_id.is_some_and(|i| m.resource_id != Some(i))
            || q.kind.as_deref().is_some_and(|k| m.kind != k)
            || q.status.as_deref().is_some_and(|s| m.status != s)
            || q.auto.as_deref().is_some_and(|a| m.auto != matches!(a, "1" | "true"))
        {
            continue;
        }
        out.push(to_json(&state, &m, l).await?);
    }
    Ok(Json(Value::Array(out)))
}

async fn one(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    need(l, Level::Viewer)?;
    Ok(Json(to_json(&state, &m, l).await?))
}

// ------------------------------------------------------------------------------------------- create / update

#[derive(Deserialize, Default)]
struct Body {
    name: Option<String>,
    kind: Option<String>,
    target: Option<String>,
    port: Option<i64>,
    expect_status: Option<String>,
    keyword: Option<String>,
    interval_s: Option<i64>,
    timeout_s: Option<i64>,
    warn_days: Option<i64>,
    resource_type: Option<String>,
    resource_id: Option<i64>,
    enabled: Option<bool>,
    notify: Option<bool>,
    owner_id: Option<i64>,
}

/// Checked manual monitor fields: (name, kind, target, port, expect, keyword).
type Fields = (String, String, String, Option<i64>, Option<String>, Option<String>);

fn check_fields(name: &str, kind: &str, target: &str, port: Option<i64>, expect: Option<&str>, keyword: Option<&str>) -> AppResult<Fields> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(AppError::bad("Name: 1-80 characters."));
    }
    let target = target.trim();
    let keyword = keyword.map(str::trim).filter(|k| !k.is_empty());
    if let Some(k) = keyword {
        if k.chars().count() > 200 || k.chars().any(char::is_control) {
            return Err(AppError::bad("Keyword: at most 200 characters."));
        }
    }
    match kind {
        "http" => {
            up::parse_url(target).map_err(AppError::bad)?;
            let e = expect.map(str::trim).filter(|e| !e.is_empty()).unwrap_or(up::EXPECT_MANUAL);
            up::parse_expect(e).map_err(AppError::bad)?;
            Ok((name.into(), kind.into(), target.into(), None, Some(e.to_string()), keyword.map(String::from)))
        }
        "tcp" | "cert" => {
            let host = target.trim_end_matches('.').to_ascii_lowercase();
            up::host(&host).map_err(AppError::bad)?;
            let port = match (kind, port) {
                ("tcp", None) => return Err(AppError::bad("A TCP monitor needs a port.")),
                (_, Some(p)) if !(1..=65535).contains(&p) => return Err(AppError::bad("Port: 1-65535.")),
                (_, p) => p,
            };
            Ok((name.into(), kind.into(), host, port, None, None))
        }
        _ => Err(AppError::bad("Kind: http, tcp or cert.")),
    }
}

fn check_timing(interval: i64, timeout: i64, warn: i64) -> AppResult<()> {
    if !(60..=86400).contains(&interval) {
        return Err(AppError::bad("Interval: 60-86400 seconds."));
    }
    if !(2..=30).contains(&timeout) {
        return Err(AppError::bad("Timeout: 2-30 seconds."));
    }
    if !(1..=90).contains(&warn) {
        return Err(AppError::bad("Certificate warning: 1-90 days."));
    }
    Ok(())
}

async fn create(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<Body>) -> AppResult<(StatusCode, Json<Value>)> {
    let kind = b.kind.as_deref().unwrap_or("http");
    let (name, kind, target, port, expect, keyword) = check_fields(b.name.as_deref().unwrap_or(""), kind, b.target.as_deref().unwrap_or(""), b.port, b.expect_status.as_deref(), b.keyword.as_deref())?;
    let interval = b.interval_s.unwrap_or(if kind == "cert" { 21600 } else { 60 });
    let timeout = b.timeout_s.unwrap_or(10);
    let warn = b.warn_days.unwrap_or(14);
    check_timing(interval, timeout, warn)?;
    let owner = user.owner_for_create(b.owner_id);
    // linking to a website/proxy makes it visible to that resource's collaborators: needs manager there
    let (rtype, rid) = match (b.resource_type.as_deref().filter(|t| !t.is_empty()), b.resource_id) {
        (Some(t), Some(id)) => {
            let k = res_kind(Some(t)).ok_or_else(|| AppError::bad("resource_type: website or proxy."))?;
            let (rowner, _) = resource_owner(&state, k, id).await?.ok_or_else(|| AppError::not_found("No such website or proxy."))?;
            access::need_id(&state.db, &user, k, id, rowner, Level::Manager).await?;
            (Some(t.to_string()), Some(id))
        }
        (None, None) => (None, None),
        _ => return Err(AppError::bad("Give both resource_type and resource_id, or neither.")),
    };
    if !user.is_admin() {
        let used: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM monitors WHERE owner_id = ? AND auto = 0").bind(owner).fetch_one(&state.db).await?;
        user.quota("monitors", used, user.perms.max_monitors)?;
    }
    let notify = b.notify.unwrap_or(user.is_admin());
    let t = now();
    let id = sqlx::query(
        "INSERT INTO monitors (owner_id, name, kind, target, port, expect_status, keyword, interval_s, timeout_s, warn_days, auto, resource_type, resource_id, enabled, notify, status, created_by_admin, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 1, ?, 'pending', ?, ?, ?)",
    )
    .bind(owner)
    .bind(&name)
    .bind(&kind)
    .bind(&target)
    .bind(port)
    .bind(&expect)
    .bind(&keyword)
    .bind(interval)
    .bind(timeout)
    .bind(warn)
    .bind(&rtype)
    .bind(rid)
    .bind(notify)
    .bind(user.is_admin())
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    audit(&state, Some(&user), "monitor.create", &name, &format!("{kind} {target}"), &client_ip(&headers, None)).await;
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    Ok((StatusCode::CREATED, Json(to_json(&state, &m, l).await?)))
}

async fn update(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    need(l, if m.auto { Level::Manager } else { Level::Owner })?;
    let interval = b.interval_s.unwrap_or(m.interval_s);
    let timeout = b.timeout_s.unwrap_or(m.timeout_s);
    let warn = b.warn_days.unwrap_or(m.warn_days);
    check_timing(interval, timeout, warn)?;
    let enabled = b.enabled.unwrap_or(m.enabled);
    let notify = b.notify.unwrap_or(m.notify);
    let t = now();
    if m.auto {
        if b.name.is_some() || b.kind.is_some() || b.target.is_some() || b.port.is_some() || b.keyword.is_some() || b.expect_status.is_some() || b.resource_id.is_some() {
            return Err(AppError::bad("A website/proxy monitor follows its site: only enabled, notify, interval and timeout can change."));
        }
        // switching an opted-out monitor back on starts fresh
        let status = if enabled && !m.enabled { "pending" } else if !enabled { "disabled" } else { m.status.as_str() };
        sqlx::query("UPDATE monitors SET enabled = ?, notify = ?, interval_s = ?, timeout_s = ?, status = ?, fails = CASE WHEN ? THEN fails ELSE 0 END, updated_at = ? WHERE id = ?")
            .bind(enabled)
            .bind(notify)
            .bind(interval)
            .bind(timeout)
            .bind(status)
            .bind(enabled)
            .bind(t)
            .bind(id)
            .execute(&state.db)
            .await?;
        if !enabled {
            close_open_incident(&state, id, "monitor switched off").await?;
        }
    } else {
        let (name, kind, target, port, expect, keyword) = check_fields(
            b.name.as_deref().unwrap_or(&m.name),
            b.kind.as_deref().unwrap_or(&m.kind),
            b.target.as_deref().unwrap_or(&m.target),
            b.port.or(m.port),
            b.expect_status.as_deref().or(m.expect_status.as_deref()),
            b.keyword.as_deref().or(m.keyword.as_deref()),
        )?;
        let changed = kind != m.kind || target != m.target || port != m.port;
        let status = if !enabled { "disabled" } else if changed || !m.enabled { "pending" } else { m.status.as_str() };
        sqlx::query(
            "UPDATE monitors SET name = ?, kind = ?, target = ?, port = ?, expect_status = ?, keyword = ?, interval_s = ?, timeout_s = ?, warn_days = ?, enabled = ?, notify = ?, status = ?,
             fails = CASE WHEN ? THEN 0 ELSE fails END, oks = CASE WHEN ? THEN 0 ELSE oks END, updated_at = ? WHERE id = ?",
        )
        .bind(&name)
        .bind(&kind)
        .bind(&target)
        .bind(port)
        .bind(&expect)
        .bind(&keyword)
        .bind(interval)
        .bind(timeout)
        .bind(warn)
        .bind(enabled)
        .bind(notify)
        .bind(status)
        .bind(changed)
        .bind(changed)
        .bind(t)
        .bind(id)
        .execute(&state.db)
        .await?;
        if changed || !enabled {
            close_open_incident(&state, id, "monitor changed").await?;
        }
    }
    audit(&state, Some(&user), "monitor.update", &m.name, "", &client_ip(&headers, None)).await;
    let m = row(&state, id).await?;
    Ok(Json(to_json(&state, &m, l).await?))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    if m.auto {
        need(l, Level::Viewer)?;
        return Err(AppError::conflict("A website/proxy monitor goes with its site: switch it off instead (enabled: false)."));
    }
    need(l, Level::Owner)?;
    sqlx::query("DELETE FROM monitors WHERE id = ?").bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "monitor.delete", &m.name, &m.target, &client_ip(&headers, None)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Pausing/opting out ends an open incident without a recovery message.
async fn close_open_incident(state: &AppState, id: i64, why: &str) -> AppResult<()> {
    sqlx::query("UPDATE monitor_incidents SET ended_at = ?, notified_up = 1, error = COALESCE(error, '') || ? WHERE monitor_id = ? AND ended_at IS NULL")
        .bind(now())
        .bind(format!(" ({why})"))
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(())
}

// ------------------------------------------------------------------------------------------- pause / check now / history

#[derive(Deserialize, Default)]
pub(crate) struct PauseBody {
    pub(crate) minutes: Option<i64>,
}

pub(crate) async fn pause(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, body: Option<Json<PauseBody>>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    need(l, if m.auto { Level::Operator } else { Level::Owner })?;
    let minutes = body.and_then(|b| b.0.minutes);
    let until = match minutes {
        Some(n) if !(1..=60 * 24 * 90).contains(&n) => return Err(AppError::bad("Pause: 1 minute to 90 days.")),
        Some(n) => now() + n * 60,
        None => 0,
    };
    sqlx::query("UPDATE monitors SET paused_until = ?, status = 'paused', fails = 0, oks = 0, updated_at = ? WHERE id = ?").bind(until).bind(now()).bind(id).execute(&state.db).await?;
    close_open_incident(&state, id, "paused").await?;
    audit(&state, Some(&user), "monitor.pause", &m.name, &minutes.map(|n| format!("{n} min")).unwrap_or_else(|| "until resumed".into()), &client_ip(&headers, None)).await;
    let m = row(&state, id).await?;
    Ok(Json(to_json(&state, &m, l).await?))
}

pub(crate) async fn resume(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    need(l, if m.auto { Level::Operator } else { Level::Owner })?;
    sqlx::query("UPDATE monitors SET paused_until = NULL, status = CASE WHEN enabled THEN 'pending' ELSE 'disabled' END, fails = 0, oks = 0, last_check_at = NULL, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(id)
        .execute(&state.db)
        .await?;
    audit(&state, Some(&user), "monitor.resume", &m.name, "", &client_ip(&headers, None)).await;
    let m = row(&state, id).await?;
    Ok(Json(to_json(&state, &m, l).await?))
}

async fn check_now(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    let l = level(&state, &user, &m).await?;
    need(l, if m.auto { Level::Operator } else { Level::Owner })?;
    if !state.limiter.hit(&format!("monitor-check:{}", user.id), 6, Duration::from_secs(60)) {
        return Err(AppError::too_many("At most 6 checks per minute. Try again shortly."));
    }
    let o = probe_monitor(&state, &m).await;
    Ok(Json(json!({ "ok": o.ok, "latency_ms": o.latency_ms, "status": o.status, "error": o.error, "cause": o.cause })))
}

#[derive(Deserialize)]
struct HistQ {
    range: Option<String>,
}

async fn history(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<HistQ>) -> AppResult<Json<Value>> {
    let m = row(&state, id).await?;
    need(level(&state, &user, &m).await?, Level::Viewer)?;
    let range = q.range.as_deref().unwrap_or("24h");
    let t = now();
    if range == "90d" {
        let rows: Vec<(String, i64, i64, i64)> =
            sqlx::query_as("SELECT day, checks, ok, latency_sum FROM monitor_daily WHERE monitor_id = ? AND day >= ? ORDER BY day").bind(id).bind(wib_day(t - 90 * 86400)).fetch_all(&state.db).await?;
        let points: Vec<Value> = rows
            .into_iter()
            .map(|(day, n, ok, lat)| {
                let ts = chrono::NaiveDate::parse_from_str(&day, "%Y-%m-%d").map(|d| d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp() - WIB).unwrap_or(0);
                json!({ "t": ts, "day": day, "checks": n, "ok": ok, "uptime": pct(n, ok), "avg_ms": if ok > 0 { Some(lat / ok) } else { None } })
            })
            .collect();
        return Ok(Json(json!({ "range": range, "bucket_s": 86400, "points": points })));
    }
    let (span, bucket) = match range {
        "24h" => (86400, 60),
        "7d" => (7 * 86400, 900),
        "30d" => (30 * 86400, 3600),
        _ => return Err(AppError::bad("range: 24h, 7d, 30d or 90d.")),
    };
    let rows: Vec<(i64, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT (t / ?) * ? AS b, COUNT(*), SUM(ok), CAST(AVG(CASE WHEN ok THEN latency_ms END) AS INTEGER) FROM monitor_checks WHERE monitor_id = ? AND t >= ? GROUP BY b ORDER BY b",
    )
    .bind(bucket)
    .bind(bucket)
    .bind(id)
    .bind(t - span)
    .fetch_all(&state.db)
    .await?;
    let points: Vec<Value> = rows.into_iter().map(|(b, n, ok, avg)| json!({ "t": b, "checks": n, "ok": ok, "uptime": pct(n, ok), "avg_ms": avg })).collect();
    Ok(Json(json!({ "range": range, "bucket_s": bucket, "points": points })))
}

fn pct(n: i64, ok: i64) -> Option<f64> {
    (n > 0).then(|| (ok as f64 * 10000.0 / n as f64).round() / 100.0)
}

// ------------------------------------------------------------------------------------------- incidents / summary

#[derive(Deserialize, Default)]
struct IncQ {
    monitor_id: Option<i64>,
    open: Option<String>,
    since: Option<i64>,
    limit: Option<i64>,
}

async fn incidents(State(state): State<AppState>, user: CurrentUser, Query(q): Query<IncQ>) -> AppResult<Json<Value>> {
    let ids: HashSet<i64> = visible(&state, &user).await?.into_iter().map(|(m, _)| m.id).collect();
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let open = matches!(q.open.as_deref(), Some("1") | Some("true"));
    let rows: Vec<(i64, i64, i64, Option<i64>, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT i.id, i.monitor_id, i.started_at, i.ended_at, i.cause, i.error, m.name FROM monitor_incidents i JOIN monitors m ON m.id = i.monitor_id
         WHERE (? IS NULL OR i.monitor_id = ?) AND (? = 0 OR i.ended_at IS NULL) AND i.started_at >= ? ORDER BY i.started_at DESC LIMIT 5000",
    )
    .bind(q.monitor_id)
    .bind(q.monitor_id)
    .bind(open)
    .bind(q.since.unwrap_or(0))
    .fetch_all(&state.db)
    .await?;
    let out: Vec<Value> = rows.into_iter().filter(|r| ids.contains(&r.1)).take(limit as usize).map(incident_value).collect();
    Ok(Json(Value::Array(out)))
}

/// Counts and open incidents the caller can see (`None` = everything: health checks, the Telegram bot).
pub async fn summary(state: &AppState, user: Option<&CurrentUser>) -> AppResult<Value> {
    let rows: Vec<Row> = match user {
        Some(u) => visible(state, u).await?.into_iter().map(|(m, _)| m).collect(),
        None => sqlx::query_as("SELECT * FROM monitors").fetch_all(&state.db).await?,
    };
    let count = |s: &str| rows.iter().filter(|m| m.status == s).count();
    let ids: HashSet<i64> = rows.iter().map(|m| m.id).collect();
    let open: Vec<Value> = open_incidents(state).await?.into_iter().filter(|i| i["monitor_id"].as_i64().is_some_and(|id| ids.contains(&id))).collect();
    Ok(json!({ "total": rows.len(), "up": count("up"), "down": count("down"), "paused": count("paused"), "disabled": count("disabled"),
        "pending": count("pending"), "open_incidents": open }))
}

/// Every open incident, newest first.
pub async fn open_incidents(state: &AppState) -> AppResult<Vec<Value>> {
    let rows: Vec<(i64, i64, i64, Option<i64>, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT i.id, i.monitor_id, i.started_at, i.ended_at, i.cause, i.error, m.name FROM monitor_incidents i JOIN monitors m ON m.id = i.monitor_id WHERE i.ended_at IS NULL ORDER BY i.started_at DESC",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(rows.into_iter().map(incident_value).collect())
}

async fn summary_route(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    Ok(Json(summary(&state, Some(&user)).await?))
}

// ------------------------------------------------------------------------------------------- the checker

pub fn spawn(state: AppState) {
    tokio::spawn(checker(state.clone()));
    tokio::spawn(retention(state));
}

fn in_flight() -> &'static Mutex<HashSet<i64>> {
    static S: OnceLock<Mutex<HashSet<i64>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashSet::new()))
}

async fn checker(state: AppState) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    let sem = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let mut last_reconcile = 0i64;
    loop {
        tick.tick().await;
        let t = now();
        if t - last_reconcile >= 60 {
            last_reconcile = t;
            if let Err(e) = reconcile(&state).await {
                tracing::warn!("uptime: auto monitors: {e}");
            }
        }
        // pauses that ran out
        let _ = sqlx::query("UPDATE monitors SET paused_until = NULL, status = CASE WHEN enabled THEN 'pending' ELSE 'disabled' END, fails = 0, oks = 0 WHERE paused_until > 0 AND paused_until <= ?")
            .bind(t)
            .execute(&state.db)
            .await;
        let due: Vec<Row> = sqlx::query_as(
            "SELECT * FROM monitors WHERE enabled = 1 AND status != 'disabled' AND paused_until IS NULL AND (last_check_at IS NULL OR last_check_at + interval_s <= ?)",
        )
        .bind(t + 2)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        for m in due {
            if !in_flight().lock().insert(m.id) {
                continue;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else { break };
            let st = state.clone();
            tokio::spawn(async move {
                let id = m.id;
                if let Err(e) = check_and_record(&st, m).await {
                    tracing::warn!("uptime: monitor {id}: {e}");
                }
                in_flight().lock().remove(&id);
                drop(permit);
            });
        }
    }
}

fn spec_of(m: &Row, guarded: bool) -> Spec {
    let kind = match m.kind.as_str() {
        "tcp" => probe::Kind::Tcp,
        "cert" => probe::Kind::Cert,
        _ => probe::Kind::Http,
    };
    let default = if m.auto { up::EXPECT_AUTO } else { up::EXPECT_MANUAL };
    let expect = up::parse_expect(m.expect_status.as_deref().unwrap_or(default)).unwrap_or_else(|_| up::parse_expect(default).unwrap_or_default());
    Spec {
        kind,
        target: m.target.clone(),
        port: m.port.and_then(|p| u16::try_from(p).ok()),
        expect,
        keyword: m.keyword.clone(),
        timeout: Duration::from_secs(m.timeout_s.clamp(2, 30) as u64),
        warn_days: m.warn_days,
        guarded,
    }
}

/// Tenants' monitors are guarded; an admin's (or one an admin made) are not.
async fn guarded(state: &AppState, m: &Row) -> bool {
    if m.created_by_admin {
        return false;
    }
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?").bind(m.owner_id).fetch_optional(&state.db).await.ok().flatten();
    role.as_deref() != Some("admin")
}

/// One probe (with the local second opinion for website/proxy monitors).
async fn probe_monitor(state: &AppState, m: &Row) -> Outcome {
    let spec = spec_of(m, guarded(state, m).await);
    let mut o = probe::run(&spec).await;
    if !o.ok && m.auto && m.kind == "http" && o.cause.as_deref() != Some("blocked") {
        let local = probe::local_ok(&m.target, spec.timeout).await;
        o.cause = Some(if local { "unreachable" } else { "site_down" }.to_string());
    }
    o
}

async fn check_and_record(state: &AppState, m: Row) -> AppResult<()> {
    let o = probe_monitor(state, &m).await;
    // the monitor may have been paused, switched off or deleted meanwhile
    let Some(cur) = sqlx::query_as::<_, Row>("SELECT * FROM monitors WHERE id = ?").bind(m.id).fetch_optional(&state.db).await? else { return Ok(()) };
    if !cur.enabled || cur.paused_until.is_some() || cur.status == "disabled" {
        return Ok(());
    }
    record(state, &cur, &o, now()).await
}

/// Store one result, move the state machine, open/close incidents and notify.
pub(crate) async fn record(state: &AppState, m: &Row, o: &Outcome, t: i64) -> AppResult<()> {
    sqlx::query("INSERT INTO monitor_checks (monitor_id, t, ok, latency_ms, status, error, cause) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(m.id)
        .bind(t)
        .bind(o.ok)
        .bind(o.latency_ms)
        .bind(o.status)
        .bind(&o.error)
        .bind(&o.cause)
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO monitor_daily (monitor_id, day, checks, ok, latency_sum) VALUES (?, ?, 1, ?, ?)
         ON CONFLICT(monitor_id, day) DO UPDATE SET checks = checks + 1, ok = ok + excluded.ok, latency_sum = latency_sum + excluded.latency_sum",
    )
    .bind(m.id)
    .bind(wib_day(t))
    .bind(o.ok as i64)
    .bind(if o.ok { o.latency_ms.unwrap_or(0) } else { 0 })
    .execute(&state.db)
    .await?;
    let was_down = m.status == "down";
    let (down, fails, oks, tr) = up::step(was_down, m.fails.max(0) as u32, m.oks.max(0) as u32, o.ok);
    let status = if down {
        "down"
    } else if o.ok || m.status == "up" {
        "up"
    } else {
        "pending"
    };
    sqlx::query(
        "UPDATE monitors SET status = ?, fails = ?, oks = ?, last_check_at = ?, last_latency_ms = ?, last_status = ?, last_error = ?, last_cause = ? WHERE id = ?",
    )
    .bind(status)
    .bind(fails as i64)
    .bind(oks as i64)
    .bind(t)
    .bind(o.latency_ms)
    .bind(o.status)
    .bind(&o.error)
    .bind(&o.cause)
    .bind(m.id)
    .execute(&state.db)
    .await?;
    match tr {
        up::Transition::Opened => {
            let iid = sqlx::query("INSERT INTO monitor_incidents (monitor_id, started_at, cause, error) VALUES (?, ?, ?, ?)")
                .bind(m.id)
                .bind(t)
                .bind(&o.cause)
                .bind(&o.error)
                .execute(&state.db)
                .await?
                .last_insert_rowid();
            // admins when the monitor notifies; a tenant owner's own linked Telegram chats always (F3)
            let (title, body) = down_message(m, o, iid);
            if crate::notify::send_owner(state, m.owner_id, "monitor_down", &title, &body, m.notify).await {
                sqlx::query("UPDATE monitor_incidents SET notified_down = 1 WHERE id = ?").bind(iid).execute(&state.db).await?;
            }
        }
        up::Transition::Closed => {
            let open: Option<(i64, i64, i64)> = sqlx::query_as("SELECT id, started_at, notified_down FROM monitor_incidents WHERE monitor_id = ? AND ended_at IS NULL ORDER BY id DESC LIMIT 1")
                .bind(m.id)
                .fetch_optional(&state.db)
                .await?;
            if let Some((iid, start, notified_down)) = open {
                sqlx::query("UPDATE monitor_incidents SET ended_at = ? WHERE id = ?").bind(t).bind(iid).execute(&state.db).await?;
                if notified_down == 1 {
                    let what = if m.auto { "Situs" } else { "Monitor" };
                    let title = format!("{what} pulih: {} (#{iid})", m.name);
                    let body = format!("{}\nMati selama {}.", m.target, up::duration_id(t - start));
                    if crate::notify::send_owner(state, m.owner_id, "monitor_up", &title, &body, m.notify).await {
                        sqlx::query("UPDATE monitor_incidents SET notified_up = 1 WHERE id = ?").bind(iid).execute(&state.db).await?;
                    }
                }
            }
        }
        up::Transition::None => {}
    }
    Ok(())
}

fn cause_id(c: Option<&str>) -> &'static str {
    match c {
        Some("site_down") => "situs tidak menjawab, juga dari server ini",
        Some("unreachable") => "situs jalan di server ini, tapi tidak terjangkau dari luar (DNS, firewall atau jaringan)",
        Some("certificate") => "masalah sertifikat",
        Some("timeout") => "waktu habis",
        Some("status") => "kode HTTP tidak sesuai",
        Some("keyword") => "kata kunci tidak ditemukan",
        Some("refused") => "koneksi ditolak",
        Some("dns") => "nama domain tidak ditemukan",
        Some("blocked") => "alamat tujuan diblokir",
        _ => "gangguan jaringan",
    }
}

fn down_message(m: &Row, o: &Outcome, iid: i64) -> (String, String) {
    let what = if m.auto { "Situs" } else { "Monitor" };
    let title = format!("{what} mati: {} (#{iid})", m.name);
    let mut body = format!("{}\nPenyebab: {}", m.target, cause_id(o.cause.as_deref()));
    if let Some(e) = &o.error {
        body.push_str(&format!("\n{e}"));
    }
    (title, body)
}

async fn retention(state: AppState) {
    tokio::time::sleep(Duration::from_secs(120)).await;
    loop {
        let t = now();
        let _ = sqlx::query("DELETE FROM monitor_checks WHERE t < ?").bind(t - RAW_KEEP).execute(&state.db).await;
        let _ = sqlx::query("DELETE FROM monitor_daily WHERE day < ?").bind(wib_day(t - DAILY_KEEP)).execute(&state.db).await;
        let _ = sqlx::query("DELETE FROM monitor_incidents WHERE ended_at IS NOT NULL AND ended_at < ?").bind(t - DAILY_KEEP).execute(&state.db).await;
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

// ------------------------------------------------------------------------------------------- auto monitors

/// One website/proxy as the auto monitor sees it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Site {
    pub kind: &'static str,
    pub id: i64,
    pub owner_id: i64,
    pub domains: Vec<String>,
    pub https: bool,
    pub enabled: bool,
}

/// (name, target) of a site's monitor: the first plain domain; None for wildcard-only sites.
pub(crate) fn site_target(s: &Site) -> Option<(String, String)> {
    let d = s.domains.iter().find(|d| !d.starts_with("*.") && !d.is_empty())?;
    Some((d.clone(), format!("{}://{d}/", if s.https { "https" } else { "http" })))
}

/// What to do with the auto monitors: (create, update (id, …), delete ids).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Plan {
    pub create: Vec<(Site, String, String)>,
    pub update: Vec<(i64, Site, String, String)>,
    pub delete: Vec<i64>,
}

/// `existing` = (id, resource_type, resource_id, owner_id, name, target, status, enabled).
pub(crate) fn plan(sites: &[Site], existing: &[(i64, String, i64, i64, String, String, String, bool)]) -> Plan {
    let mut p = Plan::default();
    let mut seen = HashSet::new();
    let by_key: HashMap<(String, i64), &(i64, String, i64, i64, String, String, String, bool)> = existing.iter().map(|e| ((e.1.clone(), e.2), e)).collect();
    for s in sites {
        let Some((name, target)) = site_target(s) else { continue };
        seen.insert((s.kind.to_string(), s.id));
        match by_key.get(&(s.kind.to_string(), s.id)) {
            None => p.create.push((s.clone(), name, target)),
            Some(e) => {
                let want_disabled = !s.enabled;
                let is_disabled = e.6 == "disabled";
                // opted-out monitors keep status disabled whatever the site does
                let status_change = e.7 && (want_disabled != is_disabled);
                if e.3 != s.owner_id || e.4 != name || e.5 != target || status_change {
                    p.update.push((e.0, s.clone(), name, target));
                }
            }
        }
    }
    for e in existing {
        if !seen.contains(&(e.1.clone(), e.2)) {
            p.delete.push(e.0);
        }
    }
    p
}

async fn reconcile(state: &AppState) -> AppResult<()> {
    let mut sites = Vec::new();
    let w: Vec<(i64, i64, String, Option<i64>, bool)> = sqlx::query_as("SELECT id, owner_id, domains, cert_id, enabled FROM websites").fetch_all(&state.db).await?;
    for (id, owner_id, domains, cert, enabled) in w {
        sites.push(Site { kind: "website", id, owner_id, domains: json_list(&domains), https: cert.is_some(), enabled });
    }
    let p: Vec<(i64, i64, String, Option<i64>, bool)> = sqlx::query_as("SELECT id, owner_id, domains, cert_id, enabled FROM proxy_hosts").fetch_all(&state.db).await?;
    for (id, owner_id, domains, cert, enabled) in p {
        sites.push(Site { kind: "proxy", id, owner_id, domains: json_list(&domains), https: cert.is_some(), enabled });
    }
    let existing: Vec<(i64, String, i64, i64, String, String, String, bool)> =
        sqlx::query_as("SELECT id, resource_type, resource_id, owner_id, name, target, status, enabled FROM monitors WHERE auto = 1").fetch_all(&state.db).await?;
    let pl = plan(&sites, &existing);
    let t = now();
    for (s, name, target) in pl.create {
        sqlx::query(
            "INSERT OR IGNORE INTO monitors (owner_id, name, kind, target, expect_status, interval_s, timeout_s, auto, resource_type, resource_id, enabled, notify, status, created_at, updated_at)
             VALUES (?, ?, 'http', ?, ?, 60, 10, 1, ?, ?, 1, 1, ?, ?, ?)",
        )
        .bind(s.owner_id)
        .bind(&name)
        .bind(&target)
        .bind(up::EXPECT_AUTO)
        .bind(s.kind)
        .bind(s.id)
        .bind(if s.enabled { "pending" } else { "disabled" })
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await?;
    }
    for (id, s, name, target) in pl.update {
        let changed_target: Option<String> = sqlx::query_scalar("SELECT target FROM monitors WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
        let retarget = changed_target.as_deref() != Some(target.as_str());
        sqlx::query(
            "UPDATE monitors SET owner_id = ?, name = ?, target = ?,
             status = CASE WHEN enabled = 0 THEN status WHEN ? = 0 THEN 'disabled' WHEN status = 'disabled' OR ? THEN 'pending' ELSE status END,
             fails = CASE WHEN ? THEN 0 ELSE fails END, oks = CASE WHEN ? THEN 0 ELSE oks END, updated_at = ? WHERE id = ?",
        )
        .bind(s.owner_id)
        .bind(&name)
        .bind(&target)
        .bind(s.enabled)
        .bind(retarget)
        .bind(retarget)
        .bind(retarget)
        .bind(t)
        .bind(id)
        .execute(&state.db)
        .await?;
        if !s.enabled || retarget {
            close_open_incident(state, id, if retarget { "address changed" } else { "site disabled" }).await?;
        }
    }
    for id in pl.delete {
        sqlx::query("DELETE FROM monitors WHERE id = ? AND auto = 1").bind(id).execute(&state.db).await?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------- status pages (admin)

#[derive(sqlx::FromRow, Clone)]
struct Page {
    id: i64,
    slug: String,
    title: String,
    description: String,
    entries: String,
    public: bool,
    domain: Option<String>,
    cert_name: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(serde::Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Entry {
    monitor_id: i64,
    label: String,
}

fn entries_of(p: &Page) -> Vec<Entry> {
    serde_json::from_str(&p.entries).unwrap_or_default()
}

fn page_json(p: &Page) -> Value {
    let url = match &p.domain {
        Some(d) => format!("https://{d}/"),
        None => format!("/status/{}", p.slug),
    };
    json!({ "id": p.id, "slug": p.slug, "title": p.title, "description": p.description, "entries": entries_of(p), "public": p.public,
        "domain": p.domain, "cert_name": p.cert_name, "url": url, "created_at": p.created_at, "updated_at": p.updated_at })
}

async fn page(state: &AppState, id: i64) -> AppResult<Page> {
    sqlx::query_as("SELECT * FROM status_pages WHERE id = ?").bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::not_found("No such status page."))
}

async fn pages(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let rows: Vec<Page> = sqlx::query_as("SELECT * FROM status_pages ORDER BY title").fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.iter().map(page_json).collect())))
}

#[derive(Deserialize, Default)]
struct PageBody {
    slug: Option<String>,
    title: Option<String>,
    description: Option<String>,
    entries: Option<Vec<Entry>>,
    public: Option<bool>,
}

async fn check_page(state: &AppState, slug: &str, title: &str, description: &str, entries: &[Entry]) -> AppResult<()> {
    validate::slug(slug).map_err(AppError::bad)?;
    if title.trim().is_empty() || title.chars().count() > 100 || title.chars().any(char::is_control) {
        return Err(AppError::bad("Title: 1-100 characters."));
    }
    if description.chars().count() > 500 || description.chars().any(|c| c.is_control() && c != '\n') {
        return Err(AppError::bad("Description: at most 500 characters."));
    }
    if entries.len() > 50 {
        return Err(AppError::bad("At most 50 monitors per page."));
    }
    let mut seen = HashSet::new();
    for e in entries {
        let l = e.label.trim();
        if l.is_empty() || l.chars().count() > 80 || l.chars().any(char::is_control) {
            return Err(AppError::bad("Label: 1-80 characters."));
        }
        if !seen.insert(e.monitor_id) {
            return Err(AppError::bad("A monitor appears twice."));
        }
        let ok: Option<i64> = sqlx::query_scalar("SELECT id FROM monitors WHERE id = ?").bind(e.monitor_id).fetch_optional(&state.db).await?;
        if ok.is_none() {
            return Err(AppError::bad(format!("No monitor {}.", e.monitor_id)));
        }
    }
    Ok(())
}

async fn page_create(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<PageBody>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    let slug = b.slug.unwrap_or_default().trim().to_ascii_lowercase();
    let title = b.title.unwrap_or_default().trim().to_string();
    let description = b.description.unwrap_or_default().trim().to_string();
    let entries = b.entries.unwrap_or_default();
    check_page(&state, &slug, &title, &description, &entries).await?;
    let t = now();
    let r = sqlx::query("INSERT INTO status_pages (slug, title, description, entries, public, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&slug)
        .bind(&title)
        .bind(&description)
        .bind(serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into()))
        .bind(b.public.unwrap_or(false))
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await;
    let id = match r {
        Ok(r) => r.last_insert_rowid(),
        Err(e) if e.to_string().contains("UNIQUE") => return Err(AppError::conflict(format!("The address /status/{slug} is taken."))),
        Err(e) => return Err(e.into()),
    };
    audit(&state, Some(&user), "status_page.create", &slug, &title, &client_ip(&headers, None)).await;
    page_cache().lock().clear();
    Ok((StatusCode::CREATED, Json(page_json(&page(&state, id).await?))))
}

async fn page_update(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<PageBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let p = page(&state, id).await?;
    let slug = b.slug.map(|s| s.trim().to_ascii_lowercase()).unwrap_or_else(|| p.slug.clone());
    let title = b.title.map(|s| s.trim().to_string()).unwrap_or_else(|| p.title.clone());
    let description = b.description.map(|s| s.trim().to_string()).unwrap_or_else(|| p.description.clone());
    let entries = b.entries.unwrap_or_else(|| entries_of(&p));
    check_page(&state, &slug, &title, &description, &entries).await?;
    let taken: Option<i64> = sqlx::query_scalar("SELECT id FROM status_pages WHERE slug = ? AND id != ?").bind(&slug).bind(id).fetch_optional(&state.db).await?;
    if taken.is_some() {
        return Err(AppError::conflict(format!("The address /status/{slug} is taken.")));
    }
    // a bound domain proxies to /status/<slug>: follow a new slug
    if slug != p.slug {
        if let (Some(d), Some(c)) = (&p.domain, &p.cert_name) {
            state.agent.call(&user.username, Op::StatusPageVhostApply { domain: d.clone(), cert: Some(c.clone()), slug: slug.clone() }).await?;
        }
    }
    sqlx::query("UPDATE status_pages SET slug = ?, title = ?, description = ?, entries = ?, public = ?, updated_at = ? WHERE id = ?")
        .bind(&slug)
        .bind(&title)
        .bind(&description)
        .bind(serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into()))
        .bind(b.public.unwrap_or(p.public))
        .bind(now())
        .bind(id)
        .execute(&state.db)
        .await?;
    audit(&state, Some(&user), "status_page.update", &slug, "", &client_ip(&headers, None)).await;
    page_cache().lock().clear();
    Ok(Json(page_json(&page(&state, id).await?)))
}

async fn page_delete(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let p = page(&state, id).await?;
    if let Some(d) = &p.domain {
        state.agent.call(&user.username, Op::StatusPageVhostRemove { domain: d.clone() }).await?;
        remove_cert(&state, &user, p.cert_name.as_deref()).await;
    }
    sqlx::query("DELETE FROM status_pages WHERE id = ?").bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "status_page.delete", &p.slug, "", &client_ip(&headers, None)).await;
    page_cache().lock().clear();
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_cert(state: &AppState, user: &CurrentUser, cert: Option<&str>) {
    if let Some(c) = cert {
        let _ = state.agent.call(&user.username, Op::CertRemove { name: c.to_string() }).await;
        let _ = sqlx::query("DELETE FROM certificates WHERE name = ?").bind(c).execute(&state.db).await;
    }
}

#[derive(Deserialize)]
struct DomainBody {
    domain: String,
}

/// Is `domain` already served by something else? (websites, proxies, webmail, other status pages)
async fn domain_taken(state: &AppState, domain: &str, page_id: i64) -> AppResult<Option<String>> {
    let sites: Vec<(String, String)> = sqlx::query_as("SELECT name, domains FROM websites").fetch_all(&state.db).await?;
    if let Some((n, _)) = sites.iter().find(|s| json_list(&s.1).iter().any(|d| d == domain)) {
        return Ok(Some(format!("the website \"{n}\"")));
    }
    let proxies: Vec<(String, String)> = sqlx::query_as("SELECT name, domains FROM proxy_hosts").fetch_all(&state.db).await?;
    if let Some((n, _)) = proxies.iter().find(|s| json_list(&s.1).iter().any(|d| d == domain)) {
        return Ok(Some(format!("the proxy \"{n}\"")));
    }
    let wm: Option<String> = sqlx::query_scalar("SELECT domain FROM webmail_domains WHERE domain = ?").bind(domain).fetch_optional(&state.db).await?;
    if wm.is_some() {
        return Ok(Some("the webmail".into()));
    }
    let sp: Option<String> = sqlx::query_scalar("SELECT slug FROM status_pages WHERE domain = ? AND id != ?").bind(domain).bind(page_id).fetch_optional(&state.db).await?;
    Ok(sp.map(|s| format!("the status page \"{s}\"")))
}

async fn page_domain_add(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<DomainBody>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    let p = page(&state, id).await?;
    let domain = b.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    validate::domain(&domain).map_err(AppError::bad)?;
    if domain.starts_with("*.") {
        return Err(AppError::bad("A status page needs a plain host name."));
    }
    if p.domain.as_deref() == Some(domain.as_str()) {
        return Err(AppError::conflict(format!("{domain} already shows this page.")));
    }
    if let Some(what) = domain_taken(&state, &domain, id).await? {
        return Err(AppError::conflict(format!("{domain} is used by {what}.")));
    }
    let dns = crate::routes::certificates::recreate::dns_check(&state, &domain).await;
    if dns["ok"] != json!(true) {
        return Err(AppError::bad(format!(
            "{domain}: {} — add an A record pointing to {} first.",
            dns["note"].as_str().unwrap_or("not ready"),
            crate::routes::admin::get_setting(&state, "public_ipv4").await
        )));
    }
    let email = crate::routes::certificates::email_for(&state, &user).await?;
    let cert = format!("status-{}", p.slug);
    let job = state.jobs.start("status_page.domain", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    let ipaddr = client_ip(&headers, None);
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            let old = p.domain.clone();
            job.log(format!("1/3 nginx for {domain} (HTTP, for the Let's Encrypt challenge)"));
            state.agent.call(&actor.username, Op::StatusPageVhostApply { domain: domain.clone(), cert: None, slug: p.slug.clone() }).await?;
            job.log(format!("2/3 Let's Encrypt certificate for {domain}"));
            let issued = state
                .agent
                .call_logged(&actor.username, Op::CertIssue { name: cert.clone(), domains: vec![domain.clone()], email: email.clone(), challenge: Challenge::Http01, force: true }, Some(job.sink()))
                .await;
            if let Err(e) = issued {
                let _ = state.agent.call(&actor.username, Op::StatusPageVhostRemove { domain: domain.clone() }).await;
                return Err(e);
            }
            let t = now();
            sqlx::query(
                "INSERT INTO certificates (owner_id, name, domains, kind, challenge, status, auto_renew, created_at, updated_at) VALUES (?, ?, ?, 'letsencrypt', 'http01', 'valid', 1, ?, ?)
                 ON CONFLICT(name) DO UPDATE SET domains = excluded.domains, kind = 'letsencrypt', challenge = 'http01', status = 'valid', last_error = NULL, updated_at = excluded.updated_at",
            )
            .bind(actor.id)
            .bind(&cert)
            .bind(to_json_list(std::slice::from_ref(&domain)))
            .bind(t)
            .bind(t)
            .execute(&state.db)
            .await?;
            let _ = crate::routes::certificates::refresh_status(&state).await;
            job.log("3/3 HTTPS");
            state.agent.call(&actor.username, Op::StatusPageVhostApply { domain: domain.clone(), cert: Some(cert.clone()), slug: p.slug.clone() }).await?;
            if let Some(o) = old.filter(|o| *o != domain) {
                let _ = state.agent.call(&actor.username, Op::StatusPageVhostRemove { domain: o }).await;
            }
            sqlx::query("UPDATE status_pages SET domain = ?, cert_name = ?, updated_at = ? WHERE id = ?").bind(&domain).bind(&cert).bind(now()).bind(id).execute(&state.db).await?;
            job.log(format!("Status page: https://{domain}/"));
            Ok(json!({ "url": format!("https://{domain}/") }))
        }
        .await;
        audit(&state, Some(&actor), "status_page.domain", &domain, if r.is_ok() { "ok" } else { "failed" }, &ipaddr).await;
        job.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job_id }))))
}

async fn page_domain_remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let p = page(&state, id).await?;
    let Some(d) = p.domain.clone() else { return Err(AppError::not_found("This page has no domain.")) };
    state.agent.call(&user.username, Op::StatusPageVhostRemove { domain: d.clone() }).await?;
    remove_cert(&state, &user, p.cert_name.as_deref()).await;
    sqlx::query("UPDATE status_pages SET domain = NULL, cert_name = NULL, updated_at = ? WHERE id = ?").bind(now()).bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "status_page.domain_remove", &p.slug, &d, &client_ip(&headers, None)).await;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------------- public pages

fn page_cache() -> &'static Mutex<HashMap<String, (Instant, Value)>> {
    static C: OnceLock<Mutex<HashMap<String, (Instant, Value)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Public state of a monitor: no targets, addresses, errors or causes.
fn public_status(s: &str) -> &'static str {
    match s {
        "down" => "down",
        "paused" | "disabled" => "paused",
        _ => "up",
    }
}

pub(crate) fn overall(states: &[&str]) -> &'static str {
    let down = states.iter().filter(|s| **s == "down").count();
    let active = states.iter().filter(|s| **s != "paused").count();
    if down == 0 {
        "operational"
    } else if down == active {
        "outage"
    } else {
        "degraded"
    }
}

async fn public_data(state: &AppState, slug: &str) -> AppResult<Option<Value>> {
    if let Some((at, v)) = page_cache().lock().get(slug) {
        if at.elapsed() < Duration::from_secs(30) {
            return Ok(Some(v.clone()));
        }
    }
    let p: Option<Page> = sqlx::query_as("SELECT * FROM status_pages WHERE slug = ? AND public = 1").bind(slug).fetch_optional(&state.db).await?;
    let Some(p) = p else { return Ok(None) };
    let t = now();
    let first_day = wib_day(t - 89 * 86400);
    let days: Vec<String> = (0..90).rev().map(|i| wib_day(t - i * 86400)).collect();
    let mut monitors = Vec::new();
    let mut states = Vec::new();
    let mut labels: HashMap<i64, String> = HashMap::new();
    for e in entries_of(&p) {
        let st: Option<String> = sqlx::query_scalar("SELECT status FROM monitors WHERE id = ?").bind(e.monitor_id).fetch_optional(&state.db).await?;
        let Some(st) = st else { continue };
        let s = public_status(&st);
        states.push(s);
        labels.insert(e.monitor_id, e.label.clone());
        let daily: Vec<(String, i64, i64)> =
            sqlx::query_as("SELECT day, checks, ok FROM monitor_daily WHERE monitor_id = ? AND day >= ?").bind(e.monitor_id).bind(&first_day).fetch_all(&state.db).await?;
        let by_day: HashMap<&str, (i64, i64)> = daily.iter().map(|(d, n, ok)| (d.as_str(), (*n, *ok))).collect();
        let sum = |from: &str| {
            let (n, ok) = daily.iter().filter(|(d, _, _)| d.as_str() >= from).fold((0, 0), |a, (_, n, ok)| (a.0 + n, a.1 + ok));
            pct(n, ok)
        };
        let (n24, ok24): (i64, Option<i64>) = sqlx::query_as("SELECT COUNT(*), SUM(ok) FROM monitor_checks WHERE monitor_id = ? AND t >= ?").bind(e.monitor_id).bind(t - 86400).fetch_one(&state.db).await?;
        monitors.push(json!({
            "label": e.label, "status": s, "uptime_24h": pct(n24, ok24.unwrap_or(0)), "uptime_30d": sum(&wib_day(t - 29 * 86400)), "uptime_90d": sum(&first_day),
            "days": days.iter().map(|d| json!({ "day": d, "uptime": by_day.get(d.as_str()).and_then(|(n, ok)| pct(*n, *ok)) })).collect::<Vec<_>>(),
        }));
    }
    let mut incidents = Vec::new();
    if !labels.is_empty() {
        let rows: Vec<(i64, i64, Option<i64>)> = sqlx::query_as("SELECT monitor_id, started_at, ended_at FROM monitor_incidents WHERE started_at >= ? ORDER BY started_at DESC LIMIT 500")
            .bind(t - 14 * 86400)
            .fetch_all(&state.db)
            .await?;
        for (mid, start, end) in rows {
            if let Some(l) = labels.get(&mid) {
                incidents.push(json!({ "label": l, "started_at": start, "ended_at": end, "duration_s": end.unwrap_or(t) - start }));
            }
        }
    }
    let v = json!({ "title": p.title, "description": p.description, "state": overall(&states), "updated_at": t, "monitors": monitors, "incidents": incidents });
    page_cache().lock().insert(slug.to_string(), (Instant::now(), v.clone()));
    Ok(Some(v))
}

async fn public_page(State(state): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(file): Path<String>) -> Response {
    let ip = client_ip(&headers, Some(peer));
    if !state.limiter.hit(&format!("status-page:{ip}"), 120, Duration::from_secs(60)) {
        return (StatusCode::TOO_MANY_REQUESTS, "Too many requests.").into_response();
    }
    let (slug, as_json) = match file.strip_suffix(".json") {
        Some(s) => (s.to_string(), true),
        None => (file.clone(), false),
    };
    if validate::slug(&slug).is_err() {
        return (StatusCode::NOT_FOUND, "Not found.").into_response();
    }
    let data = match public_data(&state, &slug).await {
        Ok(Some(v)) => v,
        Ok(None) => return (StatusCode::NOT_FOUND, "Not found.").into_response(),
        Err(e) => {
            tracing::warn!("status page {slug}: {e}");
            return (StatusCode::SERVICE_UNAVAILABLE, "Temporarily unavailable.").into_response();
        }
    };
    let cache = [(header::CACHE_CONTROL, "public, max-age=30")];
    if as_json {
        return (cache, [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(data)).into_response();
    }
    (cache, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], render_html(&data)).into_response()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn wib_time(t: i64) -> String {
    chrono::DateTime::from_timestamp(t + WIB, 0).map(|d| d.format("%d-%m-%Y %H:%M WIB").to_string()).unwrap_or_default()
}

/// The public page: plain HTML, no scripts, refreshes itself every minute.
pub(crate) fn render_html(d: &Value) -> String {
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let (state_text, state_class) = match d["state"].as_str() {
        Some("outage") => ("Gangguan besar", "down"),
        Some("degraded") => ("Sebagian layanan terganggu", "warn"),
        _ => ("Semua layanan berjalan normal", "up"),
    };
    let pctf = |v: &Value| v.as_f64().map(|p| format!("{p:.2}%")).unwrap_or_else(|| "—".into());
    let mut rows = String::new();
    for m in d["monitors"].as_array().cloned().unwrap_or_default() {
        let st = m["status"].as_str().unwrap_or("up");
        let label = match st {
            "down" => "Gangguan",
            "paused" => "Jeda",
            _ => "Normal",
        };
        let mut bars = String::new();
        for day in m["days"].as_array().cloned().unwrap_or_default() {
            let u = day["uptime"].as_f64();
            let c = match u {
                None => "na",
                Some(p) if p >= 99.5 => "up",
                Some(p) if p >= 95.0 => "warn",
                _ => "down",
            };
            let title = format!("{}: {}", s(&day["day"]), u.map(|p| format!("{p:.2}%")).unwrap_or_else(|| "tidak ada data".into()));
            bars.push_str(&format!("<i class=\"{c}\" title=\"{}\"></i>", esc(&title)));
        }
        rows.push_str(&format!(
            "<section class=\"m\"><div class=\"h\"><b>{}</b><span class=\"st {st}\">{label}</span></div><div class=\"bars\">{bars}</div><div class=\"u\"><span>24 jam {}</span><span>30 hari {}</span><span>90 hari {}</span></div></section>",
            esc(&s(&m["label"])),
            pctf(&m["uptime_24h"]),
            pctf(&m["uptime_30d"]),
            pctf(&m["uptime_90d"])
        ));
    }
    let mut inc = String::new();
    for i in d["incidents"].as_array().cloned().unwrap_or_default() {
        let end = i["ended_at"].as_i64();
        let dur = up::duration_id(i["duration_s"].as_i64().unwrap_or(0));
        let when = wib_time(i["started_at"].as_i64().unwrap_or(0));
        let what = match end {
            Some(_) => format!("selesai setelah {dur}"),
            None => format!("berlangsung {dur}"),
        };
        inc.push_str(&format!("<li><b>{}</b> — {when}, {what}</li>", esc(&s(&i["label"]))));
    }
    if inc.is_empty() {
        inc = "<li>Tidak ada gangguan dalam 14 hari terakhir.</li>".into();
    }
    let desc = s(&d["description"]);
    let desc = if desc.is_empty() { String::new() } else { format!("<p class=\"d\">{}</p>", esc(&desc).replace('\n', "<br>")) };
    format!(
        "<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"refresh\" content=\"60\"><title>{title}</title><style>{CSS}</style></head><body><main><h1>{title}</h1>{desc}<div class=\"banner {state_class}\">{state_text}</div>{rows}<h2>Gangguan 14 hari terakhir</h2><ul>{inc}</ul><footer>Diperbarui {updated}</footer></main></body></html>",
        title = esc(&s(&d["title"])),
        updated = wib_time(d["updated_at"].as_i64().unwrap_or(0)),
    )
}

const CSS: &str = ":root{--bg:#f4f5f7;--card:#fff;--text:#14161a;--muted:#5b6270;--line:#e2e5ea;--up:#16a34a;--warn:#d97706;--down:#dc2626;--na:#d3d8df}@media (prefers-color-scheme:dark){:root{--bg:#08090b;--card:#101216;--text:#e8eaee;--muted:#8b93a1;--line:#232831;--na:#2e3440}}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}main{max-width:820px;margin:0 auto;padding:32px 16px 48px}h1{font-size:24px;margin:0 0 6px}h2{font-size:16px;margin:28px 0 8px}.d{color:var(--muted);margin:0 0 16px}.banner{border-radius:10px;padding:14px 16px;font-weight:600;color:#fff;margin:16px 0}.banner.up{background:var(--up)}.banner.warn{background:var(--warn)}.banner.down{background:var(--down)}.m{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:12px}.h{display:flex;justify-content:space-between;gap:12px;align-items:center}.st{font-size:13px;font-weight:600}.st.up{color:var(--up)}.st.down{color:var(--down)}.st.paused{color:var(--muted)}.bars{display:flex;gap:2px;margin:10px 0 6px;height:28px}.bars i{flex:1;border-radius:2px;background:var(--na)}.bars i.up{background:var(--up)}.bars i.warn{background:var(--warn)}.bars i.down{background:var(--down)}.u{display:flex;flex-wrap:wrap;gap:16px;color:var(--muted);font-size:13px}ul{padding-left:18px;color:var(--muted)}footer{margin-top:24px;color:var(--muted);font-size:13px}@media (max-width:480px){.bars{gap:1px}}";

#[cfg(test)]
mod tests {
    use super::*;

    fn site(kind: &'static str, id: i64, domains: &[&str], https: bool, enabled: bool) -> Site {
        Site { kind, id, owner_id: 1, domains: domains.iter().map(|d| d.to_string()).collect(), https, enabled }
    }

    #[test]
    fn auto_monitor_plan() {
        let sites = vec![
            site("website", 1, &["a.com", "www.a.com"], true, true),
            site("website", 2, &["*.b.com"], true, true), // wildcard only: no monitor
            site("proxy", 1, &["p.com"], false, false),
            site("proxy", 3, &["q.com"], true, true),
        ];
        let existing = vec![
            (10, "website".to_string(), 1, 1, "a.com".to_string(), "https://a.com/".to_string(), "up".to_string(), true),
            (11, "proxy".to_string(), 1, 1, "p.com".to_string(), "http://p.com/".to_string(), "up".to_string(), true),
            (12, "website".to_string(), 9, 1, "gone.com".to_string(), "http://gone.com/".to_string(), "up".to_string(), true),
            (13, "proxy".to_string(), 3, 1, "q.com".to_string(), "http://q.com/".to_string(), "down".to_string(), true),
        ];
        let p = plan(&sites, &existing);
        assert!(p.create.is_empty());
        assert_eq!(p.delete, vec![12]);
        let upd: Vec<i64> = p.update.iter().map(|u| u.0).collect();
        // proxy 1 was disabled; proxy 3 got a certificate (https)
        assert_eq!(upd, vec![11, 13]);
        assert_eq!(p.update[1].3, "https://q.com/");
        // a new site is created; an opted-out monitor (enabled = false) is never re-created nor re-enabled
        let existing2 = vec![(20, "website".to_string(), 1, 1, "a.com".to_string(), "https://a.com/".to_string(), "disabled".to_string(), false)];
        let p = plan(&[site("website", 1, &["a.com"], true, true), site("website", 5, &["n.com"], false, true)], &existing2);
        assert_eq!(p.create.len(), 1);
        assert_eq!(p.create[0].2, "http://n.com/");
        assert!(p.update.is_empty() && p.delete.is_empty());
    }

    #[test]
    fn overall_state() {
        assert_eq!(overall(&["up", "up"]), "operational");
        assert_eq!(overall(&["up", "down"]), "degraded");
        assert_eq!(overall(&["down", "paused"]), "outage");
        assert_eq!(overall(&[]), "operational");
        assert_eq!(public_status("disabled"), "paused");
        assert_eq!(public_status("pending"), "up");
    }

    #[test]
    fn public_html_escapes_and_hides_internals() {
        let d = json!({
            "title": "<script>x</script>", "description": "a\nb", "state": "degraded", "updated_at": 1_800_000_000,
            "monitors": [{ "label": "Toko \"A\"", "status": "down", "uptime_24h": 99.5, "uptime_30d": null, "uptime_90d": 100.0,
                "days": [{ "day": "2026-12-01", "uptime": 100.0 }, { "day": "2026-12-02", "uptime": 90.0 }, { "day": "2026-12-03", "uptime": null }] }],
            "incidents": [{ "label": "Toko", "started_at": 1_800_000_000, "ended_at": null, "duration_s": 600 }]
        });
        let h = render_html(&d);
        assert!(!h.contains("<script>x"));
        assert!(h.contains("&lt;script&gt;") && h.contains("Toko &quot;A&quot;"));
        assert!(h.contains("Sebagian layanan terganggu") && h.contains("99.50%") && h.contains("—"));
        assert!(h.contains("berlangsung 10 menit") && h.contains("a<br>b"));
        assert!(h.contains("class=\"down\"") && h.contains("class=\"na\""));
    }

    #[test]
    fn manual_fields() {
        assert!(check_fields("Shop", "http", "https://shop.example.com/health", None, None, Some("ok")).is_ok());
        let f = check_fields("Shop", "http", "https://shop.example.com", None, Some(" "), None).unwrap();
        assert_eq!(f.4.as_deref(), Some(up::EXPECT_MANUAL));
        assert!(check_fields("Db", "tcp", "db.example.com", None, None, None).is_err());
        assert!(check_fields("Db", "tcp", "db.example.com", Some(70000), None, None).is_err());
        let f = check_fields("Cert", "cert", "Example.COM.", None, None, None).unwrap();
        assert_eq!(f.2, "example.com");
        assert!(check_fields("", "http", "https://x.com", None, None, None).is_err());
        assert!(check_fields("X", "ping", "x.com", None, None, None).is_err());
        assert!(check_fields("X", "http", "https://x.com", None, Some("999"), None).is_err());
        assert!(check_timing(30, 10, 14).is_err() && check_timing(60, 31, 14).is_err() && check_timing(60, 10, 0).is_err());
        assert!(check_timing(60, 10, 14).is_ok());
    }

    async fn test_state(name: &str) -> AppState {
        let dir = std::env::temp_dir().join(format!("cockpit-uptime-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        let mut cfg = crate::state::Config::from_env();
        cfg.agent_socket = dir.join("no-agent.sock");
        AppState {
            agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
            cfg: Arc::new(cfg),
            db: pool,
            vault: crate::crypto::Vault::from_key([7u8; 32]),
            jwt_key: Arc::new(vec![1; 32]),
            jobs: crate::jobs::Jobs::default(),
            docker: None,
            limiter: crate::util::RateLimiter::default(),
            stats: crate::system::StatsHub::default(),
        }
    }

    fn user(id: i64, name: &str, role: &str) -> CurrentUser {
        let perms = if role == "admin" { crate::auth::Permissions::all() } else { crate::auth::Permissions { can_manage_web_hosting: true, can_manage_proxy_ssl: true, max_monitors: 10, ..Default::default() } };
        CurrentUser { id, username: name.into(), role: role.into(), perms, via_token: false, viewed_by: None }
    }

    #[tokio::test]
    async fn reconcile_access_and_incidents() {
        let state = test_state("flow").await;
        let db = &state.db;
        for (id, u, r) in [(1, "admin", "admin"), (2, "tenant", "user"), (3, "colla", "user"), (4, "other", "user")] {
            sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, 'x', ?, 0)").bind(id).bind(u).bind(r).execute(db).await.unwrap();
            sqlx::query("INSERT INTO user_permissions (user_id) VALUES (?)").bind(id).execute(db).await.unwrap();
        }
        let maxm: i64 = sqlx::query_scalar("SELECT max_monitors FROM user_permissions WHERE user_id = 2").fetch_one(db).await.unwrap();
        assert_eq!(maxm, 10, "quota default");
        sqlx::query("INSERT INTO websites (id, owner_id, name, kind, domains, created_at, updated_at) VALUES (10, 2, 'shop', 'static', '[\"shop.test\",\"www.shop.test\"]', 0, 0)").execute(db).await.unwrap();
        sqlx::query("INSERT INTO proxy_hosts (id, owner_id, name, domains, upstream_port, enabled, created_at, updated_at) VALUES (20, 1, 'app', '[\"app.test\"]', 3000, 0, 0, 0)").execute(db).await.unwrap();
        sqlx::query("INSERT INTO resource_shares (resource_type, resource_key, user_id, role, created_at) VALUES ('website', '10', 3, 'viewer', 0)").execute(db).await.unwrap();

        reconcile(&state).await.unwrap();
        let autos: Vec<(i64, String, String, i64, String)> = sqlx::query_as("SELECT id, resource_type, target, owner_id, status FROM monitors WHERE auto = 1 ORDER BY resource_type").fetch_all(db).await.unwrap();
        assert_eq!(autos.len(), 2);
        assert_eq!((autos[0].1.as_str(), autos[0].4.as_str()), ("proxy", "disabled"), "disabled proxy: no checks");
        assert_eq!((autos[1].2.as_str(), autos[1].3), ("http://shop.test/", 2));
        let site_mon = autos[1].0;
        // reconciling again changes nothing
        reconcile(&state).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM monitors").fetch_one(db).await.unwrap();
        assert_eq!(n, 2);

        // access: owner, collaborator (viewer), outsider, admin
        let m = row(&state, site_mon).await.unwrap();
        assert_eq!(level(&state, &user(2, "tenant", "user"), &m).await.unwrap(), Level::Owner);
        assert_eq!(level(&state, &user(3, "colla", "user"), &m).await.unwrap(), Level::Viewer);
        assert_eq!(level(&state, &user(4, "other", "user"), &m).await.unwrap(), Level::None);
        assert_eq!(level(&state, &user(1, "admin", "admin"), &m).await.unwrap(), Level::Admin);
        let mut no_perm = user(3, "colla", "user");
        no_perm.perms.can_manage_web_hosting = false;
        assert_eq!(level(&state, &no_perm, &m).await.unwrap(), Level::None, "share without the module permission is inactive");
        // a manual monitor of the tenant linked to the site: collaborators see it read-only
        sqlx::query("INSERT INTO monitors (owner_id, name, kind, target, auto, resource_type, resource_id, created_at, updated_at) VALUES (2, 'kw', 'http', 'https://shop.test/', 0, 'website', 10, 0, 0)").execute(db).await.unwrap();
        let manual: i64 = sqlx::query_scalar("SELECT id FROM monitors WHERE name = 'kw'").fetch_one(db).await.unwrap();
        let mm = row(&state, manual).await.unwrap();
        assert_eq!(level(&state, &user(2, "tenant", "user"), &mm).await.unwrap(), Level::Owner);
        assert_eq!(level(&state, &user(3, "colla", "user"), &mm).await.unwrap(), Level::Viewer);
        assert_eq!(visible(&state, &user(4, "other", "user")).await.unwrap().len(), 0);
        assert_eq!(visible(&state, &user(3, "colla", "user")).await.unwrap().len(), 2);

        // state machine through record(): fail, fail (incident), ok, ok (closed)
        let bad = Outcome { ok: false, latency_ms: Some(5), status: Some(502), error: Some("HTTP 502".into()), cause: Some("site_down".into()) };
        let good = Outcome { ok: true, latency_ms: Some(40), status: Some(200), error: None, cause: None };
        let t0 = 1_800_000_000;
        for (i, o) in [&bad, &bad, &good, &good].iter().enumerate() {
            let m = row(&state, site_mon).await.unwrap();
            record(&state, &m, o, t0 + i as i64 * 60).await.unwrap();
            let st: String = sqlx::query_scalar("SELECT status FROM monitors WHERE id = ?").bind(site_mon).fetch_one(db).await.unwrap();
            let expected = ["pending", "down", "down", "up"][i];
            assert_eq!(st, expected, "after check {i}");
        }
        let inc: Vec<(i64, Option<i64>, Option<String>)> = sqlx::query_as("SELECT started_at, ended_at, cause FROM monitor_incidents WHERE monitor_id = ?").bind(site_mon).fetch_all(db).await.unwrap();
        assert_eq!(inc, vec![(t0 + 60, Some(t0 + 180), Some("site_down".into()))]);
        let (checks, ok): (i64, i64) = sqlx::query_as("SELECT SUM(checks), SUM(ok) FROM monitor_daily WHERE monitor_id = ?").bind(site_mon).fetch_one(db).await.unwrap();
        assert_eq!((checks, ok), (4, 2));
        assert!(open_incidents(&state).await.unwrap().is_empty());

        // opting out: the row stays, reconcile does not bring it back
        sqlx::query("UPDATE monitors SET enabled = 0, status = 'disabled' WHERE id = ?").bind(site_mon).execute(db).await.unwrap();
        reconcile(&state).await.unwrap();
        let (en, st): (bool, String) = sqlx::query_as("SELECT enabled, status FROM monitors WHERE id = ?").bind(site_mon).fetch_one(db).await.unwrap();
        assert!(!en && st == "disabled");
        // the site goes away: its auto monitor too (cascade removes checks)
        sqlx::query("DELETE FROM websites WHERE id = 10").execute(db).await.unwrap();
        reconcile(&state).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM monitor_checks WHERE monitor_id = ?").bind(site_mon).fetch_one(db).await.unwrap();
        assert_eq!(left, 0);

        // status page data shows labels only
        sqlx::query("INSERT INTO status_pages (slug, title, entries, public, created_at, updated_at) VALUES ('main', 'Status', ?, 1, 0, 0)")
            .bind(format!("[{{\"monitor_id\":{manual},\"label\":\"Toko\"}}]"))
            .execute(db)
            .await
            .unwrap();
        let v = public_data(&state, "main").await.unwrap().unwrap();
        assert_eq!(v["monitors"][0]["label"], "Toko");
        assert_eq!(v["monitors"][0]["days"].as_array().unwrap().len(), 90);
        assert!(!v.to_string().contains("shop.test"), "no targets on the public page");
        assert!(public_data(&state, "nope").await.unwrap().is_none());
    }

    #[test]
    fn routes_merge_without_conflicts() {
        // axum panics on a duplicate path when the router is built: build the whole API like `serve` does
        let _ = crate::routes::api();
    }

    #[test]
    fn wib_days() {
        // 2026-12-05 17:30 UTC = 2026-12-06 00:30 WIB
        let t = chrono::NaiveDate::from_ymd_opt(2026, 12, 5).unwrap().and_hms_opt(17, 30, 0).unwrap().and_utc().timestamp();
        assert_eq!(wib_day(t), "2026-12-06");
    }
}
