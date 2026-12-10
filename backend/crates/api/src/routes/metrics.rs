//! Metrics history (host, containers) and traffic statistics per site.
//!
//! Collected every minute: the host sample from the stats hub and traffic from the agent (`TrafficCollect` parses
//! the nginx access logs since the last call). Containers come from the Docker monitor (docker_monitor.rs: every
//! 5 s, written here per minute, rolled into 15-minute averages after 24 h).
//! Kept: host 30 days, containers 24 h per minute + 30 days per 15 minutes, traffic per minute 30 days (then per
//! day, kept a year), top lists 90 days (top 10 per kind up to a year), visitor hashes until their day is over.
use crate::auth::{CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/metrics/host", get(host))
        .route("/api/metrics/containers", get(containers))
        .route("/api/metrics/containers/{name}", get(container))
        .route("/api/metrics/stacks/{name}", get(stack))
        .route("/api/metrics/traffic", get(traffic_overview))
        .route("/api/websites/{id}/traffic", get(website_traffic))
        .route("/api/proxies/{id}/traffic", get(proxy_traffic))
}

const MAX_POINTS: i64 = 360;
const TOP_KEEP_TODAY: i64 = 500;
const TOP_KEEP: i64 = 50;
/// older than 90 days: only the top 10 per kind; older than a year: gone
const TOP_KEEP_OLD: i64 = 10;
/// agent field → traffic_top kind
pub const TOP_KINDS: [(&str, &str); 9] = [
    ("paths", "path"),
    ("ips", "ip"),
    ("statuses", "status"),
    ("user_agents", "ua"),
    ("referrers", "referrer"),
    ("countries", "country"),
    ("bots", "bot"),
    ("methods", "method"),
    ("exts", "ext"),
];

/// Range name → seconds.
pub fn range_secs(r: Option<&str>) -> AppResult<i64> {
    Ok(match r.unwrap_or("24h") {
        "1h" => 3600,
        "6h" => 6 * 3600,
        "24h" => 86400,
        "7d" => 7 * 86400,
        "30d" => 30 * 86400,
        _ => return Err(AppError::bad("range: 1h, 6h, 24h, 7d or 30d.")),
    })
}

/// Bucket width (seconds, whole minutes) so a range gives at most 360 points.
pub fn bucket_for(range: i64) -> i64 {
    let per = (range + MAX_POINTS - 1) / MAX_POINTS;
    let minutes = (per + 59) / 60;
    minutes.max(1) * 60
}

#[derive(Deserialize)]
struct RangeQ {
    range: Option<String>,
}

fn now_minute() -> i64 {
    let n = crate::util::now();
    n - n % 60
}

// ---------------------------------------------------------------- collection

pub fn spawn(state: AppState) {
    crate::routes::docker::monitor::spawn(state.clone());
    tokio::spawn(collect(state));
}

/// `usage_usec` of a cgroup v2 cpu.stat file.
pub fn parse_cpu_stat(text: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix("usage_usec ").and_then(|v| v.trim().parse().ok()))
}

/// CPU % (100 = one core) from two usage readings.
pub fn cpu_pct(prev_usec: u64, cur_usec: u64, wall: Duration) -> f64 {
    let w = wall.as_micros() as f64;
    if w <= 0.0 || cur_usec < prev_usec {
        return 0.0;
    }
    ((cur_usec - prev_usec) as f64 / w * 100.0 * 10.0).round() / 10.0
}

async fn collect(state: AppState) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    let mut last_rollup = 0i64;
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let t = now_minute();
        host_sample(&state, t).await;
        if let Err(e) = traffic(&state).await {
            tracing::debug!("traffic: {e}");
        }
        if crate::util::now() - last_rollup > 3600 {
            last_rollup = crate::util::now();
            if let Err(e) = rollup(&state).await {
                tracing::warn!("metrics rollup: {e}");
            }
        }
    }
}

async fn host_sample(state: &AppState, t: i64) {
    let s = state.stats.latest();
    if s.time == 0 {
        return;
    }
    let disk_pct = s.disks.iter().map(|d| d.pct).fold(0.0, f64::max);
    let _ = sqlx::query(
        "INSERT OR REPLACE INTO metrics_host (t, cpu, mem_pct, mem_used, load1, net_rx, net_tx, disk_read, disk_write, disk_pct) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(t)
    .bind(s.cpu.pct)
    .bind(s.mem.pct)
    .bind(s.mem.used as i64)
    .bind(s.load[0])
    .bind(s.net.rx_rate)
    .bind(s.net.tx_rate)
    .bind(s.disk_io.read_rate)
    .bind(s.disk_io.write_rate)
    .bind(disk_pct)
    .execute(&state.db)
    .await;
}

/// Merge the agent's per-site counters into the tables.
async fn traffic(state: &AppState) -> AppResult<()> {
    let v = state.agent.call("metrics", Op::TrafficCollect).await?;
    store_traffic(state, &v).await
}

/// Store one `TrafficCollect` answer.
pub(crate) async fn store_traffic(state: &AppState, v: &Value) -> AppResult<()> {
    let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let Some(sites) = v["sites"].as_object() else { return Ok(()) };
    let mut tx = state.db.begin().await?;
    for (site, data) in sites {
        for m in data["minutes"].as_array().cloned().unwrap_or_default() {
            let n = |k: &str| m[k].as_i64().unwrap_or(0);
            let t = n("t") - n("t") % 60;
            // p95 of a minute split across two calls: keep the larger one (an approximation)
            sqlx::query(
                "INSERT INTO traffic_minute (site, t, requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, rt_count, rt_sum_ms, rt_p95_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(site, t) DO UPDATE SET requests = requests + excluded.requests, bytes = bytes + excluded.bytes,
                 s2xx = s2xx + excluded.s2xx, s3xx = s3xx + excluded.s3xx, s4xx = s4xx + excluded.s4xx, s5xx = s5xx + excluded.s5xx,
                 bots = bots + excluded.bots, rt_count = rt_count + excluded.rt_count, rt_sum_ms = rt_sum_ms + excluded.rt_sum_ms,
                 rt_p95_ms = CASE WHEN rt_p95_ms IS NULL THEN excluded.rt_p95_ms WHEN excluded.rt_p95_ms IS NULL THEN rt_p95_ms ELSE MAX(rt_p95_ms, excluded.rt_p95_ms) END",
            )
            .bind(site)
            .bind(t)
            .bind(n("requests"))
            .bind(n("bytes"))
            .bind(n("s2xx"))
            .bind(n("s3xx"))
            .bind(n("s4xx"))
            .bind(n("s5xx"))
            .bind(n("bots"))
            .bind(n("rt_count"))
            .bind(n("rt_sum_ms"))
            .bind(m["rt_p95_ms"].as_i64())
            .execute(&mut *tx)
            .await?;
        }
        // today's visitor hashes (the agent only sends hashes of the current UTC day)
        if let Some(days) = data["uniques"].as_object() {
            for (d, hashes) in days {
                for h in hashes.as_array().cloned().unwrap_or_default() {
                    let Some(h) = h.as_str() else { continue };
                    if h.len() != 16 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                        continue;
                    }
                    sqlx::query("INSERT OR IGNORE INTO traffic_uniques (site, day, h) VALUES (?, ?, ?)").bind(site).bind(d).bind(h).execute(&mut *tx).await?;
                }
            }
        }
        for (field, kind) in TOP_KINDS {
            let Some(map) = data[field].as_object() else { continue };
            for (key, count) in map {
                let key: String = key.chars().take(500).collect();
                sqlx::query("INSERT INTO traffic_top (site, day, kind, key, count) VALUES (?, ?, ?, ?, ?) ON CONFLICT(site, day, kind, key) DO UPDATE SET count = count + excluded.count")
                    .bind(site)
                    .bind(&day)
                    .bind(kind)
                    .bind(&key)
                    .bind(count.as_i64().unwrap_or(0))
                    .execute(&mut *tx)
                    .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Request-weighted 95th percentile of per-minute p95 values: (p95, requests with a response time).
pub fn weighted_p95(mut v: Vec<(i64, i64)>) -> Option<i64> {
    v.retain(|(_, n)| *n > 0);
    let total: i64 = v.iter().map(|(_, n)| n).sum();
    if total == 0 {
        return None;
    }
    v.sort_by_key(|(p, _)| *p);
    let need = (total as f64 * 0.95).ceil() as i64;
    let mut acc = 0;
    for (p, n) in &v {
        acc += n;
        if acc >= need {
            return Some(*p);
        }
    }
    v.last().map(|(p, _)| *p)
}

/// Hourly: roll old minutes into days, count finished days' visitors, trim top lists, prune old rows.
pub(crate) async fn rollup(state: &AppState) -> AppResult<()> {
    let now = crate::util::now();
    let cutoff = now - 30 * 86400;
    let mut tx = state.db.begin().await?;
    // p95 per site/day from the minutes that leave
    let mins: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT site, date(t, 'unixepoch'), rt_p95_ms, rt_count FROM traffic_minute WHERE t < ? AND rt_p95_ms IS NOT NULL",
    )
    .bind(cutoff)
    .fetch_all(&mut *tx)
    .await?;
    let mut p95s: HashMap<(String, String), Vec<(i64, i64)>> = HashMap::new();
    for (site, day, p, n) in mins {
        p95s.entry((site, day)).or_default().push((p, n));
    }
    sqlx::query(
        "INSERT INTO traffic_daily (site, day, requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, rt_count, rt_sum_ms)
         SELECT site, date(t, 'unixepoch'), SUM(requests), SUM(bytes), SUM(s2xx), SUM(s3xx), SUM(s4xx), SUM(s5xx), SUM(bots), SUM(rt_count), SUM(rt_sum_ms)
         FROM traffic_minute WHERE t < ? GROUP BY site, date(t, 'unixepoch')
         ON CONFLICT(site, day) DO UPDATE SET requests = requests + excluded.requests, bytes = bytes + excluded.bytes,
         s2xx = s2xx + excluded.s2xx, s3xx = s3xx + excluded.s3xx, s4xx = s4xx + excluded.s4xx, s5xx = s5xx + excluded.s5xx,
         bots = bots + excluded.bots, rt_count = rt_count + excluded.rt_count, rt_sum_ms = rt_sum_ms + excluded.rt_sum_ms",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    for ((site, day), v) in p95s {
        if let Some(p) = weighted_p95(v) {
            sqlx::query("UPDATE traffic_daily SET rt_p95_ms = MAX(COALESCE(rt_p95_ms, 0), ?) WHERE site = ? AND day = ?").bind(p).bind(&site).bind(&day).execute(&mut *tx).await?;
        }
    }
    sqlx::query("DELETE FROM traffic_minute WHERE t < ?").bind(cutoff).execute(&mut *tx).await?;
    tx.commit().await?;
    // finished days: count the visitors, then forget the hashes
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO traffic_uniques_daily (site, day, uniques) SELECT site, day, COUNT(*) FROM traffic_uniques WHERE day < ? GROUP BY site, day
         ON CONFLICT(site, day) DO UPDATE SET uniques = uniques + excluded.uniques",
    )
    .bind(&today)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM traffic_uniques WHERE day < ?").bind(&today).execute(&mut *tx).await?;
    tx.commit().await?;
    let year_ago = day_of(now - 365 * 86400);
    sqlx::query("DELETE FROM traffic_daily WHERE day < ?").bind(&year_ago).execute(&state.db).await?;
    sqlx::query("DELETE FROM traffic_uniques_daily WHERE day < ?").bind(&year_ago).execute(&state.db).await?;
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    // trim: today keeps a longer tail (counts still grow), older days the top 50
    sqlx::query(
        "DELETE FROM traffic_top WHERE rowid IN (SELECT rowid FROM (SELECT rowid, day, ROW_NUMBER() OVER (PARTITION BY site, day, kind ORDER BY count DESC) AS rn FROM traffic_top)
         WHERE (day = ?1 AND rn > ?2) OR (day <> ?1 AND rn > ?3))",
    )
    .bind(&today)
    .bind(TOP_KEEP_TODAY)
    .bind(TOP_KEEP)
    .execute(&state.db)
    .await?;
    let old_day = chrono::DateTime::from_timestamp(now - 90 * 86400, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
    // older than 90 days: the top 10 per kind; older than a year: nothing
    sqlx::query(
        "DELETE FROM traffic_top WHERE rowid IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (PARTITION BY site, day, kind ORDER BY count DESC) AS rn FROM traffic_top WHERE day < ?1)
         WHERE rn > ?2)",
    )
    .bind(&old_day)
    .bind(TOP_KEEP_OLD)
    .execute(&state.db)
    .await?;
    sqlx::query("DELETE FROM traffic_top WHERE day < ?").bind(&year_ago).execute(&state.db).await?;
    sqlx::query("DELETE FROM metrics_host WHERE t < ?").bind(cutoff).execute(&state.db).await?;
    Ok(())
}

// ---------------------------------------------------------------- routes

async fn host(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let range = range_secs(q.range.as_deref())?;
    let b = bucket_for(range);
    let rows: Vec<(i64, f64, f64, f64, f64, f64, f64, f64, f64)> = sqlx::query_as(
        "SELECT (t / ?1) * ?1 AS bt, AVG(cpu), AVG(mem_pct), AVG(load1), AVG(net_rx), AVG(net_tx), AVG(disk_read), AVG(disk_write), MAX(disk_pct)
         FROM metrics_host WHERE t >= ?2 GROUP BY bt ORDER BY bt",
    )
    .bind(b)
    .bind(now_minute() - range)
    .fetch_all(&state.db)
    .await?;
    let r1 = |x: f64| (x * 10.0).round() / 10.0;
    Ok(Json(json!({"bucket": b, "points": rows.into_iter().map(|r| json!({
        "t": r.0, "cpu": r1(r.1), "mem_pct": r1(r.2), "load1": (r.3 * 100.0).round() / 100.0, "net_rx": r.4.round(), "net_tx": r.5.round(),
        "disk_read": r.6.round(), "disk_write": r.7.round(), "disk_pct": r1(r.8),
    })).collect::<Vec<_>>()})))
}

async fn visible(state: &AppState, user: &CurrentUser) -> Option<std::collections::HashSet<String>> {
    if user.is_admin() {
        None
    } else {
        Some(crate::routes::docker::viewable(state, user).await.into_keys().collect())
    }
}

async fn containers(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let rows: Vec<(String, i64, f64, i64)> =
        sqlx::query_as("SELECT name, t, cpu, mem FROM metrics_container WHERE t = (SELECT MAX(t) FROM metrics_container) ORDER BY name").fetch_all(&state.db).await?;
    let allowed = visible(&state, &user).await;
    let list: Vec<Value> = rows
        .into_iter()
        .filter(|r| allowed.as_ref().is_none_or(|a| a.contains(&r.0)))
        .map(|r| json!({"name": r.0, "t": r.1, "cpu": r.2, "mem": r.3}))
        .collect();
    Ok(Json(json!({"containers": list})))
}

/// Container history: per-minute rows for the last 24 h, 15-minute averages before (the union is bucketed so a
/// range gives at most 360 points). `stack`: the rows of a compose stack summed per timestamp.
const CONTAINER_UNION: &str = "SELECT name, t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx, stack FROM metrics_container
     UNION ALL SELECT name, t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx, stack FROM metrics_container_15m";

type HistRow = (i64, f64, f64, Option<f64>, Option<f64>, Option<f64>, Option<f64>, Option<f64>);

fn history_json(b: i64, rows: Vec<HistRow>) -> Value {
    let r1 = |x: f64| (x * 10.0).round() / 10.0;
    let rnd = |x: Option<f64>| x.map(|v| v.round());
    json!({"bucket": b, "points": rows.into_iter().map(|r| json!({
        "t": r.0, "cpu": r1(r.1), "mem": r.2.round() as i64, "mem_limit": r.3.map(|v| v as i64),
        "disk_read": rnd(r.4), "disk_write": rnd(r.5), "net_rx": rnd(r.6), "net_tx": rnd(r.7),
    })).collect::<Vec<_>>()})
}

async fn container(State(state): State<AppState>, user: CurrentUser, Path(name): Path<String>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let name = name.trim_start_matches('/').to_string();
    if let Some(a) = visible(&state, &user).await {
        if !a.contains(&name) {
            return Err(AppError::not_found("Not found."));
        }
    }
    let range = range_secs(q.range.as_deref())?;
    let b = bucket_for(range);
    let rows = container_history(&state.db, &container_sql(), b, &name, now_minute() - range).await?;
    Ok(Json(history_json(b, rows)))
}

/// mem_limit is an INTEGER column: MAX keeps that type, so it is cast to the REAL of `HistRow` (without the cast
/// sqlx refused the row and every container with a memory limit answered 500).
fn container_sql() -> String {
    format!(
        "SELECT (t / ?1) * ?1 AS bt, AVG(cpu), AVG(mem), CAST(MAX(mem_limit) AS REAL), AVG(disk_read), AVG(disk_write), AVG(net_rx), AVG(net_tx)
         FROM ({CONTAINER_UNION}) WHERE name = ?2 AND t >= ?3 GROUP BY bt ORDER BY bt"
    )
}

fn stack_sql() -> String {
    format!(
        "SELECT (t / ?1) * ?1 AS bt, AVG(cpu), AVG(mem), CAST(MAX(mem_limit) AS REAL), AVG(disk_read), AVG(disk_write), AVG(net_rx), AVG(net_tx) FROM (
           SELECT t, SUM(cpu) AS cpu, SUM(mem) AS mem, SUM(mem_limit) AS mem_limit, SUM(disk_read) AS disk_read, SUM(disk_write) AS disk_write,
                  SUM(net_rx) AS net_rx, SUM(net_tx) AS net_tx
           FROM ({CONTAINER_UNION}) WHERE stack = ?2 AND t >= ?3 GROUP BY t
         ) GROUP BY bt ORDER BY bt"
    )
}

async fn container_history(db: &sqlx::SqlitePool, sql: &str, b: i64, key: &str, since: i64) -> AppResult<Vec<HistRow>> {
    // the SQL text is built from constants only
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql.to_string())).bind(b).bind(key).bind(since).fetch_all(db).await?)
}

async fn stack(State(state): State<AppState>, user: CurrentUser, Path(name): Path<String>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    if !user.is_admin() {
        let row: Option<(i64, i64)> = sqlx::query_as("SELECT id, owner_id FROM docker_stacks WHERE name = ?").bind(&name).fetch_optional(&state.db).await?;
        let (id, owner) = row.ok_or_else(|| AppError::not_found("Not found."))?;
        crate::access::need_id(&state.db, &user, crate::access::Kind::Stack, id, owner, crate::access::act::DOCKER_VIEW).await?;
    }
    let range = range_secs(q.range.as_deref())?;
    let b = bucket_for(range);
    let rows = container_history(&state.db, &stack_sql(), b, &name, now_minute() - range).await?;
    Ok(Json(history_json(b, rows)))
}

pub(crate) fn day_of(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// Series, totals and top lists of one site (website or proxy name).
async fn site_traffic(state: &AppState, site: &str, range: i64) -> AppResult<Value> {
    let b = bucket_for(range);
    let since = now_minute() - range;
    let rows: Vec<(i64, i64, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT (t / ?1) * ?1 AS bt, SUM(requests), SUM(bytes), SUM(s2xx), SUM(s3xx), SUM(s4xx), SUM(s5xx) FROM traffic_minute WHERE site = ?2 AND t >= ?3 GROUP BY bt ORDER BY bt",
    )
    .bind(b)
    .bind(site)
    .bind(since)
    .fetch_all(&state.db)
    .await?;
    let mut totals = [0i64; 6];
    let series: Vec<Value> = rows
        .iter()
        .map(|r| {
            for (i, v) in [r.1, r.2, r.3, r.4, r.5, r.6].iter().enumerate() {
                totals[i] += v;
            }
            json!({"t": r.0, "requests": r.1, "bytes": r.2, "s2xx": r.3, "s3xx": r.4, "s4xx": r.5, "s5xx": r.6})
        })
        .collect();
    let first_day = day_of(since);
    let waf: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(count), 0) FROM waf_daily WHERE site = ? AND day >= ?").bind(site).bind(&first_day).fetch_one(&state.db).await?;
    let mut top = serde_json::Map::new();
    for (kind, key) in [("path", "paths"), ("ip", "ips"), ("status", "statuses"), ("ua", "user_agents")] {
        let list: Vec<(String, i64)> = sqlx::query_as("SELECT key, SUM(count) c FROM traffic_top WHERE site = ? AND kind = ? AND day >= ? GROUP BY key ORDER BY c DESC LIMIT 20")
            .bind(site)
            .bind(kind)
            .bind(&first_day)
            .fetch_all(&state.db)
            .await?;
        top.insert(key.into(), json!(list.into_iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>()));
    }
    Ok(json!({
        "bucket": b,
        "series": series,
        "totals": {"requests": totals[0], "bytes": totals[1], "s2xx": totals[2], "s3xx": totals[3], "s4xx": totals[4], "s5xx": totals[5], "waf_blocked": waf},
        "top": top,
    }))
}

async fn website_traffic(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (owner, name): (i64, String) = sqlx::query_as("SELECT owner_id, name FROM websites WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    crate::access::need_id(&state.db, &user, crate::access::Kind::Website, id, owner, crate::access::act::SITE_VIEW).await?;
    Ok(Json(site_traffic(&state, &name, range_secs(q.range.as_deref())?).await?))
}

async fn proxy_traffic(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (owner, name): (i64, String) = sqlx::query_as("SELECT owner_id, name FROM proxy_hosts WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    crate::access::need_id(&state.db, &user, crate::access::Kind::Proxy, id, owner, crate::access::act::PROXY_VIEW).await?;
    Ok(Json(site_traffic(&state, &name, range_secs(q.range.as_deref())?).await?))
}

async fn traffic_overview(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    let range = range_secs(q.range.as_deref())?;
    let scope = user.list_scope(None);
    let mut sites: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT 'website', id, name FROM websites WHERE (?1 IS NULL OR owner_id = ?1) UNION ALL SELECT 'proxy', id, name FROM proxy_hosts WHERE (?1 IS NULL OR owner_id = ?1)",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await?;
    // sites and proxies shared with the caller
    for (kind, table) in [(crate::access::Kind::Website, "websites"), (crate::access::Kind::Proxy, "proxy_hosts")] {
        for id in crate::access::shared_ids(&state.db, &user, kind).await?.into_keys() {
            let sql = format!("SELECT '{}', id, name FROM {table} WHERE id = ?", if table == "websites" { "website" } else { "proxy" });
            // the SQL text is built from constants only
            if let Some(r) = sqlx::query_as::<_, (String, i64, String)>(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(&state.db).await? {
                if !sites.iter().any(|x| x.0 == r.0 && x.1 == r.1) {
                    sites.push(r);
                }
            }
        }
    }
    let sums: Vec<(String, i64, i64, i64)> = sqlx::query_as("SELECT site, SUM(requests), SUM(bytes), SUM(s5xx) FROM traffic_minute WHERE t >= ? GROUP BY site").bind(now_minute() - range).fetch_all(&state.db).await?;
    let by: HashMap<String, (i64, i64, i64)> = sums.into_iter().map(|(s, r, b, e)| (s, (r, b, e))).collect();
    let mut out: Vec<Value> = sites
        .into_iter()
        .map(|(kind, id, name)| {
            let (r, b, e) = by.get(&name).copied().unwrap_or_default();
            json!({"site": name, "kind": kind, "id": id, "requests": r, "bytes": b, "s5xx": e})
        })
        .collect();
    out.sort_by(|a, b| b["requests"].as_i64().cmp(&a["requests"].as_i64()));
    Ok(Json(json!({"sites": out})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets() {
        assert_eq!(bucket_for(3600), 60);
        assert_eq!(bucket_for(86400), 240);
        assert!(86400 / bucket_for(86400) <= MAX_POINTS);
        assert!(30 * 86400 / bucket_for(30 * 86400) <= MAX_POINTS);
        assert_eq!(bucket_for(30 * 86400) % 60, 0);
        assert!(range_secs(Some("2h")).is_err());
        assert_eq!(range_secs(None).unwrap(), 86400);
    }

    /// The history queries against the real schema, with a memory limit (an INTEGER) in the rows.
    #[tokio::test]
    async fn container_history_types() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for (t, mem) in [(600_i64, 100_i64), (660, 300)] {
            sqlx::query("INSERT INTO metrics_container (name, t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx, stack) VALUES ('app-1', ?, 1.5, ?, 536870912, 10, 20, 30, 40, 'shop')")
                .bind(t)
                .bind(mem)
                .execute(&pool)
                .await
                .unwrap();
        }
        let rows = container_history(&pool, &container_sql(), 3600, "app-1", 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].0, rows[0].2, rows[0].3), (0, 200.0, Some(536870912.0)));
        let v = history_json(3600, rows);
        assert_eq!(v["points"][0]["mem_limit"], 536870912);
        let rows = container_history(&pool, &stack_sql(), 3600, "shop", 0).await.unwrap();
        assert_eq!(rows[0].3, Some(536870912.0));
        // no limit: NULL stays None
        sqlx::query("INSERT INTO metrics_container (name, t, cpu, mem, stack) VALUES ('free', 600, 1.0, 5, NULL)").execute(&pool).await.unwrap();
        assert_eq!(container_history(&pool, &container_sql(), 3600, "free", 0).await.unwrap()[0].3, None);
    }

    #[test]
    fn cgroup() {
        assert_eq!(parse_cpu_stat("usage_usec 123456\nuser_usec 1\n"), Some(123456));
        assert_eq!(parse_cpu_stat("nothing"), None);
        assert_eq!(cpu_pct(1_000_000, 1_500_000, Duration::from_secs(1)), 50.0);
        assert_eq!(cpu_pct(5, 1, Duration::from_secs(1)), 0.0);
    }
}
