//! Database server tuning, status and slow queries (admin; docs/API.md "Database tuning, remote access & users").
//! The agent owns the drop-in file, validation, restarts and the 01:00 schedule; the API reads the running values,
//! applies dynamic ones live (`SET GLOBAL`; PostgreSQL is reloaded by the agent) and computes the advice.
use super::access::{mariadb, proto_engine, EngineQ};
use super::engine::{self, Engine};
use crate::auth::{audit, client_ip, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::dbtune::{self as dt, Kind};
use cockpit_proto::{DbEngine, DbRestartWhen, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/databases/tuning", get(get_tuning).put(put_tuning))
        .route("/api/databases/tuning/raw", get(get_raw).put(put_raw))
        .route("/api/databases/restart", post(restart).delete(cancel_restart))
        .route("/api/databases/status", get(status))
        .route("/api/databases/slow-log", get(slow_log))
}

fn ip(h: &HeaderMap) -> String {
    client_ip(h, None)
}

fn admin(user: &CurrentUser) -> AppResult<()> {
    user.require_admin()?;
    if user.viewed_by.is_some() {
        return Err(AppError::forbidden("Read-only view."));
    }
    Ok(())
}

pub fn server_ram_mb() -> u64 {
    let t = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    t.lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .unwrap_or(1024)
}

pub fn server_cpus() -> u64 {
    std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1)
}

fn parse_restart(s: &str) -> AppResult<DbRestartWhen> {
    match s {
        "none" | "" => Ok(DbRestartWhen::None),
        "now" => Ok(DbRestartWhen::Now),
        "schedule" => Ok(DbRestartWhen::Schedule),
        _ => Err(AppError::bad("restart: none, now or schedule.")),
    }
}

/// Running values of the curated settings, in the notation of the drop-in. None when the server is unreachable.
async fn running(e: Engine) -> Option<HashMap<String, String>> {
    let keys: Vec<String> = dt::settings(proto_engine(e)).iter().map(|s| s.key.to_string()).collect();
    let mut out = HashMap::new();
    match e {
        Engine::Mariadb => {
            let pool = engine::mysql_admin().await.ok()?;
            let rows: Vec<(String, String)> =
                sqlx::query_as("SELECT CAST(LOWER(VARIABLE_NAME) AS CHAR), CAST(COALESCE(VARIABLE_VALUE, '') AS CHAR) FROM information_schema.GLOBAL_VARIABLES").fetch_all(pool).await.ok()?;
            for (k, v) in rows {
                if keys.contains(&k) {
                    out.insert(k.clone(), display_my(&k, &v));
                }
            }
        }
        Engine::Postgres => {
            let pool = engine::pg_admin().await.ok()?;
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT name::text, current_setting(name) FROM pg_settings WHERE name = ANY($1)").bind(&keys).fetch_all(pool).await.ok()?;
            out.extend(rows);
        }
    }
    Some(out)
}

/// MariaDB's variable value → drop-in notation (bytes → 128M, 1.000000 → 1).
pub fn display_my(key: &str, v: &str) -> String {
    match dt::setting(DbEngine::Mariadb, key).map(|s| s.kind) {
        Some(Kind::Size) => v.parse::<i64>().map(dt::human_size_my).unwrap_or_else(|_| v.to_string()),
        Some(Kind::Float) if v.contains('.') => v.trim_end_matches('0').trim_end_matches('.').to_string(),
        _ => v.to_string(),
    }
}

/// Non-dynamic settings whose configured value differs from the running one.
pub fn pending(e: DbEngine, configured: &BTreeMap<String, String>, running: &HashMap<String, String>) -> Vec<String> {
    let mut v = Vec::new();
    for s in dt::settings(e) {
        if s.dynamic {
            continue;
        }
        if let (Some(c), Some(r)) = (configured.get(s.key), running.get(s.key)) {
            if !dt::same_value(e, s.key, c, r) {
                v.push(s.key.to_string());
            }
        }
    }
    v
}

fn configured_of(agent: &Value) -> BTreeMap<String, String> {
    agent["values"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default()
}

async fn get_tuning(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let e = Engine::parse(&q.engine)?;
    let pe = proto_engine(e);
    let a = state.agent.call(&user.username, Op::DbTuneRead { engine: pe }).await?;
    let configured = configured_of(&a);
    let run = running(e).await;
    let (ram, cpus) = (server_ram_mb(), server_cpus());
    let profiles = dt::profiles(pe, ram, cpus);
    let rec = dt::recommended(ram);
    let rec_values = profiles.iter().find(|p| p.id == rec).map(|p| p.values.clone()).unwrap_or_default();
    let settings: Vec<Value> = dt::settings(pe)
        .iter()
        .map(|s| {
            json!({
                "key": s.key,
                "value": run.as_ref().and_then(|r| r.get(s.key)),
                "configured": configured.get(s.key),
                "default": s.default,
                "type": s.kind,
                "options": if s.options.is_empty() { Value::Null } else { json!(s.options) },
                "group": s.group,
                "dynamic": s.dynamic,
                "description": s.description,
                "recommended": rec_values.get(s.key),
                "min": s.min,
                "max": s.max,
            })
        })
        .collect();
    Ok(Json(json!({
        "engine": e.as_str(),
        "version": engine::version(e).await,
        "running": a["running"].as_bool().unwrap_or(false) && run.is_some(),
        "server": { "ram_mb": ram, "cpus": cpus },
        "profiles": profiles,
        "recommended": rec,
        "settings": settings,
        "restart_pending": run.as_ref().map(|r| pending(pe, &configured, r)).unwrap_or_default(),
        "scheduled_restart": a["scheduled_restart"],
        "dropin_path": a["dropin_path"],
        "service": a["service"],
    })))
}

#[derive(Deserialize)]
struct TuneBody {
    #[serde(default = "mariadb")]
    engine: String,
    values: BTreeMap<String, Value>,
    #[serde(default)]
    restart: String,
}

fn value_text(v: &Value) -> AppResult<Option<String>> {
    Ok(match v {
        Value::Null => None,
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "ON" } else { "OFF" }.to_string()),
        _ => return Err(AppError::bad("Values: text, numbers, true/false or null.")),
    })
}

/// SET GLOBAL the dynamic MariaDB keys; (applied, failed).
async fn set_live(values: &BTreeMap<String, Option<String>>) -> (Vec<String>, Vec<String>) {
    let (mut ok, mut no) = (Vec::new(), Vec::new());
    for (k, v) in values {
        let s = dt::setting(DbEngine::Mariadb, k);
        match (s, v) {
            (Some(s), Some(v)) if s.dynamic => match dt::set_global_literal(k, v) {
                Some(lit) => {
                    if engine::admin_exec(Engine::Mariadb, &format!("SET GLOBAL {} = {lit}", s.key)).await.is_ok() {
                        ok.push(s.key.to_string());
                    } else {
                        no.push(s.key.to_string());
                    }
                }
                None => no.push(k.clone()),
            },
            _ => no.push(k.clone()),
        }
    }
    (ok, no)
}

async fn put_tuning(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<TuneBody>) -> AppResult<Json<Value>> {
    admin(&user)?;
    let e = Engine::parse(&b.engine)?;
    let pe = proto_engine(e);
    let restart = parse_restart(&b.restart)?;
    let mut values: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in &b.values {
        let s = dt::setting(pe, k).ok_or_else(|| AppError::bad(format!("\"{k}\" is not a setting the panel manages.")))?;
        let v = match value_text(v)? {
            Some(t) => Some(dt::check_value(pe, k, &t).map_err(AppError::bad)?),
            None => None,
        };
        values.insert(s.key.to_string(), v);
    }
    if values.is_empty() {
        return Err(AppError::bad("Nothing to change."));
    }
    let r = state.agent.call(&user.username, Op::DbTuneSet { engine: pe, values: values.clone(), restart }).await?;
    let restarted = r["restarted"].as_bool().unwrap_or(false);
    let (applied_live, needs_restart): (Vec<String>, Vec<String>) = if restarted {
        (values.keys().cloned().collect(), vec![])
    } else {
        match e {
            Engine::Mariadb => set_live(&values).await,
            Engine::Postgres => {
                let (a, n): (Vec<_>, Vec<_>) = values.keys().partition(|k| dt::setting(pe, k).is_some_and(|s| s.dynamic));
                (a.into_iter().cloned().collect(), n.into_iter().cloned().collect())
            }
        }
    };
    let detail = format!("{} {} restart={}", e.as_str(), values.keys().cloned().collect::<Vec<_>>().join(","), b.restart);
    audit(&state, Some(&user), "database.tuning", e.as_str(), &detail, &ip(&headers)).await;
    Ok(Json(json!({ "applied_live": applied_live, "needs_restart": needs_restart, "restarted": restarted, "scheduled_at": r["scheduled_at"] })))
}

async fn get_raw(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let e = Engine::parse(&q.engine)?;
    let a = state.agent.call(&user.username, Op::DbTuneRead { engine: proto_engine(e) }).await?;
    Ok(Json(json!({ "engine": e.as_str(), "path": a["dropin_path"], "content": a["content"] })))
}

#[derive(Deserialize)]
struct RawBody {
    #[serde(default = "mariadb")]
    engine: String,
    content: String,
    #[serde(default)]
    restart: String,
}

async fn put_raw(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<RawBody>) -> AppResult<Json<Value>> {
    admin(&user)?;
    let e = Engine::parse(&b.engine)?;
    let pe = proto_engine(e);
    let restart = parse_restart(&b.restart)?;
    dt::check_raw(pe, &b.content).map_err(AppError::bad)?;
    let before = configured_of(&state.agent.call(&user.username, Op::DbTuneRead { engine: pe }).await?);
    let r = state.agent.call(&user.username, Op::DbTuneRaw { engine: pe, content: b.content.clone(), restart }).await?;
    let after = configured_of(&r);
    let restarted = r["restarted"].as_bool().unwrap_or(false);
    if !restarted && e == Engine::Mariadb {
        // curated dynamic settings whose value changed: live too
        let changed: BTreeMap<String, Option<String>> = after
            .iter()
            .filter(|(k, v)| dt::setting(pe, k).is_some_and(|s| s.dynamic) && before.get(*k) != Some(*v) && dt::check_value(pe, k, v).is_ok())
            .map(|(k, v)| (k.clone(), Some(v.clone())))
            .collect();
        set_live(&changed).await;
    }
    let run = running(e).await.unwrap_or_default();
    audit(&state, Some(&user), "database.tuning.raw", e.as_str(), &format!("restart={}", b.restart), &ip(&headers)).await;
    Ok(Json(json!({ "restarted": restarted, "scheduled_at": r["scheduled_at"], "restart_pending": pending(pe, &after, &run), "content": r["content"] })))
}

#[derive(Deserialize)]
struct RestartBody {
    #[serde(default = "mariadb")]
    engine: String,
    when: String,
}

async fn restart(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<RestartBody>) -> AppResult<Json<Value>> {
    admin(&user)?;
    let e = Engine::parse(&b.engine)?;
    let when = match b.when.as_str() {
        "now" => DbRestartWhen::Now,
        "schedule" => DbRestartWhen::Schedule,
        _ => return Err(AppError::bad("when: now or schedule.")),
    };
    let r = state.agent.call(&user.username, Op::DbRestart { engine: proto_engine(e), when }).await?;
    audit(&state, Some(&user), "database.restart", e.as_str(), &b.when, &ip(&headers)).await;
    Ok(Json(r))
}

async fn cancel_restart(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    admin(&user)?;
    let e = Engine::parse(&q.engine)?;
    let r = state.agent.call(&user.username, Op::DbRestart { engine: proto_engine(e), when: DbRestartWhen::Cancel }).await?;
    audit(&state, Some(&user), "database.restart", e.as_str(), "cancel", &ip(&headers)).await;
    Ok(Json(r))
}

// ---------------------------------------------------------------- status + advice

fn num(m: &HashMap<String, f64>, k: &str) -> f64 {
    m.get(k).copied().unwrap_or(0.0)
}

fn pct(a: f64, b: f64) -> Option<f64> {
    (b > 0.0).then(|| (a / b * 1000.0).round() / 10.0)
}

fn tip(level: &str, key: Option<&str>, message: String, suggestion: &str) -> Value {
    json!({ "level": level, "key": key, "message": message, "suggestion": suggestion })
}

/// MariaDB advice from SHOW GLOBAL STATUS (`st`, lower-case names) and variables.
pub fn advise_my(st: &HashMap<String, f64>, vars: &HashMap<String, String>, ram_bytes: f64) -> Vec<Value> {
    let mut out = Vec::new();
    let uptime = num(st, "uptime");
    let reads = num(st, "innodb_buffer_pool_reads");
    let req = num(st, "innodb_buffer_pool_read_requests");
    if req > 100_000.0 {
        let hit = 100.0 - reads / req * 100.0;
        if hit < 99.0 {
            out.push(tip("warn", Some("innodb_buffer_pool_size"), format!("InnoDB buffer pool hit rate is {hit:.1}%: data is read from disk often."), "Raise innodb_buffer_pool_size if the server has free RAM."));
        }
    }
    let bp: f64 = vars.get("innodb_buffer_pool_size").and_then(|v| v.parse().ok()).unwrap_or(0.0);
    if ram_bytes > 0.0 && bp > ram_bytes * 0.8 {
        out.push(tip("warn", Some("innodb_buffer_pool_size"), "The buffer pool is larger than 80% of the server's RAM.".into(), "Lower it: the web sites, PHP and mail need memory too."));
    }
    let max_conn: f64 = vars.get("max_connections").and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let used = num(st, "max_used_connections");
    if max_conn > 0.0 && used >= max_conn * 0.85 {
        out.push(tip("warn", Some("max_connections"), format!("Up to {used} of {max_conn} connections were used."), "Raise max_connections, or lower wait_timeout so idle connections close sooner."));
    }
    if num(st, "connection_errors_max_connections") > 0.0 {
        out.push(tip("warn", Some("max_connections"), format!("{} connections were refused: max_connections was reached.", num(st, "connection_errors_max_connections")), "Raise max_connections."));
    }
    let tmp = num(st, "created_tmp_tables");
    let tmp_disk = num(st, "created_tmp_disk_tables");
    if tmp > 1000.0 && tmp_disk / tmp > 0.25 {
        out.push(tip("warn", Some("tmp_table_size"), format!("{:.0}% of temporary tables went to disk.", tmp_disk / tmp * 100.0), "Raise tmp_table_size and max_heap_table_size together (or add indexes)."));
    }
    let toc: f64 = vars.get("table_open_cache").and_then(|v| v.parse().ok()).unwrap_or(0.0);
    if uptime > 3600.0 && num(st, "opened_tables") / uptime > 1.0 && num(st, "open_tables") >= toc * 0.95 {
        out.push(tip("info", Some("table_open_cache"), "Tables are opened again and again: the table cache is full.".into(), "Raise table_open_cache."));
    }
    let conns = num(st, "connections");
    if conns > 1000.0 && num(st, "threads_created") / conns > 0.1 {
        out.push(tip("info", Some("thread_cache_size"), "Many connections create a new thread.".into(), "Raise thread_cache_size."));
    }
    if vars.get("slow_query_log").map(|v| v.eq_ignore_ascii_case("OFF")).unwrap_or(false) {
        out.push(tip("info", Some("slow_query_log"), "The slow query log is off.".into(), "Turn it on to find the queries that slow your sites down."));
    }
    if vars.get("query_cache_type").map(|v| v.eq_ignore_ascii_case("ON")).unwrap_or(false) {
        out.push(tip("info", Some("query_cache_type"), "The query cache is on.".into(), "It serializes writes; most busy sites are faster with it OFF."));
    }
    out
}

/// PostgreSQL advice.
pub fn advise_pg(hit: Option<f64>, used: f64, max: f64, deadlocks: f64, slow_ms: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(h) = hit {
        if h < 99.0 {
            out.push(tip("warn", Some("shared_buffers"), format!("Cache hit rate is {h:.1}%."), "Raise shared_buffers (and effective_cache_size) if RAM allows."));
        }
    }
    if max > 0.0 && used >= max * 0.85 {
        out.push(tip("warn", Some("max_connections"), format!("{used} of {max} connections are in use."), "Raise max_connections or put a pooler in front."));
    }
    if deadlocks > 0.0 {
        out.push(tip("info", None, format!("{deadlocks} deadlocks since the statistics were reset."), "Check the application's transaction order."));
    }
    if slow_ms.trim() == "-1" {
        out.push(tip("info", Some("log_min_duration_statement"), "Slow statements are not logged.".into(), "Set log_min_duration_statement (e.g. 2s)."));
    }
    out
}

async fn status(State(_state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let e = Engine::parse(&q.engine)?;
    let err = |x: sqlx::Error| AppError::internal(format!("Database: {x}"));
    match e {
        Engine::Mariadb => {
            let pool = engine::mysql_admin().await?;
            let st: HashMap<String, f64> = sqlx::query_as::<_, (String, String)>("SELECT CAST(LOWER(VARIABLE_NAME) AS CHAR), CAST(VARIABLE_VALUE AS CHAR) FROM information_schema.GLOBAL_STATUS")
                .fetch_all(pool)
                .await
                .map_err(err)?
                .into_iter()
                .filter_map(|(k, v)| v.parse::<f64>().ok().map(|n| (k, n)))
                .collect();
            let vars: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
                "SELECT CAST(LOWER(VARIABLE_NAME) AS CHAR), CAST(COALESCE(VARIABLE_VALUE, '') AS CHAR) FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME IN ('MAX_CONNECTIONS', 'INNODB_BUFFER_POOL_SIZE', 'TABLE_OPEN_CACHE', 'SLOW_QUERY_LOG', 'QUERY_CACHE_TYPE', 'VERSION')",
            )
            .fetch_all(pool)
            .await
            .map_err(err)?
            .into_iter()
            .collect();
            let uptime = num(&st, "uptime");
            let total = num(&st, "innodb_buffer_pool_pages_total");
            let free = num(&st, "innodb_buffer_pool_pages_free");
            let req = num(&st, "innodb_buffer_pool_read_requests");
            let ram = server_ram_mb() as f64 * 1024.0 * 1024.0;
            Ok(Json(json!({
                "engine": "mariadb",
                "version": vars.get("version"),
                "uptime_s": uptime as i64,
                "connections": {
                    "current": num(&st, "threads_connected") as i64,
                    "max_used": num(&st, "max_used_connections") as i64,
                    "max": vars.get("max_connections").and_then(|v| v.parse::<i64>().ok()),
                    "aborted_connects": num(&st, "aborted_connects") as i64,
                    "refused": num(&st, "connection_errors_max_connections") as i64,
                },
                "threads_running": num(&st, "threads_running") as i64,
                "qps": if uptime > 0.0 { (num(&st, "questions") / uptime * 100.0).round() / 100.0 } else { 0.0 },
                "slow_queries": num(&st, "slow_queries") as i64,
                "buffer_pool": {
                    "size_bytes": vars.get("innodb_buffer_pool_size").and_then(|v| v.parse::<i64>().ok()),
                    "used_pct": pct(total - free, total),
                    "hit_rate": if req > 0.0 { Some(((1.0 - num(&st, "innodb_buffer_pool_reads") / req) * 1000.0).round() / 10.0) } else { None },
                },
                "tmp_disk_pct": pct(num(&st, "created_tmp_disk_tables"), num(&st, "created_tmp_tables")),
                "open_tables_pct": pct(num(&st, "open_tables"), vars.get("table_open_cache").and_then(|v| v.parse().ok()).unwrap_or(0.0)),
                "cache_hit_rate": Value::Null,
                "deadlocks": num(&st, "innodb_deadlocks") as i64,
                "bytes_received": num(&st, "bytes_received") as i64,
                "bytes_sent": num(&st, "bytes_sent") as i64,
                "advice": advise_my(&st, &vars, ram),
            })))
        }
        Engine::Postgres => {
            let pool = engine::pg_admin().await?;
            let (uptime, version): (i64, String) =
                sqlx::query_as("SELECT EXTRACT(EPOCH FROM (now() - pg_postmaster_start_time()))::bigint, current_setting('server_version')").fetch_one(pool).await.map_err(err)?;
            let (conns, active): (i64, i64) =
                sqlx::query_as("SELECT COUNT(*), COUNT(*) FILTER (WHERE state = 'active') FROM pg_stat_activity WHERE backend_type = 'client backend'").fetch_one(pool).await.map_err(err)?;
            let max: i64 = sqlx::query_scalar::<_, String>("SHOW max_connections").fetch_one(pool).await.map_err(err)?.parse().unwrap_or(0);
            let (xacts, hit, read, deadlocks): (Option<i64>, Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(
                "SELECT SUM(xact_commit + xact_rollback)::bigint, SUM(blks_hit)::bigint, SUM(blks_read)::bigint, SUM(deadlocks)::bigint FROM pg_stat_database",
            )
            .fetch_one(pool)
            .await
            .map_err(err)?;
            let slow: String = sqlx::query_scalar("SHOW log_min_duration_statement").fetch_one(pool).await.unwrap_or_default();
            let (h, r) = (hit.unwrap_or(0) as f64, read.unwrap_or(0) as f64);
            let hit_rate = pct(h, h + r);
            Ok(Json(json!({
                "engine": "postgres",
                "version": version,
                "uptime_s": uptime,
                "connections": { "current": conns, "max_used": Value::Null, "max": max, "aborted_connects": Value::Null, "refused": Value::Null },
                "threads_running": active,
                "qps": if uptime > 0 { ((xacts.unwrap_or(0) as f64) / uptime as f64 * 100.0).round() / 100.0 } else { 0.0 },
                "slow_queries": Value::Null,
                "buffer_pool": Value::Null,
                "tmp_disk_pct": Value::Null,
                "open_tables_pct": Value::Null,
                "cache_hit_rate": hit_rate,
                "deadlocks": deadlocks.unwrap_or(0),
                "bytes_received": Value::Null,
                "bytes_sent": Value::Null,
                "advice": advise_pg(hit_rate, conns as f64, max as f64, deadlocks.unwrap_or(0) as f64, if slow.is_empty() { "-1" } else { &slow }),
            })))
        }
    }
}

#[derive(Deserialize)]
struct SlowQ {
    #[serde(default = "mariadb")]
    engine: String,
    #[serde(default = "hundred")]
    limit: u32,
}

fn hundred() -> u32 {
    100
}

async fn slow_log(State(state): State<AppState>, user: CurrentUser, Query(q): Query<SlowQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let e = Engine::parse(&q.engine)?;
    let limit = q.limit.clamp(1, 1000);
    let (enabled, path) = match e {
        Engine::Mariadb => {
            let (on, file, datadir): (String, String, String) = sqlx::query_as("SELECT CAST(@@slow_query_log AS CHAR), CAST(@@slow_query_log_file AS CHAR), CAST(@@datadir AS CHAR)")
                .fetch_one(engine::mysql_admin().await?)
                .await
                .map_err(|x| AppError::internal(x.to_string()))?;
            let path = if file.starts_with('/') { file } else { format!("{}/{file}", datadir.trim_end_matches('/')) };
            (on == "1" || on.eq_ignore_ascii_case("ON"), Some(path))
        }
        Engine::Postgres => {
            let v: String = sqlx::query_scalar("SHOW log_min_duration_statement").fetch_one(engine::pg_admin().await?).await.unwrap_or_else(|_| "-1".into());
            (v.trim() != "-1", None)
        }
    };
    if let Some(p) = &path {
        if !(p.starts_with("/var/lib/mysql/") || p.starts_with("/var/log/mysql/")) {
            return Ok(Json(json!({ "enabled": enabled, "path": p, "entries": [], "note": "The slow log is outside /var/lib/mysql and /var/log/mysql: the panel does not read it." })));
        }
    }
    let r = state.agent.call(&user.username, Op::DbSlowLog { engine: proto_engine(e), path: path.clone(), limit }).await?;
    Ok(Json(json!({ "enabled": enabled, "path": r["path"], "entries": r["entries"] })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_pending() {
        assert_eq!(display_my("innodb_buffer_pool_size", "134217728"), "128M");
        assert_eq!(display_my("long_query_time", "10.000000"), "10");
        assert_eq!(display_my("long_query_time", "0.500000"), "0.5");
        assert_eq!(display_my("max_connections", "151"), "151");
        let mut conf = BTreeMap::new();
        conf.insert("innodb_log_file_size".to_string(), "512M".to_string());
        conf.insert("max_connections".to_string(), "300".to_string()); // dynamic: never pending
        conf.insert("query_cache_type".to_string(), "OFF".to_string());
        let mut run = HashMap::new();
        run.insert("innodb_log_file_size".to_string(), "96M".to_string());
        run.insert("max_connections".to_string(), "151".to_string());
        run.insert("query_cache_type".to_string(), "OFF".to_string());
        assert_eq!(pending(DbEngine::Mariadb, &conf, &run), vec!["innodb_log_file_size"]);
    }

    #[test]
    fn advice() {
        let mut st = HashMap::new();
        st.insert("uptime".to_string(), 86400.0);
        st.insert("innodb_buffer_pool_reads".to_string(), 50_000.0);
        st.insert("innodb_buffer_pool_read_requests".to_string(), 1_000_000.0);
        st.insert("max_used_connections".to_string(), 150.0);
        st.insert("created_tmp_tables".to_string(), 10_000.0);
        st.insert("created_tmp_disk_tables".to_string(), 5_000.0);
        let mut vars = HashMap::new();
        vars.insert("max_connections".to_string(), "151".to_string());
        vars.insert("innodb_buffer_pool_size".to_string(), (7u64 << 30).to_string());
        vars.insert("slow_query_log".to_string(), "OFF".to_string());
        let a = advise_my(&st, &vars, 8.0 * 1024.0 * 1024.0 * 1024.0);
        let keys: Vec<&str> = a.iter().filter_map(|x| x["key"].as_str()).collect();
        assert!(keys.contains(&"innodb_buffer_pool_size"));
        assert!(keys.contains(&"max_connections"));
        assert!(keys.contains(&"tmp_table_size"));
        assert!(keys.contains(&"slow_query_log"));
        assert_eq!(a.iter().filter(|x| x["key"] == "innodb_buffer_pool_size").count(), 2); // hit rate + > 80% RAM
        assert!(advise_my(&HashMap::new(), &HashMap::new(), 0.0).is_empty());
        let p = advise_pg(Some(95.0), 90.0, 100.0, 2.0, "-1");
        assert_eq!(p.len(), 4);
        assert!(advise_pg(Some(99.9), 1.0, 100.0, 0.0, "2s").is_empty());
    }

    #[test]
    fn restart_words() {
        assert_eq!(parse_restart("").unwrap(), DbRestartWhen::None);
        assert_eq!(parse_restart("schedule").unwrap(), DbRestartWhen::Schedule);
        assert!(parse_restart("cancel").is_err());
        assert_eq!(value_text(&json!(true)).unwrap().as_deref(), Some("ON"));
        assert_eq!(value_text(&json!(256)).unwrap().as_deref(), Some("256"));
        assert_eq!(value_text(&Value::Null).unwrap(), None);
        assert!(value_text(&json!([1])).is_err());
    }
}
