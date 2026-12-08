//! Databases, phase 6 (docs/API.md "Database tuning, remote access & users"): remote sources of database users
//! (MariaDB: one extra account 'user'@'<ip or net/mask>' each, REQUIRE SSL, same password hash, grants, limits and
//! lock; PostgreSQL: hostssl lines in the cockpit block of pg_hba.conf), the firewall/TLS sync through the agent,
//! the privilege whitelist, sessions (processlist / pg_stat_activity) and KILL.
use super::engine::{self, Engine};
use super::UserRow;
use crate::auth::{audit, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cockpit_proto::dbtune::{self as dt, HbaEntry};
use cockpit_proto::{DbEngine, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::AssertSqlSafe;
use std::collections::{BTreeMap, HashSet};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/databases/privileges", get(privileges))
        .route("/api/databases/processes", get(processes))
        .route("/api/databases/processes/{id}", delete(kill))
        .route("/api/databases/remote", get(remote))
        .route("/api/databases/remote/ca.pem", get(ca_pem))
        .route("/api/database-users/{id}/hosts", post(add_host))
        .route("/api/database-users/{id}/hosts/{host}", delete(remove_host))
}

pub fn proto_engine(e: Engine) -> DbEngine {
    match e {
        Engine::Mariadb => DbEngine::Mariadb,
        Engine::Postgres => DbEngine::Postgres,
    }
}

#[derive(Deserialize)]
pub struct EngineQ {
    #[serde(default = "mariadb")]
    pub engine: String,
}

pub fn mariadb() -> String {
    "mariadb".into()
}

fn ip(h: &HeaderMap) -> String {
    crate::auth::client_ip(h, None)
}

// ---------------------------------------------------------------- pure helpers

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub max_user_connections: i64,
    #[serde(default)]
    pub max_queries_per_hour: i64,
    #[serde(default)]
    pub max_updates_per_hour: i64,
    #[serde(default)]
    pub max_connections_per_hour: i64,
}

impl Limits {
    pub fn check(&self) -> AppResult<()> {
        for n in [self.max_user_connections, self.max_queries_per_hour, self.max_updates_per_hour, self.max_connections_per_hour] {
            if !(0..=1_000_000).contains(&n) {
                return Err(AppError::bad("Limits: 0 (unlimited) to 1000000."));
            }
        }
        Ok(())
    }
    pub fn of(u: &UserRow) -> Limits {
        Limits {
            max_user_connections: u.max_user_connections,
            max_queries_per_hour: u.max_queries_per_hour,
            max_updates_per_hour: u.max_updates_per_hour,
            max_connections_per_hour: u.max_connections_per_hour,
        }
    }
}

pub fn my_limits_clause(l: &Limits) -> String {
    format!(
        "WITH MAX_USER_CONNECTIONS {} MAX_QUERIES_PER_HOUR {} MAX_UPDATES_PER_HOUR {} MAX_CONNECTIONS_PER_HOUR {}",
        l.max_user_connections, l.max_queries_per_hour, l.max_updates_per_hour, l.max_connections_per_hour
    )
}

/// The authentication part of `SHOW CREATE USER` ("IDENTIFIED BY PASSWORD '*…'" / "IDENTIFIED VIA … USING …").
pub fn my_auth_clause(show: &str) -> Option<String> {
    let start = show.find(" IDENTIFIED ")? + 1;
    let rest = &show[start..];
    let mut end = rest.len();
    let mut quoted = false;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '\'' {
            quoted = !quoted;
        } else if !quoted {
            let tail = &rest[i..];
            if [" REQUIRE ", " WITH ", " PASSWORD EXPIRE", " ACCOUNT ", " PASSWORD HISTORY"].iter().any(|k| tail.starts_with(k)) {
                end = i;
                break;
            }
        }
        i += 1;
    }
    Some(rest[..end].trim().to_string()).filter(|s| s.len() > "IDENTIFIED".len())
}

/// CREATE OR REPLACE USER for one remote account.
pub fn my_create_remote(user: &str, host: &str, auth: &str, limits: &Limits, locked: bool) -> String {
    format!(
        "CREATE OR REPLACE USER {}@{} {auth} REQUIRE SSL {}{}",
        engine::lit_my(user),
        engine::lit_my(host),
        my_limits_clause(limits),
        if locked { " ACCOUNT LOCK" } else { "" }
    )
}

/// GRANT for a level ("all"/"readwrite"/"readonly" or "custom" + whitelisted names).
pub fn my_grant_sql(level: &str, custom: &[String], db: &str, user: &str, host: &str) -> AppResult<String> {
    let privs = if level == "custom" {
        dt::check_privileges(DbEngine::Mariadb, custom).map_err(AppError::bad)?.join(", ")
    } else {
        return engine::my_grant(level, db, user, host);
    };
    Ok(format!("GRANT {privs} ON {}.* TO {}@{}", engine::q_my(db), engine::lit_my(user), engine::lit_my(host)))
}

/// PostgreSQL grants of a custom set (CONNECT always; schema CREATE when asked; sequences follow the writes).
pub fn pg_custom_stmts(custom: &[String], db: &str, user: &str, owner: &str) -> AppResult<Vec<String>> {
    let set = dt::check_privileges(DbEngine::Postgres, custom).map_err(AppError::bad)?;
    let has = |p: &str| set.iter().any(|x| x == p);
    let (u, d, o) = (engine::q_pg(user), engine::q_pg(db), engine::q_pg(owner));
    let mut dbp = vec!["CONNECT"];
    if has("TEMPORARY") {
        dbp.push("TEMPORARY");
    }
    let schema = if has("CREATE") { "USAGE, CREATE" } else { "USAGE" };
    let tables: Vec<&str> = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"].into_iter().filter(|p| has(p)).collect();
    let seqs = if has("INSERT") || has("UPDATE") {
        Some("USAGE, SELECT, UPDATE")
    } else if has("SELECT") {
        Some("SELECT")
    } else {
        None
    };
    let mut out = vec![format!("GRANT {} ON DATABASE {d} TO {u}", dbp.join(", ")), format!("GRANT {schema} ON SCHEMA public TO {u}")];
    if !tables.is_empty() {
        let t = tables.join(", ");
        out.push(format!("GRANT {t} ON ALL TABLES IN SCHEMA public TO {u}"));
        out.push(format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public GRANT {t} ON TABLES TO {u}"));
    }
    if let Some(sq) = seqs {
        out.push(format!("GRANT {sq} ON ALL SEQUENCES IN SCHEMA public TO {u}"));
        out.push(format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public GRANT {sq} ON SEQUENCES TO {u}"));
    }
    Ok(out)
}

/// "203.0.113.7" → "203.0.113.7/32" (pg_hba needs the prefix).
pub fn with_prefix(src: &str) -> String {
    match dt::parse_source(src, true) {
        Ok(s) => format!("{}/{}", s.ip, s.prefix),
        Err(_) => src.to_string(),
    }
}

/// One row of PROCESSLIST / pg_stat_activity as selected below.
type ProcRow<I> = (I, Option<String>, Option<String>, Option<String>, Option<String>, Option<i64>, Option<String>, Option<String>);

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Proc {
    pub id: i64,
    pub user: String,
    pub host: Option<String>,
    pub db: Option<String>,
    pub command: String,
    pub time_s: i64,
    pub state: Option<String>,
    pub info: Option<String>,
}

const SYSTEM_USERS: &[&str] = &["system user", "event_scheduler", "unauthenticated user", engine::ADMIN_USER, "root", "postgres", "mysql"];

/// Sessions a caller may see: never system threads or the panel's own connections; tenants only their users.
pub fn visible(procs: Vec<Proc>, allowed: Option<&HashSet<String>>) -> Vec<Proc> {
    procs
        .into_iter()
        .filter(|p| !SYSTEM_USERS.contains(&p.user.as_str()) && !p.user.is_empty())
        .filter(|p| !matches!(p.command.as_str(), "Daemon" | "Binlog Dump" | "Slave_IO" | "Slave_SQL" | "Slave_worker"))
        .filter(|p| allowed.is_none_or(|a| a.contains(&p.user)))
        .collect()
}

// ---------------------------------------------------------------- shared with databases.rs

/// Remote sources of a user: (host, note, created_at), oldest first.
pub async fn hosts_of(state: &AppState, user_id: i64) -> AppResult<Vec<(String, Option<String>, i64)>> {
    Ok(sqlx::query_as("SELECT host, note, created_at FROM database_user_hosts WHERE db_user_id = ? ORDER BY created_at, host").bind(user_id).fetch_all(&state.db).await?)
}

/// MariaDB accounts of a user: 'localhost' + one per remote source.
pub async fn my_accounts(state: &AppState, u: &UserRow) -> AppResult<Vec<String>> {
    let mut v = vec![u.host.clone()];
    for (h, _, _) in hosts_of(state, u.id).await? {
        if let Ok(s) = dt::parse_source(&h, true) {
            if let Ok(mh) = dt::mariadb_host(&s) {
                v.push(mh);
            }
        }
    }
    Ok(v)
}

/// Run a statement for every MariaDB account of a user.
pub async fn my_each(state: &AppState, u: &UserRow, f: impl Fn(&str) -> String) -> AppResult<()> {
    for h in my_accounts(state, u).await? {
        engine::admin_exec(Engine::Mariadb, &f(&h)).await?;
    }
    Ok(())
}

async fn my_auth_of(u: &UserRow, state: &AppState) -> AppResult<String> {
    let show: Option<String> = sqlx::query_scalar(AssertSqlSafe(format!("SHOW CREATE USER {}@{}", engine::lit_my(&u.username), engine::lit_my(&u.host))))
        .fetch_optional(engine::mysql_admin().await?)
        .await
        .ok()
        .flatten();
    if let Some(a) = show.as_deref().and_then(my_auth_clause) {
        return Ok(a);
    }
    let enc = u.password_enc.as_deref().ok_or_else(|| AppError::bad("The panel cannot read this user's password: set a new one first."))?;
    let pw = state.vault.decrypt(enc).map_err(|_| AppError::internal("The saved password cannot be decrypted."))?;
    Ok(format!("IDENTIFIED BY {}", engine::lit_my(&pw)))
}

/// Create (or re-create) the MariaDB account of one remote source with the user's auth, limits, lock and grants.
async fn my_make_remote(state: &AppState, u: &UserRow, source: &str) -> AppResult<()> {
    let s = dt::parse_source(source, true).map_err(AppError::bad)?;
    let host = dt::mariadb_host(&s).map_err(AppError::bad)?;
    let auth = my_auth_of(u, state).await?;
    engine::admin_exec(Engine::Mariadb, &my_create_remote(&u.username, &host, &auth, &Limits::of(u), u.locked)).await?;
    let grants: Vec<(String, String, String)> =
        sqlx::query_as("SELECT d.name, g.privileges, g.custom FROM database_grants g JOIN databases d ON d.id = g.database_id WHERE g.db_user_id = ?").bind(u.id).fetch_all(&state.db).await?;
    for (db, level, custom) in grants {
        let custom: Vec<String> = serde_json::from_str(&custom).unwrap_or_default();
        engine::admin_exec(Engine::Mariadb, &my_grant_sql(&level, &custom, &db, &u.username, &host)?).await?;
    }
    Ok(())
}

async fn port_of(e: Engine) -> u16 {
    match e {
        Engine::Mariadb => match engine::mysql_admin().await {
            Ok(p) => sqlx::query_scalar::<_, i64>("SELECT CAST(@@port AS SIGNED)").fetch_one(p).await.map(|v| v as u16).unwrap_or(3306),
            Err(_) => 3306,
        },
        Engine::Postgres => match engine::pg_admin().await {
            Ok(p) => sqlx::query_scalar::<_, String>("SHOW port").fetch_one(p).await.ok().and_then(|v| v.parse().ok()).unwrap_or(5432),
            Err(_) => 5432,
        },
    }
}

async fn san(state: &AppState) -> Vec<String> {
    let mut v = Vec::new();
    let ip4 = crate::routes::admin::get_setting(state, "public_ipv4").await;
    if !ip4.is_empty() {
        v.push(ip4);
    }
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    if cockpit_proto::validate::domain(&host).is_ok() && !host.starts_with("*.") {
        v.push(host);
    }
    v
}

/// Every remote source of an engine, and the pg_hba lines.
async fn wanted(state: &AppState, e: Engine) -> AppResult<(Vec<String>, Vec<HbaEntry>)> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.username, h.host FROM database_user_hosts h JOIN database_users u ON u.id = h.db_user_id WHERE u.engine = ? ORDER BY h.host",
    )
    .bind(e.as_str())
    .fetch_all(&state.db)
    .await?;
    let mut sources: Vec<String> = rows.iter().map(|r| r.1.clone()).collect();
    sources.sort();
    sources.dedup();
    let mut hba = Vec::new();
    if e == Engine::Postgres {
        for (user, host) in &rows {
            let dbs: Vec<String> = sqlx::query_scalar(
                "SELECT d.name FROM database_grants g JOIN databases d ON d.id = g.database_id JOIN database_users u ON u.id = g.db_user_id WHERE u.engine = 'postgres' AND u.username = ? ORDER BY d.name",
            )
            .bind(user)
            .fetch_all(&state.db)
            .await?;
            for d in dbs {
                hba.push(HbaEntry { db: d, user: user.clone(), source: with_prefix(host) });
            }
        }
    }
    Ok((sources, hba))
}

/// Does the running server need a restart before remote clients can connect (listen address / TLS)?
async fn restart_required(e: Engine, has_sources: bool) -> bool {
    if !has_sources {
        return false;
    }
    match e {
        Engine::Mariadb => {
            let Ok(p) = engine::mysql_admin().await else { return false };
            let r: Option<(String, String)> = sqlx::query_as("SELECT CAST(COALESCE(@@bind_address, '') AS CHAR), CAST(@@have_ssl AS CHAR)").fetch_optional(p).await.ok().flatten();
            match r {
                Some((bind, ssl)) => !matches!(bind.as_str(), "" | "*" | "0.0.0.0" | "::") || ssl != "YES",
                None => false,
            }
        }
        Engine::Postgres => {
            let Ok(p) = engine::pg_admin().await else { return false };
            let la: String = sqlx::query_scalar("SHOW listen_addresses").fetch_one(p).await.unwrap_or_default();
            la.trim() != "*" && la.trim() != "0.0.0.0" && la.trim() != "::"
        }
    }
}

/// Firewall + listen address + TLS + pg_hba from the panel's rows. Returns {restart_required}.
pub async fn sync_remote(state: &AppState, actor: &str, e: Engine) -> AppResult<Value> {
    let (sources, hba) = wanted(state, e).await?;
    let port = port_of(e).await;
    let r = state.agent.call(actor, Op::DbRemoteApply { engine: proto_engine(e), sources: sources.clone(), port, hba, san: san(state).await }).await?;
    if e == Engine::Mariadb && !sources.is_empty() {
        // new certificate files: picked up without a restart when TLS was on at start
        engine::admin_exec_quiet(e, "FLUSH SSL").await;
    }
    Ok(json!({ "restart_required": restart_required(e, !sources.is_empty()).await, "agent": r }))
}

pub async fn has_remote(state: &AppState, user_id: i64) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM database_user_hosts WHERE db_user_id = ?").bind(user_id).fetch_one(&state.db).await.unwrap_or(0) > 0
}

// ---------------------------------------------------------------- endpoints

async fn privileges(user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let e = proto_engine(Engine::parse(&q.engine)?);
    Ok(Json(json!(dt::privileges(e).iter().map(|(n, g, d)| json!({"name": n, "group": g, "description": d})).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct HostBody {
    host: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    allow_any: bool,
}

pub(crate) async fn load_user_row(state: &AppState, user: &CurrentUser, id: i64) -> AppResult<UserRow> {
    super::load_user(state, user, id).await
}

/// Add one remote source (validated, quota, firewall/TLS sync, account) — rolls back on failure.
pub async fn add_source(state: &AppState, user: &CurrentUser, u: &UserRow, host: &str, note: Option<&str>, allow_any: bool) -> AppResult<Value> {
    let e = Engine::parse(&u.engine)?;
    if !user.is_admin() {
        if !user.perms.can_db_remote {
            return Err(AppError::forbidden("Remote database access is not enabled for your account."));
        }
        if allow_any {
            return Err(AppError::forbidden("Only administrators can open a database to every address."));
        }
    }
    let src = dt::parse_source(host, allow_any && user.is_admin()).map_err(AppError::bad)?;
    if e == Engine::Mariadb {
        dt::mariadb_host(&src).map_err(AppError::bad)?;
    }
    let canon = src.to_string();
    if let Some(n) = note {
        if n.len() > 120 || n.chars().any(|c| c.is_control()) {
            return Err(AppError::bad("Note: 120 characters at most."));
        }
    }
    let perms = crate::auth::load_permissions(state, u.owner_id).await?;
    let owner_admin = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = ?").bind(u.owner_id).fetch_one(&state.db).await? == "admin";
    if !owner_admin && !user.is_admin() {
        let used: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM database_user_hosts h JOIN database_users x ON x.id = h.db_user_id WHERE x.owner_id = ?")
            .bind(u.owner_id)
            .fetch_one(&state.db)
            .await?;
        user.quota("remote database sources", used, perms.max_db_remote_hosts)?;
    }
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM database_user_hosts WHERE db_user_id = ? AND host = ?").bind(u.id).bind(&canon).fetch_optional(&state.db).await?;
    if exists.is_some() {
        return Err(AppError::conflict(format!("{canon} is already allowed for {}.", u.username)));
    }
    sqlx::query("INSERT INTO database_user_hosts (db_user_id, host, note, created_at) VALUES (?, ?, ?, ?)")
        .bind(u.id)
        .bind(&canon)
        .bind(note.filter(|n| !n.is_empty()))
        .bind(crate::util::now())
        .execute(&state.db)
        .await?;
    let undo = || async {
        let _ = sqlx::query("DELETE FROM database_user_hosts WHERE db_user_id = ? AND host = ?").bind(u.id).bind(&canon).execute(&state.db).await;
        let _ = sync_remote(state, &user.username, e).await;
    };
    let mut r = match sync_remote(state, &user.username, e).await {
        Ok(r) => r,
        Err(err) => {
            undo().await;
            return Err(err);
        }
    };
    if e == Engine::Mariadb {
        if let Err(err) = my_make_remote(state, u, &canon).await {
            undo().await;
            return Err(err);
        }
    }
    r["host"] = json!(canon);
    Ok(r)
}

async fn add_host(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<HostBody>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let u = load_user_row(&state, &user, id).await?;
    let r = add_source(&state, &user, &u, &b.host, b.note.as_deref(), b.allow_any).await?;
    audit(&state, Some(&user), "database.user.remote_add", &u.username, r["host"].as_str().unwrap_or(""), &ip(&headers)).await;
    let mut v = super::user_json(&state, &u).await?;
    v["restart_required"] = r["restart_required"].clone();
    Ok(Json(v))
}

/// Drop a source's account (MariaDB) and row, then sync.
pub async fn remove_source(state: &AppState, actor: &str, u: &UserRow, host: &str) -> AppResult<Value> {
    let e = Engine::parse(&u.engine)?;
    if e == Engine::Mariadb {
        if let Ok(s) = dt::parse_source(host, true) {
            if let Ok(h) = dt::mariadb_host(&s) {
                engine::admin_exec(e, &engine::my_drop_user(&u.username, &h)).await?;
            }
        }
    }
    sqlx::query("DELETE FROM database_user_hosts WHERE db_user_id = ? AND host = ?").bind(u.id).bind(host).execute(&state.db).await?;
    sync_remote(state, actor, e).await
}

async fn remove_host(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path((id, host)): Path<(i64, String)>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let u = load_user_row(&state, &user, id).await?;
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM database_user_hosts WHERE db_user_id = ? AND host = ?").bind(u.id).bind(&host).fetch_optional(&state.db).await?;
    if known.is_none() {
        return Err(AppError::not_found(format!("{host} is not allowed for {}.", u.username)));
    }
    remove_source(&state, &user.username, &u, &host).await?;
    audit(&state, Some(&user), "database.user.remote_remove", &u.username, &host, &ip(&headers)).await;
    Ok(Json(super::user_json(&state, &u).await?))
}

/// Usernames of the caller's database users (None = admin: everything).
async fn allowed_users(state: &AppState, user: &CurrentUser, e: Engine) -> AppResult<Option<HashSet<String>>> {
    if user.is_admin() {
        return Ok(None);
    }
    let v: Vec<String> = sqlx::query_scalar("SELECT username FROM database_users WHERE owner_id = ? AND engine = ?").bind(user.id).bind(e.as_str()).fetch_all(&state.db).await?;
    Ok(Some(v.into_iter().collect()))
}

async fn all_procs(e: Engine) -> AppResult<Vec<Proc>> {
    let err = |x: sqlx::Error| AppError::internal(format!("Database: {x}"));
    Ok(match e {
        Engine::Mariadb => {
            let rows: Vec<ProcRow<i64>> = sqlx::query_as(
                "SELECT CAST(ID AS SIGNED), CAST(USER AS CHAR), CAST(HOST AS CHAR), CAST(DB AS CHAR), CAST(COMMAND AS CHAR), CAST(TIME AS SIGNED), CAST(STATE AS CHAR), CAST(LEFT(INFO, 1000) AS CHAR) FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID() ORDER BY TIME DESC",
            )
            .fetch_all(engine::mysql_admin().await?)
            .await
            .map_err(err)?;
            rows.into_iter()
                .map(|r| Proc { id: r.0, user: r.1.unwrap_or_default(), host: r.2, db: r.3, command: r.4.unwrap_or_default(), time_s: r.5.unwrap_or(0), state: r.6.filter(|s| !s.is_empty()), info: r.7 })
                .collect()
        }
        Engine::Postgres => {
            let rows: Vec<ProcRow<i32>> = sqlx::query_as(
                "SELECT pid, usename::text, client_addr::text, datname::text, COALESCE(state, '')::text, EXTRACT(EPOCH FROM (now() - COALESCE(query_start, backend_start)))::bigint, wait_event::text, left(query, 1000) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend' ORDER BY query_start",
            )
            .fetch_all(engine::pg_admin().await?)
            .await
            .map_err(err)?;
            rows.into_iter()
                .map(|r| Proc { id: r.0 as i64, user: r.1.unwrap_or_default(), host: r.2, db: r.3, command: r.4.unwrap_or_default(), time_s: r.5.unwrap_or(0), state: r.6, info: r.7 })
                .collect()
        }
    })
}

async fn processes(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&q.engine)?;
    let allowed = allowed_users(&state, &user, e).await?;
    Ok(Json(json!(visible(all_procs(e).await?, allowed.as_ref()))))
}

#[derive(Deserialize)]
struct KillQ {
    #[serde(default = "mariadb")]
    engine: String,
    #[serde(default = "query_mode")]
    mode: String,
}

fn query_mode() -> String {
    "query".into()
}

async fn kill(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Query(q): Query<KillQ>) -> AppResult<StatusCode> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&q.engine)?;
    if q.mode != "query" && q.mode != "connection" {
        return Err(AppError::bad("mode: query or connection."));
    }
    let allowed = allowed_users(&state, &user, e).await?;
    let p = visible(all_procs(e).await?, allowed.as_ref()).into_iter().find(|p| p.id == id).ok_or_else(|| AppError::not_found("No such session (or it already ended)."))?;
    match e {
        Engine::Mariadb => engine::admin_exec(e, &format!("KILL {} {}", if q.mode == "query" { "QUERY" } else { "CONNECTION" }, p.id)).await?,
        Engine::Postgres => {
            let f = if q.mode == "query" { "pg_cancel_backend" } else { "pg_terminate_backend" };
            let ok: bool = sqlx::query_scalar(AssertSqlSafe(format!("SELECT {f}($1)")))
                .bind(p.id as i32)
                .fetch_one(engine::pg_admin().await?)
                .await
                .map_err(|x| AppError::bad(x.to_string()))?;
            if !ok {
                return Err(AppError::bad("PostgreSQL did not signal that session."));
            }
        }
    }
    audit(&state, Some(&user), "database.kill", &p.user, &format!("{} {} {}", e.as_str(), q.mode, p.id), &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remote(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&q.engine)?;
    let port = port_of(e).await;
    let st = state.agent.call(&user.username, Op::DbRemoteStatus { engine: proto_engine(e), port }).await.unwrap_or(Value::Null);
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT h.host, u.username, u.owner_id FROM database_user_hosts h JOIN database_users u ON u.id = h.db_user_id WHERE u.engine = ? ORDER BY h.host, u.username",
    )
    .bind(e.as_str())
    .fetch_all(&state.db)
    .await?;
    let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (h, u, owner) in &rows {
        if user.can_touch(*owner) {
            by.entry(h.clone()).or_default().push(u.clone());
        }
    }
    let wanted: HashSet<String> = rows.iter().map(|r| r.0.clone()).collect();
    let actual: HashSet<String> = st["rules"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let (bind, listening_public) = match e {
        Engine::Mariadb => {
            let b: String = match engine::mysql_admin().await {
                Ok(p) => sqlx::query_scalar("SELECT CAST(COALESCE(@@bind_address, '') AS CHAR)").fetch_one(p).await.unwrap_or_default(),
                Err(_) => String::new(),
            };
            let public = matches!(b.as_str(), "" | "*" | "0.0.0.0" | "::");
            (b, public)
        }
        Engine::Postgres => {
            let b: String = match engine::pg_admin().await {
                Ok(p) => sqlx::query_scalar("SHOW listen_addresses").fetch_one(p).await.unwrap_or_default(),
                Err(_) => String::new(),
            };
            let public = b.split(',').any(|x| matches!(x.trim(), "*" | "0.0.0.0" | "::"));
            (b, public)
        }
    };
    Ok(Json(json!({
        "engine": e.as_str(),
        "port": port,
        "bind_address": bind,
        "listening_public": listening_public,
        "tls": { "enabled": st["tls"]["enabled"].as_bool().unwrap_or(false), "ca_fingerprint": st["tls"]["fingerprint"] },
        "rules": by.into_iter().map(|(source, users)| json!({"source": source, "users": users})).collect::<Vec<_>>(),
        "firewall_ok": firewall_active(&st).unwrap_or(false) && wanted == actual,
        "firewall_active": firewall_active(&st),
        "firewall_backend": st.get("firewall_backend").cloned().unwrap_or_else(|| json!(cockpit_proto::platform::host().firewall().as_str())),
        "restart_required": restart_required(e, !wanted.is_empty()).await,
        "public_host": crate::routes::admin::get_setting(&state, "public_ipv4").await,
    })))
}

/// The agent's `firewall_active` (ufw or firewalld; agents of release 0.1 answer `ufw_active`).
fn firewall_active(st: &Value) -> Option<bool> {
    st.get("firewall_active").and_then(|v| v.as_bool()).or_else(|| st.get("ufw_active").and_then(|v| v.as_bool()))
}

async fn ca_pem(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EngineQ>) -> AppResult<Response> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&q.engine)?;
    let port = port_of(e).await;
    let st = state.agent.call(&user.username, Op::DbRemoteStatus { engine: proto_engine(e), port }).await?;
    let pem = st["tls"]["ca_pem"].as_str().ok_or_else(|| AppError::not_found("No CA yet: it is created with the first remote access rule."))?.to_string();
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"cockpit-{}-ca.pem\"", e.as_str())),
        ],
        pem,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_state_of_agent_answer() {
        // agent 0.2 (ufw or firewalld)
        assert_eq!(firewall_active(&json!({"firewall_active": true, "ufw_active": true, "firewall_backend": "firewalld"})), Some(true));
        assert_eq!(firewall_active(&json!({"firewall_active": false, "ufw_active": false})), Some(false));
        // agent 0.1
        assert_eq!(firewall_active(&json!({"ufw_active": true})), Some(true));
        assert_eq!(firewall_active(&json!({})), None);
    }

    #[test]
    fn auth_clause() {
        let show = "CREATE USER `shop`@`localhost` IDENTIFIED BY PASSWORD '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9' WITH MAX_USER_CONNECTIONS 5";
        assert_eq!(my_auth_clause(show).unwrap(), "IDENTIFIED BY PASSWORD '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9'");
        let show = "CREATE USER `a`@`localhost` IDENTIFIED VIA mysql_native_password USING '*AA' OR unix_socket REQUIRE SSL ACCOUNT LOCK";
        assert_eq!(my_auth_clause(show).unwrap(), "IDENTIFIED VIA mysql_native_password USING '*AA' OR unix_socket");
        // keywords inside quotes do not end it
        assert_eq!(my_auth_clause("CREATE USER `x`@`h` IDENTIFIED VIA ed25519 USING 'a WITH b'").unwrap(), "IDENTIFIED VIA ed25519 USING 'a WITH b'");
        assert_eq!(my_auth_clause("CREATE USER `x`@`h`"), None);
    }

    #[test]
    fn remote_sql() {
        let l = Limits { max_user_connections: 10, ..Default::default() };
        assert_eq!(
            my_create_remote("shop", "203.0.113.0/255.255.255.0", "IDENTIFIED BY PASSWORD '*AA'", &l, true),
            "CREATE OR REPLACE USER 'shop'@'203.0.113.0/255.255.255.0' IDENTIFIED BY PASSWORD '*AA' REQUIRE SSL WITH MAX_USER_CONNECTIONS 10 MAX_QUERIES_PER_HOUR 0 MAX_UPDATES_PER_HOUR 0 MAX_CONNECTIONS_PER_HOUR 0 ACCOUNT LOCK"
        );
        assert_eq!(
            my_grant_sql("custom", &["select".into(), "insert".into()], "d", "u", "1.2.3.4").unwrap(),
            "GRANT SELECT, INSERT ON `d`.* TO 'u'@'1.2.3.4'"
        );
        assert!(my_grant_sql("custom", &["SUPER".into()], "d", "u", "h").is_err());
        assert!(my_grant_sql("readonly", &[], "d", "u", "h").unwrap().starts_with("GRANT SELECT, SHOW VIEW"));
        assert!(Limits { max_queries_per_hour: -1, ..Default::default() }.check().is_err());
        assert_eq!(with_prefix("203.0.113.7"), "203.0.113.7/32");
        assert_eq!(with_prefix("2001:db8::/48"), "2001:db8::/48");
    }

    #[test]
    fn pg_custom() {
        let s = pg_custom_stmts(&["SELECT".into(), "INSERT".into(), "CREATE".into()], "d", "u", "o").unwrap();
        assert_eq!(s[0], "GRANT CONNECT ON DATABASE \"d\" TO \"u\"");
        assert_eq!(s[1], "GRANT USAGE, CREATE ON SCHEMA public TO \"u\"");
        assert_eq!(s[2], "GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO \"u\"");
        assert!(s.iter().any(|x| x == "GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"u\""));
        let ro = pg_custom_stmts(&["SELECT".into()], "d", "u", "o").unwrap();
        assert!(ro.iter().any(|x| x == "GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO \"u\""));
        assert!(pg_custom_stmts(&["SUPERUSER".into()], "d", "u", "o").is_err());
    }

    #[tokio::test]
    async fn migration_defaults() {
        let dir = std::env::temp_dir().join(format!("cockpit-mig-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        sqlx::query("INSERT INTO users (username, password_hash, role, created_at) VALUES ('budi', 'x', 'user', 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_permissions (user_id) VALUES (1)").execute(&pool).await.unwrap();
        let p: crate::auth::Permissions = sqlx::query_as("SELECT * FROM user_permissions WHERE user_id = 1").fetch_one(&pool).await.unwrap();
        assert!(!p.can_db_remote);
        assert_eq!(p.max_db_remote_hosts, 3);
        assert!(p.can_manage_dbms);
        // users, hosts, custom grants
        sqlx::query("INSERT INTO databases (owner_id, engine, name, created_at) VALUES (1, 'mariadb', 'budi_shop', 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO database_users (owner_id, engine, username, created_at) VALUES (1, 'mariadb', 'budi_app', 0)").execute(&pool).await.unwrap();
        let (locked, mc): (bool, i64) = sqlx::query_as("SELECT locked, max_user_connections FROM database_users WHERE id = 1").fetch_one(&pool).await.unwrap();
        assert!(!locked);
        assert_eq!(mc, 0);
        sqlx::query("INSERT INTO database_grants (db_user_id, database_id, privileges, custom) VALUES (1, 1, 'custom', '[\"SELECT\"]')").execute(&pool).await.unwrap();
        assert!(sqlx::query("INSERT OR REPLACE INTO database_grants (db_user_id, database_id, privileges) VALUES (1, 1, 'root')").execute(&pool).await.is_err());
        sqlx::query("INSERT INTO database_user_hosts (db_user_id, host, created_at) VALUES (1, '203.0.113.7', 0)").execute(&pool).await.unwrap();
        sqlx::query("DELETE FROM database_users WHERE id = 1").execute(&pool).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM database_user_hosts) + (SELECT COUNT(*) FROM database_grants)").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0, "hosts and grants follow their user");
        sqlx::query("INSERT INTO webmail_domains (domain, mail_domain, owner_id, created_at) VALUES ('webmail.example.com', 'example.com', 1, 0)").execute(&pool).await.unwrap();
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_filter() {
        let p = |id: i64, user: &str, cmd: &str| Proc { id, user: user.into(), host: None, db: None, command: cmd.into(), time_s: 0, state: None, info: None };
        let all = vec![p(1, "system user", "Daemon"), p(2, "event_scheduler", "Daemon"), p(3, "cockpit_admin", "Query"), p(4, "shop", "Query"), p(5, "blog", "Sleep"), p(6, "root", "Query")];
        let admin = visible(all.clone(), None);
        assert_eq!(admin.iter().map(|x| x.id).collect::<Vec<_>>(), vec![4, 5]);
        let mine: HashSet<String> = ["shop".to_string()].into_iter().collect();
        let tenant = visible(all, Some(&mine));
        assert_eq!(tenant.iter().map(|x| x.id).collect::<Vec<_>>(), vec![4]);
    }
}
