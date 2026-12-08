//! Databases (docs/API.md "Databases"): MariaDB and PostgreSQL databases and users, grants, the SQL console,
//! table lists, backups (dump → zstd) and imports.
//!
//! Tenants' database and user names start with "<username>_" (added when missing), so tenants never collide.
//! MariaDB accounts are 'user'@'localhost' (the socket); apps on this server connect with host "localhost".
#[path = "db_engine.rs"]
pub mod engine;
#[path = "db_sql.rs"]
pub mod sql;
#[path = "db_access.rs"]
pub mod access;
#[path = "db_tuning.rs"]
pub mod tuning;

use crate::access::{self as acl, act, Level};
use crate::auth::{audit, client_ip, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::jobs::JobHandle;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use engine::Engine;
use cockpit_proto::platform::Family;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sql::Dialect;
use sqlx::{AssertSqlSafe, Column, Connection, Row, TypeInfo, ValueRef};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/databases", get(list).post(create))
        .route("/api/databases/engines", get(engines))
        .route("/api/databases/{id}", axum::routing::delete(remove))
        .route("/api/databases/{id}/tables", get(tables))
        .route("/api/databases/{id}/query", post(query))
        .route("/api/databases/{id}/backup", post(backup))
        .route("/api/databases/{id}/import", post(import).layer(DefaultBodyLimit::max(8 * 1024 * 1024 * 1024)))
        .route("/api/databases/{id}/grants", get(db_grants).put(set_db_grant))
        .route("/api/database-users", get(list_users).post(create_user))
        .route("/api/database-users/{id}", axum::routing::put(update_user).delete(remove_user))
        .route("/api/database-users/{id}/password", get(user_password))
        .merge(access::router())
        .merge(tuning::router())
}

fn ip(h: &HeaderMap) -> String {
    client_ip(h, None)
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DbRow {
    pub id: i64,
    pub owner_id: i64,
    pub owner: String,
    pub engine: String,
    pub name: String,
    pub note: Option<String>,
    pub source: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct UserRow {
    pub id: i64,
    pub owner_id: i64,
    pub owner: String,
    pub engine: String,
    pub username: String,
    #[serde(skip)]
    pub password_enc: Option<String>,
    pub host: String,
    pub created_at: i64,
    pub locked: bool,
    #[serde(skip)]
    pub max_user_connections: i64,
    #[serde(skip)]
    pub max_queries_per_hour: i64,
    #[serde(skip)]
    pub max_updates_per_hour: i64,
    #[serde(skip)]
    pub max_connections_per_hour: i64,
}

const DB_SELECT: &str = "SELECT d.id, d.owner_id, u.username AS owner, d.engine, d.name, d.note, d.source, d.created_at FROM databases d JOIN users u ON u.id = d.owner_id";
const USER_SELECT: &str =
    "SELECT x.id, x.owner_id, u.username AS owner, x.engine, x.username, x.password_enc, x.host, x.created_at, x.locked, x.max_user_connections, x.max_queries_per_hour, x.max_updates_per_hour, x.max_connections_per_hour FROM database_users x JOIN users u ON u.id = x.owner_id";

/// A database the caller has at least `lvl` on (404 without access, 403 when too low).
pub async fn load_db(state: &AppState, user: &CurrentUser, id: i64, lvl: Level) -> AppResult<(DbRow, Level)> {
    let row: Option<DbRow> = sqlx::query_as(AssertSqlSafe(format!("{DB_SELECT} WHERE d.id = ?"))).bind(id).fetch_optional(&state.db).await?;
    let row = row.ok_or_else(|| AppError::not_found("No such database."))?;
    let have = acl::need_id(&state.db, user, acl::Kind::Database, id, row.owner_id, lvl).await?;
    Ok((row, have))
}

async fn load_user(state: &AppState, user: &CurrentUser, id: i64) -> AppResult<UserRow> {
    let row: Option<UserRow> = sqlx::query_as(AssertSqlSafe(format!("{USER_SELECT} WHERE x.id = ?"))).bind(id).fetch_optional(&state.db).await?;
    let row = row.ok_or_else(|| AppError::not_found("No such database user."))?;
    user.check_owner(row.owner_id)?;
    Ok(row)
}

async fn owner_name(state: &AppState, id: i64) -> AppResult<(String, bool)> {
    let r: Option<(String, String)> = sqlx::query_as("SELECT username, role FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let (name, role) = r.ok_or_else(|| AppError::bad("Unknown owner."))?;
    Ok((name, role == "admin"))
}

/// Tenants' names start with "<owner>_"; admins' names are taken as they are.
pub fn owned_name(owner: &str, owner_is_admin: bool, name: &str) -> AppResult<String> {
    let name = name.trim();
    let full = if owner_is_admin || name.starts_with(&format!("{owner}_")) { name.to_string() } else { format!("{owner}_{name}") };
    cockpit_proto::validate::db_name(&full).map_err(AppError::bad)?;
    Ok(full)
}

/// (user id, username, password, privileges) of a database's users, oldest first.
async fn db_users(state: &AppState, db_id: i64) -> AppResult<Vec<(i64, String, Option<String>, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT x.id, x.username, x.password_enc, g.privileges, x.host FROM database_grants g JOIN database_users x ON x.id = g.db_user_id WHERE g.database_id = ? ORDER BY x.id",
    )
    .bind(db_id)
    .fetch_all(&state.db)
    .await?)
}

// ---------------------------------------------------------------- sizes, engines

async fn sizes(engine: Engine) -> HashMap<String, i64> {
    let r: Result<Vec<(String, i64)>, AppError> = async {
        Ok(match engine {
            Engine::Mariadb => sqlx::query_as(
                "SELECT CAST(table_schema AS CHAR), CAST(COALESCE(SUM(data_length + index_length), 0) AS SIGNED) FROM information_schema.tables GROUP BY table_schema",
            )
            .fetch_all(engine::mysql_admin().await?)
            .await
            .map_err(|e| AppError::internal(e.to_string()))?,
            Engine::Postgres => sqlx::query_as("SELECT datname::text, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate")
                .fetch_all(engine::pg_admin().await?)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?,
        })
    }
    .await;
    r.map(|v| v.into_iter().collect()).unwrap_or_default()
}

async fn engines(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let status = state
        .agent
        .call(&user.username, cockpit_proto::Op::ServiceStatus { services: vec!["mariadb".into(), "postgresql".into()] })
        .await
        .unwrap_or(Value::Null);
    let mut out = Vec::new();
    let platform = cockpit_proto::platform::host();
    for (e, svc) in [(Engine::Mariadb, "mariadb"), (Engine::Postgres, "postgresql")] {
        let bins = server_probes(platform.family, e);
        let version = engine::version(e).await;
        let active = service_active(&status, svc);
        out.push(json!({
            "engine": e.as_str(),
            "installed": bins.iter().any(|b| FsPath::new(b).exists()) || version.is_some(),
            "running": active.unwrap_or(version.is_some()),
            "configured": engine::admin_password(e).is_ok(),
            "version": version,
        }));
    }
    Ok(Json(out))
}

/// Files whose presence means the database server is installed (the logical service names stay "mariadb" and
/// "postgresql" on every platform).
fn server_probes(f: Family, e: Engine) -> &'static [&'static str] {
    match (f, e) {
        (Family::Arch, Engine::Mariadb) => &["/usr/bin/mariadbd", "/usr/sbin/mariadbd"],
        (_, Engine::Mariadb) => &["/usr/sbin/mariadbd", "/usr/sbin/mysqld"],
        (Family::Debian, Engine::Postgres) => &["/usr/lib/postgresql"],
        // postgresql-server (RHEL; PGDG: /usr/pgsql-<v>, found through the version query) / postgresql (Arch)
        (_, Engine::Postgres) => &["/usr/bin/postgres"],
    }
}

/// Read a service state out of the agent's ServiceStatus answer (a list of {name, active} or a map).
fn service_active(v: &Value, name: &str) -> Option<bool> {
    let is_active = |x: &Value| match x {
        Value::String(s) => Some(s == "active"),
        Value::Bool(b) => Some(*b),
        Value::Object(o) => o.get("active").and_then(|a| a.as_str().map(|s| s == "active").or(a.as_bool())),
        _ => None,
    };
    match v {
        Value::Array(a) => a.iter().find(|s| s["name"] == name).and_then(is_active),
        Value::Object(o) => o.get(name).and_then(is_active).or_else(|| o.get("services").and_then(|s| service_active(s, name))),
        _ => None,
    }
}

// ---------------------------------------------------------------- databases

#[derive(Deserialize)]
struct OwnerFilter {
    owner_id: Option<i64>,
    shared: Option<String>,
}

async fn db_json(state: &AppState, row: &DbRow, sizes: &HashMap<String, i64>) -> AppResult<Value> {
    let users: Vec<Value> = db_users(state, row.id).await?.into_iter().map(|(id, username, _, privileges, _)| json!({ "id": id, "username": username, "privileges": privileges })).collect();
    let mut v = serde_json::to_value(row).unwrap_or(Value::Null);
    v["size_bytes"] = json!(sizes.get(&row.name));
    v["users"] = json!(users);
    Ok(v)
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OwnerFilter>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let ctx = acl::ListCtx::new(&state.db, &user, acl::Kind::Database, q.shared.as_deref()).await?;
    let mut rows: Vec<DbRow> = match user.list_scope(q.owner_id) {
        Some(id) => sqlx::query_as(AssertSqlSafe(format!("{DB_SELECT} WHERE d.owner_id = ? ORDER BY d.engine, d.name"))).bind(id).fetch_all(&state.db).await?,
        None => sqlx::query_as(AssertSqlSafe(format!("{DB_SELECT} ORDER BY d.engine, d.name"))).fetch_all(&state.db).await?,
    };
    if !user.is_admin() {
        for id in ctx.shared_ids() {
            let r: Option<DbRow> = sqlx::query_as(AssertSqlSafe(format!("{DB_SELECT} WHERE d.id = ?"))).bind(id).fetch_optional(&state.db).await?;
            if let Some(r) = r.filter(|r| !rows.iter().any(|x| x.id == r.id)) {
                rows.push(r);
            }
        }
        rows.sort_by(|a, b| (a.engine.as_str(), a.name.as_str()).cmp(&(b.engine.as_str(), b.name.as_str())));
    }
    let rows: Vec<(DbRow, Level)> = rows.into_iter().filter_map(|r| ctx.level(&r.id.to_string(), Some(r.owner_id)).map(|l| (r, l))).collect();
    let mut size_maps: HashMap<&str, HashMap<String, i64>> = HashMap::new();
    for e in [Engine::Mariadb, Engine::Postgres] {
        if rows.iter().any(|(r, _)| r.engine == e.as_str()) {
            size_maps.insert(e.as_str(), sizes(e).await);
        }
    }
    let empty = HashMap::new();
    let mut out = Vec::new();
    for (r, lvl) in &rows {
        let mut v = db_json(&state, r, size_maps.get(r.engine.as_str()).unwrap_or(&empty)).await?;
        v["access"] = json!(lvl.as_str());
        if lvl.full() {
            v["shared_with"] = json!(acl::shared_with(&state.db, acl::Kind::Database, &r.id.to_string()).await?);
        }
        out.push(v);
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub(crate) struct NewUser {
    pub(crate) username: String,
    pub(crate) password: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CreateReq {
    pub(crate) engine: String,
    pub(crate) name: String,
    pub(crate) user: Option<NewUser>,
    pub(crate) note: Option<String>,
    pub(crate) owner_id: Option<i64>,
}

async fn count_owned(state: &AppState, table: &str, owner_id: i64) -> AppResult<i64> {
    Ok(sqlx::query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM {table} WHERE owner_id = ?"))).bind(owner_id).fetch_one(&state.db).await?)
}

/// Create a login on the server (role / account) and its panel row; returns (id, password).
async fn make_user(state: &AppState, e: Engine, owner_id: i64, username: &str, password: Option<String>) -> AppResult<(i64, String)> {
    let password = match password.filter(|p| !p.is_empty()) {
        Some(p) => {
            cockpit_proto::validate::password(&p).map_err(AppError::bad)?;
            p
        }
        None => crate::crypto::password(20),
    };
    match e {
        Engine::Mariadb => engine::admin_exec(e, &engine::my_create_user(username, "localhost", &password)).await?,
        Engine::Postgres => {
            engine::admin_exec(e, &engine::pg_create_role(username, &password)).await?;
            // the panel's admin must be a member to own / reassign the role's objects (PostgreSQL < 16)
            engine::admin_exec_quiet(e, &format!("GRANT {} TO CURRENT_USER", engine::q_pg(username))).await;
        }
    }
    let id = sqlx::query("INSERT INTO database_users (owner_id, engine, username, password_enc, host, created_at) VALUES (?, ?, ?, ?, 'localhost', ?)")
        .bind(owner_id)
        .bind(e.as_str())
        .bind(username)
        .bind(state.vault.encrypt(&password))
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    Ok((id, password))
}

/// Apply `level` (+ `custom` privileges) for a user on a database (after revoking what was there), on every
/// MariaDB account of the user (`hosts`: 'localhost' + its remote sources).
async fn apply_grant(e: Engine, db: &str, user: &str, hosts: &[String], level: Option<(&str, &[String])>) -> AppResult<()> {
    match e {
        Engine::Mariadb => {
            for host in hosts {
                engine::admin_exec_quiet(e, &engine::my_revoke(db, user, host)).await;
                if let Some((l, custom)) = level {
                    engine::admin_exec(e, &access::my_grant_sql(l, custom, db, user, host)?).await?;
                }
            }
        }
        Engine::Postgres => {
            let owner = engine::pg_db_owner(db).await?;
            if owner == user {
                return Ok(()); // the owner has everything
            }
            let mut conn = engine::pg_admin_in(db).await?;
            for s in engine::pg_revoke_stmts(db, user, &owner) {
                let _ = engine::pg_exec_in(&mut conn, &s).await;
            }
            if let Some((l, custom)) = level {
                let stmts = if l == "custom" { access::pg_custom_stmts(custom, db, user, &owner)? } else { engine::pg_grant_stmts(l, db, user, &owner)? };
                for s in stmts {
                    engine::pg_exec_in(&mut conn, &s).await?;
                }
            }
            let _ = conn.close().await;
        }
    }
    Ok(())
}

/// Accounts of a user id (MariaDB: localhost + remote sources; PostgreSQL: one role).
async fn accounts_of(state: &AppState, user_id: i64) -> AppResult<Vec<String>> {
    let row: Option<UserRow> = sqlx::query_as(AssertSqlSafe(format!("{USER_SELECT} WHERE x.id = ?"))).bind(user_id).fetch_optional(&state.db).await?;
    match row {
        Some(r) if r.engine == "mariadb" => access::my_accounts(state, &r).await,
        Some(r) => Ok(vec![r.host]),
        None => Ok(vec!["localhost".into()]),
    }
}

pub(crate) async fn create(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<CreateReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&req.engine)?;
    let owner_id = user.owner_for_create(req.owner_id);
    let (owner, owner_admin) = owner_name(&state, owner_id).await?;
    if !owner_admin {
        let perms = crate::auth::load_permissions(&state, owner_id).await?;
        let used = count_owned(&state, "databases", owner_id).await?;
        if perms.max_databases > 0 && used >= perms.max_databases && !user.is_admin() {
            return Err(AppError::forbidden(format!("Quota reached: at most {} databases.", perms.max_databases)));
        }
    }
    let name = owned_name(&owner, owner_admin, &req.name)?;
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM databases WHERE engine = ? AND name = ?").bind(e.as_str()).bind(&name).fetch_optional(&state.db).await?;
    if exists.is_some() {
        return Err(AppError::conflict(format!("The database {name} already exists.")));
    }
    // the user first (PostgreSQL: it owns the database)
    let mut new_user: Option<(i64, String, String)> = None;
    if let Some(u) = &req.user {
        let uname = owned_name(&owner, owner_admin, &u.username)?;
        let known: Option<(i64, i64)> =
            sqlx::query_as("SELECT id, owner_id FROM database_users WHERE engine = ? AND username = ?").bind(e.as_str()).bind(&uname).fetch_optional(&state.db).await?;
        match known {
            Some((id, uowner)) => {
                if uowner != owner_id {
                    return Err(AppError::conflict(format!("The user {uname} belongs to someone else.")));
                }
                new_user = Some((id, uname, String::new()));
            }
            None => {
                let (id, pw) = make_user(&state, e, owner_id, &uname, u.password.clone()).await?;
                new_user = Some((id, uname, pw));
            }
        }
    }
    let create_sql = match e {
        Engine::Mariadb => engine::my_create_db(&name),
        Engine::Postgres => engine::pg_create_db(&name, new_user.as_ref().map(|u| u.1.as_str())),
    };
    engine::admin_exec(e, &create_sql).await?;
    let now = crate::util::now();
    let id = sqlx::query("INSERT INTO databases (owner_id, engine, name, note, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(owner_id)
        .bind(e.as_str())
        .bind(&name)
        .bind(&req.note)
        .bind(now)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    if let Some((uid, uname, _)) = &new_user {
        let hosts = accounts_of(&state, *uid).await?;
        apply_grant(e, &name, uname, &hosts, Some(("all", &[]))).await?;
        sqlx::query("INSERT OR REPLACE INTO database_grants (db_user_id, database_id, privileges) VALUES (?, ?, 'all')").bind(uid).bind(id).execute(&state.db).await?;
    }
    audit(&state, Some(&user), "database.create", &name, e.as_str(), &ip(&headers)).await;
    let (row, _) = load_db(&state, &user, id, Level::Owner).await?;
    let db = db_json(&state, &row, &HashMap::new()).await?;
    let (user_json, password) = match new_user {
        Some((uid, uname, pw)) => (json!({ "id": uid, "username": uname }), if pw.is_empty() { Value::Null } else { json!(pw) }),
        None => (Value::Null, Value::Null),
    };
    Ok(Json(json!({ "database": db, "user": user_json, "password": password })))
}

pub(crate) async fn remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(&state, &user, id, act::DELETE).await?;
    let e = Engine::parse(&row.engine)?;
    cockpit_proto::validate::db_name(&row.name).map_err(AppError::bad)?;
    let users = db_users(&state, id).await?;
    if e == Engine::Mariadb {
        for (uid, uname, _, _, _) in &users {
            for host in accounts_of(&state, *uid).await? {
                engine::admin_exec_quiet(e, &engine::my_revoke(&row.name, uname, &host)).await;
            }
        }
    }
    let had_remote = {
        let mut h = false;
        for (uid, ..) in &users {
            h |= access::has_remote(&state, *uid).await;
        }
        h
    };
    let drop = match e {
        Engine::Mariadb => engine::my_drop_db(&row.name),
        Engine::Postgres => engine::pg_drop_db(&row.name),
    };
    engine::admin_exec(e, &drop).await?;
    sqlx::query("DELETE FROM databases WHERE id = ?").bind(id).execute(&state.db).await?;
    if had_remote && e == Engine::Postgres {
        // its pg_hba lines go away with the grants
        if let Err(err) = access::sync_remote(&state, &user.username, e).await {
            tracing::warn!("remote access sync after deleting {}: {err}", row.name);
        }
    }
    audit(&state, Some(&user), "database.delete", &row.name, e.as_str(), &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn tables(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(&state, &user, id, act::DB_VIEW).await?;
    let e = Engine::parse(&row.engine)?;
    let list: Vec<(String, Option<i64>, Option<i64>)> = match e {
        Engine::Mariadb => sqlx::query_as(
            "SELECT CAST(table_name AS CHAR), CAST(table_rows AS SIGNED), CAST(data_length + index_length AS SIGNED) FROM information_schema.tables WHERE table_schema = ? ORDER BY table_name",
        )
        .bind(&row.name)
        .fetch_all(engine::mysql_admin().await?)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?,
        Engine::Postgres => {
            let mut conn = engine::pg_admin_in(&row.name).await?;
            let r = sqlx::query_as(
                "SELECT CASE WHEN n.nspname = 'public' THEN c.relname::text ELSE n.nspname || '.' || c.relname END, GREATEST(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1",
            )
            .fetch_all(&mut conn)
            .await
            .map_err(|e| AppError::internal(e.to_string()))?;
            let _ = conn.close().await;
            r
        }
    };
    Ok(Json(list.into_iter().map(|(name, rows, size)| json!({ "name": name, "rows": rows, "size_bytes": size })).collect()))
}

// ---------------------------------------------------------------- SQL console

#[derive(Deserialize)]
struct QueryReq {
    sql: String,
    limit: Option<usize>,
}

#[derive(Serialize, Default)]
struct StmtResult {
    statement: String,
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    affected: Option<u64>,
    truncated: bool,
    error: Option<String>,
}

/// Credentials the console uses: the database's first user, else the panel admin (limited to that database).
async fn console_login(state: &AppState, row: &DbRow, e: Engine) -> AppResult<(String, String)> {
    for (_, uname, enc, _, _) in db_users(state, row.id).await? {
        if let Some(enc) = enc {
            if let Ok(pw) = state.vault.decrypt(&enc) {
                return Ok((uname, pw));
            }
        }
    }
    Ok((engine::ADMIN_USER.into(), engine::admin_password(e)?))
}

fn cell_mysql(row: &sqlx::mysql::MySqlRow, i: usize, ty: &str) -> Value {
    match row.try_get_raw(i) {
        Ok(v) if v.is_null() => return Value::Null,
        Err(_) => return Value::Null,
        _ => {}
    }
    if sql::is_binary(ty) {
        return row.try_get_unchecked::<Vec<u8>, _>(i).map(|b| sql::bin_cell(&b)).unwrap_or(Value::Null);
    }
    match row.try_get_unchecked::<String, _>(i) {
        Ok(s) => sql::text_cell(ty, s),
        Err(_) => row.try_get_unchecked::<Vec<u8>, _>(i).map(|b| sql::bin_cell(&b)).unwrap_or(Value::Null),
    }
}

fn cell_pg(row: &sqlx::postgres::PgRow, i: usize, ty: &str) -> Value {
    match row.try_get_raw(i) {
        Ok(v) if v.is_null() => return Value::Null,
        Err(_) => return Value::Null,
        _ => {}
    }
    match row.try_get_unchecked::<String, _>(i) {
        Ok(s) => sql::text_cell(ty, s),
        Err(_) => row.try_get_unchecked::<Vec<u8>, _>(i).map(|b| sql::bin_cell(&b)).unwrap_or(Value::Null),
    }
}

macro_rules! run_statements {
    ($conn:expr, $stmts:expr, $limit:expr, $cell:ident) => {{
        let mut results: Vec<StmtResult> = Vec::new();
        for stmt in $stmts {
            let mut r = StmtResult { statement: stmt.chars().take(200).collect(), ..Default::default() };
            let outcome = tokio::time::timeout(STATEMENT_TIMEOUT, async {
                let mut stream = sqlx::raw_sql(AssertSqlSafe(stmt.clone())).fetch_many(&mut *$conn);
                let mut seen: usize = 0;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(sqlx::Either::Left(done)) => {
                            if r.columns.is_empty() {
                                r.affected = Some(done.rows_affected());
                            }
                        }
                        Ok(sqlx::Either::Right(row)) => {
                            if r.columns.is_empty() {
                                r.columns = row.columns().iter().map(|c| c.name().to_string()).collect();
                            }
                            seen += 1;
                            if seen > $limit {
                                r.truncated = true;
                                if seen > 200_000 {
                                    break;
                                }
                                continue;
                            }
                            let types: Vec<String> = row.columns().iter().map(|c| c.type_info().name().to_string()).collect();
                            r.rows.push((0..types.len()).map(|i| $cell(&row, i, &types[i])).collect());
                        }
                        Err(e) => {
                            r.error = Some(match e {
                                sqlx::Error::Database(d) => d.message().to_string(),
                                other => other.to_string(),
                            });
                            break;
                        }
                    }
                }
            })
            .await;
            let failed = r.error.is_some();
            if outcome.is_err() {
                r.error = Some(format!("The statement ran longer than {} s and was stopped.", STATEMENT_TIMEOUT.as_secs()));
            }
            let stop = failed || outcome.is_err();
            results.push(r);
            if stop {
                break;
            }
        }
        results
    }};
}

async fn query(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(req): Json<QueryReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let (row, lvl) = load_db(&state, &user, id, act::DB_QUERY_READ).await?;
    let e = Engine::parse(&row.engine)?;
    if req.sql.len() > 2 * 1024 * 1024 {
        return Err(AppError::bad("The script is too long (2 MB max). Use Import for dumps."));
    }
    // operators: one read-only statement, in a read-only session
    let read_only = lvl < act::DB_QUERY_WRITE;
    if read_only {
        acl::read_only_sql(&req.sql).map_err(AppError::forbidden)?;
    }
    let limit = req.limit.unwrap_or(1000).clamp(1, 10_000);
    let (login, password) = console_login(&state, &row, e).await?;
    let started = Instant::now();
    let results = match e {
        Engine::Mariadb => {
            let stmts = sql::split(&req.sql, Dialect::MySql);
            let mut conn = sqlx::MySqlConnection::connect_with(&engine::mysql_opts(&login, &password, Some(&row.name)))
                .await
                .map_err(|err| AppError::bad(format!("Cannot connect as {login}: {err}")))?;
            // MariaDB: server-side limit as well (MySQL ignores the unknown variable)
            let _ = sqlx::raw_sql("SET SESSION max_statement_time = 30").execute(&mut conn).await;
            if read_only {
                sqlx::raw_sql("SET SESSION TRANSACTION READ ONLY").execute(&mut conn).await.map_err(|err| AppError::internal(format!("read-only session: {err}")))?;
            }
            let r = run_statements!(&mut conn, stmts, limit, cell_mysql);
            let _ = conn.close().await;
            r
        }
        Engine::Postgres => {
            let stmts = sql::split(&req.sql, Dialect::Postgres);
            let mut conn = sqlx::PgConnection::connect_with(&engine::pg_opts(&login, &password, &row.name))
                .await
                .map_err(|err| AppError::bad(format!("Cannot connect as {login}: {err}")))?;
            let _ = sqlx::raw_sql("SET statement_timeout = '30s'").execute(&mut conn).await;
            if read_only {
                sqlx::raw_sql("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY").execute(&mut conn).await.map_err(|err| AppError::internal(format!("read-only session: {err}")))?;
            }
            let r = run_statements!(&mut conn, stmts, limit, cell_pg);
            let _ = conn.close().await;
            r
        }
    };
    let first: String = req.sql.chars().take(300).collect();
    audit(&state, Some(&user), "database.query", &row.name, &first, &ip(&headers)).await;
    Ok(Json(json!({ "results": results, "elapsed_ms": started.elapsed().as_millis() as u64 })))
}

// ---------------------------------------------------------------- backups and imports

pub(crate) fn backup_dir(owner: &str) -> PathBuf {
    PathBuf::from(cockpit_proto::paths::BACKUP_DIR).join(owner)
}

async fn have(program: &str) -> bool {
    tokio::process::Command::new(program).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().await.map(|s| s.success()).unwrap_or(false)
}

/// Dump `row` into `file` (compressed): the dump tool's stdout goes through zstd (or gzip).
pub(crate) async fn dump_to(row: &DbRow, e: Engine, file: &FsPath, job: &JobHandle) -> AppResult<()> {
    let pw = engine::admin_password(e)?;
    let mut dump = match e {
        Engine::Mariadb => {
            let tool = if have("mariadb-dump").await { "mariadb-dump" } else { "mysqldump" };
            let mut c = tokio::process::Command::new(tool);
            c.env("MYSQL_PWD", &pw).args([
                "--single-transaction",
                "--quick",
                "--routines",
                "--triggers",
                "--events",
                "--default-character-set=utf8mb4",
                "--protocol=socket",
            ]);
            c.arg(format!("--socket={}", engine::mariadb_socket())).arg(format!("--user={}", engine::ADMIN_USER)).arg("--").arg(&row.name);
            c
        }
        Engine::Postgres => {
            let mut c = tokio::process::Command::new("pg_dump");
            c.env("PGPASSWORD", &pw)
                .arg(format!("--host={}", engine::pg_host()))
                .arg(format!("--port={}", engine::pg_port()))
                .arg(format!("--username={}", engine::ADMIN_USER))
                .args(["--no-owner", "--no-privileges", "--format=plain"])
                .arg(format!("--dbname={}", row.name));
            c
        }
    };
    let zstd = file.extension().is_some_and(|x| x == "zst");
    let out = std::fs::File::create(file)?;
    let mut comp = tokio::process::Command::new(if zstd { "zstd" } else { "gzip" });
    comp.args(if zstd { vec!["-q", "-c", "-3"] } else { vec!["-c", "-6"] }).stdin(Stdio::piped()).stdout(Stdio::from(out)).stderr(Stdio::null());
    let mut comp = comp.spawn().map_err(|err| AppError::internal(format!("Cannot run the compressor: {err}")))?;
    dump.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = dump.spawn().map_err(|err| AppError::internal(format!("Cannot run the dump tool ({}): {err}", e.label())))?;
    let mut so = child.stdout.take().expect("piped");
    let se = child.stderr.take().expect("piped");
    let mut ci = comp.stdin.take().expect("piped");
    let copy = tokio::spawn(async move {
        let r = tokio::io::copy(&mut so, &mut ci).await;
        let _ = ci.shutdown().await;
        r
    });
    let j = job.clone();
    let errs = tokio::spawn(async move {
        let mut last = String::new();
        let mut lines = BufReader::new(se).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            j.log(l.clone());
            last = l;
        }
        last
    });
    let status = child.wait().await?;
    let copied = copy.await.map_err(|err| AppError::internal(err.to_string()))??;
    let last = errs.await.unwrap_or_default();
    let cstatus = comp.wait().await?;
    if !status.success() {
        return Err(AppError::bad(if last.is_empty() { format!("The dump failed ({status}).") } else { last }));
    }
    if !cstatus.success() {
        return Err(AppError::internal("The compressor failed."));
    }
    job.log(format!("{copied} bytes of SQL dumped."));
    Ok(())
}

/// Start a backup job of a database (also used by the backups module and its schedules).
pub async fn backup_database(state: &AppState, user: &CurrentUser, db_id: i64, schedule_id: Option<i64>) -> AppResult<String> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(state, user, db_id, act::DB_BACKUP).await?;
    let e = Engine::parse(&row.engine)?;
    engine::admin_password(e)?;
    let ext = if have("zstd").await { "sql.zst" } else { "sql.gz" };
    let file_name = format!("db-{}-{}.{ext}", row.name, chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    cockpit_proto::ops::backup_file_name(&file_name).map_err(AppError::bad)?;
    let dir = backup_dir(&row.owner);
    tokio::fs::create_dir_all(&dir).await?;
    let path = dir.join(&file_name);
    let bid = sqlx::query("INSERT INTO backups (owner_id, kind, target_id, target_name, file_name, status, schedule_id, created_at) VALUES (?, 'database', ?, ?, ?, 'running', ?, ?)")
        .bind(row.owner_id)
        .bind(row.id)
        .bind(&row.name)
        .bind(&file_name)
        .bind(schedule_id)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    let job = state.jobs.start("database.backup", user.id);
    job.log(format!("Backing up {} ({}) to {file_name}", row.name, e.label()));
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let r = dump_to(&row, e, &path, &j).await;
        let size = tokio::fs::metadata(&path).await.map(|m| m.len() as i64).unwrap_or(0);
        match &r {
            Ok(()) => {
                let _ = sqlx::query("UPDATE backups SET status = 'done', size = ? WHERE id = ?").bind(size).bind(bid).execute(&st.db).await;
            }
            Err(err) => {
                let _ = tokio::fs::remove_file(&path).await;
                let _ = sqlx::query("UPDATE backups SET status = 'error', error = ? WHERE id = ?").bind(&err.message).bind(bid).execute(&st.db).await;
            }
        }
        j.finish(r.map(|_| json!({ "backup_id": bid, "file_name": file_name, "size": size })));
    });
    Ok(job.id)
}

/// Feed an SQL file (.sql, .sql.gz, .sql.zst) into a database. PostgreSQL runs as the database's first user (so
/// it owns what the file creates), MariaDB as the panel admin.
pub(crate) async fn import_file(state: &AppState, row: &DbRow, e: Engine, file: &FsPath, job: &JobHandle) -> AppResult<()> {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut client = match e {
        Engine::Mariadb => {
            let pw = engine::admin_password(e)?;
            let tool = if have("mariadb").await { "mariadb" } else { "mysql" };
            let mut c = tokio::process::Command::new(tool);
            c.env("MYSQL_PWD", pw)
                .arg("--protocol=socket")
                .arg(format!("--socket={}", engine::mariadb_socket()))
                .arg(format!("--user={}", engine::ADMIN_USER))
                .arg("--default-character-set=utf8mb4")
                .arg(format!("--database={}", row.name));
            c
        }
        Engine::Postgres => {
            let (login, pw) = console_login(state, row, e).await?;
            let mut c = tokio::process::Command::new("psql");
            c.env("PGPASSWORD", pw)
                .arg(format!("--host={}", engine::pg_host()))
                .arg(format!("--port={}", engine::pg_port()))
                .arg(format!("--username={login}"))
                .arg(format!("--dbname={}", row.name))
                .args(["--no-psqlrc", "--quiet", "--set=ON_ERROR_STOP=1"]);
            c
        }
    };
    client.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = client.spawn().map_err(|err| AppError::internal(format!("Cannot run the {} client: {err}", e.label())))?;
    let mut ci = child.stdin.take().expect("piped");
    let se = child.stderr.take().expect("piped");
    let decompress = if name.ends_with(".zst") {
        Some("zstd")
    } else if name.ends_with(".gz") {
        Some("gzip")
    } else {
        None
    };
    let feeder: tokio::task::JoinHandle<std::io::Result<u64>> = match decompress {
        Some(tool) => {
            let src = std::fs::File::open(file)?;
            let mut d = tokio::process::Command::new(tool)
                .args(["-d", "-c"])
                .stdin(Stdio::from(src))
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|err| AppError::internal(format!("Cannot run {tool}: {err}")))?;
            let mut out = d.stdout.take().expect("piped");
            tokio::spawn(async move {
                let n = tokio::io::copy(&mut out, &mut ci).await;
                let _ = ci.shutdown().await;
                let _ = d.wait().await;
                n
            })
        }
        None => {
            let mut src = tokio::fs::File::open(file).await?;
            tokio::spawn(async move {
                let n = tokio::io::copy(&mut src, &mut ci).await;
                let _ = ci.shutdown().await;
                n
            })
        }
    };
    let j = job.clone();
    let errs = tokio::spawn(async move {
        let mut last = String::new();
        let mut lines = BufReader::new(se).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            j.log(l.clone());
            last = l;
        }
        last
    });
    let status = child.wait().await?;
    let fed = feeder.await.map_err(|err| AppError::internal(err.to_string()))?;
    let last = errs.await.unwrap_or_default();
    if !status.success() {
        return Err(AppError::bad(if last.is_empty() { format!("The import failed ({status}).") } else { last }));
    }
    if let Ok(n) = fed {
        job.log(format!("{n} bytes of SQL imported."));
    }
    Ok(())
}

/// Restore a database backup (backups row of kind 'database') into its database.
pub async fn restore_database(state: &AppState, user: &CurrentUser, backup_id: i64) -> AppResult<String> {
    user.require(Feature::Dbms)?;
    let b: Option<(i64, String, Option<i64>, String, String)> =
        sqlx::query_as("SELECT owner_id, kind, target_id, file_name, status FROM backups WHERE id = ?").bind(backup_id).fetch_optional(&state.db).await?;
    let (owner_id, kind, target_id, file_name, status) = b.ok_or_else(|| AppError::not_found("No such backup."))?;
    // the backup's database decides (managers of a shared database may restore it)
    if kind != "database" {
        return Err(AppError::bad("This backup is not a database backup."));
    }
    if status != "done" {
        return Err(AppError::bad("This backup did not finish."));
    }
    cockpit_proto::ops::backup_file_name(&file_name).map_err(AppError::bad)?;
    let target_id = target_id.ok_or_else(|| AppError::bad("The database of this backup no longer exists."))?;
    let row = match load_db(state, user, target_id, act::DB_BACKUP).await {
        Ok((r, _)) if r.owner_id == owner_id => r,
        Ok(_) => return Err(AppError::not_found("No such backup.")),
        Err(e) if e.status == axum::http::StatusCode::FORBIDDEN => return Err(e),
        Err(_) if !user.can_touch(owner_id) => return Err(AppError::not_found("No such backup.")),
        Err(_) => return Err(AppError::bad("The database of this backup no longer exists.")),
    };
    let e = Engine::parse(&row.engine)?;
    let (owner, _) = owner_name(state, owner_id).await?;
    let path = backup_dir(&owner).join(&file_name);
    if !path.exists() {
        return Err(AppError::not_found("The backup file is missing."));
    }
    let job = state.jobs.start("database.restore", user.id);
    job.log(format!("Restoring {file_name} into {}", row.name));
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let r = import_file(&st, &row, e, &path, &j).await.map(|_| json!({ "database": row.name }));
        j.finish(r);
    });
    Ok(job.id)
}

async fn backup(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<(StatusCode, Json<Value>)> {
    let job_id = backup_database(&state, &user, id, None).await?;
    audit(&state, Some(&user), "database.backup", &id.to_string(), "", &ip(&headers)).await;
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job_id }))))
}

async fn import(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, mut form: Multipart) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(&state, &user, id, act::DB_IMPORT).await?;
    let e = Engine::parse(&row.engine)?;
    let tmp_dir = PathBuf::from(cockpit_proto::paths::STATE_DIR).join("tmp");
    let tmp_dir = if tokio::fs::create_dir_all(&tmp_dir).await.is_ok() { tmp_dir } else { std::env::temp_dir() };
    let mut saved: Option<PathBuf> = None;
    while let Some(mut field) = form.next_field().await.map_err(|err| AppError::bad(format!("Upload: {err}")))? {
        if field.name() != Some("file") {
            continue;
        }
        let original = field.file_name().unwrap_or("import.sql").to_ascii_lowercase();
        let ext = if original.ends_with(".sql.zst") || original.ends_with(".zst") {
            "sql.zst"
        } else if original.ends_with(".sql.gz") || original.ends_with(".gz") {
            "sql.gz"
        } else if original.ends_with(".sql") {
            "sql"
        } else {
            return Err(AppError::bad("Upload a .sql, .sql.gz or .sql.zst file."));
        };
        let path = tmp_dir.join(format!("import-{}.{ext}", crate::crypto::token(9)));
        let mut f = tokio::fs::File::create(&path).await?;
        while let Some(chunk) = field.chunk().await.map_err(|err| AppError::bad(format!("Upload: {err}")))? {
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
        saved = Some(path);
        break;
    }
    let path = saved.ok_or_else(|| AppError::bad("Send the SQL file in the \"file\" field."))?;
    let job = state.jobs.start("database.import", user.id);
    job.log(format!("Importing into {}", row.name));
    audit(&state, Some(&user), "database.import", &row.name, "", &ip(&headers)).await;
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let r = import_file(&st, &row, e, &path, &j).await.map(|_| json!({ "database": row.name }));
        let _ = tokio::fs::remove_file(&path).await;
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

// ---------------------------------------------------------------- users

async fn user_json(state: &AppState, u: &UserRow) -> AppResult<Value> {
    let grants: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT d.id, d.name, g.privileges, g.custom FROM database_grants g JOIN databases d ON d.id = g.database_id WHERE g.db_user_id = ? ORDER BY d.name",
    )
    .bind(u.id)
    .fetch_all(&state.db)
    .await?;
    let mut v = serde_json::to_value(u).unwrap_or(Value::Null);
    v["grants"] = json!(grants
        .into_iter()
        .map(|(id, name, p, c)| json!({ "database_id": id, "database": name, "privileges": p, "custom": serde_json::from_str::<Vec<String>>(&c).unwrap_or_default() }))
        .collect::<Vec<_>>());
    v["limits"] = json!(access::Limits::of(u));
    v["remote_hosts"] = json!(access::hosts_of(state, u.id).await?.into_iter().map(|(host, note, created_at)| json!({"host": host, "note": note, "created_at": created_at})).collect::<Vec<_>>());
    let port = if u.engine == "mariadb" { 3306 } else { 5432 };
    v["connection"] = json!({ "host": crate::routes::admin::get_setting(state, "public_ipv4").await, "port": port, "ssl_required": true });
    Ok(v)
}

async fn list_users(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OwnerFilter>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let rows: Vec<UserRow> = match user.list_scope(q.owner_id) {
        Some(id) => sqlx::query_as(AssertSqlSafe(format!("{USER_SELECT} WHERE x.owner_id = ? ORDER BY x.engine, x.username"))).bind(id).fetch_all(&state.db).await?,
        None => sqlx::query_as(AssertSqlSafe(format!("{USER_SELECT} ORDER BY x.engine, x.username"))).fetch_all(&state.db).await?,
    };
    let mut out = Vec::new();
    for r in &rows {
        out.push(user_json(&state, r).await?);
    }
    Ok(Json(out))
}

#[derive(Deserialize, Clone)]
struct GrantReq {
    database_id: i64,
    privileges: String,
    #[serde(default)]
    custom: Vec<String>,
}

#[derive(Deserialize, Clone)]
struct RemoteHostReq {
    host: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    allow_any: bool,
}

#[derive(Deserialize)]
struct CreateUserReq {
    engine: String,
    username: String,
    password: Option<String>,
    #[serde(default)]
    grants: Vec<GrantReq>,
    owner_id: Option<i64>,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    limits: Option<access::Limits>,
    #[serde(default)]
    remote_hosts: Vec<RemoteHostReq>,
}

/// Replace a user's grants with `wanted` (database ids must belong to the user's owner and engine).
async fn set_grants(state: &AppState, u: &UserRow, wanted: &[GrantReq]) -> AppResult<()> {
    let e = Engine::parse(&u.engine)?;
    let pe = access::proto_engine(e);
    let mut targets: Vec<(i64, String, String, Vec<String>)> = Vec::new();
    for g in wanted {
        let custom = if g.privileges == "custom" {
            cockpit_proto::dbtune::check_privileges(pe, &g.custom).map_err(AppError::bad)?
        } else {
            engine::my_privileges(&g.privileges)?;
            Vec::new()
        };
        let d: Option<(String, i64, String)> = sqlx::query_as("SELECT name, owner_id, engine FROM databases WHERE id = ?").bind(g.database_id).fetch_optional(&state.db).await?;
        let (name, owner_id, eng) = d.ok_or_else(|| AppError::bad(format!("Unknown database {}.", g.database_id)))?;
        if owner_id != u.owner_id || eng != u.engine {
            return Err(AppError::bad(format!("The database {name} cannot be granted to this user.")));
        }
        targets.push((g.database_id, name, g.privileges.clone(), custom));
    }
    let hosts = access::my_accounts(state, u).await?;
    let current: Vec<(i64, String)> =
        sqlx::query_as("SELECT d.id, d.name FROM database_grants g JOIN databases d ON d.id = g.database_id WHERE g.db_user_id = ?").bind(u.id).fetch_all(&state.db).await?;
    let mut changed_set = false;
    for (db_id, db_name) in &current {
        if !targets.iter().any(|t| t.0 == *db_id) {
            apply_grant(e, db_name, &u.username, &hosts, None).await?;
            sqlx::query("DELETE FROM database_grants WHERE db_user_id = ? AND database_id = ?").bind(u.id).bind(db_id).execute(&state.db).await?;
            changed_set = true;
        }
    }
    for (db_id, db_name, level, custom) in &targets {
        apply_grant(e, db_name, &u.username, &hosts, Some((level, custom))).await?;
        changed_set |= !current.iter().any(|c| c.0 == *db_id);
        sqlx::query("INSERT OR REPLACE INTO database_grants (db_user_id, database_id, privileges, custom) VALUES (?, ?, ?, ?)")
            .bind(u.id)
            .bind(db_id)
            .bind(level)
            .bind(serde_json::to_string(custom).unwrap_or_else(|_| "[]".into()))
            .execute(&state.db)
            .await?;
    }
    // PostgreSQL: pg_hba lines follow the granted databases
    if changed_set && e == Engine::Postgres && access::has_remote(state, u.id).await {
        access::sync_remote(state, "panel", e).await?;
    }
    Ok(())
}

/// Grants on one database (phase 9: managers of a shared database): the owner's users of that engine.
async fn db_grants(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(&state, &user, id, act::DB_GRANTS).await?;
    let users: Vec<(i64, String)> = sqlx::query_as("SELECT id, username FROM database_users WHERE owner_id = ? AND engine = ? ORDER BY username")
        .bind(row.owner_id)
        .bind(&row.engine)
        .fetch_all(&state.db)
        .await?;
    let mut out = Vec::new();
    for (uid, uname) in users {
        let g: Option<(String, String)> = sqlx::query_as("SELECT privileges, custom FROM database_grants WHERE db_user_id = ? AND database_id = ?").bind(uid).bind(id).fetch_optional(&state.db).await?;
        out.push(json!({
            "db_user_id": uid, "username": uname,
            "privileges": g.as_ref().map(|x| x.0.clone()),
            "custom": g.map(|x| serde_json::from_str::<Vec<String>>(&x.1).unwrap_or_default()).unwrap_or_default(),
        }));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct DbGrantReq {
    db_user_id: i64,
    /// all | readwrite | readonly | custom; null = remove the grant
    privileges: Option<String>,
    #[serde(default)]
    custom: Vec<String>,
}

/// Set or remove one user's grant on this database (the user stays the owner's).
async fn set_db_grant(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(req): Json<DbGrantReq>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Dbms)?;
    let (row, _) = load_db(&state, &user, id, act::DB_GRANTS).await?;
    let u: Option<UserRow> = sqlx::query_as(AssertSqlSafe(format!("{USER_SELECT} WHERE x.id = ?"))).bind(req.db_user_id).fetch_optional(&state.db).await?;
    let u = u.filter(|u| u.owner_id == row.owner_id && u.engine == row.engine).ok_or_else(|| AppError::not_found("No such database user."))?;
    let e = Engine::parse(&row.engine)?;
    let hosts = access::my_accounts(&state, &u).await?;
    match &req.privileges {
        None => {
            apply_grant(e, &row.name, &u.username, &hosts, None).await?;
            sqlx::query("DELETE FROM database_grants WHERE db_user_id = ? AND database_id = ?").bind(u.id).bind(id).execute(&state.db).await?;
        }
        Some(level) => {
            let custom = if level == "custom" {
                cockpit_proto::dbtune::check_privileges(access::proto_engine(e), &req.custom).map_err(AppError::bad)?
            } else {
                engine::my_privileges(level)?;
                Vec::new()
            };
            apply_grant(e, &row.name, &u.username, &hosts, Some((level, &custom))).await?;
            sqlx::query("INSERT OR REPLACE INTO database_grants (db_user_id, database_id, privileges, custom) VALUES (?, ?, ?, ?)")
                .bind(u.id)
                .bind(id)
                .bind(level)
                .bind(serde_json::to_string(&custom).unwrap_or_else(|_| "[]".into()))
                .execute(&state.db)
                .await?;
        }
    }
    if e == Engine::Postgres && access::has_remote(&state, u.id).await {
        access::sync_remote(&state, &user.username, e).await?;
    }
    audit(&state, Some(&user), "database.grant", &row.name, &format!("{} {}", u.username, req.privileges.as_deref().unwrap_or("none")), &ip(&headers)).await;
    db_grants(State(state), user, Path(id)).await
}

/// Lock and resource limits on every account of a user.
async fn apply_lock_limits(state: &AppState, u: &UserRow, locked: Option<bool>, limits: Option<&access::Limits>) -> AppResult<()> {
    let e = Engine::parse(&u.engine)?;
    match e {
        Engine::Mariadb => {
            let acct = |h: &str| format!("{}@{}", engine::lit_my(&u.username), engine::lit_my(h));
            if let Some(l) = limits {
                access::my_each(state, u, |h| format!("ALTER USER {} {}", acct(h), access::my_limits_clause(l))).await?;
            }
            if let Some(lk) = locked {
                access::my_each(state, u, |h| format!("ALTER USER {} ACCOUNT {}", acct(h), if lk { "LOCK" } else { "UNLOCK" })).await?;
            }
        }
        Engine::Postgres => {
            let q = engine::q_pg(&u.username);
            if let Some(l) = limits {
                let n = if l.max_user_connections == 0 { -1 } else { l.max_user_connections };
                engine::admin_exec(e, &format!("ALTER ROLE {q} CONNECTION LIMIT {n}")).await?;
            }
            if let Some(lk) = locked {
                engine::admin_exec(e, &format!("ALTER ROLE {q} {}", if lk { "NOLOGIN" } else { "LOGIN" })).await?;
            }
        }
    }
    if let Some(l) = limits {
        sqlx::query("UPDATE database_users SET max_user_connections = ?, max_queries_per_hour = ?, max_updates_per_hour = ?, max_connections_per_hour = ? WHERE id = ?")
            .bind(l.max_user_connections)
            .bind(l.max_queries_per_hour)
            .bind(l.max_updates_per_hour)
            .bind(l.max_connections_per_hour)
            .bind(u.id)
            .execute(&state.db)
            .await?;
    }
    if let Some(lk) = locked {
        sqlx::query("UPDATE database_users SET locked = ? WHERE id = ?").bind(lk).bind(u.id).execute(&state.db).await?;
    }
    Ok(())
}

async fn create_user(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<CreateUserReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let e = Engine::parse(&req.engine)?;
    let owner_id = user.owner_for_create(req.owner_id);
    let (owner, owner_admin) = owner_name(&state, owner_id).await?;
    let uname = owned_name(&owner, owner_admin, &req.username)?;
    if uname == engine::ADMIN_USER || uname == "root" || uname == "postgres" || uname == "mysql" {
        return Err(AppError::bad("That user name is reserved."));
    }
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM database_users WHERE engine = ? AND username = ?").bind(e.as_str()).bind(&uname).fetch_optional(&state.db).await?;
    if exists.is_some() {
        return Err(AppError::conflict(format!("The user {uname} already exists.")));
    }
    if let Some(l) = &req.limits {
        l.check()?;
    }
    if !req.remote_hosts.is_empty() && !user.is_admin() && !user.perms.can_db_remote {
        return Err(AppError::forbidden("Remote database access is not enabled for your account."));
    }
    let (id, password) = make_user(&state, e, owner_id, &uname, req.password.clone()).await?;
    let row = load_user(&state, &user, id).await?;
    set_grants(&state, &row, &req.grants).await?;
    if req.locked || req.limits.is_some() {
        apply_lock_limits(&state, &row, req.locked.then_some(true), req.limits.as_ref()).await?;
    }
    let row = load_user(&state, &user, id).await?;
    let mut restart_required = false;
    for h in &req.remote_hosts {
        let r = access::add_source(&state, &user, &row, &h.host, h.note.as_deref(), h.allow_any).await?;
        restart_required |= r["restart_required"].as_bool().unwrap_or(false);
    }
    audit(&state, Some(&user), "database.user.create", &uname, e.as_str(), &ip(&headers)).await;
    let mut v = user_json(&state, &row).await?;
    v["password"] = json!(password);
    v["restart_required"] = json!(restart_required);
    Ok(Json(v))
}

#[derive(Deserialize)]
struct UpdateUserReq {
    password: Option<String>,
    grants: Option<Vec<GrantReq>>,
    locked: Option<bool>,
    limits: Option<access::Limits>,
}

async fn update_user(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(req): Json<UpdateUserReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let row = load_user(&state, &user, id).await?;
    let e = Engine::parse(&row.engine)?;
    if let Some(pw) = req.password.as_ref().filter(|p| !p.is_empty()) {
        cockpit_proto::validate::password(pw).map_err(AppError::bad)?;
        match e {
            // every account: localhost and the remote sources share the password
            Engine::Mariadb => access::my_each(&state, &row, |h| engine::my_set_password(&row.username, h, pw)).await?,
            Engine::Postgres => engine::admin_exec(e, &engine::pg_set_password(&row.username, pw)).await?,
        }
        sqlx::query("UPDATE database_users SET password_enc = ? WHERE id = ?").bind(state.vault.encrypt(pw)).bind(id).execute(&state.db).await?;
        audit(&state, Some(&user), "database.user.password", &row.username, "", &ip(&headers)).await;
    }
    if let Some(g) = &req.grants {
        set_grants(&state, &row, g).await?;
        audit(&state, Some(&user), "database.user.grants", &row.username, "", &ip(&headers)).await;
    }
    if let Some(l) = &req.limits {
        l.check()?;
    }
    if req.locked.is_some() || req.limits.is_some() {
        apply_lock_limits(&state, &row, req.locked, req.limits.as_ref()).await?;
        let what = match (req.locked, req.limits.is_some()) {
            (Some(true), _) => "locked",
            (Some(false), _) => "unlocked",
            _ => "limits",
        };
        audit(&state, Some(&user), "database.user.access", &row.username, what, &ip(&headers)).await;
    }
    let row = load_user(&state, &user, id).await?;
    Ok(Json(user_json(&state, &row).await?))
}

async fn user_password(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::Dbms)?;
    let row = load_user(&state, &user, id).await?;
    let enc = row.password_enc.as_deref().ok_or_else(|| AppError::not_found("The panel does not know this password. Set a new one."))?;
    let pw = state.vault.decrypt(enc).map_err(|_| AppError::internal("The saved password cannot be decrypted."))?;
    audit(&state, Some(&user), "database.user.reveal", &row.username, "", &ip(&headers)).await;
    Ok(Json(json!({ "password": pw })))
}

pub(crate) async fn remove_user(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Dbms)?;
    let row = load_user(&state, &user, id).await?;
    let e = Engine::parse(&row.engine)?;
    let had_remote = access::has_remote(&state, row.id).await;
    match e {
        Engine::Mariadb => {
            for h in access::my_accounts(&state, &row).await? {
                engine::admin_exec(e, &engine::my_drop_user(&row.username, &h)).await?;
            }
        }
        Engine::Postgres => {
            let q = engine::q_pg(&row.username);
            // databases it owns go to the panel admin, then its objects in every panel database
            let owned: Vec<String> = sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE pg_get_userbyid(datdba) = $1")
                .bind(&row.username)
                .fetch_all(engine::pg_admin().await?)
                .await
                .map_err(|err| AppError::internal(err.to_string()))?;
            for d in &owned {
                engine::admin_exec(e, &format!("ALTER DATABASE {} OWNER TO CURRENT_USER", engine::q_pg(d))).await?;
            }
            let dbs: Vec<String> = sqlx::query_scalar("SELECT name FROM databases WHERE engine = 'postgres'").fetch_all(&state.db).await?;
            for d in dbs {
                if let Ok(mut conn) = engine::pg_admin_in(&d).await {
                    let _ = engine::pg_exec_in(&mut conn, &format!("REASSIGN OWNED BY {q} TO CURRENT_USER")).await;
                    let _ = engine::pg_exec_in(&mut conn, &format!("DROP OWNED BY {q}")).await;
                    let _ = conn.close().await;
                }
            }
            engine::admin_exec(e, &format!("DROP ROLE IF EXISTS {q}")).await?;
        }
    }
    sqlx::query("DELETE FROM database_users WHERE id = ?").bind(id).execute(&state.db).await?;
    if had_remote {
        if let Err(err) = access::sync_remote(&state, &user.username, e).await {
            tracing::warn!("remote access sync after deleting {}: {err}", row.username);
        }
    }
    audit(&state, Some(&user), "database.user.delete", &row.username, e.as_str(), &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(owned_name("budi", false, "shop").unwrap(), "budi_shop");
        assert_eq!(owned_name("budi", false, "budi_shop").unwrap(), "budi_shop");
        assert_eq!(owned_name("admin1", true, "shop").unwrap(), "shop");
        assert!(owned_name("budi", false, "x;drop").is_err());
    }

    #[test]
    fn service_state() {
        let v = json!([{ "name": "mariadb", "active": "active" }, { "name": "postgresql", "active": "inactive" }]);
        assert_eq!(service_active(&v, "mariadb"), Some(true));
        assert_eq!(service_active(&v, "postgresql"), Some(false));
        assert_eq!(service_active(&json!({ "mariadb": "active" }), "mariadb"), Some(true));
        assert_eq!(service_active(&Value::Null, "mariadb"), None);
    }

    #[test]
    fn install_probes_per_family() {
        // Debian: the probes of release 0.1
        assert_eq!(server_probes(Family::Debian, Engine::Mariadb), &["/usr/sbin/mariadbd", "/usr/sbin/mysqld"]);
        assert_eq!(server_probes(Family::Debian, Engine::Postgres), &["/usr/lib/postgresql"]);
        // Rocky 9 (MariaDB 10.11 from rpm.mariadb.org, AppStream postgresql-server 16): /usr/sbin/mariadbd, /usr/bin/postgres
        assert_eq!(server_probes(Family::Rhel, Engine::Mariadb)[0], "/usr/sbin/mariadbd");
        assert_eq!(server_probes(Family::Rhel, Engine::Postgres), &["/usr/bin/postgres"]);
        // Arch: /usr/bin/mariadbd (/usr/sbin is a link to it), /usr/bin/postgres
        assert_eq!(server_probes(Family::Arch, Engine::Mariadb)[0], "/usr/bin/mariadbd");
        assert_eq!(server_probes(Family::Arch, Engine::Postgres), &["/usr/bin/postgres"]);
    }
}
