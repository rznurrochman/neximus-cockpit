//! Cron jobs: kept in the panel database, written as /etc/cron.d/neximus-<linux user> by the agent; they run as
//! the owner's Linux user.
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{validate, CronEntry, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/cron", get(list).post(create))
        .route("/api/cron/{id}", axum::routing::put(update).delete(remove))
        .route("/api/cron/{id}/run", post(run))
}

#[derive(sqlx::FromRow, Clone)]
struct Row {
    id: i64,
    owner_id: i64,
    name: String,
    schedule: String,
    command: String,
    enabled: bool,
    created_at: i64,
}

async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    let next = crate::cronexpr::parse(&r.schedule).map(|s| s.next_runs(crate::util::now(), 3)).unwrap_or_default();
    Ok(json!({"id": r.id, "owner_id": r.owner_id, "owner": crate::usage::username(state, r.owner_id).await?, "name": r.name, "schedule": r.schedule, "command": r.command, "enabled": r.enabled, "created_at": r.created_at, "next_runs": next}))
}

async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM cron_jobs WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

/// Write every job of an owner (the agent replaces the whole file).
pub(crate) async fn sync(state: &AppState, actor: &str, owner_id: i64) -> AppResult<()> {
    let owner = crate::usage::username(state, owner_id).await?;
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM cron_jobs WHERE owner_id = ? ORDER BY id").bind(owner_id).fetch_all(&state.db).await?;
    let jobs = rows.into_iter().map(|r| CronEntry { id: r.id, schedule: r.schedule, command: r.command, enabled: r.enabled }).collect();
    state.agent.call(actor, Op::CronWrite { owner, jobs }).await?;
    Ok(())
}

/// Rewrite every owner's cron file once (security review X2: tenants' jobs now run under
/// `setpriv --no-new-privs`; files written by an older release get it at the first start of this one).
pub async fn resync_once(state: &AppState) {
    const KEY: &str = "cron_files_nnp_v1";
    if crate::db::setting(state, KEY).await.is_some() {
        return;
    }
    let owners: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT owner_id FROM cron_jobs").fetch_all(&state.db).await.unwrap_or_default();
    let mut ok = true;
    for o in owners {
        if let Err(e) = sync(state, "system", o).await {
            tracing::warn!("cron resync of owner {o}: {}", e.message);
            ok = false;
        }
    }
    if ok {
        let _ = crate::db::set_setting(state, KEY, "1").await;
    }
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Cron)?;
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM cron_jobs WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY name").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(to_json(&state, r).await?);
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct Body {
    name: Option<String>,
    schedule: Option<String>,
    command: Option<String>,
    enabled: Option<bool>,
    owner_id: Option<i64>,
}

fn check(name: &str, schedule: &str, command: &str) -> AppResult<()> {
    if name.trim().is_empty() || name.len() > 80 {
        return Err(AppError::bad("Name: 1-80 characters."));
    }
    validate::cron_schedule(schedule).bad()?;
    if crate::cronexpr::parse(schedule).is_none() {
        return Err(AppError::bad("This schedule is not valid."));
    }
    validate::cron_command(command).bad()
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::Cron)?;
    let owner_id = user.owner_for_create(b.owner_id);
    let (name, schedule, command) = (b.name.unwrap_or_default(), b.schedule.unwrap_or_default(), b.command.unwrap_or_default());
    check(&name, &schedule, &command)?;
    let id = sqlx::query("INSERT INTO cron_jobs (owner_id, name, schedule, command, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(owner_id)
        .bind(name.trim())
        .bind(schedule.trim())
        .bind(&command)
        .bind(b.enabled.unwrap_or(true))
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    if let Err(e) = sync(&state, &user.username, owner_id).await {
        sqlx::query("DELETE FROM cron_jobs WHERE id = ?").bind(id).execute(&state.db).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "cron.create", &name, &format!("{schedule} {command}"), "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::Cron)?;
    let old = row(&state, id).await?;
    user.check_owner(old.owner_id)?;
    let mut r = old.clone();
    if let Some(v) = b.name {
        r.name = v.trim().to_string();
    }
    if let Some(v) = b.schedule {
        r.schedule = v.trim().to_string();
    }
    if let Some(v) = b.command {
        r.command = v;
    }
    if let Some(v) = b.enabled {
        r.enabled = v;
    }
    check(&r.name, &r.schedule, &r.command)?;
    let save = |r: Row| {
        let db = state.db.clone();
        async move {
            sqlx::query("UPDATE cron_jobs SET name = ?, schedule = ?, command = ?, enabled = ? WHERE id = ?").bind(r.name).bind(r.schedule).bind(r.command).bind(r.enabled).bind(r.id).execute(&db).await
        }
    };
    save(r.clone()).await?;
    if let Err(e) = sync(&state, &user.username, r.owner_id).await {
        save(old).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "cron.update", &r.name, "", "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Cron)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    sqlx::query("DELETE FROM cron_jobs WHERE id = ?").bind(id).execute(&state.db).await?;
    sync(&state, &user.username, r.owner_id).await?;
    auth::audit(&state, Some(&user), "cron.delete", &r.name, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn run(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::Cron)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    let owner = crate::usage::username(&state, r.owner_id).await?;
    let job = state.jobs.start("cron.run", user.id);
    let job_id = job.id.clone();
    let actor = user.username.clone();
    tokio::spawn(async move {
        let res = state.agent.call_logged(&actor, Op::CronRun { owner, command: r.command }, Some(job.sink())).await;
        job.finish(res);
    });
    Ok(Json(json!({"job_id": job_id})))
}
