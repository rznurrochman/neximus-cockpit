//! Backups of sites (files), databases (dumps, in databases.rs) and stacks (compose folder), on demand or on a
//! schedule with a number of copies to keep. Archives live in /var/lib/cockpit/backups/<dir>/.
use crate::access::{self, Kind, Level};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{paths, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/backups", get(list).post(create))
        .route("/api/backups/schedules", get(schedules).post(add_schedule))
        .route("/api/backups/schedules/{id}", axum::routing::delete(remove_schedule))
        .route("/api/backups/{id}", axum::routing::delete(remove))
        .route("/api/backups/{id}/download", get(download))
        .route("/api/backups/{id}/restore", post(restore))
}

#[derive(sqlx::FromRow, Clone)]
struct Row {
    id: i64,
    owner_id: i64,
    kind: String,
    target_id: Option<i64>,
    target_name: String,
    file_name: String,
    size: i64,
    status: String,
    error: Option<String>,
    schedule_id: Option<i64>,
    created_at: i64,
}

async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM backups WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

/// Folder of a backup file: stacks are archived by root's scope, the rest in the owner's folder.
async fn file_path(state: &AppState, r: &Row) -> AppResult<std::path::PathBuf> {
    let dir = if r.kind == "stack" { "root".to_string() } else { crate::usage::username(state, r.owner_id).await? };
    Ok(std::path::Path::new(paths::BACKUP_DIR).join(dir).join(&r.file_name))
}

async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    Ok(json!({"id": r.id, "owner_id": r.owner_id, "owner": crate::usage::username(state, r.owner_id).await?, "kind": r.kind, "target_id": r.target_id, "target_name": r.target_name, "file_name": r.file_name, "size": r.size, "status": r.status, "error": r.error, "schedule_id": r.schedule_id, "created_at": r.created_at}))
}

fn target_kind(kind: &str) -> Option<Kind> {
    match kind {
        "site" => Some(Kind::Website),
        "stack" => Some(Kind::Stack),
        "database" => Some(Kind::Database),
        _ => None,
    }
}

/// The caller's level on a backup: owner/admin, or the level on its site/stack/database while that target still
/// belongs to the backup's owner (managers of a shared resource back it up and restore it).
async fn backup_level(state: &AppState, user: &CurrentUser, r: &Row) -> AppResult<Level> {
    if user.can_touch(r.owner_id) {
        return Ok(access::level_of(user.id, user.is_admin(), Some(r.owner_id), None));
    }
    let (Some(kind), Some(tid)) = (target_kind(&r.kind), r.target_id) else { return Ok(Level::None) };
    match target_owner(state, &r.kind, tid).await {
        Ok(o) if o == r.owner_id => access::level(&state.db, user, kind, &tid.to_string(), Some(o)).await,
        _ => Ok(Level::None),
    }
}

/// `need` on a backup (404 without access).
async fn backup_need(state: &AppState, user: &CurrentUser, r: &Row, need: Level) -> AppResult<Level> {
    let lvl = backup_level(state, user, r).await?;
    access::check(lvl, need, target_kind(&r.kind).unwrap_or(Kind::Website))?;
    Ok(lvl)
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Backups)?;
    let mut rows: Vec<Row> = sqlx::query_as("SELECT * FROM backups WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY created_at DESC LIMIT 500").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    if !user.is_admin() {
        // backups of sites, stacks and databases shared with me as manager
        for (bk, kind) in [("site", Kind::Website), ("stack", Kind::Stack), ("database", Kind::Database)] {
            for (tid, lvl) in access::shared_ids(&state.db, &user, kind).await? {
                if lvl < Level::Manager {
                    continue;
                }
                let Ok(owner) = target_owner(&state, bk, tid).await else { continue };
                let more: Vec<Row> = sqlx::query_as("SELECT * FROM backups WHERE kind = ? AND target_id = ? AND owner_id = ? ORDER BY created_at DESC LIMIT 100")
                    .bind(bk)
                    .bind(tid)
                    .bind(owner)
                    .fetch_all(&state.db)
                    .await?;
                rows.extend(more.into_iter().filter(|m| !rows.iter().any(|x| x.id == m.id)).collect::<Vec<_>>());
            }
        }
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    }
    let mut out = Vec::new();
    for r in &rows {
        let mut v = to_json(&state, r).await?;
        v["access"] = json!(backup_level(&state, &user, r).await?.as_str());
        out.push(v);
    }
    Ok(Json(Value::Array(out)))
}

fn stamp() -> String {
    chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string()
}

/// Start a backup of a site or a stack (databases: databases.rs). Returns the job id.
pub async fn start(state: &AppState, user: &CurrentUser, kind: &str, target_id: i64, schedule_id: Option<i64>) -> AppResult<String> {
    if kind == "database" {
        return crate::routes::databases::backup_database(state, user, target_id, schedule_id).await;
    }
    let (owner_id, name, agent_owner, rel) = match kind {
        "site" => {
            let (r, _) = crate::routes::websites::row_for(state, user, target_id, access::act::SITE_BACKUP).await?;
            let owner = crate::usage::username(state, r.owner_id).await?;
            (r.owner_id, r.name.clone(), owner, format!("sites/{}", r.name))
        }
        "stack" => {
            let (owner_id, name, dir): (i64, String, String) = sqlx::query_as("SELECT owner_id, name, dir FROM docker_stacks WHERE id = ?").bind(target_id).fetch_one(&state.db).await?;
            access::need_id(&state.db, user, Kind::Stack, target_id, owner_id, access::act::DOCKER_BACKUP).await?;
            (owner_id, name, "root".to_string(), dir.trim_start_matches('/').to_string())
        }
        _ => return Err(AppError::bad("Kind: site, database or stack.")),
    };
    let file = format!("{kind}-{name}-{}.tar.zst", stamp());
    let id = sqlx::query("INSERT INTO backups (owner_id, kind, target_id, target_name, file_name, status, schedule_id, created_at) VALUES (?, ?, ?, ?, ?, 'running', ?, ?)")
        .bind(owner_id)
        .bind(kind)
        .bind(target_id)
        .bind(&name)
        .bind(&file)
        .bind(schedule_id)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    let job = state.jobs.start("backup", user.id);
    let job_id = job.id.clone();
    let st = state.clone();
    let actor = user.username.clone();
    tokio::spawn(async move {
        job.log(format!("Archiving {rel}"));
        let r = st.agent.call_logged(&actor, Op::BackupPaths { owner: agent_owner, paths: vec![rel], file }, Some(job.sink())).await;
        match &r {
            Ok(v) => {
                let size = v["size"].as_i64().unwrap_or(0);
                let _ = sqlx::query("UPDATE backups SET status = 'done', size = ? WHERE id = ?").bind(size).bind(id).execute(&st.db).await;
            }
            Err(e) => {
                let _ = sqlx::query("UPDATE backups SET status = 'error', error = ? WHERE id = ?").bind(&e.message).bind(id).execute(&st.db).await;
            }
        }
        job.finish(r);
    });
    Ok(job_id)
}

#[derive(Deserialize)]
struct CreateBody {
    kind: String,
    target_id: i64,
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<Json<Value>> {
    user.require(Feature::Backups)?;
    let job = start(&state, &user, &b.kind, b.target_id, None).await?;
    auth::audit(&state, Some(&user), "backup.create", &b.kind, &b.target_id.to_string(), "").await;
    Ok(Json(json!({"job_id": job})))
}

async fn download(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Response> {
    user.require(Feature::Backups)?;
    let r = row(&state, id).await?;
    backup_need(&state, &user, &r, Level::Manager).await?;
    if r.status != "done" {
        return Err(AppError::bad("This backup is not finished."));
    }
    let p = file_path(&state, &r).await?;
    let f = tokio::fs::File::open(&p).await.map_err(|e| AppError::not_found(format!("Backup file missing: {e}")))?;
    let size = f.metadata().await?.len();
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", r.file_name))
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(f)))
        .map_err(|e| AppError::internal(e.to_string()))
}

async fn restore(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::Backups)?;
    let r = row(&state, id).await?;
    backup_need(&state, &user, &r, Level::Manager).await?;
    if r.status != "done" {
        return Err(AppError::bad("This backup is not finished."));
    }
    auth::audit(&state, Some(&user), "backup.restore", &r.file_name, "", "").await;
    if r.kind == "database" {
        let job = crate::routes::databases::restore_database(&state, &user, id).await?;
        return Ok(Json(json!({"job_id": job})));
    }
    let owner = if r.kind == "stack" { "root".to_string() } else { crate::usage::username(&state, r.owner_id).await? };
    let job = state.jobs.start("backup.restore", user.id);
    let job_id = job.id.clone();
    let actor = user.username.clone();
    tokio::spawn(async move {
        let res = state.agent.call_logged(&actor, Op::RestorePaths { owner, file: r.file_name.clone(), dest: String::new() }, Some(job.sink())).await;
        job.finish(res);
    });
    Ok(Json(json!({"job_id": job_id})))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Backups)?;
    let r = row(&state, id).await?;
    backup_need(&state, &user, &r, Level::Owner).await?;
    delete_row(&state, &r).await?;
    auth::audit(&state, Some(&user), "backup.delete", &r.file_name, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_row(state: &AppState, r: &Row) -> AppResult<()> {
    let p = file_path(state, r).await?;
    if let Err(e) = tokio::fs::remove_file(&p).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    sqlx::query("DELETE FROM backups WHERE id = ?").bind(r.id).execute(&state.db).await?;
    Ok(())
}

// ---- schedules

#[derive(sqlx::FromRow)]
struct Sched {
    id: i64,
    owner_id: i64,
    kind: String,
    target_id: i64,
    schedule: String,
    keep: i64,
    enabled: bool,
    last_run_at: Option<i64>,
    created_at: i64,
}

async fn schedules(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Backups)?;
    let rows: Vec<Sched> = sqlx::query_as("SELECT * FROM backup_schedules WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY id").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for s in &rows {
        let sql = match s.kind.as_str() {
            "site" => "SELECT name FROM websites WHERE id = ?",
            "database" => "SELECT name FROM databases WHERE id = ?",
            _ => "SELECT name FROM docker_stacks WHERE id = ?",
        };
        let target_name: Option<String> = sqlx::query_scalar(sql).bind(s.target_id).fetch_optional(&state.db).await?;
        out.push(json!({"id": s.id, "owner_id": s.owner_id, "kind": s.kind, "target_id": s.target_id, "target_name": target_name, "schedule": s.schedule, "keep": s.keep, "enabled": s.enabled, "last_run_at": s.last_run_at, "created_at": s.created_at,
            "next_runs": crate::cronexpr::parse(&s.schedule).map(|c| c.next_runs(crate::util::now(), 1)).unwrap_or_default()}));
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct SchedBody {
    kind: String,
    target_id: i64,
    schedule: String,
    #[serde(default = "seven")]
    keep: i64,
}

fn seven() -> i64 {
    7
}

async fn target_owner(state: &AppState, kind: &str, id: i64) -> AppResult<i64> {
    let sql = match kind {
        "site" => "SELECT owner_id FROM websites WHERE id = ?",
        "database" => "SELECT owner_id FROM databases WHERE id = ?",
        "stack" => "SELECT owner_id FROM docker_stacks WHERE id = ?",
        _ => return Err(AppError::bad("Kind: site, database or stack.")),
    };
    Ok(sqlx::query_scalar(sql).bind(id).fetch_one(&state.db).await?)
}

async fn add_schedule(State(state): State<AppState>, user: CurrentUser, Json(b): Json<SchedBody>) -> AppResult<Json<Value>> {
    user.require(Feature::Backups)?;
    let owner = target_owner(&state, &b.kind, b.target_id).await?;
    user.check_owner(owner)?;
    cockpit_proto::validate::cron_schedule(&b.schedule).bad()?;
    if crate::cronexpr::parse(&b.schedule).is_none() || !(1..=365).contains(&b.keep) {
        return Err(AppError::bad("Check the schedule and keep 1-365 copies."));
    }
    let id = sqlx::query("INSERT INTO backup_schedules (owner_id, kind, target_id, schedule, keep, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(owner)
        .bind(&b.kind)
        .bind(b.target_id)
        .bind(b.schedule.trim())
        .bind(b.keep)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    auth::audit(&state, Some(&user), "backup.schedule_add", &b.kind, &format!("{} keep {}", b.schedule, b.keep), "").await;
    Ok(Json(json!({"id": id})))
}

async fn remove_schedule(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Backups)?;
    let owner: i64 = sqlx::query_scalar("SELECT owner_id FROM backup_schedules WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    user.check_owner(owner)?;
    sqlx::query("DELETE FROM backup_schedules WHERE id = ?").bind(id).execute(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Called by the scheduler: run as the owner, then drop copies beyond `keep`.
pub async fn run_schedule(state: &AppState, id: i64) -> AppResult<()> {
    let s: Sched = sqlx::query_as("SELECT * FROM backup_schedules WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    let owner = crate::auth::load_user(state, s.owner_id).await?;
    start(state, &owner, &s.kind, s.target_id, Some(id)).await?;
    // wait for running ones to settle before pruning
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let old: Vec<Row> = sqlx::query_as("SELECT * FROM backups WHERE schedule_id = ? AND status != 'running' ORDER BY created_at DESC LIMIT -1 OFFSET ?").bind(id).bind(s.keep).fetch_all(&state.db).await?;
    for r in old {
        delete_row(state, &r).await?;
    }
    Ok(())
}
