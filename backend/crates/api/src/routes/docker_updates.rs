//! Docker image updates and vulnerability scans (phase 12, F11; docs/API.md "Phase 12 — F11 Docker updates & scan").
//!
//! - registry checks without pulling (`registry.rs`), stored in `image_updates`, daily + on demand, Telegram once per
//!   new remote digest
//! - manual updates: single containers are recreated with the same configuration, compose stacks are pulled and brought
//!   up again; the previous image is tagged `cockpit-rollback/<name>:<unix>` (newest 3 kept) and the update is undone
//!   automatically when the new container is not healthy
//! - private registry credentials per owner (vault-encrypted)
//! - Trivy scans (weekly + on demand) as the panel user; Trivy itself is installed by the agent (root)
use crate::access::{self, act, Level};
use crate::auth::{audit, client_ip, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::jobs::JobHandle;
use crate::registry::{self, Creds};
use crate::routes::docker::{self as dk, policy::PROJECT_LABEL};
use crate::routes::stacks;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptionsBuilder, ListContainersOptionsBuilder, ListImagesOptions, RemoveContainerOptionsBuilder, RemoveImageOptions,
    RenameContainerOptions, StopContainerOptions, TagImageOptions,
};
use bollard::Docker;
use cockpit_proto::imgupd::{self as iu, ImageRef, Status};
use cockpit_proto::Op;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

const SETTINGS_KEY: &str = "docker_update_settings";
const LAST_CHECK_KEY: &str = "docker_update_last_check";
const LAST_SCAN_KEY: &str = "docker_scan_last";
pub const SERVICE_LABEL: &str = "com.docker.compose.service";
/// A container without a healthcheck must keep running this long after an update.
const STABLE_SECS: u64 = 20;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/docker/updates", get(list))
        .route("/api/docker/updates/check", post(check_now))
        .route("/api/docker/updates/settings", get(settings_get).put(settings_put))
        .route("/api/docker/update-runs", get(runs))
        .route("/api/docker/containers/{id}/update", post(update_container))
        .route("/api/docker/containers/{id}/rollbacks", get(container_rollbacks))
        .route("/api/docker/containers/{id}/rollback", post(rollback_container))
        .route("/api/docker/stacks/{id}/update", post(update_stack))
        .route("/api/docker/stacks/{id}/rollbacks", get(stack_rollbacks))
        .route("/api/docker/stacks/{id}/rollback", post(rollback_stack))
        .route("/api/docker/registries", get(registries).post(add_registry))
        .route("/api/docker/registries/{id}", delete(remove_registry))
        .route("/api/docker/trivy", get(trivy_status))
        .route("/api/docker/trivy/install", post(trivy_install))
        .route("/api/docker/trivy/db-update", post(trivy_db_update))
        .route("/api/docker/images/scan", get(scan_get).post(scan_start))
}

fn ip(h: &HeaderMap) -> String {
    client_ip(h, None)
}

fn to_json<T: Serialize>(v: T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Key of `image_updates`: the normalized reference, or `local:<as written>` for ids and unparsable names.
pub fn key_of(display: &str) -> String {
    match ImageRef::parse(display) {
        Ok(r) => r.normalized(),
        Err(_) => format!("local:{display}"),
    }
}

// ------------------------------------------------------------------------------------------- settings

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub check_enabled: bool,
    /// HH:MM Asia/Jakarta
    pub check_time: String,
    pub scan_enabled: bool,
    /// 0 = Sunday … 6 = Saturday
    pub scan_weekday: u32,
    pub scan_time: String,
    pub notify: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { check_enabled: true, check_time: "06:00".into(), scan_enabled: true, scan_weekday: 0, scan_time: "05:00".into(), notify: true }
    }
}

fn hhmm(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m) = (h.parse::<u32>().ok()?, m.parse::<u32>().ok()?);
    (h < 24 && m < 60).then_some((h, m))
}

impl Settings {
    fn check(&self) -> Result<(), String> {
        if hhmm(&self.check_time).is_none() || hhmm(&self.scan_time).is_none() {
            return Err("Times are HH:MM (00:00-23:59).".into());
        }
        if self.scan_weekday > 6 {
            return Err("Scan day: 0 (Sunday) to 6 (Saturday).".into());
        }
        Ok(())
    }
}

async fn load_settings(state: &AppState) -> Settings {
    crate::db::setting(state, SETTINGS_KEY).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

async fn settings_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(to_json(load_settings(&state).await)))
}

async fn settings_put(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(s): Json<Settings>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    s.check().map_err(AppError::bad)?;
    let text = serde_json::to_string(&s).map_err(|e| AppError::internal(e.to_string()))?;
    crate::db::set_setting(&state, SETTINGS_KEY, &text).await?;
    audit(&state, Some(&user), "docker.update.settings", "", &text, &ip(&headers)).await;
    Ok(Json(to_json(s)))
}

// ------------------------------------------------------------------------------------------- who uses which image

#[derive(Debug, Clone)]
pub struct Use {
    pub name: String,
    pub stack: Option<String>,
    pub service: Option<String>,
    pub owner: Option<String>,
    pub level: Level,
    /// the reference the container was created from (Config.Image)
    pub display: String,
    pub image_id: String,
    pub running: bool,
}

/// Every container the caller can see (None = the scheduler: all of them), with the image it was created from.
pub async fn uses(state: &AppState, user: Option<&CurrentUser>) -> AppResult<Vec<Use>> {
    let d = dk::docker(state)?;
    let list = dk::all_containers(state).await?;
    let owners = dk::load_owners(state).await?;
    let shared = match user {
        Some(u) => dk::shared_scope(state, u).await,
        None => Default::default(),
    };
    let mut out = Vec::new();
    for c in list {
        let name = c["Names"].get(0).and_then(|n| n.as_str()).unwrap_or("").trim_start_matches('/').to_string();
        let owner = owners.owner_of(&c["Labels"], &name);
        let project = c["Labels"][PROJECT_LABEL].as_str().map(str::to_string);
        let level = match user {
            Some(u) => dk::level_in(u, owner.as_deref(), &name, project.as_deref(), &shared),
            None => Level::Admin,
        };
        if level == Level::None {
            continue;
        }
        let id = c["Id"].as_str().unwrap_or("");
        // Config.Image keeps the name the container was created from (the list shows an id once the tag moved)
        let display = match d.inspect_container(id, None).await {
            Ok(i) => to_json(i)["Config"]["Image"].as_str().unwrap_or("").to_string(),
            Err(_) => c["Image"].as_str().unwrap_or("").to_string(),
        };
        out.push(Use {
            name,
            service: c["Labels"][SERVICE_LABEL].as_str().map(str::to_string),
            stack: project,
            owner,
            level,
            display,
            image_id: c["ImageID"].as_str().unwrap_or("").to_string(),
            running: c["State"] == "running",
        });
    }
    Ok(out)
}

async fn image_json(d: &Docker, name: &str) -> Option<Value> {
    d.inspect_image(name, None::<bollard::query_parameters::InspectImageOptions>).await.ok().map(to_json)
}

fn repo_digests(img: &Value) -> Vec<String> {
    img["RepoDigests"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

// ------------------------------------------------------------------------------------------- registry credentials

/// (id, is admin) of a panel user.
async fn user_of(state: &AppState, username: &str) -> Option<(i64, bool)> {
    sqlx::query_as::<_, (i64, String)>("SELECT id, role FROM users WHERE username = ?")
        .bind(username)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .map(|(id, role)| (id, role == "admin"))
}

/// Whose saved credentials may be used for images of these owners: the owners' own, and administrators' only when
/// every owner is an administrator (or the container has no panel owner, i.e. it is the server's). A tenant's
/// stack never pulls with an admin's token: it could name an admin's private image in its compose file.
/// `owners`: (user id, is admin) per owner, None for an owner the panel does not know.
pub fn candidate_ids(owners: &[Option<(i64, bool)>], any_unknown_name: bool, admins: &[i64]) -> Vec<i64> {
    let mut ids: Vec<i64> = owners.iter().flatten().map(|(id, _)| *id).collect();
    let admin_ok = !any_unknown_name && owners.iter().all(|o| o.map(|(_, a)| a).unwrap_or(true));
    if admin_ok {
        for a in admins {
            if !ids.contains(a) {
                ids.push(*a);
            }
        }
    }
    ids
}

/// Saved credentials for `registry` (see `candidate_ids` for whose).
pub async fn creds_for(state: &AppState, owners: &[Option<String>], registry: &str) -> Option<Creds> {
    let mut resolved = Vec::new();
    let mut unknown = false;
    for o in owners {
        match o {
            Some(name) => match user_of(state, name).await {
                Some(u) => resolved.push(Some(u)),
                // a named owner the panel does not know: never fall back to an administrator's credentials
                None => unknown = true,
            },
            None => resolved.push(None),
        }
    }
    let admins: Vec<i64> = sqlx::query_scalar("SELECT id FROM users WHERE role = 'admin' ORDER BY id").fetch_all(&state.db).await.unwrap_or_default();
    for id in candidate_ids(&resolved, unknown, &admins) {
        let row: Option<(String, String)> = sqlx::query_as("SELECT username, secret_enc FROM registry_credentials WHERE owner_id = ? AND registry = ?")
            .bind(id)
            .bind(registry)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        if let Some((username, enc)) = row {
            if let Ok(password) = state.vault.decrypt(&enc) {
                return Some(Creds { username, password });
            }
        }
    }
    None
}

// ------------------------------------------------------------------------------------------- the check

struct Platform {
    os: String,
    arch: String,
    variant: Option<String>,
}

async fn platform(d: &Docker) -> Platform {
    let info = d.info().await.map(to_json).unwrap_or(Value::Null);
    let (arch, variant) = iu::host_platform(info["Architecture"].as_str().unwrap_or("x86_64"));
    Platform { os: info["OSType"].as_str().unwrap_or("linux").to_string(), arch, variant }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckRow {
    pub image: String,
    pub display: String,
    pub status: Status,
    pub error: Option<String>,
    pub remote_digest: Option<String>,
    pub containers: Vec<String>,
}

async fn upsert(state: &AppState, key: &str, display: &str, local_id: Option<&str>, local_digest: Option<&str>, c: &registry::Checked) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO image_updates (image, display, local_id, local_digest, remote_digest, platform_digest, status, error, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(image) DO UPDATE SET display = excluded.display, local_id = excluded.local_id, local_digest = excluded.local_digest,
           remote_digest = COALESCE(excluded.remote_digest, image_updates.remote_digest), platform_digest = excluded.platform_digest,
           status = excluded.status, error = excluded.error, checked_at = excluded.checked_at",
    )
    .bind(key)
    .bind(display)
    .bind(local_id)
    .bind(local_digest)
    .bind(&c.remote_digest)
    .bind(&c.platform_digest)
    .bind(c.status.as_str())
    .bind(&c.error)
    .bind(crate::util::now())
    .execute(&state.db)
    .await?;
    Ok(())
}

/// Check the images of `uses` against their registries (one request chain per distinct reference).
pub async fn run_check(state: &AppState, uses: &[Use], log: &(dyn Fn(String) + Send + Sync)) -> AppResult<Vec<CheckRow>> {
    let d = dk::docker(state)?.clone();
    let plat = platform(&d).await;
    let client = registry::client();
    let mut groups: BTreeMap<String, Vec<&Use>> = BTreeMap::new();
    for u in uses {
        groups.entry(u.display.clone()).or_default().push(u);
    }
    let mut out = Vec::new();
    for (display, us) in groups {
        let key = key_of(&display);
        let img = image_json(&d, &us[0].image_id).await.unwrap_or(Value::Null);
        let digests = repo_digests(&img);
        let local_id = img["Id"].as_str().map(str::to_string);
        let names: Vec<String> = us.iter().map(|u| u.name.clone()).collect();
        let checked = match iu::precheck(&display, &digests) {
            Err(st) => registry::Checked { status: st, remote_digest: None, platform_digest: None, error: None },
            Ok(r) => {
                let owners: Vec<Option<String>> = us.iter().map(|u| u.owner.clone()).collect();
                let creds = creds_for(state, &owners, &r.registry).await;
                let local = registry::Local { id: local_id.as_deref().unwrap_or(""), repo_digests: &digests };
                registry::check(&client, &r, &local, creds.as_ref(), &plat.os, &plat.arch, plat.variant.as_deref()).await
            }
        };
        let local_digest = ImageRef::parse(&display).ok().and_then(|r| iu::local_digest_for(&digests, &r));
        log(format!(
            "{display}: {}{}",
            match checked.status {
                Status::UpToDate => "up to date",
                Status::UpdateAvailable => "UPDATE AVAILABLE",
                Status::LocalBuild => "built locally — no registry",
                Status::Pinned => "pinned to a digest",
                Status::RateLimited => "rate limited",
                Status::Error => "error",
                Status::Unchecked => "not checked",
            },
            checked.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default()
        ));
        upsert(state, &key, &display, local_id.as_deref(), local_digest.as_deref(), &checked).await?;
        out.push(CheckRow { image: key, display, status: checked.status, error: checked.error, remote_digest: checked.remote_digest, containers: names });
    }
    Ok(out)
}

/// Telegram: updates whose remote digest was not announced yet (one message).
async fn notify_updates(state: &AppState, rows: &[CheckRow]) {
    let mut lines = Vec::new();
    for r in rows.iter().filter(|r| r.status == Status::UpdateAvailable) {
        let Some(rd) = &r.remote_digest else { continue };
        let notified: Option<String> =
            sqlx::query_scalar("SELECT notified_digest FROM image_updates WHERE image = ?").bind(&r.image).fetch_optional(&state.db).await.ok().flatten().flatten();
        if notified.as_deref() == Some(rd.as_str()) {
            continue;
        }
        lines.push(format!("• {} — {}", r.display, r.containers.join(", ")));
        let _ = sqlx::query("UPDATE image_updates SET notified_digest = ? WHERE image = ?").bind(rd).bind(&r.image).execute(&state.db).await;
    }
    if !lines.is_empty() {
        let body = format!("{}\n\nPerbarui manual dari Docker → Update di panel (ada rollback otomatis).", lines.join("\n"));
        crate::notify::send(state, "image_update_available", &format!("Update image tersedia ({})", lines.len()), &body).await;
    }
}

// ------------------------------------------------------------------------------------------- list + check endpoints

#[derive(sqlx::FromRow)]
struct UpdRow {
    local_id: Option<String>,
    local_digest: Option<String>,
    remote_digest: Option<String>,
    status: String,
    error: Option<String>,
    checked_at: Option<i64>,
}

async fn scan_summary(state: &AppState, image_id: &str) -> Option<Value> {
    let r: Option<(String, i64, i64, i64, i64, i64, i64, Option<String>)> =
        sqlx::query_as("SELECT image_id, scanned_at, critical, high, medium, low, unknown, error FROM image_scans WHERE image_id = ?")
            .bind(image_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    r.map(|(id, at, c, h, m, l, u, e)| json!({"image_id": id, "scanned_at": at, "critical": c, "high": h, "medium": m, "low": l, "unknown": u, "error": e}))
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let d = dk::docker(&state)?.clone();
    let all = uses(&state, Some(&user)).await?;
    let mut groups: BTreeMap<String, Vec<&Use>> = BTreeMap::new();
    for u in &all {
        groups.entry(u.display.clone()).or_default().push(u);
    }
    let mut out = Vec::new();
    for (display, us) in groups {
        let key = key_of(&display);
        let row: Option<UpdRow> =
            sqlx::query_as("SELECT local_id, local_digest, remote_digest, status, error, checked_at FROM image_updates WHERE image = ?")
                .bind(&key)
                .fetch_optional(&state.db)
                .await?;
        let image_id = us[0].image_id.clone();
        // the check is stale when the container now runs another image (updated outside the panel)
        let row = row.filter(|r| r.local_id.as_deref().is_none_or(|l| l == image_id));
        let (status, local_digest, remote_digest, error, checked_at) = match &row {
            Some(r) => (r.status.clone(), r.local_digest.clone(), r.remote_digest.clone(), r.error.clone(), r.checked_at),
            None => {
                let img = image_json(&d, &image_id).await.unwrap_or(Value::Null);
                let st = match iu::precheck(&display, &repo_digests(&img)) {
                    Err(s) => s,
                    Ok(_) => Status::Unchecked,
                };
                (st.as_str().to_string(), None, None, None, None)
            }
        };
        let containers: Vec<Value> = us
            .iter()
            .map(|u| json!({"name": u.name, "stack": u.stack, "service": u.service, "owner": u.owner, "access": u.level.as_str(), "running": u.running}))
            .collect();
        out.push(json!({
            "image": key,
            "display": display,
            "status": status,
            "local_id": image_id,
            "local_digest": local_digest,
            "remote_digest": remote_digest,
            "error": error,
            "checked_at": checked_at,
            "containers": containers,
            "scan": scan_summary(&state, &image_id).await,
        }));
    }
    Ok(Json(out))
}

#[derive(Deserialize, Default)]
struct CheckReq {
    #[serde(default)]
    images: Option<Vec<String>>,
}

async fn check_now(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<CheckReq>>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let mut all = uses(&state, Some(&user)).await?;
    if let Some(only) = &req.images {
        if only.len() > 500 {
            return Err(AppError::bad("Too many images."));
        }
        let only: HashSet<&str> = only.iter().map(String::as_str).collect();
        all.retain(|u| only.contains(u.display.as_str()) || only.contains(key_of(&u.display).as_str()));
        if all.is_empty() {
            return Err(AppError::not_found("None of these images is used by a container you can see."));
        }
    }
    if !state.limiter.hit(&format!("imgcheck:{}", user.id), 20, Duration::from_secs(3600)) {
        return Err(AppError::too_many("Too many checks; try again later."));
    }
    let job = state.jobs.start("docker.update.check", user.id);
    audit(&state, Some(&user), "docker.update.check", "", &format!("{} container(s)", all.len()), &ip(&headers)).await;
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let jl = j.clone();
        let r = run_check(&st, &all, &move |l| jl.log(l)).await.map(|rows| {
            let n = rows.iter().filter(|r| r.status == Status::UpdateAvailable).count();
            json!({"checked": rows.len(), "updates": n, "rows": rows})
        });
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

// ------------------------------------------------------------------------------------------- run history

async fn run_start(state: &AppState, kind: &str, target: &str, action: &str, user: &CurrentUser, job: &str, old_image: Option<&str>) -> i64 {
    sqlx::query("INSERT INTO image_update_runs (kind, target, action, user_id, username, job_id, started_at, old_image) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(kind)
        .bind(target)
        .bind(action)
        .bind(user.id)
        .bind(&user.username)
        .bind(job)
        .bind(crate::util::now())
        .bind(old_image)
        .execute(&state.db)
        .await
        .map(|r| r.last_insert_rowid())
        .unwrap_or(0)
}

async fn run_end(state: &AppState, id: i64, status: &str, new_image: Option<&str>, rollback_tag: Option<&str>, error: Option<&str>) {
    let _ = sqlx::query("UPDATE image_update_runs SET finished_at = ?, status = ?, new_image = COALESCE(?, new_image), rollback_tag = COALESCE(?, rollback_tag), error = ? WHERE id = ?")
        .bind(crate::util::now())
        .bind(status)
        .bind(new_image)
        .bind(rollback_tag)
        .bind(error)
        .bind(id)
        .execute(&state.db)
        .await;
}

#[derive(Deserialize)]
struct RunsQ {
    target: Option<String>,
}

async fn runs(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RunsQ>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    #[derive(sqlx::FromRow, Serialize)]
    struct RunRow {
        id: i64,
        kind: String,
        target: String,
        action: String,
        username: Option<String>,
        started_at: i64,
        finished_at: Option<i64>,
        status: String,
        old_image: Option<String>,
        new_image: Option<String>,
        rollback_tag: Option<String>,
        error: Option<String>,
        job_id: Option<String>,
    }
    let rows: Vec<RunRow> = sqlx::query_as(
        "SELECT id, kind, target, action, username, started_at, finished_at, status, old_image, new_image, rollback_tag, error, job_id FROM image_update_runs
         WHERE (?1 IS NULL OR target = ?1) ORDER BY id DESC LIMIT 200",
    )
    .bind(&q.target)
    .fetch_all(&state.db)
    .await?;
    // only targets the caller can see: containers by name, stacks by name
    let visible: HashSet<String> = if user.is_admin() {
        HashSet::new()
    } else {
        let u = uses(&state, Some(&user)).await?;
        u.iter().map(|x| x.name.clone()).chain(u.iter().filter_map(|x| x.stack.clone())).collect()
    };
    Ok(Json(rows.into_iter().filter(|r| user.is_admin() || visible.contains(&r.target)).map(to_json).collect()))
}

// ------------------------------------------------------------------------------------------- recreating a container

/// The create body of a container like `c`, on `image`: its configuration minus the values the old image supplied
/// (so the new image's defaults apply), anonymous volumes re-attached by name, the same networks/aliases/IPs.
pub fn recreate_body(c: &Value, old_image: &Value, image: &str) -> Value {
    let cfg = &c["Config"];
    let icfg = &old_image["Config"];
    let short_id: String = c["Id"].as_str().unwrap_or("").chars().take(12).collect();
    let mut out = serde_json::Map::new();
    let copy = ["Domainname", "User", "AttachStdin", "AttachStdout", "AttachStderr", "Tty", "OpenStdin", "StdinOnce", "StopTimeout", "Shell", "ArgsEscaped"];
    for k in copy {
        if !cfg[k].is_null() {
            out.insert(k.into(), cfg[k].clone());
        }
    }
    if let Some(h) = cfg["Hostname"].as_str().filter(|h| !h.is_empty() && *h != short_id) {
        out.insert("Hostname".into(), json!(h));
    }
    // set only when different from the old image (else the new image's value applies)
    for k in ["Cmd", "Entrypoint", "WorkingDir", "Healthcheck", "StopSignal", "ExposedPorts", "Volumes"] {
        if !cfg[k].is_null() && cfg[k] != icfg[k] {
            out.insert(k.into(), cfg[k].clone());
        }
    }
    if k_user_unset(cfg, icfg) {
        out.remove("User");
    }
    let image_env: HashSet<&str> = icfg["Env"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let env: Vec<Value> = cfg["Env"].as_array().map(|a| a.iter().filter(|e| e.as_str().is_some_and(|s| !image_env.contains(s))).cloned().collect()).unwrap_or_default();
    out.insert("Env".into(), Value::Array(env));
    let mut labels = serde_json::Map::new();
    if let Some(l) = cfg["Labels"].as_object() {
        for (k, v) in l {
            if icfg["Labels"][k.as_str()] != *v {
                labels.insert(k.clone(), v.clone());
            }
        }
    }
    out.insert("Labels".into(), Value::Object(labels));
    out.insert("Image".into(), json!(image));

    // HostConfig as it is, plus the anonymous volumes as named mounts (else the new container gets empty ones)
    let mut host = c["HostConfig"].clone();
    let binds: Vec<String> = host["Binds"].as_array().map(|a| a.iter().filter_map(|b| b.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let explicit_mount_sources: HashSet<String> = host["Mounts"].as_array().map(|a| a.iter().filter_map(|m| m["Source"].as_str().map(str::to_string)).collect()).unwrap_or_default();
    let mut extra = Vec::new();
    for m in c["Mounts"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if m["Type"] != "volume" {
            continue;
        }
        let (Some(name), Some(dest)) = (m["Name"].as_str(), m["Destination"].as_str()) else { continue };
        let in_binds = binds.iter().any(|b| b.split(':').next() == Some(name));
        if in_binds || explicit_mount_sources.contains(name) {
            continue;
        }
        extra.push(json!({"Type": "volume", "Source": name, "Target": dest, "ReadOnly": m["RW"] == false}));
    }
    if !extra.is_empty() {
        let mut mounts = host["Mounts"].as_array().cloned().unwrap_or_default();
        mounts.extend(extra);
        host["Mounts"] = Value::Array(mounts);
    }
    out.insert("HostConfig".into(), host.clone());

    // networks: user-defined ones keep their aliases and static addresses
    let mode = host["NetworkMode"].as_str().unwrap_or("");
    if !(mode == "host" || mode == "none" || mode.starts_with("container:")) {
        let name = c["Name"].as_str().unwrap_or("").trim_start_matches('/');
        let mut eps = serde_json::Map::new();
        if let Some(nets) = c["NetworkSettings"]["Networks"].as_object() {
            for (net, ep) in nets {
                let mut e = serde_json::Map::new();
                if net != "bridge" {
                    let aliases: Vec<Value> = ep["Aliases"]
                        .as_array()
                        .map(|a| a.iter().filter(|x| x.as_str().is_some_and(|s| s != short_id && s != name)).cloned().collect())
                        .unwrap_or_default();
                    if !aliases.is_empty() {
                        e.insert("Aliases".into(), Value::Array(aliases));
                    }
                    if ep["IPAMConfig"].is_object() {
                        e.insert("IPAMConfig".into(), ep["IPAMConfig"].clone());
                    }
                }
                for k in ["Links", "DriverOpts"] {
                    if !ep[k].is_null() {
                        e.insert(k.into(), ep[k].clone());
                    }
                }
                eps.insert(net.clone(), Value::Object(e));
            }
        }
        out.insert("NetworkingConfig".into(), json!({ "EndpointsConfig": eps }));
    }
    Value::Object(out)
}

/// The image sets no user and the container doesn't either: leave it out.
fn k_user_unset(cfg: &Value, icfg: &Value) -> bool {
    cfg["User"].as_str().unwrap_or("").is_empty() && icfg["User"].as_str().unwrap_or("").is_empty()
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Ready,
    Failed(String),
    Wait,
}

/// Seconds to wait for a container to become healthy: its healthcheck start period + 120 s (≤ 15 min).
pub fn max_wait(c: &Value) -> u64 {
    let start = c["Config"]["Healthcheck"]["StartPeriod"].as_i64().unwrap_or(0).max(0) as u64 / 1_000_000_000;
    (start + 120).min(900)
}

/// Is a freshly started container healthy? (pure; `c` = inspect JSON)
pub fn verdict(c: &Value, base_restarts: i64, elapsed: u64, stable: u64, max: u64) -> Verdict {
    let st = &c["State"];
    let status = st["Status"].as_str().unwrap_or("");
    if matches!(status, "exited" | "dead") {
        return Verdict::Failed(format!("The container stopped (exit code {}).", st["ExitCode"].as_i64().unwrap_or(-1)));
    }
    if st["Restarting"] == true || c["RestartCount"].as_i64().unwrap_or(0) > base_restarts {
        return Verdict::Failed("The container keeps restarting.".into());
    }
    if let Some(h) = st["Health"]["Status"].as_str() {
        return match h {
            "healthy" => Verdict::Ready,
            "unhealthy" => {
                let last = st["Health"]["Log"].as_array().and_then(|l| l.last()).and_then(|l| l["Output"].as_str()).unwrap_or("").trim().chars().take(200).collect::<String>();
                Verdict::Failed(if last.is_empty() { "The healthcheck reports unhealthy.".into() } else { format!("The healthcheck reports unhealthy: {last}") })
            }
            _ if elapsed >= max => Verdict::Failed(format!("Still not healthy after {elapsed} s.")),
            _ => Verdict::Wait,
        };
    }
    if status == "running" && elapsed >= stable {
        Verdict::Ready
    } else if elapsed >= max {
        Verdict::Failed(format!("Not running after {elapsed} s ({status})."))
    } else {
        Verdict::Wait
    }
}

async fn wait_healthy(d: &Docker, id: &str, job: &JobHandle) -> Result<(), String> {
    let first = d.inspect_container(id, None).await.map(to_json).map_err(|e| e.to_string())?;
    let base = first["RestartCount"].as_i64().unwrap_or(0);
    let max = max_wait(&first);
    let t0 = Instant::now();
    let mut said_wait = false;
    loop {
        let v = d.inspect_container(id, None).await.map(to_json).map_err(|e| e.to_string())?;
        match verdict(&v, base, t0.elapsed().as_secs(), STABLE_SECS, max) {
            Verdict::Ready => return Ok(()),
            Verdict::Failed(e) => return Err(e),
            Verdict::Wait => {
                if !said_wait {
                    job.log(format!("Waiting for {} to be healthy (≤ {max} s)…", v["Name"].as_str().unwrap_or("").trim_start_matches('/')));
                    said_wait = true;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// URLs of enabled reverse proxies pointing at these containers.
async fn proxy_urls(state: &AppState, containers: &[String]) -> Vec<String> {
    let rows: Vec<(String, Option<String>, Option<i64>)> = sqlx::query_as("SELECT domains, container_name, cert_id FROM proxy_hosts WHERE enabled = 1 AND target_kind = 'container'")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter(|(_, c, _)| c.as_ref().is_some_and(|c| containers.contains(c)))
        .filter_map(|(d, _, cert)| {
            let first = crate::util::json_list(&d).into_iter().next()?;
            Some(format!("{}://{first}/", if cert.is_some() { "https" } else { "http" }))
        })
        .collect()
}

async fn probe_all(urls: &[String]) -> HashMap<String, bool> {
    let mut m = HashMap::new();
    for u in urls {
        m.insert(u.clone(), crate::probe::local_ok(u, Duration::from_secs(10)).await);
    }
    m
}

/// Proxies that answered before must answer again (3 tries, 5 s apart).
async fn proxies_after(before: &HashMap<String, bool>, job: &JobHandle) -> Result<(), String> {
    for (u, ok) in before {
        if !ok {
            continue;
        }
        let mut good = false;
        for _ in 0..3 {
            if crate::probe::local_ok(u, Duration::from_secs(10)).await {
                good = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        if !good {
            return Err(format!("{u} answered before the update and fails now."));
        }
        job.log(format!("{u} answers"));
    }
    Ok(())
}

async fn tag(d: &Docker, source: &str, full: &str) -> AppResult<()> {
    let (repo, t) = dk::split_image(full);
    d.tag_image(source, Some(TagImageOptions { repo: Some(repo), tag: Some(t.unwrap_or_else(|| "latest".into())) })).await?;
    Ok(())
}

/// Tags of `cockpit-rollback/<name>` with their image.
async fn rollback_tags(d: &Docker, name: &str) -> AppResult<Vec<Value>> {
    let repo = iu::rollback_repo(name);
    let mut filters = HashMap::new();
    filters.insert("reference".to_string(), vec![format!("{repo}:*")]);
    let list = d.list_images(Some(ListImagesOptions { filters: Some(filters), ..Default::default() })).await?;
    let mut out = Vec::new();
    for i in list {
        let v = to_json(i);
        for t in v["RepoTags"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            if let Some(t) = t.as_str().filter(|t| t.starts_with(&format!("{repo}:"))) {
                let created = t.rsplit_once(':').and_then(|(_, n)| n.parse::<i64>().ok()).unwrap_or(0);
                out.push(json!({"tag": t, "created_at": created, "image_id": v["Id"], "size": v["Size"]}));
            }
        }
    }
    out.sort_by(|a, b| b["created_at"].as_i64().cmp(&a["created_at"].as_i64()));
    Ok(out)
}

async fn prune_rollbacks(d: &Docker, name: &str, job: &JobHandle) {
    let Ok(tags) = rollback_tags(d, name).await else { return };
    let names: Vec<String> = tags.iter().filter_map(|t| t["tag"].as_str().map(str::to_string)).collect();
    for t in iu::rollback_prune(&names, iu::ROLLBACK_KEEP) {
        // untags only while another tag or a container still uses the image
        match d.remove_image(&t, Some(RemoveImageOptions { force: false, noprune: false, platforms: None }), None).await {
            Ok(_) => job.log(format!("Removed old rollback image {t}")),
            Err(e) => job.log(format!("Could not remove {t}: {e}")),
        }
    }
}

async fn pull(d: &Docker, image: &str, creds: Option<&Creds>, registry: &str, job: &JobHandle) -> AppResult<()> {
    let (from, t) = dk::split_image(image);
    let opts = CreateImageOptionsBuilder::new().from_image(&from).tag(&t.unwrap_or_else(|| "latest".into())).build();
    let c = creds.map(|c| bollard::auth::DockerCredentials {
        username: Some(c.username.clone()),
        password: Some(c.password.clone()),
        serveraddress: Some(registry::docker_config_key(registry)),
        ..Default::default()
    });
    let mut stream = d.create_image(Some(opts), None, c);
    let mut last: HashMap<String, String> = HashMap::new();
    while let Some(item) = stream.next().await {
        let v = to_json(item?);
        if let Some(e) = v["errorDetail"]["message"].as_str().or(v["error"].as_str()) {
            return Err(AppError::bad(e.to_string()));
        }
        let status = v["status"].as_str().unwrap_or("").to_string();
        let id = v["id"].as_str().unwrap_or("").to_string();
        if !status.is_empty() && last.get(&id) != Some(&status) && !status.starts_with("Downloading") && !status.starts_with("Extracting") {
            job.log(if id.is_empty() { status.clone() } else { format!("{id}: {status}") });
            last.insert(id, status);
        }
    }
    Ok(())
}

fn named_volumes(c: &Value) -> Vec<String> {
    c["Mounts"]
        .as_array()
        .map(|a| a.iter().filter(|m| m["Type"] == "volume").filter_map(|m| m["Name"].as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

async fn backup_volumes(state: &AppState, actor: &str, volumes: Vec<String>, label: &str, job: &JobHandle) -> AppResult<()> {
    if volumes.is_empty() {
        job.log("No named volumes to back up.");
        return Ok(());
    }
    job.log(format!("Backing up {} volume(s) first", volumes.len()));
    state.agent.call_logged(actor, Op::DockerVolumeArchive { volumes, label: label.to_string() }, Some(job.sink())).await?;
    Ok(())
}

/// Outcome of replacing a container.
enum Swap {
    Done(String),
    /// failed and the old container is back
    RolledBack(String),
    /// failed before anything was stopped
    Failed(String),
}

/// Undo a failed swap: remove the new container, give the old one its name back, start it again.
struct Restore<'a> {
    d: &'a Docker,
    name: &'a str,
    old_id: &'a str,
    aside: &'a str,
    was_running: bool,
    job: &'a JobHandle,
}

impl Restore<'_> {
    async fn run(&self, why: String) -> Swap {
        self.job.log(format!("Rolling back: {why}"));
        if let Ok(list) = self.d.list_containers(Some(ListContainersOptionsBuilder::new().all(true).build())).await {
            for x in list {
                let v = to_json(x);
                let n = v["Names"].get(0).and_then(|n| n.as_str()).unwrap_or("").trim_start_matches('/').to_string();
                if n == self.name {
                    let _ = self.d.remove_container(v["Id"].as_str().unwrap_or(""), Some(RemoveContainerOptionsBuilder::new().force(true).build())).await;
                }
            }
        }
        let back = self.d.rename_container(self.old_id, RenameContainerOptions { name: self.name.to_string() }).await;
        if self.was_running {
            let _ = self.d.start_container(self.old_id, None).await;
        }
        match back {
            Ok(_) => Swap::RolledBack(why),
            Err(e) => Swap::RolledBack(format!("{why} — and renaming the old container back failed ({e}); it is named {}", self.aside)),
        }
    }
}

/// Replace container `c` by a new one on `image` (same name and configuration), with health check and automatic
/// return to the old container.
async fn swap(state: &AppState, d: &Docker, c: &Value, image: &str, job: &JobHandle) -> Swap {
    let name = c["Name"].as_str().unwrap_or("").trim_start_matches('/').to_string();
    let old_id = c["Id"].as_str().unwrap_or("").to_string();
    let was_running = c["State"]["Running"] == true;
    let old_image = image_json(d, c["Image"].as_str().unwrap_or("")).await.unwrap_or(Value::Null);
    let body = recreate_body(c, &old_image, image);
    let body: bollard::models::ContainerCreateBody = match serde_json::from_value(body) {
        Ok(b) => b,
        Err(e) => return Swap::Failed(format!("Cannot rebuild the container configuration: {e}")),
    };
    if was_running {
        // security review X1: the new container resolves the bind sources again when it starts
        let owner = crate::routes::docker::load_owners(state).await.ok().and_then(|o| o.owner_of(&c["Config"]["Labels"], &name));
        if let Err(e) = crate::routes::docker::recheck_binds(state, "docker-update", owner.as_deref(), crate::routes::docker::bind_sources(c)).await {
            return Swap::Failed(e.message);
        }
    }
    let urls = proxy_urls(state, std::slice::from_ref(&name)).await;
    let before = if was_running { probe_all(&urls).await } else { HashMap::new() };
    let aside = format!("{name}-cockpit-old-{}", crate::util::now());
    if was_running {
        let t = c["Config"]["StopTimeout"].as_i64().map(|x| x as i32).unwrap_or(30);
        job.log(format!("Stopping {name}"));
        if let Err(e) = d.stop_container(&old_id, Some(StopContainerOptions { signal: None, t: Some(t) })).await {
            return Swap::Failed(format!("Cannot stop {name}: {e}"));
        }
    }
    if let Err(e) = d.rename_container(&old_id, RenameContainerOptions { name: aside.clone() }).await {
        if was_running {
            let _ = d.start_container(&old_id, None).await;
        }
        return Swap::Failed(format!("Cannot rename {name}: {e}"));
    }
    let ctx = Restore { d, name: &name, old_id: &old_id, aside: &aside, was_running, job };
    job.log(format!("Creating {name} from {image}"));
    let created = match d.create_container(Some(CreateContainerOptions { name: Some(name.clone()), platform: String::new() }), body).await {
        Ok(r) => r.id,
        Err(e) => return ctx.run(format!("Cannot create the new container: {e}")).await,
    };
    if was_running {
        if let Err(e) = d.start_container(&created, None).await {
            return ctx.run(format!("Cannot start the new container: {e}")).await;
        }
        if let Err(e) = wait_healthy(d, &created, job).await {
            return ctx.run(e).await;
        }
        if let Err(e) = proxies_after(&before, job).await {
            return ctx.run(e).await;
        }
        job.log(format!("{name} is healthy"));
    } else {
        job.log(format!("{name} was stopped before the update: created, not started."));
    }
    if let Err(e) = d.remove_container(&old_id, Some(RemoveContainerOptionsBuilder::new().force(true).v(false).build())).await {
        job.log(format!("The old container {aside} could not be removed ({e}); remove it by hand."));
    }
    Swap::Done(created)
}

// ------------------------------------------------------------------------------------------- container update / rollback

#[derive(Deserialize, Default)]
struct UpdateReq {
    #[serde(default)]
    backup_volumes: bool,
    #[serde(default)]
    services: Option<Vec<String>>,
}

async fn container_for_update(state: &AppState, user: &CurrentUser, id: &str) -> AppResult<(Value, String, Option<String>)> {
    user.require(Feature::Docker)?;
    let (v, name, owner, _) = dk::guard(state, user, id, act::DOCKER_UPDATE).await?;
    if let Some(p) = v["Config"]["Labels"][PROJECT_LABEL].as_str() {
        return Err(AppError::conflict(format!("{name} belongs to the compose stack {p}: update the stack instead.")));
    }
    Ok((v, name, owner))
}

async fn update_container(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<UpdateReq>>) -> AppResult<(StatusCode, Json<Value>)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let (v, name, owner) = container_for_update(&state, &user, &id).await?;
    let image = v["Config"]["Image"].as_str().unwrap_or("").to_string();
    let r = match iu::precheck(&image, &repo_digests(&image_json(dk::docker(&state)?, v["Image"].as_str().unwrap_or("")).await.unwrap_or(Value::Null))) {
        Ok(r) => r,
        Err(Status::Pinned) => return Err(AppError::bad(format!("{name} runs an image pinned to a digest ({image}); there is nothing newer to pull."))),
        Err(_) => return Err(AppError::bad(format!("{name} runs an image built on this server ({image}): there is no registry to update from."))),
    };
    let job = state.jobs.start("docker.container.update", user.id);
    let run = run_start(&state, "container", &name, "update", &user, &job.id, v["Image"].as_str()).await;
    audit(&state, Some(&user), "docker.container.update", &name, &image, &ip(&headers)).await;
    let (st, j, u) = (state.clone(), job.clone(), user.clone());
    tokio::spawn(async move {
        let res = container_update_job(&st, &u, v, &name, owner, &image, &r, req.backup_volumes, &j).await;
        finish_run(&st, run, &j, res).await;
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

/// What a run ended with, for the history and the job.
struct RunEnd {
    status: &'static str,
    new_image: Option<String>,
    rollback_tag: Option<String>,
    error: Option<String>,
    result: Value,
}

async fn finish_run(state: &AppState, run: i64, job: &JobHandle, res: AppResult<RunEnd>) {
    match res {
        Ok(e) => {
            run_end(state, run, e.status, e.new_image.as_deref(), e.rollback_tag.as_deref(), e.error.as_deref()).await;
            match (e.status, e.error) {
                ("ok", _) => job.done(e.result),
                (_, Some(err)) => job.fail_with(err, e.result),
                (_, None) => job.done(e.result),
            }
        }
        Err(err) => {
            run_end(state, run, "failed", None, None, Some(&err.to_string())).await;
            job.fail(err.to_string());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn container_update_job(
    state: &AppState,
    user: &CurrentUser,
    v: Value,
    name: &str,
    owner: Option<String>,
    image: &str,
    r: &ImageRef,
    backup: bool,
    job: &JobHandle,
) -> AppResult<RunEnd> {
    let d = dk::docker(state)?.clone();
    let old_id = v["Image"].as_str().unwrap_or("").to_string();
    let creds = creds_for(state, &[owner], &r.registry).await;
    job.log(format!("Pulling {image}{}", if creds.is_some() { " (with saved credentials)" } else { "" }));
    pull(&d, image, creds.as_ref(), &r.registry, job).await?;
    let new = image_json(&d, image).await.ok_or_else(|| AppError::internal("The pulled image cannot be inspected."))?;
    let new_id = new["Id"].as_str().unwrap_or("").to_string();
    if new_id == old_id {
        job.log(format!("{name} already runs the newest {image}."));
        mark_current(state, image, &new).await;
        return Ok(RunEnd { status: "ok", new_image: Some(new_id), rollback_tag: None, error: None, result: json!({"updated": false}) });
    }
    if backup {
        let label = format!("{}-{}", iu::rollback_repo(name).trim_start_matches("cockpit-rollback/"), crate::util::now());
        backup_volumes(state, &user.username, named_volumes(&v), &label, job).await?;
    }
    let rb = iu::rollback_tag(name, crate::util::now());
    tag(&d, &old_id, &rb).await?;
    job.log(format!("Previous image saved as {rb}"));
    match swap(state, &d, &v, image, job).await {
        Swap::Done(cid) => {
            prune_rollbacks(&d, name, job).await;
            mark_current(state, image, &new).await;
            Ok(RunEnd { status: "ok", new_image: Some(new_id.clone()), rollback_tag: Some(rb.clone()), error: None, result: json!({"updated": true, "container": cid, "rollback_tag": rb}) })
        }
        Swap::RolledBack(why) => {
            // the tag points at the new image; make it point at the image that runs again
            let _ = tag(&d, &old_id, image).await;
            Ok(RunEnd {
                status: "rolled_back",
                new_image: Some(new_id),
                rollback_tag: Some(rb),
                error: Some(format!("The update was undone: {why}")),
                result: json!({"updated": false, "rolled_back": true}),
            })
        }
        Swap::Failed(why) => {
            let _ = tag(&d, &old_id, image).await;
            Err(AppError::bad(why))
        }
    }
}

/// After an update: the check row follows the image now in use.
async fn mark_current(state: &AppState, display: &str, img: &Value) {
    let digests = repo_digests(img);
    let local_digest = ImageRef::parse(display).ok().and_then(|r| iu::local_digest_for(&digests, &r));
    let _ = sqlx::query("UPDATE image_updates SET status = 'up_to_date', local_id = ?, local_digest = ?, error = NULL, checked_at = ? WHERE image = ?")
        .bind(img["Id"].as_str())
        .bind(local_digest)
        .bind(crate::util::now())
        .bind(key_of(display))
        .execute(&state.db)
        .await;
}

async fn container_rollbacks(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let (_, name, _, _) = dk::guard(&state, &user, &id, act::DOCKER_VIEW).await?;
    Ok(Json(rollback_tags(dk::docker(&state)?, &name).await?))
}

#[derive(Deserialize)]
struct RollbackReq {
    tag: String,
    #[serde(default)]
    service: Option<String>,
}

async fn rollback_container(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<RollbackReq>) -> AppResult<(StatusCode, Json<Value>)> {
    let (v, name, _) = container_for_update(&state, &user, &id).await?;
    let d = dk::docker(&state)?.clone();
    let tags = rollback_tags(&d, &name).await?;
    if !tags.iter().any(|t| t["tag"] == req.tag) {
        return Err(AppError::not_found("No such rollback image for this container."));
    }
    let image = v["Config"]["Image"].as_str().unwrap_or("").to_string();
    if iu::is_image_id(&image) {
        return Err(AppError::bad("This container was created from an image id; it has no tag to roll back."));
    }
    let job = state.jobs.start("docker.container.rollback", user.id);
    let run = run_start(&state, "container", &name, "rollback", &user, &job.id, v["Image"].as_str()).await;
    audit(&state, Some(&user), "docker.container.rollback", &name, &req.tag, &ip(&headers)).await;
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let res = async {
            let current = v["Image"].as_str().unwrap_or("").to_string();
            let target = image_json(&d, &req.tag).await.ok_or_else(|| AppError::not_found("The rollback image is gone."))?;
            let target_id = target["Id"].as_str().unwrap_or("").to_string();
            if target_id == current {
                j.log("The container already runs this image.");
                return Ok(RunEnd { status: "ok", new_image: Some(target_id), rollback_tag: None, error: None, result: json!({"rolled_back": false}) });
            }
            let keep = iu::rollback_tag(&name, crate::util::now());
            tag(&d, &current, &keep).await?;
            j.log(format!("Current image saved as {keep}"));
            tag(&d, &req.tag, &image).await?;
            match swap(&st, &d, &v, &image, &j).await {
                Swap::Done(cid) => {
                    prune_rollbacks(&d, &name, &j).await;
                    let _ = sqlx::query("UPDATE image_updates SET status = 'unchecked', local_id = ? WHERE image = ?").bind(&target_id).bind(key_of(&image)).execute(&st.db).await;
                    Ok(RunEnd { status: "ok", new_image: Some(target_id), rollback_tag: Some(keep), error: None, result: json!({"container": cid, "image": req.tag}) })
                }
                Swap::RolledBack(why) => {
                    let _ = tag(&d, &current, &image).await;
                    Ok(RunEnd { status: "rolled_back", new_image: Some(target_id), rollback_tag: Some(keep), error: Some(format!("The rollback was undone: {why}")), result: json!({}) })
                }
                Swap::Failed(why) => {
                    let _ = tag(&d, &current, &image).await;
                    Err(AppError::bad(why))
                }
            }
        }
        .await;
        finish_run(&st, run, &j, res).await;
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

// ------------------------------------------------------------------------------------------- stacks

struct Service {
    name: String,
    image: String,
    image_id: String,
    containers: Vec<Value>,
}

async fn stack_services(d: &Docker, project: &str) -> AppResult<BTreeMap<String, Service>> {
    let mut filters = HashMap::new();
    filters.insert("label".to_string(), vec![format!("{PROJECT_LABEL}={project}")]);
    let list = d.list_containers(Some(ListContainersOptionsBuilder::new().all(true).filters(&filters).build())).await?;
    let mut out: BTreeMap<String, Service> = BTreeMap::new();
    for c in list {
        let id = c.id.clone().unwrap_or_default();
        let v = to_json(d.inspect_container(&id, None).await?);
        let svc = v["Config"]["Labels"][SERVICE_LABEL].as_str().unwrap_or("").to_string();
        if svc.is_empty() {
            continue;
        }
        let e = out.entry(svc.clone()).or_insert_with(|| Service {
            name: svc,
            image: v["Config"]["Image"].as_str().unwrap_or("").to_string(),
            image_id: v["Image"].as_str().unwrap_or("").to_string(),
            containers: Vec::new(),
        });
        e.containers.push(v);
    }
    Ok(out)
}

/// A temporary DOCKER_CONFIG with the given logins (removed by the caller).
fn docker_config(creds: &[(String, Creds)]) -> AppResult<Option<std::path::PathBuf>> {
    if creds.is_empty() {
        return Ok(None);
    }
    use base64::Engine;
    let dir = std::env::temp_dir().join(format!("cockpit-dockercfg-{}", crate::crypto::token(12)));
    std::fs::create_dir(&dir)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let mut auths = serde_json::Map::new();
    for (reg, c) in creds {
        let a = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", c.username, c.password));
        auths.insert(registry::docker_config_key(reg), json!({ "auth": a }));
    }
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec(&json!({ "auths": auths })).map_err(|e| AppError::internal(e.to_string()))?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(Some(dir))
}

async fn update_stack(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, body: Option<Json<UpdateReq>>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let (row, _) = stacks::load(&state, &user, id, act::DOCKER_UPDATE).await?;
    let d = dk::docker(&state)?.clone();
    let services = stack_services(&d, &row.name).await?;
    if services.is_empty() {
        return Err(AppError::bad("The stack has no containers; bring it up first."));
    }
    // which services: asked for, else those with a newer image
    let mut pick: Vec<String> = Vec::new();
    match &req.services {
        Some(list) => {
            for s in list {
                if !services.contains_key(s) {
                    return Err(AppError::bad(format!("The stack has no service {s}.")));
                }
                pick.push(s.clone());
            }
        }
        None => {
            for s in services.values() {
                let st: Option<String> = sqlx::query_scalar("SELECT status FROM image_updates WHERE image = ?").bind(key_of(&s.image)).fetch_optional(&state.db).await?;
                if st.as_deref() == Some("update_available") {
                    pick.push(s.name.clone());
                }
            }
        }
    }
    // registry images only
    let mut skipped = Vec::new();
    let mut chosen = Vec::new();
    for s in pick {
        let svc = &services[&s];
        let img = image_json(&d, &svc.image_id).await.unwrap_or(Value::Null);
        match iu::precheck(&svc.image, &repo_digests(&img)) {
            Ok(_) => chosen.push(s),
            Err(_) => skipped.push(s),
        }
    }
    if chosen.is_empty() {
        return Err(AppError::bad(if skipped.is_empty() {
            "Nothing to update: no service has a newer image. Run a check first, or choose the services.".to_string()
        } else {
            format!("Nothing to update: {} use images built on this server.", skipped.join(", "))
        }));
    }
    let file = stacks::runnable_file(&state, &row).await?;
    let job = state.jobs.start("docker.stack.update", user.id);
    let run = run_start(&state, "stack", &row.name, "update", &user, &job.id, None).await;
    audit(&state, Some(&user), "docker.stack.update", &row.name, &chosen.join(","), &ip(&headers)).await;
    let (st, j, u) = (state.clone(), job.clone(), user.clone());
    tokio::spawn(async move {
        for s in &skipped {
            j.log(format!("{s}: built on this server — skipped"));
        }
        let res = stack_update_job(&st, &u, &row, &file, services, chosen, req.backup_volumes, &j).await;
        finish_run(&st, run, &j, res).await;
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

fn compose(row: &stacks::StackRow, file: &std::path::Path, cfg: Option<&std::path::Path>) -> tokio::process::Command {
    let mut c = stacks::compose_cmd(&row.name, file, std::path::Path::new(&row.dir));
    if let Some(p) = cfg {
        c.env("DOCKER_CONFIG", p);
    }
    c
}

async fn health_all(d: &Docker, project: &str, services: &[String], before: &HashMap<String, bool>, job: &JobHandle) -> Result<(), String> {
    let now = stack_services(d, project).await.map_err(|e| e.to_string())?;
    for s in services {
        let Some(svc) = now.get(s) else { return Err(format!("Service {s} has no container after the update.")) };
        for c in &svc.containers {
            let id = c["Id"].as_str().unwrap_or("");
            wait_healthy(d, id, job).await.map_err(|e| format!("{s}: {e}"))?;
        }
    }
    proxies_after(before, job).await
}

#[allow(clippy::too_many_arguments)]
async fn stack_update_job(
    state: &AppState,
    user: &CurrentUser,
    row: &stacks::StackRow,
    file: &std::path::Path,
    services: BTreeMap<String, Service>,
    chosen: Vec<String>,
    backup: bool,
    job: &JobHandle,
) -> AppResult<RunEnd> {
    let d = dk::docker(state)?.clone();
    let ts = crate::util::now();
    if backup {
        let vols: Vec<String> = chosen.iter().flat_map(|s| services[s].containers.iter().flat_map(named_volumes)).collect::<HashSet<_>>().into_iter().collect();
        backup_volumes(state, &user.username, vols, &format!("{}-{ts}", iu::rollback_repo(&row.name).trim_start_matches("cockpit-rollback/")), job).await?;
    }
    // proxies of every container of the chosen services
    let names: Vec<String> = chosen.iter().flat_map(|s| services[s].containers.iter().filter_map(|c| c["Name"].as_str().map(|n| n.trim_start_matches('/').to_string()))).collect();
    let before = probe_all(&proxy_urls(state, &names).await).await;
    // save the current images
    let mut saved: Vec<(String, String, String, String)> = Vec::new(); // service, image ref, old id, rollback tag
    for s in &chosen {
        let svc = &services[s];
        let rb = iu::rollback_tag(&format!("{}-{s}", row.name), ts);
        tag(&d, &svc.image_id, &rb).await?;
        job.log(format!("{s}: previous image saved as {rb}"));
        saved.push((s.clone(), svc.image.clone(), svc.image_id.clone(), rb));
    }
    let mut regs: Vec<(String, Creds)> = Vec::new();
    for (_, image, _, _) in &saved {
        if let Ok(r) = ImageRef::parse(image) {
            if !regs.iter().any(|(x, _)| *x == r.registry) {
                if let Some(c) = creds_for(state, &[Some(row.owner.clone())], &r.registry).await {
                    regs.push((r.registry.clone(), c));
                }
            }
        }
    }
    let cfg = docker_config(&regs)?;
    let res = async {
        let mut cmd = compose(row, file, cfg.as_deref());
        cmd.arg("pull").args(&chosen);
        job.log(format!("docker compose -p {} pull {}", row.name, chosen.join(" ")));
        stacks::run_logged(cmd, job).await?;
        // services whose image did not change need no restart
        let mut changed = Vec::new();
        for (s, image, old_id, _) in &saved {
            let new_id = image_json(&d, image).await.and_then(|v| v["Id"].as_str().map(str::to_string)).unwrap_or_default();
            if new_id == *old_id {
                job.log(format!("{s}: already the newest image"));
            } else {
                changed.push(s.clone());
            }
        }
        Ok::<Vec<String>, AppError>(changed)
    }
    .await;
    let changed = match res {
        Ok(c) => c,
        Err(e) => {
            if let Some(p) = &cfg {
                let _ = std::fs::remove_dir_all(p);
            }
            return Err(e);
        }
    };
    if let Some(p) = &cfg {
        let _ = std::fs::remove_dir_all(p);
    }
    if changed.is_empty() {
        for (s, image, _, rb) in &saved {
            let _ = d.remove_image(rb, Some(RemoveImageOptions { force: false, noprune: true, platforms: None }), None).await;
            if let Some(img) = image_json(&d, image).await {
                mark_current(state, image, &img).await;
            }
            let _ = s;
        }
        return Ok(RunEnd { status: "ok", new_image: None, rollback_tag: None, error: None, result: json!({"updated": []}) });
    }
    stacks::recheck_binds(state, &user.username, row, file).await?;
    let mut up = compose(row, file, None);
    up.args(["up", "-d", "--no-deps"]).args(&changed);
    job.log(format!("docker compose -p {} up -d --no-deps {}", row.name, changed.join(" ")));
    let outcome = match stacks::run_logged(up, job).await {
        Ok(()) => health_all(&d, &row.name, &changed, &before, job).await,
        Err(e) => Err(e.to_string()),
    };
    let tags: Vec<String> = saved.iter().filter(|x| changed.contains(&x.0)).map(|x| x.3.clone()).collect();
    match outcome {
        Ok(()) => {
            for (s, image, _, _) in saved.iter().filter(|x| changed.contains(&x.0)) {
                prune_rollbacks(&d, &format!("{}-{s}", row.name), job).await;
                if let Some(img) = image_json(&d, image).await {
                    mark_current(state, image, &img).await;
                }
            }
            Ok(RunEnd { status: "ok", new_image: None, rollback_tag: Some(tags.join(",")), error: None, result: json!({"updated": changed, "rollback_tags": tags}) })
        }
        Err(why) => {
            job.log(format!("Rolling back: {why}"));
            for (_, image, old_id, _) in saved.iter().filter(|x| changed.contains(&x.0)) {
                if let Err(e) = tag(&d, old_id, image).await {
                    job.log(format!("Cannot retag {image}: {e}"));
                }
            }
            let r = match stacks::recheck_binds(state, &user.username, row, file).await {
                Ok(()) => {
                    let mut back = compose(row, file, None);
                    back.args(["up", "-d", "--pull", "never", "--no-deps"]).args(&changed);
                    stacks::run_logged(back, job).await
                }
                Err(e) => Err(e),
            };
            let note = match r {
                Ok(()) => match health_all(&d, &row.name, &changed, &HashMap::new(), job).await {
                    Ok(()) => "the previous images run again".to_string(),
                    Err(e) => format!("the previous images were started but are not healthy either: {e}"),
                },
                Err(e) => format!("starting the previous images failed: {e}"),
            };
            Ok(RunEnd {
                status: "rolled_back",
                new_image: None,
                rollback_tag: Some(tags.join(",")),
                error: Some(format!("The update was undone ({note}): {why}")),
                result: json!({"rolled_back": true, "services": changed}),
            })
        }
    }
}

async fn stack_rollbacks(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let (row, _) = stacks::load(&state, &user, id, act::DOCKER_VIEW).await?;
    let d = dk::docker(&state)?.clone();
    let mut out = Vec::new();
    for s in stack_services(&d, &row.name).await?.keys() {
        for mut t in rollback_tags(&d, &format!("{}-{s}", row.name)).await? {
            t["service"] = json!(s);
            out.push(t);
        }
    }
    Ok(Json(out))
}

async fn rollback_stack(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(req): Json<RollbackReq>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let (row, _) = stacks::load(&state, &user, id, act::DOCKER_UPDATE).await?;
    let d = dk::docker(&state)?.clone();
    let service = req.service.clone().ok_or_else(|| AppError::bad("Choose the service to roll back."))?;
    let services = stack_services(&d, &row.name).await?;
    let svc = services.get(&service).ok_or_else(|| AppError::bad(format!("The stack has no service {service}.")))?;
    let tags = rollback_tags(&d, &format!("{}-{service}", row.name)).await?;
    if !tags.iter().any(|t| t["tag"] == req.tag) {
        return Err(AppError::not_found("No such rollback image for this service."));
    }
    if iu::is_image_id(&svc.image) {
        return Err(AppError::bad("This service runs an image id; it has no tag to roll back."));
    }
    let file = stacks::runnable_file(&state, &row).await?;
    let job = state.jobs.start("docker.stack.rollback", user.id);
    let run = run_start(&state, "stack", &row.name, "rollback", &user, &job.id, Some(&svc.image_id)).await;
    audit(&state, Some(&user), "docker.stack.rollback", &row.name, &format!("{service} {}", req.tag), &ip(&headers)).await;
    let (st, j) = (state.clone(), job.clone());
    let (image, current) = (svc.image.clone(), svc.image_id.clone());
    tokio::spawn(async move {
        let res = async {
            let keep = iu::rollback_tag(&format!("{}-{service}", row.name), crate::util::now());
            tag(&d, &current, &keep).await?;
            j.log(format!("Current image saved as {keep}"));
            tag(&d, &req.tag, &image).await?;
            stacks::recheck_binds(&st, &user.username, &row, &file).await?;
            let mut up = compose(&row, &file, None);
            up.args(["up", "-d", "--pull", "never", "--no-deps", &service]);
            stacks::run_logged(up, &j).await?;
            match health_all(&d, &row.name, std::slice::from_ref(&service), &HashMap::new(), &j).await {
                Ok(()) => {
                    prune_rollbacks(&d, &format!("{}-{service}", row.name), &j).await;
                    let _ = sqlx::query("UPDATE image_updates SET status = 'unchecked' WHERE image = ?").bind(key_of(&image)).execute(&st.db).await;
                    Ok(RunEnd { status: "ok", new_image: None, rollback_tag: Some(keep), error: None, result: json!({"service": service, "image": req.tag}) })
                }
                Err(e) => Ok(RunEnd {
                    status: "failed",
                    new_image: None,
                    rollback_tag: Some(keep.clone()),
                    error: Some(format!("{service} runs the older image but is not healthy: {e}. The image before the rollback is saved as {keep}.")),
                    result: json!({}),
                }),
            }
        }
        .await;
        finish_run(&st, run, &j, res).await;
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

// ------------------------------------------------------------------------------------------- registries

async fn registries(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let rows: Vec<(i64, i64, String, String, String, i64)> = sqlx::query_as(
        "SELECT r.id, r.owner_id, u.username, r.registry, r.username, r.created_at FROM registry_credentials r JOIN users u ON u.id = r.owner_id
         WHERE (?1 IS NULL OR r.owner_id = ?1) ORDER BY r.registry",
    )
    .bind(if user.is_admin() { None } else { Some(user.id) })
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, oid, owner, reg, un, at)| json!({"id": id, "owner_id": oid, "owner": owner, "registry": reg, "username": un, "created_at": at}))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct RegistryReq {
    registry: String,
    username: String,
    password: String,
    #[serde(default)]
    owner_id: Option<i64>,
}

fn normalize_registry(r: &str) -> String {
    let r = r.trim().trim_end_matches('/').to_ascii_lowercase();
    match r.as_str() {
        "index.docker.io" | "registry-1.docker.io" | "hub.docker.com" => iu::DOCKER_HUB.into(),
        _ => r,
    }
}

async fn add_registry(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<RegistryReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let reg = normalize_registry(&req.registry);
    if !registry::valid_registry(&reg) {
        return Err(AppError::bad("Registry: a host name like ghcr.io or registry.example.com:5000 (no https://)."));
    }
    let un = req.username.trim().to_string();
    if un.is_empty() || un.len() > 200 || un.chars().any(|c| c.is_control()) {
        return Err(AppError::bad("Username: 1-200 characters."));
    }
    if req.password.is_empty() || req.password.len() > 4096 || req.password.contains('\0') {
        return Err(AppError::bad("Password or token: 1-4096 characters."));
    }
    let owner = match req.owner_id {
        Some(o) if o != user.id => {
            user.require_admin()?;
            o
        }
        _ => user.id,
    };
    if !state.limiter.hit(&format!("reglogin:{}", user.id), 10, Duration::from_secs(600)) {
        return Err(AppError::too_many("Too many attempts; try again later."));
    }
    let creds = Creds { username: un.clone(), password: req.password.clone() };
    registry::verify_login(&registry::client(), &reg, &creds).await.map_err(|e| match e {
        registry::RegError::Unauthorized(_) => AppError::bad("The registry refused these credentials."),
        other => AppError::bad(format!("Cannot verify the credentials: {other}")),
    })?;
    let enc = state.vault.encrypt(&req.password);
    sqlx::query(
        "INSERT INTO registry_credentials (owner_id, registry, username, secret_enc, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(owner_id, registry) DO UPDATE SET username = excluded.username, secret_enc = excluded.secret_enc, created_at = excluded.created_at",
    )
    .bind(owner)
    .bind(&reg)
    .bind(&un)
    .bind(&enc)
    .bind(crate::util::now())
    .execute(&state.db)
    .await?;
    audit(&state, Some(&user), "docker.registry.add", &reg, &un, &ip(&headers)).await;
    Ok(Json(json!({"registry": reg, "username": un, "owner_id": owner})))
}

async fn remove_registry(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let row: Option<(i64, String)> = sqlx::query_as("SELECT owner_id, registry FROM registry_credentials WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let (owner, reg) = row.ok_or_else(|| AppError::not_found("Not found."))?;
    if owner != user.id && !user.is_admin() {
        return Err(AppError::not_found("Not found."));
    }
    sqlx::query("DELETE FROM registry_credentials WHERE id = ?").bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "docker.registry.remove", &reg, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------------- Trivy

fn trivy_cmd() -> tokio::process::Command {
    let mut c = tokio::process::Command::new(iu::TRIVY_BIN);
    c.env_clear();
    c.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    c.env("HOME", iu::TRIVY_CACHE);
    if let Ok(h) = std::env::var("DOCKER_HOST") {
        c.env("DOCKER_HOST", h);
    }
    c.stdin(std::process::Stdio::null());
    c.kill_on_drop(true);
    c
}

fn trivy_installed() -> bool {
    std::path::Path::new(iu::TRIVY_BIN).is_file()
}

/// `UpdatedAt` / `DownloadedAt` of the vulnerability DB.
fn db_updated_at() -> Option<i64> {
    let text = std::fs::read_to_string(std::path::Path::new(iu::TRIVY_CACHE).join("db/metadata.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let s = v["DownloadedAt"].as_str().or(v["UpdatedAt"].as_str())?;
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp())
}

async fn trivy_version() -> Option<String> {
    if !trivy_installed() {
        return None;
    }
    let mut c = trivy_cmd();
    c.arg("--version");
    let out = tokio::time::timeout(Duration::from_secs(20), c.output()).await.ok()?.ok()?;
    iu::trivy_version_of(&String::from_utf8_lossy(&out.stdout))
}

async fn trivy_status(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let _ = &state;
    let version = trivy_version().await;
    Ok(Json(json!({
        "installed": version.is_some(),
        "version": version,
        "path": iu::TRIVY_BIN,
        "cache_dir": iu::TRIVY_CACHE,
        "db_updated_at": db_updated_at(),
    })))
}

#[derive(Deserialize, Default)]
struct InstallReq {
    #[serde(default)]
    version: Option<String>,
}

/// The latest Trivy release (`v0.58.1` → `0.58.1`).
async fn latest_trivy() -> AppResult<String> {
    let c = registry::client();
    let r = c
        .get("https://api.github.com/repos/aquasecurity/trivy/releases/latest")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| AppError::bad(format!("Cannot reach GitHub: {e}")))?;
    if !r.status().is_success() {
        return Err(AppError::bad(format!("GitHub answered HTTP {}.", r.status().as_u16())));
    }
    let v: Value = r.json().await.map_err(|e| AppError::bad(e.to_string()))?;
    let tag = v["tag_name"].as_str().unwrap_or("").trim_start_matches('v').to_string();
    if !iu::valid_trivy_version(&tag) {
        return Err(AppError::bad("GitHub returned an unexpected Trivy version."));
    }
    Ok(tag)
}

async fn trivy_install(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<InstallReq>>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    user.refuse_token()?;
    let req = body.map(|b| b.0).unwrap_or_default();
    if let Some(v) = &req.version {
        if !iu::valid_trivy_version(v) {
            return Err(AppError::bad("Version: x.y.z (e.g. 0.58.1)."));
        }
    }
    let job = state.jobs.start("docker.trivy.install", user.id);
    audit(&state, Some(&user), "docker.trivy.install", "", req.version.as_deref().unwrap_or("latest"), &ip(&headers)).await;
    let (st, j, actor) = (state.clone(), job.clone(), user.username.clone());
    tokio::spawn(async move {
        let r = async {
            let version = match req.version {
                Some(v) => v,
                None => {
                    let v = latest_trivy().await?;
                    j.log(format!("Latest Trivy release: {v}"));
                    v
                }
            };
            st.agent.call_logged(&actor, Op::TrivyInstall { version }, Some(j.sink())).await
        }
        .await;
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

async fn db_update(job: &JobHandle) -> AppResult<()> {
    if !trivy_installed() {
        return Err(AppError::bad("Trivy is not installed (Docker → Updates → Install Trivy)."));
    }
    let mut c = trivy_cmd();
    c.args(["image", "--download-db-only", "--quiet", "--cache-dir", iu::TRIVY_CACHE]);
    job.log("Updating the vulnerability database…");
    tokio::time::timeout(Duration::from_secs(900), stacks::run_logged(c, job)).await.map_err(|_| AppError::bad("The database download timed out."))??;
    job.log("Vulnerability database up to date.");
    Ok(())
}

async fn trivy_db_update(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    let job = state.jobs.start("docker.trivy.db", user.id);
    audit(&state, Some(&user), "docker.trivy.db_update", "", "", &ip(&headers)).await;
    let j = job.clone();
    tokio::spawn(async move {
        let r = db_update(&j).await.map(|_| json!({"db_updated_at": db_updated_at()}));
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

/// Run Trivy on one local image (as the panel user) and store the result.
pub async fn scan_image(state: &AppState, image_arg: &str, image_id: &str, display: &str, job: Option<&JobHandle>) -> AppResult<iu::ScanCounts> {
    if !trivy_installed() {
        return Err(AppError::bad("Trivy is not installed (Docker → Updates → Install Trivy)."));
    }
    if !std::path::Path::new(iu::TRIVY_CACHE).join("db/trivy.db").exists() {
        match job {
            Some(j) => db_update(j).await?,
            None => return Err(AppError::bad("The vulnerability database is missing; update it first.")),
        }
    }
    let mut c = trivy_cmd();
    c.args(["image", "--scanners", "vuln", "--format", "json", "--quiet", "--skip-db-update", "--image-src", "docker", "--timeout", "10m", "--cache-dir", iu::TRIVY_CACHE, image_arg]);
    c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if let Some(j) = job {
        j.log(format!("Scanning {display}…"));
    }
    let out = tokio::time::timeout(Duration::from_secs(660), c.output()).await.map_err(|_| AppError::bad("The scan timed out."))??;
    let now = crate::util::now();
    if !out.status.success() {
        let err: String = String::from_utf8_lossy(&out.stderr).lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("trivy failed").chars().take(500).collect();
        let _ = sqlx::query(
            "INSERT INTO image_scans (image_id, image, scanned_at, error) VALUES (?, ?, ?, ?)
             ON CONFLICT(image_id) DO UPDATE SET image = excluded.image, scanned_at = excluded.scanned_at, error = excluded.error",
        )
        .bind(image_id)
        .bind(display)
        .bind(now)
        .bind(&err)
        .execute(&state.db)
        .await;
        return Err(AppError::bad(format!("Trivy: {err}")));
    }
    if out.stdout.len() > 64 * 1024 * 1024 {
        return Err(AppError::bad("The Trivy report is too large."));
    }
    let report: Value = serde_json::from_slice(&out.stdout).map_err(|e| AppError::bad(format!("Unreadable Trivy report: {e}")))?;
    let (counts, vulns) = iu::parse_trivy(&report);
    let vtext = serde_json::to_string(&vulns).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO image_scans (image_id, image, scanned_at, critical, high, medium, low, unknown, vulns, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
         ON CONFLICT(image_id) DO UPDATE SET image = excluded.image, scanned_at = excluded.scanned_at, critical = excluded.critical, high = excluded.high,
           medium = excluded.medium, low = excluded.low, unknown = excluded.unknown, vulns = excluded.vulns, error = NULL",
    )
    .bind(image_id)
    .bind(display)
    .bind(now)
    .bind(counts.critical)
    .bind(counts.high)
    .bind(counts.medium)
    .bind(counts.low)
    .bind(counts.unknown)
    .bind(&vtext)
    .execute(&state.db)
    .await?;
    if let Some(j) = job {
        j.log(format!("{display}: {} critical, {} high, {} medium, {} low", counts.critical, counts.high, counts.medium, counts.low));
    }
    Ok(counts)
}

#[derive(Deserialize)]
struct ScanReq {
    image: String,
}

/// The local image `image` (reference or id) and whether the caller may act on it with `need`.
async fn resolve_image(state: &AppState, user: &CurrentUser, image: &str, need: Level) -> AppResult<(String, String, String)> {
    let image = image.trim();
    if image.is_empty() || image.len() > 512 || image.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::bad("Invalid image."));
    }
    let d = dk::docker(state)?;
    let img = image_json(d, image).await.ok_or_else(|| AppError::not_found("No such local image."))?;
    let id = img["Id"].as_str().unwrap_or("").to_string();
    if user.is_admin() {
        return Ok((image.to_string(), id, image.to_string()));
    }
    let u = uses(state, Some(user)).await?;
    let best = u.iter().filter(|x| x.image_id == id).map(|x| x.level).max().unwrap_or(Level::None);
    if best == Level::None {
        return Err(AppError::not_found("No such local image."));
    }
    access::check(best, need, access::Kind::Container)?;
    Ok((image.to_string(), id, image.to_string()))
}

async fn scan_start(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<ScanReq>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let (arg, id, display) = resolve_image(&state, &user, &req.image, act::DOCKER_SCAN).await?;
    if !trivy_installed() {
        return Err(AppError::bad("Trivy is not installed yet; an administrator can install it from Docker → Updates."));
    }
    if !state.limiter.hit(&format!("imgscan:{}", user.id), 30, Duration::from_secs(3600)) {
        return Err(AppError::too_many("Too many scans; try again later."));
    }
    let job = state.jobs.start("docker.image.scan", user.id);
    audit(&state, Some(&user), "docker.image.scan", &display, "", &ip(&headers)).await;
    let (st, j) = (state.clone(), job.clone());
    tokio::spawn(async move {
        let r = scan_image(&st, &arg, &id, &display, Some(&j)).await.map(|c| json!({"image_id": id, "counts": c}));
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

#[derive(Deserialize)]
struct ScanQ {
    image: String,
}

async fn scan_get(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ScanQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (_, id, _) = resolve_image(&state, &user, &q.image, act::DOCKER_VIEW).await?;
    let summary = scan_summary(&state, &id).await.ok_or_else(|| AppError::not_found("This image has not been scanned yet."))?;
    let vulns: String = sqlx::query_scalar("SELECT vulns FROM image_scans WHERE image_id = ?").bind(&id).fetch_one(&state.db).await?;
    Ok(Json(json!({ "summary": summary, "vulns": serde_json::from_str::<Value>(&vulns).unwrap_or(json!([])) })))
}

// ------------------------------------------------------------------------------------------- schedule

/// (date YYYY-MM-DD, weekday 0 = Sunday, minutes since midnight) in Asia/Jakarta (UTC+7, no DST).
fn wib_now(unix: i64) -> (String, u32, u32) {
    use chrono::{Datelike, Timelike};
    let t = chrono::DateTime::from_timestamp(unix + 7 * 3600, 0).unwrap_or_default();
    (t.format("%Y-%m-%d").to_string(), t.weekday().num_days_from_sunday(), t.hour() * 60 + t.minute())
}

/// Is a daily/weekly slot due? (pure)
pub fn due(now_unix: i64, at: &str, weekday: Option<u32>, last_day: Option<&str>) -> bool {
    let Some((h, m)) = hhmm(at) else { return false };
    let (day, wd, mins) = wib_now(now_unix);
    if weekday.is_some_and(|w| w != wd) {
        return false;
    }
    mins >= h * 60 + m && last_day != Some(day.as_str())
}

pub fn spawn(state: AppState) {
    tokio::spawn(scheduler(state));
}

async fn scheduler(state: AppState) {
    tokio::time::sleep(Duration::from_secs(90)).await;
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        if state.docker.is_none() {
            continue;
        }
        let s = load_settings(&state).await;
        let now = crate::util::now();
        let (today, _, _) = wib_now(now);
        if s.check_enabled && due(now, &s.check_time, None, crate::db::setting(&state, LAST_CHECK_KEY).await.as_deref()) {
            let _ = crate::db::set_setting(&state, LAST_CHECK_KEY, &today).await;
            match uses(&state, None).await {
                Ok(all) => match run_check(&state, &all, &|l| tracing::debug!("image check: {l}")).await {
                    Ok(rows) => {
                        if s.notify {
                            notify_updates(&state, &rows).await;
                        }
                    }
                    Err(e) => tracing::warn!("image update check: {e}"),
                },
                Err(e) => tracing::warn!("image update check: {e}"),
            }
        }
        if s.scan_enabled && trivy_installed() && due(now, &s.scan_time, Some(s.scan_weekday), crate::db::setting(&state, LAST_SCAN_KEY).await.as_deref()) {
            let _ = crate::db::set_setting(&state, LAST_SCAN_KEY, &today).await;
            weekly_scan(&state, s.notify).await;
        }
    }
}

async fn weekly_scan(state: &AppState, notify: bool) {
    let job = state.jobs.start("docker.image.scan_all", 0);
    if let Err(e) = db_update(&job).await {
        tracing::warn!("trivy db: {e}");
        job.fail(e.to_string());
        return;
    }
    let all = match uses(state, None).await {
        Ok(a) => a,
        Err(e) => {
            job.fail(e.to_string());
            return;
        }
    };
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for u in &all {
        if !seen.insert(u.image_id.clone()) {
            continue;
        }
        let prev: Option<(i64, i64)> = sqlx::query_as("SELECT critical, notified_critical FROM image_scans WHERE image_id = ?").bind(&u.image_id).fetch_optional(&state.db).await.ok().flatten();
        let arg = if iu::is_image_id(&u.display) { u.image_id.clone() } else { u.display.clone() };
        match scan_image(state, &arg, &u.image_id, &u.display, Some(&job)).await {
            Ok(c) if c.critical > 0 => {
                let announced = prev.map(|p| p.1).unwrap_or(0);
                if c.critical > announced {
                    lines.push(format!("• {} — {} critical, {} high", u.display, c.critical, c.high));
                    let _ = sqlx::query("UPDATE image_scans SET notified_critical = ? WHERE image_id = ?").bind(c.critical).bind(&u.image_id).execute(&state.db).await;
                }
            }
            Ok(_) => {}
            Err(e) => job.log(format!("{}: {e}", u.display)),
        }
    }
    if notify && !lines.is_empty() {
        let body = format!("{}\n\nRincian CVE dan versi perbaikan ada di Docker → Updates.", lines.join("\n"));
        crate::notify::send(state, "image_vulnerable", &format!("Kerentanan CRITICAL di {} image", lines.len()), &body).await;
    }
    job.done(json!({"scanned": seen.len()}));
}

#[cfg(test)]
mod tests {
    #[test]
    fn registry_credentials_never_cross_from_admins_to_tenants() {
        let admins = [1, 2];
        // a tenant's container: only the tenant's own credentials
        assert_eq!(super::candidate_ids(&[Some((7, false))], false, &admins), vec![7]);
        // an admin's container: the admin's, then any administrator's
        assert_eq!(super::candidate_ids(&[Some((2, true))], false, &admins), vec![2, 1]);
        // no panel owner (the server's own containers): administrators'
        assert_eq!(super::candidate_ids(&[None], false, &admins), vec![1, 2]);
        // an image shared by an admin's and a tenant's container: no administrator fallback
        assert_eq!(super::candidate_ids(&[Some((1, true)), Some((7, false))], false, &admins), vec![1, 7]);
        // an owner name the panel does not know: never administrators'
        assert!(super::candidate_ids(&[], true, &admins).is_empty());
    }

    use super::*;

    fn container() -> Value {
        json!({
            "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Name": "/reza-cv",
            "Image": "sha256:old",
            "State": {"Running": true, "Status": "running"},
            "RestartCount": 0,
            "Config": {
                "Hostname": "0123456789ab",
                "User": "",
                "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "NGINX_VERSION=1.27.0", "APP_MODE=prod"],
                "Cmd": ["nginx", "-g", "daemon off;"],
                "Entrypoint": ["/docker-entrypoint.sh"],
                "WorkingDir": "/srv",
                "Labels": {"maintainer": "NGINX", "cockpit.owner": "andi"},
                "ExposedPorts": {"80/tcp": {}},
                "Image": "reza-cv:latest",
                "StopSignal": "SIGQUIT",
                "Tty": false
            },
            "HostConfig": {
                "Binds": ["/srv/site:/usr/share/nginx/html:ro", "named:/data"],
                "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "5002"}]},
                "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                "Memory": 268435456,
                "NanoCpus": 500000000,
                "NetworkMode": "frontend"
            },
            "Mounts": [
                {"Type": "bind", "Source": "/srv/site", "Destination": "/usr/share/nginx/html", "RW": false},
                {"Type": "volume", "Name": "named", "Source": "/var/lib/docker/volumes/named/_data", "Destination": "/data", "RW": true},
                {"Type": "volume", "Name": "a1b2c3", "Source": "/var/lib/docker/volumes/a1b2c3/_data", "Destination": "/var/cache/nginx", "RW": true}
            ],
            "NetworkSettings": {"Networks": {
                "frontend": {"Aliases": ["reza-cv", "web", "0123456789ab"], "IPAMConfig": {"IPv4Address": "172.20.0.10"}, "NetworkID": "x", "IPAddress": "172.20.0.10"},
                "bridge": {"Aliases": null, "NetworkID": "y"}
            }}
        })
    }

    fn old_image() -> Value {
        json!({"Config": {
            "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "NGINX_VERSION=1.27.0"],
            "Cmd": ["nginx", "-g", "daemon off;"],
            "Entrypoint": ["/docker-entrypoint.sh"],
            "WorkingDir": "",
            "Labels": {"maintainer": "NGINX"},
            "ExposedPorts": {"80/tcp": {}},
            "StopSignal": "SIGQUIT",
            "User": ""
        }})
    }

    #[test]
    fn recreate_keeps_config_and_drops_image_defaults() {
        let b = recreate_body(&container(), &old_image(), "reza-cv:latest");
        assert_eq!(b["Image"], "reza-cv:latest");
        // image defaults dropped, container settings kept
        assert_eq!(b["Env"], json!(["APP_MODE=prod"]));
        assert!(b.get("Cmd").is_none() && b.get("Entrypoint").is_none() && b.get("StopSignal").is_none() && b.get("ExposedPorts").is_none());
        assert_eq!(b["WorkingDir"], "/srv");
        assert_eq!(b["Labels"], json!({"cockpit.owner": "andi"}));
        // default hostname (= short id) not copied, empty user dropped
        assert!(b.get("Hostname").is_none());
        assert!(b.get("User").is_none());
        // host config kept, the anonymous volume re-attached by name
        assert_eq!(b["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped");
        assert_eq!(b["HostConfig"]["Memory"], 268435456);
        let mounts = b["HostConfig"]["Mounts"].as_array().unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0], json!({"Type": "volume", "Source": "a1b2c3", "Target": "/var/cache/nginx", "ReadOnly": false}));
        // networks: aliases without the name/short id, static IP kept; default bridge without aliases
        let eps = &b["NetworkingConfig"]["EndpointsConfig"];
        assert_eq!(eps["frontend"]["Aliases"], json!(["web"]));
        assert_eq!(eps["frontend"]["IPAMConfig"]["IPv4Address"], "172.20.0.10");
        assert!(eps["frontend"].get("NetworkID").is_none());
        assert_eq!(eps["bridge"], json!({}));
        // bollard accepts it
        let _: bollard::models::ContainerCreateBody = serde_json::from_value(b).unwrap();
    }

    #[test]
    fn recreate_host_network_and_changed_cmd() {
        let mut c = container();
        c["HostConfig"]["NetworkMode"] = json!("host");
        c["Config"]["Cmd"] = json!(["nginx", "-c", "/etc/custom.conf"]);
        c["Config"]["Hostname"] = json!("myhost");
        let b = recreate_body(&c, &old_image(), "x:1");
        assert!(b.get("NetworkingConfig").is_none());
        assert_eq!(b["Cmd"], json!(["nginx", "-c", "/etc/custom.conf"]));
        assert_eq!(b["Hostname"], "myhost");
    }

    #[test]
    fn health_verdicts() {
        let mut c = json!({"State": {"Status": "running", "Running": true}, "RestartCount": 0, "Config": {}});
        assert_eq!(verdict(&c, 0, 5, 20, 120), Verdict::Wait);
        assert_eq!(verdict(&c, 0, 21, 20, 120), Verdict::Ready);
        c["RestartCount"] = json!(2);
        assert!(matches!(verdict(&c, 0, 30, 20, 120), Verdict::Failed(_)));
        let exited = json!({"State": {"Status": "exited", "ExitCode": 1}, "RestartCount": 0});
        assert_eq!(verdict(&exited, 0, 1, 20, 120), Verdict::Failed("The container stopped (exit code 1).".into()));
        let starting = json!({"State": {"Status": "running", "Health": {"Status": "starting"}}, "RestartCount": 0});
        assert_eq!(verdict(&starting, 0, 60, 20, 120), Verdict::Wait);
        assert!(matches!(verdict(&starting, 0, 121, 20, 120), Verdict::Failed(_)));
        let healthy = json!({"State": {"Status": "running", "Health": {"Status": "healthy"}}, "RestartCount": 0});
        assert_eq!(verdict(&healthy, 0, 3, 20, 120), Verdict::Ready);
        let bad = json!({"State": {"Status": "running", "Health": {"Status": "unhealthy", "Log": [{"Output": "curl: (7) refused\n"}]}}, "RestartCount": 0});
        assert_eq!(verdict(&bad, 0, 3, 20, 120), Verdict::Failed("The healthcheck reports unhealthy: curl: (7) refused".into()));
        assert_eq!(max_wait(&json!({"Config": {"Healthcheck": {"StartPeriod": 60_000_000_000i64}}})), 180);
        assert_eq!(max_wait(&json!({"Config": {"Healthcheck": {"StartPeriod": 9_000_000_000_000i64}}})), 900);
    }

    #[test]
    fn schedule() {
        // 2026-12-06 is a Sunday; 23:30 UTC on the 5th = 06:30 WIB on the 6th
        let t = chrono::NaiveDate::from_ymd_opt(2026, 12, 5).unwrap().and_hms_opt(23, 30, 0).unwrap().and_utc().timestamp();
        assert_eq!(wib_now(t).0, "2026-12-06");
        assert_eq!(wib_now(t).1, 0);
        assert!(due(t, "06:00", None, None));
        assert!(due(t, "06:00", None, Some("2026-12-05")));
        assert!(!due(t, "06:00", None, Some("2026-12-06")));
        assert!(!due(t, "07:00", None, None));
        assert!(due(t, "05:00", Some(0), None));
        assert!(!due(t, "05:00", Some(1), None));
        assert!(!due(t, "bad", None, None));
        let s = Settings::default();
        assert!(s.check().is_ok());
        assert!(Settings { check_time: "24:00".into(), ..Settings::default() }.check().is_err());
        assert!(Settings { scan_weekday: 7, ..Settings::default() }.check().is_err());
    }

    #[test]
    fn keys() {
        assert_eq!(key_of("postgres:17-alpine"), "docker.io/library/postgres:17-alpine");
        assert_eq!(key_of("7df8ad50affc"), "local:7df8ad50affc");
        assert_eq!(normalize_registry(" Index.Docker.io/ "), "docker.io");
        assert_eq!(normalize_registry("ghcr.io"), "ghcr.io");
    }

    #[test]
    fn access_matrix() {
        use crate::access::{check, Kind};
        // viewers see, operators scan, managers update and roll back
        for (lvl, view, scan, update) in [
            (Level::Viewer, true, false, false),
            (Level::Operator, true, true, false),
            (Level::Manager, true, true, true),
            (Level::Owner, true, true, true),
            (Level::Admin, true, true, true),
        ] {
            assert_eq!(check(lvl, act::DOCKER_VIEW, Kind::Container).is_ok(), view, "{lvl:?} view");
            assert_eq!(check(lvl, act::DOCKER_SCAN, Kind::Container).is_ok(), scan, "{lvl:?} scan");
            assert_eq!(check(lvl, act::DOCKER_UPDATE, Kind::Container).is_ok(), update, "{lvl:?} update");
            assert_eq!(check(lvl, act::DOCKER_UPDATE, Kind::Stack).is_ok(), update, "{lvl:?} stack update");
        }
    }

    async fn live_state() -> AppState {
        let dir = std::env::temp_dir().join(format!("cockpit-imgupd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        let mut cfg = crate::state::Config::from_env();
        cfg.agent_socket = dir.join("no-agent.sock");
        AppState {
            agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
            cfg: std::sync::Arc::new(cfg),
            db: pool,
            vault: crate::crypto::Vault::from_key([7u8; 32]),
            jwt_key: std::sync::Arc::new(vec![1; 32]),
            jobs: crate::jobs::Jobs::default(),
            docker: Some(Docker::connect_with_local_defaults().unwrap()),
            limiter: crate::util::RateLimiter::default(),
            stats: crate::system::StatsHub::default(),
        }
    }

    fn sh(args: &[&str]) -> String {
        let o = std::process::Command::new("docker").args(args).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// Recreate + health check + automatic rollback against real Docker, with throwaway nxtest-upd* resources only.
    /// `cargo test -p cockpit-api docker_updates::tests::live -- --ignored --nocapture` (needs alpine:3.22 locally).
    #[tokio::test]
    #[ignore]
    async fn live() {
        use bollard::models::{ContainerCreateBody, EndpointSettings, HostConfig, NetworkingConfig, RestartPolicy, RestartPolicyNameEnum};
        let state = live_state().await;
        let d = state.docker.clone().unwrap();
        let name = "nxtest-upd";
        let cleanup = || {
            for c in [name] {
                sh(&["rm", "-f", c]);
            }
            for c in sh(&["ps", "-a", "--format", "{{.Names}}"]).lines().filter(|n| n.starts_with("nxtest-upd-cockpit-old")) {
                sh(&["rm", "-f", c]);
            }
            sh(&["network", "rm", "nxtest-upd-net"]);
            sh(&["rmi", "nxtest-upd-bad:1"]);
            for t in sh(&["images", "--format", "{{.Repository}}:{{.Tag}}", "cockpit-rollback/nxtest-upd"]).lines() {
                sh(&["rmi", t]);
            }
        };
        cleanup();
        sh(&["network", "create", "nxtest-upd-net"]);
        let mut eps = HashMap::new();
        eps.insert("nxtest-upd-net".to_string(), EndpointSettings { aliases: Some(vec!["upd".into()]), ..Default::default() });
        let mut labels = HashMap::new();
        labels.insert("nxtest".to_string(), "yes".to_string());
        d.create_container(
            Some(CreateContainerOptions { name: Some(name.into()), platform: String::new() }),
            ContainerCreateBody {
                image: Some("alpine:3.22".into()),
                cmd: Some(vec!["sleep".into(), "600".into()]),
                env: Some(vec!["FOO=bar".into()]),
                labels: Some(labels),
                volumes: Some(vec!["/cache".into()]),
                host_config: Some(HostConfig {
                    binds: Some(vec!["nxtest-upd-vol:/data".into()]),
                    memory: Some(64 * 1024 * 1024),
                    restart_policy: Some(RestartPolicy { name: Some(RestartPolicyNameEnum::UNLESS_STOPPED), maximum_retry_count: None }),
                    network_mode: Some("nxtest-upd-net".into()),
                    ..Default::default()
                }),
                networking_config: Some(NetworkingConfig { endpoints_config: Some(eps) }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        d.start_container(name, None).await.unwrap();
        sh(&["exec", name, "sh", "-c", "echo keep > /cache/f && echo data > /data/f"]);
        let job = state.jobs.start("test", 0);
        let anon_name = std::sync::Mutex::new(None::<String>);
        let result = async {
            // 1. same image: replaced with identical configuration, anonymous volume kept
            let before = to_json(d.inspect_container(name, None).await.unwrap());
            let anon = before["Mounts"].as_array().unwrap().iter().find(|m| m["Destination"] == "/cache").unwrap()["Name"].as_str().unwrap().to_string();
            *anon_name.lock().unwrap() = Some(anon.clone());
            let Swap::Done(new_id) = swap(&state, &d, &before, "alpine:3.22", &job).await else { panic!("swap failed: {:?}", state.jobs.get(&job.id).map(|j| j.lines)) };
            let after = to_json(d.inspect_container(&new_id, None).await.unwrap());
            assert_ne!(after["Id"], before["Id"]);
            assert_eq!(after["Name"], "/nxtest-upd");
            assert!(after["Config"]["Env"].as_array().unwrap().iter().any(|e| e == "FOO=bar"));
            assert_eq!(after["Config"]["Labels"]["nxtest"], "yes");
            assert_eq!(after["HostConfig"]["Memory"], 64 * 1024 * 1024);
            assert_eq!(after["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped");
            assert!(after["NetworkSettings"]["Networks"]["nxtest-upd-net"]["Aliases"].as_array().unwrap().iter().any(|a| a == "upd"));
            assert!(after["Mounts"].as_array().unwrap().iter().any(|m| m["Name"] == anon.as_str() && m["Destination"] == "/cache"));
            assert_eq!(sh(&["exec", name, "cat", "/cache/f", "/data/f"]), "keep\ndata");
            assert!(sh(&["ps", "-a", "--format", "{{.Names}}"]).lines().all(|n| !n.starts_with("nxtest-upd-cockpit-old")), "old container removed");

            // 2. an image that cannot start: automatic return to the running container
            sh(&["commit", "--change", "ENTRYPOINT [\"/bin/false\"]", name, "nxtest-upd-bad:1"]);
            let cur = to_json(d.inspect_container(name, None).await.unwrap());
            match swap(&state, &d, &cur, "nxtest-upd-bad:1", &job).await {
                Swap::RolledBack(why) => assert!(why.contains("stopped") || why.contains("restart"), "{why}"),
                _ => panic!("expected a rollback"),
            }
            let back = to_json(d.inspect_container(name, None).await.unwrap());
            assert_eq!(back["Id"], cur["Id"]);
            assert_eq!(back["State"]["Running"], true);

            // 3. rollback tags: newest 3 kept
            let id = back["Image"].as_str().unwrap().to_string();
            for t in [100, 200, 300, 400, 500] {
                tag(&d, &id, &format!("cockpit-rollback/nxtest-upd:{t}")).await.unwrap();
            }
            prune_rollbacks(&d, name, &job).await;
            let left: Vec<String> = rollback_tags(&d, name).await.unwrap().iter().map(|t| t["tag"].as_str().unwrap().to_string()).collect();
            assert_eq!(left, vec!["cockpit-rollback/nxtest-upd:500", "cockpit-rollback/nxtest-upd:400", "cockpit-rollback/nxtest-upd:300"]);
        };
        let r = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(result)).await;
        cleanup();
        sh(&["volume", "rm", "nxtest-upd-vol"]);
        if let Some(a) = anon_name.lock().unwrap().take() {
            sh(&["volume", "rm", &a]);
        }
        if let Err(e) = r {
            std::panic::resume_unwind(e);
        }
    }

    /// Registry checks against Docker Hub and GHCR (network). `cargo test -p cockpit-api docker_updates::tests::live_registry -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_registry() {
        let c = registry::client();
        let hub = ImageRef::parse("alpine:3.22").unwrap();
        let (d, media) = registry::head_digest(&c, &hub, None).await.unwrap();
        assert!(d.starts_with("sha256:"), "{d}");
        assert!(iu::is_index(&media), "{media}");
        let idx = registry::get_manifest(&c, &hub, &d, None).await.unwrap();
        let pd = iu::platform_digest(&idx, "linux", "amd64", None).unwrap();
        let m = registry::get_manifest(&c, &hub, &pd, None).await.unwrap();
        assert!(iu::config_digest(&m).is_some());
        // GHCR anonymous token flow
        let gh = ImageRef::parse("ghcr.io/aquasecurity/trivy:latest").unwrap();
        let (gd, _) = registry::head_digest(&c, &gh, None).await.unwrap();
        assert!(gd.starts_with("sha256:"));
        // local alpine:3.22 against the hub: up to date or a newer build, never an error
        let docker = Docker::connect_with_local_defaults().unwrap();
        let img = image_json(&docker, "alpine:3.22").await.unwrap();
        let digests = repo_digests(&img);
        let local = registry::Local { id: img["Id"].as_str().unwrap(), repo_digests: &digests };
        let r = registry::check(&c, &hub, &local, None, "linux", "amd64", None).await;
        assert!(matches!(r.status, Status::UpToDate | Status::UpdateAvailable), "{:?} {:?}", r.status, r.error);
        // a tag that does not exist
        let missing = ImageRef::parse("alpine:no-such-tag-nxtest").unwrap();
        assert_eq!(registry::head_digest(&c, &missing, None).await.unwrap_err(), registry::RegError::NotFound);
    }

    #[test]
    fn docker_config_file() {
        let dir = docker_config(&[("docker.io".into(), Creds { username: "u".into(), password: "p".into() })]).unwrap().unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(v["auths"]["https://index.docker.io/v1/"]["auth"], "dTpw");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(docker_config(&[]).unwrap().is_none());
    }
}
