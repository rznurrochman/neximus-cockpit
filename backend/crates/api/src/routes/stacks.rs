//! Compose stacks (docs/API.md "Docker" → stacks). A stack is a compose project named like the stack.
//!
//! - Panel stacks live in /var/lib/neximus/stacks/<owner>/<name>/ (compose.yaml + .env), owned by the API user.
//! - External stacks (adopted in place, e.g. aaPanel's /www/dk_master/...) keep their folder; the panel never
//!   deletes it, and only admins edit their files.
//!
//! Tenants' compose files are interpolated with their .env by the panel, checked by `docker::policy` and written
//! to `.cockpit-compose.yaml`, which is what `docker compose` runs (with `$` escaped, so compose interpolates
//! nothing further). `docker compose` always runs with an empty environment: the API's own variables (database
//! admin passwords) must never be reachable through `${...}`.
use super::docker::{self, policy};
use crate::access::{self, act, Level};
use crate::auth::{audit, client_ip, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::jobs::JobHandle;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use serde_yaml::Value as Y;
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};

pub const GENERATED: &str = ".cockpit-compose.yaml";
const MAX_COMPOSE: usize = 512 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/docker/stacks", get(list).post(create))
        .route("/api/docker/stacks/discover", get(discover))
        .route("/api/docker/stacks/adopt", post(adopt))
        .route("/api/docker/stacks/{id}", get(read).put(update).delete(remove))
        .route("/api/docker/stacks/{id}/{action}", post(action))
}

#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub(crate) struct StackRow {
    pub(crate) id: i64,
    pub(crate) owner_id: i64,
    pub(crate) owner: String,
    pub(crate) name: String,
    pub(crate) dir: String,
    pub(crate) compose_file: String,
    pub(crate) external: bool,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
}

const SELECT: &str = "SELECT s.id, s.owner_id, u.username AS owner, s.name, s.dir, s.compose_file, s.external, s.created_at, s.updated_at FROM docker_stacks s JOIN users u ON u.id = s.owner_id";

pub(crate) async fn load(state: &AppState, user: &CurrentUser, id: i64, lvl: Level) -> AppResult<(StackRow, Level)> {
    let row: Option<StackRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE s.id = ?"))).bind(id).fetch_optional(&state.db).await?;
    let row = row.ok_or_else(|| AppError::not_found("No such stack."))?;
    let have = access::need_id(&state.db, user, access::Kind::Stack, id, row.owner_id, lvl).await?;
    Ok((row, have))
}

fn compose_path(row: &StackRow) -> PathBuf {
    PathBuf::from(&row.dir).join(&row.compose_file)
}

fn ip(h: &HeaderMap) -> String {
    client_ip(h, None)
}

/// Compose project names (Docker's rule): lowercase letters, digits, _ and -.
fn project_name(n: &str) -> Result<(), String> {
    let ok = !n.is_empty() && n.len() <= 63 && n.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err("Project names: lowercase letters, digits, _ and -.".into())
    }
}

// ---------------------------------------------------------------- interpolation (tenants)

/// Parse a .env file (KEY=VALUE, # comments, optional quotes, optional `export `).
pub fn parse_env(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let t = t.strip_prefix("export ").unwrap_or(t);
        let Some((k, v)) = t.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let v = v.trim();
        let v = if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2) || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2) {
            v[1..v.len() - 1].to_string()
        } else {
            v.split(" #").next().unwrap_or(v).trim_end().to_string()
        };
        out.insert(k.to_string(), v);
    }
    out
}

/// Compose-style interpolation: $VAR, ${VAR}, ${VAR:-def}, ${VAR-def}, ${VAR:?err}, ${VAR?err}, ${VAR:+alt},
/// ${VAR+alt}, $$ → $.
pub fn interpolate(s: &str, env: &HashMap<String, String>) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if i + 1 < b.len() && b[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        if i + 1 < b.len() && b[i + 1] == b'{' {
            let Some(end) = s[i + 2..].find('}') else { return Err(format!("Unclosed ${{ in \"{s}\".")) };
            let inner = &s[i + 2..i + 2 + end];
            let name_end = inner.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(inner.len());
            let name = &inner[..name_end];
            let rest = &inner[name_end..];
            if name.is_empty() {
                return Err(format!("Bad variable in \"{s}\"."));
            }
            let val = env.get(name);
            let set_nonempty = val.is_some_and(|v| !v.is_empty());
            let value = if rest.is_empty() {
                val.cloned().unwrap_or_default()
            } else if let Some(d) = rest.strip_prefix(":-") {
                if set_nonempty { val.cloned().unwrap() } else { interpolate(d, env)? }
            } else if let Some(d) = rest.strip_prefix('-') {
                match val {
                    Some(v) => v.clone(),
                    None => interpolate(d, env)?,
                }
            } else if let Some(m) = rest.strip_prefix(":?") {
                if set_nonempty { val.cloned().unwrap() } else { return Err(format!("{name}: {m}")) }
            } else if let Some(m) = rest.strip_prefix('?') {
                match val {
                    Some(v) => v.clone(),
                    None => return Err(format!("{name}: {m}")),
                }
            } else if let Some(a) = rest.strip_prefix(":+") {
                if set_nonempty { interpolate(a, env)? } else { String::new() }
            } else if let Some(a) = rest.strip_prefix('+') {
                if val.is_some() { interpolate(a, env)? } else { String::new() }
            } else {
                return Err(format!("Bad variable ${{{inner}}}."));
            };
            out.push_str(&value);
            i += 3 + end;
            continue;
        }
        let name_len = s[i + 1..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(s.len() - i - 1);
        if name_len == 0 {
            out.push('$');
            i += 1;
            continue;
        }
        out.push_str(env.get(&s[i + 1..i + 1 + name_len]).map(String::as_str).unwrap_or(""));
        i += 1 + name_len;
    }
    Ok(out)
}

fn walk_strings(v: &mut Y, f: &mut dyn FnMut(&mut String) -> Result<(), String>) -> Result<(), String> {
    match v {
        Y::String(s) => f(s),
        Y::Sequence(list) => list.iter_mut().try_for_each(|x| walk_strings(x, f)),
        Y::Mapping(m) => {
            // keys are interpolated by compose too (rare); rebuild the mapping
            let old = std::mem::take(m);
            for (mut k, mut val) in old {
                walk_strings(&mut k, f)?;
                walk_strings(&mut val, f)?;
                m.insert(k, val);
            }
            Ok(())
        }
        Y::Tagged(t) => walk_strings(&mut t.value, f),
        _ => Ok(()),
    }
}

/// The file `docker compose` runs for a tenant: interpolated, checked, rewritten, `$` escaped.
pub fn prepare_for_tenant(compose: &str, env_text: &str, ctx: &policy::ComposeCtx) -> Result<String, String> {
    let env = parse_env(env_text);
    let mut doc: Y = serde_yaml::from_str(compose).map_err(|e| format!("YAML: {e}"))?;
    doc.apply_merge().map_err(|e| format!("YAML merge keys: {e}"))?;
    walk_strings(&mut doc, &mut |s| {
        *s = interpolate(s, &env)?;
        Ok(())
    })?;
    let expanded = serde_yaml::to_string(&doc).map_err(|e| e.to_string())?;
    let checked = policy::compose_for_tenant(&expanded, ctx)?;
    let mut doc: Y = serde_yaml::from_str(&checked).map_err(|e| e.to_string())?;
    walk_strings(&mut doc, &mut |s| {
        if s.contains('$') {
            *s = s.replace('$', "$$");
        }
        Ok(())
    })?;
    serde_yaml::to_string(&doc).map_err(|e| e.to_string())
}

async fn tenant_ctx<'a>(state: &AppState, owner_id: i64, owner: &'a str, dir: &'a FsPath, check_fs: bool) -> AppResult<policy::ComposeCtx<'a>> {
    let perms = crate::auth::load_permissions(state, owner_id).await?;
    Ok(policy::ComposeCtx {
        username: owner,
        stack_dir: dir,
        bind_roots: vec![PathBuf::from(cockpit_proto::paths::tenant_home(owner)), dir.to_path_buf()],
        limits: policy::Limits { cpus: perms.docker_cpu_limit, mem_mb: perms.docker_mem_limit_mb },
        check_fs,
    })
}

async fn owner_is_admin(state: &AppState, owner_id: i64) -> AppResult<bool> {
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = ?").bind(owner_id).fetch_optional(&state.db).await?;
    Ok(role.as_deref() == Some("admin"))
}

// ---------------------------------------------------------------- running docker compose

/// `docker compose` with an empty environment (see the module doc).
pub(crate) fn compose_cmd(project: &str, file: &FsPath, dir: &FsPath) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("docker");
    c.env_clear();
    c.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    c.env("HOME", std::env::var("HOME").unwrap_or_else(|_| cockpit_proto::paths::STATE_DIR.into()));
    if let Ok(h) = std::env::var("DOCKER_HOST") {
        c.env("DOCKER_HOST", h);
    }
    c.arg("compose").arg("-p").arg(project).arg("-f").arg(file).arg("--project-directory").arg(dir);
    c.stdin(Stdio::null());
    c.kill_on_drop(true);
    c
}

/// Run a command, its stdout and stderr lines going to the job log.
pub async fn run_logged(mut cmd: tokio::process::Command, job: &JobHandle) -> AppResult<()> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| AppError::internal(format!("Cannot run the command: {e}")))?;
    let out = child.stdout.take();
    let err = child.stderr.take();
    let j1 = job.clone();
    let j2 = job.clone();
    let last = std::sync::Arc::new(parking_lot::Mutex::new(String::new()));
    let l2 = last.clone();
    let a = tokio::spawn(async move {
        if let Some(o) = out {
            let mut lines = BufReader::new(o).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                j1.log(l);
            }
        }
    });
    let b = tokio::spawn(async move {
        if let Some(e) = err {
            let mut lines = BufReader::new(e).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                *l2.lock() = l.clone();
                j2.log(l);
            }
        }
    });
    let status = child.wait().await?;
    let _ = a.await;
    let _ = b.await;
    if status.success() {
        Ok(())
    } else {
        let l = last.lock().clone();
        Err(AppError::bad(if l.is_empty() { format!("The command failed ({status}).") } else { l }))
    }
}

/// The compose file to run for a stack: tenants' generated file, refreshed from compose.yaml + .env.
pub(crate) async fn runnable_file(state: &AppState, row: &StackRow) -> AppResult<PathBuf> {
    let file = compose_path(row);
    if row.external || owner_is_admin(state, row.owner_id).await? {
        return Ok(file);
    }
    let dir = PathBuf::from(&row.dir);
    let compose = tokio::fs::read_to_string(&file).await?;
    let env = tokio::fs::read_to_string(dir.join(".env")).await.unwrap_or_default();
    let ctx = tenant_ctx(state, row.owner_id, &row.owner, &dir, true).await?;
    let text = prepare_for_tenant(&compose, &env, &ctx).map_err(AppError::bad)?;
    let generated = dir.join(GENERATED);
    tokio::fs::write(&generated, text).await?;
    Ok(generated)
}

/// Security review X1: the bind sources of the file about to run, re-checked by the agent right before
/// `up`/`start`/`restart` (also for app-store installs and image updates, which go through here).
pub(crate) async fn recheck_binds(state: &AppState, actor: &str, row: &StackRow, file: &FsPath) -> AppResult<()> {
    let text = tokio::fs::read_to_string(file).await.unwrap_or_default();
    let sources = policy::compose_bind_sources(&text, FsPath::new(&row.dir));
    let owner = if row.external { None } else { Some(row.owner.as_str()) };
    docker::recheck_binds(state, actor, owner, sources).await
}

fn action_args(action: &str) -> Option<Vec<&'static str>> {
    Some(match action {
        "up" => vec!["up", "-d", "--remove-orphans"],
        "down" => vec!["down"],
        "restart" => vec!["restart"],
        "pull" => vec!["pull"],
        "stop" => vec!["stop"],
        "start" => vec!["start"],
        _ => return None,
    })
}

// ---------------------------------------------------------------- handlers

#[derive(Deserialize)]
struct OwnerFilter {
    owner_id: Option<i64>,
    shared: Option<String>,
}

fn status_of(containers: &[&Value]) -> &'static str {
    let running = containers.iter().filter(|c| c["State"] == "running").count();
    if containers.is_empty() || running == 0 {
        "stopped"
    } else if running == containers.len() {
        "running"
    } else {
        "partial"
    }
}

fn stack_json(row: &StackRow, containers: &[Value]) -> Value {
    let mine: Vec<&Value> = containers.iter().filter(|c| c["Labels"][policy::PROJECT_LABEL] == row.name.as_str()).collect();
    let services: Vec<Value> = mine
        .iter()
        .map(|c| {
            json!({
                "name": c["Labels"]["com.docker.compose.service"],
                "container": c["Names"].get(0).and_then(|n| n.as_str()).unwrap_or("").trim_start_matches('/'),
                "id": c["Id"],
                "image": c["Image"],
                "state": c["State"],
                "status": c["Status"],
            })
        })
        .collect();
    let mut v = serde_json::to_value(row).unwrap_or(Value::Null);
    v["status"] = json!(status_of(&mine));
    v["services"] = json!(services);
    v
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OwnerFilter>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let ctx = access::ListCtx::new(&state.db, &user, access::Kind::Stack, q.shared.as_deref()).await?;
    let mut rows: Vec<StackRow> = match user.list_scope(q.owner_id) {
        Some(id) => sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE s.owner_id = ? ORDER BY s.name"))).bind(id).fetch_all(&state.db).await?,
        None => sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} ORDER BY s.name"))).fetch_all(&state.db).await?,
    };
    if !user.is_admin() {
        for id in ctx.shared_ids() {
            let r: Option<StackRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE s.id = ?"))).bind(id).fetch_optional(&state.db).await?;
            if let Some(r) = r.filter(|r| !rows.iter().any(|x| x.id == r.id)) {
                rows.push(r);
            }
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let containers = docker::all_containers(&state).await.unwrap_or_default();
    let mut out = Vec::new();
    for r in &rows {
        if let Some(lvl) = ctx.level(&r.id.to_string(), Some(r.owner_id)) {
            let mut v = stack_json(r, &containers);
            v["access"] = json!(lvl.as_str());
            out.push(v);
        }
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub(crate) struct CreateReq {
    pub(crate) name: String,
    pub(crate) compose: String,
    #[serde(default)]
    pub(crate) env: String,
    pub(crate) owner_id: Option<i64>,
}

fn check_texts(compose: &str, env: &str) -> AppResult<()> {
    if compose.len() > MAX_COMPOSE || env.len() > 64 * 1024 {
        return Err(AppError::bad("The compose file is too large (512 KB max, .env 64 KB)."));
    }
    if compose.contains('\0') || env.contains('\0') {
        return Err(AppError::bad("Binary content is not allowed."));
    }
    Ok(())
}

pub(crate) async fn create(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<CreateReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    cockpit_proto::validate::slug(&req.name).map_err(AppError::bad)?;
    check_texts(&req.compose, &req.env)?;
    let owner_id = user.owner_for_create(req.owner_id);
    let owner: String = sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(owner_id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::bad("Unknown owner."))?;
    // a project of that name must not already run (it would become this stack's)
    let containers = docker::all_containers(&state).await?;
    if containers.iter().any(|c| c["Labels"][policy::PROJECT_LABEL] == req.name.as_str()) {
        return Err(AppError::conflict(format!("A compose project named \"{}\" already runs on this server. Choose another name.", req.name)));
    }
    let dir = PathBuf::from(cockpit_proto::paths::STACK_DIR).join(&owner).join(&req.name);
    if owner_is_admin(&state, owner_id).await? {
        policy::compose_parses(&req.compose).map_err(AppError::bad)?;
    } else {
        let ctx = tenant_ctx(&state, owner_id, &owner, &dir, false).await?;
        prepare_for_tenant(&req.compose, &req.env, &ctx).map_err(AppError::bad)?;
    }
    let now = crate::util::now();
    let id = sqlx::query("INSERT INTO docker_stacks (owner_id, name, dir, compose_file, external, created_at, updated_at) VALUES (?, ?, ?, 'compose.yaml', 0, ?, ?)")
        .bind(owner_id)
        .bind(&req.name)
        .bind(dir.display().to_string())
        .bind(now)
        .bind(now)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    let write = async {
        tokio::fs::create_dir_all(&dir).await?;
        tokio::fs::write(dir.join("compose.yaml"), &req.compose).await?;
        tokio::fs::write(dir.join(".env"), &req.env).await?;
        Ok::<_, std::io::Error>(())
    };
    if let Err(e) = write.await {
        let _ = sqlx::query("DELETE FROM docker_stacks WHERE id = ?").bind(id).execute(&state.db).await;
        return Err(AppError::internal(format!("Cannot write {}: {e}", dir.display())));
    }
    audit(&state, Some(&user), "docker.stack.create", &req.name, "", &ip(&headers)).await;
    let (row, _) = load(&state, &user, id, Level::Owner).await?;
    Ok(Json(stack_json(&row, &containers)))
}

async fn read_text(path: &FsPath) -> AppResult<Option<String>> {
    match tokio::fs::read_to_string(path).await {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(AppError::bad(format!(
            "The panel cannot read {} (permission denied). An administrator can give the neximus user read access on the server.",
            path.display()
        ))),
        Err(e) => Err(e.into()),
    }
}

async fn read(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (row, lvl) = load(&state, &user, id, act::DOCKER_VIEW).await?;
    let containers = docker::all_containers(&state).await.unwrap_or_default();
    let mut stack = stack_json(&row, &containers);
    access::decorate(&state.db, &mut stack, access::Kind::Stack, &id.to_string(), lvl).await?;
    // compose and .env (secrets) only for those who may edit them
    if lvl < act::DOCKER_CONFIG {
        return Ok(Json(json!({ "stack": stack, "compose": Value::Null, "env": Value::Null })));
    }
    let compose = read_text(&compose_path(&row)).await?.unwrap_or_default();
    let env = read_text(&PathBuf::from(&row.dir).join(".env")).await.ok().flatten();
    Ok(Json(json!({ "stack": stack, "compose": compose, "env": env })))
}

#[derive(Deserialize)]
struct UpdateReq {
    compose: String,
    env: Option<String>,
}

async fn update(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(req): Json<UpdateReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (row, _) = load(&state, &user, id, act::DOCKER_CONFIG).await?;
    if row.external {
        user.require_admin()?;
    }
    let dir = PathBuf::from(&row.dir);
    let env = match &req.env {
        Some(e) => e.clone(),
        None => read_text(&dir.join(".env")).await?.unwrap_or_default(),
    };
    check_texts(&req.compose, &env)?;
    if row.external || owner_is_admin(&state, row.owner_id).await? {
        policy::compose_parses(&req.compose).map_err(AppError::bad)?;
    } else {
        let ctx = tenant_ctx(&state, row.owner_id, &row.owner, &dir, true).await?;
        prepare_for_tenant(&req.compose, &env, &ctx).map_err(AppError::bad)?;
    }
    let path = compose_path(&row);
    tokio::fs::write(&path, &req.compose).await.map_err(|e| AppError::bad(format!("Cannot write {}: {e}", path.display())))?;
    if let Some(e) = &req.env {
        tokio::fs::write(dir.join(".env"), e).await.map_err(|err| AppError::bad(format!("Cannot write .env: {err}")))?;
    }
    sqlx::query("UPDATE docker_stacks SET updated_at = ? WHERE id = ?").bind(crate::util::now()).bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "docker.stack.update", &row.name, "", &ip(&headers)).await;
    let containers = docker::all_containers(&state).await.unwrap_or_default();
    Ok(Json(json!({ "stack": stack_json(&row, &containers), "compose": req.compose, "env": env })))
}

#[derive(Deserialize)]
struct RemoveQ {
    /// run `compose down` first (default: true for panel stacks, false for external ones)
    down: Option<bool>,
    #[serde(default)]
    volumes: bool,
}

async fn remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Query(q): Query<RemoveQ>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let (row, _) = load(&state, &user, id, act::DELETE).await?;
    docker::docker(&state)?;
    if q.down.unwrap_or(!row.external) {
        let file = runnable_file(&state, &row).await.unwrap_or_else(|_| compose_path(&row));
        let mut cmd = compose_cmd(&row.name, &file, FsPath::new(&row.dir));
        cmd.arg("down");
        if q.volumes {
            cmd.arg("--volumes");
        }
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        let out = tokio::time::timeout(Duration::from_secs(180), cmd.output())
            .await
            .map_err(|_| AppError::internal("docker compose down took too long."))??;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr);
            return Err(AppError::bad(format!("docker compose down failed: {}", msg.lines().last().unwrap_or(""))));
        }
    }
    if !row.external {
        let dir = PathBuf::from(&row.dir);
        // only ever a folder the panel made
        let base = PathBuf::from(cockpit_proto::paths::STACK_DIR);
        if dir.starts_with(&base) && dir != base {
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }
    }
    sqlx::query("DELETE FROM docker_stacks WHERE id = ?").bind(id).execute(&state.db).await?;
    audit(&state, Some(&user), "docker.stack.remove", &row.name, if row.external { "external" } else { "" }, &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn action(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path((id, act)): Path<(i64, String)>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let args = action_args(&act).ok_or_else(|| AppError::not_found("Unknown action."))?;
    // start/stop/restart: operators; up/down/pull (deploying): managers
    let need = if matches!(act.as_str(), "start" | "stop" | "restart") { act::DOCKER_CONTROL } else { act::DOCKER_CONFIG };
    let (row, _) = load(&state, &user, id, need).await?;
    docker::docker(&state)?;
    if act == "up" && !row.external && !owner_is_admin(&state, row.owner_id).await? {
        // quota of the OWNER: containers of this stack count once they run
        let owner = crate::auth::load_user(&state, row.owner_id).await?;
        let used = docker::visible_names(&state, &owner).await.len() as i64;
        let max = owner.perms.max_containers;
        if !user.is_admin() && max > 0 && used.saturating_sub(1) >= max {
            return Err(AppError::forbidden(format!("Quota reached: at most {max} containers.")));
        }
    }
    let file = runnable_file(&state, &row).await?;
    if matches!(act.as_str(), "up" | "start" | "restart") {
        recheck_binds(&state, &user.username, &row, &file).await?;
    }
    let job = state.jobs.start(&format!("docker.stack.{act}"), user.id);
    job.log(format!("docker compose -p {} {}", row.name, args.join(" ")));
    audit(&state, Some(&user), &format!("docker.stack.{act}"), &row.name, "", &ip(&headers)).await;
    let j = job.clone();
    let name = row.name.clone();
    let dir = PathBuf::from(&row.dir);
    tokio::spawn(async move {
        let mut cmd = compose_cmd(&name, &file, &dir);
        cmd.args(&args);
        let r = run_logged(cmd, &j).await.map(|_| json!({ "stack": name }));
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

/// Compose projects running on the server that no stack row describes (admins: candidates to adopt).
async fn discover(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require_admin()?;
    let containers = docker::all_containers(&state).await?;
    let known: Vec<String> = sqlx::query_scalar("SELECT name FROM docker_stacks").fetch_all(&state.db).await?;
    let mut projects: std::collections::BTreeMap<String, (String, Vec<String>, usize, usize)> = Default::default();
    for c in &containers {
        let Some(p) = c["Labels"][policy::PROJECT_LABEL].as_str() else { continue };
        if known.iter().any(|k| k == p) {
            continue;
        }
        let e = projects.entry(p.to_string()).or_default();
        if let Some(d) = c["Labels"]["com.docker.compose.project.working_dir"].as_str() {
            e.0 = d.to_string();
        }
        if let Some(f) = c["Labels"]["com.docker.compose.project.config_files"].as_str() {
            for x in f.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                if !e.1.iter().any(|y| y == x) {
                    e.1.push(x.to_string());
                }
            }
        }
        e.2 += 1;
        if c["State"] == "running" {
            e.3 += 1;
        }
    }
    Ok(Json(
        projects
            .into_iter()
            .map(|(name, (dir, files, total, running))| json!({ "name": name, "dir": dir, "config_files": files, "containers": total, "running": running }))
            .collect(),
    ))
}

#[derive(Deserialize)]
struct AdoptReq {
    name: String,
    dir: String,
    compose_file: Option<String>,
    owner_id: Option<i64>,
}

/// Register a compose project that already runs (in place): nothing is restarted or moved.
async fn adopt(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<AdoptReq>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    project_name(&req.name).map_err(AppError::bad)?;
    let dir = policy::normalize(&req.dir).ok_or_else(|| AppError::bad("The folder must be an absolute path."))?;
    let file = req.compose_file.clone().unwrap_or_else(|| {
        ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"]
            .iter()
            .find(|f| dir.join(f).exists())
            .unwrap_or(&"compose.yaml")
            .to_string()
    });
    if file.contains('\0') || file.is_empty() {
        return Err(AppError::bad("Invalid compose file name."));
    }
    let owner_id = user.owner_for_create(req.owner_id);
    let now = crate::util::now();
    let id = sqlx::query("INSERT INTO docker_stacks (owner_id, name, dir, compose_file, external, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)")
        .bind(owner_id)
        .bind(&req.name)
        .bind(dir.display().to_string())
        .bind(&file)
        .bind(now)
        .bind(now)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    audit(&state, Some(&user), "docker.stack.adopt", &req.name, &dir.display().to_string(), &ip(&headers)).await;
    let (row, _) = load(&state, &user, id, Level::Owner).await?;
    let containers = docker::all_containers(&state).await.unwrap_or_default();
    Ok(Json(stack_json(&row, &containers)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_and_interpolation() {
        let env = parse_env("# c\nA=1\nexport B=\"two words\"\nC='x' \nD=v # note\n");
        assert_eq!(env["A"], "1");
        assert_eq!(env["B"], "two words");
        assert_eq!(env["C"], "x");
        assert_eq!(env["D"], "v");
        assert_eq!(interpolate("${A}-$A-${Z:-def}-$$-${B:+yes}", &env).unwrap(), "1-1-def-$-yes");
        assert!(interpolate("${Z:?required}", &env).is_err());
        assert_eq!(interpolate("price $5", &env).unwrap(), "price ");
    }

    #[test]
    fn tenant_prepare_blocks_env_tricks() {
        let dir = PathBuf::from("/var/lib/neximus/stacks/budi/app");
        let ctx = policy::ComposeCtx {
            username: "budi",
            stack_dir: &dir,
            bind_roots: vec![PathBuf::from("/var/www/users/budi"), dir.clone()],
            limits: policy::Limits { cpus: 1.0, mem_mb: 256 },
            check_fs: false,
        };
        // a bind smuggled through .env is caught after interpolation
        let y = "services:\n  a:\n    image: x\n    volumes: ['${SRC}:/x']\n";
        assert!(prepare_for_tenant(y, "SRC=/etc", &ctx).is_err());
        assert!(prepare_for_tenant(y, "SRC=./data", &ctx).is_ok());
        // `$` left in values is escaped for compose
        let y = "services:\n  a:\n    image: x\n    command: echo $$HOME ${A}\n";
        let out = prepare_for_tenant(y, "A=1", &ctx).unwrap();
        assert!(out.contains("echo $$HOME 1"), "{out}");
    }

    #[test]
    fn names() {
        assert!(project_name("ledger_beta").is_ok());
        assert!(project_name("Bad").is_err());
        assert!(action_args("up").is_some());
        assert!(action_args("rm -rf").is_none());
    }
}
