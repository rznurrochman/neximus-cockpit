//! Phase 12 F9: app sites (Node.js, Python, Go, binary). A website row + an `app_sites` row (port, settings, the
//! environment encrypted with the vault). The agent writes the systemd unit as part of SiteApply.
use crate::access::act;
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::now;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::apprun::{self as ar, AppRuntime, AppSpec, ListenMode, RestartPolicy};
use cockpit_proto::{AppAction, Op};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/websites/{id}/app", get(status).put(update))
        .route("/api/websites/{id}/app/build", post(build))
        .route("/api/websites/{id}/app/{action}", post(control))
        .route("/api/apps/runtimes", get(runtimes).post(install_runtime))
}

/// One environment variable as stored (encrypted) and as shown: secret values are never sent back.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnvVar {
    pub key: String,
    /// None in an update = keep the stored value (for secrets the UI never received)
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub secret: bool,
}

/// App settings in create/update bodies; every field optional on update.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AppInput {
    pub runtime: Option<AppRuntime>,
    pub version: Option<String>,
    pub start: Option<String>,
    pub shell: Option<bool>,
    pub workdir: Option<String>,
    /// port (default) or Unix socket (/run/neximus-apps/<site>/app.sock, env $SOCKET)
    pub listen: Option<ListenMode>,
    /// Some(None) / "" = no build step
    #[serde(default, deserialize_with = "double_option")]
    pub build: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub health_path: Option<Option<String>>,
    pub memory_max_mb: Option<u32>,
    pub cpu_quota: Option<u32>,
    pub tasks_max: Option<u32>,
    pub restart: Option<RestartPolicy>,
    pub build_memory_mb: Option<u32>,
    pub build_cpu_quota: Option<u32>,
    pub build_timeout_s: Option<u32>,
    /// the whole list (replaces the stored one)
    pub env: Option<Vec<EnvVar>>,
}

fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::deserialize(d)?))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppRow {
    pub website_id: i64,
    pub port: i64,
    pub spec: String,
    pub env_enc: String,
    pub last_build_at: Option<i64>,
    pub last_build_ok: Option<bool>,
    #[sqlx(default)]
    pub port_conflict: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn row_of(state: &AppState, website_id: i64) -> AppResult<Option<AppRow>> {
    Ok(sqlx::query_as("SELECT * FROM app_sites WHERE website_id = ?").bind(website_id).fetch_optional(&state.db).await?)
}

pub fn env_of(state: &AppState, r: &AppRow) -> AppResult<Vec<EnvVar>> {
    if r.env_enc.is_empty() {
        return Ok(vec![]);
    }
    let text = state.vault.decrypt(&r.env_enc).map_err(|_| AppError::internal("The app's environment cannot be decrypted (secret key changed?)."))?;
    serde_json::from_str(&text).map_err(|e| AppError::internal(e.to_string()))
}

/// The full spec (environment decrypted) for the agent.
pub fn spec_from(state: &AppState, r: &AppRow) -> AppResult<AppSpec> {
    let mut s: AppSpec = serde_json::from_str(&r.spec).unwrap_or_default();
    s.port = r.port as u16;
    s.env = env_of(state, r)?.into_iter().map(|e| (e.key, e.value.unwrap_or_default())).collect::<BTreeMap<_, _>>();
    Ok(s)
}

pub async fn spec_of(state: &AppState, website_id: i64) -> AppResult<Option<AppSpec>> {
    match row_of(state, website_id).await? {
        Some(r) => Ok(Some(spec_from(state, &r)?)),
        None => Ok(None),
    }
}

/// The port the agent must guard on start/restart (port mode only; a Unix socket cannot be squatted).
pub fn guarded_port(state: &AppState, r: &AppRow) -> AppResult<Option<u16>> {
    let s = spec_from(state, r)?;
    Ok((s.listen == ListenMode::Port).then_some(s.port))
}

/// What the UI sees: settings + env with secret values masked.
pub fn public_json(state: &AppState, r: &AppRow) -> Value {
    let mut s: AppSpec = serde_json::from_str(&r.spec).unwrap_or_default();
    s.port = r.port as u16;
    s.env.clear();
    let env: Vec<Value> = env_of(state, r)
        .unwrap_or_default()
        .into_iter()
        .map(|e| json!({"key": e.key, "secret": e.secret, "value": if e.secret { Value::Null } else { json!(e.value.unwrap_or_default()) }}))
        .collect();
    let mut v = serde_json::to_value(&s).unwrap_or_default();
    v["env"] = json!(env);
    v["last_build_at"] = json!(r.last_build_at);
    v["last_build_ok"] = json!(r.last_build_ok);
    v["created_at"] = json!(r.created_at);
    v["port_conflict"] = json!(r.port_conflict);
    v["logs_source"] = json!(source_id(r.website_id));
    v
}

/// Lowest free port of the app range.
pub async fn allocate_port(state: &AppState) -> AppResult<u16> {
    let used: Vec<i64> = sqlx::query_scalar("SELECT port FROM app_sites ORDER BY port").fetch_all(&state.db).await?;
    let used: std::collections::HashSet<i64> = used.into_iter().collect();
    (ar::PORT_MIN..=ar::PORT_MAX).find(|p| !used.contains(&(*p as i64))).ok_or_else(|| AppError::conflict("No free app port left."))
}

/// Merge an input into a spec (+ the stored env list). Secret values not sent keep the stored value.
pub fn merge(base: &AppSpec, old_env: &[EnvVar], input: &AppInput) -> Result<(AppSpec, Vec<EnvVar>), String> {
    let mut s = base.clone();
    if let Some(r) = input.runtime {
        s.runtime = r;
    }
    if let Some(v) = &input.version {
        s.version = Some(v.trim().to_string()).filter(|v| !v.is_empty());
    }
    if matches!(s.runtime, AppRuntime::Go | AppRuntime::Binary) {
        s.version = None;
    }
    if let Some(v) = &input.start {
        s.start = v.trim().to_string();
    }
    if let Some(v) = input.shell {
        s.shell = v;
    }
    if let Some(v) = input.listen {
        s.listen = v;
    }
    if let Some(v) = &input.workdir {
        s.workdir = cockpit_proto::validate::clean_rel(v.trim());
    }
    if let Some(v) = &input.build {
        s.build = v.as_ref().map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
    }
    if let Some(v) = &input.health_path {
        s.health_path = v.as_ref().map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
    }
    macro_rules! set {
        ($f:ident) => {
            if let Some(v) = input.$f {
                s.$f = v;
            }
        };
    }
    set!(memory_max_mb);
    set!(cpu_quota);
    set!(tasks_max);
    set!(restart);
    set!(build_memory_mb);
    set!(build_cpu_quota);
    set!(build_timeout_s);
    let mut env = old_env.to_vec();
    if let Some(list) = &input.env {
        let mut out: Vec<EnvVar> = Vec::new();
        for e in list {
            let key = e.key.trim().to_string();
            if out.iter().any(|x| x.key == key) {
                return Err(format!("{key} is listed twice."));
            }
            let value = match &e.value {
                Some(v) => v.clone(),
                None => old_env.iter().find(|o| o.key == key).and_then(|o| o.value.clone()).ok_or_else(|| format!("{key}: enter a value."))?,
            };
            out.push(EnvVar { key, value: Some(value), secret: e.secret });
        }
        env = out;
    }
    s.env = env.iter().map(|e| (e.key.clone(), e.value.clone().unwrap_or_default())).collect();
    Ok((s, env))
}

/// Store an app row (insert or replace). `s.env` is not stored in `spec`.
pub async fn save(state: &AppState, website_id: i64, s: &AppSpec, env: &[EnvVar]) -> AppResult<()> {
    let mut plain = s.clone();
    plain.env.clear();
    let spec = serde_json::to_string(&plain).unwrap_or_else(|_| "{}".into());
    let env_enc = if env.is_empty() { String::new() } else { state.vault.encrypt(&serde_json::to_string(env).unwrap_or_default()) };
    let t = now();
    sqlx::query(
        "INSERT INTO app_sites (website_id, port, spec, env_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(website_id) DO UPDATE SET port = excluded.port, spec = excluded.spec, env_enc = excluded.env_enc, updated_at = excluded.updated_at",
    )
    .bind(website_id)
    .bind(s.port as i64)
    .bind(spec)
    .bind(env_enc)
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn restore_row(state: &AppState, r: &AppRow) -> AppResult<()> {
    sqlx::query("UPDATE app_sites SET port = ?, spec = ?, env_enc = ?, updated_at = ? WHERE website_id = ?")
        .bind(r.port)
        .bind(&r.spec)
        .bind(&r.env_enc)
        .bind(r.updated_at)
        .bind(r.website_id)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Count of app sites of an owner (quota `max_apps`).
pub async fn count_of(state: &AppState, owner_id: i64) -> AppResult<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM app_sites a JOIN websites w ON w.id = a.website_id WHERE w.owner_id = ?").bind(owner_id).fetch_one(&state.db).await?)
}

/// Is the runtime of `s` on the server? (asks the agent)
pub async fn runtime_missing(state: &AppState, actor: &str, s: &AppSpec) -> AppResult<Option<(AppRuntime, String)>> {
    let Some(v) = s.version.clone() else { return Ok(None) };
    let info = state.agent.call(actor, Op::AppRuntimes).await?;
    match s.runtime {
        AppRuntime::Node => {
            let have = info["node"].as_array().map(|a| a.iter().any(|x| x.as_str() == Some(v.as_str()))).unwrap_or(false);
            Ok((!have).then_some((AppRuntime::Node, v)))
        }
        AppRuntime::Python => {
            let py = info["python"].as_array().cloned().unwrap_or_default();
            let entry = py.iter().find(|p| p["version"].as_str() == Some(v.as_str()));
            match entry {
                None => Err(AppError::bad(format!(
                    "Python {v} is not installed on this server (available: {}).",
                    py.iter().filter_map(|p| p["version"].as_str()).collect::<Vec<_>>().join(", ")
                ))),
                Some(p) if p["venv"].as_bool() == Some(true) => Ok(None),
                Some(_) => Ok(Some((AppRuntime::Python, v))),
            }
        }
        _ => Ok(None),
    }
}

/// Install a missing runtime then write the site, as a job (the first app of a Node.js version downloads it).
pub fn install_then_apply(state: &AppState, user: &CurrentUser, website_id: i64, rt: AppRuntime, version: String) -> String {
    let job = state.jobs.start("app.runtime", user.id);
    let id = job.id.clone();
    let (state, actor) = (state.clone(), user.username.clone());
    tokio::spawn(async move {
        job.log(format!("Installing the {} {version} runtime", rt.as_str()));
        if let Err(e) = state.agent.call_logged(&actor, Op::AppRuntimeInstall { runtime: rt, version: version.clone() }, Some(job.sink())).await {
            job.fail(e.message);
            return;
        }
        job.log("Writing the app service and nginx");
        let r = crate::routes::websites::apply(&state, &actor, website_id).await.map(|_| json!({"website_id": website_id}));
        job.finish(r);
    });
    id
}

async fn site(state: &AppState, user: &CurrentUser, id: i64, lvl: crate::access::Level) -> AppResult<(crate::routes::websites::Row, AppRow)> {
    user.require(Feature::WebHosting)?;
    let (r, _) = crate::routes::websites::row_for(state, user, id, lvl).await?;
    let a = row_of(state, id).await?.ok_or_else(|| AppError::bad("This website is not an app."))?;
    Ok((r, a))
}

async fn status(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let (r, a) = site(&state, &user, id, act::SITE_VIEW).await?;
    let s = spec_from(&state, &a)?;
    let live = state.agent.call(&user.username, Op::AppStatus { name: r.name.clone(), port: s.port, health_path: s.health_path.clone() }).await.unwrap_or_else(|e| json!({"error": e.message}));
    let mut app = public_json(&state, &a);
    app["unit"] = json!(ar::unit_name(&r.name));
    Ok(Json(json!({
        "app": app,
        "status": live,
        "enabled": r.enabled,
        "logs_source": source_id(id),
    })))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(input): Json<AppInput>) -> AppResult<Json<Value>> {
    let (r, old) = site(&state, &user, id, act::SITE_APP_CONFIG).await?;
    let base = spec_from(&state, &old)?;
    let old_env = env_of(&state, &old)?;
    let (s, env) = merge(&base, &old_env, &input).map_err(AppError::bad)?;
    s.check().map_err(AppError::bad)?;
    save(&state, id, &s, &env).await?;
    let missing = runtime_missing(&state, &user.username, &s).await?;
    let mut out = json!({});
    match missing {
        Some((rt, v)) => {
            out["job_id"] = json!(install_then_apply(&state, &user, id, rt, v));
        }
        None => {
            if let Err(e) = crate::routes::websites::apply(&state, &user.username, id).await {
                restore_row(&state, &old).await?;
                let _ = crate::routes::websites::apply(&state, &user.username, id).await;
                return Err(e);
            }
        }
    }
    auth::audit(&state, Some(&user), "app.update", &r.name, "", "").await;
    let a = row_of(&state, id).await?.ok_or_else(|| AppError::not_found("Not found."))?;
    out["app"] = public_json(&state, &a);
    Ok(Json(out))
}

async fn control(State(state): State<AppState>, user: CurrentUser, Path((id, action)): Path<(i64, String)>) -> AppResult<Json<Value>> {
    let action = match action.as_str() {
        "start" => AppAction::Start,
        "stop" => AppAction::Stop,
        "restart" => AppAction::Restart,
        _ => return Err(AppError::not_found("Unknown app action.")),
    };
    let (r, a) = site(&state, &user, id, act::SITE_APP_CONTROL).await?;
    if !r.enabled && action != AppAction::Stop {
        return Err(AppError::bad("The website is disabled: enable it first."));
    }
    if action != AppAction::Stop {
        // this app was seen holding another app's port: it stays stopped until that is sorted out
        let victim: Option<String> = sqlx::query_scalar("SELECT w.name FROM app_sites a JOIN websites w ON w.id = a.website_id WHERE a.port_conflict = ?")
            .bind(format!("app:{}", r.name))
            .fetch_optional(&state.db)
            .await?;
        if let Some(v) = victim {
            return Err(AppError::conflict(format!("This app was found listening on the port of the app \"{v}\". Fix its start command (it must use $PORT) before starting it again.")));
        }
    }
    let port = guarded_port(&state, &a)?;
    let v = state.agent.call(&user.username, Op::AppControl { name: r.name.clone(), action, port }).await?;
    auth::audit(&state, Some(&user), &format!("app.{}", action.as_str()), &r.name, "", "").await;
    Ok(Json(v))
}

async fn build(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let (r, a) = site(&state, &user, id, act::SITE_APP_CONFIG).await?;
    let s = spec_from(&state, &a)?;
    if s.build.is_none() {
        return Err(AppError::bad("This app has no build command."));
    }
    let site_spec = crate::routes::websites::spec(&state, &r).await?;
    let missing = runtime_missing(&state, &user.username, &s).await?;
    let job = state.jobs.start("app.build", user.id);
    let jid = job.id.clone();
    let port = guarded_port(&state, &a)?;
    let (st, actor, name, enabled) = (state.clone(), user.username.clone(), r.name.clone(), r.enabled);
    auth::audit(&state, Some(&user), "app.build", &r.name, "", "").await;
    tokio::spawn(async move {
        if let Some((rt, v)) = missing {
            job.log(format!("Installing the {} {v} runtime first", rt.as_str()));
            if let Err(e) = st.agent.call_logged(&actor, Op::AppRuntimeInstall { runtime: rt, version: v }, Some(job.sink())).await {
                job.fail(e.message);
                return;
            }
            if let Err(e) = crate::routes::websites::apply(&st, &actor, id).await {
                job.fail(e.message);
                return;
            }
        }
        let res = st.agent.call_logged(&actor, Op::AppBuild { site: site_spec }, Some(job.sink())).await;
        let ok = res.is_ok();
        let _ = sqlx::query("UPDATE app_sites SET last_build_at = ?, last_build_ok = ? WHERE website_id = ?").bind(now()).bind(ok).bind(id).execute(&st.db).await;
        match res {
            Err(e) => job.fail(e.message),
            Ok(mut v) => {
                if enabled {
                    job.log("Restarting the app");
                    match st.agent.call(&actor, Op::AppControl { name: name.clone(), action: AppAction::Restart, port }).await {
                        Ok(c) => v["restart"] = c,
                        Err(e) => v["restart_error"] = json!(e.message),
                    }
                }
                job.done(v);
            }
        }
    });
    Ok(Json(json!({"job_id": jid})))
}

async fn runtimes(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let v = state.agent.call(&user.username, Op::AppRuntimes).await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct RuntimeBody {
    runtime: AppRuntime,
    version: String,
}

async fn install_runtime(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RuntimeBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let op = Op::AppRuntimeInstall { runtime: b.runtime, version: b.version.clone() };
    op.check().map_err(AppError::bad)?;
    let job = state.jobs.start("app.runtime", user.id);
    let jid = job.id.clone();
    let (st, actor) = (state.clone(), user.username.clone());
    auth::audit(&state, Some(&user), "app.runtime_install", b.runtime.as_str(), &b.version, "").await;
    tokio::spawn(async move {
        let r = st.agent.call_logged(&actor, op, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": jid})))
}

/// Every 10 s: the app port range is watched (SocketBind* is ignored by systemd 249). Listeners that are not the
/// assigned app's unit are stopped by the agent when they belong to a tenant/unprivileged user, reported otherwise;
/// each port's state is stored and notified once per change.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(45)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut reported: std::collections::HashSet<String> = std::collections::HashSet::new();
        loop {
            tick.tick().await;
            if let Err(e) = check_ports(&state, &mut reported).await {
                tracing::debug!("app port check: {}", e.message);
            }
        }
    });
}

/// Audit + notify one watchdog action (stopped squatter, or a root/system listener reported once).
async fn report_action(state: &AppState, a: &Value, reported: &mut std::collections::HashSet<String>) {
    let port = a["port"].as_u64().unwrap_or(0);
    let pid = a["pid"].as_u64().unwrap_or(0);
    let action = a["action"].as_str().unwrap_or("");
    // a reported (root/system) listener: once per port + pid; stopped processes are always new events
    if action == "reported" && !reported.insert(format!("{port}:{pid}")) {
        return;
    }
    let who = format!("{} (pid {pid}, {})", a["user"].as_str().unwrap_or("?"), a["unit"].as_str().unwrap_or("no unit"));
    let site = a["expected"].as_str();
    let detail = format!("port {port}: {who} {action}");
    auth::audit(state, None, if action == "reported" { "app.port_listener_reported" } else { "app.port_squatter_stopped" }, site.unwrap_or("-"), &detail, "").await;
    let owner_id: Option<i64> = match site {
        Some(s) => sqlx::query_scalar("SELECT owner_id FROM websites WHERE name = ?").bind(s).fetch_optional(&state.db).await.ok().flatten(),
        None => None,
    };
    let title = if action == "reported" { format!("Port aplikasi {port} dipakai proses sistem") } else { format!("Penyerobot port aplikasi {port} dihentikan") };
    let body = match site {
        Some(s) => format!("Port {port} milik aplikasi {s}: {who} → {action}."),
        None => format!("Port {port} (cadangan aplikasi, belum dipakai): {who} → {action}."),
    };
    match owner_id {
        Some(o) => {
            crate::notify::send_owner(state, o, "app_port_conflict", &title, &body, true).await;
        }
        None => crate::notify::send(state, "app_port_conflict", &title, &body).await,
    }
}

async fn check_ports(state: &AppState, reported: &mut std::collections::HashSet<String>) -> AppResult<()> {
    // every app keeps its port reserved (socket mode too): a free port of the range has no expected owner
    let all: Vec<(String, i64, String)> = sqlx::query_as("SELECT w.name, a.port, a.spec FROM app_sites a JOIN websites w ON w.id = a.website_id").fetch_all(&state.db).await?;
    let rows: Vec<(i64, String, i64, i64, Option<String>)> = sqlx::query_as(
        "SELECT w.id, w.name, w.owner_id, a.port, a.port_conflict FROM app_sites a JOIN websites w ON w.id = a.website_id WHERE w.enabled = 1",
    )
    .fetch_all(&state.db)
    .await?;
    let apps: Vec<(String, u16)> = all.iter().map(|r| (r.0.clone(), r.1 as u16)).collect();
    let seen = state.agent.call("system", Op::AppPorts { apps, enforce: true }).await?;
    for a in seen["actions"].as_array().cloned().unwrap_or_default() {
        report_action(state, &a, reported).await;
    }
    // socket mode: an app.sock that is not the app's own socket is never linked for nginx (security review L5)
    for s in seen["sockets"].as_array().cloned().unwrap_or_default() {
        let (app, err) = (s["app"].as_str().unwrap_or("-"), s["error"].as_str().unwrap_or(""));
        if reported.insert(format!("sock:{app}:{err}")) {
            auth::audit(state, None, "app.socket_refused", app, err, "").await;
        }
    }
    let socket_mode: std::collections::HashSet<String> =
        all.iter().filter(|r| serde_json::from_str::<AppSpec>(&r.2).map(|s| s.listen == ListenMode::Socket).unwrap_or(false)).map(|r| r.0.clone()).collect();
    for (id, name, owner_id, port, stored) in rows {
        if socket_mode.contains(&name) {
            continue;
        }
        let Some(item) = seen["apps"].as_array().and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(name.as_str()))) else { continue };
        let owner: ar::PortOwner = serde_json::from_value(item["owner"].clone()).unwrap_or(ar::PortOwner::None);
        let now_conflict = owner.conflict();
        match ar::conflict_step(stored.as_deref(), now_conflict.as_deref()) {
            ar::ConflictStep::Nothing => {}
            ar::ConflictStep::Clear => {
                sqlx::query("UPDATE app_sites SET port_conflict = NULL WHERE website_id = ?").bind(id).execute(&state.db).await?;
                auth::audit(state, None, "app.port_conflict_resolved", &name, "", "").await;
            }
            ar::ConflictStep::Raise(c) => {
                sqlx::query("UPDATE app_sites SET port_conflict = ? WHERE website_id = ?").bind(&c).bind(id).execute(&state.db).await?;
                let who = match &owner {
                    ar::PortOwner::OtherApp { site } => format!("the app site \"{site}\""),
                    ar::PortOwner::Other { unit: Some(u) } => format!("another process ({u})"),
                    _ => "an unknown process".to_string(),
                };
                let pid = item["pid"].as_u64().map(|p| format!(", pid {p}")).unwrap_or_default();
                auth::audit(state, None, "app.port_conflict", &name, &format!("port {port}: {c}{pid}"), "").await;
                let title = format!("Port aplikasi {name} dipakai proses lain");
                let body = format!("Port {port} milik aplikasi {name} sedang dipakai oleh {who}{pid}. Pengunjung situs ini bisa diarahkan ke proses itu. Hentikan proses tersebut lalu jalankan ulang aplikasi {name}.");
                crate::notify::send_owner(state, owner_id, "app_port_conflict", &title, &body, true).await;
            }
        }
    }
    Ok(())
}

/// Logs source id → (website id) for logs.rs.
pub fn source_id(website_id: i64) -> String {
    format!("app:{website_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_env_and_fields() {
        let base = AppSpec { start: "node a.js".into(), port: 20001, ..Default::default() };
        let old = vec![EnvVar { key: "API_KEY".into(), value: Some("s3cret".into()), secret: true }, EnvVar { key: "MODE".into(), value: Some("x".into()), secret: false }];
        // secret kept when the UI sends no value; plain value replaced; MODE dropped
        let input = AppInput {
            start: Some(" node server.js ".into()),
            build: Some(Some("  ".into())),
            env: Some(vec![EnvVar { key: "API_KEY".into(), value: None, secret: true }, EnvVar { key: "NEW".into(), value: Some("1".into()), secret: false }]),
            ..Default::default()
        };
        let (s, env) = merge(&base, &old, &input).unwrap();
        assert_eq!(s.start, "node server.js");
        assert_eq!(s.build, None);
        assert_eq!(s.env.get("API_KEY").map(|s| s.as_str()), Some("s3cret"));
        assert_eq!(s.env.get("NEW").map(|s| s.as_str()), Some("1"));
        assert!(!s.env.contains_key("MODE"));
        assert_eq!(env.len(), 2);
        // a new secret without a value is refused; duplicates refused
        let bad = AppInput { env: Some(vec![EnvVar { key: "OTHER".into(), value: None, secret: true }]), ..Default::default() };
        assert!(merge(&base, &old, &bad).is_err());
        let dup = AppInput { env: Some(vec![EnvVar { key: "A".into(), value: Some("1".into()), secret: false }, EnvVar { key: "A".into(), value: Some("2".into()), secret: false }]), ..Default::default() };
        assert!(merge(&base, &old, &dup).is_err());
        // go/binary drop the version
        let go = AppInput { runtime: Some(AppRuntime::Go), start: Some("./server".into()), ..Default::default() };
        let (s, _) = merge(&base, &old, &go).unwrap();
        assert_eq!(s.version, None);
        assert!(s.check().is_ok());
    }

    async fn test_state(name: &str) -> AppState {
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("cockpit-apps-{name}-{}", std::process::id()));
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

    #[tokio::test]
    async fn store_ports_and_secrets() {
        let state = test_state("store").await;
        let db = &state.db;
        sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (2, 'budi', 'x', 'user', 0)").execute(db).await.unwrap();
        sqlx::query("INSERT INTO user_permissions (user_id) VALUES (2)").execute(db).await.unwrap();
        for (id, name) in [(10, "shop"), (11, "api")] {
            sqlx::query("INSERT INTO websites (id, owner_id, name, kind, domains, created_at, updated_at) VALUES (?, 2, ?, 'static', '[]', 0, 0)").bind(id).bind(name).execute(db).await.unwrap();
        }
        let p1 = allocate_port(&state).await.unwrap();
        assert_eq!(p1, ar::PORT_MIN);
        let s = AppSpec { start: "node a.js".into(), port: p1, ..Default::default() };
        let env = vec![EnvVar { key: "TOKEN".into(), value: Some("abc".into()), secret: true }];
        save(&state, 10, &s, &env).await.unwrap();
        assert_eq!(allocate_port(&state).await.unwrap(), ar::PORT_MIN + 1);
        // the secret is not readable in the database, the spec round-trips with env
        let raw: String = sqlx::query_scalar("SELECT env_enc || spec FROM app_sites WHERE website_id = 10").fetch_one(db).await.unwrap();
        assert!(!raw.contains("abc"));
        let back = spec_of(&state, 10).await.unwrap().unwrap();
        assert_eq!(back.port, p1);
        assert_eq!(back.env.get("TOKEN").map(|s| s.as_str()), Some("abc"));
        let pubj = public_json(&state, &row_of(&state, 10).await.unwrap().unwrap());
        assert_eq!(pubj["env"][0]["key"], "TOKEN");
        assert!(pubj["env"][0]["value"].is_null());
        // ports are unique; quota counts per owner; deleting the website deletes the app row
        let dup = save(&state, 11, &s, &[]).await;
        assert!(dup.is_err());
        assert_eq!(count_of(&state, 2).await.unwrap(), 1);
        let maxa: i64 = sqlx::query_scalar("SELECT max_apps FROM user_permissions WHERE user_id = 2").fetch_one(db).await.unwrap();
        assert_eq!(maxa, 3);
        sqlx::query("DELETE FROM websites WHERE id = 10").execute(db).await.unwrap();
        assert!(row_of(&state, 10).await.unwrap().is_none());
    }
}
