//! Docker routes (docs/API.md "Docker"): containers, images, volumes, networks, and the WebSockets for logs,
//! stats and exec. Talks to the engine through bollard; models are turned into JSON with Docker's own field names.
//!
//! Tenants see what they own: containers labelled `cockpit.owner=<username>`, containers of their stacks (compose
//! project = stack name) and containers they created (docker_containers table). Admins see everything, with the
//! owner resolved the same way (None = created outside the panel).
#[path = "docker_monitor.rs"]
pub mod monitor;
#[path = "docker_policy.rs"]
pub mod policy;
#[path = "docker_files.rs"]
pub mod files;

use crate::access::{self, act, Level};
use crate::auth::{audit, client_ip, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, CreateImageOptionsBuilder, ListContainersOptionsBuilder, ListImagesOptions, ListNetworksOptions,
    ListVolumesOptions, LogsOptionsBuilder, PruneImagesOptions, PruneVolumesOptions, RemoveContainerOptionsBuilder, RemoveImageOptionsBuilder,
    RemoveVolumeOptionsBuilder, StatsOptionsBuilder,
};
use bollard::Docker;
use futures_util::StreamExt;
use policy::{OWNER_LABEL, PROJECT_LABEL};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/docker/info", get(info))
        .route("/api/docker/containers", get(list_containers).post(create_container))
        .route("/api/docker/containers/{id}", get(inspect_container).delete(remove_container))
        .route("/api/docker/containers/{id}/stats", get(stats_once))
        .route("/api/docker/containers/{id}/{action}", post(container_action))
        .route("/api/ws/docker/containers/{id}/logs", get(logs_ws))
        .route("/api/ws/docker/containers/{id}/stats", get(stats_ws))
        .route("/api/ws/docker/containers/{id}/exec", get(exec_ws))
        .route("/api/docker/images", get(list_images))
        .route("/api/docker/images/pull", post(pull_image))
        .route("/api/docker/images/prune", post(prune_images))
        .route("/api/docker/images/{id}", delete(remove_image))
        .route("/api/docker/volumes", get(list_volumes).post(create_volume))
        .route("/api/docker/volumes/prune", post(prune_volumes))
        .route("/api/docker/volumes/{name}", delete(remove_volume))
        .route("/api/docker/networks", get(list_networks).post(create_network))
        .route("/api/docker/networks/{id}", delete(remove_network))
        .route("/api/docker/containers/{id}/limits", post(set_limits))
        .merge(monitor::router())
        .merge(files::router())
}

// ---------------------------------------------------------------- shared helpers (also used by stacks.rs)

pub fn docker(state: &AppState) -> AppResult<&Docker> {
    state.docker.as_ref().ok_or_else(|| {
        AppError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Docker is not available on this server. Is the docker service running, and is the panel user in the docker group?",
        )
    })
}

fn to_json<T: serde::Serialize>(v: T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Who owns what, from the panel database.
pub struct Owners {
    /// compose project (stack name) → username
    pub stacks: HashMap<String, String>,
    /// container name → username
    pub named: HashMap<String, String>,
}

impl Owners {
    /// Owner of a container from its labels (JSON object) and name.
    pub fn owner_of(&self, labels: &Value, name: &str) -> Option<String> {
        if let Some(p) = labels.get(PROJECT_LABEL).and_then(|x| x.as_str()) {
            if let Some(u) = self.stacks.get(p) {
                return Some(u.clone());
            }
        }
        // the panel database wins over the label (a transfer changes the row; labels of running containers cannot change)
        if let Some(u) = self.named.get(name.trim_start_matches('/')) {
            return Some(u.clone());
        }
        labels.get(OWNER_LABEL).and_then(|x| x.as_str()).map(str::to_string)
    }

    /// Owner of a volume or network (labels, compose project, owner-prefixed name).
    pub fn owner_of_resource(&self, labels: &Value, name: &str, users: &HashSet<String>) -> Option<String> {
        if let Some(p) = labels.get(PROJECT_LABEL).and_then(|x| x.as_str()) {
            if let Some(u) = self.stacks.get(p) {
                return Some(u.clone());
            }
        }
        if let Some(u) = labels.get(OWNER_LABEL).and_then(|x| x.as_str()) {
            return Some(u.to_string());
        }
        name.split_once('_').map(|(u, _)| u.to_string()).filter(|u| users.contains(u))
    }
}

pub async fn load_owners(state: &AppState) -> AppResult<Owners> {
    let stacks: Vec<(String, String)> =
        sqlx::query_as("SELECT s.name, u.username FROM docker_stacks s JOIN users u ON u.id = s.owner_id").fetch_all(&state.db).await?;
    let named: Vec<(String, String)> =
        sqlx::query_as("SELECT c.container_name, u.username FROM docker_containers c JOIN users u ON u.id = c.owner_id").fetch_all(&state.db).await?;
    Ok(Owners { stacks: stacks.into_iter().collect(), named: named.into_iter().collect() })
}

async fn usernames(state: &AppState) -> AppResult<HashSet<String>> {
    let v: Vec<String> = sqlx::query_scalar("SELECT username FROM users").fetch_all(&state.db).await?;
    Ok(v.into_iter().collect())
}

/// All containers (running and stopped), as Docker JSON.
pub async fn all_containers(state: &AppState) -> AppResult<Vec<Value>> {
    let d = docker(state)?;
    let list = d.list_containers(Some(ListContainersOptionsBuilder::new().all(true).build())).await?;
    Ok(list.into_iter().map(to_json).collect())
}

fn summary_name(c: &Value) -> String {
    c["Names"].get(0).and_then(|n| n.as_str()).unwrap_or("").trim_start_matches('/').to_string()
}

/// Containers and stacks shared with a user (phase 9): (container name → role, stack name → role).
pub async fn shared_scope(state: &AppState, user: &CurrentUser) -> (HashMap<String, Level>, HashMap<String, Level>) {
    if user.is_admin() {
        return Default::default();
    }
    let named = access::shared_with_me(&state.db, user.id, access::Kind::Container).await.unwrap_or_default();
    let mut stacks = HashMap::new();
    for (id, lvl) in access::shared_with_me(&state.db, user.id, access::Kind::Stack).await.unwrap_or_default() {
        let id: i64 = id.parse().unwrap_or(0);
        if let Ok(Some(n)) = sqlx::query_scalar::<_, String>("SELECT name FROM docker_stacks WHERE id = ?").bind(id).fetch_optional(&state.db).await {
            stacks.insert(n, lvl);
        }
    }
    (named, stacks)
}

/// The caller's level on a container from its owner, name and compose project (pure).
pub fn level_in(user: &CurrentUser, owner: Option<&str>, name: &str, project: Option<&str>, shared: &(HashMap<String, Level>, HashMap<String, Level>)) -> Level {
    if user.is_admin() {
        return Level::Admin;
    }
    if owner == Some(user.username.as_str()) {
        return Level::Owner;
    }
    let a = shared.0.get(name).copied().unwrap_or(Level::None);
    let b = project.and_then(|p| shared.1.get(p)).copied().unwrap_or(Level::None);
    a.max(b)
}

/// Containers a user may look at, with their level (owned, admin, or shared with them).
pub async fn viewable(state: &AppState, user: &CurrentUser) -> HashMap<String, Level> {
    let (Ok(list), Ok(owners)) = (all_containers(state).await, load_owners(state).await) else { return HashMap::new() };
    let shared = shared_scope(state, user).await;
    list.iter()
        .filter_map(|c| {
            let name = summary_name(c);
            let owner = owners.owner_of(&c["Labels"], &name);
            let lvl = level_in(user, owner.as_deref(), &name, c["Labels"][PROJECT_LABEL].as_str(), &shared);
            (lvl > Level::None).then_some((name, lvl))
        })
        .collect()
}

/// Names of the containers a user OWNS (all of them for admins): quotas and owner-only lists.
pub async fn visible_names(state: &AppState, user: &CurrentUser) -> HashSet<String> {
    let (Ok(list), Ok(owners)) = (all_containers(state).await, load_owners(state).await) else { return HashSet::new() };
    list.iter()
        .filter(|c| user.is_admin() || owners.owner_of(&c["Labels"], &summary_name(c)).as_deref() == Some(user.username.as_str()))
        .map(summary_name)
        .collect()
}

/// Bind sources of an inspected container (Mounts[] of type bind, else HostConfig.Binds).
pub fn bind_sources(inspect: &Value) -> Vec<String> {
    let mut out: Vec<String> = inspect["Mounts"]
        .as_array()
        .map(|a| a.iter().filter(|m| m["Type"] == "bind").filter_map(|m| m["Source"].as_str().map(String::from)).collect())
        .unwrap_or_default();
    if out.is_empty() {
        for b in inspect["HostConfig"]["Binds"].as_array().into_iter().flatten() {
            if let Some(src) = b.as_str().and_then(|b| b.split(':').next()).filter(|s| s.starts_with('/')) {
                out.push(src.to_string());
            }
        }
    }
    out
}

/// `owner` when that user is not an administrator (whose containers have no bind policy).
pub async fn tenant_owner(state: &AppState, owner: Option<&str>) -> AppResult<Option<String>> {
    let Some(o) = owner else { return Ok(None) };
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE username = ?").bind(o).fetch_optional(&state.db).await?;
    Ok(match role.as_deref() {
        Some("admin") => None,
        // a label naming no panel user: no tenant to hold it to (an admin-made container)
        None => None,
        Some(_) => Some(o.to_string()),
    })
}

/// Security review X1: right before a start/restart/recreate, the agent walks every bind source again without
/// following symlinks and, for a tenant's container, checks it is still inside the tenant's folders (a tenant can
/// swap a checked folder for a symlink at any time; Docker follows it at each start). Refuses the start otherwise.
pub async fn recheck_binds(state: &AppState, actor: &str, owner: Option<&str>, sources: Vec<String>) -> AppResult<()> {
    if sources.is_empty() {
        return Ok(());
    }
    let owner = tenant_owner(state, owner).await?;
    state
        .agent
        .call(actor, cockpit_proto::Op::DockerBindsCheck { owner, sources })
        .await
        .map(|_| ())
        .map_err(|mut e| {
            if e.status == StatusCode::UNPROCESSABLE_ENTITY {
                e.message = format!("Not started: {}", e.message);
            }
            e
        })
}

/// Inspect a container the user has at least `need` on (404 without access, 403 when too low).
/// Returns (inspect JSON, name, owner, the caller's level).
pub async fn guard(state: &AppState, user: &CurrentUser, id: &str, need: Level) -> AppResult<(Value, String, Option<String>, Level)> {
    let d = docker(state)?;
    let v = to_json(d.inspect_container(id, None).await.map_err(|e| match e {
        bollard::errors::Error::DockerResponseServerError { status_code: 404, .. } => AppError::not_found("No such container."),
        other => other.into(),
    })?);
    let name = v["Name"].as_str().unwrap_or("").trim_start_matches('/').to_string();
    let owner = load_owners(state).await?.owner_of(&v["Config"]["Labels"], &name);
    let project = v["Config"]["Labels"][PROJECT_LABEL].as_str().map(str::to_string);
    let lvl = access::container_level(&state.db, user, &name, owner.as_deref(), project.as_deref()).await?;
    if lvl == Level::None {
        return Err(AppError::not_found("No such container."));
    }
    access::check(lvl, need, access::Kind::Container)?;
    Ok((v, name, owner, lvl))
}

/// Upstream of a reverse proxy pointing at a container's private port: the published host port when there is
/// one, else the container's IP on its first network. `user` = the proxy's OWNER: a proxy only reaches its owner's
/// containers (also when a collaborator edits it).
pub async fn container_target(state: &AppState, user: &CurrentUser, name: &str, port: u16) -> AppResult<(String, u16)> {
    let (v, _, _, _) = guard(state, user, name, Level::Owner).await?;
    target_from_inspect(&v, port).ok_or_else(|| AppError::bad(format!("The container {name} has no address for port {port}. Is it running?")))
}

pub fn target_from_inspect(v: &Value, port: u16) -> Option<(String, u16)> {
    for proto in ["tcp", "udp"] {
        if let Some(bindings) = v["NetworkSettings"]["Ports"][format!("{port}/{proto}")].as_array() {
            for b in bindings {
                let host_port = b["HostPort"].as_str().and_then(|p| p.parse::<u16>().ok());
                if let Some(hp) = host_port {
                    let ip = b["HostIp"].as_str().unwrap_or("");
                    let ip = if ip.is_empty() || ip == "0.0.0.0" || ip == "::" { "127.0.0.1" } else { ip };
                    return Some((ip.to_string(), hp));
                }
            }
        }
    }
    if let Some(nets) = v["NetworkSettings"]["Networks"].as_object() {
        for n in nets.values() {
            if let Some(ip) = n["IPAddress"].as_str().filter(|i| !i.is_empty()) {
                return Some((ip.to_string(), port));
            }
        }
    }
    None
}

fn summary_json(c: &Value, owner: Option<String>) -> Value {
    let ports: Vec<Value> = c["Ports"]
        .as_array()
        .map(|a| a.iter().map(|p| json!({ "private": p["PrivatePort"], "public": p["PublicPort"], "type": p["Type"], "ip": p["IP"] })).collect())
        .unwrap_or_default();
    json!({
        "id": c["Id"],
        "name": summary_name(c),
        "image": c["Image"],
        "state": c["State"],
        "status": c["Status"],
        "created": c["Created"],
        "ports": ports,
        "owner": owner,
        "stack": c["Labels"][PROJECT_LABEL],
        "service": c["Labels"]["com.docker.compose.service"],
    })
}

/// CPU %, memory and I/O from one stats sample (formula of NeximusAgentCoder containers/dialogs.rs).
pub fn stats_summary(s: &Value) -> Value {
    let f = |p: &str| s.pointer(p).and_then(|x| x.as_f64()).unwrap_or(0.0);
    let cpu_delta = f("/cpu_stats/cpu_usage/total_usage") - f("/precpu_stats/cpu_usage/total_usage");
    let sys_delta = f("/cpu_stats/system_cpu_usage") - f("/precpu_stats/system_cpu_usage");
    let cpus = s
        .pointer("/cpu_stats/online_cpus")
        .and_then(|x| x.as_f64())
        .filter(|n| *n > 0.0)
        .unwrap_or_else(|| s.pointer("/cpu_stats/cpu_usage/percpu_usage").and_then(|x| x.as_array()).map(|a| a.len() as f64).unwrap_or(1.0));
    let cpu = if sys_delta > 0.0 && cpu_delta > 0.0 { cpu_delta / sys_delta * cpus * 100.0 } else { 0.0 };
    let cache = s
        .pointer("/memory_stats/stats/inactive_file")
        .and_then(|x| x.as_f64())
        .or_else(|| s.pointer("/memory_stats/stats/cache").and_then(|x| x.as_f64()))
        .unwrap_or(0.0);
    let mem = (f("/memory_stats/usage") - cache).max(0.0);
    let limit = f("/memory_stats/limit");
    let (mut rx, mut tx) = (0.0, 0.0);
    if let Some(nets) = s["networks"].as_object() {
        for n in nets.values() {
            rx += n["rx_bytes"].as_f64().unwrap_or(0.0);
            tx += n["tx_bytes"].as_f64().unwrap_or(0.0);
        }
    }
    let (mut rd, mut wr) = (0.0, 0.0);
    if let Some(io) = s.pointer("/blkio_stats/io_service_bytes_recursive").and_then(|x| x.as_array()) {
        for e in io {
            let v = e["value"].as_f64().unwrap_or(0.0);
            match e["op"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                "read" => rd += v,
                "write" => wr += v,
                _ => {}
            }
        }
    }
    let round = |x: f64| (x * 100.0).round() / 100.0;
    json!({
        "cpu_pct": round(cpu),
        "mem_used": mem,
        "mem_limit": limit,
        "mem_pct": if limit > 0.0 { round(mem / limit * 100.0) } else { 0.0 },
        "net_rx": rx,
        "net_tx": tx,
        "blk_read": rd,
        "blk_write": wr,
        "pids": s.pointer("/pids_stats/current").cloned().unwrap_or(Value::Null),
    })
}

/// Take the complete UTF-8 prefix of `carry` (a multi-byte character may be cut between two reads).
pub fn drain_utf8(carry: &mut Vec<u8>) -> String {
    let whole = match std::str::from_utf8(carry) {
        Ok(s) => s.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => carry.len(),
    };
    let text = String::from_utf8_lossy(&carry[..whole]).into_owned();
    carry.drain(..whole);
    text
}

fn ip(headers: &HeaderMap) -> String {
    client_ip(headers, None)
}

async fn owner_username(state: &AppState, id: i64) -> AppResult<String> {
    sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::bad("Unknown owner."))
}

// ---------------------------------------------------------------- info & containers

async fn info(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let v = to_json(d.version().await?);
    let i = to_json(d.info().await?);
    Ok(Json(json!({
        "version": v["Version"],
        "api_version": v["ApiVersion"],
        "os": i["OperatingSystem"],
        "kernel": i["KernelVersion"],
        "cpus": i["NCPU"],
        "mem_total": i["MemTotal"],
        "driver": i["Driver"],
        "containers": i["Containers"],
        "running": i["ContainersRunning"],
        "paused": i["ContainersPaused"],
        "stopped": i["ContainersStopped"],
        "images": i["Images"],
        "root_dir": if user.is_admin() { i["DockerRootDir"].clone() } else { Value::Null },
        "compose": compose_available().await,
    })))
}

async fn compose_available() -> bool {
    tokio::process::Command::new("docker").args(["compose", "version"]).output().await.map(|o| o.status.success()).unwrap_or(false)
}

#[derive(Deserialize, Default)]
pub(crate) struct OwnerFilter {
    owner_id: Option<i64>,
    /// only | exclude: containers shared with me (directly or through their stack)
    shared: Option<String>,
}

pub(crate) async fn list_containers(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OwnerFilter>) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let filter = access::SharedFilter::parse(q.shared.as_deref())?;
    let list = all_containers(&state).await?;
    let owners = load_owners(&state).await?;
    let shared = shared_scope(&state, &user).await;
    // admin views of `?owner_id=`: that user's containers
    let admin_owner = match (user.is_admin(), q.owner_id) {
        (true, Some(id)) => Some(owner_username(&state, id).await?),
        _ => None,
    };
    let with_shares = if user.is_admin() && filter != access::SharedFilter::All { access::keys_with_shares(&state.db, access::Kind::Container).await? } else { Default::default() };
    let out = list
        .iter()
        .filter_map(|c| {
            let name = summary_name(c);
            let owner = owners.owner_of(&c["Labels"], &name);
            if let Some(u) = &admin_owner {
                if owner.as_deref() != Some(u.as_str()) {
                    return None;
                }
            }
            let project = c["Labels"][PROJECT_LABEL].as_str();
            let lvl = level_in(&user, owner.as_deref(), &name, project, &shared);
            if lvl == Level::None {
                return None;
            }
            let shared_level = (lvl < Level::Owner).then_some(lvl);
            if !filter.keep(user.is_admin(), shared_level, with_shares.contains(&name)) {
                return None;
            }
            let mut v = summary_json(c, owner);
            v["access"] = json!(lvl.as_str());
            Some(v)
        })
        .collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
struct PortReq {
    host: Option<u32>,
    container: u32,
    proto: Option<String>,
    ip: Option<String>,
}

#[derive(Deserialize)]
struct VolReq {
    source: String,
    target: String,
    #[serde(default)]
    readonly: bool,
}

#[derive(Deserialize)]
struct CreateReq {
    name: String,
    image: String,
    #[serde(default)]
    ports: Vec<PortReq>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    volumes: Vec<VolReq>,
    restart: Option<String>,
    cpus: Option<f64>,
    memory_mb: Option<i64>,
    /// a string (split on spaces) or an array
    command: Option<Value>,
    network: Option<String>,
    owner_id: Option<i64>,
    start: Option<bool>,
}

pub fn valid_container_name(n: &str) -> Result<(), String> {
    let ok = !n.is_empty()
        && n.len() <= 63
        && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("Container name: letters, digits, _ . - (63 max), starting with a letter or digit.".into())
    }
}

pub fn valid_image(i: &str) -> Result<(), String> {
    let ok = !i.is_empty()
        && i.len() <= 255
        && i.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && i.chars().all(|c| c.is_ascii_alphanumeric() || "._/:@-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(format!("\"{i}\" is not an image name (like nginx:1.27 or ghcr.io/org/app:tag)."))
    }
}

/// Cap a requested amount at a limit (0 = no limit).
fn capped(req: Option<f64>, limit: f64) -> Option<f64> {
    match (req.filter(|r| *r > 0.0), limit > 0.0) {
        (Some(r), true) => Some(r.min(limit)),
        (None, true) => Some(limit),
        (r, false) => r,
    }
}

async fn create_container(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<CreateReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    valid_container_name(&req.name).map_err(AppError::bad)?;
    valid_image(&req.image).map_err(AppError::bad)?;
    let owner_id = user.owner_for_create(req.owner_id);
    let owner = owner_username(&state, owner_id).await?;
    let tenant = !user.is_admin();
    if tenant {
        policy::tenant_image(&req.image).map_err(AppError::bad)?;
    }
    if tenant {
        let used = visible_names(&state, &user).await.len() as i64;
        user.quota("containers", used, user.perms.max_containers)?;
    }

    let mut exposed = serde_json::Map::new();
    let mut bindings = serde_json::Map::new();
    for p in &req.ports {
        cockpit_proto::validate::port(p.container).map_err(AppError::bad)?;
        let proto = p.proto.as_deref().unwrap_or("tcp");
        if !["tcp", "udp"].contains(&proto) {
            return Err(AppError::bad("Port protocol: tcp or udp."));
        }
        let key = format!("{}/{proto}", p.container);
        exposed.insert(key.clone(), json!({}));
        if let Some(h) = p.host {
            cockpit_proto::validate::port(h).map_err(AppError::bad)?;
            let host_ip = if tenant { policy::tenant_host_ip(p.ip.as_deref(), Some(h)).map_err(AppError::bad)? } else { p.ip.clone().unwrap_or_default() };
            bindings.insert(key, json!([{ "HostIp": host_ip, "HostPort": h.to_string() }]));
        }
    }

    let home = PathBuf::from(cockpit_proto::paths::tenant_home(&owner));
    let mut binds = Vec::new();
    for v in &req.volumes {
        if !v.target.starts_with('/') || v.target.contains(':') {
            return Err(AppError::bad(format!("Mount target \"{}\" must be an absolute path.", v.target)));
        }
        let source = if v.source.starts_with('/') {
            if tenant {
                let p = policy::bind_allowed(&v.source, std::slice::from_ref(&home)).map_err(AppError::bad)?;
                policy::canonical_inside(&p, std::slice::from_ref(&home)).map_err(AppError::bad)?;
                p.display().to_string()
            } else {
                v.source.clone()
            }
        } else if tenant {
            policy::owner_volume(&owner, &v.source).map_err(AppError::bad)?
        } else {
            v.source.clone()
        };
        if source.contains(':') {
            return Err(AppError::bad("Mount sources cannot contain \":\"."));
        }
        binds.push(format!("{source}:{}{}", v.target, if v.readonly { ":ro" } else { "" }));
    }

    for e in &req.env {
        if !e.contains('=') || e.contains('\0') || e.starts_with('=') {
            return Err(AppError::bad(format!("Environment entries look like KEY=value (not \"{e}\").")));
        }
    }
    let restart = req.restart.clone().unwrap_or_else(|| "unless-stopped".into());
    if !["no", "always", "unless-stopped", "on-failure"].contains(&restart.as_str()) {
        return Err(AppError::bad("Restart policy: no, always, unless-stopped or on-failure."));
    }
    let network = req.network.clone().filter(|n| !n.is_empty());
    if let Some(n) = &network {
        if tenant {
            let ok = n == "bridge" || n == "none" || n.starts_with(&format!("{owner}_"));
            if !ok {
                return Err(AppError::bad(format!("You may use the networks bridge, none or your own ({owner}_...).")));
            }
        }
    }
    let (cpus, mem_mb) = if tenant {
        (capped(req.cpus, user.perms.docker_cpu_limit), capped(req.memory_mb.map(|m| m as f64), user.perms.docker_mem_limit_mb as f64).map(|m| m as i64))
    } else {
        (req.cpus.filter(|c| *c > 0.0), req.memory_mb.filter(|m| *m > 0))
    };
    let cmd: Option<Vec<String>> = match &req.command {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.split_whitespace().map(String::from).collect()),
        Some(Value::Array(a)) if !a.is_empty() => Some(a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
        _ => None,
    };

    let mut host = json!({
        "PortBindings": bindings,
        "Binds": binds,
        "RestartPolicy": { "Name": restart },
    });
    if let Some(c) = cpus {
        host["NanoCpus"] = json!((c * 1e9) as i64);
    }
    if let Some(m) = mem_mb {
        host["Memory"] = json!(m * 1024 * 1024);
    }
    if let Some(n) = &network {
        host["NetworkMode"] = json!(n);
    }
    // security review X2: a tenant's container never gains privileges through setuid binaries
    if tenant || tenant_owner(&state, Some(&owner)).await?.is_some() {
        host["SecurityOpt"] = json!([policy::NO_NEW_PRIVILEGES]);
    }
    let mut labels = serde_json::Map::new();
    labels.insert(OWNER_LABEL.into(), json!(owner));
    let mut body = json!({
        "Image": req.image,
        "Env": req.env,
        "Labels": labels,
        "ExposedPorts": exposed,
        "HostConfig": host,
    });
    if let Some(c) = cmd {
        body["Cmd"] = json!(c);
    }
    let body: bollard::models::ContainerCreateBody = serde_json::from_value(body).map_err(|e| AppError::internal(e.to_string()))?;
    let created = d.create_container(Some(CreateContainerOptionsBuilder::new().name(&req.name).build()), body).await.map_err(|e| match e {
        bollard::errors::Error::DockerResponseServerError { status_code: 404, message } => {
            AppError::bad(format!("{message}. Pull the image first (Images → Pull)."))
        }
        other => other.into(),
    })?;
    sqlx::query("INSERT OR REPLACE INTO docker_containers (container_name, owner_id, created_at) VALUES (?, ?, ?)")
        .bind(&req.name)
        .bind(owner_id)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?;
    if req.start.unwrap_or(true) {
        let sources: Vec<String> = binds.iter().filter(|b| b.starts_with('/')).filter_map(|b| b.split(':').next().map(String::from)).collect();
        recheck_binds(&state, &user.username, Some(&owner), sources).await?;
        d.start_container(&created.id, None).await?;
    }
    audit(&state, Some(&user), "docker.container.create", &req.name, &req.image, &ip(&headers)).await;
    Ok(Json(json!({ "id": created.id, "warnings": created.warnings })))
}

async fn inspect_container(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (mut v, name, owner, lvl) = guard(&state, &user, &id, act::DOCKER_VIEW).await?;
    v["owner"] = json!(owner);
    access::decorate(&state.db, &mut v, access::Kind::Container, &name, lvl).await?;
    Ok(Json(v))
}

pub(crate) async fn container_action(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path((id, action)): Path<(String, String)>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let (v, name, owner, _) = guard(&state, &user, &id, act::DOCKER_CONTROL).await?;
    let d = docker(&state)?;
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    // a (re)start makes Docker resolve the bind sources again (unpause does not: the mounts stay as they are)
    if matches!(action.as_str(), "start" | "restart") {
        recheck_binds(&state, &user.username, owner.as_deref(), bind_sources(&v)).await?;
    }
    match action.as_str() {
        "start" => {
            d.start_container(&cid, None).await?;
        }
        "stop" => {
            d.stop_container(&cid, None).await?;
        }
        "restart" => d.restart_container(&cid, None).await?,
        "kill" => d.kill_container(&cid, None).await?,
        "pause" => d.pause_container(&cid).await?,
        "unpause" => d.unpause_container(&cid).await?,
        _ => return Err(AppError::not_found("Unknown action.")),
    }
    audit(&state, Some(&user), &format!("docker.container.{action}"), &name, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct LimitsReq {
    /// CPUs (1.5 = one and a half cores); 0 or null = no limit (a tenant gets its quota)
    #[serde(default)]
    cpus: Option<f64>,
    /// MiB; 0 or null = no limit (a tenant gets its quota)
    #[serde(default)]
    memory_mb: Option<i64>,
}

/// `docker update` of CPU and memory limits. Tenants stay within their quota.
async fn set_limits(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<LimitsReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (v, name, owner, _) = guard(&state, &user, &id, act::DOCKER_CONFIG).await?;
    let d = docker(&state)?;
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    let host_cores = std::thread::available_parallelism().map(|n| n.get() as f64).unwrap_or(1.0);
    if req.cpus.is_some_and(|c| !(0.0..=host_cores).contains(&c)) {
        return Err(AppError::bad(format!("CPUs: 0-{host_cores} (0 = no limit).")));
    }
    if req.memory_mb.is_some_and(|m| m != 0 && !(6..=4_194_304).contains(&m)) {
        return Err(AppError::bad("Memory: at least 6 MiB (0 = no limit)."));
    }
    let cpus = req.cpus.filter(|c| *c > 0.0);
    let mem = req.memory_mb.filter(|m| *m > 0).map(|m| m as f64);
    // tenants stay within the OWNER's quota (also when a collaborator sets the limits)
    let (cpus, mem) = if user.is_admin() {
        (cpus, mem)
    } else {
        let oid: Option<i64> = match &owner {
            Some(o) => sqlx::query_scalar("SELECT id FROM users WHERE username = ?").bind(o).fetch_optional(&state.db).await?,
            None => None,
        };
        let p = match oid {
            Some(id) => crate::auth::load_permissions(&state, id).await?,
            None => user.perms.clone(),
        };
        (capped(cpus, p.docker_cpu_limit), capped(mem, p.docker_mem_limit_mb as f64))
    };
    let memory: i64 = mem.map(|m| (m as i64) * 1024 * 1024).unwrap_or(-1);
    // a container created with --cpu-quota/--cpu-period cannot take NanoCpus (and the other way round)
    let quota_based = v["HostConfig"]["NanoCpus"].as_i64().unwrap_or(0) == 0
        && (v["HostConfig"]["CpuQuota"].as_i64().unwrap_or(0) > 0 || v["HostConfig"]["CpuPeriod"].as_i64().unwrap_or(0) > 0);
    let mut body = bollard::models::ContainerUpdateBody { memory: Some(memory), memory_swap: Some(memory), ..Default::default() };
    // no CPU limit = every core (Docker cannot unset NanoCpus)
    let nano = (cpus.unwrap_or(host_cores).min(host_cores) * 1e9) as i64;
    if quota_based {
        body.cpu_period = Some(100_000);
        body.cpu_quota = Some(cpus.map(|c| (c * 100_000.0) as i64).unwrap_or(-1));
    } else {
        body.nano_cpus = Some(nano);
    }
    d.update_container(&cid, body).await?;
    let compose = v["Config"]["Labels"][policy::PROJECT_LABEL].as_str().map(String::from);
    let detail = format!("cpus={} memory_mb={}", cpus.map(|c| c.to_string()).unwrap_or_else(|| "none".into()), mem.map(|m| m.to_string()).unwrap_or_else(|| "none".into()));
    audit(&state, Some(&user), "docker.container.limits", &name, &detail, &ip(&headers)).await;
    let mut out = json!({"nano_cpus": if quota_based { Value::Null } else { json!(nano) }, "memory": memory});
    if let Some(p) = compose {
        out["warning"] = json!(format!("{name} belongs to the compose stack {p}: the next `up` of that stack restores the limits written in its compose file."));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct RemoveQ {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    volumes: bool,
}

async fn remove_container(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<RemoveQ>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let (v, name, _, _) = guard(&state, &user, &id, act::DELETE).await?;
    let d = docker(&state)?;
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    d.remove_container(&cid, Some(RemoveContainerOptionsBuilder::new().force(q.force).v(q.volumes).build())).await?;
    sqlx::query("DELETE FROM docker_containers WHERE container_name = ?").bind(&name).execute(&state.db).await?;
    audit(&state, Some(&user), "docker.container.remove", &name, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn stats_once(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let (v, _, _, _) = guard(&state, &user, &id, act::DOCKER_VIEW).await?;
    let d = docker(&state)?;
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    let mut s = d.stats(&cid, Some(StatsOptionsBuilder::new().stream(false).one_shot(false).build()));
    match s.next().await {
        Some(Ok(sample)) => Ok(Json(stats_summary(&to_json(sample)))),
        Some(Err(e)) => Err(e.into()),
        None => Err(AppError::internal("No stats from Docker.")),
    }
}

// ---------------------------------------------------------------- WebSockets

#[derive(Deserialize)]
struct LogsQ {
    tail: Option<String>,
    #[serde(default)]
    timestamps: bool,
}

async fn logs_ws(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<LogsQ>, ws: WebSocketUpgrade) -> AppResult<Response> {
    user.require(Feature::Docker)?;
    let (v, _, _, _) = guard(&state, &user, &id, act::DOCKER_VIEW).await?;
    let d = docker(&state)?.clone();
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    let tail = q.tail.filter(|t| t == "all" || t.parse::<u32>().is_ok()).unwrap_or_else(|| "200".into());
    Ok(ws.on_upgrade(move |mut socket| async move {
        let opts = LogsOptionsBuilder::new().follow(true).stdout(true).stderr(true).tail(&tail).timestamps(q.timestamps).build();
        let mut stream = d.logs(&cid, Some(opts));
        let mut carry: Vec<u8> = Vec::new();
        loop {
            tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(out)) => {
                        carry.extend_from_slice(&out.into_bytes());
                        let text = drain_utf8(&mut carry);
                        if !text.is_empty() && socket.send(Message::Text(json!({"t": "out", "d": text}).to_string().into())).await.is_err() { break; }
                    }
                    Some(Err(e)) => {
                        let _ = socket.send(Message::Text(json!({"t": "out", "d": format!("\r\n[{e}]\r\n")}).to_string().into())).await;
                        break;
                    }
                    None => {
                        let _ = socket.send(Message::Text(json!({"t": "exit"}).to_string().into())).await;
                        break;
                    }
                },
                msg = socket.recv() => match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                },
            }
        }
    }))
}

async fn stats_ws(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, ws: WebSocketUpgrade) -> AppResult<Response> {
    user.require(Feature::Docker)?;
    let (v, _, _, _) = guard(&state, &user, &id, act::DOCKER_VIEW).await?;
    let d = docker(&state)?.clone();
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    Ok(ws.on_upgrade(move |mut socket| async move {
        let mut stream = d.stats(&cid, Some(StatsOptionsBuilder::new().stream(true).build()));
        loop {
            tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(sample)) => {
                        let s = stats_summary(&to_json(sample));
                        if socket.send(Message::Text(s.to_string().into())).await.is_err() { break; }
                    }
                    _ => break,
                },
                msg = socket.recv() => match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                },
            }
        }
    }))
}

#[derive(Deserialize)]
struct ExecQ {
    cmd: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    user: Option<String>,
}

/// bash when the image has it, else sh
const AUTO_SHELL: &str = "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi";

async fn exec_ws(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<ExecQ>, ws: WebSocketUpgrade) -> AppResult<Response> {
    user.require(Feature::Docker)?;
    let (v, name, _, _) = guard(&state, &user, &id, act::DOCKER_EXEC).await?;
    if v["State"]["Running"].as_bool() != Some(true) {
        return Err(AppError::bad(format!("{name} is not running.")));
    }
    let d = docker(&state)?.clone();
    let cid = v["Id"].as_str().unwrap_or(&id).to_string();
    let cmd: Vec<String> = match q.cmd.as_deref().map(str::trim) {
        None | Some("") | Some("auto") => vec!["/bin/sh".into(), "-c".into(), AUTO_SHELL.into()],
        Some(c) => c.split_whitespace().map(String::from).collect(),
    };
    let exec_user = q.user.filter(|u| !u.is_empty() && u.len() <= 64 && u.chars().all(|c| c.is_ascii_alphanumeric() || "_-:.".contains(c)));
    let (cols, rows) = (q.cols.unwrap_or(120).clamp(10, 500), q.rows.unwrap_or(32).clamp(4, 300));
    audit(&state, Some(&user), "docker.container.exec", &name, &cmd.join(" "), "").await;
    Ok(ws.on_upgrade(move |socket| exec_session(socket, d, cid, cmd, exec_user, cols, rows)))
}

async fn exec_session(mut socket: WebSocket, d: Docker, cid: String, cmd: Vec<String>, user: Option<String>, cols: u16, rows: u16) {
    use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecOptions, StartExecResults};
    use tokio::io::AsyncWriteExt;
    let send_err = |e: String| Message::Text(json!({"t": "out", "d": format!("\r\n[{e}]\r\n")}).to_string().into());
    let created = d
        .create_exec(
            &cid,
            CreateExecOptions::<String> {
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                tty: Some(true),
                cmd: Some(cmd),
                env: Some(vec!["TERM=xterm-256color".into(), "COLORTERM=truecolor".into()]),
                user,
                ..Default::default()
            },
        )
        .await;
    let exec_id = match created {
        Ok(c) => c.id,
        Err(e) => {
            let _ = socket.send(send_err(e.to_string())).await;
            return;
        }
    };
    let started = d.start_exec(&exec_id, Some(StartExecOptions { detach: false, tty: true, output_capacity: None })).await;
    let (mut output, mut input) = match started {
        Ok(StartExecResults::Attached { output, input }) => (output, input),
        Ok(StartExecResults::Detached) => return,
        Err(e) => {
            let _ = socket.send(send_err(e.to_string())).await;
            return;
        }
    };
    let _ = d.resize_exec(&exec_id, ResizeExecOptions { width: cols, height: rows }).await;
    let mut carry: Vec<u8> = Vec::new();
    loop {
        tokio::select! {
            out = output.next() => match out {
                Some(Ok(o)) => {
                    carry.extend_from_slice(&o.into_bytes());
                    let text = drain_utf8(&mut carry);
                    if !text.is_empty() && socket.send(Message::Text(json!({"t": "out", "d": text}).to_string().into())).await.is_err() { break; }
                }
                _ => {
                    let _ = socket.send(Message::Text(json!({"t": "exit"}).to_string().into())).await;
                    break;
                }
            },
            msg = socket.recv() => match msg {
                Some(Ok(Message::Text(t))) => {
                    let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                    match v["t"].as_str() {
                        Some("in") => {
                            if let Some(data) = v["d"].as_str() {
                                if input.write_all(data.as_bytes()).await.is_err() { break; }
                                let _ = input.flush().await;
                            }
                        }
                        Some("resize") => {
                            let n = |k: &str, lo: u64, hi: u64| v[k].as_u64().filter(|x| (lo..=hi).contains(x)).map(|x| x as u16);
                            if let (Some(c), Some(r)) = (n("cols", 10, 500), n("rows", 4, 300)) {
                                let _ = d.resize_exec(&exec_id, ResizeExecOptions { width: c, height: r }).await;
                            }
                        }
                        _ => {}
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
}

// ---------------------------------------------------------------- images

async fn list_images(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let images = d.list_images(None::<ListImagesOptions>).await?;
    let containers = all_containers(&state).await?;
    let mut used: HashMap<String, i64> = HashMap::new();
    for c in &containers {
        if let Some(id) = c["ImageID"].as_str() {
            *used.entry(id.to_string()).or_default() += 1;
        }
    }
    Ok(Json(
        images
            .into_iter()
            .map(|i| {
                let v = to_json(i);
                let id = v["Id"].as_str().unwrap_or("").to_string();
                json!({
                    "id": id,
                    "tags": v["RepoTags"],
                    "size": v["Size"],
                    "created": v["Created"],
                    "containers": used.get(&id).copied().unwrap_or(0),
                })
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct PullReq {
    image: String,
}

/// "nginx:1.27" → ("nginx", Some("1.27")); "host:5000/app" → ("host:5000/app", None); digests stay whole.
pub fn split_image(image: &str) -> (String, Option<String>) {
    if image.contains('@') {
        return (image.to_string(), None);
    }
    let last_slash = image.rfind('/').map(|i| i + 1).unwrap_or(0);
    match image[last_slash..].rfind(':') {
        Some(i) => (image[..last_slash + i].to_string(), Some(image[last_slash + i + 1..].to_string())),
        None => (image.to_string(), None),
    }
}

/// Pull an image as a job; the log keeps one line per layer status change (not every progress tick).
pub async fn pull_job(state: &AppState, d: Docker, image: String, job: crate::jobs::JobHandle) -> AppResult<()> {
    let _ = state;
    let (from, tag) = split_image(&image);
    let mut b = CreateImageOptionsBuilder::new().from_image(&from);
    let tag_s = tag.unwrap_or_else(|| if image.contains('@') { String::new() } else { "latest".into() });
    if !tag_s.is_empty() {
        b = b.tag(&tag_s);
    }
    let mut stream = d.create_image(Some(b.build()), None, None);
    let mut last: HashMap<String, String> = HashMap::new();
    while let Some(item) = stream.next().await {
        let v = to_json(item?);
        if let Some(e) = v["errorDetail"]["message"].as_str().or(v["error"].as_str()) {
            return Err(AppError::bad(e.to_string()));
        }
        let status = v["status"].as_str().unwrap_or("").to_string();
        let id = v["id"].as_str().unwrap_or("").to_string();
        if status.is_empty() {
            continue;
        }
        if last.get(&id) != Some(&status) {
            job.log(if id.is_empty() { status.clone() } else { format!("{id}: {status}") });
            last.insert(id, status);
        }
    }
    Ok(())
}

async fn pull_image(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<PullReq>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require(Feature::Docker)?;
    let image = req.image.trim().to_string();
    valid_image(&image).map_err(AppError::bad)?;
    if !user.is_admin() {
        policy::tenant_image(&image).map_err(AppError::bad)?;
    }
    let d = docker(&state)?.clone();
    let job = state.jobs.start("docker.pull", user.id);
    job.log(format!("Pulling {image}"));
    audit(&state, Some(&user), "docker.image.pull", &image, "", &ip(&headers)).await;
    let (st, j, img) = (state.clone(), job.clone(), image.clone());
    tokio::spawn(async move {
        let r = pull_job(&st, d, img.clone(), j.clone()).await.map(|_| json!({ "image": img }));
        j.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job.id }))))
}

#[derive(Deserialize)]
struct ForceQ {
    #[serde(default)]
    force: bool,
}

async fn remove_image(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<ForceQ>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let d = docker(&state)?;
    d.remove_image(&id, Some(RemoveImageOptionsBuilder::new().force(q.force).build()), None).await?;
    audit(&state, Some(&user), "docker.image.remove", &id, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn prune_images(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let d = docker(&state)?;
    // dangling and unused images
    let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
    filters.insert("dangling", vec!["false"]);
    let r = d.prune_images(Some(bollard::query_parameters::PruneImagesOptionsBuilder::new().filters(&filters).build())).await;
    let r = match r {
        Ok(r) => r,
        Err(_) => d.prune_images(None::<PruneImagesOptions>).await?,
    };
    audit(&state, Some(&user), "docker.image.prune", "", "", &ip(&headers)).await;
    Ok(Json(to_json(r)))
}

// ---------------------------------------------------------------- volumes

async fn list_volumes(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let r = to_json(d.list_volumes(None::<ListVolumesOptions>).await?);
    let owners = load_owners(&state).await?;
    let users = usernames(&state).await?;
    let out = r["Volumes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| {
            let name = v["Name"].as_str().unwrap_or("").to_string();
            let owner = owners.owner_of_resource(&v["Labels"], &name, &users);
            if !user.is_admin() && owner.as_deref() != Some(user.username.as_str()) {
                return None;
            }
            Some(json!({
                "name": name,
                "driver": v["Driver"],
                "mountpoint": if user.is_admin() { v["Mountpoint"].clone() } else { Value::Null },
                "created": v["CreatedAt"],
                "owner": owner,
                "stack": v["Labels"][PROJECT_LABEL],
            }))
        })
        .collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
struct NameReq {
    name: String,
    driver: Option<String>,
    owner_id: Option<i64>,
}

async fn create_volume(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<NameReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let owner = owner_username(&state, user.owner_for_create(req.owner_id)).await?;
    let name = if user.is_admin() {
        policy::owner_volume("x", &req.name).map_err(AppError::bad)?;
        req.name.clone()
    } else {
        policy::owner_volume(&owner, &req.name).map_err(AppError::bad)?
    };
    let v = d
        .create_volume(bollard::models::VolumeCreateRequest {
            name: Some(name.clone()),
            labels: Some(HashMap::from([(OWNER_LABEL.to_string(), owner)])),
            ..Default::default()
        })
        .await?;
    audit(&state, Some(&user), "docker.volume.create", &name, "", &ip(&headers)).await;
    Ok(Json(to_json(v)))
}

async fn remove_volume(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(name): Path<String>, Query(q): Query<ForceQ>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    if !user.is_admin() {
        let v = to_json(d.inspect_volume(&name).await.map_err(|_| AppError::not_found("No such volume."))?);
        let owner = load_owners(&state).await?.owner_of_resource(&v["Labels"], &name, &usernames(&state).await?);
        if owner.as_deref() != Some(user.username.as_str()) {
            return Err(AppError::not_found("No such volume."));
        }
    }
    d.remove_volume(&name, Some(RemoveVolumeOptionsBuilder::new().force(q.force).build())).await?;
    audit(&state, Some(&user), "docker.volume.remove", &name, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn prune_volumes(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let d = docker(&state)?;
    let r = d.prune_volumes(None::<PruneVolumesOptions>).await?;
    audit(&state, Some(&user), "docker.volume.prune", "", "", &ip(&headers)).await;
    Ok(Json(to_json(r)))
}

// ---------------------------------------------------------------- networks

const SYSTEM_NETWORKS: &[&str] = &["bridge", "host", "none"];

async fn list_networks(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Vec<Value>>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let list = d.list_networks(None::<ListNetworksOptions>).await?;
    let owners = load_owners(&state).await?;
    let users = usernames(&state).await?;
    let out = list
        .into_iter()
        .map(to_json)
        .filter_map(|n| {
            let name = n["Name"].as_str().unwrap_or("").to_string();
            let system = SYSTEM_NETWORKS.contains(&name.as_str());
            let owner = if system { None } else { owners.owner_of_resource(&n["Labels"], &name, &users) };
            if !user.is_admin() && !system && owner.as_deref() != Some(user.username.as_str()) {
                return None;
            }
            let subnet = n["IPAM"]["Config"].get(0).map(|c| c["Subnet"].clone()).unwrap_or(Value::Null);
            Some(json!({
                "id": n["Id"],
                "name": name,
                "driver": n["Driver"],
                "scope": n["Scope"],
                "internal": n["Internal"],
                "subnet": subnet,
                "created": n["Created"],
                "owner": owner,
                "system": system,
                "stack": n["Labels"][PROJECT_LABEL],
            }))
        })
        .collect();
    Ok(Json(out))
}

async fn create_network(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(req): Json<NameReq>) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let owner = owner_username(&state, user.owner_for_create(req.owner_id)).await?;
    let driver = req.driver.clone().unwrap_or_else(|| "bridge".into());
    let name = if user.is_admin() {
        policy::owner_volume("x", &req.name).map_err(AppError::bad)?;
        req.name.clone()
    } else {
        if driver != "bridge" {
            return Err(AppError::bad("Networks you create use the bridge driver."));
        }
        policy::owner_volume(&owner, &req.name).map_err(AppError::bad)?
    };
    if !["bridge", "overlay", "macvlan", "ipvlan"].contains(&driver.as_str()) {
        return Err(AppError::bad("Driver: bridge, overlay, macvlan or ipvlan."));
    }
    let r = d
        .create_network(bollard::models::NetworkCreateRequest {
            name: name.clone(),
            driver: Some(driver),
            labels: Some(HashMap::from([(OWNER_LABEL.to_string(), owner)])),
            ..Default::default()
        })
        .await?;
    audit(&state, Some(&user), "docker.network.create", &name, "", &ip(&headers)).await;
    Ok(Json(to_json(r)))
}

async fn remove_network(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>) -> AppResult<StatusCode> {
    user.require(Feature::Docker)?;
    let d = docker(&state)?;
    let n = to_json(d.inspect_network(&id, None).await.map_err(|_| AppError::not_found("No such network."))?);
    let name = n["Name"].as_str().unwrap_or("").to_string();
    if SYSTEM_NETWORKS.contains(&name.as_str()) {
        return Err(AppError::bad("Docker's own networks cannot be removed."));
    }
    if !user.is_admin() {
        let owner = load_owners(&state).await?.owner_of_resource(&n["Labels"], &name, &usernames(&state).await?);
        if owner.as_deref() != Some(user.username.as_str()) {
            return Err(AppError::not_found("No such network."));
        }
    }
    d.remove_network(&id).await?;
    audit(&state, Some(&user), "docker.network.remove", &name, "", &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_formula() {
        let s = json!({
            "cpu_stats": {"cpu_usage": {"total_usage": 2_000_000u64}, "system_cpu_usage": 10_000_000u64, "online_cpus": 2},
            "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000u64}, "system_cpu_usage": 0u64},
            "memory_stats": {"usage": 300.0, "limit": 1000.0, "stats": {"inactive_file": 100.0}},
            "networks": {"eth0": {"rx_bytes": 10, "tx_bytes": 20}},
            "blkio_stats": {"io_service_bytes_recursive": [{"op": "read", "value": 5}, {"op": "Write", "value": 7}]},
            "pids_stats": {"current": 3}
        });
        let r = stats_summary(&s);
        assert_eq!(r["cpu_pct"], json!(20.0));
        assert_eq!(r["mem_used"], json!(200.0));
        assert_eq!(r["mem_pct"], json!(20.0));
        assert_eq!(r["net_tx"], json!(20.0));
        assert_eq!(r["blk_write"], json!(7.0));
    }

    #[test]
    fn owners() {
        let o = Owners {
            stacks: HashMap::from([("shop".to_string(), "budi".to_string())]),
            named: HashMap::from([("db1".to_string(), "ani".to_string())]),
        };
        assert_eq!(o.owner_of(&json!({PROJECT_LABEL: "shop"}), "x").as_deref(), Some("budi"));
        // a registered stack wins over a forged label
        assert_eq!(o.owner_of(&json!({PROJECT_LABEL: "shop", OWNER_LABEL: "ani"}), "x").as_deref(), Some("budi"));
        assert_eq!(o.owner_of(&json!({OWNER_LABEL: "ani"}), "y").as_deref(), Some("ani"));
        assert_eq!(o.owner_of(&json!({}), "/db1").as_deref(), Some("ani"));
        // a transferred container: the panel row wins over the (unchangeable) label of the running container
        assert_eq!(o.owner_of(&json!({OWNER_LABEL: "budi"}), "db1").as_deref(), Some("ani"));
        assert_eq!(o.owner_of(&json!({PROJECT_LABEL: "unknown"}), "z"), None);
        let users = HashSet::from(["budi".to_string()]);
        assert_eq!(o.owner_of_resource(&json!({}), "budi_data", &users).as_deref(), Some("budi"));
        assert_eq!(o.owner_of_resource(&json!({}), "other_data", &users), None);
    }

    #[test]
    fn helpers() {
        assert_eq!(split_image("nginx:1.27"), ("nginx".into(), Some("1.27".into())));
        assert_eq!(split_image("host:5000/app"), ("host:5000/app".into(), None));
        assert_eq!(split_image("host:5000/app:v2"), ("host:5000/app".into(), Some("v2".into())));
        assert_eq!(split_image("a@sha256:abc").1, None);
        assert!(valid_image("ghcr.io/org/app:tag").is_ok());
        assert!(valid_image("x; rm -rf").is_err());
        assert!(valid_container_name("web-1").is_ok());
        assert!(valid_container_name("-x").is_err());
        assert_eq!(capped(Some(4.0), 1.0), Some(1.0));
        assert_eq!(capped(None, 2.0), Some(2.0));
        assert_eq!(capped(None, 0.0), None);
        let mut c = vec![0xe2, 0x82];
        assert_eq!(drain_utf8(&mut c), "");
        c.push(0xac);
        assert_eq!(drain_utf8(&mut c), "€");
        let inspect = json!({"NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5002"}]}, "Networks": {"bridge": {"IPAddress": "172.17.0.2"}}}});
        assert_eq!(target_from_inspect(&inspect, 80), Some(("127.0.0.1".into(), 5002)));
        assert_eq!(target_from_inspect(&inspect, 8080), Some(("172.17.0.2".into(), 8080)));
    }
}
