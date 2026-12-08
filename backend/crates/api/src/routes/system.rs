//! System info, live stats, dashboard, services, packages, updates, jobs.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{Component, Op, ServiceVerb};
use serde::Deserialize;
use serde_json::{json, Value};

#[path = "system_packages.rs"]
pub mod packages;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/system/info", get(info))
        .route("/api/system/platform", get(platform))
        .route("/api/system/stats", get(stats))
        .route("/api/ws/stats", get(stats_ws))
        .route("/api/dashboard", get(dashboard))
        .route("/api/system/services", get(services))
        .route("/api/system/services/{name}/{verb}", post(service_action))
        .route("/api/system/packages", get(packages::list).post(install))
        .route("/api/system/packages/upgrade", post(packages::upgrade))
        .route("/api/system/packages/remove", post(packages::remove))
        .route("/api/system/update", post(update))
        .route("/api/jobs/{id}", get(job))
}

/// Services shown on the dashboard / services page: logical names (platform.rs), the agent maps them to this host's
/// units. The firewall's label names its backend (`service_label`).
pub const SERVICES: &[(&str, &str)] = &[
    ("nginx", "Nginx"),
    ("mariadb", "MariaDB"),
    ("postgresql", "PostgreSQL"),
    ("pure-ftpd", "Pure-FTPd"),
    ("docker", "Docker"),
    ("cron", "Cron"),
    ("firewall", "Firewall"),
    ("postfix", "Postfix (mail)"),
    ("dovecot", "Dovecot (mail)"),
    ("rspamd", "Rspamd (spam filter)"),
    ("fail2ban", "Fail2ban"),
    ("redis-server", "Redis"),
    ("pdns", "PowerDNS"),
];

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string()
}

fn os_name() -> String {
    std::fs::read_to_string("/etc/os-release")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string()))
        .unwrap_or_else(|| "Linux".into())
}

fn cpu_model() -> (String, usize) {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = text.lines().find_map(|l| l.strip_prefix("model name").and_then(|r| r.split_once(':')).map(|(_, v)| v.trim().to_string())).unwrap_or_default();
    let cores = text.lines().filter(|l| l.starts_with("processor")).count();
    (model, cores)
}

/// "Firewall (ufw)" / "Firewall (firewalld)"; other labels as listed.
pub fn service_label(name: &str, label: &str) -> String {
    match name {
        "firewall" | "ufw" => format!("Firewall ({})", cockpit_proto::platform::host().firewall().as_str()),
        _ => label.to_string(),
    }
}

/// GET /api/system/platform: the distribution, its package manager, firewall, PHP layout, logical → unit names,
/// feature flags and the agent's probed facts (docs/PLATFORMS.md). Cached; refreshed after 10 minutes.
async fn platform(State(state): State<AppState>, _user: CurrentUser) -> Json<cockpit_proto::platform::PlatformInfo> {
    Json(state.platform_fresh(std::time::Duration::from_secs(600)).await)
}

async fn info(State(state): State<AppState>, _user: CurrentUser) -> AppResult<Json<Value>> {
    let inv = state.agent.call("system", Op::Inventory).await.unwrap_or(Value::Null);
    // the inventory moment is a good time to pick up new facts (a PHP build installed, SELinux mode changed)
    let s = state.clone();
    tokio::spawn(async move {
        s.platform_fresh(std::time::Duration::from_secs(60)).await;
    });
    let (model, cores) = cpu_model();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    Ok(Json(json!({
        "hostname": hostname(),
        "os": os_name(),
        "kernel": kernel,
        "uptime": state.stats.latest().uptime,
        "cpu_model": model,
        "cores": cores,
        "versions": inv.get("versions").cloned().unwrap_or(json!({})),
        "public_ipv4": crate::routes::admin::get_setting(&state, "public_ipv4").await,
        "public_ipv6": crate::routes::admin::get_setting(&state, "public_ipv6").await,
        "panel_version": env!("CARGO_PKG_VERSION"),
        "panel": {"rss_bytes": self_rss(), "agent_ok": state.agent.call("system", Op::Ping).await.is_ok()},
    })))
}

async fn stats(State(state): State<AppState>, _user: CurrentUser) -> Json<Value> {
    Json(json!(state.stats.latest()))
}

async fn stats_ws(State(state): State<AppState>, _user: CurrentUser, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| push_stats(socket, state))
}

async fn push_stats(mut socket: WebSocket, state: AppState) {
    let mut rx = state.stats.subscribe();
    if socket.send(Message::Text(json!(state.stats.latest()).to_string().into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            s = rx.recv() => match s {
                Ok(s) => if socket.send(Message::Text(json!(*s).to_string().into())).await.is_err() { break },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            },
            m = socket.recv() => match m {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

pub async fn service_states(state: &AppState) -> Vec<Value> {
    let names: Vec<String> = SERVICES.iter().map(|s| s.0.to_string()).collect();
    let data = state.agent.call("system", Op::ServiceStatus { services: names }).await.unwrap_or(Value::Null);
    SERVICES
        .iter()
        .map(|(name, label)| {
            let s = data.as_array().and_then(|a| a.iter().find(|x| x["name"].as_str() == Some(*name))).cloned().unwrap_or(Value::Null);
            json!({
                "name": name, "label": service_label(name, label),
                "unit": s["unit"].as_str().map(String::from).unwrap_or_else(|| cockpit_proto::platform::host().unit_with(name, &cockpit_proto::platform::host_php()).unwrap_or_else(|| name.to_string())),
                "active": s["active"].as_str().unwrap_or("missing"),
                "enabled": s["enabled"].as_bool().unwrap_or(false),
                "controllable": cockpit_proto::ops::controllable_service(name),
            })
        })
        .collect()
}

async fn dashboard(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    let scope = user.list_scope(None);
    let count = |table: &'static str| {
        let db = state.db.clone();
        async move {
            let sql = format!("SELECT COUNT(*) FROM {table} WHERE (?1 IS NULL OR owner_id = ?1)");
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql)).bind(scope).fetch_one(&db).await.unwrap_or(0)
        }
    };
    let (mut running, mut total) = (0i64, 0i64);
    if let Some(d) = &state.docker {
        if let Ok(list) = d.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: true, ..Default::default() })).await {
            let mine = crate::routes::docker::visible_names(&state, &user).await;
            for c in list {
                let name = c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default();
                if user.is_admin() || mine.contains(&name) {
                    total += 1;
                    if c.state.as_ref().map(|s| s.to_string()) == Some("running".into()) {
                        running += 1;
                    }
                }
            }
        }
    }
    let soon = crate::util::now() + 21 * 86400;
    let expiring: Vec<(i64, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT id, name, domains, expires_at, status FROM certificates WHERE (?1 IS NULL OR owner_id = ?1) AND expires_at IS NOT NULL AND expires_at < ?2 ORDER BY expires_at",
    )
    .bind(scope)
    .bind(soon)
    .fetch_all(&state.db)
    .await?;
    let services = if user.is_admin() { service_states(&state).await } else { vec![] };
    Ok(Json(json!({
        "stats": state.stats.latest(),
        "usage": crate::usage::usage(&state, user.id).await?,
        "counts": {
            "websites": count("websites").await,
            "proxies": count("proxy_hosts").await,
            "certificates": count("certificates").await,
            "databases": count("databases").await,
            "ftp": count("ftp_accounts").await,
            "stacks": count("docker_stacks").await,
            "cron": count("cron_jobs").await,
            "containers_running": running,
            "containers_total": total,
        },
        "expiring_certs": expiring.into_iter().map(|r| json!({"id": r.0, "name": r.1, "domains": crate::util::json_list(&r.2), "expires_at": r.3, "status": r.4})).collect::<Vec<_>>(),
        "services": services,
    })))
}

async fn services(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(Value::Array(service_states(&state).await)))
}

async fn service_action(State(state): State<AppState>, user: CurrentUser, Path((name, verb)): Path<(String, String)>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let verb: ServiceVerb = serde_json::from_value(json!(verb)).map_err(|_| AppError::bad("Unknown action."))?;
    state.agent.call(&user.username, Op::ServiceAction { service: name.clone(), verb }).await?;
    auth::audit(&state, Some(&user), "service.action", &name, verb.as_str(), "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct InstallBody {
    component: Component,
}

async fn install(State(state): State<AppState>, user: CurrentUser, Json(b): Json<InstallBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let job = state.jobs.start("package.install", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "package.install", &serde_json::to_string(&b.component).unwrap_or_default(), "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::PackageInstall { component: b.component }, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default)]
    upgrade: bool,
}

async fn update(State(state): State<AppState>, user: CurrentUser, Json(b): Json<UpdateBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let job = state.jobs.start("system.update", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "system.update", if b.upgrade { "upgrade" } else { "update" }, "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::SystemUpdate { upgrade: b.upgrade }, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

#[derive(Deserialize)]
struct JobQuery {
    #[serde(default)]
    since: usize,
}

async fn job(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<JobQuery>) -> AppResult<Json<Value>> {
    let j = state.jobs.get(&id).ok_or_else(|| AppError::not_found("This job is gone (jobs are kept in memory)."))?;
    user.check_owner(j.owner_id)?;
    let next = j.lines.len();
    let lines: Vec<String> = j.lines.into_iter().skip(q.since).collect();
    Ok(Json(json!({"id": j.id, "kind": j.kind, "status": j.status, "lines": lines, "next": next, "error": j.error, "result": j.result, "started_at": j.started_at, "finished_at": j.finished_at})))
}

/// Resident memory of this process (the sidebar's "Rust core" figure).
fn self_rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:").and_then(|v| v.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()))
        .map(|kb| kb * 1024)
        .unwrap_or(0)
}

#[cfg(test)]
mod platform_tests {
    use super::*;

    #[test]
    fn service_list_uses_logical_names() {
        assert!(SERVICES.iter().any(|s| s.0 == "firewall") && !SERVICES.iter().any(|s| s.0 == "ufw"));
        // the host is the generic Debian family in tests: the label and unit of release 0.1
        assert_eq!(service_label("firewall", "Firewall"), "Firewall (ufw)");
        assert_eq!(service_label("nginx", "Nginx"), "Nginx");
        for (name, _) in SERVICES {
            assert!(cockpit_proto::platform::host().unit(name).is_some(), "{name}");
        }
        assert_eq!(cockpit_proto::platform::host().unit("firewall").as_deref(), Some("ufw"));
    }
}
