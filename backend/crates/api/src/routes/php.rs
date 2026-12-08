//! PHP settings per version (admin): curated php.ini form (99-cockpit.ini drop-ins), raw php.ini editor,
//! extensions. The agent validates every change with php-fpm -t and restores on failure.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::php::{self as phpdef, Flavor, Kind, Sapi};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/php", get(versions))
        .route("/api/php/{v}/ini", get(ini).put(ini_set))
        .route("/api/php/{v}/ini/raw", get(raw_get).put(raw_put))
        .route("/api/php/{v}/extensions", get(extensions))
        .route("/api/php/{v}/extensions/{name}", post(toggle))
        .route("/api/php/{v}/extensions/{name}/install", post(install))
}

fn version(v: &str, flavor: Flavor) -> AppResult<()> {
    phpdef::check_flavor_version(flavor, v).map_err(AppError::bad)
}

/// `?flavor=fpm|lsphp` on every PHP settings endpoint (default fpm).
#[derive(Deserialize, Default)]
struct FlavorQ {
    #[serde(default)]
    flavor: Option<Flavor>,
}

impl FlavorQ {
    fn get(&self) -> Flavor {
        self.flavor.unwrap_or_default()
    }
}

fn guard(user: &CurrentUser) -> AppResult<()> {
    user.require_admin()?;
    if user.viewed_by.is_some() {
        return Err(AppError::forbidden("Read-only view."));
    }
    Ok(())
}

async fn versions(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let v = state.agent.call(&user.username, Op::PhpVersions).await?;
    let installed: Vec<String> = v["installed"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let units: Vec<String> = installed.iter().map(|x| format!("php{x}-fpm")).collect();
    let st = state.agent.call(&user.username, Op::ServiceStatus { services: units }).await.unwrap_or(Value::Null);
    // the agent knows the host's layout (Debian /etc/alternatives/php, RHEL /usr/local/bin/php, Arch slots); an
    // older agent did not answer it: /etc/alternatives/php -> /usr/bin/php8.3
    let cli = match v.get("cli_default") {
        Some(c) => c.as_str().map(String::from),
        None => std::fs::read_link("/etc/alternatives/php").ok().and_then(|p| p.to_string_lossy().strip_prefix("/usr/bin/php").map(String::from)),
    };
    let mut out = Vec::new();
    for x in &installed {
        let sites: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM websites WHERE kind = 'php' AND php_version = ? AND engine != 'ols'").bind(x).fetch_one(&state.db).await?;
        let running = st.as_array().and_then(|a| a.iter().find(|s| s["name"] == format!("php{x}-fpm"))).map(|s| s["active"] == "active").unwrap_or(false);
        out.push(json!({"version": x, "flavor": "fpm", "fpm_running": running, "sites": sites, "cli_default": cli.as_deref() == Some(x.as_str())}));
    }
    let ls: Vec<String> = v["lsphp"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let ols_running = if ls.is_empty() {
        false
    } else {
        let e = state.agent.call(&user.username, Op::WebEngineStatus).await.unwrap_or(Value::Null);
        e.as_array().and_then(|a| a.iter().find(|x| x["engine"] == "ols")).map(|x| x["running"] == true).unwrap_or(false)
    };
    for x in &ls {
        let sites: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM websites WHERE kind = 'php' AND php_version = ? AND engine = 'ols'").bind(x).fetch_one(&state.db).await?;
        out.push(json!({"version": x, "flavor": "lsphp", "fpm_running": ols_running, "sites": sites, "cli_default": false}));
    }
    Ok(Json(json!({"versions": out, "available": available_of(&v), "layout": v["layout"], "slots": v["slots"]})))
}

/// Installable versions: what the agent offers on this platform (RHEL: Remi's builds, Arch: the php / php-legacy
/// slots, no LSPHP), else the static lists (Debian, as before the port).
fn available_of(agent: &Value) -> Vec<Value> {
    let list = |key: &str, fallback: &[&str]| -> Vec<String> {
        match agent[key].as_array() {
            Some(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            None => fallback.iter().map(|x| x.to_string()).collect(),
        }
    };
    let mut available: Vec<Value> = list("available", phpdef::PHP_VERSIONS).into_iter().map(|v| json!({"version": v, "flavor": "fpm"})).collect();
    available.extend(list("lsphp_available", phpdef::LSPHP_VERSIONS).into_iter().map(|v| json!({"version": v, "flavor": "lsphp"})));
    available
}

/// The agent's PhpIni answer → the API shape (curated keys with metadata).
fn shape(v: &str, agent: &Value) -> Value {
    let fpm = agent["fpm_dropin"].as_object().cloned().unwrap_or_default();
    let settings: Vec<Value> = phpdef::KEYS
        .iter()
        .map(|k| {
            let options: Value = match k.kind {
                Kind::Select(o) => json!(o),
                _ => Value::Null,
            };
            json!({
                "key": k.key,
                "value": agent["values"].get(k.key).cloned().unwrap_or(Value::Null),
                "cockpit": fpm.get(k.key).cloned().unwrap_or(Value::Null),
                "type": k.kind.name(),
                "options": options,
                "group": k.group,
                "description": k.description,
                "per_site": k.per_site,
            })
        })
        .collect();
    json!({
        "version": v,
        "php_version": agent["php_version"],
        "settings": settings,
        "cli_follows": agent["cli_follows"],
        // Remi / Arch: FPM and CLI share php.ini and the scan dir
        "shared_cli": agent["shared_cli"].as_bool().unwrap_or(false),
        "php_ini_path": agent["php_ini_path"],
        "fpm_running": agent["fpm_running"],
    })
}

async fn ini(State(state): State<AppState>, user: CurrentUser, Path(v): Path<String>, Query(f): Query<FlavorQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    version(&v, f.get())?;
    let a = state.agent.call(&user.username, Op::PhpIni { version: v.clone(), flavor: f.get() }).await?;
    let mut out = shape(&v, &a);
    out["flavor"] = json!(f.get().as_str());
    Ok(Json(out))
}

#[derive(Deserialize)]
struct IniBody {
    /// key → value, or null to remove the panel's override
    values: Map<String, Value>,
    #[serde(default)]
    cli_too: bool,
}

/// Merge the changes into the current drop-in and write it as a whole.
pub fn merge(current: &Map<String, Value>, changes: &Map<String, Value>) -> AppResult<BTreeMap<String, String>> {
    let mut out: BTreeMap<String, String> = current.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect();
    for (k, v) in changes {
        match v {
            Value::Null => {
                out.remove(k);
            }
            Value::String(s) => {
                phpdef::check_value(k, s.trim()).map_err(AppError::bad)?;
                out.insert(k.clone(), s.trim().to_string());
            }
            Value::Bool(b) if phpdef::key(k).is_some_and(|d| d.kind == Kind::Bool) => {
                out.insert(k.clone(), if *b { "On".into() } else { "Off".into() });
            }
            Value::Number(n) => {
                let s = n.to_string();
                phpdef::check_value(k, &s).map_err(AppError::bad)?;
                out.insert(k.clone(), s);
            }
            _ => return Err(AppError::bad(format!("{k}: unexpected value."))),
        }
    }
    // drop keys that are no longer in the curated list (older panel versions)
    out.retain(|k, _| phpdef::key(k).is_some());
    Ok(out)
}

async fn ini_set(State(state): State<AppState>, user: CurrentUser, Path(v): Path<String>, Query(f): Query<FlavorQ>, Json(b): Json<IniBody>) -> AppResult<Json<Value>> {
    guard(&user)?;
    let flavor = f.get();
    version(&v, flavor)?;
    let cur = state.agent.call(&user.username, Op::PhpIni { version: v.clone(), flavor }).await?;
    let values = merge(cur["fpm_dropin"].as_object().unwrap_or(&Map::new()), &b.values)?;
    let detail = serde_json::to_string(&b.values).unwrap_or_default();
    let a = state.agent.call(&user.username, Op::PhpIniSet { version: v.clone(), values, cli_too: b.cli_too, flavor }).await?;
    auth::audit(&state, Some(&user), "php.ini", &format!("{} {v}", if flavor == Flavor::Lsphp { "LSPHP" } else { "PHP" }), &detail, "").await;
    let mut out = shape(&v, &a);
    out["flavor"] = json!(flavor.as_str());
    Ok(Json(out))
}

#[derive(Deserialize)]
struct SapiQ {
    #[serde(default)]
    sapi: Option<Sapi>,
    #[serde(default)]
    flavor: Option<Flavor>,
}

async fn raw_get(State(state): State<AppState>, user: CurrentUser, Path(v): Path<String>, Query(q): Query<SapiQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let flavor = q.flavor.unwrap_or_default();
    version(&v, flavor)?;
    Ok(Json(state.agent.call(&user.username, Op::PhpIniRawRead { version: v, sapi: q.sapi.unwrap_or(Sapi::Fpm), flavor }).await?))
}

#[derive(Deserialize)]
struct RawBody {
    #[serde(default = "fpm_sapi")]
    sapi: Sapi,
    content: String,
    #[serde(default)]
    flavor: Option<Flavor>,
}

fn fpm_sapi() -> Sapi {
    Sapi::Fpm
}

async fn raw_put(State(state): State<AppState>, user: CurrentUser, Path(v): Path<String>, Query(f): Query<FlavorQ>, Json(b): Json<RawBody>) -> AppResult<Json<Value>> {
    guard(&user)?;
    let flavor = b.flavor.unwrap_or(f.get());
    version(&v, flavor)?;
    if b.content.len() > 512 * 1024 {
        return Err(AppError::bad("php.ini: at most 512 KB."));
    }
    let r = state.agent.call(&user.username, Op::PhpIniRawWrite { version: v.clone(), sapi: b.sapi, content: b.content, flavor }).await?;
    auth::audit(&state, Some(&user), "php.ini_raw", &format!("PHP {v} {}", b.sapi.as_str()), "", "").await;
    Ok(Json(json!({"ok": true, "path": r["path"]})))
}

async fn extensions(State(state): State<AppState>, user: CurrentUser, Path(v): Path<String>, Query(f): Query<FlavorQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    version(&v, f.get())?;
    Ok(Json(state.agent.call(&user.username, Op::PhpExtensions { version: v, flavor: f.get() }).await?))
}

#[derive(Deserialize)]
struct ToggleBody {
    enabled: bool,
    #[serde(default)]
    cli_too: bool,
}

async fn toggle(State(state): State<AppState>, user: CurrentUser, Path((v, name)): Path<(String, String)>, Query(f): Query<FlavorQ>, Json(b): Json<ToggleBody>) -> AppResult<Json<Value>> {
    guard(&user)?;
    version(&v, f.get())?;
    phpdef::check_extension_name(&name).map_err(AppError::bad)?;
    let r = state.agent.call(&user.username, Op::PhpExtensionToggle { version: v.clone(), name: name.clone(), enabled: b.enabled, cli_too: b.cli_too, flavor: f.get() }).await?;
    auth::audit(&state, Some(&user), "php.extension", &format!("PHP {v} {name}"), if b.enabled { "on" } else { "off" }, "").await;
    Ok(Json(r))
}

async fn install(State(state): State<AppState>, user: CurrentUser, Path((v, name)): Path<(String, String)>, Query(f): Query<FlavorQ>) -> AppResult<Json<Value>> {
    guard(&user)?;
    version(&v, f.get())?;
    let op = Op::PhpExtensionInstall { version: v.clone(), name: name.clone(), flavor: f.get() };
    op.check().map_err(AppError::bad)?;
    let job = state.jobs.start("php.extension_install", user.id);
    let id = job.id.clone();
    let actor = user.clone();
    auth::audit(&state, Some(&user), "php.extension_install", &format!("PHP {v} {name}"), "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor.username, op, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merging() {
        let mut cur = Map::new();
        cur.insert("memory_limit".into(), json!("256M"));
        cur.insert("expose_php".into(), json!("On"));
        let mut ch = Map::new();
        ch.insert("memory_limit".into(), json!("1G"));
        ch.insert("expose_php".into(), Value::Null);
        ch.insert("display_errors".into(), json!(false));
        ch.insert("max_input_vars".into(), json!(5000));
        let m = merge(&cur, &ch).unwrap();
        assert_eq!(m.get("memory_limit").map(String::as_str), Some("1G"));
        assert!(!m.contains_key("expose_php"));
        assert_eq!(m.get("display_errors").map(String::as_str), Some("Off"));
        assert_eq!(m.get("max_input_vars").map(String::as_str), Some("5000"));
        let mut bad = Map::new();
        bad.insert("auto_prepend_file".into(), json!("/tmp/x"));
        assert!(merge(&cur, &bad).is_err());
    }

    #[test]
    fn available_versions() {
        // Debian agent answer (static lists) and an older agent without the field: the same rows
        let deb = json!({"installed": ["8.3"], "available": phpdef::PHP_VERSIONS, "lsphp": [], "lsphp_available": phpdef::LSPHP_VERSIONS});
        assert_eq!(available_of(&deb), available_of(&json!({"installed": ["8.3"]})));
        assert_eq!(available_of(&deb).len(), phpdef::PHP_VERSIONS.len() + phpdef::LSPHP_VERSIONS.len());
        // Arch: the two slots, no LSPHP
        let arch = json!({"installed": ["8.5"], "available": ["8.3", "8.5"], "lsphp_available": [], "layout": "arch"});
        assert_eq!(available_of(&arch), [json!({"version": "8.3", "flavor": "fpm"}), json!({"version": "8.5", "flavor": "fpm"})]);
    }
}
