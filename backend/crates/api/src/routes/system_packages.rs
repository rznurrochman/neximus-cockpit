//! Software packages (phase 5): installed/candidate versions, upgrade and remove (never purge), with the reasons
//! a component cannot be removed (`in_use`) and what an upgrade disturbs (`warnings`).
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use cockpit_proto::{Component, Op};
use serde::Deserialize;
use serde_json::{json, Value};

/// Why a component cannot be removed (empty = free to remove).
pub async fn in_use(state: &AppState, c: &Component) -> AppResult<Vec<String>> {
    let names = |rows: Vec<(String,)>| rows.into_iter().map(|r| r.0).collect::<Vec<_>>();
    let mut out = Vec::new();
    match c {
        Component::Nginx => out.push("nginx serves every site, proxy and the panel".to_string()),
        Component::Php { version } => {
            let sites = names(sqlx::query_as("SELECT name FROM websites WHERE kind = 'php' AND php_version = ? AND engine != 'ols' ORDER BY name").bind(version).fetch_all(&state.db).await?);
            if !sites.is_empty() {
                out.push(format!("used by {} site(s): {}", sites.len(), sites.join(", ")));
            }
        }
        Component::Mariadb | Component::Postgresql => {
            let engine = if *c == Component::Mariadb { "mariadb" } else { "postgres" };
            let dbs = names(sqlx::query_as("SELECT name FROM databases WHERE engine = ? ORDER BY name").bind(engine).fetch_all(&state.db).await?);
            if !dbs.is_empty() {
                out.push(format!("{} database(s): {}", dbs.len(), dbs.join(", ")));
            }
        }
        Component::Docker => {
            if let Some(d) = &state.docker {
                let n = d.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: true, ..Default::default() })).await.map(|l| l.len()).unwrap_or(0);
                if n > 0 {
                    out.push(format!("{n} container(s)"));
                }
            }
            let stacks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM docker_stacks").fetch_one(&state.db).await?;
            if stacks > 0 {
                out.push(format!("{stacks} compose stack(s)"));
            }
        }
        Component::PureFtpd => {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ftp_accounts").fetch_one(&state.db).await?;
            if n > 0 {
                out.push(format!("{n} FTP account(s)"));
            }
        }
        Component::Certbot => {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates WHERE kind = 'letsencrypt'").fetch_one(&state.db).await?;
            if n > 0 {
                out.push(format!("{n} Let's Encrypt certificate(s) renew through it"));
            }
        }
        Component::Modsecurity => {
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT name, waf FROM websites UNION ALL SELECT name, waf FROM proxy_hosts").fetch_all(&state.db).await?;
            let using: Vec<String> = rows
                .into_iter()
                .filter(|(_, w)| serde_json::from_str::<Value>(w).ok().and_then(|v| v["modsecurity"].as_str().map(|m| m != "off")).unwrap_or(false))
                .map(|(n, _)| n)
                .collect();
            if !using.is_empty() {
                out.push(format!("ModSecurity is on for: {}", using.join(", ")));
            }
        }
        Component::Ufw | Component::Fail2ban | Component::Zstd => {}
        Component::Apache | Component::Openlitespeed => {
            let engine = if *c == Component::Apache { "apache" } else { "ols" };
            let sites = names(sqlx::query_as("SELECT name FROM websites WHERE engine = ? ORDER BY name").bind(engine).fetch_all(&state.db).await?);
            if !sites.is_empty() {
                out.push(format!("serves {} site(s): {}", sites.len(), sites.join(", ")));
            }
        }
        Component::Lsphp { version } => {
            let sites = names(sqlx::query_as("SELECT name FROM websites WHERE kind = 'php' AND engine = 'ols' AND php_version = ? ORDER BY name").bind(version).fetch_all(&state.db).await?);
            if !sites.is_empty() {
                out.push(format!("used by {} site(s): {}", sites.len(), sites.join(", ")));
            }
        }
    }
    Ok(out)
}

fn warnings(c: &Component, installed: bool, held: bool) -> Vec<String> {
    let mut w = Vec::new();
    if !installed {
        return w;
    }
    match c {
        Component::Nginx => {
            w.push("Upgrading restarts nginx: every site pauses for a moment.".into());
            if held {
                w.push("nginx is held for ModSecurity: upgrading needs a module rebuild (Security → WAF).".into());
            }
        }
        Component::Php { version } => w.push(format!("Upgrading restarts PHP-FPM {version}: its sites pause for a moment.")),
        Component::Mariadb | Component::Postgresql => w.push("Upgrading restarts the database server (a few seconds without databases).".into()),
        Component::Docker => w.push("Upgrading Docker restarts the Docker daemon and every container.".into()),
        Component::PureFtpd => w.push("Upgrading restarts the FTP server (open transfers are cut).".into()),
        Component::Modsecurity => w.push("After an nginx upgrade the ModSecurity module must be rebuilt.".into()),
        Component::Apache => w.push("Upgrading restarts Apache: its sites pause for a moment.".into()),
        Component::Openlitespeed => w.push("Upgrading restarts OpenLiteSpeed: its sites pause for a moment; the panel keeps it on the loopback.".into()),
        Component::Lsphp { version } => w.push(format!("Upgrading LSPHP {version} restarts its PHP processes on the next request.")),
        _ => {}
    }
    w
}

/// GET /api/system/packages
pub async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let rows = state.agent.call(&user.username, Op::PackageStatus).await?;
    let mut out = Vec::new();
    for mut r in rows.as_array().cloned().unwrap_or_default() {
        let Ok(c) = serde_json::from_value::<Component>(r["component"].clone()) else { continue };
        let installed = r["installed"].as_bool().unwrap_or(false);
        let held = r["held"].as_bool().unwrap_or(false);
        r["in_use"] = json!(if installed { in_use(&state, &c).await? } else { vec![] });
        r["warnings"] = json!(warnings(&c, installed, held));
        r["label"] = json!(c.label());
        out.push(r);
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
pub struct UpgradeBody {
    component: Component,
    #[serde(default)]
    force: bool,
}

/// POST /api/system/packages/upgrade
pub async fn upgrade(State(state): State<AppState>, user: CurrentUser, Json(b): Json<UpgradeBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let op = Op::PackageUpgrade { component: b.component.clone(), force: b.force };
    op.check().map_err(AppError::bad)?;
    let job = state.jobs.start("package.upgrade", user.id);
    let id = job.id.clone();
    let actor = user.clone();
    auth::audit(&state, Some(&user), "package.upgrade", &b.component.label(), if b.force { "force" } else { "" }, "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor.username, op, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

#[derive(Deserialize)]
pub struct RemoveBody {
    component: Component,
    #[serde(default)]
    confirm: String,
}

/// POST /api/system/packages/remove — apt remove (never purge), refused while in use; the typed confirmation must
/// equal the label.
pub async fn remove(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RemoveBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let label = b.component.label();
    if b.confirm.trim() != label {
        return Err(AppError::bad(format!("Type \"{label}\" to confirm.")));
    }
    let reasons = in_use(&state, &b.component).await?;
    if !reasons.is_empty() {
        return Err(AppError::conflict(format!("{label} is in use: {}.", reasons.join("; "))));
    }
    let op = Op::PackageRemove { component: b.component.clone() };
    op.check().map_err(AppError::bad)?;
    let job = state.jobs.start("package.remove", user.id);
    let id = job.id.clone();
    let actor = user.clone();
    auth::audit(&state, Some(&user), "package.remove", &label, "", "").await;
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
    fn upgrade_warnings() {
        assert!(warnings(&Component::Docker, true, false)[0].contains("every container"));
        assert_eq!(warnings(&Component::Nginx, true, true).len(), 2);
        assert!(warnings(&Component::Docker, false, false).is_empty());
    }
}
