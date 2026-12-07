//! Global search (header box): websites, proxies, certificates, databases, FTP, cron, mail domains, stacks,
//! containers and (admins) users, filtered by ownership. Each hit carries the SPA link to open.
use crate::auth::CurrentUser;
use crate::error::AppResult;
use crate::state::AppState;
use crate::util::json_list;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/search", get(search))
}

const LIMIT: usize = 40;

#[derive(Deserialize)]
struct Q {
    q: String,
}

fn hit(kind: &str, label: &str, sub: &str, href: &str) -> Value {
    json!({"type": kind, "label": label, "sub": sub, "href": href})
}

/// `needle` (lowercase) in any of the strings.
fn matches(needle: &str, hay: &[&str]) -> bool {
    hay.iter().any(|h| h.to_lowercase().contains(needle))
}

async fn search(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Q>) -> AppResult<Json<Value>> {
    let needle = q.q.trim().to_lowercase();
    if needle.chars().count() < 2 {
        return Ok(Json(json!([])));
    }
    let scope = user.list_scope(None);
    let mut out: Vec<Value> = Vec::new();
    let feature = |f| user.is_admin() || user.perms.allows(f);
    use crate::auth::Feature;

    if feature(Feature::WebHosting) {
        let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, domains FROM websites WHERE (?1 IS NULL OR owner_id = ?1 OR id IN (SELECT CAST(resource_key AS INTEGER) FROM resource_shares WHERE resource_type = 'website' AND user_id = ?2))").bind(scope).bind(user.id).fetch_all(&state.db).await?;
        for (id, name, domains) in rows {
            let d = json_list(&domains);
            if matches(&needle, &[&name]) || d.iter().any(|x| x.contains(&needle)) {
                out.push(hit("website", d.first().map(String::as_str).unwrap_or(&name), &name, &format!("/websites/{id}")));
            }
        }
    }
    if feature(Feature::ProxySsl) {
        let rows: Vec<(String, String, String, i64)> =
            sqlx::query_as("SELECT name, domains, upstream_host, upstream_port FROM proxy_hosts WHERE (?1 IS NULL OR owner_id = ?1 OR id IN (SELECT CAST(resource_key AS INTEGER) FROM resource_shares WHERE resource_type = 'proxy' AND user_id = ?2))").bind(scope).bind(user.id).fetch_all(&state.db).await?;
        for (name, domains, host, port) in rows {
            let d = json_list(&domains);
            if matches(&needle, &[&name]) || d.iter().any(|x| x.contains(&needle)) {
                out.push(hit("proxy", d.first().map(String::as_str).unwrap_or(&name), &format!("→ {host}:{port}"), &format!("/proxies?q={name}")));
            }
        }
        let certs: Vec<(String, String, String)> = sqlx::query_as("SELECT name, domains, status FROM certificates WHERE (?1 IS NULL OR owner_id = ?1)").bind(scope).fetch_all(&state.db).await?;
        for (name, domains, status) in certs {
            let d = json_list(&domains);
            if matches(&needle, &[&name]) || d.iter().any(|x| x.contains(&needle)) {
                out.push(hit("certificate", &name, &format!("{} · {status}", d.join(", ")), &format!("/ssl?q={name}")));
            }
        }
    }
    if feature(Feature::Dbms) {
        let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, engine FROM databases WHERE (?1 IS NULL OR owner_id = ?1 OR id IN (SELECT CAST(resource_key AS INTEGER) FROM resource_shares WHERE resource_type = 'database' AND user_id = ?2))").bind(scope).bind(user.id).fetch_all(&state.db).await?;
        for (id, name, engine) in rows {
            if matches(&needle, &[&name]) {
                out.push(hit("database", &name, &engine, &format!("/databases/{id}")));
            }
        }
    }
    if feature(Feature::Ftp) {
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT login, dir FROM ftp_accounts WHERE (?1 IS NULL OR owner_id = ?1)").bind(scope).fetch_all(&state.db).await?;
        for (login, dir) in rows {
            if matches(&needle, &[&login]) {
                out.push(hit("ftp", &login, &format!("/{dir}"), &format!("/ftp?q={login}")));
            }
        }
    }
    if feature(Feature::Cron) {
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT name, schedule FROM cron_jobs WHERE (?1 IS NULL OR owner_id = ?1)").bind(scope).fetch_all(&state.db).await?;
        for (name, schedule) in rows {
            if matches(&needle, &[&name]) {
                out.push(hit("cron", &name, &schedule, &format!("/cron?q={name}")));
            }
        }
    }
    if feature(Feature::Mail) {
        let rows: Vec<(String,)> = sqlx::query_as("SELECT domain FROM mail_domains WHERE (?1 IS NULL OR owner_id = ?1 OR domain IN (SELECT resource_key FROM resource_shares WHERE resource_type = 'mail_domain' AND user_id = ?2))").bind(scope).bind(user.id).fetch_all(&state.db).await?;
        for (domain,) in rows {
            if domain.contains(&needle) {
                out.push(hit("mail", &domain, "mail domain", &format!("/mail/{domain}")));
            }
        }
    }
    if feature(Feature::Docker) {
        let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, dir FROM docker_stacks WHERE (?1 IS NULL OR owner_id = ?1 OR id IN (SELECT CAST(resource_key AS INTEGER) FROM resource_shares WHERE resource_type = 'stack' AND user_id = ?2))").bind(scope).bind(user.id).fetch_all(&state.db).await?;
        for (id, name, dir) in rows {
            if matches(&needle, &[&name]) {
                out.push(hit("stack", &name, &dir, &format!("/docker/stacks/{id}")));
            }
        }
        if let Some(docker) = &state.docker {
            let mine: std::collections::HashSet<String> = if user.is_admin() { Default::default() } else { crate::routes::docker::viewable(&state, &user).await.into_keys().collect() };
            if let Ok(list) = docker.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: true, ..Default::default() })).await {
                for c in list {
                    let name = c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default();
                    if !user.is_admin() && !mine.contains(&name) {
                        continue;
                    }
                    let image = c.image.clone().unwrap_or_default();
                    if matches(&needle, &[&name, &image]) {
                        let st = c.state.as_ref().map(|s| s.to_string()).unwrap_or_default();
                        out.push(hit("container", &name, &format!("{image} · {st}"), &format!("/docker/containers/{}", c.id.unwrap_or_default())));
                    }
                }
            }
        }
    }
    if user.is_admin() {
        let rows: Vec<(i64, String, Option<String>, String)> = sqlx::query_as("SELECT id, username, email, role FROM users").fetch_all(&state.db).await?;
        for (_id, username, email, role) in rows {
            if matches(&needle, &[&username, email.as_deref().unwrap_or("")]) {
                out.push(hit("user", &username, &role, &format!("/admin/users?q={username}")));
            }
        }
    }
    // exact and prefix matches first
    out.sort_by_key(|h| {
        let l = h["label"].as_str().unwrap_or("").to_lowercase();
        (if l == needle { 0 } else if l.starts_with(&needle) { 1 } else { 2 }, l)
    });
    out.truncate(LIMIT);
    Ok(Json(Value::Array(out)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn matching() {
        assert!(super::matches("web", &["My Website"]));
        assert!(!super::matches("db", &["site"]));
    }
}
