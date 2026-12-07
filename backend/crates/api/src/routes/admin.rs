//! Admin: users (tenants) with their feature flags and quotas, audit log, panel settings.
use crate::auth::{self, CurrentUser};
use crate::crypto;
use crate::error::{AppError, AppResult, Check};
use crate::routes::auth_routes::user_json;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cockpit_proto::{validate, Op};
use serde::Deserialize;
use serde_json::{json, Map, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/admin/users", get(list).post(create))
        .route("/api/admin/users/{id}", get(one).put(update).delete(remove))
        .route("/api/admin/users/{id}/permissions", put(permissions))
        .route("/api/admin/users/{id}/password", post(set_password))
        .route("/api/admin/users/{id}/view-as", post(view_as))
        .route("/api/admin/audit", get(audit_log))
        .route("/api/admin/settings", get(settings).put(save_settings))
}

const BOOL_FLAGS: &[&str] = &[
    "can_manage_web_hosting", "can_manage_ftp", "can_manage_dbms", "can_manage_docker", "can_manage_proxy_ssl", "can_manage_files",
    "can_use_terminal", "can_manage_cron", "can_manage_backups", "can_manage_mail", "can_db_remote",
];
const INT_QUOTAS: &[&str] = &["max_websites", "max_databases", "max_ftp_accounts", "max_containers", "max_mail_domains", "docker_mem_limit_mb", "disk_quota_mb", "max_db_remote_hosts", "max_monitors", "max_apps"];

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM users ORDER BY username").fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for id in ids {
        let mut u = user_json(&state, id).await?;
        u["usage"] = json!(crate::usage::usage(&state, id).await?);
        out.push(u);
    }
    Ok(Json(Value::Array(out)))
}

async fn one(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let mut u = user_json(&state, id).await?;
    u["usage"] = json!(crate::usage::usage(&state, id).await?);
    Ok(Json(u))
}

#[derive(Deserialize)]
struct CreateBody {
    username: String,
    #[serde(default)]
    email: Option<String>,
    password: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    permissions: Option<Map<String, Value>>,
}

fn default_role() -> String {
    "user".into()
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let username = b.username.trim().to_ascii_lowercase();
    validate::username(&username).bad()?;
    crate::login_security::check_password(&state, &b.password).await?;
    if let Some(e) = b.email.as_deref().filter(|e| !e.is_empty()) {
        validate::email(e).bad()?;
    }
    if b.role != "admin" && b.role != "user" {
        return Err(AppError::bad("Role: admin or user."));
    }
    let id = sqlx::query("INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&username)
        .bind(b.email.filter(|e| !e.is_empty()))
        .bind(crypto::hash_password(&b.password))
        .bind(&b.role)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    sqlx::query("INSERT INTO user_permissions (user_id) VALUES (?)").bind(id).execute(&state.db).await?;
    if let Some(p) = b.permissions {
        apply_permissions(&state, id, &p).await?;
    }
    // the Linux user and home folder
    match state.agent.call(&user.username, Op::TenantCreate { username: username.clone() }).await {
        Ok(_) => {
            sqlx::query("UPDATE users SET linux_ready = 1 WHERE id = ?").bind(id).execute(&state.db).await?;
        }
        Err(e) => tracing::warn!("tenant {username}: Linux user not created yet: {e}"),
    }
    auth::audit(&state, Some(&user), "user.create", &username, &b.role, "").await;
    Ok(Json(user_json(&state, id).await?))
}

#[derive(Deserialize)]
struct UpdateBody {
    email: Option<String>,
    role: Option<String>,
    active: Option<bool>,
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<UpdateBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let username = crate::usage::username(&state, id).await?;
    if let Some(e) = &b.email {
        if !e.is_empty() {
            validate::email(e).bad()?;
        }
        sqlx::query("UPDATE users SET email = ? WHERE id = ?").bind(Some(e).filter(|e| !e.is_empty())).bind(id).execute(&state.db).await?;
    }
    if let Some(r) = &b.role {
        if r != "admin" && r != "user" {
            return Err(AppError::bad("Role: admin or user."));
        }
        if id == user.id && r != "admin" {
            return Err(AppError::bad("You cannot remove your own admin role."));
        }
        sqlx::query("UPDATE users SET role = ? WHERE id = ?").bind(r).bind(id).execute(&state.db).await?;
    }
    if let Some(a) = b.active {
        if id == user.id && !a {
            return Err(AppError::bad("You cannot disable your own account."));
        }
        sqlx::query("UPDATE users SET active = ? WHERE id = ?").bind(a).bind(id).execute(&state.db).await?;
        if !a {
            sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?").bind(id).execute(&state.db).await?;
        }
        let _ = state.agent.call(&user.username, Op::TenantSetLocked { username: username.clone(), locked: !a }).await;
    }
    auth::audit(&state, Some(&user), "user.update", &username, "", "").await;
    Ok(Json(user_json(&state, id).await?))
}

#[derive(Deserialize)]
struct RemoveQuery {
    #[serde(default)]
    remove_files: bool,
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RemoveQuery>) -> AppResult<StatusCode> {
    user.require_admin()?;
    user.refuse_token()?;
    if id == user.id {
        return Err(AppError::bad("You cannot delete your own account."));
    }
    let username = crate::usage::username(&state, id).await?;
    let owned: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM websites WHERE owner_id = ?1) + (SELECT COUNT(*) FROM proxy_hosts WHERE owner_id = ?1) + (SELECT COUNT(*) FROM databases WHERE owner_id = ?1) + (SELECT COUNT(*) FROM docker_stacks WHERE owner_id = ?1)",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    if owned > 0 {
        return Err(AppError::conflict(format!("{username} still owns {owned} websites, proxies, databases or stacks. Delete or move them first.")));
    }
    let ftp: Vec<String> = sqlx::query_scalar("SELECT login FROM ftp_accounts WHERE owner_id = ?").bind(id).fetch_all(&state.db).await?;
    for login in ftp {
        let _ = state.agent.call(&user.username, Op::FtpDelete { login }).await;
    }
    let _ = state.agent.call(&user.username, Op::CronWrite { owner: username.clone(), jobs: vec![] }).await;
    state.agent.call(&user.username, Op::TenantDelete { username: username.clone(), remove_files: q.remove_files }).await?;
    sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "user.delete", &username, if q.remove_files { "files removed" } else { "" }, "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn apply_permissions(state: &AppState, id: i64, p: &Map<String, Value>) -> AppResult<()> {
    for (k, v) in p {
        if BOOL_FLAGS.contains(&k.as_str()) {
            let b = v.as_bool().ok_or_else(|| AppError::bad(format!("{k}: true or false.")))?;
            // k is one of BOOL_FLAGS (fixed column names)
            sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE user_permissions SET {k} = ? WHERE user_id = ?"))).bind(b).bind(id).execute(&state.db).await?;
        } else if INT_QUOTAS.contains(&k.as_str()) {
            let n = v.as_i64().filter(|n| *n >= 0 && *n <= 10_000_000).ok_or_else(|| AppError::bad(format!("{k}: a number ≥ 0.")))?;
            sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE user_permissions SET {k} = ? WHERE user_id = ?"))).bind(n).bind(id).execute(&state.db).await?;
        } else if k == "docker_cpu_limit" {
            let n = v.as_f64().filter(|n| *n >= 0.0 && *n <= 256.0).ok_or_else(|| AppError::bad("docker_cpu_limit: 0-256 CPUs."))?;
            sqlx::query("UPDATE user_permissions SET docker_cpu_limit = ? WHERE user_id = ?").bind(n).bind(id).execute(&state.db).await?;
        } else {
            return Err(AppError::bad(format!("Unknown permission \"{k}\".")));
        }
    }
    Ok(())
}

async fn permissions(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(p): Json<Map<String, Value>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let username = crate::usage::username(&state, id).await?;
    apply_permissions(&state, id, &p).await?;
    auth::audit(&state, Some(&user), "user.permissions", &username, &Value::Object(p).to_string(), "").await;
    Ok(Json(user_json(&state, id).await?))
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
}

async fn set_password(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<PasswordBody>) -> AppResult<StatusCode> {
    user.require_admin()?;
    user.refuse_token()?;
    crate::login_security::check_password(&state, &b.password).await?;
    let username = crate::usage::username(&state, id).await?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?").bind(crypto::hash_password(&b.password)).bind(id).execute(&state.db).await?;
    sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "user.password_reset", &username, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i64>,
    before: Option<i64>,
    user_id: Option<i64>,
    action: Option<String>,
}

async fn audit_log(State(state): State<AppState>, user: CurrentUser, Query(q): Query<AuditQuery>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let rows: Vec<(i64, Option<i64>, Option<String>, String, Option<String>, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, user_id, username, action, target, detail, ip, created_at FROM audit_log
         WHERE (?1 IS NULL OR id < ?1) AND (?2 IS NULL OR user_id = ?2) AND (?3 IS NULL OR action LIKE ?3 || '%')
         ORDER BY id DESC LIMIT ?4",
    )
    .bind(q.before)
    .bind(q.user_id)
    .bind(q.action)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"id": r.0, "user_id": r.1, "username": r.2, "action": r.3, "target": r.4, "detail": r.5, "ip": r.6, "created_at": r.7}))
        .collect::<Vec<_>>())))
}

/// Settings the UI may read and change (other keys in the table are internal).
pub const SETTINGS: &[(&str, &str)] = &[
    ("panel_name", "Neximus Cockpit"),
    ("letsencrypt_email", ""),
    ("public_ipv4", ""),
    ("public_ipv6", ""),
    ("default_php", "8.3"),
    ("backup_keep_days", "14"),
    ("panel_domain", ""),
    // phase 9: owners may add collaborators to their own resources (admins always can)
    ("owners_can_share", "0"),
];

async fn settings(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let mut out = Map::new();
    for (k, d) in SETTINGS {
        out.insert(k.to_string(), json!(crate::db::setting(&state, k).await.unwrap_or_else(|| d.to_string())));
    }
    Ok(Json(Value::Object(out)))
}

async fn save_settings(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Map<String, Value>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    for (k, v) in &b {
        if !SETTINGS.iter().any(|(n, _)| n == k) {
            return Err(AppError::bad(format!("Unknown setting \"{k}\".")));
        }
        let s = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
        match k.as_str() {
            "letsencrypt_email" if !s.is_empty() => validate::email(&s).bad()?,
            "public_ipv4" if !s.is_empty() => s.parse::<std::net::Ipv4Addr>().map(|_| ()).map_err(|_| AppError::bad("Not an IPv4 address."))?,
            "public_ipv6" if !s.is_empty() => s.parse::<std::net::Ipv6Addr>().map(|_| ()).map_err(|_| AppError::bad("Not an IPv6 address."))?,
            "default_php" => validate::php_version(&s).bad()?,
            "panel_domain" if !s.is_empty() => validate::domain(&s).bad()?,
            "backup_keep_days" => {
                s.parse::<u32>().ok().filter(|n| *n >= 1 && *n <= 3650).ok_or_else(|| AppError::bad("Keep 1-3650 days."))?;
            }
            "panel_name" if s.len() > 60 => return Err(AppError::bad("Name too long.")),
            "owners_can_share" if !matches!(s.as_str(), "0" | "1") => return Err(AppError::bad("owners_can_share: 0 or 1.")),
            _ => {}
        }
        crate::db::set_setting(&state, k, &s).await?;
    }
    auth::audit(&state, Some(&user), "settings.update", "", &Value::Object(b).to_string(), "").await;
    settings(State(state), user).await
}

/// Setting with its default.
pub async fn get_setting(state: &AppState, key: &str) -> String {
    let d = SETTINGS.iter().find(|(k, _)| *k == key).map(|(_, d)| d.to_string()).unwrap_or_default();
    crate::db::setting(state, key).await.filter(|v| !v.is_empty()).unwrap_or(d)
}


/// "View as tenant": a 15-minute, read-only access token for another user, so an admin sees exactly what that
/// user sees (menus, quotas, data). Every write and every shell is refused with it (auth.rs).
async fn view_as(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if user.via_token || user.viewed_by.is_some() {
        return Err(AppError::forbidden("Log in to the panel to use this."));
    }
    let target = crate::auth::load_user(&state, id).await?;
    if target.role == "admin" {
        return Err(AppError::bad("Administrators see everything already: choose a tenant."));
    }
    let token = crate::auth::issue_access_as(&state, target.id, &target.username, &target.role, Some(user.id))?;
    auth::audit(&state, Some(&user), "user.view_as", &target.username, "read-only", "").await;
    Ok(Json(json!({"access_token": token, "expires_in": crate::auth::ACCESS_TTL, "user": user_json(&state, target.id).await?, "read_only": true})))
}
