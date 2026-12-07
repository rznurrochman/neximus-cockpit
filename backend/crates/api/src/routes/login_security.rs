//! Login security endpoints: policy and IP allowlist (admin), login activity, known devices, "log out everywhere".
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::login_security::{self as ls, AllowConfig, Policy, Rule};
use crate::state::AppState;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/security/login/policy", get(policy_get).put(policy_put))
        .route("/api/security/login/allowlist", get(allow_get).put(allow_put))
        .route("/api/security/login/allowlist/confirm", post(allow_confirm))
        .route("/api/security/login/allowlist/cancel", post(allow_cancel))
        .route("/api/security/login/activity", get(admin_activity))
        .route("/api/security/login/users/{id}/revoke-sessions", post(admin_revoke))
        .route("/api/account/login-activity", get(my_activity))
        .route("/api/account/devices", get(devices))
        .route("/api/account/devices/{id}", delete(forget_device))
        .route("/api/account/sessions/revoke-all", post(revoke_all))
}

fn admin_session(user: &CurrentUser) -> AppResult<()> {
    user.require_admin()?;
    user.refuse_token()
}

// ---------------------------------------------------------------- policy

async fn policy_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Policy>> {
    admin_session(&user)?;
    Ok(Json(ls::policy(&state).await))
}

async fn policy_put(State(state): State<AppState>, user: CurrentUser, Json(p): Json<Policy>) -> AppResult<Json<Policy>> {
    admin_session(&user)?;
    p.validate().map_err(AppError::bad)?;
    // do not let the admin restrict their own session by accident
    if p.requires_2fa(true) {
        let (totp, pk) = ls::has_second_factor(&state, user.id).await?;
        if !totp && !pk {
            return Err(AppError::bad("Set up two-factor authentication (authenticator app or passkey) on your own account first."));
        }
    }
    crate::db::set_setting(&state, ls::POLICY_KEY, &serde_json::to_string(&p).map_err(|e| AppError::internal(e.to_string()))?).await?;
    auth::audit(&state, Some(&user), "security.login_policy", "", &serde_json::to_string(&p).unwrap_or_default(), "").await;
    Ok(Json(p))
}

// ---------------------------------------------------------------- allowlist

async fn allow_json(state: &AppState, s: &ls::AllowState, user: &CurrentUser, ip: &str) -> AppResult<Value> {
    let names: Vec<(i64, String)> = sqlx::query_as("SELECT id, username FROM users").fetch_all(&state.db).await?;
    let name = |id: Option<i64>| id.and_then(|i| names.iter().find(|(n, _)| *n == i).map(|(_, u)| u.clone()));
    let rules = |c: &AllowConfig| c.rules.iter().map(|r| json!({"cidr": r.cidr, "note": r.note, "user_id": r.user_id, "username": name(r.user_id)})).collect::<Vec<_>>();
    Ok(json!({
        "enabled": s.active.enabled,
        "rules": rules(&s.active),
        "pending": s.pending.as_ref().map(|p| json!({"deadline": p.deadline, "by": p.by, "previous": {"enabled": p.previous.enabled, "rules": rules(&p.previous)}})),
        "your_ip": ip,
        "you_allowed": s.active.allows(user.id, ip),
    }))
}

fn ip_of(headers: &HeaderMap, peer: SocketAddr) -> String {
    auth::client_ip(headers, Some(peer))
}

async fn allow_get(State(state): State<AppState>, user: CurrentUser, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let s = ls::allow_state(&state).await;
    Ok(Json(allow_json(&state, &s, &user, &ip_of(&headers, peer)).await?))
}

#[derive(Deserialize)]
struct AllowBody {
    enabled: bool,
    #[serde(default)]
    rules: Vec<Rule>,
}

async fn allow_put(State(state): State<AppState>, user: CurrentUser, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<AllowBody>) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let mut cfg = AllowConfig { enabled: b.enabled, rules: b.rules };
    cfg.validate().map_err(AppError::bad)?;
    for uid in cfg.rules.iter().filter_map(|r| r.user_id) {
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE id = ?").bind(uid).fetch_optional(&state.db).await?;
        if exists.is_none() {
            return Err(AppError::bad(format!("No user with id {uid}.")));
        }
    }
    let mut s = ls::allow_state(&state).await;
    s.change(cfg, &user.username, crate::util::now());
    ls::save_allow_state(&state, &s).await?;
    let ip = ip_of(&headers, peer);
    auth::audit(&state, Some(&user), "security.allowlist_change", "", &format!("enabled={} rules={} (pending confirmation)", s.active.enabled, s.active.rules.len()), &ip).await;
    Ok(Json(allow_json(&state, &s, &user, &ip).await?))
}

async fn allow_confirm(State(state): State<AppState>, user: CurrentUser, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let ip = ip_of(&headers, peer);
    let mut s = ls::allow_state(&state).await;
    s.confirm(user.id, &ip, crate::util::now()).map_err(AppError::conflict)?;
    ls::save_allow_state(&state, &s).await?;
    auth::audit(&state, Some(&user), "security.allowlist_confirm", "", &format!("enabled={} rules={}", s.active.enabled, s.active.rules.len()), &ip).await;
    Ok(Json(allow_json(&state, &s, &user, &ip).await?))
}

async fn allow_cancel(State(state): State<AppState>, user: CurrentUser, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let ip = ip_of(&headers, peer);
    let mut s = ls::allow_state(&state).await;
    if s.cancel() {
        ls::save_allow_state(&state, &s).await?;
        auth::audit(&state, Some(&user), "security.allowlist_cancel", "", "", &ip).await;
    }
    Ok(Json(allow_json(&state, &s, &user, &ip).await?))
}

// ---------------------------------------------------------------- activity

const LOGIN_ACTIONS: &str = "'auth.login', 'auth.login_failed', 'auth.totp_failed', 'auth.passkey_failed', 'auth.ip_denied', 'auth.rate_limited'";

#[derive(sqlx::FromRow)]
struct ActRow {
    id: i64,
    username: Option<String>,
    action: String,
    target: Option<String>,
    detail: Option<String>,
    ip: Option<String>,
    created_at: i64,
}

fn act_json(r: &ActRow, with_user: bool) -> Value {
    let (method, device, new_device) = ls::parse_detail(r.detail.as_deref().unwrap_or(""));
    let event = r.action.strip_prefix("auth.").unwrap_or(&r.action);
    let mut v = json!({
        "id": r.id, "ts": r.created_at, "success": r.action == "auth.login", "event": event,
        "method": method, "ip": r.ip, "device": device, "new_device": new_device,
    });
    if with_user {
        v["username"] = json!(r.username.clone().or_else(|| r.target.clone()));
    }
    v
}

#[derive(Deserialize)]
struct ActQuery {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    user_id: Option<i64>,
    #[serde(default)]
    failed: Option<u8>,
}

async fn my_activity(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ActQuery>) -> AppResult<Json<Value>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    // failed attempts carry no user id: matched by the username they typed
    let rows: Vec<ActRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, username, action, target, detail, ip, created_at FROM audit_log WHERE action IN ({LOGIN_ACTIONS}) AND (user_id = ? OR (user_id IS NULL AND target = ?)) ORDER BY id DESC LIMIT ?"
    )))
    .bind(user.id)
    .bind(&user.username)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows.iter().map(|r| act_json(r, false)).collect::<Vec<_>>())))
}

async fn admin_activity(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ActQuery>) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let failed_only = q.failed == Some(1);
    let uname: Option<String> = match q.user_id {
        Some(id) => Some(sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::not_found("No such user."))?),
        None => None,
    };
    let rows: Vec<ActRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, username, action, target, detail, ip, created_at FROM audit_log WHERE action IN ({LOGIN_ACTIONS})
         AND (?1 IS NULL OR user_id = ?1 OR (user_id IS NULL AND target = ?2)) AND (?3 = 0 OR action <> 'auth.login') ORDER BY id DESC LIMIT ?4"
    )))
    .bind(q.user_id)
    .bind(uname)
    .bind(i64::from(failed_only))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows.iter().map(|r| act_json(r, true)).collect::<Vec<_>>())))
}

// ---------------------------------------------------------------- devices & sessions

async fn devices(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let current = ls::read_cookie(&headers, ls::DEVICE_COOKIE).map(|v| crate::crypto::sha256_hex(&v));
    type DeviceRow = (i64, String, String, Option<String>, Option<String>, i64, i64);
    let rows: Vec<DeviceRow> = sqlx::query_as(
        "SELECT id, device_hash, label, first_ip, last_ip, first_seen, last_seen FROM login_devices WHERE user_id = ? ORDER BY last_seen DESC",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .iter()
        .map(|r| json!({"id": r.0, "label": r.2, "first_ip": r.3, "last_ip": r.4, "first_seen": r.5, "last_seen": r.6, "current": current.as_deref() == Some(r.1.as_str())}))
        .collect::<Vec<_>>())))
}

async fn forget_device(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    let r = sqlx::query("DELETE FROM login_devices WHERE id = ? AND user_id = ?").bind(id).bind(user.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(AppError::not_found("Not found."));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Revoke refresh tokens (all, or all but `keep_hash`) and refuse every access token issued before now.
pub async fn revoke_sessions(state: &AppState, user_id: i64, keep_hash: Option<&str>) -> AppResult<u64> {
    let r = sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0 AND (?2 IS NULL OR token_hash <> ?2)")
        .bind(user_id)
        .bind(keep_hash)
        .execute(&state.db)
        .await?;
    sqlx::query("UPDATE users SET tokens_valid_after = ? WHERE id = ?").bind(crate::util::now()).bind(user_id).execute(&state.db).await?;
    Ok(r.rows_affected())
}

#[derive(Deserialize, Default)]
struct RevokeAll {
    #[serde(default)]
    keep_current: bool,
}

async fn revoke_all(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<RevokeAll>>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let keep = body.map(|Json(b)| b.keep_current).unwrap_or(false);
    let current = ls::read_cookie(&headers, auth::REFRESH_COOKIE).map(|v| crate::crypto::sha256_hex(&v));
    let n = revoke_sessions(&state, user.id, if keep { current.as_deref() } else { None }).await?;
    auth::audit(&state, Some(&user), "account.sessions_revoked", &user.username, &format!("{n} session(s), keep_current={keep}"), "").await;
    // passkeys are not sessions: listed so the user can remove ones they do not recognise
    Ok(Json(json!({"revoked": n, "passkeys": crate::routes::passkeys::passkey_summary(&state, user.id).await?})))
}

async fn admin_revoke(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    admin_session(&user)?;
    let name: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let name = name.ok_or_else(|| AppError::not_found("No such user."))?;
    let n = revoke_sessions(&state, id, None).await?;
    auth::audit(&state, Some(&user), "security.sessions_revoked", &name, &format!("{n} session(s)"), "").await;
    Ok(Json(json!({"revoked": n})))
}
