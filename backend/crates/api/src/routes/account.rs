//! The caller's own account: password, 2FA, sessions.
use crate::auth::{self, CurrentUser};
use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/account/password", put(password))
        .route("/api/account/totp/setup", post(totp_setup))
        .route("/api/account/totp/enable", post(totp_enable))
        .route("/api/account/totp/disable", post(totp_disable))
        .route("/api/account/sessions", get(sessions))
        .route("/api/account/activity", get(activity))
        .route("/api/account/sessions/{id}", delete(end_session))
        .route("/api/account/tokens", get(tokens).post(create_token))
        .route("/api/account/tokens/{id}", delete(delete_token))
}

#[derive(Deserialize)]
struct PasswordBody {
    current: String,
    new: String,
}

async fn password(State(state): State<AppState>, user: CurrentUser, Json(b): Json<PasswordBody>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?").bind(user.id).fetch_one(&state.db).await?;
    if !crypto::verify_password(&b.current, &hash) {
        return Err(AppError::bad("The current password is wrong."));
    }
    crate::login_security::check_password(&state, &b.new).await?;
    sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?").bind(crypto::hash_password(&b.new)).bind(user.id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "account.password", &user.username, "", "").await;
    // phase 12: passkeys keep working after a password change; list them so the user can remove unknown ones
    Ok(Json(json!({"passkeys": crate::routes::passkeys::passkey_summary(&state, user.id).await?})))
}

async fn totp_setup(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let secret = crate::totp::new_secret();
    // pending until confirmed with a code
    crate::db::set_setting(&state, &format!("totp_pending:{}", user.id), &state.vault.encrypt(&secret)).await?;
    let issuer = crate::db::setting(&state, "panel_name").await.unwrap_or_else(|| "Neximus Cockpit".into());
    Ok(Json(json!({"secret": secret, "otpauth_url": crate::totp::otpauth_url(&secret, &user.username, &issuer)})))
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

async fn totp_enable(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CodeBody>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    let key = format!("totp_pending:{}", user.id);
    let enc = crate::db::setting(&state, &key).await.ok_or_else(|| AppError::bad("Start the setup first."))?;
    let secret = state.vault.decrypt(&enc)?;
    if !crate::totp::verify(&secret, &b.code, crate::util::now()) {
        return Err(AppError::bad("Wrong code. Check the time on your phone."));
    }
    sqlx::query("UPDATE users SET totp_secret = ? WHERE id = ?").bind(&enc).bind(user.id).execute(&state.db).await?;
    sqlx::query("DELETE FROM settings WHERE key = ?").bind(&key).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "account.totp_enabled", &user.username, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn totp_disable(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CodeBody>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    let enc: Option<String> = sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = ?").bind(user.id).fetch_one(&state.db).await?;
    let Some(enc) = enc else { return Ok(StatusCode::NO_CONTENT) };
    if !crate::totp::verify(&state.vault.decrypt(&enc)?, &b.code, crate::util::now()) {
        return Err(AppError::bad("Wrong code."));
    }
    sqlx::query("UPDATE users SET totp_secret = NULL WHERE id = ?").bind(user.id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "account.totp_disabled", &user.username, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn sessions(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let current = headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|p| p.trim().strip_prefix(&format!("{}=", auth::REFRESH_COOKIE)).map(crypto::sha256_hex));
    let rows: Vec<(i64, i64, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT id, created_at, user_agent, ip, token_hash FROM refresh_tokens WHERE user_id = ? AND revoked = 0 AND expires_at > ? ORDER BY created_at DESC",
    )
    .bind(user.id)
    .bind(crate::util::now())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"id": r.0, "created_at": r.1, "user_agent": r.2, "ip": r.3, "current": current.as_deref() == Some(r.4.as_str())}))
        .collect::<Vec<_>>())))
}

async fn end_session(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE id = ? AND user_id = ?").bind(id).bind(user.id).execute(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- personal API tokens (CI / automation)

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: i64,
    name: String,
    prefix: String,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
    last_used_ip: Option<String>,
    created_at: i64,
}

fn token_json(t: &TokenRow) -> Value {
    json!({"id": t.id, "name": t.name, "prefix": t.prefix, "expires_at": t.expires_at, "last_used_at": t.last_used_at, "last_used_ip": t.last_used_ip, "created_at": t.created_at})
}

async fn tokens(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let rows: Vec<TokenRow> = sqlx::query_as("SELECT id, name, prefix, expires_at, last_used_at, last_used_ip, created_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC")
        .bind(user.id)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(Value::Array(rows.iter().map(token_json).collect())))
}

#[derive(Deserialize)]
struct TokenBody {
    name: String,
    #[serde(default)]
    expires_days: Option<i64>,
}

/// A new token: "ck_" + 8 alphanumeric characters (shown in lists) + "_" + 32 random bytes (url-safe base64).
pub fn new_api_token() -> (String, String) {
    let prefix = crypto::password(8);
    let token = format!("{}{prefix}_{}", auth::API_TOKEN_PREFIX, crypto::token(32));
    (prefix, token)
}

async fn create_token(State(state): State<AppState>, user: CurrentUser, Json(b): Json<TokenBody>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let name = b.name.trim();
    if name.is_empty() || name.len() > 60 || name.chars().any(|c| c.is_control()) {
        return Err(AppError::bad("Name: 1-60 characters."));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = ?").bind(user.id).fetch_one(&state.db).await?;
    if count >= 50 {
        return Err(AppError::bad("At most 50 tokens per account."));
    }
    let now = crate::util::now();
    let expires_at = match b.expires_days {
        Some(d) if !(1..=3650).contains(&d) => return Err(AppError::bad("Expiry: 1-3650 days.")),
        Some(d) => Some(now + d * 86400),
        None => None,
    };
    let (prefix, token) = new_api_token();
    let id = sqlx::query("INSERT INTO api_tokens (user_id, name, prefix, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(user.id)
        .bind(name)
        .bind(&prefix)
        .bind(crypto::sha256_hex(&token))
        .bind(expires_at)
        .bind(now)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    auth::audit(&state, Some(&user), "account.token_create", name, &prefix, "").await;
    Ok(Json(json!({"token": token, "id": id, "name": name, "prefix": prefix, "expires_at": expires_at})))
}

async fn delete_token(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    let r = sqlx::query("DELETE FROM api_tokens WHERE id = ? AND user_id = ?").bind(id).bind(user.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(AppError::not_found("Not found."));
    }
    auth::audit(&state, Some(&user), "account.token_delete", &id.to_string(), "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_shape() {
        let (prefix, token) = super::new_api_token();
        assert_eq!(crate::auth::parse_api_token(&token), Some(prefix.as_str()));
        assert!(crate::auth::parse_api_token("ck_short_x").is_none());
        assert!(crate::auth::parse_api_token("eyJhbGciOi.x.y").is_none());
    }
}

/// The caller's own recent actions (dashboard activity stream for tenants).
async fn activity(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    let rows: Vec<(i64, String, Option<String>, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, action, target, detail, ip, created_at FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 30",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"id": r.0, "action": r.1, "target": r.2, "detail": r.3, "ip": r.4, "created_at": r.5}))
        .collect::<Vec<_>>())))
}
