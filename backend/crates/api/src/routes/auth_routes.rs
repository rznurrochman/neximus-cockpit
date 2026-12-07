//! Login, refresh, logout, me.
use crate::auth::{self, CurrentUser, REFRESH_COOKIE};
use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/refresh", post(refresh))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        // phase 12: unauthenticated endpoints take small bodies only
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    totp: Option<String>,
}

pub(crate) fn cookie(state: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if state.cfg.secure_cookies { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{REFRESH_COOKIE}={value}; Path=/api/auth; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")).expect("cookie")
}

fn read_cookie(headers: &HeaderMap) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == REFRESH_COOKIE).then(|| v.to_string())
    })
}

/// The user as the SPA sees it.
pub async fn user_json(state: &AppState, id: i64) -> AppResult<Value> {
    let row: (i64, String, Option<String>, String, bool, Option<String>, i64, Option<i64>) =
        sqlx::query_as("SELECT id, username, email, role, active, totp_secret, created_at, last_login_at FROM users WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    let perms = if row.3 == "admin" { auth::Permissions::all() } else { auth::load_permissions(state, id).await? };
    Ok(json!({
        "id": row.0, "username": row.1, "email": row.2, "role": row.3, "active": row.4,
        "totp_enabled": row.5.is_some(), "created_at": row.6, "last_login_at": row.7, "permissions": perms,
    }))
}

pub(crate) async fn new_session(state: &AppState, user_id: i64, headers: &HeaderMap, ip: &str) -> AppResult<String> {
    let token = crypto::token(32);
    let now = crate::util::now();
    // session lifetime from the login policy (default 14 days = REFRESH_TTL)
    let ttl = crate::login_security::policy(state).await.session_ttl_secs();
    let ua: String = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(200).collect();
    sqlx::query("INSERT INTO refresh_tokens (user_id, token_hash, expires_at, created_at, user_agent, ip) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(crypto::sha256_hex(&token))
        .bind(now + ttl)
        .bind(now)
        .bind(ua)
        .bind(ip)
        .execute(&state.db)
        .await?;
    Ok(token)
}

async fn login(State(state): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<LoginBody>) -> AppResult<Response> {
    let ip = auth::client_ip(&headers, Some(peer));
    let uname = b.username.trim().to_ascii_lowercase();
    if !state.limiter.hit(&format!("ip:{ip}"), 10, Duration::from_secs(900)) || !state.limiter.hit(&format!("user:{uname}"), 10, Duration::from_secs(900)) {
        auth::audit(&state, None, "auth.rate_limited", &uname, "", &ip).await;
        return Err(AppError::too_many("Too many attempts. Try again in 15 minutes."));
    }
    let row: Option<(i64, String, String, bool, Option<String>)> =
        sqlx::query_as("SELECT id, password_hash, role, active, totp_secret FROM users WHERE username = ?").bind(&uname).fetch_optional(&state.db).await?;
    // same work whether the user exists or not
    let ok = match &row {
        Some((_, hash, _, _, _)) => crypto::verify_password(&b.password, hash),
        None => {
            static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let _ = crypto::verify_password(&b.password, DUMMY.get_or_init(|| crypto::hash_password("not-a-real-password")));
            false
        }
    };
    let Some((id, _, role, active, totp)) = row.filter(|_| ok) else {
        tracing::warn!("cockpit: login failed ip={ip} user={uname}");
        auth::audit(&state, None, "auth.login_failed", &uname, "", &ip).await;
        return Err(AppError::unauthorized("Wrong username or password."));
    };
    if !active {
        return Err(AppError::unauthorized("This account is disabled."));
    }
    // second factor: TOTP when set up; passkeys too, and passkeys alone when the policy requires 2FA
    let pol = crate::login_security::policy(&state).await;
    let passkeys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?").bind(id).fetch_one(&state.db).await?;
    let need_second = totp.is_some() || (passkeys > 0 && pol.requires_2fa(role == "admin"));
    let mut method = "password";
    if need_second {
        let code = b.totp.as_deref().map(str::trim).filter(|c| !c.is_empty());
        match (&totp, code) {
            (Some(enc), Some(code)) => {
                let secret = state.vault.decrypt(enc).map_err(|e| AppError::internal(e.to_string()))?;
                if !crate::totp::verify(&secret, code, crate::util::now()) {
                    tracing::warn!("cockpit: login failed ip={ip} user={uname}");
                    auth::audit(&state, None, "auth.totp_failed", &uname, "", &ip).await;
                    return Ok(second_factor_answer(&state, &headers, id, totp.is_some(), passkeys > 0, "Wrong authenticator code.").await?);
                }
                method = "totp";
            }
            _ => {
                let msg = if totp.is_some() { "Enter the code from your authenticator app." } else { "Confirm with your passkey." };
                return Ok(second_factor_answer(&state, &headers, id, totp.is_some(), passkeys > 0, msg).await?);
            }
        }
    }
    state.limiter.reset(&format!("user:{uname}"));
    crate::login_security::complete_login(&state, id, method, &headers, &ip).await
}

/// 401 asking for the second factor; with passkeys on this host, a single-use ticket for the passkey endpoints.
async fn second_factor_answer(state: &AppState, headers: &HeaderMap, user_id: i64, has_totp: bool, has_passkeys: bool, msg: &str) -> AppResult<Response> {
    let mut methods = Vec::new();
    if has_totp {
        methods.push("totp");
    }
    let mut ticket = None;
    if has_passkeys {
        if let Ok((rp_id, origin)) = crate::routes::passkeys::rp(state, headers).await {
            ticket = Some(crate::routes::passkeys::new_ticket(state, user_id, &rp_id, &origin).await?);
            methods.push("passkey");
        }
    }
    if methods.is_empty() {
        return Err(AppError::forbidden("This account needs a passkey to log in, and passkeys only work on the panel's domain name. Open the panel through its domain."));
    }
    Ok((StatusCode::UNAUTHORIZED, Json(json!({"error": msg, "totp_required": has_totp, "second_factor_required": true, "methods": methods, "login_ticket": ticket}))).into_response())
}

async fn refresh(State(state): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> AppResult<Response> {
    let token = read_cookie(&headers).ok_or_else(|| AppError::unauthorized("Log in first."))?;
    let hash = crypto::sha256_hex(&token);
    let row: Option<(i64, i64, i64, bool)> = sqlx::query_as("SELECT id, user_id, expires_at, revoked FROM refresh_tokens WHERE token_hash = ?").bind(&hash).fetch_optional(&state.db).await?;
    let Some((rid, user_id, expires, revoked)) = row else { return Err(AppError::unauthorized("Your session expired. Log in again.")) };
    if revoked {
        // a rotated token used again: someone copied it. End every session of that user.
        sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?").bind(user_id).execute(&state.db).await?;
        return Err(AppError::unauthorized("Your session was ended for safety. Log in again."));
    }
    if expires < crate::util::now() {
        return Err(AppError::unauthorized("Your session expired. Log in again."));
    }
    let cu = auth::load_user(&state, user_id).await?;
    let ip = auth::client_ip(&headers, Some(peer));
    if !crate::login_security::ip_allowed(&state, user_id, &ip).await {
        return Err(AppError::forbidden(format!("Access from {ip} is not allowed for this account (panel IP allowlist).")));
    }
    sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE id = ?").bind(rid).execute(&state.db).await?;
    let rt = new_session(&state, user_id, &headers, &ip).await?;
    let access = auth::issue_access(&state, user_id, &cu.username, &cu.role)?;
    let user = user_json(&state, user_id).await?;
    let setup = crate::login_security::must_set_up_2fa(&state, user_id, cu.is_admin()).await?;
    let ttl = crate::login_security::policy(&state).await.session_ttl_secs();
    let mut res = Json(json!({"access_token": access, "expires_in": auth::ACCESS_TTL, "user": user, "setup_2fa_required": setup})).into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie(&state, &rt, ttl));
    Ok(res)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(token) = read_cookie(&headers) {
        sqlx::query("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?").bind(crypto::sha256_hex(&token)).execute(&state.db).await?;
    }
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut().insert(header::SET_COOKIE, cookie(&state, "", 0));
    Ok(res)
}

async fn me(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    let view_as = match user.viewed_by {
        Some(a) => json!({"admin_id": a, "admin": crate::usage::username(&state, a).await.unwrap_or_default(), "read_only": true}),
        None => Value::Null,
    };
    Ok(Json(json!({"user": user_json(&state, user.id).await?, "usage": crate::usage::usage(&state, user.id).await?, "view_as": view_as})))
}
