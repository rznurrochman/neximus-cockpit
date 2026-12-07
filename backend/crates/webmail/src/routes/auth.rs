//! Login / logout / session info, TOTP and session management.
use super::{client_ip, load_settings, user_agent};
use crate::compose::valid_email;
use crate::crypto;
use crate::error::{ApiError, ApiResult, MailError};
use crate::session::{self, Auth};
use crate::state::{now, AppState};
use crate::totp;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

pub async fn session_json(st: &AppState, auth: &Auth) -> ApiResult<Value> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let thread = imap.has("THREAD=REFERENCES");
    let idle = imap.has("IDLE");
    let quota = imap.quota().await;
    drop(imap);
    let name: Option<(String,)> = sqlx::query_as("SELECT name FROM identities WHERE owner = ? ORDER BY is_default DESC, id LIMIT 1")
        .bind(&auth.email)
        .fetch_optional(&st.db)
        .await?;
    Ok(json!({
        "email": auth.email,
        "name": name.map(|n| n.0).unwrap_or_default(),
        "capabilities": {"sieve": st.sieve_available().await, "thread": thread, "idle": idle},
        "settings": load_settings(&st.db, &auth.email).await?,
        "quota": quota.map(|(used, limit)| json!({"used_kb": used, "limit_kb": limit})),
    }))
}

pub async fn session(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    Ok(Json(session_json(&st, &auth).await?))
}

#[derive(Deserialize)]
pub struct LoginReq {
    email: String,
    password: String,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    remember: bool,
}

async fn totp_row(st: &AppState, owner: &str) -> ApiResult<Option<(String, bool, i64)>> {
    let row: Option<(Vec<u8>, Vec<u8>, i64, i64)> = sqlx::query_as("SELECT nonce, secret_ct, enabled, last_step FROM totp WHERE owner = ?")
        .bind(owner)
        .fetch_optional(&st.db)
        .await?;
    Ok(row.and_then(|(n, c, en, last)| {
        let secret = crypto::open(&st.server_key, &n, &c).and_then(|s| String::from_utf8(s).ok())?;
        Some((secret, en != 0, last))
    }))
}

pub async fn login(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> ApiResult<Response> {
    let email = req.email.trim().to_lowercase();
    if !valid_email(&email) || req.password.is_empty() || req.password.len() > 1024 {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Wrong email address or password."));
    }
    let ip = client_ip(&headers, peer);
    let keys = vec![format!("ip:{ip}"), format!("acct:{email}")];
    if st.throttled(&keys) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many failed attempts. Try again in 15 minutes."));
    }
    let imap = match st.connect_login(&email, &req.password).await {
        Ok(i) => i,
        Err(e) if matches!(e.downcast_ref::<MailError>(), Some(MailError::Auth)) => {
            st.record_failure(&keys);
            tracing::warn!("webmail auth failed user={email} ip={ip}");
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Wrong email address or password."));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some((secret, true, last_step)) = totp_row(&st, &email).await? {
        let code = req.totp.as_deref().unwrap_or_default().trim().to_string();
        if code.is_empty() {
            imap.logout().await;
            return Err(ApiError::new(StatusCode::PRECONDITION_REQUIRED, "Enter the code from your authenticator app.").with("totp_required", json!(true)));
        }
        match totp::matching_step(&secret, &code, now()) {
            Some(step) if step > last_step => {
                sqlx::query("UPDATE totp SET last_step = ? WHERE owner = ?").bind(step).bind(&email).execute(&st.db).await?;
            }
            _ => {
                imap.logout().await;
                st.record_failure(&keys);
                tracing::warn!("webmail auth failed user={email} ip={ip}");
                return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Wrong code.").with("totp_required", json!(true)));
            }
        }
    }
    st.clear_failures(&keys);
    let sid_raw = crypto::random_bytes(32);
    let key = crypto::random_key();
    let (nonce, ct) = crypto::seal(&key, req.password.as_bytes());
    let sid = crypto::sha256_hex(&sid_raw);
    let n = now();
    let lifetime = if req.remember { st.cfg.remember_days * 86400 } else { 30 * 86400 };
    sqlx::query(
        "INSERT INTO sessions (id, email, pw_nonce, pw_ct, remember, ip, user_agent, created_at, last_seen, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&sid)
    .bind(&email)
    .bind(nonce)
    .bind(ct)
    .bind(req.remember as i64)
    .bind(&ip)
    .bind(user_agent(&headers))
    .bind(n)
    .bind(n)
    .bind(n + lifetime)
    .execute(&st.db)
    .await?;
    // Keep the already logged-in connection for this session.
    {
        let mut g = st.imap_slot(&sid).lock_owned().await;
        *g = Some(imap);
    }
    tracing::info!("webmail login user={email} ip={ip}");
    let auth = Auth { sid, email, password: req.password };
    let body = session_json(&st, &auth).await?;
    let mut resp = Json(body).into_response();
    session::set_cookies(resp.headers_mut(), &crypto::b64url(&sid_raw), &crypto::b64url(&key), req.remember.then_some(lifetime));
    Ok(resp)
}

pub async fn logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult<Response> {
    if let Ok(auth) = session::load(&st, &headers).await {
        sqlx::query("DELETE FROM sessions WHERE id = ?").bind(&auth.sid).execute(&st.db).await?;
        st.drop_pool(&auth.sid);
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    session::clear_cookies(resp.headers_mut());
    Ok(resp)
}

// ---- TOTP ----

pub async fn totp_status(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    let enabled = totp_row(&st, &auth.email).await?.map(|(_, e, _)| e).unwrap_or(false);
    Ok(Json(json!({"enabled": enabled})))
}

pub async fn totp_setup(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    if let Some((_, true, _)) = totp_row(&st, &auth.email).await? {
        return Err(ApiError::conflict("Two-factor login is already on. Turn it off first."));
    }
    let secret = totp::new_secret();
    let (nonce, ct) = crypto::seal(&st.server_key, secret.as_bytes());
    sqlx::query("INSERT INTO totp (owner, nonce, secret_ct, enabled, last_step) VALUES (?, ?, ?, 0, 0) ON CONFLICT(owner) DO UPDATE SET nonce = excluded.nonce, secret_ct = excluded.secret_ct, enabled = 0, last_step = 0")
        .bind(&auth.email)
        .bind(nonce)
        .bind(ct)
        .execute(&st.db)
        .await?;
    Ok(Json(json!({"secret": secret, "otpauth_url": totp::otpauth_url(&secret, &auth.email, "Webmail")})))
}

#[derive(Deserialize)]
pub struct CodeReq {
    code: String,
}

pub async fn totp_enable(State(st): State<Arc<AppState>>, auth: Auth, Json(req): Json<CodeReq>) -> ApiResult<Json<Value>> {
    let Some((secret, enabled, _)) = totp_row(&st, &auth.email).await? else { return Err(ApiError::bad("Start the setup first.")) };
    if enabled {
        return Ok(Json(json!({"enabled": true})));
    }
    let Some(step) = totp::matching_step(&secret, &req.code, now()) else { return Err(ApiError::bad("Wrong code.")) };
    sqlx::query("UPDATE totp SET enabled = 1, last_step = ? WHERE owner = ?").bind(step).bind(&auth.email).execute(&st.db).await?;
    Ok(Json(json!({"enabled": true})))
}

pub async fn totp_disable(State(st): State<Arc<AppState>>, auth: Auth, Json(req): Json<CodeReq>) -> ApiResult<Json<Value>> {
    let Some((secret, true, _)) = totp_row(&st, &auth.email).await? else { return Ok(Json(json!({"enabled": false}))) };
    if totp::matching_step(&secret, &req.code, now()).is_none() {
        return Err(ApiError::bad("Wrong code."));
    }
    sqlx::query("DELETE FROM totp WHERE owner = ?").bind(&auth.email).execute(&st.db).await?;
    Ok(Json(json!({"enabled": false})))
}

// ---- sessions ----

pub async fn sessions(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    type SessionRow = (String, Option<String>, Option<String>, i64, i64);
    let rows: Vec<SessionRow> =
        sqlx::query_as("SELECT id, ip, user_agent, created_at, last_seen FROM sessions WHERE email = ? ORDER BY last_seen DESC")
            .bind(&auth.email)
            .fetch_all(&st.db)
            .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|(id, ip, ua, created, seen)| {
                json!({"id": &id[..16], "current": id == auth.sid, "ip": ip, "user_agent": ua, "created_at": created, "last_seen": seen})
            })
            .collect(),
    )))
}

pub async fn remove_session(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    if id.len() != 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::not_found("Session not found."));
    }
    let rows: Vec<(String,)> = sqlx::query_as("SELECT id FROM sessions WHERE email = ? AND substr(id, 1, 16) = ?")
        .bind(&auth.email)
        .bind(&id)
        .fetch_all(&st.db)
        .await?;
    if rows.is_empty() {
        return Err(ApiError::not_found("Session not found."));
    }
    for (full,) in rows {
        sqlx::query("DELETE FROM sessions WHERE id = ?").bind(&full).execute(&st.db).await?;
        st.drop_pool(&full);
    }
    Ok(Json(json!({"ok": true})))
}
