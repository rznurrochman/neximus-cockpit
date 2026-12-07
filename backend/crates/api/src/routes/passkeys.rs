//! Passkeys (WebAuthn): registration on the account page, passwordless login, passkey as the second factor.
//! Verification is in crate::webauthn; challenges live 5 minutes in `webauthn_challenges` and are single use.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::webauthn::{self, b64, unb64, PublicKey};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;

pub const CHALLENGE_TTL: i64 = 300;
pub const MAX_PASSKEYS: i64 = 20;
const TRANSPORTS: &[&str] = &["usb", "nfc", "ble", "internal", "hybrid", "smart-card"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/methods", get(methods))
        .route("/api/auth/passkey/start", post(login_start))
        .route("/api/auth/passkey/finish", post(login_finish))
        .route("/api/account/passkeys", get(list))
        .route("/api/account/passkeys/register/start", post(register_start))
        .route("/api/account/passkeys/register/finish", post(register_finish))
        .route("/api/account/passkeys/{id}", patch(rename).delete(remove))
        // WebAuthn payloads are a few KB
        .layer(DefaultBodyLimit::max(64 * 1024))
}

fn host(headers: &HeaderMap) -> &str {
    headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// RP ID and origin for this request: only the configured panel domain (Settings → Panel domain) — never whatever
/// Host a client sends; `localhost` in development (no Secure cookies).
pub async fn rp(state: &AppState, headers: &HeaderMap) -> Result<(String, String), String> {
    let (name, origin) = webauthn::rp_for_host(host(headers), state.cfg.secure_cookies)?;
    if name == "localhost" && !state.cfg.secure_cookies {
        return Ok((name, origin));
    }
    let domain = crate::db::setting(state, "panel_domain").await.unwrap_or_default().trim().to_ascii_lowercase();
    if domain.is_empty() {
        return Err("Passkeys need the panel's own domain: set it under Settings → Panel domain, then open the panel there.".into());
    }
    if name != domain {
        return Err(format!("Passkeys only work on the panel's domain {domain}. Open the panel there."));
    }
    Ok((name, origin))
}

/// The WebAuthn user handle: stable per user, reveals nothing (HMAC of the id with the panel key).
pub fn user_handle(state: &AppState, user_id: i64) -> Vec<u8> {
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&state.jwt_key).expect("hmac key");
    m.update(format!("cockpit-webauthn-user:{user_id}").as_bytes());
    m.finalize().into_bytes()[..16].to_vec()
}

struct Challenge {
    kind: String,
    user_id: Option<i64>,
    challenge: String,
    rp_id: String,
    origin: String,
    data: Value,
}

async fn put_challenge(state: &AppState, kind: &str, user_id: Option<i64>, challenge: &str, rp_id: &str, origin: &str, data: Value) -> AppResult<String> {
    let now = crate::util::now();
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at < ?").bind(now).execute(&state.db).await?;
    let id = crate::crypto::token(24);
    sqlx::query("INSERT INTO webauthn_challenges (id, kind, user_id, challenge, rp_id, origin, data, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(kind)
        .bind(user_id)
        .bind(challenge)
        .bind(rp_id)
        .bind(origin)
        .bind(data.to_string())
        .bind(now + CHALLENGE_TTL)
        .execute(&state.db)
        .await?;
    Ok(id)
}

/// Fetch and delete (single use); None when unknown, expired or of another kind.
async fn take_challenge(state: &AppState, id: &str, kind: &str) -> AppResult<Option<Challenge>> {
    type Row = (String, Option<i64>, String, String, String, String, i64);
    // one statement: two concurrent requests can never both get the same challenge
    let row: Option<Row> = sqlx::query_as("DELETE FROM webauthn_challenges WHERE id = ? RETURNING kind, user_id, challenge, rp_id, origin, data, expires_at")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    Ok(row.filter(|r| r.0 == kind && r.6 >= crate::util::now()).map(|r| Challenge {
        kind: r.0,
        user_id: r.1,
        challenge: r.2,
        rp_id: r.3,
        origin: r.4,
        data: serde_json::from_str(&r.5).unwrap_or(Value::Null),
    }))
}

/// A second-factor ticket after a correct password (used by POST /api/auth/login).
pub async fn new_ticket(state: &AppState, user_id: i64, rp_id: &str, origin: &str) -> AppResult<String> {
    put_challenge(state, "ticket", Some(user_id), "", rp_id, origin, json!({})).await
}

// ---------------------------------------------------------------- public

async fn methods(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let r = rp(&state, &headers).await;
    Json(json!({"passkeys": {"available": r.is_ok(), "rp_id": r.as_ref().ok().map(|x| x.0.clone()), "reason": r.err()}}))
}

#[derive(Deserialize, Default)]
struct LoginStart {
    #[serde(default)]
    login_ticket: Option<String>,
}

async fn login_start(State(state): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Option<Json<LoginStart>>) -> AppResult<Json<Value>> {
    let ip = auth::client_ip(&headers, Some(peer));
    if !state.limiter.hit(&format!("pkstart:{ip}"), 30, Duration::from_secs(900)) {
        return Err(AppError::too_many("Too many attempts. Try again in 15 minutes."));
    }
    let (rp_id, origin) = rp(&state, &headers).await.map_err(AppError::conflict)?;
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let challenge = crate::crypto::token(32);
    match b.login_ticket.as_deref().filter(|t| !t.is_empty()) {
        None => {
            let id = put_challenge(&state, "login", None, &challenge, &rp_id, &origin, json!({"uv": true})).await?;
            Ok(Json(json!({"challenge_id": id, "mode": "passwordless", "options": webauthn::request_options(&rp_id, &challenge, &[], true)})))
        }
        Some(t) => {
            let ticket = take_challenge(&state, t, "ticket").await?.ok_or_else(|| AppError::unauthorized("The login step expired. Enter your password again."))?;
            if ticket.rp_id != rp_id || ticket.origin != origin {
                return Err(AppError::unauthorized("The login step expired. Enter your password again."));
            }
            let user_id = ticket.user_id.ok_or_else(|| AppError::unauthorized("The login step expired. Enter your password again."))?;
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT credential_id, transports FROM passkeys WHERE user_id = ? AND rp_id = ?").bind(user_id).bind(&rp_id).fetch_all(&state.db).await?;
            if rows.is_empty() {
                return Err(AppError::conflict("This account has no passkey for this address."));
            }
            let allow: Vec<(String, Vec<String>)> = rows.into_iter().map(|(id, t)| (id, serde_json::from_str(&t).unwrap_or_default())).collect();
            let id = put_challenge(&state, "login", Some(user_id), &challenge, &rp_id, &origin, json!({"uv": false})).await?;
            Ok(Json(json!({"challenge_id": id, "mode": "second_factor", "options": webauthn::request_options(&rp_id, &challenge, &allow, false)})))
        }
    }
}

#[derive(Deserialize)]
struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(default, rename = "userHandle")]
    user_handle: Option<String>,
}

#[derive(Deserialize)]
struct AssertionCredential {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "rawId")]
    raw_id: Option<String>,
    response: AssertionResponse,
}

#[derive(Deserialize)]
struct LoginFinish {
    challenge_id: String,
    credential: AssertionCredential,
}

async fn login_finish(State(state): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<LoginFinish>) -> AppResult<Response> {
    let ip = auth::client_ip(&headers, Some(peer));
    if !state.limiter.hit(&format!("ip:{ip}"), 10, Duration::from_secs(900)) {
        auth::audit(&state, None, "auth.rate_limited", "", "passkey", &ip).await;
        return Err(AppError::too_many("Too many attempts. Try again in 15 minutes."));
    }
    let fail = |msg: &str| AppError::unauthorized(msg.to_string());
    let ch = take_challenge(&state, &b.challenge_id, "login").await?.ok_or_else(|| fail("The passkey request expired. Try again."))?;
    let raw_id = b.credential.raw_id.as_deref().unwrap_or(&b.credential.id);
    let cred_id = b64(&unb64(raw_id).map_err(|e| fail(&e))?);
    let row: Option<(i64, i64, String, i64, String)> = sqlx::query_as(
        "SELECT p.id, p.user_id, p.public_key, p.sign_count, u.username FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.credential_id = ? AND p.rp_id = ?",
    )
    .bind(&cred_id)
    .bind(&ch.rp_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((pk_id, user_id, key_json, count, username)) = row else {
        auth::audit(&state, None, "auth.passkey_failed", "", "unknown passkey", &ip).await;
        return Err(fail("This passkey is not registered on this panel. Log in with your password."));
    };
    let result = verify_login(&state, &ch, &b.credential.response, user_id, &key_json, count);
    let a = match result {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!("cockpit: passkey login failed ip={ip} user={username}: {e}");
            auth::audit(&state, None, "auth.passkey_failed", &username, &e, &ip).await;
            return Err(fail(&e));
        }
    };
    sqlx::query("UPDATE passkeys SET sign_count = MAX(sign_count, ?), last_used_at = ?, backed_up = ? WHERE id = ?")
        .bind(i64::from(a.sign_count))
        .bind(crate::util::now())
        .bind(a.backed_up)
        .bind(pk_id)
        .execute(&state.db)
        .await?;
    state.limiter.reset(&format!("user:{username}"));
    crate::login_security::complete_login(&state, user_id, "passkey", &headers, &ip).await
}

fn verify_login(state: &AppState, ch: &Challenge, r: &AssertionResponse, user_id: i64, key_json: &str, count: i64) -> Result<webauthn::Assertion, String> {
    debug_assert_eq!(ch.kind, "login");
    if let Some(expected) = ch.user_id {
        if expected != user_id {
            return Err("This passkey belongs to another account.".into());
        }
    }
    if let Some(h) = r.user_handle.as_deref().filter(|h| !h.is_empty()) {
        if unb64(h)? != user_handle(state, user_id) {
            return Err("The passkey's user does not match.".into());
        }
    }
    let key = PublicKey::from_json(key_json)?;
    let uv = ch.data.get("uv").and_then(Value::as_bool).unwrap_or(true);
    webauthn::finish_assertion(
        &unb64(&r.client_data_json)?,
        &unb64(&r.authenticator_data)?,
        &unb64(&r.signature)?,
        &key,
        u32::try_from(count).unwrap_or(0),
        &ch.challenge,
        &ch.origin,
        &ch.rp_id,
        uv,
    )
}

// ---------------------------------------------------------------- account

fn item(r: &PasskeyRow) -> Value {
    json!({
        "id": r.id, "name": r.name, "rp_id": r.rp_id, "created_at": r.created_at, "last_used_at": r.last_used_at,
        "backup_eligible": r.backup_eligible, "backed_up": r.backed_up,
        "transports": serde_json::from_str::<Value>(&r.transports).unwrap_or(json!([])),
    })
}

#[derive(sqlx::FromRow)]
struct PasskeyRow {
    id: i64,
    name: String,
    rp_id: String,
    transports: String,
    backup_eligible: bool,
    backed_up: bool,
    created_at: i64,
    last_used_at: Option<i64>,
}

const COLS: &str = "id, name, rp_id, transports, backup_eligible, backed_up, created_at, last_used_at";

async fn list(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let r = rp(&state, &headers).await;
    let rows: Vec<PasskeyRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM passkeys WHERE user_id = ? ORDER BY created_at"))).bind(user.id).fetch_all(&state.db).await?;
    Ok(Json(json!({
        "available": r.is_ok(), "rp_id": r.as_ref().ok().map(|x| x.0.clone()), "reason": r.err(),
        "items": rows.iter().map(item).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize, Default)]
struct RegisterStart {
    #[serde(default)]
    name: Option<String>,
    /// re-authentication: the account password, or a current TOTP code
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

/// Adding a sign-in method needs proof of the account's secrets right now, not just a (possibly stolen) session.
async fn reauthenticate(state: &AppState, user: &CurrentUser, ip: &str, password: Option<&str>, totp: Option<&str>) -> AppResult<()> {
    if !state.limiter.hit(&format!("reauth:{}", user.id), 10, Duration::from_secs(900)) {
        return Err(AppError::too_many("Too many attempts. Try again in 15 minutes."));
    }
    let (hash, totp_secret): (String, Option<String>) = sqlx::query_as("SELECT password_hash, totp_secret FROM users WHERE id = ?").bind(user.id).fetch_one(&state.db).await?;
    let ok = match (password.filter(|p| !p.is_empty()), totp.map(str::trim).filter(|c| !c.is_empty()), totp_secret) {
        (Some(pw), _, _) => crate::crypto::verify_password(pw, &hash),
        (None, Some(code), Some(enc)) => crate::totp::verify(&state.vault.decrypt(&enc)?, code, crate::util::now()),
        _ => return Err(AppError::bad("Confirm with your password (or authenticator code) to add a passkey.")),
    };
    if !ok {
        auth::audit(state, Some(user), "account.reauth_failed", &user.username, "passkey registration", ip).await;
        return Err(AppError::bad("The password or code is wrong."));
    }
    Ok(())
}

async fn register_start(
    State(state): State<AppState>,
    user: CurrentUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<RegisterStart>>,
) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let ip = auth::client_ip(&headers, Some(peer));
    if !state.limiter.hit(&format!("pkreg:{ip}"), 30, Duration::from_secs(900)) {
        return Err(AppError::too_many("Too many attempts. Try again in 15 minutes."));
    }
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let (rp_id, origin) = rp(&state, &headers).await.map_err(AppError::conflict)?;
    reauthenticate(&state, &user, &ip, b.password.as_deref(), b.totp.as_deref()).await?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?").bind(user.id).fetch_one(&state.db).await?;
    if n >= MAX_PASSKEYS {
        return Err(AppError::bad(format!("At most {MAX_PASSKEYS} passkeys per account.")));
    }
    let exclude: Vec<String> = sqlx::query_scalar("SELECT credential_id FROM passkeys WHERE user_id = ? AND rp_id = ?").bind(user.id).bind(&rp_id).fetch_all(&state.db).await?;
    let challenge = crate::crypto::token(32);
    let name = b.name.unwrap_or_default();
    let id = put_challenge(&state, "register", Some(user.id), &challenge, &rp_id, &origin, json!({"name": name})).await?;
    let rp_name = crate::db::setting(&state, "panel_name").await.filter(|s| !s.is_empty()).unwrap_or_else(|| "Neximus Cockpit".into());
    let options = webauthn::creation_options(&rp_id, &rp_name, &user_handle(&state, user.id), &user.username, &challenge, &exclude);
    Ok(Json(json!({"challenge_id": id, "options": options})))
}

#[derive(Deserialize)]
struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
    #[serde(default)]
    transports: Vec<String>,
}

#[derive(Deserialize)]
struct AttestationCredential {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "rawId")]
    raw_id: Option<String>,
    response: AttestationResponse,
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: String,
    #[serde(default)]
    name: Option<String>,
    credential: AttestationCredential,
}

fn clean_name(n: Option<&str>) -> AppResult<String> {
    let n: String = n.unwrap_or("").trim().chars().filter(|c| !c.is_control()).collect();
    if n.chars().count() > 60 {
        return Err(AppError::bad("Name: at most 60 characters."));
    }
    Ok(if n.is_empty() { "Passkey".into() } else { n })
}

async fn register_finish(State(state): State<AppState>, user: CurrentUser, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(b): Json<RegisterFinish>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let ch = take_challenge(&state, &b.challenge_id, "register").await?.ok_or_else(|| AppError::bad("The passkey setup expired. Start again."))?;
    if ch.user_id != Some(user.id) {
        return Err(AppError::bad("The passkey setup expired. Start again."));
    }
    let r = &b.credential.response;
    let cred = webauthn::finish_registration(&unb64(&r.client_data_json).map_err(AppError::bad)?, &unb64(&r.attestation_object).map_err(AppError::bad)?, &ch.challenge, &ch.origin, &ch.rp_id)
        .map_err(AppError::bad)?;
    let raw = unb64(b.credential.raw_id.as_deref().unwrap_or(&b.credential.id)).map_err(AppError::bad)?;
    if raw != cred.id {
        return Err(AppError::bad("The credential id does not match the authenticator data."));
    }
    let name = clean_name(b.name.as_deref().or(ch.data.get("name").and_then(Value::as_str)))?;
    let transports: Vec<&str> = r.transports.iter().map(String::as_str).filter(|t| TRANSPORTS.contains(t)).collect();
    let now = crate::util::now();
    let id = sqlx::query(
        "INSERT INTO passkeys (user_id, name, credential_id, public_key, alg, rp_id, sign_count, transports, aaguid, backup_eligible, backed_up, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user.id)
    .bind(&name)
    .bind(b64(&cred.id))
    .bind(cred.key.to_json())
    .bind(cred.key.alg())
    .bind(&ch.rp_id)
    .bind(i64::from(cred.sign_count))
    .bind(json!(transports).to_string())
    .bind(hex::encode(&cred.aaguid))
    .bind(cred.backup_eligible)
    .bind(cred.backed_up)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => AppError::conflict("This passkey is already registered."),
        _ => AppError::from(e),
    })?
    .last_insert_rowid();
    let ip = auth::client_ip(&headers, Some(peer));
    auth::audit(&state, Some(&user), "account.passkey_add", &name, &ch.rp_id, &ip).await;
    let device = crate::login_security::device_label(headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(""));
    crate::notify::send(&state, "passkey_added", &format!("Passkey baru untuk {}", user.username), &format!("Nama: {name}\nDomain: {}\nPerangkat: {device}\nIP: {ip}", ch.rp_id)).await;
    let row: PasskeyRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM passkeys WHERE id = ?"))).bind(id).fetch_one(&state.db).await?;
    Ok(Json(item(&row)))
}

#[derive(Deserialize)]
struct RenameBody {
    name: String,
}

async fn rename(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<RenameBody>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let name = clean_name(Some(&b.name))?;
    let r = sqlx::query("UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?").bind(&name).bind(id).bind(user.id).execute(&state.db).await?;
    if r.rows_affected() == 0 {
        return Err(AppError::not_found("Not found."));
    }
    let row: PasskeyRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM passkeys WHERE id = ?"))).bind(id).fetch_one(&state.db).await?;
    Ok(Json(item(&row)))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.refuse_token()?;
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM passkeys WHERE id = ? AND user_id = ?").bind(id).bind(user.id).fetch_optional(&state.db).await?;
    let name = name.ok_or_else(|| AppError::not_found("Not found."))?;
    let (totp, _) = crate::login_security::has_second_factor(&state, user.id).await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?").bind(user.id).fetch_one(&state.db).await?;
    if !totp && count <= 1 && crate::login_security::policy(&state).await.requires_2fa(user.is_admin()) {
        return Err(AppError::conflict("Two-factor authentication is required for your account: set up an authenticator app before removing your last passkey."));
    }
    sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?").bind(id).bind(user.id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "account.passkey_remove", &name, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Short list shown after "log out everywhere" and password changes (passkeys stay; the user decides).
pub async fn passkey_summary(state: &AppState, user_id: i64) -> AppResult<Value> {
    let rows: Vec<(i64, String, String, Option<i64>)> =
        sqlx::query_as("SELECT id, name, rp_id, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(user_id).fetch_all(&state.db).await?;
    Ok(json!(rows.iter().map(|r| json!({"id": r.0, "name": r.1, "rp_id": r.2, "last_used_at": r.3})).collect::<Vec<_>>()))
}
