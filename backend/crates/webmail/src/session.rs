//! Session cookies (`wm_sid` + `wm_k`) and the `Auth` extractor.
use crate::crypto;
use crate::error::ApiError;
use crate::state::{now, AppState};
use axum::extract::FromRequestParts;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use std::sync::Arc;

pub const SID: &str = "wm_sid";
pub const KEY: &str = "wm_k";

/// The logged-in mailbox for this request.
#[derive(Clone)]
pub struct Auth {
    /// sha256 of the session cookie (DB key).
    pub sid: String,
    pub email: String,
    pub password: String,
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for h in headers.get_all(COOKIE) {
        let Ok(v) = h.to_str() else { continue };
        for part in v.split(';') {
            if let Some((k, val)) = part.trim().split_once('=') {
                if k == name {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

pub fn set_cookies(headers: &mut HeaderMap, sid: &str, key: &str, max_age: Option<i64>) {
    let age = max_age.map(|s| format!("; Max-Age={s}")).unwrap_or_default();
    for (n, v) in [(SID, sid), (KEY, key)] {
        let c = format!("{n}={v}; Path=/; HttpOnly; Secure; SameSite=Strict{age}");
        headers.append(SET_COOKIE, HeaderValue::from_str(&c).expect("cookie"));
    }
}

pub fn clear_cookies(headers: &mut HeaderMap) {
    for n in [SID, KEY] {
        let c = format!("{n}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
        headers.append(SET_COOKIE, HeaderValue::from_str(&c).expect("cookie"));
    }
}

/// Validates the cookies against the DB and decrypts the mailbox password.
pub async fn load(state: &AppState, headers: &HeaderMap) -> Result<Auth, ApiError> {
    let sid_raw = cookie(headers, SID).and_then(|v| crypto::b64url_decode(&v)).ok_or_else(ApiError::unauthorized)?;
    let key_raw = cookie(headers, KEY).and_then(|v| crypto::b64url_decode(&v)).ok_or_else(ApiError::unauthorized)?;
    if sid_raw.len() != 32 || key_raw.len() != 32 {
        return Err(ApiError::unauthorized());
    }
    let sid = crypto::sha256_hex(&sid_raw);
    type Row = (String, Vec<u8>, Vec<u8>, i64, i64, i64);
    let row: Option<Row> =
        sqlx::query_as("SELECT email, pw_nonce, pw_ct, remember, last_seen, expires_at FROM sessions WHERE id = ?")
            .bind(&sid)
            .fetch_optional(&state.db)
            .await
            .map_err(ApiError::from)?;
    let Some((email, nonce, ct, remember, last_seen, expires_at)) = row else { return Err(ApiError::unauthorized()) };
    let n = now();
    let idle_expired = remember == 0 && n - last_seen > state.cfg.session_idle_minutes * 60;
    if n > expires_at || idle_expired {
        let _ = sqlx::query("DELETE FROM sessions WHERE id = ?").bind(&sid).execute(&state.db).await;
        state.drop_pool(&sid);
        return Err(ApiError::unauthorized());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_raw);
    let password = crypto::open(&key, &nonce, &ct).and_then(|p| String::from_utf8(p).ok()).ok_or_else(ApiError::unauthorized)?;
    if n - last_seen > 60 {
        let _ = sqlx::query("UPDATE sessions SET last_seen = ? WHERE id = ?").bind(n).bind(&sid).execute(&state.db).await;
    }
    Ok(Auth { sid, email, password })
}

impl FromRequestParts<Arc<AppState>> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        load(state, &parts.headers).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("a=1; wm_sid=abc; wm_k=def"));
        assert_eq!(cookie(&h, SID).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, KEY).as_deref(), Some("def"));
        assert_eq!(cookie(&h, "nope"), None);
        let mut out = HeaderMap::new();
        set_cookies(&mut out, "s", "k", Some(60));
        let all: Vec<_> = out.get_all(SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect();
        assert_eq!(all.len(), 2);
        assert!(all[0].contains("HttpOnly") && all[0].contains("Secure") && all[0].contains("SameSite=Strict") && all[0].contains("Max-Age=60"));
    }
}
