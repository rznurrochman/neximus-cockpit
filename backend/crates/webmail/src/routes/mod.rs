//! HTTP API (`/api`) and the SPA.
mod auth;
mod compose;
mod contacts;
mod events;
mod filters;
mod folders;
mod messages;
mod prefs;

use crate::error::ApiError;
use crate::spa;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{header, HeaderMap, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub use contacts::import_cards as contacts_import;
pub use prefs::load_settings;

pub fn router(state: Arc<AppState>) -> Router {
    let upload_limit = state.cfg.max_upload_bytes() as usize + 1024 * 1024;
    let api = Router::new()
        .route("/session", get(auth::session))
        .route("/login", post(auth::login))
        .route("/logout", post(auth::logout))
        .route("/folders", get(folders::list).post(folders::create).patch(folders::rename).delete(folders::remove))
        .route("/folders/empty", post(folders::empty))
        .route("/messages", get(messages::list))
        .route("/messages/flags", post(messages::flags))
        .route("/messages/move", post(messages::move_))
        .route("/messages/copy", post(messages::copy))
        .route("/messages/delete", post(messages::delete))
        .route("/messages/spam", post(messages::spam))
        .route("/messages/allow-images", post(messages::allow_images))
        .route("/messages/{uid}", get(messages::get_one))
        .route("/messages/{uid}/raw", get(messages::raw))
        .route("/messages/{uid}/attachments/{part}", get(messages::attachment))
        .route("/uploads", post(compose::upload).layer(DefaultBodyLimit::max(upload_limit)))
        .route("/drafts", post(compose::save_draft).layer(DefaultBodyLimit::max(upload_limit)))
        .route("/send", post(compose::send).layer(DefaultBodyLimit::max(upload_limit)))
        .route("/events", get(events::events))
        .route("/contacts", get(contacts::list).post(contacts::create))
        .route("/contacts/suggest", get(contacts::suggest))
        .route("/contacts/import", post(contacts::import).layer(DefaultBodyLimit::max(6 * 1024 * 1024)))
        .route("/contacts/export", get(contacts::export))
        .route("/contacts/{id}", get(contacts::get_one).put(contacts::update).delete(contacts::remove))
        .route("/contact-groups", get(contacts::groups).post(contacts::create_group))
        .route("/contact-groups/{id}", put(contacts::update_group).delete(contacts::remove_group))
        .route("/identities", get(prefs::identities).post(prefs::create_identity))
        .route("/identities/{id}", put(prefs::update_identity).delete(prefs::remove_identity))
        .route("/settings", get(prefs::get_settings).put(prefs::put_settings))
        .route("/filters", get(filters::get_filters).put(filters::put_filters))
        .route("/vacation", get(filters::get_vacation).put(filters::put_vacation))
        .route("/security/totp", get(auth::totp_status))
        .route("/security/totp/setup", post(auth::totp_setup))
        .route("/security/totp/enable", post(auth::totp_enable))
        .route("/security/totp/disable", post(auth::totp_disable))
        .route("/security/sessions", get(auth::sessions))
        .route("/security/sessions/{id}", delete(auth::remove_session))
        .fallback(|| async { ApiError::not_found("Not found.") })
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn(csrf));
    Router::new()
        .nest("/api", api)
        .fallback(spa::serve)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Non-GET API requests need `X-Webmail: 1` and, when the browser sends one, an Origin matching Host.
async fn csrf(req: Request, next: Next) -> Result<Response, ApiError> {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let h = req.headers();
        if h.get("x-webmail").and_then(|v| v.to_str().ok()) != Some("1") {
            return Err(ApiError::forbidden("Missing X-Webmail header."));
        }
        if let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let origin_host = origin.split("://").nth(1).unwrap_or(origin).trim_end_matches('/');
            if !origin_host.eq_ignore_ascii_case(host) {
                return Err(ApiError::forbidden("Cross-origin request refused."));
            }
        }
    }
    Ok(next.run(req).await)
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(spa::csp()));
    }
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert("permissions-policy", HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"));
    resp
}

/// nginx passes the client address in X-Real-IP; it is trusted only from a loopback peer.
pub fn client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    if peer.ip().is_loopback() {
        if let Some(ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<IpAddr>().ok()) {
            return ip.to_string();
        }
    }
    peer.ip().to_string()
}

pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(300).collect())
}
