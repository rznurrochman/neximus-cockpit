//! HTTP routes: every module exposes `router()` with FULL paths ("/api/..."), merged here (no nesting, so
//! extractors see the real path). The SPA (embedded in the binary) is
//! served for everything else.
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::net::SocketAddr;

pub mod account;
pub mod analytics;
pub mod admin;
pub mod app_sites;
pub mod apps;
pub mod auth_routes;
pub mod backup_full;
pub mod backups;
pub mod certificates;
pub mod cloudflare;
pub mod cron;
pub mod databases;
pub mod docker;
pub mod docker_updates;
pub mod files;
pub mod firewall;
pub mod ftp;
pub mod health;
pub mod log_alerts;
pub mod login_security;
#[cfg(test)]
mod login_security_it;
pub mod logs;
pub mod mail;
pub mod mail_dns;
pub mod mail_ops;
pub mod maintenance;
pub mod malware;
pub mod metrics;
pub mod notifications;
pub mod panel_domain;
pub mod passkeys;
pub mod php;
pub mod protection;
pub mod proxies;
pub mod search;
pub mod security;
pub mod shares;
pub mod stacks;
pub mod staging;
pub mod system;
pub mod telegram;
pub mod terminal;
pub mod transfer;
pub mod uptime;
pub mod web_engines;
pub mod webmail_admin;
pub mod websites;
pub mod wordpress;

pub fn api() -> Router<AppState> {
    Router::new()
        .merge(auth_routes::router())
        .merge(account::router())
        .merge(passkeys::router())
        .merge(login_security::router())
        .merge(admin::router())
        .merge(system::router())
        .merge(websites::router())
        .merge(staging::router())
        .merge(wordpress::router())
        .merge(proxies::router())
        .merge(certificates::router())
        .merge(cloudflare::router())
        .merge(databases::router())
        .merge(ftp::router())
        .merge(files::router())
        .merge(terminal::router())
        .merge(docker::router())
        .merge(docker_updates::router())
        .merge(stacks::router())
        .merge(cron::router())
        .merge(backups::router())
        .merge(backup_full::router())
        .merge(mail::router())
        .merge(mail_dns::router())
        .merge(firewall::router())
        .merge(security::router())
        .merge(notifications::router())
        .merge(metrics::router())
        .merge(apps::router())
        .merge(app_sites::router())
        .merge(search::router())
        .merge(panel_domain::router())
        .merge(php::router())
        .merge(webmail_admin::router())
        .merge(web_engines::router())
        .merge(shares::router())
        .merge(transfer::router())
        .merge(logs::router())
        .merge(log_alerts::router())
        .merge(health::router())
        .merge(maintenance::router())
        .merge(uptime::router())
        .merge(protection::router())
        .merge(analytics::router())
        .merge(telegram::router())
        .merge(malware::router())
        .merge(mail_ops::router())
}

#[derive(rust_embed::RustEmbed)]
#[folder = "../../../frontend/build"]
#[allow_missing = true]
struct Spa;

async fn spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"error": "No such API endpoint."}))).into_response();
    }
    let (file, name) = match Spa::get(path).filter(|_| !path.is_empty()) {
        Some(f) => (f, path.to_string()),
        None => match Spa::get("index.html") {
            Some(f) => (f, "index.html".to_string()),
            None => return (StatusCode::NOT_FOUND, "The web interface is not built (frontend/build).").into_response(),
        },
    };
    let mime = mime_guess::from_path(&name).first_or_octet_stream();
    // hashed assets are immutable; index.html must always be revalidated
    let cache = if name.starts_with("_app/immutable/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    Response::builder()
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(file.data.into_owned()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Security headers on every answer; CSRF guard: state-changing requests must come from our own origin
/// (bearer tokens already make CSRF hard; this also covers the refresh cookie).
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) || req.uri().path().starts_with("/api/ws/") {
        if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
            let origin_host = origin.split("://").nth(1).unwrap_or("");
            let dev_ok = state.cfg.dev_origin.as_deref() == Some(origin);
            if origin_host != host && !dev_ok {
                return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "Cross-site request refused."}))).into_response();
            }
        }
    }
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
    );
    res
}

pub async fn serve(state: AppState) -> anyhow::Result<()> {
    state.stats.spawn();
    crate::tasks::spawn_all(state.clone());
    let app = Router::new()
        .merge(api())
        .fallback(spa)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(tower_http::compression::CompressionLayer::new())
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind(&state.cfg.listen).await?;
    tracing::info!("Neximus Cockpit listening on http://{}", state.cfg.listen);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
