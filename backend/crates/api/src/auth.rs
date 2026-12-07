//! Who is calling: JWT access tokens (15 min, HS256), refresh tokens (httpOnly cookie, rotated, stored hashed),
//! and the `CurrentUser` extractor with the feature checks of the RBAC matrix.
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

pub const ACCESS_TTL: i64 = 15 * 60;
pub const REFRESH_TTL: i64 = 14 * 24 * 3600;
pub const REFRESH_COOKIE: &str = "cockpit_rt";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: i64,
    pub name: String,
    pub role: String,
    pub exp: i64,
    pub iat: i64,
    /// "view as tenant": the admin (id) looking at the panel as `sub`, read-only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, Default)]
pub struct Permissions {
    pub can_manage_web_hosting: bool,
    pub can_manage_ftp: bool,
    pub can_manage_dbms: bool,
    pub can_manage_docker: bool,
    pub can_manage_proxy_ssl: bool,
    pub can_manage_files: bool,
    pub can_use_terminal: bool,
    pub can_manage_cron: bool,
    pub can_manage_backups: bool,
    pub can_manage_mail: bool,
    /// whitelist remote IPs for their database users (phase 6)
    pub can_db_remote: bool,
    pub max_websites: i64,
    pub max_databases: i64,
    pub max_ftp_accounts: i64,
    pub max_containers: i64,
    pub max_mail_domains: i64,
    pub docker_cpu_limit: f64,
    pub docker_mem_limit_mb: i64,
    pub disk_quota_mb: i64,
    /// remote sources over all their database users (0 = unlimited)
    pub max_db_remote_hosts: i64,
    /// manual uptime monitors (phase 12; 0 = unlimited)
    #[sqlx(default)]
    pub max_monitors: i64,
    /// app sites: Node.js / Python / Go (phase 12 F9; 0 = unlimited)
    #[sqlx(default)]
    pub max_apps: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    WebHosting,
    Ftp,
    Dbms,
    Docker,
    ProxySsl,
    Files,
    Terminal,
    Cron,
    Backups,
    Mail,
}

impl Feature {
    pub fn label(&self) -> &'static str {
        match self {
            Feature::WebHosting => "web hosting",
            Feature::Ftp => "FTP",
            Feature::Dbms => "databases",
            Feature::Docker => "Docker",
            Feature::ProxySsl => "reverse proxy & SSL",
            Feature::Files => "the file manager",
            Feature::Terminal => "the terminal",
            Feature::Cron => "cron jobs",
            Feature::Backups => "backups",
            Feature::Mail => "mail",
        }
    }
}

impl Permissions {
    pub fn allows(&self, f: Feature) -> bool {
        match f {
            Feature::WebHosting => self.can_manage_web_hosting,
            Feature::Ftp => self.can_manage_ftp,
            Feature::Dbms => self.can_manage_dbms,
            Feature::Docker => self.can_manage_docker,
            Feature::ProxySsl => self.can_manage_proxy_ssl,
            Feature::Files => self.can_manage_files,
            Feature::Terminal => self.can_use_terminal,
            Feature::Cron => self.can_manage_cron,
            Feature::Backups => self.can_manage_backups,
            Feature::Mail => self.can_manage_mail,
        }
    }

    /// Everything on, quotas unlimited (admins).
    pub fn all() -> Permissions {
        Permissions {
            can_manage_web_hosting: true,
            can_manage_ftp: true,
            can_manage_dbms: true,
            can_manage_docker: true,
            can_manage_proxy_ssl: true,
            can_manage_files: true,
            can_use_terminal: true,
            can_manage_cron: true,
            can_manage_backups: true,
            can_manage_mail: true,
            can_db_remote: true,
            max_websites: 0,
            max_databases: 0,
            max_ftp_accounts: 0,
            max_containers: 0,
            max_mail_domains: 0,
            docker_cpu_limit: 0.0,
            docker_mem_limit_mb: 0,
            disk_quota_mb: 0,
            max_db_remote_hosts: 0,
            max_monitors: 0,
            max_apps: 0,
        }
    }
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub perms: Permissions,
    /// authenticated with a personal API token (ck_...), not a login session
    pub via_token: bool,
    /// an admin viewing the panel as this user ("view as tenant"): read-only
    pub viewed_by: Option<i64>,
}

impl CurrentUser {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub fn require(&self, f: Feature) -> AppResult<()> {
        if self.is_admin() || self.perms.allows(f) {
            Ok(())
        } else {
            Err(AppError::forbidden(format!("Your account has no access to {}.", f.label())))
        }
    }

    /// Endpoints that API tokens may not use (account security, terminal, user management).
    pub fn refuse_token(&self) -> AppResult<()> {
        if self.via_token {
            Err(AppError::forbidden("API tokens cannot be used for this. Log in to the panel."))
        } else {
            Ok(())
        }
    }

    pub fn require_admin(&self) -> AppResult<()> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(AppError::forbidden("Only administrators can do this."))
        }
    }

    /// May the caller act on something owned by `owner_id`?
    pub fn can_touch(&self, owner_id: i64) -> bool {
        self.is_admin() || self.id == owner_id
    }

    pub fn check_owner(&self, owner_id: i64) -> AppResult<()> {
        if self.can_touch(owner_id) {
            Ok(())
        } else {
            Err(AppError::not_found("Not found."))
        }
    }

    /// The owner of something being created: admins may create for another user.
    pub fn owner_for_create(&self, requested: Option<i64>) -> i64 {
        match requested {
            Some(id) if self.is_admin() => id,
            _ => self.id,
        }
    }

    /// `WHERE owner_id = ?` value for lists: None = all (admin without filter).
    pub fn list_scope(&self, requested: Option<i64>) -> Option<i64> {
        if self.is_admin() {
            requested
        } else {
            Some(self.id)
        }
    }

    /// Quota check: `used` of `max` (0 = unlimited; admins unlimited).
    pub fn quota(&self, what: &str, used: i64, max: i64) -> AppResult<()> {
        if self.is_admin() || max <= 0 || used < max {
            Ok(())
        } else {
            Err(AppError::forbidden(format!("Quota reached: at most {max} {what}.")))
        }
    }
}

pub fn issue_access(state: &AppState, id: i64, name: &str, role: &str) -> AppResult<String> {
    issue_access_as(state, id, name, role, None)
}

/// Access token; `imp` = the admin viewing as this user (read-only token).
pub fn issue_access_as(state: &AppState, id: i64, name: &str, role: &str, imp: Option<i64>) -> AppResult<String> {
    let now = crate::util::now();
    let claims = Claims { sub: id, name: name.to_string(), role: role.to_string(), iat: now, exp: now + ACCESS_TTL, imp };
    jsonwebtoken::encode(&Header::default(), &claims, &EncodingKey::from_secret(&state.jwt_key).map_err(|e| AppError::internal(e.to_string()))?).map_err(|e| AppError::internal(e.to_string()))
}

pub fn decode_access(state: &AppState, token: &str) -> AppResult<Claims> {
    let mut v = Validation::new(jsonwebtoken::Algorithm::HS256);
    v.leeway = 5;
    jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_secret(&state.jwt_key).map_err(|e| AppError::internal(e.to_string()))?, &v)
        .map(|d| d.claims)
        .map_err(|_| AppError::unauthorized("Your session expired. Log in again."))
}

pub async fn load_user(state: &AppState, id: i64) -> AppResult<CurrentUser> {
    let row: Option<(String, String, bool)> = sqlx::query_as("SELECT username, role, active FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let Some((username, role, active)) = row else { return Err(AppError::unauthorized("Unknown user.")) };
    if !active {
        return Err(AppError::unauthorized("This account is disabled."));
    }
    let perms = if role == "admin" { Permissions::all() } else { load_permissions(state, id).await? };
    Ok(CurrentUser { id, username, role, perms, via_token: false, viewed_by: None })
}

pub async fn load_permissions(state: &AppState, id: i64) -> AppResult<Permissions> {
    let p: Option<Permissions> = sqlx::query_as("SELECT * FROM user_permissions WHERE user_id = ?").bind(id).fetch_optional(&state.db).await?;
    Ok(p.unwrap_or_default())
}

fn bearer(parts: &Parts) -> Option<String> {
    // the SPA sends its token here, so that a basic auth gate in front of the panel keeps `Authorization`
    if let Some(t) = parts.headers.get("x-cockpit-token").and_then(|v| v.to_str().ok()) {
        if !t.trim().is_empty() {
            return Some(t.trim().to_string());
        }
    }
    if let Some(h) = parts.headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(t) = h.strip_prefix("Bearer ") {
            return Some(t.trim().to_string());
        }
    }
    // WebSockets and file downloads (plain links, no headers): ?token=
    let path = parts.uri.path();
    let zone_export = path.starts_with("/api/cloudflare/") && path.ends_with("/export");
    if path.starts_with("/api/ws/") || path.ends_with("/download") || path.ends_with("/analytics/export") || zone_export || path == "/api/logs/stream" || path == "/api/audit/export" {
        if let Some(q) = parts.uri.query() {
            for pair in q.split('&') {
                if let Some(v) = pair.strip_prefix("token=") {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

impl<S> FromRequestParts<S> for CurrentUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);
        let token = bearer(parts).ok_or_else(|| AppError::unauthorized("Log in first."))?;
        let ip = client_ip(&parts.headers, parts.extensions.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0));
        if token.starts_with(API_TOKEN_PREFIX) {
            let u = user_of_api_token(&state, &token, &ip).await?;
            // phase 12: IP allowlist applies to API tokens too
            crate::login_security::check_request(&state, &u, &ip, None, &parts.method, parts.uri.path()).await?;
            return Ok(u);
        }
        let claims = decode_access(&state, &token)?;
        let mut u = load_user(&state, claims.sub).await?;
        if let Some(admin) = claims.imp {
            // read-only: no writes, no shells (a terminal or exec would act as the tenant)
            let path = parts.uri.path();
            let write = !matches!(parts.method, axum::http::Method::GET | axum::http::Method::HEAD);
            if write || path.starts_with("/api/ws/terminal") || path.ends_with("/exec") {
                return Err(AppError::forbidden("Read-only view: switch back to your own account to make changes."));
            }
            u.viewed_by = Some(admin);
        }
        // phase 12: IP allowlist, "log out everywhere", "set up 2FA first"
        crate::login_security::check_request(&state, &u, &ip, Some(claims.iat), &parts.method, parts.uri.path()).await?;
        Ok(u)
    }
}

pub const API_TOKEN_PREFIX: &str = "ck_";

/// `ck_<8 char prefix>_<secret>` → (prefix). None when the shape is wrong.
pub fn parse_api_token(token: &str) -> Option<&str> {
    let rest = token.strip_prefix(API_TOKEN_PREFIX)?;
    let (prefix, secret) = rest.split_once('_')?;
    let ok = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    (prefix.len() == 8 && prefix.chars().all(|c| c.is_ascii_alphanumeric()) && secret.len() >= 32 && ok(secret)).then_some(prefix)
}

/// The user behind a personal API token; marks the token used (at most once a minute).
async fn user_of_api_token(state: &AppState, token: &str, ip: &str) -> AppResult<CurrentUser> {
    if parse_api_token(token).is_none() {
        return Err(AppError::unauthorized("Invalid API token."));
    }
    let hash = crate::crypto::sha256_hex(token);
    let row: Option<(i64, i64, Option<i64>, Option<i64>)> =
        sqlx::query_as("SELECT id, user_id, expires_at, last_used_at FROM api_tokens WHERE token_hash = ?").bind(&hash).fetch_optional(&state.db).await?;
    let Some((id, user_id, expires, last)) = row else { return Err(AppError::unauthorized("Invalid API token.")) };
    let now = crate::util::now();
    if expires.is_some_and(|e| e < now) {
        return Err(AppError::unauthorized("This API token has expired."));
    }
    if last.is_none_or(|l| l < now - 60) {
        let _ = sqlx::query("UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?").bind(now).bind(ip).bind(id).execute(&state.db).await;
    }
    let mut u = load_user(state, user_id).await?;
    u.via_token = true;
    Ok(u)
}

/// Client IP: the peer, or X-Real-IP when the peer is loopback AND the request carries nginx's X-Cockpit-Proxy
/// secret (phase 12): a process on the server itself (a tenant's PHP, an SSRF in a hosted site) talking to
/// 127.0.0.1:7800 directly cannot claim another address. Until the agent has published the secret (upgrade),
/// X-Real-IP from loopback is trusted as before. nginx sets X-Real-IP from $remote_addr, which its realip module
/// rewrites from CF-Connecting-IP only for Cloudflare's own ranges. CF-Connecting-IP / X-Forwarded-For are never
/// read here. Addresses are canonical (IPv4-mapped IPv6 → IPv4).
pub fn client_ip(headers: &axum::http::HeaderMap, peer: Option<std::net::SocketAddr>) -> String {
    let peer_ip = peer.map(|p| p.ip().to_canonical());
    if peer_ip.is_some_and(|ip| ip.is_loopback()) && crate::login_security::from_our_proxy(headers) {
        if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = v.trim().parse::<std::net::IpAddr>() {
                return ip.to_canonical().to_string();
            }
        }
    }
    peer_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod ip_tests {
    use super::client_ip;
    use axum::http::HeaderMap;

    #[test]
    fn forged_headers_ignored() {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "1.2.3.4".parse().unwrap());
        h.insert("x-forwarded-for", "5.6.7.8".parse().unwrap());
        let local = Some("127.0.0.1:5000".parse().unwrap());
        assert_eq!(client_ip(&h, local), "127.0.0.1");
        h.insert("x-real-ip", "9.9.9.9".parse().unwrap());
        assert_eq!(client_ip(&h, local), "9.9.9.9");
        // a remote peer cannot claim another address at all
        assert_eq!(client_ip(&h, Some("203.0.113.7:5000".parse().unwrap())), "203.0.113.7");
        h.insert("x-real-ip", "not-an-ip; user=x".parse().unwrap());
        assert_eq!(client_ip(&h, local), "127.0.0.1");
    }

    #[test]
    fn real_ip_needs_the_proxy_secret_once_published() {
        let secret = "ab".repeat(32);
        crate::login_security::set_test_proxy_secret(Some(Some(secret.clone())));
        let local = Some("127.0.0.1:5000".parse().unwrap());
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "9.9.9.9".parse().unwrap());
        // a local process without the secret is just 127.0.0.1
        assert_eq!(client_ip(&h, local), "127.0.0.1");
        h.insert("x-cockpit-proxy", "cd".repeat(32).parse().unwrap());
        assert_eq!(client_ip(&h, local), "127.0.0.1");
        h.insert("x-cockpit-proxy", secret.parse().unwrap());
        assert_eq!(client_ip(&h, local), "9.9.9.9");
        // the secret from a remote peer means nothing
        assert_eq!(client_ip(&h, Some("203.0.113.7:5000".parse().unwrap())), "203.0.113.7");
        // IPv4-mapped IPv6 is the IPv4 address
        h.insert("x-real-ip", "::ffff:198.51.100.4".parse().unwrap());
        assert_eq!(client_ip(&h, local), "198.51.100.4");
        assert_eq!(client_ip(&HeaderMap::new(), Some("[::ffff:203.0.113.9]:1".parse().unwrap())), "203.0.113.9");
        // not published yet (upgrade window): trusted as before
        crate::login_security::set_test_proxy_secret(Some(None));
        h.remove("x-cockpit-proxy");
        h.insert("x-real-ip", "9.9.9.9".parse().unwrap());
        assert_eq!(client_ip(&h, local), "9.9.9.9");
        crate::login_security::set_test_proxy_secret(None);
    }
}

/// Audit log line (never fails the request).
pub async fn audit(state: &AppState, user: Option<&CurrentUser>, action: &str, target: &str, detail: &str, ip: &str) {
    let _ = sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(user.map(|u| u.id))
        .bind(user.map(|u| u.username.clone()))
        .bind(action)
        .bind(target)
        .bind(detail)
        .bind(ip)
        .bind(crate::util::now())
        .execute(&state.db)
        .await;
}
