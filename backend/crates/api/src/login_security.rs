//! Phase 12 / F4: login policy (2FA requirement, password length, session lifetime), the panel IP allowlist with its
//! anti-lockout confirmation, device recognition for new-device alerts, and the checks the auth layer runs on every
//! request. Pure parts are separate functions with tests; the HTTP endpoints are in routes/login_security.rs and
//! routes/passkeys.rs.
use crate::auth::CurrentUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const POLICY_KEY: &str = "login_policy";
pub const ALLOWLIST_KEY: &str = "login_allowlist";
pub const DEVICE_COOKIE: &str = "cockpit_dev";
pub const DEVICE_COOKIE_DAYS: i64 = 400;
/// How long an allowlist change waits for its confirmation.
pub const CONFIRM_WINDOW: i64 = 300;
pub const MAX_RULES: usize = 200;

// ---------------------------------------------------------------- policy

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Require2fa {
    #[default]
    None,
    Admins,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Policy {
    #[serde(default)]
    pub require_2fa: Require2fa,
    #[serde(default = "default_min_len")]
    pub min_password_length: u32,
    #[serde(default = "default_ttl")]
    pub session_ttl_hours: u32,
}

fn default_min_len() -> u32 {
    8
}
fn default_ttl() -> u32 {
    (crate::auth::REFRESH_TTL / 3600) as u32
}

impl Default for Policy {
    fn default() -> Self {
        Policy { require_2fa: Require2fa::None, min_password_length: default_min_len(), session_ttl_hours: default_ttl() }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        if !(8..=128).contains(&self.min_password_length) {
            return Err("Minimum password length: 8-128.".into());
        }
        if !(1..=2160).contains(&self.session_ttl_hours) {
            return Err("Session lifetime: 1-2160 hours.".into());
        }
        Ok(())
    }

    pub fn requires_2fa(&self, is_admin: bool) -> bool {
        match self.require_2fa {
            Require2fa::None => false,
            Require2fa::Admins => is_admin,
            Require2fa::All => true,
        }
    }

    pub fn session_ttl_secs(&self) -> i64 {
        i64::from(self.session_ttl_hours) * 3600
    }

    pub fn check_password(&self, pw: &str) -> Result<(), String> {
        cockpit_proto::validate::password(pw)?;
        if (pw.chars().count() as u32) < self.min_password_length {
            return Err(format!("Passwords need at least {} characters.", self.min_password_length));
        }
        Ok(())
    }
}

pub async fn policy(state: &AppState) -> Policy {
    crate::db::setting(state, POLICY_KEY).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Password rules for changes and new accounts (the CLI emergency reset keeps the built-in minimum).
pub async fn check_password(state: &AppState, pw: &str) -> AppResult<()> {
    policy(state).await.check_password(pw).map_err(AppError::bad)
}

// ---------------------------------------------------------------- nginx → API proof (X-Cockpit-Proxy)

/// The published proxy secret, re-read at most every 30 s (the agent publishes it after start-up).
pub fn proxy_secret() -> Option<String> {
    #[cfg(test)]
    if let Some(v) = TEST_SECRET.with(|t| t.borrow().clone()) {
        return v;
    }
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    static CACHE: OnceLock<Mutex<(Option<Instant>, Option<String>)>> = OnceLock::new();
    let m = CACHE.get_or_init(|| Mutex::new((None, None)));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    if g.0.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
        let path = std::env::var("COCKPIT_PROXY_SECRET_FILE").unwrap_or_else(|_| cockpit_proto::paths::PROXY_SECRET.to_string());
        g.1 = std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| cockpit_proto::render::valid_proxy_secret(s));
        g.0 = Some(Instant::now());
    }
    g.1.clone()
}

#[cfg(test)]
thread_local! {
    /// Some(x): use x instead of the file (tests run each on their own thread).
    static TEST_SECRET: std::cell::RefCell<Option<Option<String>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_test_proxy_secret(v: Option<Option<String>>) {
    TEST_SECRET.with(|t| *t.borrow_mut() = v);
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Did nginx (and only nginx) send this request? True while no secret is published (upgrade: behave as before).
pub fn from_our_proxy(headers: &axum::http::HeaderMap) -> bool {
    match proxy_secret() {
        None => true,
        Some(s) => headers.get("x-cockpit-proxy").is_some_and(|v| ct_eq(v.as_bytes(), s.as_bytes())),
    }
}

// ---------------------------------------------------------------- IP allowlist

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Rule {
    pub cidr: String,
    #[serde(default)]
    pub note: String,
    /// None = everyone
    #[serde(default)]
    pub user_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AllowConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pending {
    pub deadline: i64,
    pub by: String,
    pub previous: AllowConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AllowState {
    #[serde(flatten)]
    pub active: AllowConfig,
    #[serde(default)]
    pub pending: Option<Pending>,
}

/// "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" → normalized network.
pub fn parse_cidr(s: &str) -> Result<ipnet::IpNet, String> {
    let s = s.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ipnet::IpNet::from(ip.to_canonical()));
    }
    s.parse::<ipnet::IpNet>().map(|n| n.trunc()).map_err(|_| format!("\"{s}\" is not an IP address or CIDR network."))
}

impl AllowConfig {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.rules.len() > MAX_RULES {
            return Err(format!("At most {MAX_RULES} rules."));
        }
        for r in &mut self.rules {
            let net = parse_cidr(&r.cidr)?;
            if net.prefix_len() == 0 {
                return Err("A rule for every address (/0) makes the allowlist pointless; switch it off instead.".into());
            }
            r.cidr = net.to_string();
            r.note = r.note.trim().chars().filter(|c| !c.is_control()).take(100).collect();
        }
        Ok(())
    }

    /// May `user_id` connect from `ip`?
    pub fn allows(&self, user_id: i64, ip: &str) -> bool {
        if !self.enabled {
            return true;
        }
        let Ok(addr) = ip.trim().parse::<IpAddr>().map(|a| a.to_canonical()) else { return false };
        // no exemption for loopback: a local process is not the admin (the neximus CLI uses the database directly)
        let relevant: Vec<&Rule> = self.rules.iter().filter(|r| r.user_id.is_none() || r.user_id == Some(user_id)).collect();
        if relevant.is_empty() {
            // no global rules and none for this user: not restricted
            return true;
        }
        relevant.iter().any(|r| parse_cidr(&r.cidr).map(|n| n.contains(&addr)).unwrap_or(false))
    }
}

impl AllowState {
    /// The configuration in force at `now`: an unconfirmed change past its deadline is rolled back.
    /// Returns true when it rolled back (the caller saves the state).
    pub fn settle(&mut self, now: i64) -> bool {
        match &self.pending {
            Some(p) if now > p.deadline => {
                self.active = p.previous.clone();
                self.pending = None;
                true
            }
            _ => false,
        }
    }

    /// Apply a change at once, keeping the previous config for the automatic rollback. A second change while one
    /// is pending keeps the ORIGINAL previous config (the last one known to work) and restarts the clock.
    pub fn change(&mut self, new: AllowConfig, by: &str, now: i64) {
        self.settle(now);
        let previous = match self.pending.take() {
            Some(p) => p.previous,
            None => self.active.clone(),
        };
        self.active = new;
        self.pending = if self.active == previous { None } else { Some(Pending { deadline: now + CONFIRM_WINDOW, by: by.to_string(), previous }) };
    }

    /// Confirmation; only possible from an address the new config allows for this user.
    pub fn confirm(&mut self, user_id: i64, ip: &str, now: i64) -> Result<(), String> {
        if self.settle(now) {
            return Err("The change was not confirmed within 5 minutes and has been rolled back.".into());
        }
        if self.pending.is_none() {
            return Err("There is no change waiting for confirmation.".into());
        }
        if !self.active.allows(user_id, ip) {
            return Err("Your address is not allowed by the new rules; the change will be rolled back.".into());
        }
        self.pending = None;
        Ok(())
    }

    pub fn cancel(&mut self) -> bool {
        match self.pending.take() {
            Some(p) => {
                self.active = p.previous;
                true
            }
            None => false,
        }
    }
}

pub async fn allow_state(state: &AppState) -> AllowState {
    let mut s: AllowState = crate::db::setting(state, ALLOWLIST_KEY).await.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    if s.settle(crate::util::now()) {
        let _ = save_allow_state(state, &s).await;
        tracing::warn!("login allowlist: unconfirmed change rolled back");
        crate::auth::audit(state, None, "security.allowlist_reverted", "", "not confirmed within 5 minutes", "").await;
    }
    s
}

pub async fn save_allow_state(state: &AppState, s: &AllowState) -> AppResult<()> {
    crate::db::set_setting(state, ALLOWLIST_KEY, &serde_json::to_string(s).map_err(|e| AppError::internal(e.to_string()))?).await?;
    Ok(())
}

/// Emergency reset (CLI): allowlist off, no pending change.
pub async fn reset_allowlist(db: &sqlx::SqlitePool) -> anyhow::Result<()> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?").bind(ALLOWLIST_KEY).fetch_optional(db).await?;
    let mut s: AllowState = raw.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    s.active.enabled = false;
    s.pending = None;
    sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(ALLOWLIST_KEY)
        .bind(serde_json::to_string(&s)?)
        .execute(db)
        .await?;
    sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (NULL, NULL, 'security.allowlist_reset', '', 'neximus admin --allow-ip-reset', 'cli', ?)")
        .bind(crate::util::now())
        .execute(db)
        .await?;
    Ok(())
}

pub async fn ip_allowed(state: &AppState, user_id: i64, ip: &str) -> bool {
    allow_state(state).await.active.allows(user_id, ip)
}

// ---------------------------------------------------------------- per-request checks

/// Paths a session restricted by "set up 2FA first" may still use.
pub fn allowed_while_setting_up_2fa(method: &axum::http::Method, path: &str) -> bool {
    path.starts_with("/api/auth/")
        || path.starts_with("/api/account/totp/")
        || path == "/api/account/passkeys"
        || path.starts_with("/api/account/passkeys/")
        || path == "/api/account/password"
        || (method == axum::http::Method::GET && path == "/api/account/login-activity")
}

pub async fn has_second_factor(state: &AppState, user_id: i64) -> AppResult<(bool, bool)> {
    let (totp, passkeys): (bool, i64) = sqlx::query_as("SELECT totp_secret IS NOT NULL, (SELECT COUNT(*) FROM passkeys WHERE user_id = users.id) FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    Ok((totp, passkeys > 0))
}

/// Does the policy require 2FA for this user while they have none yet?
pub async fn must_set_up_2fa(state: &AppState, user_id: i64, is_admin: bool) -> AppResult<bool> {
    if !policy(state).await.requires_2fa(is_admin) {
        return Ok(false);
    }
    let (totp, pk) = has_second_factor(state, user_id).await?;
    Ok(!totp && !pk)
}

/// Run by the `CurrentUser` extractor for every authenticated request.
/// `iat` = issue time of the access token (None for API tokens).
pub async fn check_request(state: &AppState, user: &CurrentUser, ip: &str, iat: Option<i64>, method: &axum::http::Method, path: &str) -> AppResult<()> {
    // a "view as" token belongs to the admin who opened it
    let who = user.viewed_by.unwrap_or(user.id);
    if !ip_allowed(state, who, ip).await {
        return Err(AppError::forbidden(format!("Access from {ip} is not allowed for this account (panel IP allowlist).")));
    }
    if let Some(iat) = iat {
        let after: i64 = sqlx::query_scalar("SELECT tokens_valid_after FROM users WHERE id = ?").bind(who).fetch_one(&state.db).await?;
        if iat < after {
            return Err(AppError::unauthorized("You were logged out on all devices. Log in again."));
        }
        // view-as sessions are the admin's; API tokens are separate credentials
        if user.viewed_by.is_none() && !allowed_while_setting_up_2fa(method, path) && must_set_up_2fa(state, user.id, user.is_admin()).await? {
            return Err(AppError::forbidden("Set up two-factor authentication first."));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- devices

/// "Chrome on Windows" from a User-Agent; good enough for a notification, not for security decisions.
pub fn device_label(ua: &str) -> String {
    let browser = if ua.contains("Edg/") || ua.contains("Edge/") {
        "Edge"
    } else if ua.contains("OPR/") || ua.contains("Opera") {
        "Opera"
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        "Firefox"
    } else if ua.contains("SamsungBrowser/") {
        "Samsung Internet"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else if ua.contains("curl/") {
        "curl"
    } else {
        "Browser"
    };
    let os = if ua.contains("iPhone") {
        "iPhone"
    } else if ua.contains("iPad") {
        "iPad"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "unknown OS"
    };
    format!("{browser} on {os}")
}

pub fn read_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers.get_all(axum::http::header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == name && !v.is_empty() && v.len() <= 100 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')).then(|| v.to_string())
    })
}

pub fn device_cookie(secure: bool, value: &str) -> axum::http::HeaderValue {
    let s = if secure { "; Secure" } else { "" };
    let max = DEVICE_COOKIE_DAYS * 86400;
    axum::http::HeaderValue::from_str(&format!("{DEVICE_COOKIE}={value}; Path=/api/auth; HttpOnly; SameSite=Strict; Max-Age={max}{s}")).expect("cookie")
}

/// Record a successful login's device. Returns (device cookie value to set when new, label, is_new_device).
pub async fn note_device(state: &AppState, user_id: i64, headers: &axum::http::HeaderMap, ip: &str) -> AppResult<(Option<String>, String, bool)> {
    let ua = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let label = device_label(ua);
    let (value, set) = match read_cookie(headers, DEVICE_COOKIE) {
        Some(v) => (v, None),
        None => {
            let v = crate::crypto::token(24);
            (v.clone(), Some(v))
        }
    };
    let hash = crate::crypto::sha256_hex(&value);
    let now = crate::util::now();
    let known: Option<i64> = sqlx::query_scalar("SELECT id FROM login_devices WHERE user_id = ? AND device_hash = ?").bind(user_id).bind(&hash).fetch_optional(&state.db).await?;
    if let Some(id) = known {
        sqlx::query("UPDATE login_devices SET last_ip = ?, last_seen = ?, label = ? WHERE id = ?").bind(ip).bind(now).bind(&label).bind(id).execute(&state.db).await?;
        return Ok((set, label, false));
    }
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_devices WHERE user_id = ?").bind(user_id).fetch_one(&state.db).await?;
    sqlx::query("INSERT INTO login_devices (user_id, device_hash, label, first_ip, last_ip, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(&hash)
        .bind(&label)
        .bind(ip)
        .bind(ip)
        .bind(now)
        .bind(now)
        .execute(&state.db)
        .await?;
    // keep the table small: the 50 most recent devices per user
    sqlx::query("DELETE FROM login_devices WHERE user_id = ? AND id NOT IN (SELECT id FROM login_devices WHERE user_id = ? ORDER BY last_seen DESC LIMIT 50)")
        .bind(user_id)
        .bind(user_id)
        .execute(&state.db)
        .await?;
    // the very first device of an account is not "new"
    Ok((set, label, before > 0))
}

/// `auth.login` audit detail; parsed back by the activity endpoints.
pub fn login_detail(method: &str, device: &str, new_device: bool) -> String {
    format!("method={method}; device={}; new_device={}", device.replace(';', ","), u8::from(new_device))
}

pub fn parse_detail(detail: &str) -> (Option<String>, Option<String>, bool) {
    let mut method = None;
    let mut device = None;
    let mut new_device = false;
    for part in detail.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            match k {
                "method" => method = Some(v.to_string()),
                "device" => device = Some(v.to_string()),
                "new_device" => new_device = v == "1",
                _ => {}
            }
        }
    }
    (method, device, new_device)
}

/// Everything a successful login does after the credentials checked out (password, TOTP or passkey):
/// allowlist, session, device, audit, notification, response with cookies.
pub async fn complete_login(state: &AppState, user_id: i64, method: &str, headers: &axum::http::HeaderMap, ip: &str) -> AppResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let cu = crate::auth::load_user(state, user_id).await?;
    if !ip_allowed(state, user_id, ip).await {
        crate::auth::audit(state, None, "auth.ip_denied", &cu.username, &format!("method={method}"), ip).await;
        return Ok((axum::http::StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": format!("Login from {ip} is not allowed for this account."), "ip_denied": true}))).into_response());
    }
    let pol = policy(state).await;
    sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?").bind(crate::util::now()).bind(user_id).execute(&state.db).await?;
    let rt = crate::routes::auth_routes::new_session(state, user_id, headers, ip).await?;
    let access = crate::auth::issue_access(state, user_id, &cu.username, &cu.role)?;
    let user = crate::routes::auth_routes::user_json(state, user_id).await?;
    let (set_dev, label, new_device) = note_device(state, user_id, headers, ip).await?;
    crate::auth::audit(state, Some(&cu), "auth.login", &cu.username, &login_detail(method, &label, new_device), ip).await;
    if new_device {
        crate::notify::send(state, "login_new_device", &format!("Login {} dari perangkat baru", cu.username), &format!("Perangkat: {label}\nIP: {ip}\nMetode: {method}")).await;
    }
    let setup = must_set_up_2fa(state, user_id, cu.is_admin()).await?;
    let mut res = axum::Json(serde_json::json!({"access_token": access, "expires_in": crate::auth::ACCESS_TTL, "user": user, "setup_2fa_required": setup})).into_response();
    let h = res.headers_mut();
    h.append(axum::http::header::SET_COOKIE, crate::routes::auth_routes::cookie(state, &rt, pol.session_ttl_secs()));
    if let Some(v) = set_dev {
        h.append(axum::http::header::SET_COOKIE, device_cookie(state.cfg.secure_cookies, &v));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(enabled: bool, rules: &[(&str, Option<i64>)]) -> AllowConfig {
        AllowConfig { enabled, rules: rules.iter().map(|(c, u)| Rule { cidr: c.to_string(), note: String::new(), user_id: *u }).collect() }
    }

    #[test]
    fn allowlist_matching() {
        let off = cfg(false, &[("10.0.0.0/8", None)]);
        assert!(off.allows(1, "203.0.113.9"));
        let global = cfg(true, &[("10.0.0.0/8", None), ("2001:db8::/32", None)]);
        assert!(global.allows(1, "10.1.2.3"));
        assert!(global.allows(1, "2001:db8::5"));
        assert!(!global.allows(1, "203.0.113.9"));
        assert!(!global.allows(1, "127.0.0.1"), "local processes are not exempt");
        assert!(!global.allows(1, "::1"));
        assert!(global.allows(1, "::ffff:10.9.8.7"), "IPv4-mapped IPv6 matches the IPv4 rule");
        assert!(!global.allows(1, "unknown"));
        // rules for one admin only restrict that admin
        let admin_only = cfg(true, &[("198.51.100.7", Some(1))]);
        assert!(admin_only.allows(1, "198.51.100.7"));
        assert!(!admin_only.allows(1, "198.51.100.8"));
        assert!(admin_only.allows(2, "203.0.113.9"));
        // global + per-user: either matches
        let both = cfg(true, &[("10.0.0.0/8", None), ("198.51.100.7", Some(2))]);
        assert!(both.allows(2, "198.51.100.7"));
        assert!(!both.allows(1, "198.51.100.7"));
    }

    #[test]
    fn validation_normalizes() {
        let mut c = cfg(true, &[("10.1.2.3/8", None), (" 198.51.100.7 ", Some(1))]);
        c.validate().unwrap();
        assert_eq!(c.rules[0].cidr, "10.0.0.0/8");
        assert_eq!(c.rules[1].cidr, "198.51.100.7/32");
        assert!(cfg(true, &[("0.0.0.0/0", None)]).validate().is_err());
        assert!(cfg(true, &[("nope", None)]).validate().is_err());
        assert!(cfg(true, &[("10.0.0.0/33", None)]).validate().is_err());
        let mut m = cfg(true, &[("::ffff:198.51.100.7", None)]);
        m.validate().unwrap();
        assert_eq!(m.rules[0].cidr, "198.51.100.7/32");
    }

    #[test]
    fn pending_confirm_and_rollback() {
        let mut s = AllowState::default();
        let lock = cfg(true, &[("198.51.100.7", None)]);
        s.change(lock.clone(), "andi", 1000);
        assert_eq!(s.active, lock);
        assert_eq!(s.pending.as_ref().unwrap().deadline, 1000 + CONFIRM_WINDOW);
        // confirming from an address the new rules refuse is not possible
        assert!(s.confirm(1, "203.0.113.9", 1010).is_err());
        assert!(s.pending.is_some());
        // nobody confirmed: rolled back after the deadline
        assert!(s.settle(1000 + CONFIRM_WINDOW + 1));
        assert!(!s.active.enabled);
        assert!(s.pending.is_none());
        // confirmed in time from an allowed address: kept
        s.change(lock.clone(), "andi", 2000);
        s.confirm(1, "198.51.100.7", 2100).unwrap();
        assert!(!s.settle(9999));
        assert_eq!(s.active, lock);
        // too late to confirm
        let mut t = AllowState::default();
        t.change(lock.clone(), "andi", 0);
        assert!(t.confirm(1, "198.51.100.7", CONFIRM_WINDOW + 5).is_err());
        assert!(!t.active.enabled);
    }

    #[test]
    fn second_change_keeps_last_known_good() {
        let mut s = AllowState::default();
        s.change(cfg(true, &[("10.0.0.0/8", None)]), "a", 0);
        s.change(cfg(true, &[("192.0.2.0/24", None)]), "a", 100);
        let p = s.pending.clone().unwrap();
        assert_eq!(p.previous, AllowConfig::default());
        assert_eq!(p.deadline, 100 + CONFIRM_WINDOW);
        assert!(s.cancel());
        assert_eq!(s.active, AllowConfig::default());
        // setting the same config again is not a change
        s.change(AllowConfig::default(), "a", 200);
        assert!(s.pending.is_none());
    }

    #[test]
    fn state_json_round_trip() {
        let mut s = AllowState::default();
        s.change(cfg(true, &[("10.0.0.0/8", Some(3))]), "a", 5);
        let back: AllowState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        // older/empty settings still load
        let empty: AllowState = serde_json::from_str("{}").unwrap();
        assert!(!empty.active.enabled);
    }

    #[test]
    fn policy_rules() {
        let p = Policy::default();
        assert!(!p.requires_2fa(true));
        assert_eq!(p.session_ttl_secs(), 14 * 24 * 3600);
        let admins = Policy { require_2fa: Require2fa::Admins, ..Policy::default() };
        assert!(admins.requires_2fa(true) && !admins.requires_2fa(false));
        let all = Policy { require_2fa: Require2fa::All, min_password_length: 12, session_ttl_hours: 24 };
        assert!(all.requires_2fa(false));
        assert!(all.check_password("short-pass1").is_err());
        assert!(all.check_password("a-long-enough-pass").is_ok());
        assert!(Policy { min_password_length: 7, ..Policy::default() }.validate().is_err());
        assert!(Policy { session_ttl_hours: 0, ..Policy::default() }.validate().is_err());
        let parsed: Policy = serde_json::from_str(r#"{"require_2fa":"admins"}"#).unwrap();
        assert_eq!(parsed.min_password_length, 8);
    }

    #[test]
    fn restricted_paths() {
        use axum::http::Method;
        assert!(allowed_while_setting_up_2fa(&Method::POST, "/api/account/totp/setup"));
        assert!(allowed_while_setting_up_2fa(&Method::POST, "/api/account/passkeys/register/start"));
        assert!(allowed_while_setting_up_2fa(&Method::GET, "/api/auth/me"));
        assert!(!allowed_while_setting_up_2fa(&Method::GET, "/api/websites"));
        assert!(!allowed_while_setting_up_2fa(&Method::POST, "/api/account/tokens"));
    }

    #[test]
    fn devices_and_details() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
        assert_eq!(device_label(ua), "Chrome on Windows");
        assert_eq!(device_label("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1"), "Safari on iPhone");
        assert_eq!(device_label("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"), "Firefox on Linux");
        assert_eq!(device_label("Mozilla/5.0 (Windows NT 10.0) Chrome/131 Safari/537.36 Edg/131"), "Edge on Windows");
        let d = login_detail("passkey", "Chrome on Windows", true);
        assert_eq!(parse_detail(&d), (Some("passkey".into()), Some("Chrome on Windows".into()), true));
        assert_eq!(parse_detail(""), (None, None, false));
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::COOKIE, "a=1; cockpit_dev=abc_DEF-123; b=2".parse().unwrap());
        assert_eq!(read_cookie(&h, DEVICE_COOKIE).as_deref(), Some("abc_DEF-123"));
        h.insert(axum::http::header::COOKIE, "cockpit_dev=bad value".parse().unwrap());
        assert_eq!(read_cookie(&h, DEVICE_COOKIE), None);
    }
}
