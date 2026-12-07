//! Per-site protection (phase 12, F6): countries, bots, path rate limits, hotlink protection, password-protected
//! paths. Stored inside the site's/proxy's WAF JSON (`waf.protection`); only these endpoints change it (the
//! generic website/proxy update keeps it). Password hashes (SHA-512 crypt) never leave the panel except to the
//! agent, which writes the htpasswd files.
//!
//! Also: the country database status/update, and the one-time safe preset applied to every existing site at
//! the first start of this version (owner's decision).
use crate::access::{act, Kind};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::protect::{self as pr, Protection};
use cockpit_proto::security::WafSite;
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/websites/{id}/protection", get(site_get).put(site_put))
        .route("/api/proxies/{id}/protection", get(proxy_get).put(proxy_put))
        .route("/api/security/protection/defaults", get(defaults))
        .route("/api/security/geo", get(geo_get))
        .route("/api/security/geo/update", post(geo_update))
}

const PRESET_KEY: &str = "protection_preset_v1";
const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// SHA-512 crypt ($6$, 5000 rounds) as read by crypt(3) / nginx auth_basic.
pub fn sha512_crypt(password: &str, salt: &str) -> String {
    use sha2::{Digest, Sha512};
    let key = password.as_bytes();
    let salt: String = salt.chars().take(16).collect();
    let s = salt.as_bytes();
    let b = Sha512::new().chain_update(key).chain_update(s).chain_update(key).finalize();
    let mut a = Sha512::new();
    a.update(key);
    a.update(s);
    let mut n = key.len();
    while n > 64 {
        a.update(&b[..]);
        n -= 64;
    }
    a.update(&b[..n]);
    let mut n = key.len();
    while n > 0 {
        if n & 1 == 1 {
            a.update(&b[..]);
        } else {
            a.update(key);
        }
        n >>= 1;
    }
    let a = a.finalize();
    let mut dp = Sha512::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let dp = dp.finalize();
    let p: Vec<u8> = (0..key.len()).map(|i| dp[i % 64]).collect();
    let mut ds = Sha512::new();
    for _ in 0..(16 + a[0] as usize) {
        ds.update(s);
    }
    let ds = ds.finalize();
    let sv: Vec<u8> = (0..s.len()).map(|i| ds[i % 64]).collect();
    let mut c = a.to_vec();
    for i in 0..5000 {
        let mut h = Sha512::new();
        if i % 2 == 1 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&sv);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i % 2 == 1 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        c = h.finalize().to_vec();
    }
    let mut out = format!("$6${salt}$");
    let mut put = |b2: u8, b1: u8, b0: u8, n: usize| {
        let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
        for _ in 0..n {
            out.push(ALPHABET[(w & 0x3f) as usize] as char);
            w >>= 6;
        }
    };
    const ORDER: [(usize, usize, usize); 21] = [
        (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
        (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
        (62, 20, 41),
    ];
    for (x, y, z) in ORDER {
        put(c[x], c[y], c[z], 4);
    }
    put(0, 0, c[63], 2);
    out
}

fn new_salt() -> String {
    crate::crypto::random_bytes(16).iter().map(|b| ALPHABET[(*b & 0x3f) as usize] as char).collect()
}

/// New settings with hashes: passwords hashed, missing passwords keep the old user's hash.
pub fn merge_passwords(mut new: Protection, old: &Protection) -> AppResult<Protection> {
    for p in new.protected_paths.iter_mut() {
        for u in p.users.iter_mut() {
            match u.password.take() {
                Some(pw) => u.hash = sha512_crypt(&pw, &new_salt()),
                None => {
                    let prev = old.protected_paths.iter().filter(|o| o.path == p.path).flat_map(|o| o.users.iter()).find(|o| o.name == u.name).map(|o| o.hash.clone());
                    match prev.filter(|h| !h.is_empty()) {
                        Some(h) => u.hash = h,
                        None => return Err(AppError::bad(format!("Protection: set a password for the new user {} of {}.", u.name, p.path))),
                    }
                }
            }
        }
    }
    Ok(new)
}

async fn geo_status(state: &AppState) -> Value {
    let mut v = state.agent.call("system", Op::GeoStatus).await.unwrap_or_else(|_| json!({"available": false}));
    v["attribution"] = json!({"text": pr::ATTRIBUTION, "url": pr::ATTRIBUTION_URL});
    v
}

async fn geo_available(state: &AppState) -> bool {
    geo_status(state).await["available"].as_bool().unwrap_or(false)
}

#[derive(Deserialize)]
struct Body {
    protection: Protection,
}

async fn view(state: &AppState, waf_json: &str) -> Value {
    let waf: WafSite = serde_json::from_str(waf_json).unwrap_or_default();
    json!({"protection": waf.protection.public(), "geo": geo_status(state).await})
}

/// Validate, hash, check the country data; the new WAF JSON.
async fn next_waf(state: &AppState, old_json: &str, body: Protection) -> AppResult<String> {
    let mut waf: WafSite = serde_json::from_str(old_json).unwrap_or_default();
    // passwords are checked before they are hashed away
    body.check().map_err(AppError::bad)?;
    let p = merge_passwords(body, &waf.protection)?;
    p.check().map_err(AppError::bad)?;
    if p.uses_countries() && !geo_available(state).await {
        return Err(AppError::bad("Country rules need the country database, which is not downloaded yet: an administrator can download it under Security → Protection."));
    }
    waf.protection = p;
    serde_json::to_string(&waf).map_err(|e| AppError::bad(e.to_string()))
}

async fn site_get(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = crate::routes::websites::row_for(&state, &user, id, act::SITE_VIEW).await?;
    Ok(Json(view(&state, &r.waf).await))
}

async fn site_put(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = crate::routes::websites::row_for(&state, &user, id, act::SITE_SETTINGS).await?;
    let new = next_waf(&state, &r.waf, b.protection).await?;
    sqlx::query("UPDATE websites SET waf = ?, updated_at = ? WHERE id = ?").bind(&new).bind(crate::util::now()).bind(id).execute(&state.db).await?;
    if let Err(e) = crate::routes::websites::apply(&state, &user.username, id).await {
        sqlx::query("UPDATE websites SET waf = ? WHERE id = ?").bind(&r.waf).bind(id).execute(&state.db).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "website.protection", &r.name, "", "").await;
    Ok(Json(view(&state, &new).await))
}

async fn proxy_get(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (r, _) = crate::routes::proxies::row_for(&state, &user, id, act::PROXY_VIEW).await?;
    Ok(Json(view(&state, &r.waf).await))
}

async fn proxy_put(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (r, _) = crate::routes::proxies::row_for(&state, &user, id, act::PROXY_EDIT).await?;
    let new = next_waf(&state, &r.waf, b.protection).await?;
    sqlx::query("UPDATE proxy_hosts SET waf = ?, updated_at = ? WHERE id = ?").bind(&new).bind(crate::util::now()).bind(id).execute(&state.db).await?;
    if let Err(e) = crate::routes::proxies::apply(&state, &user.username, id).await {
        sqlx::query("UPDATE proxy_hosts SET waf = ? WHERE id = ?").bind(&r.waf).bind(id).execute(&state.db).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "proxy.protection", &r.name, "", "").await;
    Ok(Json(view(&state, &new).await))
}

async fn defaults(_user: CurrentUser) -> AppResult<Json<Value>> {
    Ok(Json(json!({
        "preset": Protection::default(),
        "bad_bots": pr::BAD_BOTS,
        "search_bots": pr::SEARCH_BOTS,
        "countries": pr::countries(),
        "hotlink_extensions": pr::HOTLINK_EXTENSIONS,
        "path_presets": {"wordpress": pr::preset_paths("wordpress"), "api": pr::preset_paths("api")},
        "attribution": {"text": pr::ATTRIBUTION, "url": pr::ATTRIBUTION_URL},
    })))
}

async fn geo_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(geo_status(&state).await))
}

async fn geo_update(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let job = state.jobs.start("geo.update", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "security.geo_update", "", "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::GeoUpdate, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

/// The protection part of a WAF JSON column, for the generic update endpoints: kept from the stored row.
pub fn keep_protection(old_json: &str, mut new: WafSite) -> WafSite {
    let old: WafSite = serde_json::from_str(old_json).unwrap_or_default();
    new.protection = old.protection;
    new
}

/// WAF JSON for browsers (no password hashes).
pub fn public_waf(column: &str) -> Value {
    let waf: WafSite = serde_json::from_str(column).unwrap_or_default();
    let mut v = json!(waf);
    v["protection"] = waf.protection.public();
    v
}

// ---------------------------------------------------------------------------------- background work

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            refresh_geo_if_old(&state).await;
            if crate::db::setting(&state, PRESET_KEY).await.is_none() {
                apply_preset(&state).await;
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}

/// Download the country data when it is missing or older than 30 days.
async fn refresh_geo_if_old(state: &AppState) {
    let st = geo_status(state).await;
    let old = st["updated_at"].as_i64().is_none_or(|t| crate::util::now() - t > 30 * 86400);
    if !old {
        return;
    }
    match state.agent.call("system", Op::GeoUpdate).await {
        Ok(v) => tracing::info!("country data: {} {} IPv4 ranges", v["source_month"], v["ranges_v4"]),
        Err(e) => tracing::warn!("country data update: {e}"),
    }
}

/// Once: store the safe preset explicitly in every website/proxy whose WAF JSON has no protection yet, and rewrite
/// all enabled ones (new access log format, protection files). Failures are logged; the rest continues.
async fn apply_preset(state: &AppState) {
    let mut failed = Vec::new();
    for (table, kind) in [("websites", Kind::Website), ("proxy_hosts", Kind::Proxy)] {
        let sql = format!("SELECT id, name, waf, enabled FROM {table} ORDER BY id");
        // the SQL text is built from constants only
        let rows: Vec<(i64, String, String, bool)> = match sqlx::query_as(sqlx::AssertSqlSafe(sql)).fetch_all(&state.db).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("protection preset: {e}");
                return;
            }
        };
        for (id, name, waf_json, enabled) in rows {
            let waf: WafSite = serde_json::from_str(&waf_json).unwrap_or_default();
            if let Ok(s) = serde_json::to_string(&waf) {
                let sql = format!("UPDATE {table} SET waf = ? WHERE id = ?");
                // the SQL text is built from constants only
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&s).bind(id).execute(&state.db).await;
            }
            if !enabled {
                continue;
            }
            let r = match kind {
                Kind::Website => crate::routes::websites::apply(state, "system", id).await,
                _ => crate::routes::proxies::apply(state, "system", id).await,
            };
            if let Err(e) = r {
                tracing::warn!("protection preset for {name}: {e}");
                failed.push(name);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let detail = if failed.is_empty() { "ok".to_string() } else { format!("failed: {}", failed.join(", ")) };
    auth::audit(state, None, "security.protection_preset", "all sites", &detail, "").await;
    let _ = crate::db::set_setting(state, PRESET_KEY, &detail).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use cockpit_proto::protect::{ProtectedPath, ProtectedUser};

    #[test]
    fn crypt_vectors() {
        // Drepper's reference vector; the second value is `openssl passwd -6 -salt anotherlongsaltstring`
        assert_eq!(
            sha512_crypt("Hello world!", "saltstring"),
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        assert_eq!(
            sha512_crypt("a very much longer text to encrypt.  This one even stretches over morethan one line.", "anotherlongsaltstring"),
            "$6$anotherlongsalts$zCB2J77iwc/56nB80mcnR6gCDELuiqcwDzPCm3OZnzRQyxT9pVMJ2vfOf0YI0AvrvfVu.AqASga4nxwhEPO7Z0"
        );
        assert_eq!(new_salt().len(), 16);
    }

    #[test]
    fn passwords_merge() {
        let user = |n: &str, pw: Option<&str>, h: &str| ProtectedUser { name: n.into(), password: pw.map(String::from), hash: h.into() };
        let old = Protection { protected_paths: vec![ProtectedPath { path: "/admin".into(), users: vec![user("bob", None, "$6$s$old")] }], ..Protection::off() };
        // kept, new one hashed
        let new = Protection { protected_paths: vec![ProtectedPath { path: "/admin".into(), users: vec![user("bob", None, ""), user("eve", Some("new password"), "")] }], ..Protection::off() };
        let m = merge_passwords(new, &old).unwrap();
        assert_eq!(m.protected_paths[0].users[0].hash, "$6$s$old");
        assert!(m.protected_paths[0].users[1].hash.starts_with("$6$"));
        assert!(m.protected_paths[0].users[1].password.is_none());
        // a new user without a password is refused
        let bad = Protection { protected_paths: vec![ProtectedPath { path: "/other".into(), users: vec![user("bob", None, "")] }], ..Protection::off() };
        assert!(merge_passwords(bad, &old).is_err());
    }

    #[test]
    fn generic_update_keeps_protection() {
        let mut stored = WafSite::default();
        stored.protection = Protection::off();
        stored.protection.bots.custom_ua = vec!["X".into()];
        let col = serde_json::to_string(&stored).unwrap();
        // the WAF editor sends a WAF without (or with stale) protection
        let incoming: WafSite = serde_json::from_str(r#"{"mode":"block"}"#).unwrap();
        let w = keep_protection(&col, incoming);
        assert_eq!(w.protection.bots.custom_ua, vec!["X".to_string()]);
        assert_eq!(w.mode, cockpit_proto::security::WafMode::Block);
        // hashes are not shown
        let mut s = WafSite::default();
        s.protection.protected_paths = vec![ProtectedPath { path: "/a".into(), users: vec![ProtectedUser { name: "u".into(), password: None, hash: "$6$x$secret".into() }] }];
        let v = public_waf(&serde_json::to_string(&s).unwrap());
        assert!(!v.to_string().contains("secret"));
        assert_eq!(v["protection"]["protected_paths"][0]["users"][0]["has_password"], true);
    }
}
