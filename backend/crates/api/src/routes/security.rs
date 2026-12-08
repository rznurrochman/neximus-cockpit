//! WAF (light nginx rules + optional ModSecurity) and Fail2ban: server-wide settings, events, statistics.
//! Per-site WAF settings travel with the website/proxy (`waf` field); see cockpit_proto::security.
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::security::{f2b_jail_name, F2bJail, F2bSettings, WafGlobal, WafMode, WafSite, F2B_JAILS};
use cockpit_proto::{Component, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/security/waf", get(waf_get).put(waf_put))
        .route("/api/security/waf/events", get(waf_events))
        .route("/api/security/modsecurity/install", post(modsec_install))
        .route("/api/security/fail2ban", get(f2b_get).put(f2b_put))
        .route("/api/security/fail2ban/ban", post(f2b_ban))
        .route("/api/security/fail2ban/unban", post(f2b_unban))
        .route("/api/security/fail2ban/install", post(f2b_install))
}

// ---------- per-site helpers (used by websites.rs / proxies.rs)

/// The `waf` JSON column as the API shows it (defaults filled in).
pub fn waf_of(column: &str) -> Value {
    // password hashes of protected paths stay in the panel
    crate::routes::protection::public_waf(column)
}

/// Validate a site's WAF settings; switching ModSecurity on needs the module installed on this server.
pub async fn check_waf(state: &AppState, old_column: Option<&String>, waf: &WafSite) -> AppResult<()> {
    waf.check().bad()?;
    if waf.modsecurity == WafMode::Off {
        return Ok(());
    }
    let was_on = old_column.and_then(|c| serde_json::from_str::<WafSite>(c).ok()).is_some_and(|w| w.modsecurity != WafMode::Off);
    if was_on {
        return Ok(());
    }
    let st = state.agent.call("system", Op::ModsecStatus).await.unwrap_or(Value::Null);
    if !st["module_loaded"].as_bool().unwrap_or(false) {
        return Err(AppError::bad("ModSecurity is not installed on this server. An administrator can install it under Security → WAF."));
    }
    Ok(())
}

// ---------- settings storage

async fn load_json<T: serde::de::DeserializeOwned + Default>(state: &AppState, key: &str) -> T {
    crate::db::setting(state, key).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Stored Fail2ban settings with every known jail present (new jails appear switched off).
pub fn normalize_f2b(mut s: F2bSettings) -> F2bSettings {
    // settings saved before release 0.2 name the panel's jails "cockpit-*"
    for j in s.jails.iter_mut() {
        j.name = f2b_jail_name(&j.name).to_string();
    }
    s.jails.retain(|j| F2B_JAILS.contains(&j.name.as_str()));
    for name in F2B_JAILS {
        if !s.jails.iter().any(|j| j.name == *name) {
            let enabled = F2bSettings::default().jails.iter().find(|j| j.name == *name).is_some_and(|j| j.enabled);
            s.jails.push(F2bJail { name: name.to_string(), enabled, maxretry: None, findtime: None, bantime: None });
        }
    }
    s.jails.sort_by_key(|j| F2B_JAILS.iter().position(|n| *n == j.name).unwrap_or(usize::MAX));
    s
}

async fn f2b_settings(state: &AppState) -> F2bSettings {
    normalize_f2b(load_json(state, "fail2ban").await)
}

// ---------- WAF

fn day_of(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

async fn waf_view(state: &AppState) -> AppResult<Value> {
    let global: WafGlobal = load_json(state, "waf_global").await;
    let modsec = match state.agent.call("system", Op::ModsecStatus).await {
        Ok(v) => v,
        Err(e) => json!({"installed": false, "module_loaded": false, "crs_version": null, "nginx_version": null, "error": e.message}),
    };
    let today = day_of(crate::util::now());
    let by_reason: Vec<(String, i64)> = sqlx::query_as("SELECT reason, SUM(count) FROM waf_daily WHERE day = ? GROUP BY reason ORDER BY 2 DESC").bind(&today).fetch_all(&state.db).await?;
    let by_site: Vec<(String, i64)> = sqlx::query_as("SELECT site, SUM(count) FROM waf_daily WHERE day = ? GROUP BY site ORDER BY 2 DESC LIMIT 20").bind(&today).fetch_all(&state.db).await?;
    let since = day_of(crate::util::now() - 6 * 86400);
    let days: Vec<(String, i64)> = sqlx::query_as("SELECT day, SUM(count) FROM waf_daily WHERE day >= ? GROUP BY day ORDER BY day").bind(&since).fetch_all(&state.db).await?;
    Ok(json!({
        "global": global,
        "modsecurity": modsec,
        "today": {
            "blocked": by_reason.iter().map(|r| r.1).sum::<i64>(),
            "by_reason": by_reason.iter().map(|(r, c)| json!({"reason": r, "count": c})).collect::<Vec<_>>(),
            "by_site": by_site.iter().map(|(s, c)| json!({"site": s, "count": c})).collect::<Vec<_>>(),
        },
        "last_7_days": days.iter().map(|(d, c)| json!({"day": d, "blocked": c})).collect::<Vec<_>>(),
    }))
}

async fn waf_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(waf_view(&state).await?))
}

async fn waf_put(State(state): State<AppState>, user: CurrentUser, Json(g): Json<WafGlobal>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    g.check().bad()?;
    state.agent.call(&user.username, Op::WafGlobalApply { waf: g.clone() }).await?;
    crate::db::set_setting(&state, "waf_global", &serde_json::to_string(&g).unwrap_or_default()).await?;
    auth::audit(&state, Some(&user), "security.waf_global", "", &format!("blacklist {} whitelist {}", g.blacklist.len(), g.whitelist.len()), "").await;
    Ok(Json(waf_view(&state).await?))
}

#[derive(Deserialize)]
struct EventsQuery {
    site: Option<String>,
    lines: Option<u32>,
}

/// A site/proxy by name: (kind, id, owner_id, feature).
async fn site_owner(state: &AppState, name: &str) -> AppResult<Option<(crate::access::Kind, i64, i64, Feature)>> {
    if let Some((id, o)) = sqlx::query_as::<_, (i64, i64)>("SELECT id, owner_id FROM websites WHERE name = ?").bind(name).fetch_optional(&state.db).await? {
        return Ok(Some((crate::access::Kind::Website, id, o, Feature::WebHosting)));
    }
    if let Some((id, o)) = sqlx::query_as::<_, (i64, i64)>("SELECT id, owner_id FROM proxy_hosts WHERE name = ?").bind(name).fetch_optional(&state.db).await? {
        return Ok(Some((crate::access::Kind::Proxy, id, o, Feature::ProxySsl)));
    }
    Ok(None)
}

async fn waf_events(State(state): State<AppState>, user: CurrentUser, Query(q): Query<EventsQuery>) -> AppResult<Json<Value>> {
    let site = q.site.filter(|s| !s.is_empty());
    match &site {
        Some(s) => {
            cockpit_proto::validate::slug(s).bad()?;
            let (kind, id, owner, feature) = site_owner(&state, s).await?.ok_or_else(|| AppError::not_found("Unknown site."))?;
            user.require(feature)?;
            crate::access::need_id(&state.db, &user, kind, id, owner, crate::access::Level::Viewer).await?;
        }
        None => user.require_admin()?,
    }
    let lines = q.lines.unwrap_or(200).clamp(1, 5000);
    let v = state.agent.call(&user.username, Op::WafLog { site, lines }).await?;
    Ok(Json(if v.is_array() { v } else { v.get("events").cloned().unwrap_or(json!([])) }))
}

async fn modsec_install(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let job = state.jobs.start("modsecurity.install", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "security.modsecurity_install", "", "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::PackageInstall { component: Component::Modsecurity }, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

// ---------- Fail2ban

async fn f2b_view(state: &AppState) -> Value {
    let settings = f2b_settings(state).await;
    let st = match state.agent.call("system", Op::Fail2banStatus).await {
        Ok(v) => v,
        Err(e) => json!({"installed": false, "running": false, "jails": [], "error": e.message}),
    };
    let live = st["jails"].as_array().cloned().unwrap_or_default();
    let jails: Vec<Value> = settings
        .jails
        .iter()
        .map(|j| {
            let l = live.iter().find(|x| x["name"].as_str() == Some(j.name.as_str())).cloned().unwrap_or(Value::Null);
            json!({
                "name": j.name,
                "enabled": j.enabled,
                "active": !l.is_null(),
                "currently_banned": l["currently_banned"].as_i64().unwrap_or(0),
                "total_banned": l["total_banned"].as_i64().unwrap_or(0),
                "banned_ips": l["banned_ips"].clone().as_array().cloned().unwrap_or_default(),
            })
        })
        .collect();
    json!({
        "installed": st["installed"].as_bool().unwrap_or(false),
        "running": st["running"].as_bool().unwrap_or(false),
        "settings": settings,
        "jails": jails,
        "error": st.get("error").cloned().unwrap_or(Value::Null),
    })
}

async fn f2b_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(f2b_view(&state).await))
}

async fn f2b_put(State(state): State<AppState>, user: CurrentUser, Json(s): Json<F2bSettings>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let s = normalize_f2b(s);
    s.check().bad()?;
    state.agent.call(&user.username, Op::Fail2banConfigure { settings: s.clone() }).await?;
    crate::db::set_setting(&state, "fail2ban", &serde_json::to_string(&s).unwrap_or_default()).await?;
    let on: Vec<&str> = s.jails.iter().filter(|j| j.enabled).map(|j| j.name.as_str()).collect();
    auth::audit(&state, Some(&user), "security.fail2ban", "", &on.join(","), "").await;
    Ok(Json(f2b_view(&state).await))
}

#[derive(Deserialize)]
struct BanBody {
    jail: Option<String>,
    ip: String,
}

async fn f2b_ban(State(state): State<AppState>, user: CurrentUser, Json(b): Json<BanBody>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let jail = b.jail.filter(|j| !j.is_empty()).map(|j| f2b_jail_name(&j).to_string()).ok_or_else(|| AppError::bad("Choose a jail."))?;
    state.agent.call(&user.username, Op::Fail2banBan { jail: jail.clone(), ip: b.ip.clone() }).await?;
    auth::audit(&state, Some(&user), "security.ban", &b.ip, &jail, "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn f2b_unban(State(state): State<AppState>, user: CurrentUser, Json(b): Json<BanBody>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let jail = b.jail.filter(|j| !j.is_empty());
    state.agent.call(&user.username, Op::Fail2banUnban { jail: jail.clone(), ip: b.ip.clone() }).await?;
    auth::audit(&state, Some(&user), "security.unban", &b.ip, jail.as_deref().unwrap_or("all"), "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn f2b_install(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let job = state.jobs.start("fail2ban.install", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "security.fail2ban_install", "", "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::PackageInstall { component: Component::Fail2ban }, Some(job.sink())).await;
        if let Err(e) = r {
            job.fail(e.message);
            return;
        }
        let settings = f2b_settings(&state).await;
        job.log("Writing the Cockpit jails");
        let r = state.agent.call_logged(&actor, Op::Fail2banConfigure { settings: settings.clone() }, Some(job.sink())).await;
        if r.is_ok() {
            let _ = crate::db::set_setting(&state, "fail2ban", &serde_json::to_string(&settings).unwrap_or_default()).await;
        }
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

// ---------- WAF statistics (waf_daily)

#[derive(Debug, Clone, PartialEq)]
pub struct Ev {
    pub time: i64,
    pub site: String,
    pub reason: String,
}

/// Events not counted yet. The cursor is (time of the newest counted event, how many events of that exact second
/// were counted), so events sharing a second across two reads are neither lost nor counted twice.
pub fn new_events(mut events: Vec<Ev>, last_t: i64, last_n: usize) -> (Vec<Ev>, i64, usize) {
    events.sort_by_key(|e| e.time);
    let mut seen_at_last = 0usize;
    let mut out = Vec::new();
    for e in events {
        if e.time < last_t {
            continue;
        }
        if e.time == last_t {
            seen_at_last += 1;
            if seen_at_last <= last_n {
                continue;
            }
        }
        out.push(e);
    }
    let (t, n) = match out.last() {
        Some(l) => {
            let t = l.time;
            let n = out.iter().filter(|e| e.time == t).count() + if t == last_t { last_n } else { 0 };
            (t, n)
        }
        None => (last_t, last_n),
    };
    (out, t, n)
}

fn parse_cursor(s: &str) -> (i64, usize) {
    let (t, n) = s.split_once(':').unwrap_or((s, "0"));
    (t.parse().unwrap_or(0), n.parse().unwrap_or(0))
}

async fn collect_waf(state: &AppState) -> AppResult<()> {
    let v = state.agent.call("system", Op::WafLog { site: None, lines: 5000 }).await?;
    let list = if v.is_array() { v } else { v.get("events").cloned().unwrap_or(json!([])) };
    let events: Vec<Ev> = list
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|e| {
            let time = e["time"].as_i64()?;
            let site = e["site"].as_str().filter(|s| !s.is_empty()).or_else(|| e["host"].as_str()).unwrap_or("-").to_string();
            let reason = e["reason"].as_str().filter(|s| !s.is_empty()).unwrap_or("other").to_string();
            Some(Ev { time, site, reason })
        })
        .collect();
    let (last_t, last_n) = parse_cursor(&crate::db::setting(state, "waf_last_event").await.unwrap_or_default());
    let (fresh, t, n) = new_events(events, last_t, last_n);
    let mut counts: std::collections::HashMap<(String, String, String), i64> = Default::default();
    for e in &fresh {
        *counts.entry((e.site.clone(), day_of(e.time), e.reason.clone())).or_default() += 1;
    }
    for ((site, day, reason), c) in counts {
        sqlx::query("INSERT INTO waf_daily (site, day, reason, count) VALUES (?, ?, ?, ?) ON CONFLICT(site, day, reason) DO UPDATE SET count = count + excluded.count")
            .bind(site)
            .bind(day)
            .bind(reason)
            .bind(c)
            .execute(&state.db)
            .await?;
    }
    crate::db::set_setting(state, "waf_last_event", &format!("{t}:{n}")).await?;
    let old = day_of(crate::util::now() - 90 * 86400);
    sqlx::query("DELETE FROM waf_daily WHERE day < ?").bind(old).execute(&state.db).await?;
    Ok(())
}

/// Background work of this module (started by tasks::spawn_all): WAF statistics every 5 minutes.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        loop {
            if let Err(e) = collect_waf(&state).await {
                tracing::debug!("WAF statistics: {e}");
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(t: i64) -> Ev {
        Ev { time: t, site: "s".into(), reason: "sqli".into() }
    }

    #[test]
    fn cursor_dedupes() {
        let (a, t, n) = new_events(vec![ev(10), ev(11), ev(11)], 0, 0);
        assert_eq!((a.len(), t, n), (3, 11, 2));
        // same log read again, plus one more event in the same second and one later
        let (b, t, n) = new_events(vec![ev(10), ev(11), ev(11), ev(11), ev(12)], t, n);
        assert_eq!(b, vec![ev(11), ev(12)]);
        assert_eq!((t, n), (12, 1));
        // nothing new
        let (c, t2, n2) = new_events(vec![ev(12)], t, n);
        assert!(c.is_empty());
        assert_eq!((t2, n2), (12, 1));
        // a newer event in the same second as the cursor
        let (d, t3, n3) = new_events(vec![ev(12), ev(12)], 12, 1);
        assert_eq!(d.len(), 1);
        assert_eq!((t3, n3), (12, 2));
        assert_eq!(parse_cursor("12:2"), (12, 2));
        assert_eq!(parse_cursor(""), (0, 0));
    }

    #[test]
    fn f2b_normalized() {
        let s = normalize_f2b(F2bSettings { jails: vec![F2bJail { name: "bogus".into(), enabled: true, maxretry: None, findtime: None, bantime: None }], ..Default::default() });
        assert_eq!(s.jails.len(), F2B_JAILS.len());
        assert_eq!(s.jails[0].name, "sshd");
        assert!(s.check().is_ok());
        // saved by release 0.1: the old jail names keep their settings under the new names
        let old = F2bSettings {
            jails: vec![
                F2bJail { name: "cockpit-panel".into(), enabled: false, maxretry: Some(3), findtime: None, bantime: None },
                F2bJail { name: "cockpit-waf".into(), enabled: false, maxretry: None, findtime: None, bantime: None },
            ],
            ..Default::default()
        };
        let s = normalize_f2b(old);
        assert_eq!(s.jails.len(), F2B_JAILS.len());
        let panel = s.jails.iter().find(|j| j.name == "neximus-panel").unwrap();
        assert!(!panel.enabled && panel.maxretry == Some(3));
        assert!(!s.jails.iter().find(|j| j.name == "neximus-waf").unwrap().enabled);
        assert!(s.jails.iter().all(|j| !j.name.starts_with("cockpit")));
        assert_eq!(waf_of("{}")["mode"], "off");
        assert_eq!(waf_of("garbage")["paranoia"], 1);
    }
}
