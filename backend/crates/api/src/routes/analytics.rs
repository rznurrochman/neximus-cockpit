//! Traffic analytics per site (phase 12, F13), built on the traffic tables filled by metrics.rs: series with bots
//! and response times, totals with unique visitors, top lists (paths, referrers, countries, bots, ...), CSV export,
//! a cross-site summary for admins and per-engine numbers for the dashboard.
use crate::access::{act, Kind};
use crate::auth::{CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::routes::metrics::{bucket_for, day_of, weighted_p95};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use cockpit_proto::protect as pr;
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/websites/{id}/analytics", get(website))
        .route("/api/websites/{id}/analytics/export", get(website_export))
        .route("/api/proxies/{id}/analytics", get(proxy))
        .route("/api/proxies/{id}/analytics/export", get(proxy_export))
        .route("/api/analytics/summary", get(summary))
        .route("/api/analytics/engines", get(engines))
}

#[derive(Deserialize)]
struct RangeQ {
    range: Option<String>,
}

/// Range → (seconds, per-day buckets).
pub fn range_of(r: Option<&str>) -> AppResult<(i64, bool)> {
    Ok(match r.unwrap_or("24h") {
        "1h" => (3600, false),
        "24h" => (86400, false),
        "7d" => (7 * 86400, false),
        "30d" => (30 * 86400, false),
        "90d" => (90 * 86400, true),
        "1y" => (365 * 86400, true),
        _ => return Err(AppError::bad("range: 1h, 24h, 7d, 30d, 90d or 1y.")),
    })
}

fn now_minute() -> i64 {
    let n = crate::util::now();
    n - n % 60
}

/// One bucket of a series.
#[derive(Debug, Default, Clone)]
pub struct Bucket {
    pub t: i64,
    pub c: [i64; 9], // requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, rt_count, rt_sum_ms
    pub p95: Vec<(i64, i64)>,
}

impl Bucket {
    fn add(&mut self, c: &[i64; 9], p95: Option<i64>) {
        for (a, b) in self.c.iter_mut().zip(c) {
            *a += b;
        }
        if let Some(p) = p95 {
            self.p95.push((p, c[7].max(1)));
        }
    }

    fn json(&self) -> Value {
        let avg = (self.c[7] > 0).then(|| self.c[8] / self.c[7]);
        json!({"t": self.t, "requests": self.c[0], "bytes": self.c[1], "s2xx": self.c[2], "s3xx": self.c[3], "s4xx": self.c[4], "s5xx": self.c[5],
            "bots": self.c[6], "avg_ms": avg, "p95_ms": weighted_p95(self.p95.clone())})
    }
}

type MinRow = (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, Option<i64>);

/// Rows (t or day start, counters, p95) of `sites` since `since`: minutes for short ranges, days for long ones.
async fn rows(state: &AppState, sites: &[String], since: i64, daily: bool) -> AppResult<Vec<(String, MinRow)>> {
    let mut out = Vec::new();
    for site in sites {
        let mins: Vec<MinRow> = sqlx::query_as(
            "SELECT t, requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, rt_count, rt_sum_ms, rt_p95_ms FROM traffic_minute WHERE site = ? AND t >= ? ORDER BY t",
        )
        .bind(site)
        .bind(since)
        .fetch_all(&state.db)
        .await?;
        out.extend(mins.into_iter().map(|r| (site.clone(), r)));
        if daily {
            let days: Vec<(String, i64, i64, i64, i64, i64, i64, i64, i64, i64, Option<i64>)> = sqlx::query_as(
                "SELECT day, requests, bytes, s2xx, s3xx, s4xx, s5xx, bots, rt_count, rt_sum_ms, rt_p95_ms FROM traffic_daily WHERE site = ? AND day >= ?",
            )
            .bind(site)
            .bind(day_of(since))
            .fetch_all(&state.db)
            .await?;
            for d in days {
                let t = chrono::NaiveDate::parse_from_str(&d.0, "%Y-%m-%d").ok().and_then(|x| x.and_hms_opt(0, 0, 0)).map(|x| x.and_utc().timestamp()).unwrap_or(0);
                out.push((site.clone(), (t, d.1, d.2, d.3, d.4, d.5, d.6, d.7, d.8, d.9, d.10)));
            }
        }
    }
    Ok(out)
}

/// Rows → buckets (`bucket` seconds wide) in time order.
pub fn bucketize(rows: &[(String, MinRow)], bucket: i64) -> Vec<Bucket> {
    let mut m: BTreeMap<i64, Bucket> = BTreeMap::new();
    for (_, r) in rows {
        let bt = r.0 - r.0.rem_euclid(bucket);
        let b = m.entry(bt).or_insert_with(|| Bucket { t: bt, ..Default::default() });
        b.add(&[r.1, r.2, r.3, r.4, r.5, r.6, r.7, r.8, r.9], r.10);
    }
    m.into_values().collect()
}

fn totals(buckets: &[Bucket]) -> Bucket {
    let mut t = Bucket::default();
    for b in buckets {
        for (a, x) in t.c.iter_mut().zip(b.c.iter()) {
            *a += x;
        }
        t.p95.extend(b.p95.iter().cloned());
    }
    t
}

async fn uniques(state: &AppState, site: &str, since: i64) -> AppResult<i64> {
    let past: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(uniques), 0) FROM traffic_uniques_daily WHERE site = ? AND day >= ?").bind(site).bind(day_of(since)).fetch_one(&state.db).await?;
    let open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_uniques WHERE site = ? AND day >= ?").bind(site).bind(day_of(since)).fetch_one(&state.db).await?;
    Ok(past + open)
}

const TOPS: [(&str, &str); 9] = [
    ("path", "paths"),
    ("referrer", "referrers"),
    ("country", "countries"),
    ("bot", "bots"),
    ("status", "statuses"),
    ("method", "methods"),
    ("ext", "exts"),
    ("ua", "user_agents"),
    ("ip", "ips"),
];

/// Analytics of one site (website or proxy name).
pub async fn site_analytics(state: &AppState, site: &str, range: &str) -> AppResult<Value> {
    let (secs, daily) = range_of(Some(range))?;
    let since = now_minute() - secs;
    let bucket = if daily { 86400 } else { bucket_for(secs) };
    let rs = rows(state, &[site.to_string()], since, daily).await?;
    let series = bucketize(&rs, bucket);
    let t = totals(&series);
    let first_day = day_of(since);
    let waf: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(count), 0) FROM waf_daily WHERE site = ? AND day >= ?").bind(site).bind(&first_day).fetch_one(&state.db).await?;
    let mut top = serde_json::Map::new();
    for (kind, key) in TOPS {
        let list: Vec<(String, i64)> = sqlx::query_as("SELECT key, SUM(count) c FROM traffic_top WHERE site = ? AND kind = ? AND day >= ? GROUP BY key ORDER BY c DESC LIMIT 20")
            .bind(site)
            .bind(kind)
            .bind(&first_day)
            .fetch_all(&state.db)
            .await?;
        top.insert(key.into(), json!(list.into_iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>()));
    }
    let humans = t.c[0] - t.c[6];
    let geo = state.agent.call("system", Op::GeoStatus).await.ok().and_then(|v| v["available"].as_bool()).unwrap_or(false);
    Ok(json!({
        "range": range,
        "bucket": bucket,
        "series": series.iter().map(Bucket::json).collect::<Vec<_>>(),
        "totals": {
            "requests": t.c[0], "bytes": t.c[1], "s2xx": t.c[2], "s3xx": t.c[3], "s4xx": t.c[4], "s5xx": t.c[5],
            "bots": t.c[6], "humans": humans, "bot_ratio": if t.c[0] > 0 { (t.c[6] as f64 / t.c[0] as f64 * 1000.0).round() / 1000.0 } else { 0.0 },
            "uniques": uniques(state, site, since).await?,
            "avg_ms": (t.c[7] > 0).then(|| t.c[8] / t.c[7]), "p95_ms": weighted_p95(t.p95.clone()), "waf_blocked": waf,
        },
        "top": top,
        "geo": {"available": geo, "attribution": {"text": pr::ATTRIBUTION, "url": pr::ATTRIBUTION_URL}},
    }))
}

/// CSV of a series (time in ISO 8601 UTC).
pub fn csv(series: &[Bucket]) -> String {
    let mut s = String::from("time,requests,bytes,s2xx,s3xx,s4xx,s5xx,bots,avg_ms,p95_ms\n");
    for b in series {
        let t = chrono::DateTime::from_timestamp(b.t, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default();
        let avg = if b.c[7] > 0 { (b.c[8] / b.c[7]).to_string() } else { String::new() };
        let p = weighted_p95(b.p95.clone()).map(|x| x.to_string()).unwrap_or_default();
        s.push_str(&format!("{t},{},{},{},{},{},{},{},{avg},{p}\n", b.c[0], b.c[1], b.c[2], b.c[3], b.c[4], b.c[5], b.c[6]));
    }
    s
}

async fn export(state: &AppState, site: &str, range: &str) -> AppResult<Response> {
    let (secs, daily) = range_of(Some(range))?;
    let since = now_minute() - secs;
    let bucket = if daily { 86400 } else { bucket_for(secs) };
    let series = bucketize(&rows(state, &[site.to_string()], since, daily).await?, bucket);
    let name = format!("attachment; filename=\"{site}-{range}.csv\"");
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, name)], csv(&series)).into_response())
}

async fn website_name(state: &AppState, user: &CurrentUser, id: i64) -> AppResult<String> {
    user.require(Feature::WebHosting)?;
    let (r, _) = crate::routes::websites::row_for(state, user, id, act::SITE_VIEW).await?;
    Ok(r.name)
}

async fn proxy_name(state: &AppState, user: &CurrentUser, id: i64) -> AppResult<String> {
    user.require(Feature::ProxySsl)?;
    let (r, _) = crate::routes::proxies::row_for(state, user, id, act::PROXY_VIEW).await?;
    Ok(r.name)
}

async fn website(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    let name = website_name(&state, &user, id).await?;
    Ok(Json(site_analytics(&state, &name, q.range.as_deref().unwrap_or("24h")).await?))
}

async fn website_export(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Response> {
    let name = website_name(&state, &user, id).await?;
    export(&state, &name, q.range.as_deref().unwrap_or("24h")).await
}

async fn proxy(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    let name = proxy_name(&state, &user, id).await?;
    Ok(Json(site_analytics(&state, &name, q.range.as_deref().unwrap_or("24h")).await?))
}

async fn proxy_export(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RangeQ>) -> AppResult<Response> {
    let name = proxy_name(&state, &user, id).await?;
    export(&state, &name, q.range.as_deref().unwrap_or("24h")).await
}

/// (kind, id, name, owner_id, engine) of every website and proxy the caller can see.
async fn visible_sites(state: &AppState, user: &CurrentUser) -> AppResult<Vec<(String, i64, String, i64, String)>> {
    let scope = user.list_scope(None);
    let mut sites: Vec<(String, i64, String, i64, String)> = sqlx::query_as(
        "SELECT 'website', id, name, owner_id, COALESCE(NULLIF(engine, ''), 'nginx') FROM websites WHERE (?1 IS NULL OR owner_id = ?1)
         UNION ALL SELECT 'proxy', id, name, owner_id, 'proxy' FROM proxy_hosts WHERE (?1 IS NULL OR owner_id = ?1)",
    )
    .bind(scope)
    .fetch_all(&state.db)
    .await?;
    if scope.is_some() {
        for id in crate::access::shared_ids(&state.db, user, Kind::Website).await?.into_keys() {
            if let Some(r) = sqlx::query_as::<_, (String, i64, String, i64, String)>("SELECT 'website', id, name, owner_id, COALESCE(NULLIF(engine, ''), 'nginx') FROM websites WHERE id = ?")
                .bind(id)
                .fetch_optional(&state.db)
                .await?
            {
                if !sites.iter().any(|x| x.0 == r.0 && x.1 == r.1) {
                    sites.push(r);
                }
            }
        }
        for id in crate::access::shared_ids(&state.db, user, Kind::Proxy).await?.into_keys() {
            if let Some(r) = sqlx::query_as::<_, (String, i64, String, i64, String)>("SELECT 'proxy', id, name, owner_id, 'proxy' FROM proxy_hosts WHERE id = ?").bind(id).fetch_optional(&state.db).await? {
                if !sites.iter().any(|x| x.0 == r.0 && x.1 == r.1) {
                    sites.push(r);
                }
            }
        }
    }
    Ok(sites)
}

async fn summary(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let range = q.range.as_deref().unwrap_or("24h");
    let (secs, daily) = range_of(Some(range))?;
    let since = now_minute() - secs;
    let sites = visible_sites(&state, &user).await?;
    let owners: HashMap<i64, String> = sqlx::query_as::<_, (i64, String)>("SELECT id, username FROM users").fetch_all(&state.db).await?.into_iter().collect();
    let mut out = Vec::new();
    for (kind, id, name, owner, _) in &sites {
        let rs = rows(&state, std::slice::from_ref(name), since, daily).await?;
        let t = totals(&bucketize(&rs, 86400));
        let err = if t.c[0] > 0 { ((t.c[4] + t.c[5]) as f64 / t.c[0] as f64 * 1000.0).round() / 1000.0 } else { 0.0 };
        out.push(json!({
            "kind": kind, "id": id, "site": name, "owner": owners.get(owner),
            "requests": t.c[0], "bytes": t.c[1], "uniques": uniques(&state, name, since).await?, "bots": t.c[6],
            "bot_ratio": if t.c[0] > 0 { (t.c[6] as f64 / t.c[0] as f64 * 1000.0).round() / 1000.0 } else { 0.0 },
            "s4xx": t.c[4], "s5xx": t.c[5], "error_rate": err, "p95_ms": weighted_p95(t.p95.clone()),
        }));
    }
    out.sort_by(|a, b| b["requests"].as_i64().cmp(&a["requests"].as_i64()));
    Ok(Json(json!({"range": range, "sites": out})))
}

/// Per-engine numbers (dashboard pipeline tile).
pub fn engine_totals(sites: &[(String, i64, String, i64, String)], rows: &[(String, MinRow)]) -> Vec<Value> {
    let engine_of: HashMap<&str, &str> = sites.iter().map(|s| (s.2.as_str(), s.4.as_str())).collect();
    let mut acc: BTreeMap<String, (i64, i64, Vec<(i64, i64)>)> = BTreeMap::new();
    for e in ["nginx", "apache", "ols", "proxy"] {
        acc.insert(e.to_string(), (0, 0, vec![]));
    }
    for (site, r) in rows {
        let Some(e) = engine_of.get(site.as_str()) else { continue };
        let a = acc.entry(e.to_string()).or_default();
        a.0 += r.1;
        a.1 += r.6;
        if let Some(p) = r.10 {
            a.2.push((p, r.8.max(1)));
        }
    }
    acc.into_iter()
        .map(|(e, (req, s5, p))| {
            let n = sites.iter().filter(|s| s.4 == e).count();
            json!({"engine": e, "sites": n, "requests": req, "s5xx": s5, "p95_ms": weighted_p95(p)})
        })
        .collect()
}

async fn engines(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RangeQ>) -> AppResult<Json<Value>> {
    let secs = match q.range.as_deref().unwrap_or("24h") {
        "1h" => 3600,
        "24h" => 86400,
        _ => return Err(AppError::bad("range: 1h or 24h.")),
    };
    let sites = visible_sites(&state, &user).await?;
    let names: Vec<String> = sites.iter().map(|s| s.2.clone()).collect();
    let rs = rows(&state, &names, now_minute() - secs, false).await?;
    Ok(Json(json!({"engines": engine_totals(&sites, &rs)})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(t: i64, req: i64, bots: i64, rt_n: i64, rt_sum: i64, p95: Option<i64>) -> MinRow {
        (t, req, req * 100, req, 0, 0, 0, bots, rt_n, rt_sum, p95)
    }

    #[test]
    fn ranges() {
        assert_eq!(range_of(None).unwrap(), (86400, false));
        assert_eq!(range_of(Some("1y")).unwrap(), (365 * 86400, true));
        assert!(range_of(Some("2d")).is_err());
    }

    #[test]
    fn buckets_and_percentiles() {
        let rows = vec![
            ("a".to_string(), r(0, 10, 2, 10, 1000, Some(200))),
            ("a".to_string(), r(60, 10, 0, 10, 3000, Some(500))),
            ("a".to_string(), r(240, 5, 5, 0, 0, None)),
        ];
        let b = bucketize(&rows, 240);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].c[0], 20);
        let j = b[0].json();
        assert_eq!(j["avg_ms"], 200);
        assert_eq!(j["p95_ms"], 500);
        assert_eq!(b[1].json()["avg_ms"], Value::Null);
        let t = totals(&b);
        assert_eq!(t.c[6], 7);
        assert_eq!(weighted_p95(vec![(100, 95), (900, 5)]), Some(100));
        assert_eq!(weighted_p95(vec![(100, 90), (900, 10)]), Some(900));
        assert_eq!(weighted_p95(vec![]), None);
        let c = csv(&b);
        assert!(c.starts_with("time,requests,bytes"));
        assert!(c.contains("1970-01-01T00:00:00Z,20,2000,20,0,0,0,2,200,500"));
    }

    #[test]
    fn per_engine() {
        let sites = vec![
            ("website".to_string(), 1, "shop".to_string(), 1, "nginx".to_string()),
            ("website".to_string(), 2, "blog".to_string(), 1, "ols".to_string()),
            ("proxy".to_string(), 3, "app".to_string(), 1, "proxy".to_string()),
        ];
        let rows = vec![
            ("shop".to_string(), r(0, 10, 0, 10, 100, Some(30))),
            ("blog".to_string(), r(0, 4, 0, 4, 40, Some(80))),
            ("app".to_string(), r(0, 6, 0, 0, 0, None)),
            ("gone".to_string(), r(0, 99, 0, 0, 0, None)),
        ];
        let e = engine_totals(&sites, &rows);
        let by: HashMap<String, &Value> = e.iter().map(|v| (v["engine"].as_str().unwrap().to_string(), v)).collect();
        assert_eq!(by["nginx"]["requests"], 10);
        assert_eq!(by["ols"]["p95_ms"], 80);
        assert_eq!(by["proxy"]["requests"], 6);
        assert_eq!(by["apache"]["requests"], 0);
        assert_eq!(by["apache"]["sites"], 0);
    }

    async fn test_state(name: &str) -> AppState {
        let dir = std::env::temp_dir().join(format!("cockpit-analytics-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        let mut cfg = crate::state::Config::from_env();
        cfg.agent_socket = dir.join("no-agent.sock");
        AppState {
            agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
            cfg: std::sync::Arc::new(cfg),
            db: pool,
            vault: crate::crypto::Vault::from_key([7u8; 32]),
            jwt_key: std::sync::Arc::new(vec![1; 32]),
            jobs: crate::jobs::Jobs::default(),
            docker: None,
            limiter: crate::util::RateLimiter::default(),
            stats: crate::system::StatsHub::default(),
        }
    }

    #[tokio::test]
    async fn store_rollup_and_report() {
        let state = test_state("flow").await;
        let db = &state.db;
        let now = crate::util::now();
        let t = now - now % 60 - 120;
        let today = day_of(now);
        let collect = json!({"sites": {"shop": {
            "minutes": [{"t": t, "requests": 10, "bytes": 1000, "s2xx": 9, "s3xx": 0, "s4xx": 1, "s5xx": 0, "bots": 3, "rt_count": 10, "rt_sum_ms": 1500, "rt_p95_ms": 400}],
            "paths": {"/": 10}, "referrers": {"www.google.com": 4}, "countries": {"ID": 7, "US": 3}, "bots": {"search:Googlebot": 3},
            "methods": {"GET": 10}, "exts": {"(none)": 10}, "ips": {"203.0.113.7": 10}, "statuses": {"200": 9}, "user_agents": {"x": 10},
            "uniques": {today.clone(): ["0123456789abcdef", "fedcba9876543210", "not-a-hash"]},
        }}});
        crate::routes::metrics::store_traffic(&state, &collect).await.unwrap();
        // the same minute again (a second call): counters add up, p95 keeps the larger value, hashes stay unique
        let again = json!({"sites": {"shop": {"minutes": [{"t": t, "requests": 2, "bytes": 0, "s2xx": 2, "s3xx": 0, "s4xx": 0, "s5xx": 0, "bots": 0, "rt_count": 2, "rt_sum_ms": 100, "rt_p95_ms": 90}],
            "uniques": {today.clone(): ["0123456789abcdef"]}}}});
        crate::routes::metrics::store_traffic(&state, &again).await.unwrap();
        let (req, bots, p95): (i64, i64, Option<i64>) = sqlx::query_as("SELECT requests, bots, rt_p95_ms FROM traffic_minute WHERE site = 'shop'").fetch_one(db).await.unwrap();
        assert_eq!((req, bots, p95), (12, 3, Some(400)));
        let u: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_uniques").fetch_one(db).await.unwrap();
        assert_eq!(u, 2, "bad hashes are dropped, duplicates ignored");
        let a = site_analytics(&state, "shop", "24h").await.unwrap();
        assert_eq!(a["totals"]["requests"], 12);
        assert_eq!(a["totals"]["bots"], 3);
        assert_eq!(a["totals"]["humans"], 9);
        assert_eq!(a["totals"]["uniques"], 2);
        assert_eq!(a["totals"]["p95_ms"], 400);
        assert_eq!(a["top"]["countries"][0]["key"], "ID");
        assert_eq!(a["top"]["referrers"][0]["key"], "www.google.com");
        assert_eq!(a["top"]["bots"][0]["key"], "search:Googlebot");
        // a finished day: the hashes become a count, minutes older than 30 days become a day
        sqlx::query("UPDATE traffic_uniques SET day = '2000-01-01'").execute(db).await.unwrap();
        sqlx::query("UPDATE traffic_minute SET t = ?").bind(now - 40 * 86400).execute(db).await.unwrap();
        crate::routes::metrics::rollup(&state).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_uniques").fetch_one(db).await.unwrap();
        assert_eq!(left, 0);
        let gone: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM traffic_uniques_daily").fetch_one(db).await.unwrap();
        assert_eq!(gone, 0, "older than a year: pruned");
        let (req, bots, p95): (i64, i64, Option<i64>) = sqlx::query_as("SELECT requests, bots, rt_p95_ms FROM traffic_daily WHERE site = 'shop'").fetch_one(db).await.unwrap();
        assert_eq!((req, bots, p95), (12, 3, Some(400)));
        let y = site_analytics(&state, "shop", "1y").await.unwrap();
        assert_eq!(y["totals"]["requests"], 12);
        assert_eq!(y["bucket"], 86400);
        // the new top kinds are accepted by the table
        sqlx::query("INSERT INTO traffic_top (site, day, kind, key, count) VALUES ('shop', '2026-01-01', 'country', 'ID', 1)").execute(db).await.unwrap();
        assert!(sqlx::query("INSERT INTO traffic_top (site, day, kind, key, count) VALUES ('shop', '2026-01-01', 'nope', 'x', 1)").execute(db).await.is_err());
    }
}
