//! Web engines (phase 8): Apache / OpenLiteSpeed behind nginx. Engine status and restart (admin), the safe
//! per-site engine switch (probe → switch → probe → automatic rollback), .htaccess editing, LSCache.
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::routes::websites::{self, Row};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cockpit_proto::engines::{self as eng, Probe};
use cockpit_proto::{Engine, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/web-engines", get(list))
        .route("/api/web-engines/{engine}/restart", post(restart))
        .route("/api/websites/{id}/engine", post(switch))
        .route("/api/websites/{id}/htaccess", get(htaccess_get).put(htaccess_put))
        .route("/api/websites/{id}/lscache", put(lscache_set))
        .route("/api/websites/{id}/lscache/purge", post(lscache_purge))
}

fn parse_engine(s: &str) -> AppResult<Engine> {
    Engine::parse(s).filter(|_| !s.is_empty()).ok_or_else(|| AppError::bad("Engine: nginx, apache or ols."))
}

/// The engine (and for OpenLiteSpeed PHP sites the LSPHP version) must be installed before a site uses it.
pub async fn engine_ready(state: &AppState, actor: &str, engine: Engine, php_version: Option<&str>) -> AppResult<()> {
    if engine == Engine::Nginx {
        return Ok(());
    }
    let st = state.agent.call(actor, Op::WebEngineStatus).await?;
    let installed = st.as_array().and_then(|a| a.iter().find(|e| e["engine"] == engine.as_str())).map(|e| e["installed"] == true).unwrap_or(false);
    if !installed {
        let what = if engine == Engine::Apache { "Apache" } else { "OpenLiteSpeed" };
        return Err(AppError::bad(format!("{what} is not installed: an administrator installs it in System → Packages → {what}.")));
    }
    if engine == Engine::Ols {
        if let Some(v) = php_version {
            cockpit_proto::php::check_lsphp_version(v).map_err(AppError::bad)?;
            let pv = state.agent.call(actor, Op::PhpVersions).await?;
            let has = pv["lsphp"].as_array().is_some_and(|a| a.iter().any(|x| x == v));
            if !has {
                return Err(AppError::bad(format!("LSPHP {v} is not installed: an administrator installs it in System → Packages → LSPHP {v}.")));
            }
        }
    }
    Ok(())
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let mut rows = state.agent.call(&user.username, Op::WebEngineStatus).await?;
    if let Some(a) = rows.as_array_mut() {
        for r in a.iter_mut() {
            let e = r["engine"].as_str().unwrap_or("nginx").to_string();
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM websites WHERE engine = ?").bind(&e).fetch_one(&state.db).await?;
            r["sites"] = json!(n);
            if !user.is_admin() {
                // tenants see what they can choose, not the server's load
                r["status"] = Value::Null;
            }
        }
    }
    Ok(Json(rows))
}

async fn restart(State(state): State<AppState>, user: CurrentUser, Path(engine): Path<String>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let e = parse_engine(&engine)?;
    let r = state.agent.call(&user.username, Op::WebEngineRestart { engine: e }).await?;
    auth::audit(&state, Some(&user), "web_engine.restart", e.label(), "", "").await;
    Ok(Json(r))
}

async fn owned(state: &AppState, user: &CurrentUser, id: i64, lvl: crate::access::Level) -> AppResult<Row> {
    user.require(Feature::WebHosting)?;
    Ok(websites::row_for(state, user, id, lvl).await?.0)
}

pub(crate) async fn probes(state: &AppState, actor: &str, r: &Row) -> AppResult<Vec<Probe>> {
    let spec = websites::spec(state, r).await?;
    let domains = eng::probe_domains(&spec.domains);
    if domains.is_empty() || !r.enabled {
        return Ok(vec![]);
    }
    let v = state.agent.call(actor, Op::SiteProbe { domains, https: spec.tls.cert.is_some() }).await?;
    Ok(serde_json::from_value(v).unwrap_or_default())
}

pub(crate) fn show(p: &[Probe]) -> String {
    p.iter().map(|x| format!("{} {}", x.domain, if x.status == 0 { "no answer".to_string() } else { x.status.to_string() })).collect::<Vec<_>>().join(", ")
}

#[derive(Deserialize)]
struct SwitchBody {
    engine: String,
    #[serde(default)]
    php_version: Option<String>,
}

/// POST /api/websites/{id}/engine → job: probe, switch, wait for the engine, probe again, switch back on a regression.
async fn switch(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<SwitchBody>) -> AppResult<Json<Value>> {
    let old = owned(&state, &user, id, crate::access::act::SITE_SETTINGS).await?;
    let engine = parse_engine(&b.engine)?;
    let mut new = old.clone();
    new.engine = engine.as_str().to_string();
    if let Some(v) = &b.php_version {
        if new.kind != "php" {
            return Err(AppError::bad("Only PHP sites have a PHP version."));
        }
        new.php_version = Some(v.clone());
    }
    if engine != Engine::Ols {
        new.lscache = false;
    }
    if new.engine() == old.engine() && new.php_version == old.php_version {
        return Err(AppError::bad(format!("The site already runs on {}.", engine.label())));
    }
    engine_ready(&state, &user.username, engine, if new.kind == "php" { new.php_version.as_deref() } else { None }).await?;
    websites::spec(&state, &new).await?.check().map_err(AppError::bad)?;
    let job = state.jobs.start("website.engine", user.id);
    let job_id = job.id.clone();
    auth::audit(&state, Some(&user), "website.engine", &old.name, &format!("{} → {}", old.engine().as_str(), engine.as_str()), "").await;
    let actor = user.username.clone();
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            job.log(format!("Checking {} on {} first…", old.name, old.engine().label()));
            let before = probes(&state, &actor, &old).await?;
            if !before.is_empty() {
                job.log(format!("Before: {}", show(&before)));
            }
            websites::save(&state, &new).await?;
            job.log(format!("Moving the site to {}…", engine.label()));
            let site = websites::spec(&state, &new).await?;
            if let Err(e) = state.agent.call_logged(&actor, Op::SiteApply { site }, Some(job.sink())).await {
                websites::save(&state, &old).await?;
                let _ = websites::apply(&state, &actor, id).await;
                return Err(AppError::bad(format!("{} (the site stays on {}).", e.message, old.engine().label())));
            }
            // engines need a moment (OpenLiteSpeed starts LSPHP on the first request)
            let mut after = Vec::new();
            let mut bad = Vec::new();
            for attempt in 0..6 {
                tokio::time::sleep(std::time::Duration::from_secs(if attempt == 0 { 1 } else { 2 })).await;
                after = probes(&state, &actor, &new).await?;
                bad = eng::health_regressions(&before, &after);
                if bad.is_empty() {
                    break;
                }
            }
            if !after.is_empty() {
                job.log(format!("After: {}", show(&after)));
            }
            if !bad.is_empty() {
                job.log(format!("Worse than before: {}. Switching back to {}…", bad.join(", "), old.engine().label()));
                websites::save(&state, &old).await?;
                websites::apply(&state, &actor, id).await?;
                return Err(AppError::bad(format!("{} answered worse than {} ({}); the site was switched back.", engine.label(), old.engine().label(), bad.join(", "))));
            }
            job.log(format!("Done: {} runs on {}.", new.name, engine.label()));
            Ok(json!({"engine": engine.as_str(), "before": before, "after": after}))
        }
        .await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": job_id})))
}

async fn htaccess_get(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let r = owned(&state, &user, id, crate::access::act::SITE_HTACCESS).await?;
    let owner = crate::usage::username(&state, r.owner_id).await?;
    let mut v = state.agent.call(&user.username, Op::HtaccessRead { owner, site: r.name.clone(), web_root: r.web_root.clone() }).await?;
    v["engine"] = json!(r.engine().as_str());
    v["engine_reads_it"] = json!(r.engine().reads_htaccess());
    Ok(Json(v))
}

#[derive(Deserialize)]
struct HtBody {
    content: String,
}

async fn htaccess_put(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<HtBody>) -> AppResult<Json<Value>> {
    let r = owned(&state, &user, id, crate::access::act::SITE_HTACCESS).await?;
    if b.content.len() > 256 * 1024 || b.content.contains('\0') {
        return Err(AppError::bad(".htaccess: at most 256 KB of text."));
    }
    let site = websites::spec(&state, &r).await?;
    let v = state.agent.call(&user.username, Op::HtaccessWrite { site, content: b.content }).await?;
    auth::audit(&state, Some(&user), "website.htaccess", &r.name, "", "").await;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct CacheBody {
    enabled: bool,
}

async fn lscache_set(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<CacheBody>) -> AppResult<Json<Value>> {
    let old = owned(&state, &user, id, crate::access::act::SITE_SETTINGS).await?;
    if old.engine() != Engine::Ols {
        return Err(AppError::bad("LSCache needs the OpenLiteSpeed engine."));
    }
    let mut r = old.clone();
    r.lscache = b.enabled;
    websites::save(&state, &r).await?;
    if let Err(e) = websites::apply(&state, &user.username, id).await {
        websites::save(&state, &old).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "website.lscache", &r.name, if b.enabled { "on" } else { "off" }, "").await;
    Ok(Json(json!({"lscache": b.enabled})))
}

async fn lscache_purge(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let r = owned(&state, &user, id, crate::access::act::SITE_CACHE_PURGE).await?;
    if r.engine() != Engine::Ols {
        return Err(AppError::bad("LSCache needs the OpenLiteSpeed engine."));
    }
    let v = state.agent.call(&user.username, Op::LscachePurge { name: r.name.clone() }).await?;
    auth::audit(&state, Some(&user), "website.lscache_purge", &r.name, "", "").await;
    Ok(Json(json!({"ok": true, "removed": v["removed"]})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migration_defaults() {
        let dir = std::env::temp_dir().join(format!("cockpit-engines-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        sqlx::query("INSERT INTO users (username, password_hash, role, created_at) VALUES ('budi', 'x', 'user', 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO websites (owner_id, name, kind, domains, web_root, preset, php_settings, rewrite, created_at, updated_at) VALUES (1, 'blog', 'php', '[\"blog.example.com\"]', 'public_html', 'none', '{}', '', 0, 0)")
            .execute(&pool)
            .await
            .unwrap();
        let r: Row = sqlx::query_as("SELECT * FROM websites WHERE id = 1").fetch_one(&pool).await.unwrap();
        // existing sites stay on nginx without LSCache
        assert_eq!(r.engine, "nginx");
        assert_eq!(r.engine(), Engine::Nginx);
        assert!(!r.lscache);
        sqlx::query("UPDATE websites SET engine = 'ols', lscache = 1 WHERE id = 1").execute(&pool).await.unwrap();
        let r: Row = sqlx::query_as("SELECT * FROM websites WHERE id = 1").fetch_one(&pool).await.unwrap();
        assert_eq!(r.engine(), Engine::Ols);
        assert!(r.lscache);
        // only known engines
        assert!(sqlx::query("UPDATE websites SET engine = 'iis' WHERE id = 1").execute(&pool).await.is_err());
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_names() {
        assert_eq!(parse_engine("apache").unwrap(), Engine::Apache);
        assert_eq!(parse_engine("ols").unwrap(), Engine::Ols);
        assert!(parse_engine("").is_err());
        assert!(parse_engine("litespeed").is_err());
        let p = |d: &str, s: u16| Probe { domain: d.into(), status: s, size: 0 };
        assert_eq!(show(&[p("a.com", 200), p("b.com", 0)]), "a.com 200, b.com no answer");
    }
}
