//! Phase 12 F8: clone a website (copy or staging, with its database), push a staging copy back onto production
//! (backup first, health probe, automatic restore), per-site hardening (noindex, WordPress rules).
//! docs/API.md "Phase 12 — F8 Staging & F10 WordPress".
use crate::access::{self, act, Kind, Level};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::jobs::JobHandle;
use crate::routes::databases::{self as dbs, engine::Engine as DbEngine, DbRow};
use crate::routes::web_engines;
use crate::routes::websites::{self, Row, SslRequest};
use crate::state::AppState;
use crate::util::{clean_domains, json_list, now, to_json_list};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cockpit_proto::engines as eng;
use cockpit_proto::protect::{ProtectedPath, ProtectedUser};
use cockpit_proto::wordpress::{self as wp, SiteHardening, WpAction, WpOption, WpSite};
use cockpit_proto::{validate, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/websites/{id}/clone", post(clone))
        .route("/api/websites/{id}/push", post(push))
        .route("/api/websites/{id}/staging", get(staging))
        .route("/api/websites/{id}/hardening", put(hardening))
}

// ---- helpers shared with the WordPress toolkit

/// Wait for a job started by another module; its result, or its error.
pub(crate) async fn wait_job(state: &AppState, id: &str) -> AppResult<Value> {
    loop {
        match state.jobs.get(id) {
            None => return Err(AppError::internal("A step's job disappeared.")),
            Some(j) if j.status == "running" => tokio::time::sleep(Duration::from_millis(500)).await,
            Some(j) if j.status == "done" => return Ok(j.result),
            Some(j) => return Err(AppError::bad(j.error.unwrap_or_else(|| "A step failed.".into()))),
        }
    }
}

/// The WP-CLI view of a website.
pub(crate) async fn wp_site(state: &AppState, r: &Row) -> AppResult<WpSite> {
    Ok(WpSite { owner: crate::usage::username(state, r.owner_id).await?, name: r.name.clone(), web_root: r.web_root.clone(), php_version: r.php_version.clone() })
}

/// The site's URL (https when it has a usable certificate) on its first plain domain.
pub(crate) async fn site_url(state: &AppState, r: &Row) -> AppResult<Option<String>> {
    let tls = websites::tls_of(state, r.cert_id, r.force_https, r.http2, r.hsts).await?;
    let host = json_list(&r.domains).into_iter().find(|d| !d.starts_with("*."));
    Ok(host.map(|h| format!("{}://{h}", if tls.cert.is_some() { "https" } else { "http" })))
}

/// The panel database a site's wp-config.php / .env names (same owner), with the parsed config.
pub(crate) async fn site_db(state: &AppState, actor: &str, r: &Row) -> AppResult<(Value, Option<DbRow>)> {
    let owner = crate::usage::username(state, r.owner_id).await?;
    let cfg = state.agent.call(actor, Op::SiteDbConfigRead { owner, site: r.name.clone(), web_root: r.web_root.clone() }).await?;
    if cfg.is_null() {
        return Ok((cfg, None));
    }
    let engine = match (cfg["kind"].as_str(), cfg["extra"].as_str()) {
        (Some("laravel"), Some("pgsql")) => "postgres",
        _ => "mariadb",
    };
    let name = cfg["db_name"].as_str().unwrap_or("");
    let id: Option<i64> = sqlx::query_scalar("SELECT id FROM databases WHERE engine = ? AND name = ? AND owner_id = ?").bind(engine).bind(name).bind(r.owner_id).fetch_optional(&state.db).await?;
    let row = match id {
        Some(id) => sqlx::query_as::<_, DbRow>(
            "SELECT d.id, d.owner_id, u.username AS owner, d.engine, d.name, d.note, d.source, d.created_at FROM databases d JOIN users u ON u.id = d.owner_id WHERE d.id = ?",
        )
        .bind(id)
        .fetch_optional(&state.db)
        .await?,
        None => None,
    };
    Ok((cfg, row))
}

/// Per-item backup of a website's folder → (backup id, file name).
pub(crate) async fn backup_site(state: &AppState, user: &CurrentUser, site_id: i64, job: &JobHandle) -> AppResult<(i64, String)> {
    job.log("Backing up the site's files…");
    let jid = crate::routes::backups::start(state, user, "site", site_id, None).await?;
    let (bid, file): (i64, String) = sqlx::query_as("SELECT id, file_name FROM backups WHERE kind = 'site' AND target_id = ? ORDER BY id DESC LIMIT 1").bind(site_id).fetch_one(&state.db).await?;
    wait_job(state, &jid).await.map_err(|e| AppError::bad(format!("The backup failed, nothing was changed: {}", e.message)))?;
    job.log(format!("  {file}"));
    Ok((bid, file))
}

/// Per-item backup of a database → backup id.
pub(crate) async fn backup_db(state: &AppState, user: &CurrentUser, db: &DbRow, job: &JobHandle) -> AppResult<i64> {
    job.log(format!("Backing up the database {}…", db.name));
    let jid = dbs::backup_database(state, user, db.id, None).await?;
    let r = wait_job(state, &jid).await.map_err(|e| AppError::bad(format!("The database backup failed, nothing was changed: {}", e.message)))?;
    job.log(format!("  {}", r["file_name"].as_str().unwrap_or("")));
    r["backup_id"].as_i64().ok_or_else(|| AppError::internal("The database backup has no id."))
}

/// Put a site's folder and (optionally) its database back from per-item backups.
pub(crate) async fn restore(state: &AppState, user: &CurrentUser, r: &Row, site_file: Option<&str>, db_backup: Option<i64>, job: &JobHandle) -> AppResult<()> {
    let owner = crate::usage::username(state, r.owner_id).await?;
    if let Some(f) = site_file {
        job.log(format!("Restoring the files from {f}…"));
        state.agent.call_logged(&user.username, Op::SiteRestoreReplace { owner, site: r.name.clone(), file: f.to_string() }, Some(job.sink())).await?;
    }
    if let Some(b) = db_backup {
        job.log("Restoring the database…");
        let jid = dbs::restore_database(state, user, b).await?;
        wait_job(state, &jid).await?;
    }
    Ok(())
}

/// Probe until the answers are not worse than `before` (engines and PHP need a moment), at most ~8 s.
pub(crate) async fn probe_after(state: &AppState, actor: &str, r: &Row, before: &[eng::Probe]) -> AppResult<(Vec<eng::Probe>, Vec<String>)> {
    let (mut after, mut bad) = (Vec::new(), Vec::new());
    for attempt in 0..4 {
        tokio::time::sleep(Duration::from_secs(if attempt == 0 { 1 } else { 2 })).await;
        after = web_engines::probes(state, actor, r).await?;
        bad = eng::health_regressions(before, &after);
        if bad.is_empty() {
            break;
        }
    }
    Ok((after, bad))
}

/// Copy one database into another through a temporary dump in the owner's backup folder.
async fn copy_db(state: &AppState, from: &DbRow, to: &DbRow, job: &JobHandle) -> AppResult<()> {
    let e = DbEngine::parse(&from.engine)?;
    let dir = dbs::backup_dir(&from.owner);
    tokio::fs::create_dir_all(&dir).await?;
    let tmp = dir.join(format!(".copy-{}-{}.sql.gz", from.name, crate::crypto::token(6)));
    job.log(format!("Copying the database {} → {}…", from.name, to.name));
    let r = async {
        dbs::dump_to(from, e, &tmp, job).await?;
        dbs::import_file(state, to, e, &tmp, job).await
    }
    .await;
    let _ = tokio::fs::remove_file(&tmp).await;
    r
}

async fn wp_run(state: &AppState, actor: &str, site: &WpSite, action: WpAction, job: Option<&JobHandle>) -> AppResult<Value> {
    state.agent.call_logged(actor, Op::WpRun { site: site.clone(), action }, job.map(|j| j.sink())).await
}

async fn wp_option(state: &AppState, actor: &str, site: &WpSite, name: WpOption) -> AppResult<String> {
    let v = wp_run(state, actor, site, WpAction::OptionGet { name }, None).await?;
    Ok(v["output"].as_str().unwrap_or("").trim().to_string())
}

async fn is_wordpress(state: &AppState, actor: &str, site: &WpSite) -> AppResult<bool> {
    let v = state.agent.call(actor, Op::WpDetect { sites: vec![site.clone()] }).await?;
    Ok(v[0]["version"].is_string())
}

async fn wp_cli_installed(state: &AppState, actor: &str) -> bool {
    state.agent.call(actor, Op::WpCliStatus).await.map(|v| v["installed"] == true).unwrap_or(false)
}

/// A database name for a clone: "<owner>_<site>" for tenants (owner prefix added by the databases module),
/// letters/digits/_ only, ≤ 48 characters, unique.
async fn free_db_name(db: &sqlx::SqlitePool, engine: &str, owner: &str, owner_admin: bool, site: &str) -> AppResult<String> {
    let base: String = site.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let base = if base.starts_with(|c: char| c.is_ascii_alphabetic()) { base } else { format!("db_{base}") };
    let prefix = if owner_admin { String::new() } else { format!("{owner}_") };
    for n in 0..100 {
        let suffix = if n == 0 { String::new() } else { format!("_{n}") };
        let room = 48usize.saturating_sub(prefix.len() + suffix.len());
        let name = format!("{prefix}{}{suffix}", &base[..base.len().min(room)]);
        if validate::db_name(&name).is_err() {
            break;
        }
        let used: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM databases WHERE engine = ?1 AND name = ?2) + (SELECT COUNT(*) FROM database_users WHERE engine = ?1 AND username = ?2)")
            .bind(engine)
            .bind(&name)
            .fetch_one(db)
            .await?;
        if used == 0 {
            return Ok(name);
        }
    }
    Err(AppError::conflict("No free database name for the copy."))
}

// ---- clone

#[derive(Deserialize)]
struct BasicAuth {
    user: String,
    password: String,
}

#[derive(Deserialize)]
struct CloneBody {
    name: String,
    domains: Vec<String>,
    /// staging (default) | copy
    #[serde(default, rename = "as")]
    as_: Option<String>,
    #[serde(default)]
    with_database: Option<bool>,
    #[serde(default)]
    search_replace: Option<bool>,
    #[serde(default)]
    basic_auth: Option<BasicAuth>,
    #[serde(default)]
    ssl: Option<SslRequest>,
}

async fn clone(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<CloneBody>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (src, _) = websites::row_for(&state, &user, id, act::SITE_CLONE).await?;
    let staging = match b.as_.as_deref().unwrap_or("staging") {
        "staging" => true,
        "copy" => false,
        _ => return Err(AppError::bad("as: staging or copy.")),
    };
    let with_db = b.with_database.unwrap_or(true);
    if with_db {
        user.require(Feature::Dbms)?;
    }
    let name = b.name.trim().to_string();
    validate::slug(&name).bad()?;
    let domains = clean_domains(&b.domains);
    validate::domains(&domains).bad()?;
    if domains.iter().all(|d| d.starts_with("*.")) {
        return Err(AppError::bad("Give the copy at least one plain domain."));
    }
    let used = crate::usage::usage(&state, src.owner_id).await?.websites;
    let max = crate::auth::load_permissions(&state, src.owner_id).await?.max_websites;
    user.quota("websites", used, max)?;
    websites::name_free(&state, &name).await?;
    websites::domains_free(&state, &domains, None, None).await?;
    let owner = crate::usage::username(&state, src.owner_id).await?;
    let src_site = wp_site(&state, &src).await?;
    let is_wp = is_wordpress(&state, &user.username, &src_site).await?;
    let replace = b.search_replace.unwrap_or(true) && is_wp;
    if replace && !wp_cli_installed(&state, &user.username).await {
        return Err(AppError::bad("This is a WordPress site: WP-CLI is needed to change its URLs. An administrator installs it from Websites → WordPress."));
    }
    // the copy's settings: the source's, its own domains, no certificate, staging rules
    let mut waf: cockpit_proto::security::WafSite = serde_json::from_str(&src.waf).unwrap_or_default();
    if let Some(ba) = &b.basic_auth {
        let mut p = waf.protection.clone();
        p.protected_paths.retain(|x| x.path != "/");
        p.protected_paths.insert(0, ProtectedPath { path: "/".into(), users: vec![ProtectedUser { name: ba.user.trim().to_string(), password: Some(ba.password.clone()), hash: String::new() }] });
        p.check().map_err(AppError::bad)?;
        waf.protection = crate::routes::protection::merge_passwords(p, &waf.protection)?;
    }
    crate::routes::security::check_waf(&state, None, &waf).await?;
    let mut hard = src.hardening();
    if staging {
        hard.noindex = true;
    }
    let t = now();
    let new_id = sqlx::query(
        "INSERT INTO websites (owner_id, name, kind, domains, web_root, php_version, preset, php_settings, force_https, http2, hsts, rewrite, client_max_body_mb, enabled, waf, engine, lscache, staging_of, hardening, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(src.owner_id)
    .bind(&name)
    .bind(&src.kind)
    .bind(to_json_list(&domains))
    .bind(&src.web_root)
    .bind(&src.php_version)
    .bind(&src.preset)
    .bind(&src.php_settings)
    .bind(src.force_https)
    .bind(src.http2)
    .bind(src.hsts && !staging)
    .bind(&src.rewrite)
    .bind(src.client_max_body_mb)
    .bind(serde_json::to_string(&waf).unwrap_or_else(|_| "{}".into()))
    .bind(src.engine().as_str())
    .bind(src.lscache)
    .bind(if staging { Some(src.id) } else { None })
    .bind(serde_json::to_string(&hard).unwrap_or_else(|_| "{}".into()))
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    auth::audit(&state, Some(&user), "website.clone", &src.name, &format!("→ {name} ({})", if staging { "staging" } else { "copy" }), "").await;
    let job = state.jobs.start("website.clone", user.id);
    let job_id = job.id.clone();
    let ssl = b.ssl.filter(|s| s.issue);
    tokio::spawn(async move {
        let mut created_db: Option<(i64, i64)> = None;
        let r: AppResult<Value> = async {
            job.log(format!("Copying sites/{} → sites/{name}…", src.name));
            let c = state.agent.call_logged(&user.username, Op::SiteClone { owner: owner.clone(), from: src.name.clone(), to: name.clone(), web_root: src.web_root.clone() }, Some(job.sink())).await?;
            job.log(format!("  {} files, {} MB", c["files"], c["bytes"].as_u64().unwrap_or(0) / (1024 * 1024)));
            let new_row = websites::row(&state, new_id).await?;
            let url = format!("{}://{}", if ssl.is_some() { "https" } else { "http" }, domains.iter().find(|d| !d.starts_with("*.")).cloned().unwrap_or_default());
            let mut db_out = Value::Null;
            if with_db {
                let (cfg, src_db) = site_db(&state, &user.username, &src).await?;
                match (cfg.is_null(), src_db) {
                    (true, _) => job.log("No wp-config.php or Laravel .env: only the files were copied."),
                    (false, None) => {
                        return Err(AppError::bad(format!(
                            "The site uses the database \"{}\", which is not a panel database of its owner: clone it without the database.",
                            cfg["db_name"].as_str().unwrap_or("?")
                        )))
                    }
                    (false, Some(src_db)) => {
                        let (owner_admin,): (bool,) = sqlx::query_as("SELECT role = 'admin' FROM users WHERE id = ?").bind(src.owner_id).fetch_one(&state.db).await?;
                        let dbname = free_db_name(&state.db, &src_db.engine, &owner, owner_admin, &name).await?;
                        job.log(format!("Creating the database {dbname}…"));
                        let req = dbs::CreateReq { engine: src_db.engine.clone(), name: dbname.clone(), user: Some(dbs::NewUser { username: dbname.clone(), password: None }), note: Some(format!("copy of {}", src_db.name)), owner_id: Some(src.owner_id) };
                        let Json(made) = dbs::create(State(state.clone()), user.clone(), HeaderMap::new(), Json(req)).await?;
                        let (did, uid) = (made["database"]["id"].as_i64().unwrap_or(0), made["user"]["id"].as_i64().unwrap_or(0));
                        created_db = Some((did, uid));
                        let password = made["password"].as_str().unwrap_or("").to_string();
                        let (to_db, _) = dbs::load_db(&state, &user, did, Level::Owner).await?;
                        copy_db(&state, &src_db, &to_db, &job).await?;
                        job.log(format!("Pointing {} at {dbname}…", cfg["file"].as_str().unwrap_or("the config")));
                        let laravel_url = if cfg["kind"] == "laravel" { Some(url.clone()) } else { None };
                        state
                            .agent
                            .call(&user.username, Op::SiteDbConfigWrite { owner: owner.clone(), site: name.clone(), web_root: src.web_root.clone(), db_name: dbname.clone(), db_user: dbname.clone(), db_password: password, url: laravel_url })
                            .await?;
                        db_out = json!({"id": did, "name": dbname, "user_id": uid, "username": dbname});
                    }
                }
            }
            let mut replaced = Value::Null;
            if replace {
                let site = wp_site(&state, &new_row).await?;
                let old = wp_option(&state, &user.username, &site, WpOption::Home).await?;
                if !old.is_empty() && old.trim_end_matches('/') != url {
                    job.log(format!("Replacing {old} → {url}…"));
                    let v = wp_run(&state, &user.username, &site, WpAction::SearchReplace { from: old.trim_end_matches('/').to_string(), to: url.clone(), dry_run: false }, Some(&job)).await?;
                    replaced = v["replacements"].clone();
                }
            }
            sqlx::query("UPDATE websites SET enabled = 1, updated_at = ? WHERE id = ?").bind(now()).bind(new_id).execute(&state.db).await?;
            websites::apply(&state, &user.username, new_id).await?;
            job.log(format!("{name} is ready: {url}"));
            let mut out = json!({"website_id": new_id, "name": name, "url": url, "database": db_out, "replaced": replaced});
            if let Some(ssl) = &ssl {
                match crate::routes::certificates::issue_for(&state, &user, src.owner_id, &name, &domains, ssl, crate::routes::certificates::Attach::Website(new_id)).await {
                    Ok((cert_id, cert_job)) => {
                        job.log("A Let's Encrypt certificate is being requested (separate job).");
                        out["cert_id"] = json!(cert_id);
                        out["cert_job_id"] = json!(cert_job);
                    }
                    Err(e) => {
                        job.log(format!("The certificate request failed: {} (the site works over HTTP; request it from SSL).", e.message));
                    }
                }
            }
            Ok(out)
        }
        .await;
        if r.is_err() {
            job.log("Removing what the clone created…");
            let _ = state.agent.call(&user.username, Op::SiteRemove { name: name.clone(), owner: owner.clone(), remove_files: true }).await;
            let _ = sqlx::query("DELETE FROM websites WHERE id = ?").bind(new_id).execute(&state.db).await;
            if let Some((did, uid)) = created_db {
                if did > 0 {
                    let _ = dbs::remove(State(state.clone()), user.clone(), HeaderMap::new(), Path(did)).await;
                }
                if uid > 0 {
                    let _ = dbs::remove_user(State(state.clone()), user.clone(), HeaderMap::new(), Path(uid)).await;
                }
            }
        }
        job.finish(r);
    });
    Ok(Json(json!({"job_id": job_id, "website_id": new_id})))
}

// ---- push

#[derive(Deserialize)]
struct PushBody {
    #[serde(default)]
    files: Option<bool>,
    #[serde(default)]
    database: Option<bool>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    delete: Option<bool>,
}

async fn push(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<PushBody>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (stg, _) = websites::row_for(&state, &user, id, act::SITE_PUSH).await?;
    let prod_id = stg.staging_of.ok_or_else(|| AppError::bad("This website is not a staging copy."))?;
    let (prod, _) = websites::row_for(&state, &user, prod_id, act::SITE_PUSH).await?;
    if prod.owner_id != stg.owner_id {
        return Err(AppError::bad("The staging copy and the production site belong to different users."));
    }
    let (files, database) = (b.files.unwrap_or(true), b.database.unwrap_or(false));
    if !files && !database {
        return Err(AppError::bad("Choose files, the database or both."));
    }
    if database {
        user.require(Feature::Dbms)?;
    }
    let exclude = b.exclude.unwrap_or_else(|| wp::PUSH_DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect());
    wp::push_excludes(&exclude).bad()?;
    let delete = b.delete.unwrap_or(false);
    // the databases before anything starts
    let dbs_pair = if database {
        let (_, sdb) = site_db(&state, &user.username, &stg).await?;
        let (_, pdb) = site_db(&state, &user.username, &prod).await?;
        match (sdb, pdb) {
            (Some(s), Some(p)) if s.id != p.id && s.engine == p.engine => Some((s, p)),
            (Some(s), Some(p)) if s.id == p.id => return Err(AppError::bad(format!("Both sites use the database {}: nothing to push.", s.name))),
            _ => return Err(AppError::bad("Both sites need a panel database (named in wp-config.php or .env) to push the database.")),
        }
    } else {
        None
    };
    let owner = crate::usage::username(&state, prod.owner_id).await?;
    auth::audit(&state, Some(&user), "website.push", &stg.name, &format!("→ {} (files: {files}, database: {database})", prod.name), "").await;
    let job = state.jobs.start("website.push", user.id);
    let job_id = job.id.clone();
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            let site_backup = if files { Some(backup_site(&state, &user, prod.id, &job).await?) } else { None };
            let db_backup = match &dbs_pair {
                Some((_, p)) => Some(backup_db(&state, &user, p, &job).await?),
                None => None,
            };
            let before = web_engines::probes(&state, &user.username, &prod).await?;
            if !before.is_empty() {
                job.log(format!("Production before: {}", web_engines::show(&before)));
            }
            let step: AppResult<()> = async {
                if files {
                    state.agent.call_logged(&user.username, Op::SiteSync { owner: owner.clone(), from: stg.name.clone(), to: prod.name.clone(), exclude: exclude.clone(), delete }, Some(job.sink())).await?;
                }
                if let Some((s, p)) = &dbs_pair {
                    let prod_site = wp_site(&state, &prod).await?;
                    let stg_site = wp_site(&state, &stg).await?;
                    let wordpress = is_wordpress(&state, &user.username, &prod_site).await? && wp_cli_installed(&state, &user.username).await;
                    let urls = if wordpress {
                        Some((wp_option(&state, &user.username, &stg_site, WpOption::Home).await?, wp_option(&state, &user.username, &prod_site, WpOption::Home).await?))
                    } else {
                        None
                    };
                    copy_db(&state, s, p, &job).await?;
                    if let Some((from, to)) = urls {
                        let (from, to) = (from.trim_end_matches('/').to_string(), to.trim_end_matches('/').to_string());
                        if !from.is_empty() && !to.is_empty() && from != to {
                            job.log(format!("Replacing {from} → {to}…"));
                            wp_run(&state, &user.username, &prod_site, WpAction::SearchReplace { from, to, dry_run: false }, Some(&job)).await?;
                        }
                    }
                }
                Ok(())
            }
            .await;
            let (after, bad) = match &step {
                Ok(()) => probe_after(&state, &user.username, &prod, &before).await?,
                Err(_) => (vec![], vec![]),
            };
            if !after.is_empty() {
                job.log(format!("Production after: {}", web_engines::show(&after)));
            }
            if step.is_err() || !bad.is_empty() {
                let why = match &step {
                    Err(e) => e.message.clone(),
                    Ok(()) => format!("production answered worse ({})", bad.join(", ")),
                };
                job.log(format!("{why}: restoring production from the backups…"));
                restore(&state, &user, &prod, site_backup.as_ref().map(|x| x.1.as_str()), db_backup, &job).await?;
                return Err(AppError::bad(format!("{why}; production was restored from the backups.")));
            }
            job.log(format!("Done: {} pushed onto {}.", stg.name, prod.name));
            Ok(json!({"backups": {"site": site_backup.map(|x| x.0), "database": db_backup}, "before": before, "after": after, "rolled_back": false}))
        }
        .await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": job_id})))
}

async fn staging(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = websites::row_for(&state, &user, id, act::SITE_VIEW).await?;
    let parent = match r.staging_of {
        Some(p) => sqlx::query_as::<_, (i64, String, String)>("SELECT id, name, domains FROM websites WHERE id = ?")
            .bind(p)
            .fetch_optional(&state.db)
            .await?
            .map(|(i, n, d)| json!({"id": i, "name": n, "domains": json_list(&d)})),
        None => None,
    };
    let kids: Vec<(i64, String, String, i64, i64)> = sqlx::query_as("SELECT id, name, domains, created_at, owner_id FROM websites WHERE staging_of = ? ORDER BY id").bind(id).fetch_all(&state.db).await?;
    let mut list = Vec::new();
    for (i, n, d, c, o) in kids {
        if access::level(&state.db, &user, Kind::Website, &i.to_string(), Some(o)).await? >= Level::Viewer {
            list.push(json!({"id": i, "name": n, "domains": json_list(&d), "created_at": c}));
        }
    }
    Ok(Json(json!({"staging_of": parent, "stagings": list})))
}

// ---- hardening

#[derive(Deserialize, Default)]
pub(crate) struct HardeningBody {
    pub(crate) noindex: Option<bool>,
    pub(crate) block_xmlrpc: Option<bool>,
    pub(crate) deny_uploads_php: Option<bool>,
    pub(crate) deny_sensitive: Option<bool>,
}

/// Save new hardening flags and rewrite the site (old flags back when nginx refuses).
pub(crate) async fn set_hardening(state: &AppState, user: &CurrentUser, r: &Row, b: &HardeningBody) -> AppResult<SiteHardening> {
    let old = r.hardening();
    let mut h = old;
    if let Some(v) = b.noindex {
        h.noindex = v;
    }
    if let Some(v) = b.block_xmlrpc {
        h.block_xmlrpc = v;
    }
    if let Some(v) = b.deny_uploads_php {
        h.deny_uploads_php = v;
    }
    if let Some(v) = b.deny_sensitive {
        h.deny_sensitive = v;
    }
    if h == old {
        return Ok(h);
    }
    let save = |x: &SiteHardening| serde_json::to_string(x).unwrap_or_else(|_| "{}".into());
    sqlx::query("UPDATE websites SET hardening = ?, updated_at = ? WHERE id = ?").bind(save(&h)).bind(now()).bind(r.id).execute(&state.db).await?;
    if let Err(e) = websites::apply(state, &user.username, r.id).await {
        sqlx::query("UPDATE websites SET hardening = ? WHERE id = ?").bind(save(&old)).bind(r.id).execute(&state.db).await?;
        return Err(e);
    }
    auth::audit(state, Some(user), "website.hardening", &r.name, &save(&h), "").await;
    Ok(h)
}

async fn hardening(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<HardeningBody>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = websites::row_for(&state, &user, id, act::SITE_SETTINGS).await?;
    set_hardening(&state, &user, &r, &b).await?;
    Ok(Json(websites::to_json(&state, &websites::row(&state, id).await?).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> (sqlx::SqlitePool, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("cockpit-staging-{}-{}", std::process::id(), crate::crypto::token(4)));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        (pool, dir)
    }

    #[tokio::test]
    async fn migration_staging_columns() {
        let (pool, dir) = pool().await;
        sqlx::query("INSERT INTO users (username, password_hash, role, created_at) VALUES ('budi', 'x', 'user', 0)").execute(&pool).await.unwrap();
        for (id, name) in [(1, "shop"), (2, "shop-staging")] {
            sqlx::query("INSERT INTO websites (id, owner_id, name, kind, domains, web_root, preset, php_settings, rewrite, created_at, updated_at) VALUES (?, 1, ?, 'php', '[]', 'public_html', 'none', '{}', '', 0, 0)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        let r: Row = sqlx::query_as("SELECT * FROM websites WHERE id = 1").fetch_one(&pool).await.unwrap();
        assert_eq!(r.staging_of, None);
        assert!(r.hardening().is_off());
        sqlx::query("UPDATE websites SET staging_of = 1, hardening = '{\"noindex\":true}' WHERE id = 2").execute(&pool).await.unwrap();
        let s: Row = sqlx::query_as("SELECT * FROM websites WHERE id = 2").fetch_one(&pool).await.unwrap();
        assert_eq!(s.staging_of, Some(1));
        assert!(s.hardening().noindex && !s.hardening().deny_sensitive);
        // deleting production keeps the staging site, without its link
        sqlx::query("PRAGMA foreign_keys = ON").execute(&pool).await.unwrap();
        sqlx::query("DELETE FROM websites WHERE id = 1").execute(&pool).await.unwrap();
        let s: Row = sqlx::query_as("SELECT * FROM websites WHERE id = 2").fetch_one(&pool).await.unwrap();
        assert_eq!(s.staging_of, None);
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn database_names_for_copies() {
        let (pool, dir) = pool().await;
        assert_eq!(free_db_name(&pool, "mariadb", "budi", false, "shop-staging").await.unwrap(), "budi_shop_staging");
        assert_eq!(free_db_name(&pool, "mariadb", "root", true, "2shop").await.unwrap(), "db_2shop");
        sqlx::query("INSERT INTO users (username, password_hash, role, created_at) VALUES ('budi', 'x', 'user', 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO databases (owner_id, engine, name, created_at) VALUES (1, 'mariadb', 'budi_shop_staging', 0)").execute(&pool).await.unwrap();
        assert_eq!(free_db_name(&pool, "mariadb", "budi", false, "shop-staging").await.unwrap(), "budi_shop_staging_1");
        let long = free_db_name(&pool, "mariadb", "budi", false, &"x".repeat(60)).await.unwrap();
        assert!(long.len() <= 48 && validate::db_name(&long).is_ok());
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
