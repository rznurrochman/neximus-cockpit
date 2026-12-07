//! Phase 12 F10: WordPress toolkit — detection, overview, updates with a backup first and an automatic rollback,
//! update policy and hardening, maintenance mode, one-click administrator login, password reset, search-replace,
//! permission fix, WP-CLI install. Every WP-CLI command runs as the site's tenant (agent `WpRun`).
//! docs/API.md "Phase 12 — F8 Staging & F10 WordPress".
use crate::access::{act, Kind, ListCtx, Level};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::jobs::JobHandle;
use crate::routes::staging::{self, HardeningBody};
use crate::routes::web_engines;
use crate::routes::websites::{self, Row};
use crate::state::AppState;
use crate::util::json_list;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cockpit_proto::wordpress::{WpAction, WpConstant, WpSite};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/wordpress", get(list))
        .route("/api/wordpress/wp-cli", get(cli_status).post(cli_install))
        .route("/api/wordpress/bulk-update", post(bulk_update))
        .route("/api/websites/{id}/wordpress", get(info))
        .route("/api/websites/{id}/wordpress/update", post(update))
        .route("/api/websites/{id}/wordpress/settings", put(settings))
        .route("/api/websites/{id}/wordpress/login", post(login))
        .route("/api/websites/{id}/wordpress/maintenance", post(maintenance))
        .route("/api/websites/{id}/wordpress/password", post(password))
        .route("/api/websites/{id}/wordpress/search-replace", post(search_replace))
        .route("/api/websites/{id}/wordpress/fix-permissions", post(fix_permissions))
}

async fn site_for(state: &AppState, user: &CurrentUser, id: i64, lvl: Level) -> AppResult<(Row, WpSite)> {
    user.require(Feature::WebHosting)?;
    let (r, _) = websites::row_for(state, user, id, lvl).await?;
    let s = staging::wp_site(state, &r).await?;
    Ok((r, s))
}

async fn run(state: &AppState, actor: &str, site: &WpSite, action: WpAction, job: Option<&JobHandle>) -> AppResult<Value> {
    state.agent.call_logged(actor, Op::WpRun { site: site.clone(), action }, job.map(|j| j.sink())).await
}

async fn cli_status(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(state.agent.call(&user.username, Op::WpCliStatus).await?))
}

async fn cli_install(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    auth::audit(&state, Some(&user), "wordpress.wp_cli", "install", "", "").await;
    let job = state.jobs.start("wordpress.wp_cli", user.id);
    let id = job.id.clone();
    tokio::spawn(async move {
        let r = state.agent.call_logged(&user.username, Op::WpCliInstall, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

/// WordPress sites the caller can view.
async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let ctx = ListCtx::new(&state.db, &user, Kind::Website, None).await?;
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM websites ORDER BY name").fetch_all(&state.db).await?;
    let mut mine = Vec::new();
    for r in rows {
        if let Some(lvl) = ctx.level(&r.id.to_string(), Some(r.owner_id)) {
            mine.push((r, lvl));
        }
    }
    let mut sites = Vec::new();
    for (r, _) in &mine {
        sites.push(staging::wp_site(&state, r).await?);
    }
    let found = if sites.is_empty() { json!([]) } else { state.agent.call(&user.username, Op::WpDetect { sites: sites.clone() }).await? };
    let mut out = Vec::new();
    for (i, (r, lvl)) in mine.iter().enumerate() {
        let v = &found[i]["version"];
        if v.is_string() {
            out.push(json!({
                "website_id": r.id, "name": r.name, "owner": sites[i].owner, "domains": json_list(&r.domains), "version": v,
                "access": lvl.as_str(), "staging_of": r.staging_of, "enabled": r.enabled,
            }));
        }
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct InfoQuery {
    /// ask wordpress.org for updates (default true)
    check_updates: Option<bool>,
}

async fn info_value(state: &AppState, actor: &str, r: &Row, site: &WpSite, check_updates: bool) -> AppResult<Value> {
    let mut v = state.agent.call(actor, Op::WpInfo { site: site.clone(), check_updates }).await?;
    if let Some(o) = v.as_object_mut() {
        o.remove("root");
        o.insert("hardening".into(), json!(r.hardening()));
        o.insert("website_id".into(), json!(r.id));
    }
    Ok(v)
}

async fn info(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<InfoQuery>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_VIEW).await?;
    Ok(Json(info_value(&state, &user.username, &r, &site, q.check_updates.unwrap_or(true)).await?))
}

#[derive(Deserialize, Clone)]
struct UpdateBody {
    /// none | minor | latest
    #[serde(default)]
    core: Option<String>,
    #[serde(default)]
    plugins: Vec<String>,
    #[serde(default)]
    themes: Vec<String>,
}

impl UpdateBody {
    fn actions(&self) -> AppResult<Vec<WpAction>> {
        let mut a = Vec::new();
        match self.core.as_deref().unwrap_or("none") {
            "none" => {}
            "minor" => a.extend([WpAction::CoreUpdate { minor: true }, WpAction::CoreUpdateDb]),
            "latest" => a.extend([WpAction::CoreUpdate { minor: false }, WpAction::CoreUpdateDb]),
            _ => return Err(AppError::bad("core: none, minor or latest.")),
        }
        if !self.plugins.is_empty() {
            a.push(WpAction::PluginUpdate { names: self.plugins.clone() });
        }
        if !self.themes.is_empty() {
            a.push(WpAction::ThemeUpdate { names: self.themes.clone() });
        }
        if a.is_empty() {
            return Err(AppError::bad("Choose what to update."));
        }
        for x in &a {
            x.check().map_err(AppError::bad)?;
        }
        Ok(a)
    }
}

/// Backup → probe → update → probe; worse (or a failed command) → files and database restored.
async fn update_site(state: &AppState, user: &CurrentUser, r: &Row, site: &WpSite, actions: &[WpAction], job: &JobHandle) -> AppResult<Value> {
    let v = state.agent.call(&user.username, Op::WpDetect { sites: vec![site.clone()] }).await?;
    if !v[0]["version"].is_string() {
        return Err(AppError::bad(format!("{} is not a WordPress site.", r.name)));
    }
    let (_, db) = staging::site_db(state, &user.username, r).await?;
    if db.is_some() {
        user.require(Feature::Dbms).map_err(|_| AppError::forbidden("Updating needs a database backup first, and your account has no database access."))?;
    }
    let (_, site_file) = staging::backup_site(state, user, r.id, job).await?;
    let db_backup = match &db {
        Some(d) => Some(staging::backup_db(state, user, d, job).await?),
        None => {
            job.log("No panel database found in wp-config.php: only the files are backed up.");
            None
        }
    };
    let before = web_engines::probes(state, &user.username, r).await?;
    if !before.is_empty() {
        job.log(format!("Before: {}", web_engines::show(&before)));
    }
    let mut done = json!({"core": false, "plugins": [], "themes": []});
    let mut failed: Option<String> = None;
    for a in actions {
        match run(state, &user.username, site, a.clone(), Some(job)).await {
            Ok(out) => match a {
                WpAction::CoreUpdate { .. } => done["core"] = json!(true),
                WpAction::PluginUpdate { .. } => done["plugins"] = out["json"].clone(),
                WpAction::ThemeUpdate { .. } => done["themes"] = out["json"].clone(),
                _ => {}
            },
            Err(e) => {
                failed = Some(e.message);
                break;
            }
        }
    }
    let (after, bad) = if failed.is_none() { staging::probe_after(state, &user.username, r, &before).await? } else { (vec![], vec![]) };
    if !after.is_empty() {
        job.log(format!("After: {}", web_engines::show(&after)));
    }
    if failed.is_some() || !bad.is_empty() {
        let why = failed.unwrap_or_else(|| format!("the site answered worse ({})", bad.join(", ")));
        job.log(format!("{why}: restoring the backup…"));
        staging::restore(state, user, r, Some(&site_file), db_backup, job).await?;
        return Ok(json!({"ok": false, "rolled_back": true, "error": format!("{why}; the site was restored from the backup."), "before": before, "after": after}));
    }
    Ok(json!({"ok": true, "rolled_back": false, "updated": done, "before": before, "after": after}))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<UpdateBody>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    let actions = b.actions()?;
    auth::audit(&state, Some(&user), "wordpress.update", &r.name, &format!("core {} · {} plugins · {} themes", b.core.as_deref().unwrap_or("none"), b.plugins.len(), b.themes.len()), "").await;
    let job = state.jobs.start("wordpress.update", user.id);
    let jid = job.id.clone();
    tokio::spawn(async move {
        match update_site(&state, &user, &r, &site, &actions, &job).await {
            Ok(v) if v["ok"] == true => job.done(v),
            Ok(v) => job.fail_with(v["error"].as_str().unwrap_or("The update failed.").to_string(), v),
            Err(e) => job.fail(e.message),
        }
    });
    Ok(Json(json!({"job_id": jid})))
}

#[derive(Deserialize)]
struct BulkBody {
    website_ids: Vec<i64>,
    #[serde(flatten)]
    what: UpdateBody,
}

async fn bulk_update(State(state): State<AppState>, user: CurrentUser, Json(b): Json<BulkBody>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let actions = b.what.actions()?;
    if b.website_ids.is_empty() || b.website_ids.len() > 200 {
        return Err(AppError::bad("Choose 1-200 websites."));
    }
    auth::audit(&state, Some(&user), "wordpress.update", "bulk", &format!("{} sites", b.website_ids.len()), "").await;
    let job = state.jobs.start("wordpress.bulk_update", user.id);
    let jid = job.id.clone();
    tokio::spawn(async move {
        let mut results = Vec::new();
        for id in b.website_ids {
            let one = async {
                let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
                job.log(format!("— {} —", r.name));
                update_site(&state, &user, &r, &site, &actions, &job).await
            }
            .await;
            match one {
                Ok(v) => results.push(json!({"website_id": id, "ok": v["ok"], "rolled_back": v["rolled_back"], "error": v["error"]})),
                Err(e) => {
                    job.log(format!("  skipped: {}", e.message));
                    results.push(json!({"website_id": id, "ok": false, "rolled_back": false, "error": e.message}));
                }
            }
        }
        job.done(json!({"sites": results}));
    });
    Ok(Json(json!({"job_id": jid})))
}

#[derive(Deserialize)]
struct SettingsBody {
    /// minor | none
    #[serde(default)]
    auto_update: Option<String>,
    #[serde(default)]
    disallow_file_edit: Option<bool>,
    #[serde(default)]
    hardening: Option<HardeningBody>,
}

async fn settings(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<SettingsBody>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    let actor = user.username.clone();
    if let Some(p) = &b.auto_update {
        match p.as_str() {
            "minor" => {
                // AUTOMATIC_UPDATER_DISABLED may not be defined: deleting it is best effort
                let _ = run(&state, &actor, &site, WpAction::ConfigDelete { name: WpConstant::AutomaticUpdaterDisabled }, None).await;
                run(&state, &actor, &site, WpAction::ConfigSet { name: WpConstant::WpAutoUpdateCore, value: "minor".into() }, None).await?;
            }
            "none" => {
                run(&state, &actor, &site, WpAction::ConfigSet { name: WpConstant::AutomaticUpdaterDisabled, value: "true".into() }, None).await?;
            }
            _ => return Err(AppError::bad("auto_update: minor or none.")),
        }
    }
    if let Some(v) = b.disallow_file_edit {
        run(&state, &actor, &site, WpAction::ConfigSet { name: WpConstant::DisallowFileEdit, value: v.to_string() }, None).await?;
    }
    if let Some(h) = &b.hardening {
        staging::set_hardening(&state, &user, &r, h).await?;
    }
    auth::audit(&state, Some(&user), "wordpress.settings", &r.name, &format!("auto_update {:?}, disallow_file_edit {:?}", b.auto_update, b.disallow_file_edit), "").await;
    let r = websites::row(&state, id).await?;
    Ok(Json(info_value(&state, &actor, &r, &site, false).await?))
}

#[derive(Deserialize, Default)]
struct LoginBody {
    #[serde(default)]
    user_id: Option<u64>,
}

async fn login(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, body: Option<Json<LoginBody>>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    let base = staging::site_url(&state, &r).await?.ok_or_else(|| AppError::bad("The site has no domain to open."))?;
    let uid = match body.and_then(|b| b.0.user_id) {
        Some(u) => u,
        None => {
            let v = state.agent.call(&user.username, Op::WpInfo { site: site.clone(), check_updates: false }).await?;
            v["admins"][0]["id"].as_u64().ok_or_else(|| AppError::bad("No administrator account was found in this WordPress."))?
        }
    };
    let v = state.agent.call(&user.username, Op::WpLogin { site, user_id: uid }).await?;
    let token = v["token"].as_str().ok_or_else(|| AppError::internal("No login token."))?;
    auth::audit(&state, Some(&user), "wordpress.login", &r.name, &format!("user {uid}"), "").await;
    Ok(Json(json!({"url": format!("{base}/?cockpit_login={token}"), "expires_at": v["expires"]})))
}

#[derive(Deserialize)]
struct MaintenanceBody {
    enabled: bool,
}

async fn maintenance(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<MaintenanceBody>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    run(&state, &user.username, &site, WpAction::Maintenance { enabled: b.enabled }, None).await?;
    auth::audit(&state, Some(&user), "wordpress.maintenance", &r.name, if b.enabled { "on" } else { "off" }, "").await;
    Ok(Json(json!({"maintenance": b.enabled})))
}

#[derive(Deserialize)]
struct PasswordBody {
    user_id: u64,
}

async fn password(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<PasswordBody>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_PASSWORD).await?;
    let v = run(&state, &user.username, &site, WpAction::ResetPassword { user_id: b.user_id }, None).await?;
    let pw = v["password"].as_str().ok_or_else(|| AppError::internal("No password."))?.to_string();
    let i = state.agent.call(&user.username, Op::WpInfo { site, check_updates: false }).await.unwrap_or(Value::Null);
    let login = i["admins"].as_array().and_then(|a| a.iter().find(|x| x["id"].as_u64() == Some(b.user_id))).map(|x| x["login"].clone()).unwrap_or(Value::Null);
    auth::audit(&state, Some(&user), "wordpress.password", &r.name, &format!("user {}", b.user_id), "").await;
    Ok(Json(json!({"user_id": b.user_id, "login": login, "password": pw})))
}

#[derive(Deserialize)]
struct ReplaceBody {
    from: String,
    to: String,
    #[serde(default)]
    dry_run: bool,
}

async fn search_replace(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<ReplaceBody>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    let action = WpAction::SearchReplace { from: b.from.clone(), to: b.to.clone(), dry_run: b.dry_run };
    action.check().map_err(AppError::bad)?;
    if !b.dry_run {
        auth::audit(&state, Some(&user), "wordpress.search_replace", &r.name, &format!("{} → {}", b.from, b.to), "").await;
    }
    let job = state.jobs.start("wordpress.search_replace", user.id);
    let jid = job.id.clone();
    tokio::spawn(async move {
        let res = run(&state, &user.username, &site, action, Some(&job)).await.map(|v| json!({"replacements": v["replacements"], "dry_run": b.dry_run}));
        job.finish(res);
    });
    Ok(Json(json!({"job_id": jid})))
}

async fn fix_permissions(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let (r, site) = site_for(&state, &user, id, act::SITE_WP_MANAGE).await?;
    auth::audit(&state, Some(&user), "wordpress.fix_permissions", &r.name, "", "").await;
    let job = state.jobs.start("wordpress.fix_permissions", user.id);
    let jid = job.id.clone();
    tokio::spawn(async move {
        job.log(format!("Fixing permissions of sites/{}…", site.name));
        let res = state.agent.call_logged(&user.username, Op::SiteFixPermissions { owner: site.owner.clone(), site: site.name.clone() }, Some(job.sink())).await;
        if let Ok(v) = &res {
            job.log(format!("{} folders, {} files checked, {} skipped (not the tenant's)", v["dirs"], v["files"], v["skipped"]));
        }
        job.finish(res);
    });
    Ok(Json(json!({"job_id": jid})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_plans() {
        let b = |core: Option<&str>, p: &[&str], t: &[&str]| UpdateBody { core: core.map(String::from), plugins: p.iter().map(|s| s.to_string()).collect(), themes: t.iter().map(|s| s.to_string()).collect() };
        assert_eq!(b(Some("minor"), &[], &[]).actions().unwrap(), vec![WpAction::CoreUpdate { minor: true }, WpAction::CoreUpdateDb]);
        assert_eq!(b(None, &["*"], &["twentytwentyfour"]).actions().unwrap().len(), 2);
        assert!(b(None, &[], &[]).actions().is_err());
        assert!(b(Some("dev"), &[], &[]).actions().is_err());
        assert!(b(None, &["--exec=x"], &[]).actions().is_err());
        // the bulk body flattens the same fields
        let v: BulkBody = serde_json::from_value(json!({"website_ids": [1, 2], "core": "latest", "plugins": ["*"]})).unwrap();
        assert_eq!(v.website_ids, vec![1, 2]);
        assert_eq!(v.what.actions().unwrap().len(), 3);
    }
}
