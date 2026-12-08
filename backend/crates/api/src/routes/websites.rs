//! Websites (static and PHP): rows in `websites`, files written by the agent from a `SiteSpec`.
use crate::access::{self, act, Kind, ListCtx};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use crate::util::{clean_domains, json_list, now, to_json_list};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::spec::{Engine, PhpSettings, Preset, SiteKind, SiteSpec, Tls};
use cockpit_proto::{validate, LogKind, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/websites", get(list).post(create))
        .route("/api/websites/rewrite-templates", get(templates))
        .route("/api/websites/{id}", get(one).put(update).delete(remove))
        .route("/api/websites/{id}/enable", post(enable))
        .route("/api/websites/{id}/disable", post(disable))
        .route("/api/websites/{id}/config", get(config))
        .route("/api/websites/{id}/logs", get(logs))
        .route("/api/php/versions", get(php_versions))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Row {
    pub id: i64,
    pub owner_id: i64,
    pub name: String,
    pub kind: String,
    pub domains: String,
    pub web_root: String,
    pub php_version: Option<String>,
    pub preset: String,
    pub php_settings: String,
    pub cert_id: Option<i64>,
    pub force_https: bool,
    pub http2: bool,
    pub hsts: bool,
    pub rewrite: String,
    pub client_max_body_mb: Option<i64>,
    pub enabled: bool,
    pub source: String,
    pub created_at: i64,
    #[sqlx(default)]
    pub waf: String,
    pub updated_at: i64,
    #[sqlx(default)]
    pub engine: String,
    #[sqlx(default)]
    pub lscache: bool,
    /// phase 12 F8: the production site this one is a staging copy of
    #[sqlx(default)]
    pub staging_of: Option<i64>,
    /// phase 12 F8/F10: SiteHardening JSON (noindex, WordPress rules)
    #[sqlx(default)]
    pub hardening: String,
}

impl Row {
    pub fn hardening(&self) -> cockpit_proto::wordpress::SiteHardening {
        serde_json::from_str(&self.hardening).unwrap_or_default()
    }

    pub fn engine(&self) -> Engine {
        Engine::parse(&self.engine).unwrap_or_default()
    }
}

pub async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM websites WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

/// TLS part of a spec from a certificate id: (name, letsencrypt).
pub async fn tls_of(state: &AppState, cert_id: Option<i64>, force_https: bool, http2: bool, hsts: bool) -> AppResult<Tls> {
    let mut tls = Tls { cert: None, letsencrypt: false, force_https, http2, hsts };
    if let Some(cid) = cert_id {
        let c: Option<(String, String, String)> = sqlx::query_as("SELECT name, kind, status FROM certificates WHERE id = ?").bind(cid).fetch_optional(&state.db).await?;
        // a Let's Encrypt certificate that was never issued has no files yet: serve HTTP until it is valid
        if let Some((name, kind, status)) = c {
            if kind == "custom" || status == "valid" || status == "expired" {
                tls.cert = Some(name);
                tls.letsencrypt = kind == "letsencrypt";
            }
        }
    }
    Ok(tls)
}

pub async fn spec(state: &AppState, r: &Row) -> AppResult<SiteSpec> {
    // an app_sites row makes the site an app (websites.kind stays 'static' for its CHECK)
    let app = crate::routes::app_sites::spec_of(state, r.id).await?;
    Ok(SiteSpec {
        id: r.id,
        name: r.name.clone(),
        owner: crate::usage::username(state, r.owner_id).await?,
        kind: if app.is_some() {
            SiteKind::App
        } else if r.kind == "php" {
            SiteKind::Php
        } else {
            SiteKind::Static
        },
        domains: json_list(&r.domains),
        web_root: r.web_root.clone(),
        php_version: r.php_version.clone(),
        preset: serde_json::from_value(json!(r.preset)).unwrap_or_default(),
        php: serde_json::from_str(&r.php_settings).unwrap_or_default(),
        tls: tls_of(state, r.cert_id, r.force_https, r.http2, r.hsts).await?,
        rewrite: r.rewrite.clone(),
        enabled: r.enabled,
        client_max_body_mb: r.client_max_body_mb.map(|v| v as u32),
        waf: serde_json::from_str(&r.waf).unwrap_or_default(),
        engine: r.engine(),
        lscache: r.lscache && r.engine() == Engine::Ols,
        hardening: r.hardening(),
        app,
    })
}

/// Write a site's files through the agent.
pub async fn apply(state: &AppState, actor: &str, id: i64) -> AppResult<()> {
    let r = row(state, id).await?;
    let site = spec(state, &r).await?;
    state.agent.call(actor, Op::SiteApply { site }).await?;
    Ok(())
}

pub(crate) async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    let owner = crate::usage::username(state, r.owner_id).await?;
    let cert_name: Option<String> = match r.cert_id {
        Some(c) => sqlx::query_scalar("SELECT name FROM certificates WHERE id = ?").bind(c).fetch_optional(&state.db).await?,
        None => None,
    };
    let php: PhpSettings = serde_json::from_str(&r.php_settings).unwrap_or_default();
    let app = crate::routes::app_sites::row_of(state, r.id).await?.map(|a| crate::routes::app_sites::public_json(state, &a));
    let kind = if app.is_some() { "app" } else { r.kind.as_str() };
    Ok(json!({
        "app": app,
        "id": r.id, "owner_id": r.owner_id, "owner": owner, "name": r.name, "kind": kind,
        "domains": json_list(&r.domains), "web_root": r.web_root, "php_version": r.php_version, "preset": r.preset,
        "php": php, "cert_id": r.cert_id, "cert_name": cert_name, "force_https": r.force_https, "http2": r.http2,
        "hsts": r.hsts, "rewrite": r.rewrite, "client_max_body_mb": r.client_max_body_mb, "enabled": r.enabled,
        "source": r.source, "path": cockpit_proto::paths::site_dir(&owner, &r.name),
        "waf": crate::routes::security::waf_of(&r.waf),
        "engine": r.engine().as_str(), "lscache": r.lscache && r.engine() == Engine::Ols,
        "staging_of": r.staging_of, "hardening": r.hardening(),
        "created_at": r.created_at, "updated_at": r.updated_at,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    owner_id: Option<i64>,
    /// only | exclude (sites shared with me)
    shared: Option<String>,
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ListQuery>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let ctx = ListCtx::new(&state.db, &user, Kind::Website, q.shared.as_deref()).await?;
    let mut rows: Vec<Row> = sqlx::query_as("SELECT * FROM websites WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY name").bind(user.list_scope(q.owner_id)).fetch_all(&state.db).await?;
    if !user.is_admin() {
        for id in ctx.shared_ids() {
            if let Some(r) = sqlx::query_as::<_, Row>("SELECT * FROM websites WHERE id = ?").bind(id).fetch_optional(&state.db).await? {
                if !rows.iter().any(|x| x.id == r.id) {
                    rows.push(r);
                }
            }
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let mut out = Vec::new();
    for r in &rows {
        if let Some(lvl) = ctx.level(&r.id.to_string(), Some(r.owner_id)) {
            let mut v = to_json(&state, r).await?;
            v["access"] = json!(lvl.as_str());
            out.push(v);
        }
    }
    Ok(Json(Value::Array(out)))
}

/// The site, if the caller has at least `lvl` on it (404 without any access, 403 when too low).
pub async fn row_for(state: &AppState, user: &CurrentUser, id: i64, lvl: access::Level) -> AppResult<(Row, access::Level)> {
    let r = row(state, id).await?;
    let have = access::need_id(&state.db, user, Kind::Website, id, r.owner_id, lvl).await?;
    Ok((r, have))
}

async fn one(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, lvl) = row_for(&state, &user, id, act::SITE_VIEW).await?;
    let mut v = to_json(&state, &r).await?;
    access::decorate(&state.db, &mut v, Kind::Website, &id.to_string(), lvl).await?;
    Ok(Json(v))
}

/// SSL and DNS asked for together with a new site or proxy.
#[derive(Deserialize, Default, Clone)]
pub struct SslRequest {
    #[serde(default)]
    pub issue: bool,
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub cf_config_id: Option<i64>,
}

#[derive(Deserialize, Default, Clone)]
pub struct DnsRequest {
    pub cf_config_id: i64,
    #[serde(default)]
    pub proxied: bool,
}

/// Create/update body (also built by one-click apps).
#[derive(Deserialize, Default)]
pub(crate) struct Body {
    pub(crate) name: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) domains: Option<Vec<String>>,
    pub(crate) web_root: Option<String>,
    pub(crate) php_version: Option<String>,
    pub(crate) preset: Option<String>,
    pub(crate) php: Option<PhpSettings>,
    pub(crate) cert_id: Option<Option<i64>>,
    pub(crate) force_https: Option<bool>,
    pub(crate) http2: Option<bool>,
    pub(crate) hsts: Option<bool>,
    pub(crate) rewrite: Option<String>,
    pub(crate) client_max_body_mb: Option<Option<u32>>,
    pub(crate) owner_id: Option<i64>,
    #[serde(default)]
    pub(crate) waf: Option<cockpit_proto::security::WafSite>,
    /// nginx (default) | apache | ols
    #[serde(default)]
    pub(crate) engine: Option<String>,
    #[serde(default)]
    pub(crate) lscache: Option<bool>,
    #[serde(default)]
    pub(crate) ssl: Option<SslRequest>,
    #[serde(default)]
    pub(crate) dns: Option<DnsRequest>,
    /// kind "app" (phase 12 F9): runtime, start command, env...
    #[serde(default)]
    pub(crate) app: Option<crate::routes::app_sites::AppInput>,
}

/// Domains must not be served by another site or proxy.
pub async fn domains_free(state: &AppState, domains: &[String], skip_site: Option<i64>, skip_proxy: Option<i64>) -> AppResult<()> {
    let webmail: Vec<String> = sqlx::query_scalar("SELECT domain FROM webmail_domains").fetch_all(&state.db).await?;
    if let Some(d) = webmail.iter().find(|d| domains.contains(d)) {
        return Err(AppError::conflict(format!("{d} is the webmail host of a mail domain (Mail → Webmail).")));
    }
    let sites: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, domains FROM websites").fetch_all(&state.db).await?;
    let proxies: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, domains FROM proxy_hosts").fetch_all(&state.db).await?;
    for (kind, list, skip) in [("website", sites, skip_site), ("proxy", proxies, skip_proxy)] {
        for (id, name, ds) in list {
            if Some(id) == skip {
                continue;
            }
            if let Some(d) = json_list(&ds).into_iter().find(|d| domains.contains(d)) {
                return Err(AppError::conflict(format!("{d} is already used by the {kind} \"{name}\".")));
            }
        }
    }
    Ok(())
}

/// Names are shared by sites and proxies (one nginx file each).
pub async fn name_free(state: &AppState, name: &str) -> AppResult<()> {
    let n: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM websites WHERE name = ?1) + (SELECT COUNT(*) FROM proxy_hosts WHERE name = ?1)").bind(name).fetch_one(&state.db).await?;
    if n > 0 {
        return Err(AppError::conflict(format!("The name \"{name}\" is already used.")));
    }
    Ok(())
}

pub(crate) async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let owner_id = user.owner_for_create(b.owner_id);
    let owner = crate::usage::username(&state, owner_id).await?;
    let used = crate::usage::usage(&state, owner_id).await?.websites;
    let max = crate::auth::load_permissions(&state, owner_id).await?.max_websites;
    user.quota("websites", used, max)?;
    let domains = clean_domains(&b.domains.unwrap_or_default());
    validate::domains(&domains).bad()?;
    let name = b.name.filter(|n| !n.is_empty()).unwrap_or_else(|| crate::util::slugify(&domains[0]));
    validate::slug(&name).bad()?;
    name_free(&state, &name).await?;
    domains_free(&state, &domains, None, None).await?;
    let kind = b.kind.clone().unwrap_or_else(|| "static".into());
    if kind != "static" && kind != "php" && kind != "app" {
        return Err(AppError::bad("Kind: static, php or app."));
    }
    // app sites (phase 12 F9): own quota, a port, the app settings
    let app = if kind == "app" {
        let used_apps = crate::routes::app_sites::count_of(&state, owner_id).await?;
        let max_apps = crate::auth::load_permissions(&state, owner_id).await?.max_apps;
        user.quota("apps", used_apps, max_apps)?;
        let input = b.app.clone().ok_or_else(|| AppError::bad("Enter the app settings (runtime, start command)."))?;
        let port = crate::routes::app_sites::allocate_port(&state).await?;
        let base = cockpit_proto::apprun::AppSpec { port, ..Default::default() };
        Some(crate::routes::app_sites::merge(&base, &[], &input).map_err(AppError::bad)?)
    } else {
        if b.app.is_some() {
            return Err(AppError::bad("App settings belong to app sites (kind \"app\")."));
        }
        None
    };
    let php_version = if kind == "php" {
        Some(b.php_version.unwrap_or(crate::routes::admin::get_setting(&state, "default_php").await))
    } else {
        None
    };
    let preset = b.preset.unwrap_or_else(|| "none".into());
    let _: Preset = serde_json::from_value(json!(preset)).map_err(|_| AppError::bad("Unknown preset."))?;
    let web_root = if app.is_some() { String::new() } else { b.web_root.unwrap_or_else(|| "public_html".into()) };
    let php = b.php.unwrap_or_default();
    let rewrite = b.rewrite.unwrap_or_default();
    let mut waf = b.waf.clone().unwrap_or_default();
    // new sites start with the safe protection preset; it is edited through /protection afterwards
    waf.protection = Default::default();
    crate::routes::security::check_waf(&state, None, &waf).await?;
    let engine = match b.engine.as_deref() {
        None => Engine::Nginx,
        Some(e) => Engine::parse(e).ok_or_else(|| AppError::bad("Engine: nginx, apache or ols."))?,
    };
    let lscache = engine == Engine::Ols && b.lscache.unwrap_or(false);
    crate::routes::web_engines::engine_ready(&state, &user.username, engine, if kind == "php" { php_version.as_deref() } else { None }).await?;
    let t = now();
    // check the whole spec before saving anything
    let probe = SiteSpec {
        id: 0,
        name: name.clone(),
        owner: owner.clone(),
        kind: if app.is_some() {
            SiteKind::App
        } else if kind == "php" {
            SiteKind::Php
        } else {
            SiteKind::Static
        },
        domains: domains.clone(),
        web_root: web_root.clone(),
        php_version: php_version.clone(),
        preset: serde_json::from_value(json!(preset)).unwrap_or_default(),
        php: php.clone(),
        tls: Tls::default(),
        rewrite: rewrite.clone(),
        enabled: true,
        client_max_body_mb: None,
        waf: waf.clone(),
        engine,
        lscache,
        hardening: Default::default(),
        app: app.as_ref().map(|(a, _)| a.clone()),
    };
    probe.check().bad()?;
    let id = sqlx::query(
        "INSERT INTO websites (owner_id, name, kind, domains, web_root, php_version, preset, php_settings, force_https, http2, hsts, rewrite, client_max_body_mb, waf, engine, lscache, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(owner_id)
    .bind(&name)
    .bind(if app.is_some() { "static" } else { kind.as_str() })
    .bind(to_json_list(&domains))
    .bind(&web_root)
    .bind(&php_version)
    .bind(&preset)
    .bind(serde_json::to_string(&php).unwrap_or_default())
    .bind(b.force_https.unwrap_or(true))
    .bind(b.http2.unwrap_or(true))
    .bind(b.hsts.unwrap_or(false))
    .bind(&rewrite)
    .bind(b.client_max_body_mb.flatten())
    .bind(serde_json::to_string(&waf).unwrap_or_else(|_| "{}".into()))
    .bind(engine.as_str())
    .bind(lscache)
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    let mut runtime_job = None;
    if let Some((a, env)) = &app {
        let prepared = async {
            crate::routes::app_sites::save(&state, id, a, env).await?;
            crate::routes::app_sites::runtime_missing(&state, &user.username, a).await
        }
        .await;
        match prepared {
            Err(e) => {
                sqlx::query("DELETE FROM websites WHERE id = ?").bind(id).execute(&state.db).await?;
                return Err(e);
            }
            // the first app of a Node.js version: download it, then write the site (a job)
            Ok(Some((rt, v))) => runtime_job = Some(crate::routes::app_sites::install_then_apply(&state, &user, id, rt, v)),
            Ok(None) => {}
        }
    }
    if runtime_job.is_none() {
        if let Err(e) = apply(&state, &user.username, id).await {
            sqlx::query("DELETE FROM websites WHERE id = ?").bind(id).execute(&state.db).await?;
            return Err(e);
        }
    }
    auth::audit(&state, Some(&user), "website.create", &name, &domains.join(" "), "").await;
    let mut out = to_json(&state, &row(&state, id).await?).await?;
    if let Some(j) = runtime_job {
        out["runtime_job_id"] = json!(j);
    }
    if let Some(dns) = b.dns {
        if let Err(e) = crate::routes::cloudflare::point_domains(&state, &user, dns.cf_config_id, &domains, dns.proxied).await {
            out["dns_error"] = json!(e.message);
        }
    }
    if let Some(ssl) = b.ssl.filter(|s| s.issue) {
        let (cert_id, job_id) = crate::routes::certificates::issue_for(&state, &user, owner_id, &name, &domains, &ssl, crate::routes::certificates::Attach::Website(id)).await?;
        out["cert_id"] = json!(cert_id);
        out["job_id"] = json!(job_id);
    }
    Ok(Json(out))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (old, _) = row_for(&state, &user, id, act::SITE_SETTINGS).await?;
    let mut r = old.clone();
    if let Some(d) = b.domains {
        let d = clean_domains(&d);
        validate::domains(&d).bad()?;
        domains_free(&state, &d, Some(id), None).await?;
        r.domains = to_json_list(&d);
    }
    let is_app = crate::routes::app_sites::row_of(&state, id).await?.is_some();
    if let Some(k) = b.kind {
        if (k == "app") != is_app {
            return Err(AppError::bad("A website cannot be switched to or from an app: create a new site instead."));
        }
        if !is_app {
            if k != "static" && k != "php" {
                return Err(AppError::bad("Kind: static or php."));
            }
            r.kind = k;
        }
    }
    if b.app.is_some() {
        return Err(AppError::bad("Change app settings through PUT /api/websites/{id}/app."));
    }
    if let Some(w) = b.web_root {
        r.web_root = w;
    }
    if let Some(v) = b.php_version {
        r.php_version = Some(v);
    }
    if r.kind == "php" && r.php_version.is_none() {
        r.php_version = Some(crate::routes::admin::get_setting(&state, "default_php").await);
    }
    if let Some(p) = b.preset {
        let _: Preset = serde_json::from_value(json!(p)).map_err(|_| AppError::bad("Unknown preset."))?;
        r.preset = p;
    }
    if let Some(p) = b.php {
        p.check().bad()?;
        r.php_settings = serde_json::to_string(&p).unwrap_or_default();
    }
    if let Some(c) = b.cert_id {
        if let Some(cid) = c {
            // a certificate of the site's owner (collaborators pick among the owner's certificates)
            let owner: i64 = sqlx::query_scalar("SELECT owner_id FROM certificates WHERE id = ?").bind(cid).fetch_one(&state.db).await?;
            if !user.is_admin() && owner != old.owner_id {
                return Err(AppError::not_found("Not found."));
            }
        }
        r.cert_id = c;
    }
    if let Some(v) = b.force_https {
        r.force_https = v;
    }
    if let Some(v) = b.http2 {
        r.http2 = v;
    }
    if let Some(v) = b.hsts {
        r.hsts = v;
    }
    if let Some(v) = b.rewrite {
        cockpit_proto::rewrite::check(&v).bad()?;
        r.rewrite = v;
    }
    if let Some(v) = b.client_max_body_mb {
        r.client_max_body_mb = v.map(|x| x as i64);
    }
    if let Some(w) = b.waf {
        // protection is changed only through /protection
        let w = crate::routes::protection::keep_protection(&old.waf, w);
        crate::routes::security::check_waf(&state, Some(&old.waf), &w).await?;
        r.waf = serde_json::to_string(&w).unwrap_or_else(|_| "{}".into());
    }
    if let Some(e) = &b.engine {
        let e = Engine::parse(e).ok_or_else(|| AppError::bad("Engine: nginx, apache or ols."))?;
        r.engine = e.as_str().to_string();
    }
    if let Some(c) = b.lscache {
        r.lscache = c;
    }
    if r.engine() != Engine::Ols {
        r.lscache = false;
    }
    if r.engine() != old.engine() || r.php_version != old.php_version {
        crate::routes::web_engines::engine_ready(&state, &user.username, r.engine(), if r.kind == "php" { r.php_version.as_deref() } else { None }).await?;
    }
    spec(&state, &r).await?.check().bad()?;
    save(&state, &r).await?;
    if let Err(e) = apply(&state, &user.username, id).await {
        save(&state, &old).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "website.update", &r.name, "", "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

pub(crate) async fn save(state: &AppState, r: &Row) -> AppResult<()> {
    sqlx::query(
        "UPDATE websites SET kind = ?, domains = ?, web_root = ?, php_version = ?, preset = ?, php_settings = ?, cert_id = ?, force_https = ?, http2 = ?, hsts = ?, rewrite = ?, client_max_body_mb = ?, enabled = ?, waf = ?, engine = ?, lscache = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&r.kind)
    .bind(&r.domains)
    .bind(&r.web_root)
    .bind(&r.php_version)
    .bind(&r.preset)
    .bind(&r.php_settings)
    .bind(r.cert_id)
    .bind(r.force_https)
    .bind(r.http2)
    .bind(r.hsts)
    .bind(&r.rewrite)
    .bind(r.client_max_body_mb)
    .bind(r.enabled)
    .bind(&r.waf)
    .bind(r.engine().as_str())
    .bind(r.lscache)
    .bind(now())
    .bind(r.id)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn set_enabled(state: AppState, user: CurrentUser, id: i64, enabled: bool) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (mut r, _) = row_for(&state, &user, id, act::SITE_SETTINGS).await?;
    r.enabled = enabled;
    save(&state, &r).await?;
    if let Err(e) = apply(&state, &user.username, id).await {
        r.enabled = !enabled;
        save(&state, &r).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), if enabled { "website.enable" } else { "website.disable" }, &r.name, "", "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn enable(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    set_enabled(state, user, id, true).await
}

async fn disable(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    set_enabled(state, user, id, false).await
}

#[derive(Deserialize)]
struct RemoveQuery {
    #[serde(default)]
    remove_files: bool,
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<RemoveQuery>) -> AppResult<StatusCode> {
    user.require(Feature::WebHosting)?;
    let (r, _) = row_for(&state, &user, id, act::DELETE).await?;
    let owner = crate::usage::username(&state, r.owner_id).await?;
    state.agent.call(&user.username, Op::SiteRemove { name: r.name.clone(), owner, remove_files: q.remove_files }).await?;
    sqlx::query("DELETE FROM websites WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "website.delete", &r.name, if q.remove_files { "files removed" } else { "" }, "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn config(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = row_for(&state, &user, id, act::SITE_VIEW).await?;
    let v = state.agent.call(&user.username, Op::ConfigRead { name: r.name }).await?;
    Ok(Json(json!({"text": v["text"].as_str().unwrap_or("")})))
}

#[derive(Deserialize)]
struct LogQuery {
    kind: Option<String>,
    lines: Option<u32>,
    /// nginx | apache | ols (default: nginx)
    source: Option<String>,
}

async fn logs(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Query(q): Query<LogQuery>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (r, _) = row_for(&state, &user, id, act::SITE_VIEW).await?;
    let kind = match q.kind.as_deref().unwrap_or("access") {
        "access" => LogKind::Access,
        "error" => LogKind::Error,
        "php" => LogKind::Php,
        _ => return Err(AppError::bad("kind: access, error or php.")),
    };
    let source = match q.source.as_deref() {
        None => Engine::Nginx,
        Some(s) => Engine::parse(s).ok_or_else(|| AppError::bad("source: nginx, apache or ols."))?,
    };
    let owner = crate::usage::username(&state, r.owner_id).await?;
    let v = state.agent.call(&user.username, Op::ReadLog { owner, site: r.name, kind, lines: q.lines.unwrap_or(200).clamp(1, 5000), source }).await?;
    Ok(Json(json!({"text": v["text"].as_str().unwrap_or("")})))
}

async fn php_versions(State(state): State<AppState>, _user: CurrentUser) -> AppResult<Json<Value>> {
    let v = state.agent.call("system", Op::PhpVersions).await.unwrap_or(json!({}));
    Ok(Json(json!({
        "installed": v.get("installed").cloned().unwrap_or(json!([])),
        // what this distribution can install (agent: Remi / Arch repositories), the static list with an older agent
        "available": v.get("available").cloned().unwrap_or(json!(cockpit_proto::php::PHP_VERSIONS)),
        "lsphp_installed": v.get("lsphp").cloned().unwrap_or(json!([])),
        "lsphp_available": cockpit_proto::php::LSPHP_VERSIONS,
    })))
}

async fn templates(_user: CurrentUser) -> Json<Value> {
    let mut m = serde_json::Map::new();
    for n in ["wordpress", "laravel", "codeigniter", "thinkphp", "spa"] {
        if let Some(t) = cockpit_proto::rewrite::template(n) {
            m.insert(n.into(), json!(t));
        }
    }
    Json(Value::Object(m))
}
