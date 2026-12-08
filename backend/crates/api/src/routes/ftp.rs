//! FTP accounts (Pure-FTPd virtual users chrooted in a folder of the owner's home).
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use cockpit_proto::{validate, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/ftp", get(list).post(create))
        .route("/api/ftp/info", get(info))
        .route("/api/ftp/{id}", axum::routing::put(update).delete(remove))
        .route("/api/websites/{id}/ftp", get(site_list).post(site_create))
}

#[derive(sqlx::FromRow, Clone)]
struct Row {
    id: i64,
    owner_id: i64,
    login: String,
    dir: String,
    enabled: bool,
    note: Option<String>,
    created_at: i64,
}

async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    Ok(json!({"id": r.id, "owner_id": r.owner_id, "owner": crate::usage::username(state, r.owner_id).await?, "login": r.login, "dir": r.dir, "enabled": r.enabled, "note": r.note, "created_at": r.created_at}))
}

async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM ftp_accounts WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Ftp)?;
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM ftp_accounts WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY login").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(to_json(&state, r).await?);
    }
    Ok(Json(Value::Array(out)))
}

/// The site whose folder holds an FTP account's dir, when the caller manages that site (phase 9: managers of a
/// shared website handle the FTP accounts of its folder; the accounts stay the owner's).
async fn managed_site_of(state: &AppState, user: &CurrentUser, r: &Row) -> AppResult<bool> {
    let sites: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM websites WHERE owner_id = ?").bind(r.owner_id).fetch_all(&state.db).await?;
    for (id, name) in sites {
        let base = format!("sites/{name}");
        if r.dir == base || r.dir.starts_with(&format!("{base}/")) {
            let lvl = crate::access::level(&state.db, user, crate::access::Kind::Website, &id.to_string(), Some(r.owner_id)).await?;
            if lvl >= crate::access::act::SITE_FTP {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Owner, admin, or manager of the site the account lives in (404 otherwise).
async fn check_account(state: &AppState, user: &CurrentUser, r: &Row) -> AppResult<()> {
    if user.can_touch(r.owner_id) {
        user.require(Feature::Ftp)?;
        return Ok(());
    }
    user.require(Feature::WebHosting)?;
    if managed_site_of(state, user, r).await? {
        Ok(())
    } else {
        Err(AppError::not_found("Not found."))
    }
}

/// FTP accounts inside a website's folder (managers of the site).
async fn site_list(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (site, _) = crate::routes::websites::row_for(&state, &user, id, crate::access::act::SITE_FTP).await?;
    let base = format!("sites/{}", site.name);
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM ftp_accounts WHERE owner_id = ? AND (dir = ? OR dir LIKE ?) ORDER BY login")
        .bind(site.owner_id)
        .bind(&base)
        .bind(format!("{base}/%"))
        .fetch_all(&state.db)
        .await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(to_json(&state, r).await?);
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct SiteFtpBody {
    login: String,
    password: String,
    /// a folder inside the site (default: the site's folder)
    #[serde(default)]
    dir: String,
    note: Option<String>,
}

/// A new FTP account limited to a website's folder, owned by the site's owner (counts on the owner's quota).
async fn site_create(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<SiteFtpBody>) -> AppResult<Json<Value>> {
    user.require(Feature::WebHosting)?;
    let (site, _) = crate::routes::websites::row_for(&state, &user, id, crate::access::act::SITE_FTP).await?;
    let owner = crate::auth::load_user(&state, site.owner_id).await?;
    let used = crate::usage::usage(&state, site.owner_id).await?.ftp_accounts;
    if !user.is_admin() && owner.perms.max_ftp_accounts > 0 && used >= owner.perms.max_ftp_accounts {
        return Err(AppError::forbidden(format!("Quota reached: at most {} FTP accounts.", owner.perms.max_ftp_accounts)));
    }
    validate::ftp_login(&b.login).bad()?;
    validate::password(&b.password).bad()?;
    validate::rel_path(&b.dir).bad()?;
    let sub = validate::clean_rel(&b.dir);
    let dir = if sub.is_empty() { format!("sites/{}", site.name) } else { format!("sites/{}/{sub}", site.name) };
    state
        .agent
        .call(&user.username, Op::FtpUpsert { login: b.login.clone(), owner: owner.username.clone(), dir: dir.clone(), password: Some(b.password), hash: None })
        .await?;
    let fid = match sqlx::query("INSERT INTO ftp_accounts (owner_id, login, dir, note, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(site.owner_id)
        .bind(&b.login)
        .bind(&dir)
        .bind(&b.note)
        .bind(crate::util::now())
        .execute(&state.db)
        .await
    {
        Ok(r) => r.last_insert_rowid(),
        Err(e) => {
            let _ = state.agent.call(&user.username, Op::FtpDelete { login: b.login.clone() }).await;
            return Err(e.into());
        }
    };
    auth::audit(&state, Some(&user), "ftp.create", &b.login, &dir, "").await;
    Ok(Json(to_json(&state, &row(&state, fid).await?).await?))
}

async fn info(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Ftp)?;
    let host = crate::routes::admin::get_setting(&state, "public_ipv4").await;
    // the range the installer opens in the firewall and the server's PassivePortRange (all families)
    let (lo, hi) = cockpit_proto::platform::FTP_PASSIVE_PORTS;
    Ok(Json(json!({"host": host, "port": 21, "passive_ports": format!("{lo}-{hi}")})))
}

#[derive(Deserialize)]
struct CreateBody {
    login: String,
    password: String,
    #[serde(default)]
    dir: String,
    owner_id: Option<i64>,
    note: Option<String>,
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<Json<Value>> {
    user.require(Feature::Ftp)?;
    let owner_id = user.owner_for_create(b.owner_id);
    let owner = crate::auth::load_user(&state, owner_id).await?;
    let used = crate::usage::usage(&state, owner_id).await?.ftp_accounts;
    user.quota("FTP accounts", used, owner.perms.max_ftp_accounts)?;
    validate::ftp_login(&b.login).bad()?;
    validate::password(&b.password).bad()?;
    validate::rel_path(&b.dir).bad()?;
    let dir = validate::clean_rel(&b.dir);
    state
        .agent
        .call(&user.username, Op::FtpUpsert { login: b.login.clone(), owner: owner.username.clone(), dir: dir.clone(), password: Some(b.password), hash: None })
        .await?;
    let id = match sqlx::query("INSERT INTO ftp_accounts (owner_id, login, dir, note, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(owner_id)
        .bind(&b.login)
        .bind(&dir)
        .bind(&b.note)
        .bind(crate::util::now())
        .execute(&state.db)
        .await
    {
        Ok(r) => r.last_insert_rowid(),
        Err(e) => {
            let _ = state.agent.call(&user.username, Op::FtpDelete { login: b.login.clone() }).await;
            return Err(e.into());
        }
    };
    auth::audit(&state, Some(&user), "ftp.create", &b.login, &dir, "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

#[derive(Deserialize)]
struct UpdateBody {
    password: Option<String>,
    dir: Option<String>,
    enabled: Option<bool>,
    note: Option<String>,
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<UpdateBody>) -> AppResult<Json<Value>> {
    let r = row(&state, id).await?;
    check_account(&state, &user, &r).await?;
    let owner = crate::usage::username(&state, r.owner_id).await?;
    if let Some(p) = &b.password {
        validate::password(p).bad()?;
    }
    let dir = match &b.dir {
        Some(d) => {
            validate::rel_path(d).bad()?;
            validate::clean_rel(d)
        }
        None => r.dir.clone(),
    };
    // a collaborator keeps the account inside the site it manages
    if !user.can_touch(r.owner_id) && dir != r.dir {
        let moved = Row { dir: dir.clone(), ..r.clone() };
        if !managed_site_of(&state, &user, &moved).await? {
            return Err(AppError::forbidden("The folder must stay inside the website."));
        }
    }
    if b.password.is_some() || b.dir.is_some() {
        state.agent.call(&user.username, Op::FtpUpsert { login: r.login.clone(), owner, dir: dir.clone(), password: b.password.clone(), hash: None }).await?;
    }
    if let Some(e) = b.enabled {
        state.agent.call(&user.username, Op::FtpSetEnabled { login: r.login.clone(), enabled: e }).await?;
    }
    sqlx::query("UPDATE ftp_accounts SET dir = ?, enabled = COALESCE(?, enabled), note = COALESCE(?, note) WHERE id = ?")
        .bind(&dir)
        .bind(b.enabled)
        .bind(&b.note)
        .bind(id)
        .execute(&state.db)
        .await?;
    auth::audit(&state, Some(&user), "ftp.update", &r.login, if b.password.is_some() { "password changed" } else { "" }, "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    let r = row(&state, id).await?;
    check_account(&state, &user, &r).await?;
    state.agent.call(&user.username, Op::FtpDelete { login: r.login.clone() }).await?;
    sqlx::query("DELETE FROM ftp_accounts WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "ftp.delete", &r.login, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[allow(dead_code)]
fn _e(_: AppError) {}
