//! Ownership transfer (phase 9): an admin gives a website, proxy, stack, container, database or mail domain to
//! another user. `GET /api/transfer/preflight` says what would happen and what blocks it; `POST /api/transfer`
//! runs it as a job. Websites move on disk (agent `SiteMove`, health-checked, rolled back on a regression).
use crate::access::{Kind, Level};
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::routes::shares::{key_of, resolve, Resource};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::Op;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/transfer/preflight", get(preflight)).route("/api/transfer", post(run))
}

// ---------------------------------------------------------------- preflight (pure part)

#[derive(Debug, Clone, Default)]
pub struct NewOwner {
    pub id: i64,
    pub username: String,
    pub active: bool,
    pub admin: bool,
    pub linux_ready: bool,
    pub feature_ok: bool,
}

#[derive(Debug, Clone)]
pub struct PreInput {
    pub kind: Kind,
    pub owner_id: Option<i64>,
    pub new_owner: Option<NewOwner>,
    /// (what, used, max) of the new owner
    pub quota: Option<(&'static str, i64, i64)>,
    /// the target folder exists in the new owner's home (websites)
    pub name_clash: bool,
    /// certificates that other resources use too (they stay with the old owner)
    pub shared_certs: Vec<String>,
    /// a proxy aimed at one of the old owner's containers
    pub proxy_container: Option<String>,
    /// a container that is part of a compose stack (transfer the stack instead)
    pub container_in_stack: Option<String>,
    /// FTP accounts of the site that stay behind (move_ftp off)
    pub ftp_left: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Check {
    pub level: &'static str,
    pub message: String,
}

fn c(level: &'static str, m: impl Into<String>) -> Check {
    Check { level, message: m.into() }
}

/// What blocks or deserves a warning. A transfer runs only without `error` checks.
pub fn evaluate(i: &PreInput) -> Vec<Check> {
    let mut out = Vec::new();
    let Some(n) = &i.new_owner else {
        out.push(c("error", "No such user."));
        return out;
    };
    if i.owner_id.is_none() {
        out.push(c("error", format!("This {} has no owner in the panel yet.", i.kind.label())));
    }
    if i.owner_id == Some(n.id) {
        out.push(c("error", format!("{} owns this {} already.", n.username, i.kind.label())));
    }
    if !n.active {
        out.push(c("error", format!("The account {} is disabled.", n.username)));
    }
    if i.kind == Kind::Website && !n.linux_ready {
        out.push(c("error", format!("The account {} is not ready on the server yet (its Linux user is missing).", n.username)));
    }
    if !n.admin && !n.feature_ok {
        out.push(c("error", format!("{} has no access to {}: turn that permission on first.", n.username, i.kind.feature().label())));
    }
    if let Some((what, used, max)) = i.quota {
        if !n.admin && max > 0 && used >= max {
            out.push(c("error", format!("{} has reached the quota of {max} {what}.", n.username)));
        } else {
            out.push(c("ok", format!("Quota of {}: {used} of {} {what}.", n.username, if max > 0 { max.to_string() } else { "unlimited".into() })));
        }
    }
    if i.name_clash {
        out.push(c("error", format!("{} already has a folder with this site's name.", n.username)));
    }
    if let Some(s) = &i.container_in_stack {
        out.push(c("error", format!("This container belongs to the stack {s}: transfer the stack instead.")));
    }
    for cert in &i.shared_certs {
        out.push(c("warn", format!("The certificate {cert} is used by other sites too: it stays with the current owner.")));
    }
    if let Some(ct) = &i.proxy_container {
        out.push(c("warn", format!("The proxy points at the container {ct}, which stays with the current owner: re-aim it or transfer the container too.")));
    }
    if i.ftp_left > 0 {
        out.push(c("warn", format!("{} FTP account(s) of this site stay behind and would point to an empty folder.", i.ftp_left)));
    }
    if i.kind == Kind::Website {
        out.push(c("warn", "The site's folder moves to the new owner's home and PHP restarts for it: a few seconds of errors are possible; it is checked before and after and moved back on a regression."));
    }
    if !out.iter().any(|x| x.level == "error") {
        out.push(c("ok", "Ready to transfer."));
    }
    out
}

// ---------------------------------------------------------------- gathering

#[derive(Deserialize, Clone)]
pub struct Options {
    #[serde(default = "yes")]
    move_ftp: bool,
    #[serde(default = "yes")]
    move_cron: bool,
    #[serde(default = "yes")]
    move_backups: bool,
    #[serde(default = "yes")]
    move_db_users: bool,
    #[serde(default = "yes")]
    move_certificates: bool,
    #[serde(default)]
    keep_old_owner_as: Option<String>,
    /// accepted for the documented API; nothing ever needs a restart (see `needs_restart`)
    #[serde(default)]
    #[allow(dead_code)]
    allow_restart: bool,
}

fn yes() -> bool {
    true
}

impl Default for Options {
    fn default() -> Self {
        Options { move_ftp: true, move_cron: true, move_backups: true, move_db_users: true, move_certificates: true, keep_old_owner_as: None, allow_restart: false }
    }
}

/// Things that go with a resource.
#[derive(Default, Serialize)]
struct Linked {
    ftp: Vec<Value>,
    cron: Vec<Value>,
    certificates: Vec<Value>,
    backups: i64,
    db_users: Vec<Value>,
    /// (internal) FTP rows: (id, login, dir)
    #[serde(skip)]
    ftp_rows: Vec<(i64, String, String)>,
    #[serde(skip)]
    cron_rows: Vec<(i64, String)>,
    /// certificates used only by this resource
    #[serde(skip)]
    own_certs: Vec<i64>,
    #[serde(skip)]
    db_user_ids: Vec<i64>,
}

async fn new_owner(state: &AppState, id: i64, kind: Kind) -> AppResult<Option<NewOwner>> {
    let r: Option<(i64, String, bool, String, bool)> = sqlx::query_as("SELECT id, username, active, role, linux_ready FROM users WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let Some((id, username, active, role, linux_ready)) = r else { return Ok(None) };
    let perms = crate::auth::load_permissions(state, id).await?;
    Ok(Some(NewOwner { id, username, active, admin: role == "admin", linux_ready, feature_ok: perms.allows(kind.feature()) }))
}

async fn quota_of(state: &AppState, kind: Kind, uid: i64) -> AppResult<Option<(&'static str, i64, i64)>> {
    let u = crate::usage::usage(state, uid).await?;
    let p = crate::auth::load_permissions(state, uid).await?;
    Ok(match kind {
        Kind::Website | Kind::Proxy => Some(("websites and proxies", u.websites, p.max_websites)),
        Kind::Database => Some(("databases", u.databases, p.max_databases)),
        Kind::MailDomain => Some(("mail domains", u.mail_domains, p.max_mail_domains)),
        Kind::Container => Some(("containers", u.containers, p.max_containers)),
        Kind::Stack => None,
    })
}

async fn linked(state: &AppState, r: &Resource) -> AppResult<Linked> {
    let mut l = Linked::default();
    let Some(owner) = r.owner_id else { return Ok(l) };
    let owner_name = crate::usage::username(state, owner).await?;
    let cert_of = |table: &'static str| async move {
        let id: i64 = r.key.parse().unwrap_or(0);
        // the SQL text is built from constants only
        let c: Option<Option<i64>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT cert_id FROM {table} WHERE id = ?"))).bind(id).fetch_optional(&state.db).await?;
        Ok::<_, AppError>(c.flatten())
    };
    let cert = match r.kind {
        Kind::Website => cert_of("websites").await?,
        Kind::Proxy => cert_of("proxy_hosts").await?,
        _ => None,
    };
    if let Some(cid) = cert {
        let (name, cowner): (String, i64) = sqlx::query_as("SELECT name, owner_id FROM certificates WHERE id = ?").bind(cid).fetch_one(&state.db).await?;
        let users: i64 = sqlx::query_scalar("SELECT (SELECT COUNT(*) FROM websites WHERE cert_id = ?1) + (SELECT COUNT(*) FROM proxy_hosts WHERE cert_id = ?1)").bind(cid).fetch_one(&state.db).await?;
        let alone = users <= 1 && cowner == owner;
        l.certificates.push(json!({"id": cid, "name": name, "moves": alone}));
        if alone {
            l.own_certs.push(cid);
        }
    }
    match r.kind {
        Kind::Website => {
            let base = format!("sites/{}", r.name);
            let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, login, dir FROM ftp_accounts WHERE owner_id = ? AND (dir = ? OR dir LIKE ?)")
                .bind(owner)
                .bind(&base)
                .bind(format!("{base}/%"))
                .fetch_all(&state.db)
                .await?;
            l.ftp = rows.iter().map(|(id, login, dir)| json!({"id": id, "login": login, "dir": dir})).collect();
            l.ftp_rows = rows;
            let path = cockpit_proto::paths::site_dir(&owner_name, &r.name);
            let crons: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, name, command FROM cron_jobs WHERE owner_id = ? AND instr(command, ?) > 0").bind(owner).bind(&path).fetch_all(&state.db).await?;
            l.cron = crons.iter().map(|(id, name, _)| json!({"id": id, "name": name})).collect();
            l.cron_rows = crons.into_iter().map(|(id, _, cmd)| (id, cmd)).collect();
            l.backups = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE kind = 'site' AND target_id = ? AND owner_id = ?").bind(r.key.parse::<i64>().unwrap_or(0)).bind(owner).fetch_one(&state.db).await?;
        }
        Kind::Database => {
            let id: i64 = r.key.parse().unwrap_or(0);
            // the owner's users granted on this database: they move when they have no other grant
            let rows: Vec<(i64, String, i64)> = sqlx::query_as(
                "SELECT u.id, u.username, (SELECT COUNT(*) FROM database_grants g2 WHERE g2.db_user_id = u.id AND g2.database_id != ?1)
                 FROM database_users u JOIN database_grants g ON g.db_user_id = u.id WHERE g.database_id = ?1 AND u.owner_id = ?2",
            )
            .bind(id)
            .bind(owner)
            .fetch_all(&state.db)
            .await?;
            for (uid, uname, others) in rows {
                l.db_users.push(json!({"id": uid, "username": uname, "moves": others == 0}));
                if others == 0 {
                    l.db_user_ids.push(uid);
                }
            }
            l.backups = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE kind = 'database' AND target_id = ? AND owner_id = ?").bind(id).bind(owner).fetch_one(&state.db).await?;
        }
        Kind::Stack => {
            l.backups = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE kind = 'stack' AND target_id = ? AND owner_id = ?").bind(r.key.parse::<i64>().unwrap_or(0)).bind(owner).fetch_one(&state.db).await?;
        }
        _ => {}
    }
    Ok(l)
}

struct Plan {
    res: Resource,
    new: Option<NewOwner>,
    checks: Vec<Check>,
    linked: Linked,
    moves: Vec<Value>,
}

async fn plan(state: &AppState, kind: Kind, key: &str, new_owner_id: i64, opts: &Options) -> AppResult<Plan> {
    let res = resolve(state, kind, key).await?;
    let new = new_owner(state, new_owner_id, kind).await?;
    let linked = linked(state, &res).await?;
    let quota = match &new {
        Some(n) => quota_of(state, kind, n.id).await?,
        None => None,
    };
    let old_name = match res.owner_id {
        Some(o) => crate::usage::username(state, o).await.unwrap_or_default(),
        None => String::new(),
    };
    let mut name_clash = false;
    let mut moves = Vec::new();
    if let (Kind::Website, Some(n)) = (kind, &new) {
        if n.linux_ready {
            name_clash = state.agent.call("system", Op::FsStat { owner: n.username.clone(), path: format!("sites/{}", res.name) }).await.is_ok();
        }
        moves.push(json!({"what": "folder", "from": cockpit_proto::paths::site_dir(&old_name, &res.name), "to": cockpit_proto::paths::site_dir(&n.username, &res.name)}));
    }
    let mut proxy_container = None;
    if kind == Kind::Proxy {
        let r: Option<(String, Option<String>)> = sqlx::query_as("SELECT target_kind, container_name FROM proxy_hosts WHERE id = ?").bind(key.parse::<i64>().unwrap_or(0)).fetch_optional(&state.db).await?;
        if let Some(("container", Some(ct))) = r.as_ref().map(|(k, c)| (k.as_str(), c.clone())) {
            proxy_container = Some(ct);
        }
    }
    let mut container_in_stack = None;
    if kind == Kind::Container {
        let row: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM docker_containers WHERE container_name = ?").bind(key).fetch_optional(&state.db).await?;
        if row.is_none() {
            if let Ok(d) = crate::routes::docker::docker(state) {
                if let Ok(v) = d.inspect_container(key, None).await {
                    let v = serde_json::to_value(v).unwrap_or(Value::Null);
                    if let Some(p) = v["Config"]["Labels"][crate::routes::docker::policy::PROJECT_LABEL].as_str() {
                        container_in_stack = Some(p.to_string());
                    }
                }
            }
            if container_in_stack.is_none() {
                container_in_stack = Some("(not registered in the panel)".into());
            }
        }
    }
    let shared_certs: Vec<String> = linked.certificates.iter().filter(|c| c["moves"] == false).filter_map(|c| c["name"].as_str().map(String::from)).collect();
    let input = PreInput {
        kind,
        owner_id: res.owner_id,
        new_owner: new.clone(),
        quota,
        name_clash,
        shared_certs,
        proxy_container,
        container_in_stack,
        ftp_left: if opts.move_ftp { 0 } else { linked.ftp.len() },
    };
    let checks = evaluate(&input);
    if let Some(n) = &new {
        if opts.move_ftp && !linked.ftp.is_empty() {
            moves.push(json!({"what": "ftp", "from": old_name, "to": n.username, "count": linked.ftp.len()}));
        }
        if opts.move_cron && !linked.cron.is_empty() {
            moves.push(json!({"what": "cron", "from": old_name, "to": n.username, "count": linked.cron.len()}));
        }
        if opts.move_backups && linked.backups > 0 {
            moves.push(json!({"what": "backups", "from": old_name, "to": n.username, "count": linked.backups}));
        }
        if opts.move_certificates && !linked.own_certs.is_empty() {
            moves.push(json!({"what": "certificates", "from": old_name, "to": n.username, "count": linked.own_certs.len()}));
        }
        if opts.move_db_users && !linked.db_user_ids.is_empty() {
            moves.push(json!({"what": "db_users", "from": old_name, "to": n.username, "count": linked.db_user_ids.len()}));
        }
    }
    Ok(Plan { res, new, checks, linked, moves })
}

fn plan_json(p: &Plan) -> Value {
    json!({
        "ok": !p.checks.iter().any(|c| c.level == "error"),
        "checks": p.checks,
        "moves": p.moves,
        // stacks live in /var/lib/neximus/stacks and containers are never recreated: nothing restarts
        "needs_restart": false,
        "restart_reason": Value::Null,
        "linked": p.linked,
    })
}

#[derive(Deserialize)]
struct PreQ {
    resource_type: String,
    resource_id: String,
    new_owner_id: i64,
}

fn kind_of(s: &str) -> AppResult<Kind> {
    Kind::parse(s).ok_or_else(|| AppError::bad("resource_type: website, proxy, stack, container, database or mail_domain."))
}

fn require_transfer(user: &CurrentUser) -> AppResult<()> {
    let lvl = if user.is_admin() { Level::Admin } else { Level::Owner };
    crate::access::check(lvl, crate::access::act::TRANSFER, Kind::Website)
}

async fn preflight(State(state): State<AppState>, user: CurrentUser, Query(q): Query<PreQ>) -> AppResult<Json<Value>> {
    require_transfer(&user)?;
    let k = kind_of(&q.resource_type)?;
    let key = key_of(k, &json!(q.resource_id))?;
    let p = plan(&state, k, &key, q.new_owner_id, &Options::default()).await?;
    Ok(Json(plan_json(&p)))
}

#[derive(Deserialize)]
struct RunBody {
    resource_type: String,
    resource_id: Value,
    new_owner_id: i64,
    #[serde(default)]
    options: Option<Options>,
}

async fn run(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RunBody>) -> AppResult<Response> {
    require_transfer(&user)?;
    let k = kind_of(&b.resource_type)?;
    let key = key_of(k, &b.resource_id)?;
    let opts = b.options.unwrap_or_default();
    let keep = match opts.keep_old_owner_as.as_deref() {
        None | Some("") | Some("none") => None,
        Some(r) => Some(Level::role(r).ok_or_else(|| AppError::bad("keep_old_owner_as: none, viewer, operator or manager."))?),
    };
    let p = plan(&state, k, &key, b.new_owner_id, &opts).await?;
    if p.checks.iter().any(|c| c.level == "error") {
        let mut body = plan_json(&p);
        body["error"] = json!(p.checks.iter().filter(|c| c.level == "error").map(|c| c.message.clone()).collect::<Vec<_>>().join(" "));
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response());
    }
    let new = p.new.clone().ok_or_else(|| AppError::bad("No such user."))?;
    let old_id = p.res.owner_id.ok_or_else(|| AppError::bad("No owner."))?;
    let job = state.jobs.start("resource.transfer", user.id);
    let job_id = job.id.clone();
    let actor = user.username.clone();
    let (st, u2) = (state.clone(), user.clone());
    tokio::spawn(async move {
        let r = execute(&st, &actor, u2.id, &job, p, &new, old_id, &opts, keep).await;
        if let Ok(v) = &r {
            auth::audit(&st, Some(&u2), "resource.transfer", &format!("{}:{}", k.as_str(), v["name"].as_str().unwrap_or("")), &format!("→ {}", new.username), "").await;
            crate::notify::send(&st, "resource_transfer", &format!("{} {} dipindahkan", k.label(), v["name"].as_str().unwrap_or("")), &format!("Pemilik baru: {}", new.username)).await;
        }
        job.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({"job_id": job_id}))).into_response())
}

/// After the move: the new owner needs no share any more; the old owner may keep one.
async fn fix_shares(state: &AppState, kind: Kind, key: &str, new_id: i64, old_id: i64, keep: Option<Level>, by: i64) -> AppResult<()> {
    sqlx::query("DELETE FROM resource_shares WHERE resource_type = ? AND resource_key = ? AND user_id = ?").bind(kind.as_str()).bind(key).bind(new_id).execute(&state.db).await?;
    if let Some(role) = keep {
        sqlx::query(
            "INSERT INTO resource_shares (resource_type, resource_key, user_id, role, granted_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(resource_type, resource_key, user_id) DO UPDATE SET role = excluded.role",
        )
        .bind(kind.as_str())
        .bind(key)
        .bind(old_id)
        .bind(role.as_str())
        .bind(by)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute(state: &AppState, actor: &str, by: i64, job: &crate::jobs::JobHandle, p: Plan, new: &NewOwner, old_id: i64, opts: &Options, keep: Option<Level>) -> AppResult<Value> {
    let res = &p.res;
    let old_name = crate::usage::username(state, old_id).await?;
    let id: i64 = res.key.parse().unwrap_or(0);
    job.log(format!("Transferring the {} {} from {old_name} to {}", res.kind.label(), res.name, new.username));
    match res.kind {
        Kind::Website => move_website(state, actor, job, id, &old_name, new, old_id).await?,
        Kind::Proxy => {
            sqlx::query("UPDATE proxy_hosts SET owner_id = ?, updated_at = ? WHERE id = ?").bind(new.id).bind(crate::util::now()).bind(id).execute(&state.db).await?;
        }
        Kind::Stack => {
            // the generated compose file carries the owner label from the next `up` on; nothing restarts now
            sqlx::query("UPDATE docker_stacks SET owner_id = ?, updated_at = ? WHERE id = ?").bind(new.id).bind(crate::util::now()).bind(id).execute(&state.db).await?;
            job.log("The owner label of the containers follows at the next deploy (up) of the stack.");
        }
        Kind::Container => {
            sqlx::query("UPDATE docker_containers SET owner_id = ? WHERE container_name = ?").bind(new.id).bind(&res.key).execute(&state.db).await?;
            job.log("The panel row decides the owner; the container keeps running unchanged.");
        }
        Kind::Database => {
            sqlx::query("UPDATE databases SET owner_id = ? WHERE id = ?").bind(new.id).bind(id).execute(&state.db).await?;
            if opts.move_db_users {
                for uid in &p.linked.db_user_ids {
                    sqlx::query("UPDATE database_users SET owner_id = ? WHERE id = ?").bind(new.id).bind(uid).execute(&state.db).await?;
                }
                if !p.linked.db_user_ids.is_empty() {
                    job.log(format!("{} database user(s) moved with it.", p.linked.db_user_ids.len()));
                }
            }
        }
        Kind::MailDomain => {
            sqlx::query("UPDATE mail_domains SET owner_id = ? WHERE domain = ?").bind(new.id).bind(&res.key).execute(&state.db).await?;
            sqlx::query("UPDATE webmail_domains SET owner_id = ? WHERE mail_domain = ?").bind(new.id).bind(&res.key).execute(&state.db).await?;
            crate::routes::mail::sync_sender_policy(state).await;
        }
    }
    // linked things
    if opts.move_certificates {
        for cid in &p.linked.own_certs {
            sqlx::query("UPDATE certificates SET owner_id = ?, updated_at = ? WHERE id = ? AND owner_id = ?").bind(new.id).bind(crate::util::now()).bind(cid).bind(old_id).execute(&state.db).await?;
        }
    }
    if res.kind == Kind::Website {
        if opts.move_ftp {
            for (fid, login, dir) in &p.linked.ftp_rows {
                match state.agent.call(actor, Op::FtpUpsert { login: login.clone(), owner: new.username.clone(), dir: dir.clone(), password: None, hash: None }).await {
                    Ok(_) => {
                        sqlx::query("UPDATE ftp_accounts SET owner_id = ? WHERE id = ?").bind(new.id).bind(fid).execute(&state.db).await?;
                        job.log(format!("FTP {login} now opens {}'s copy of the site.", new.username));
                    }
                    Err(e) => job.log(format!("FTP {login} could not be moved: {}", e.message)),
                }
            }
        }
        if opts.move_cron && !p.linked.cron_rows.is_empty() {
            let (from, to) = (cockpit_proto::paths::site_dir(&old_name, &res.name), cockpit_proto::paths::site_dir(&new.username, &res.name));
            for (cid, cmd) in &p.linked.cron_rows {
                sqlx::query("UPDATE cron_jobs SET owner_id = ?, command = ? WHERE id = ?").bind(new.id).bind(cmd.replace(&from, &to)).bind(cid).execute(&state.db).await?;
            }
            for o in [old_id, new.id] {
                if let Err(e) = crate::routes::cron::sync(state, actor, o).await {
                    job.log(format!("Cron files: {}", e.message));
                }
            }
            job.log(format!("{} cron job(s) moved.", p.linked.cron_rows.len()));
        }
    }
    if opts.move_backups && p.linked.backups > 0 {
        let kind = match res.kind {
            Kind::Website => "site",
            Kind::Database => "database",
            _ => "stack",
        };
        let rows: Vec<(i64, String)> = sqlx::query_as("SELECT id, file_name FROM backups WHERE kind = ? AND target_id = ? AND owner_id = ?").bind(kind).bind(id).bind(old_id).fetch_all(&state.db).await?;
        // stack archives live in root's folder (no move); the others in the owner's
        let moved_files = if kind == "stack" {
            rows.iter().map(|r| r.1.clone()).collect::<Vec<_>>()
        } else {
            let v = state.agent.call(actor, Op::BackupMove { from: old_name.clone(), to: new.username.clone(), files: rows.iter().map(|r| r.1.clone()).collect() }).await?;
            v["moved"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
        };
        for (bid, f) in &rows {
            if moved_files.contains(f) {
                sqlx::query("UPDATE backups SET owner_id = ? WHERE id = ?").bind(new.id).bind(bid).execute(&state.db).await?;
            }
        }
        job.log(format!("{} backup(s) moved.", moved_files.len()));
    }
    fix_shares(state, res.kind, &res.key, new.id, old_id, keep, by).await?;
    if res.kind == Kind::Proxy {
        // configs do not depend on the owner, but re-writing keeps the panel and the server in step
        crate::routes::proxies::apply(state, actor, id).await?;
    }
    job.log("Done.");
    Ok(json!({"resource_type": res.kind.as_str(), "resource_id": res.key, "name": res.name, "from": old_name, "to": new.username}))
}

async fn move_website(state: &AppState, actor: &str, job: &crate::jobs::JobHandle, id: i64, old_name: &str, new: &NewOwner, old_id: i64) -> AppResult<()> {
    use cockpit_proto::engines as eng;
    let old = crate::routes::websites::row(state, id).await?;
    let mut moved = old.clone();
    moved.owner_id = new.id;
    let old_spec = crate::routes::websites::spec(state, &old).await?;
    let new_spec = crate::routes::websites::spec(state, &moved).await?;
    let before = crate::routes::web_engines::probes(state, actor, &old).await.unwrap_or_default();
    if !before.is_empty() {
        job.log(format!("Before: {}", crate::routes::web_engines::show(&before)));
    }
    state
        .agent
        .call_logged(actor, Op::SiteMove { name: old.name.clone(), from: old_name.to_string(), to: new.username.clone(), site: new_spec.clone(), old: old_spec.clone() }, Some(job.sink()))
        .await?;
    sqlx::query("UPDATE websites SET owner_id = ?, updated_at = ? WHERE id = ?").bind(new.id).bind(crate::util::now()).bind(id).execute(&state.db).await?;
    let mut after = Vec::new();
    let mut bad = Vec::new();
    for attempt in 0..6 {
        tokio::time::sleep(std::time::Duration::from_secs(if attempt == 0 { 1 } else { 2 })).await;
        after = crate::routes::web_engines::probes(state, actor, &moved).await.unwrap_or_default();
        bad = eng::health_regressions(&before, &after);
        if bad.is_empty() {
            break;
        }
    }
    if !after.is_empty() {
        job.log(format!("After: {}", crate::routes::web_engines::show(&after)));
    }
    if !bad.is_empty() {
        job.log(format!("Worse than before: {}. Moving the site back to {old_name}…", bad.join(", ")));
        state
            .agent
            .call_logged(actor, Op::SiteMove { name: old.name.clone(), from: new.username.clone(), to: old_name.to_string(), site: old_spec, old: new_spec }, Some(job.sink()))
            .await?;
        sqlx::query("UPDATE websites SET owner_id = ?, updated_at = ? WHERE id = ?").bind(old_id).bind(crate::util::now()).bind(id).execute(&state.db).await?;
        return Err(AppError::bad(format!("The site answered worse after the move ({}); it was moved back to {old_name}.", bad.join(", "))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> NewOwner {
        NewOwner { id: 2, username: "sari".into(), active: true, admin: false, linux_ready: true, feature_ok: true }
    }

    fn input(kind: Kind) -> PreInput {
        PreInput {
            kind,
            owner_id: Some(1),
            new_owner: Some(owner()),
            quota: Some(("websites and proxies", 1, 5)),
            name_clash: false,
            shared_certs: vec![],
            proxy_container: None,
            container_in_stack: None,
            ftp_left: 0,
        }
    }

    fn errors(v: &[Check]) -> Vec<String> {
        v.iter().filter(|c| c.level == "error").map(|c| c.message.clone()).collect()
    }

    #[test]
    fn ready() {
        let v = evaluate(&input(Kind::Proxy));
        assert!(errors(&v).is_empty());
        assert!(v.iter().any(|c| c.message == "Ready to transfer."));
    }

    #[test]
    fn blockers() {
        let mut i = input(Kind::Website);
        i.new_owner = None;
        assert_eq!(errors(&evaluate(&i)), vec!["No such user."]);

        let mut i = input(Kind::Website);
        i.owner_id = Some(2);
        assert!(errors(&evaluate(&i))[0].contains("owns this website already"));

        let mut i = input(Kind::Website);
        i.quota = Some(("websites and proxies", 5, 5));
        assert!(errors(&evaluate(&i))[0].contains("quota of 5"));
        // admins have no quota
        i.new_owner = Some(NewOwner { admin: true, ..owner() });
        assert!(errors(&evaluate(&i)).is_empty());

        let mut i = input(Kind::Website);
        i.new_owner = Some(NewOwner { feature_ok: false, ..owner() });
        assert!(errors(&evaluate(&i))[0].contains("no access to web hosting"));

        let mut i = input(Kind::Website);
        i.new_owner = Some(NewOwner { linux_ready: false, ..owner() });
        assert!(errors(&evaluate(&i))[0].contains("not ready"));
        // a proxy does not need the Linux user
        let mut i = input(Kind::Proxy);
        i.new_owner = Some(NewOwner { linux_ready: false, ..owner() });
        assert!(errors(&evaluate(&i)).is_empty());

        let mut i = input(Kind::Website);
        i.new_owner = Some(NewOwner { active: false, ..owner() });
        assert!(errors(&evaluate(&i))[0].contains("disabled"));

        let mut i = input(Kind::Website);
        i.name_clash = true;
        assert!(errors(&evaluate(&i))[0].contains("folder"));

        let mut i = input(Kind::Container);
        i.container_in_stack = Some("shop".into());
        assert!(errors(&evaluate(&i)).iter().any(|e| e.contains("stack shop")));
    }

    #[test]
    fn warnings() {
        let mut i = input(Kind::Website);
        i.shared_certs = vec!["wild".into()];
        i.ftp_left = 2;
        let v = evaluate(&i);
        assert!(errors(&v).is_empty());
        let warns: Vec<_> = v.iter().filter(|c| c.level == "warn").map(|c| c.message.as_str()).collect();
        assert!(warns.iter().any(|w| w.contains("wild")));
        assert!(warns.iter().any(|w| w.contains("2 FTP")));
        assert!(warns.iter().any(|w| w.contains("moved back on a regression")));
        let mut p = input(Kind::Proxy);
        p.proxy_container = Some("web".into());
        assert!(evaluate(&p).iter().any(|c| c.level == "warn" && c.message.contains("container web")));
    }

    #[test]
    fn options_default_on() {
        let o: Options = serde_json::from_str("{}").unwrap();
        assert!(o.move_ftp && o.move_cron && o.move_backups && o.move_db_users && o.move_certificates && !o.allow_restart);
        assert!(o.keep_old_owner_as.is_none());
    }
}
