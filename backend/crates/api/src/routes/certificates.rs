//! SSL certificates: Let's Encrypt through certbot on the agent (HTTP-01 or DNS-01 with Cloudflare), or imported
//! PEM files. certbot renews by itself (timer + deploy hook); the panel shows the state.
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::routes::websites::SslRequest;
use crate::state::AppState;
use crate::util::{clean_domains, json_list, now, to_json_list};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{validate, Challenge, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/certificates", get(list).post(create))
        .route("/api/certificates/import", post(import))
        .route("/api/certificates/{id}", axum::routing::put(update).delete(remove))
        .route("/api/certificates/{id}/renew", post(renew))
        .route("/api/certificates/{id}/recreate-plan", get(recreate::plan))
        .route("/api/certificates/recreate", post(recreate::start))
}

#[path = "cert_recreate.rs"]
pub mod recreate;

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Row {
    pub(crate) id: i64,
    pub(crate) owner_id: i64,
    pub(crate) name: String,
    pub(crate) domains: String,
    pub(crate) kind: String,
    pub(crate) challenge: Option<String>,
    pub(crate) cf_config_id: Option<i64>,
    pub(crate) expires_at: Option<i64>,
    pub(crate) status: String,
    pub(crate) last_error: Option<String>,
    pub(crate) auto_renew: bool,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
}

pub(crate) async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM certificates WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

pub(crate) async fn used_by(state: &AppState, id: i64) -> AppResult<Vec<Value>> {
    let sites: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM websites WHERE cert_id = ?").bind(id).fetch_all(&state.db).await?;
    let proxies: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM proxy_hosts WHERE cert_id = ?").bind(id).fetch_all(&state.db).await?;
    Ok(sites
        .into_iter()
        .map(|(i, n)| json!({"type": "website", "id": i, "name": n}))
        .chain(proxies.into_iter().map(|(i, n)| json!({"type": "proxy", "id": i, "name": n})))
        .collect())
}

pub(crate) async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    Ok(json!({
        "id": r.id, "owner_id": r.owner_id, "owner": crate::usage::username(state, r.owner_id).await?, "name": r.name,
        "domains": json_list(&r.domains), "kind": r.kind, "challenge": r.challenge, "cf_config_id": r.cf_config_id,
        "expires_at": r.expires_at, "status": r.status, "last_error": r.last_error, "auto_renew": r.auto_renew,
        "used_by": used_by(state, r.id).await?, "created_at": r.created_at, "updated_at": r.updated_at,
        "uncovered": recreate::uncovered(&json_list(&r.domains), &recreate::host_domains(state, r.id).await?),
    }))
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let rows: Vec<Row> = sqlx::query_as("SELECT * FROM certificates WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY name").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for r in &rows {
        out.push(to_json(&state, r).await?);
    }
    Ok(Json(Value::Array(out)))
}

/// Where a new certificate goes once issued.
#[derive(Debug, Clone, Copy)]
pub enum Attach {
    None,
    Website(i64),
    Proxy(i64),
}

pub(crate) async fn email_for(state: &AppState, user: &CurrentUser) -> AppResult<String> {
    let e = crate::routes::admin::get_setting(state, "letsencrypt_email").await;
    if !e.is_empty() {
        return Ok(e);
    }
    let mine: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?").bind(user.id).fetch_one(&state.db).await?;
    mine.filter(|m| !m.is_empty()).ok_or_else(|| AppError::bad("Set the Let's Encrypt email in Settings (or an email on your account) first."))
}

pub(crate) async fn challenge_for(state: &AppState, user: &CurrentUser, challenge: &str, cf: Option<i64>) -> AppResult<Challenge> {
    match challenge {
        "http01" => Ok(Challenge::Http01),
        "dns01" => {
            let cf = cf.ok_or_else(|| AppError::bad("Choose the Cloudflare token for the DNS challenge."))?;
            let token = crate::routes::cloudflare::token(state, user, cf).await?;
            Ok(Challenge::Dns01Cloudflare { token })
        }
        _ => Err(AppError::bad("Challenge: http01 or dns01.")),
    }
}

/// Create the certificate row and start certbot in a job. Returns (certificate id, job id).
pub async fn issue_for(state: &AppState, user: &CurrentUser, owner_id: i64, base_name: &str, domains: &[String], ssl: &SslRequest, attach: Attach) -> AppResult<(i64, String)> {
    let challenge = ssl.challenge.clone().unwrap_or_else(|| if domains.iter().any(|d| d.starts_with("*.")) { "dns01".into() } else { "http01".into() });
    let ch = challenge_for(state, user, &challenge, ssl.cf_config_id).await?;
    let email = email_for(state, user).await?;
    // free name: base, base-2, ...
    let mut name = base_name.to_string();
    let mut i = 2;
    while sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM certificates WHERE name = ?").bind(&name).fetch_one(&state.db).await? > 0 {
        name = format!("{base_name}-{i}");
        i += 1;
    }
    let t = now();
    let id = sqlx::query("INSERT INTO certificates (owner_id, name, domains, kind, challenge, cf_config_id, status, created_at, updated_at) VALUES (?, ?, ?, 'letsencrypt', ?, ?, 'pending', ?, ?)")
        .bind(owner_id)
        .bind(&name)
        .bind(to_json_list(domains))
        .bind(&challenge)
        .bind(ssl.cf_config_id)
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    let job = run_issue(state, user, id, name, domains.to_vec(), email, ch, attach);
    Ok((id, job))
}

fn run_issue(state: &AppState, user: &CurrentUser, id: i64, name: String, domains: Vec<String>, email: String, ch: Challenge, attach: Attach) -> String {
    let job = state.jobs.start("certificate.issue", user.id);
    let job_id = job.id.clone();
    let state = state.clone();
    let actor = user.username.clone();
    tokio::spawn(async move {
        job.log(format!("Requesting a Let's Encrypt certificate for {}", domains.join(", ")));
        let r = state.agent.call_logged(&actor, Op::CertIssue { name: name.clone(), domains, email, challenge: ch, force: false }, Some(job.sink())).await;
        match r {
            Ok(_) => {
                let _ = sqlx::query("UPDATE certificates SET status = 'valid', last_error = NULL, updated_at = ? WHERE id = ?").bind(now()).bind(id).execute(&state.db).await;
                let _ = refresh_status(&state).await;
                let result = match attach {
                    Attach::Website(w) => {
                        let _ = sqlx::query("UPDATE websites SET cert_id = ? WHERE id = ?").bind(id).bind(w).execute(&state.db).await;
                        crate::routes::websites::apply(&state, &actor, w).await
                    }
                    Attach::Proxy(p) => {
                        let _ = sqlx::query("UPDATE proxy_hosts SET cert_id = ? WHERE id = ?").bind(id).bind(p).execute(&state.db).await;
                        crate::routes::proxies::apply(&state, &actor, p).await
                    }
                    Attach::None => Ok(()),
                };
                // hosts already using this certificate (renewal of a failed one)
                let _ = reapply_users(&state, &actor, id).await;
                match result {
                    Ok(()) => {
                        job.log("Certificate installed. HTTPS is on.");
                        job.done(json!({"certificate_id": id}));
                    }
                    Err(e) => job.fail(format!("Issued, but the host could not switch to HTTPS: {}", e.message)),
                }
            }
            Err(e) => {
                let _ = sqlx::query("UPDATE certificates SET status = 'error', last_error = ?, updated_at = ? WHERE id = ?").bind(&e.message).bind(now()).bind(id).execute(&state.db).await;
                job.fail(e.message);
            }
        }
    });
    job_id
}

/// Write again every site and proxy that uses a certificate.
pub(crate) async fn reapply_users(state: &AppState, actor: &str, cert_id: i64) -> AppResult<()> {
    let sites: Vec<i64> = sqlx::query_scalar("SELECT id FROM websites WHERE cert_id = ?").bind(cert_id).fetch_all(&state.db).await?;
    for s in sites {
        crate::routes::websites::apply(state, actor, s).await?;
    }
    let proxies: Vec<i64> = sqlx::query_scalar("SELECT id FROM proxy_hosts WHERE cert_id = ?").bind(cert_id).fetch_all(&state.db).await?;
    for p in proxies {
        crate::routes::proxies::apply(state, actor, p).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct CreateBody {
    name: Option<String>,
    domains: Vec<String>,
    challenge: Option<String>,
    cf_config_id: Option<i64>,
    owner_id: Option<i64>,
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let domains = clean_domains(&b.domains);
    validate::domains(&domains).bad()?;
    own_domains(&state, &user, &domains).await?;
    let base = b.name.filter(|n| !n.is_empty()).unwrap_or_else(|| crate::util::slugify(&domains[0].replace("*.", "wildcard.")));
    validate::slug(&base).bad()?;
    let owner_id = user.owner_for_create(b.owner_id);
    let ssl = SslRequest { issue: true, challenge: b.challenge, cf_config_id: b.cf_config_id };
    let (id, job) = issue_for(&state, &user, owner_id, &base, &domains, &ssl, Attach::None).await?;
    let mut sorted = domains.clone();
    sorted.sort();
    // same format as recreate's duplicate-limit count (sorted names)
    auth::audit(&state, Some(&user), "certificate.issue", &base, &sorted.join(" "), "").await;
    Ok(Json(json!({"certificate": to_json(&state, &row(&state, id).await?).await?, "job_id": job})))
}

/// Tenants may only request certificates for domains of their own sites/proxies (or new ones nobody uses).
async fn own_domains(state: &AppState, user: &CurrentUser, domains: &[String]) -> AppResult<()> {
    if user.is_admin() {
        return Ok(());
    }
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT owner_id, domains FROM websites UNION ALL SELECT owner_id, domains FROM proxy_hosts").fetch_all(&state.db).await?;
    for (owner, ds) in rows {
        if owner != user.id {
            if let Some(d) = json_list(&ds).into_iter().find(|d| domains.contains(d)) {
                return Err(AppError::forbidden(format!("{d} belongs to another account.")));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ImportBody {
    name: String,
    cert_pem: String,
    key_pem: String,
    owner_id: Option<i64>,
}

async fn import(State(state): State<AppState>, user: CurrentUser, Json(b): Json<ImportBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    validate::slug(&b.name).bad()?;
    let owner_id = user.owner_for_create(b.owner_id);
    let v = state.agent.call(&user.username, Op::CertImport { name: b.name.clone(), cert_pem: b.cert_pem, key_pem: b.key_pem }).await?;
    let domains: Vec<String> = v["domains"].as_array().map(|a| a.iter().filter_map(|d| d.as_str().map(String::from)).collect()).unwrap_or_default();
    let t = now();
    let id = sqlx::query("INSERT INTO certificates (owner_id, name, domains, kind, expires_at, status, auto_renew, created_at, updated_at) VALUES (?, ?, ?, 'custom', ?, 'valid', 0, ?, ?)")
        .bind(owner_id)
        .bind(&b.name)
        .bind(to_json_list(&domains))
        .bind(v["expires_at"].as_i64())
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    auth::audit(&state, Some(&user), "certificate.import", &b.name, &domains.join(" "), "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn renew(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    if r.kind != "letsencrypt" {
        return Err(AppError::bad("Imported certificates are renewed by importing a new one."));
    }
    let domains = json_list(&r.domains);
    // never issued (error/pending): issue again; otherwise certbot renew
    if r.status == "error" || r.status == "pending" {
        let ch = challenge_for(&state, &user, r.challenge.as_deref().unwrap_or("http01"), r.cf_config_id).await?;
        let email = email_for(&state, &user).await?;
        sqlx::query("UPDATE certificates SET status = 'pending', last_error = NULL WHERE id = ?").bind(id).execute(&state.db).await?;
        let job = run_issue(&state, &user, id, r.name.clone(), domains, email, ch, Attach::None);
        return Ok(Json(json!({"job_id": job})));
    }
    let job = state.jobs.start("certificate.renew", user.id);
    let job_id = job.id.clone();
    let actor = user.username.clone();
    let st = state.clone();
    tokio::spawn(async move {
        let res = st.agent.call_logged(&actor, Op::CertRenew { name: r.name.clone() }, Some(job.sink())).await;
        if res.is_ok() {
            let _ = refresh_status(&st).await;
        }
        job.finish(res);
    });
    auth::audit(&state, Some(&user), "certificate.renew", &row(&state, id).await?.name, "", "").await;
    Ok(Json(json!({"job_id": job_id})))
}

#[derive(Deserialize)]
struct UpdateBody {
    auto_renew: Option<bool>,
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<UpdateBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    if let Some(a) = b.auto_renew {
        sqlx::query("UPDATE certificates SET auto_renew = ?, updated_at = ? WHERE id = ?").bind(a).bind(now()).bind(id).execute(&state.db).await?;
    }
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::ProxySsl)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    let users = used_by(&state, id).await?;
    if !users.is_empty() {
        return Err(AppError::conflict(format!("Still used by {}. Switch them to another certificate first.", users.iter().filter_map(|u| u["name"].as_str()).collect::<Vec<_>>().join(", "))));
    }
    if r.status != "pending" && r.status != "error" {
        state.agent.call(&user.username, Op::CertRemove { name: r.name.clone() }).await?;
    }
    sqlx::query("DELETE FROM certificates WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "certificate.delete", &r.name, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Expiry dates from the agent's view of the files; marks expired ones.
pub async fn refresh_status(state: &AppState) -> AppResult<()> {
    let v = state.agent.call("system", Op::CertList).await?;
    let t = now();
    for c in v.as_array().cloned().unwrap_or_default() {
        let name = c["name"].as_str().unwrap_or("");
        let name = name.strip_prefix(cockpit_proto::paths::CERTBOT_PREFIX).unwrap_or(name);
        let Some(exp) = c["expires_at"].as_i64() else { continue };
        let status = if exp < t { "expired" } else { "valid" };
        sqlx::query("UPDATE certificates SET expires_at = ?, status = CASE WHEN status = 'pending' THEN status ELSE ? END, updated_at = ? WHERE name = ?")
            .bind(exp)
            .bind(status)
            .bind(t)
            .bind(name)
            .execute(&state.db)
            .await?;
    }
    Ok(())
}
