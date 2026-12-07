//! Webmail in the panel (docs/WEBMAIL.md "Panel integration"): webmail.<mail domain> hosts (nginx → the
//! cockpit-webmail service, Let's Encrypt), ManageSieve setup, the Roundcube import. A website that already serves
//! webmail.<domain> (Roundcube) is disabled, never deleted: the user removes it from Websites after checking.
use crate::auth::{audit, client_ip, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::{json_list, now, to_json_list};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cockpit_proto::{paths, validate, Challenge, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::AssertSqlSafe;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/mail/webmail", get(status))
        .route("/api/mail/webmail/domains", post(add_domain))
        .route("/api/mail/webmail/domains/{domain}", delete(remove_domain))
        .route("/api/mail/webmail/managesieve", post(managesieve))
        .route("/api/mail/webmail/import-roundcube", post(import_roundcube))
}

/// The webmail's upload limit (max_upload_mb in webmail.toml) + room for the form.
const UPLOAD_MB: u32 = 30;

fn ip(h: &HeaderMap) -> String {
    client_ip(h, None)
}

pub fn host_of(mail_domain: &str) -> String {
    format!("webmail.{mail_domain}")
}

/// certificates.name of a webmail host: "wm-example-com".
pub fn cert_name(mail_domain: &str) -> String {
    let mut n = format!("wm-{}", mail_domain.replace('.', "-"));
    n.truncate(60);
    n.trim_end_matches('-').to_string()
}

/// Mail domains the caller may manage: (domain, owner id).
async fn my_mail_domains(state: &AppState, user: &CurrentUser) -> AppResult<Vec<(String, i64)>> {
    let v = state.agent.call(&user.username, Op::MailOverview).await.unwrap_or(Value::Null);
    let mut out = Vec::new();
    for d in v["domains"].as_array().cloned().unwrap_or_default() {
        let Some(name) = d["domain"].as_str() else { continue };
        let owner: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM mail_domains WHERE domain = ?").bind(name).fetch_optional(&state.db).await?;
        match owner {
            Some(o) if user.can_touch(o) => out.push((name.to_string(), o)),
            None if user.is_admin() => out.push((name.to_string(), user.id)),
            _ => {}
        }
    }
    Ok(out)
}

/// Site folders of every website (the site folder and its web root): where Roundcube may live.
async fn site_dirs(state: &AppState) -> AppResult<Vec<(i64, String, Vec<String>)>> {
    let rows: Vec<(i64, i64, String, String, String)> = sqlx::query_as("SELECT id, owner_id, name, web_root, domains FROM websites").fetch_all(&state.db).await?;
    let mut out = Vec::new();
    for (id, owner_id, name, web_root, domains) in rows {
        let owner = crate::usage::username(state, owner_id).await?;
        let base = paths::site_dir(&owner, &name);
        let mut dirs = vec![base.clone()];
        let w = validate::clean_rel(&web_root);
        if !w.is_empty() {
            dirs.push(format!("{base}/{w}"));
        }
        // migrated aaPanel sites may still point at /www/wwwroot/<domain>
        for d in json_list(&domains) {
            let p = format!("/www/wwwroot/{d}");
            if validate::domain(&d).is_ok() && std::path::Path::new(&p).exists() {
                dirs.push(p);
            }
        }
        out.push((id, name, dirs));
    }
    Ok(out)
}

async fn roundcube(state: &AppState, user: &CurrentUser, only: Option<i64>) -> AppResult<Vec<Value>> {
    let sites = site_dirs(state).await?;
    let mut out = Vec::new();
    for (id, name, dirs) in sites {
        if only.is_some_and(|o| o != id) {
            continue;
        }
        let dirs: Vec<String> = dirs.into_iter().filter(|d| cockpit_proto::site_folder(d).is_ok()).collect();
        if dirs.is_empty() {
            continue;
        }
        let found = state.agent.call(&user.username, Op::WebmailRoundcubeFind { dirs }).await.unwrap_or(Value::Null);
        let Some(f) = found.as_array().and_then(|a| a.first()).cloned() else { continue };
        let mut counts = json!({ "users": Value::Null, "identities": Value::Null, "contacts": Value::Null });
        if let Some(db) = f["db_name"].as_str().filter(|d| validate::db_name(d).is_ok()) {
            if let Ok(pool) = crate::routes::databases::engine::mysql_admin().await {
                for t in ["users", "identities", "contacts"] {
                    let q = format!("SELECT COUNT(*) FROM {}.{}", crate::routes::databases::engine::q_my(db), t);
                    counts[t] = json!(sqlx::query_scalar::<_, i64>(AssertSqlSafe(q)).fetch_one(pool).await.ok());
                }
            }
        }
        let imported = crate::db::setting(state, &format!("webmail_roundcube_imported_{id}")).await.is_some_and(|v| v == "1");
        out.push(json!({
            "website_id": id, "name": name, "config": f["config"], "db_name": f["db_name"],
            "users": counts["users"], "identities": counts["identities"], "contacts": counts["contacts"], "imported": imported,
        }));
    }
    Ok(out)
}

async fn status(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Mail)?;
    let st = state.agent.call(&user.username, Op::WebmailStatus).await.unwrap_or(Value::Null);
    let mine = my_mail_domains(&state, &user).await?;
    type Row = (String, String, i64, Option<String>, Option<i64>);
    let rows: Vec<Row> =
        sqlx::query_as("SELECT domain, mail_domain, owner_id, cert_name, replaced_website_id FROM webmail_domains ORDER BY mail_domain").fetch_all(&state.db).await?;
    let mut domains = Vec::new();
    for (domain, mail_domain, owner_id, cert, replaced) in &rows {
        if !user.can_touch(*owner_id) {
            continue;
        }
        let c: Option<(i64, String)> = match cert {
            Some(n) => sqlx::query_as("SELECT id, status FROM certificates WHERE name = ?").bind(n).fetch_optional(&state.db).await?,
            None => None,
        };
        domains.push(json!({
            "domain": domain, "mail_domain": mail_domain, "cert_id": c.as_ref().map(|x| x.0), "cert_status": c.as_ref().map(|x| x.1.clone()),
            "url": format!("https://{domain}/"), "enabled": true, "replaced_website_id": replaced,
        }));
    }
    let candidates: Vec<String> = mine.iter().map(|m| m.0.clone()).filter(|d| !rows.iter().any(|r| &r.1 == d)).collect();
    let rc = if user.is_admin() { roundcube(&state, &user, None).await?.into_iter().next().unwrap_or(Value::Null) } else { Value::Null };
    Ok(Json(json!({
        "installed": st["installed"].as_bool().unwrap_or(false),
        "running": st["running"].as_bool().unwrap_or(false),
        "version": st["version"],
        "checks": st["checks"],
        "managesieve": st["managesieve"].as_bool().unwrap_or(false),
        "domains": domains,
        "candidates": candidates,
        "roundcube": rc,
    })))
}

#[derive(Deserialize)]
struct AddBody {
    mail_domain: String,
    #[serde(default)]
    replace_website: bool,
}

async fn add_domain(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<AddBody>) -> AppResult<Response> {
    user.require(Feature::Mail)?;
    let mail_domain = b.mail_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    validate::domain(&mail_domain).map_err(AppError::bad)?;
    let owner_id = my_mail_domains(&state, &user)
        .await?
        .into_iter()
        .find(|m| m.0 == mail_domain)
        .map(|m| m.1)
        .ok_or_else(|| AppError::not_found(format!("{mail_domain} is not one of your mail domains.")))?;
    let domain = host_of(&mail_domain);
    validate::domain(&domain).map_err(AppError::bad)?;
    let taken: Option<String> = sqlx::query_scalar("SELECT domain FROM webmail_domains WHERE domain = ? OR mail_domain = ?").bind(&domain).bind(&mail_domain).fetch_optional(&state.db).await?;
    if taken.is_some() {
        return Err(AppError::conflict(format!("{domain} already serves the webmail.")));
    }
    // a website serving the name (Roundcube): replace (disable) it only when asked
    let sites: Vec<(i64, i64, String, String, bool)> = sqlx::query_as("SELECT id, owner_id, name, domains, enabled FROM websites").fetch_all(&state.db).await?;
    let site = sites.into_iter().find(|s| json_list(&s.3).contains(&domain));
    if let Some((id, sowner, name, _, _)) = &site {
        if !b.replace_website {
            return Ok((
                StatusCode::CONFLICT,
                Json(json!({ "error": format!("The website \"{name}\" serves {domain}. Replace it (it is disabled, not deleted)?"), "website": { "id": id, "name": name } })),
            )
                .into_response());
        }
        if !user.can_touch(*sowner) {
            return Err(AppError::forbidden(format!("The website \"{name}\" belongs to someone else.")));
        }
    }
    let proxies: Vec<(String, String)> = sqlx::query_as("SELECT name, domains FROM proxy_hosts").fetch_all(&state.db).await?;
    if let Some((name, _)) = proxies.iter().find(|p| json_list(&p.1).contains(&domain)) {
        return Err(AppError::conflict(format!("{domain} is used by the proxy \"{name}\".")));
    }
    let dns = crate::routes::certificates::recreate::dns_check(&state, &domain).await;
    if dns["ok"] != json!(true) {
        return Err(AppError::bad(format!(
            "{domain}: {} — add an A record pointing to {} first.",
            dns["note"].as_str().unwrap_or("not ready"),
            crate::routes::admin::get_setting(&state, "public_ipv4").await
        )));
    }
    let email = crate::routes::certificates::email_for(&state, &user).await?;
    let cert = cert_name(&mail_domain);
    let job = state.jobs.start("webmail.domain", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    let ipaddr = ip(&headers);
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            let apply = |c: Option<String>| Op::WebmailVhostApply { domain: domain.clone(), cert: c, waf: true, upload_mb: UPLOAD_MB };
            let mut http_only = false;
            if site.is_none() {
                job.log(format!("1/4 nginx for {domain} (HTTP, for the Let's Encrypt challenge)"));
                state.agent.call(&actor.username, apply(None)).await?;
                http_only = true;
            } else {
                job.log("1/4 the current website answers the Let's Encrypt challenge meanwhile");
            }
            job.log(format!("2/4 Let's Encrypt certificate for {domain}"));
            let issued = state
                .agent
                .call_logged(&actor.username, Op::CertIssue { name: cert.clone(), domains: vec![domain.clone()], email: email.clone(), challenge: Challenge::Http01, force: false }, Some(job.sink()))
                .await;
            if let Err(e) = issued {
                if http_only {
                    let _ = state.agent.call(&actor.username, Op::WebmailVhostRemove { domain: domain.clone() }).await;
                }
                return Err(e);
            }
            let t = now();
            sqlx::query(
                "INSERT INTO certificates (owner_id, name, domains, kind, challenge, status, auto_renew, created_at, updated_at) VALUES (?, ?, ?, 'letsencrypt', 'http01', 'valid', 1, ?, ?)
                 ON CONFLICT(name) DO UPDATE SET domains = excluded.domains, kind = 'letsencrypt', challenge = 'http01', status = 'valid', last_error = NULL, updated_at = excluded.updated_at",
            )
            .bind(owner_id)
            .bind(&cert)
            .bind(to_json_list(std::slice::from_ref(&domain)))
            .bind(t)
            .bind(t)
            .execute(&state.db)
            .await?;
            let _ = crate::routes::certificates::refresh_status(&state).await;
            job.log("3/4 HTTPS → webmail, WAF, login rate limit");
            state.agent.call(&actor.username, apply(Some(cert.clone()))).await?;
            let mut replaced = None;
            if let Some((id, _, name, _, enabled)) = &site {
                if *enabled {
                    job.log(format!("4/4 disabling the website \"{name}\" (kept: delete it from Websites once the webmail works)"));
                    sqlx::query("UPDATE websites SET enabled = 0, updated_at = ? WHERE id = ?").bind(now()).bind(id).execute(&state.db).await?;
                    if let Err(e) = crate::routes::websites::apply(&state, &actor.username, *id).await {
                        sqlx::query("UPDATE websites SET enabled = 1 WHERE id = ?").bind(id).execute(&state.db).await?;
                        let _ = crate::routes::websites::apply(&state, &actor.username, *id).await;
                        let _ = state.agent.call(&actor.username, Op::WebmailVhostRemove { domain: domain.clone() }).await;
                        return Err(e);
                    }
                    audit(&state, Some(&actor), "website.disable", name, "replaced by webmail", &ipaddr).await;
                }
                replaced = Some(*id);
            } else {
                job.log("4/4 done");
            }
            sqlx::query("INSERT INTO webmail_domains (domain, mail_domain, owner_id, cert_name, replaced_website_id, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                .bind(&domain)
                .bind(&mail_domain)
                .bind(owner_id)
                .bind(&cert)
                .bind(replaced)
                .bind(now())
                .execute(&state.db)
                .await?;
            job.log(format!("Webmail: https://{domain}/"));
            Ok(json!({ "url": format!("https://{domain}/"), "replaced_website_id": replaced }))
        }
        .await;
        audit(&state, Some(&actor), "webmail.domain.add", &mail_domain, if r.is_ok() { "ok" } else { "failed" }, &ipaddr).await;
        job.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job_id }))).into_response())
}

#[derive(Deserialize)]
struct RemoveQ {
    #[serde(default)]
    delete_cert: Option<String>,
}

async fn remove_domain(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(domain): Path<String>, Query(q): Query<RemoveQ>) -> AppResult<StatusCode> {
    user.require(Feature::Mail)?;
    let row: Option<(String, i64, Option<String>)> = sqlx::query_as("SELECT mail_domain, owner_id, cert_name FROM webmail_domains WHERE domain = ?").bind(&domain).fetch_optional(&state.db).await?;
    let (mail_domain, owner_id, cert) = row.ok_or_else(|| AppError::not_found("No such webmail host."))?;
    user.check_owner(owner_id)?;
    state.agent.call(&user.username, Op::WebmailVhostRemove { domain: domain.clone() }).await?;
    if matches!(q.delete_cert.as_deref(), Some("1") | Some("true")) {
        if let Some(c) = cert {
            let _ = state.agent.call(&user.username, Op::CertRemove { name: c.clone() }).await;
            sqlx::query("DELETE FROM certificates WHERE name = ?").bind(&c).execute(&state.db).await?;
        }
    }
    sqlx::query("DELETE FROM webmail_domains WHERE domain = ?").bind(&domain).execute(&state.db).await?;
    audit(&state, Some(&user), "webmail.domain.remove", &mail_domain, &domain, &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct SieveBody {
    #[serde(default)]
    restart: bool,
}

async fn managesieve(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<SieveBody>>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    user.refuse_token()?;
    let restart = body.map(|b| b.0.restart).unwrap_or(false);
    let job = state.jobs.start("webmail.managesieve", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    let ipaddr = ip(&headers);
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor.username, Op::WebmailManageSieve { restart }, Some(job.sink())).await;
        // the running dovecot predates the package: the UI offers a restart (config already restored)
        if let Ok(v) = &r {
            if v["needs_restart"].as_bool() == Some(true) {
                audit(&state, Some(&actor), "webmail.managesieve", "dovecot", "needs_restart", &ipaddr).await;
                let msg = v["error"].as_str().unwrap_or("dovecot needs a restart to enable ManageSieve.").to_string();
                job.fail_with(msg, v.clone());
                return;
            }
        }
        let detail = match &r {
            Ok(_) if restart => "enabled (dovecot restarted)",
            Ok(_) => "enabled",
            Err(_) => "failed",
        };
        audit(&state, Some(&actor), "webmail.managesieve", "dovecot", detail, &ipaddr).await;
        job.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job_id }))))
}

#[derive(Deserialize, Default)]
struct ImportBody {
    #[serde(default)]
    website_id: Option<i64>,
}

async fn import_roundcube(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<ImportBody>>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    let b = body.map(|j| j.0).unwrap_or_default();
    let found = roundcube(&state, &user, b.website_id).await?;
    let rc = found.into_iter().next().ok_or_else(|| AppError::not_found("No Roundcube installation was found in the websites."))?;
    let config = rc["config"].as_str().ok_or_else(|| AppError::internal("Roundcube config path missing."))?.to_string();
    let website_id = rc["website_id"].as_i64().unwrap_or(0);
    let job = state.jobs.start("webmail.import", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    let ipaddr = ip(&headers);
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            job.log(format!("Importing identities and contacts from {config}"));
            let v = state.agent.call(&actor.username, Op::WebmailImportRoundcube { config: config.clone() }).await?;
            crate::db::set_setting(&state, &format!("webmail_roundcube_imported_{website_id}"), "1").await?;
            job.log(format!("Imported: {} users, {} identities, {} contacts", v["users"], v["identities"], v["contacts"]));
            Ok(v)
        }
        .await;
        audit(&state, Some(&actor), "webmail.import_roundcube", &config, if r.is_ok() { "ok" } else { "failed" }, &ipaddr).await;
        job.finish(r);
    });
    Ok((StatusCode::ACCEPTED, Json(json!({ "job_id": job_id }))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_do_not_overlap() {
        // axum panics on conflicting routes when the router is built
        let _ = crate::routes::api();
    }

    #[test]
    fn names() {
        assert_eq!(host_of("example.com"), "webmail.example.com");
        assert_eq!(cert_name("example.com"), "wm-example-com");
        assert!(validate::slug(&cert_name("a.b.example.co.id")).is_ok());
    }
}
