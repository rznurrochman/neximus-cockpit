//! The panel on its own domain (Admin → Settings): nginx server on 80/443 proxying to the API, Let's Encrypt
//! certificate (HTTP-01), light WAF, login rate limit and an optional basic auth gate. IP:7843 stays as the
//! fallback entrance.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use crate::util::{json_list, now, to_json_list};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use cockpit_proto::{validate, Challenge, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/admin/panel-domain", get(status).put(apply))
}

/// certificates.name of the panel's own certificate
const CERT: &str = "panel-domain";

async fn setting(state: &AppState, k: &str) -> String {
    crate::db::setting(state, k).await.unwrap_or_default()
}

async fn cert_row(state: &AppState) -> AppResult<Option<(i64, String, String, Option<i64>)>> {
    Ok(sqlx::query_as("SELECT id, domains, status, expires_at FROM certificates WHERE name = ?").bind(CERT).fetch_optional(&state.db).await?)
}

async fn status(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let domain = setting(&state, "panel_domain").await;
    let user_name = setting(&state, "panel_domain_basic_user").await;
    let cert = cert_row(&state).await?.map(|(id, d, st, exp)| json!({"id": id, "domains": json_list(&d), "status": st, "expires_at": exp}));
    let dns = if domain.is_empty() { Value::Null } else { crate::routes::certificates::recreate::dns_check(&state, &domain).await };
    Ok(Json(json!({
        "domain": domain,
        "url": if domain.is_empty() { Value::Null } else { json!(format!("https://{domain}/")) },
        "basic_auth": {"enabled": !user_name.is_empty(), "user": user_name},
        "waf": setting(&state, "panel_domain_waf").await != "0",
        "certificate": cert,
        "dns": dns,
        "fallback": "https://<server IP>:7843/",
    })))
}

#[derive(Deserialize)]
struct BasicAuth {
    enabled: bool,
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
struct Body {
    /// "" removes the domain
    domain: String,
    basic_auth: BasicAuth,
    #[serde(default = "yes")]
    waf: bool,
}

fn yes() -> bool {
    true
}

async fn apply(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if user.via_token || user.viewed_by.is_some() {
        return Err(AppError::forbidden("Log in to the panel to change its domain."));
    }
    let domain = b.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (ba_user, ba_pw) = if b.basic_auth.enabled {
        let u = b.basic_auth.user.trim().to_string();
        let pw = b.basic_auth.password.clone().filter(|p| !p.is_empty());
        if let Some(p) = &pw {
            validate::password(p).bad()?;
        }
        (Some(u), pw)
    } else {
        (None, None)
    };
    if !domain.is_empty() {
        validate::domain(&domain).bad()?;
        if domain.starts_with("*.") {
            return Err(AppError::bad("Use a plain host name for the panel."));
        }
        // the name must not belong to a website or proxy
        crate::routes::websites::domains_free(&state, std::slice::from_ref(&domain), None, None).await?;
        let dns = crate::routes::certificates::recreate::dns_check(&state, &domain).await;
        if dns["ok"] != json!(true) {
            return Err(AppError::bad(format!("{domain}: {} — add an A record to {} first.", dns["note"].as_str().unwrap_or("not ready"), crate::routes::admin::get_setting(&state, "public_ipv4").await)));
        }
    }
    let email = if domain.is_empty() { String::new() } else { crate::routes::certificates::email_for(&state, &user).await? };
    let job = state.jobs.start("panel.domain", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    tokio::spawn(async move {
        let r: AppResult<Value> = async {
            let op = |cert: Option<String>| Op::PanelDomainApply {
                domain: Some(domain.clone()).filter(|d| !d.is_empty()),
                cert,
                basic_auth_user: ba_user.clone(),
                basic_auth_password: ba_pw.clone(),
                waf: b.waf,
            };
            if domain.is_empty() {
                job.log("Removing the panel domain (IP:7843 keeps working)");
                state.agent.call(&actor.username, op(None)).await?;
                for k in ["panel_domain", "panel_domain_basic_user"] {
                    crate::db::set_setting(&state, k, "").await?;
                }
                return Ok(json!({"removed": true}));
            }
            job.log(format!("1/3 nginx for {domain} (HTTP, for the Let's Encrypt challenge)"));
            // keep HTTPS while a valid certificate for this name exists already
            let existing = cert_row(&state).await?.filter(|(_, d, st, _)| json_list(d) == vec![domain.clone()] && st == "valid");
            if existing.is_none() {
                state.agent.call(&actor.username, op(None)).await?;
                job.log(format!("2/3 Let's Encrypt certificate for {domain}"));
                state
                    .agent
                    .call_logged(&actor.username, Op::CertIssue { name: CERT.into(), domains: vec![domain.clone()], email: email.clone(), challenge: Challenge::Http01, force: true }, Some(job.sink()))
                    .await?;
                let t = now();
                sqlx::query(
                    "INSERT INTO certificates (owner_id, name, domains, kind, challenge, status, auto_renew, created_at, updated_at) VALUES (?, ?, ?, 'letsencrypt', 'http01', 'valid', 1, ?, ?)
                     ON CONFLICT(name) DO UPDATE SET domains = excluded.domains, kind = 'letsencrypt', challenge = 'http01', status = 'valid', last_error = NULL, updated_at = excluded.updated_at",
                )
                .bind(actor.id)
                .bind(CERT)
                .bind(to_json_list(std::slice::from_ref(&domain)))
                .bind(t)
                .bind(t)
                .execute(&state.db)
                .await?;
                let _ = crate::routes::certificates::refresh_status(&state).await;
            } else {
                job.log("2/3 the certificate for this name is valid: reused");
            }
            job.log("3/3 HTTPS, WAF, login rate limit, basic auth");
            state.agent.call(&actor.username, op(Some(CERT.into()))).await?;
            crate::db::set_setting(&state, "panel_domain", &domain).await?;
            crate::db::set_setting(&state, "panel_domain_basic_user", ba_user.as_deref().unwrap_or("")).await?;
            crate::db::set_setting(&state, "panel_domain_waf", if b.waf { "1" } else { "0" }).await?;
            job.log(format!("Done: https://{domain}/"));
            Ok(json!({"url": format!("https://{domain}/")}))
        }
        .await;
        auth::audit(&state, Some(&actor), "panel.domain", &domain, if r.is_ok() { "applied" } else { "failed" }, "").await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": job_id})))
}
