//! Mail (postfix + dovecot on the aaPanel-style SQLite database, managed by the agent). Domain ownership is kept
//! in the panel's `mail_domains` table; domains not listed there belong to admins.
use crate::access::{self, act, Kind, Level};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cockpit_proto::{ops::mail_address, validate, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/mail", get(overview))
        .route("/api/mail/domains", post(add_domain))
        .route("/api/mail/domains/{domain}", put(update_domain).delete(remove_domain))
        .route("/api/mail/domains/{domain}/mailboxes", get(mailboxes))
        .route("/api/mail/domains/{domain}/aliases", get(aliases))
        .route("/api/mail/domains/{domain}/dns", get(dns))
        .route("/api/mail/domains/{domain}/dns/cloudflare", post(dns_cloudflare))
        .route("/api/mail/domains/{domain}/dkim", get(dkim_get).post(dkim_create))
        .route("/api/mail/tls", get(tls_get).put(tls_put))
        .route("/api/mail/tls/issue", post(tls_issue))
        .route("/api/mail/mailboxes", post(add_mailbox))
        .route("/api/mail/mailboxes/{address}", put(update_mailbox).delete(remove_mailbox))
        .route("/api/mail/aliases", post(add_alias))
        .route("/api/mail/aliases/{address}", put(update_alias).delete(remove_alias))
}

async fn owner_of(state: &AppState, domain: &str) -> AppResult<Option<i64>> {
    Ok(sqlx::query_scalar("SELECT owner_id FROM mail_domains WHERE domain = ?").bind(domain).fetch_optional(&state.db).await?)
}

/// The caller's level on a mail domain, at least `lvl` (404 without access, 403 when too low).
pub(crate) async fn check_domain(state: &AppState, user: &CurrentUser, domain: &str, lvl: Level) -> AppResult<Level> {
    user.require(Feature::Mail)?;
    validate::domain(domain).bad()?;
    match owner_of(state, domain).await? {
        Some(o) => access::need(&state.db, user, Kind::MailDomain, domain, o, lvl).await,
        None if user.is_admin() => Ok(Level::Admin),
        None => Err(AppError::not_found("Not found.")),
    }
}

fn domain_of(address: &str) -> String {
    address.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default()
}

async fn snapshot(state: &AppState, user: &CurrentUser) -> AppResult<Value> {
    state.agent.call(&user.username, Op::MailOverview).await
}

fn find_domain<'a>(v: &'a Value, domain: &str) -> Option<&'a Value> {
    v["domains"].as_array()?.iter().find(|d| d["domain"].as_str() == Some(domain))
}

/// Items of a top-level list ("mailboxes" / "aliases") that belong to a domain.
fn of_domain(v: &Value, list: &str, domain: &str) -> Vec<Value> {
    v[list].as_array().map(|a| a.iter().filter(|m| m["domain"].as_str() == Some(domain)).cloned().collect()).unwrap_or_default()
}

#[derive(Deserialize, Default)]
struct SharedQ {
    shared: Option<String>,
}

async fn overview(State(state): State<AppState>, user: CurrentUser, Query(q): Query<SharedQ>) -> AppResult<Json<Value>> {
    user.require(Feature::Mail)?;
    let filter = access::SharedFilter::parse(q.shared.as_deref())?;
    let with_shares = if user.is_admin() && filter != access::SharedFilter::All { access::keys_with_shares(&state.db, Kind::MailDomain).await? } else { Default::default() };
    let v = snapshot(&state, &user).await?;
    let mut out = Vec::new();
    for d in v["domains"].as_array().cloned().unwrap_or_default() {
        let name = d["domain"].as_str().unwrap_or("").to_string();
        let owner = owner_of(&state, &name).await?;
        let lvl = match owner {
            Some(o) => access::level(&state.db, &user, Kind::MailDomain, &name, Some(o)).await?,
            None if user.is_admin() => Level::Admin,
            None => Level::None,
        };
        if lvl == Level::None || !filter.keep(user.is_admin(), (lvl < Level::Owner).then_some(lvl), with_shares.contains(&name)) {
            continue;
        }
        let owner_name = match owner {
            Some(o) => Some(crate::usage::username(&state, o).await?),
            None => None,
        };
        out.push(json!({
            "domain": name, "owner": owner_name, "active": d["active"],
            "mailboxes": d["mailboxes"].as_i64().unwrap_or(0),
            "aliases": d["aliases"].as_i64().unwrap_or(0),
            "quota_mb": d["quota_mb"], "mailbox_quota_mb": d["mailbox_quota_mb"],
            "access": lvl.as_str(),
            "shared_with": if lvl.full() { json!(access::shared_with(&state.db, Kind::MailDomain, &name).await?) } else { Value::Null },
        }));
    }
    Ok(Json(json!({"installed": v["installed"].as_bool().unwrap_or(true), "domains": out})))
}

async fn mailboxes(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_VIEW).await?;
    let v = snapshot(&state, &user).await?;
    find_domain(&v, &domain).ok_or_else(|| AppError::not_found("Unknown mail domain."))?;
    Ok(Json(Value::Array(of_domain(&v, "mailboxes", &domain))))
}

async fn aliases(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_VIEW).await?;
    let v = snapshot(&state, &user).await?;
    find_domain(&v, &domain).ok_or_else(|| AppError::not_found("Unknown mail domain."))?;
    Ok(Json(Value::Array(of_domain(&v, "aliases", &domain))))
}

/// Records a mail domain needs (MX, SPF, DKIM, DMARC), to publish at the DNS provider.
/// Records a mail domain needs (MX, SPF, DKIM, DMARC), to publish at the DNS provider.
async fn dns_records(state: &AppState, user: &CurrentUser, domain: &str) -> AppResult<Vec<Value>> {
    let host = format!("mail.{domain}");
    let ip = crate::routes::admin::get_setting(state, "public_ipv4").await;
    let mut recs = vec![
        json!({"type": "A", "name": host, "content": ip, "present": null}),
        json!({"type": "MX", "name": domain, "content": host, "priority": 10, "present": null}),
        json!({"type": "TXT", "name": domain, "content": "v=spf1 a mx ~all", "present": null}),
        json!({"type": "TXT", "name": format!("_dmarc.{domain}"), "content": format!("v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain}"), "present": null}),
    ];
    let dkim = state.agent.call(&user.username, Op::MailDkim { domain: domain.to_string(), generate: false, force: false }).await.unwrap_or(Value::Null);
    if let Some(rec) = dkim["public_record"].as_str().filter(|s| !s.is_empty() && dkim["exists"].as_bool() != Some(false)) {
        let selector = dkim["selector"].as_str().filter(|s| !s.is_empty()).unwrap_or("default");
        recs.push(json!({"type": "TXT", "name": format!("{selector}._domainkey.{domain}"), "content": rec, "present": null}));
    }
    Ok(recs)
}

async fn dns(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_VIEW).await?;
    Ok(Json(Value::Array(dns_records(&state, &user, &domain).await?)))
}

/// The Cloudflare zone that holds `name` (longest suffix match).
pub fn zone_for<'a>(name: &str, zones: &'a [Value]) -> Option<&'a Value> {
    zones
        .iter()
        .filter(|z| z["name"].as_str().is_some_and(|n| name == n || name.ends_with(&format!(".{n}"))))
        .max_by_key(|z| z["name"].as_str().map(str::len).unwrap_or(0))
}

/// Is a wanted record already published? A/AAAA/MX/CNAME: any record of that type and name. TXT: one starting with
/// the same tag (v=spf1, v=DMARC1, v=DKIM1), so unrelated TXT records (site verifications) do not count.
pub fn record_present(typ: &str, content: &str, existing: &[Value]) -> bool {
    if typ != "TXT" {
        return !existing.is_empty();
    }
    let tag = |c: &str| c.trim_matches('"').split([';', ' ']).next().unwrap_or("").trim().to_ascii_lowercase();
    let want = tag(content);
    existing.iter().any(|r| r["content"].as_str().is_some_and(|c| tag(c) == want))
}

#[derive(Deserialize)]
struct CfBody {
    cf_config_id: i64,
}

async fn dns_cloudflare(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>, Json(b): Json<CfBody>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_MANAGE).await?;
    let token = crate::routes::cloudflare::token(&state, &user, b.cf_config_id).await?;
    let mut zones = Vec::new();
    for page in 1..=20 {
        let v = crate::routes::cloudflare::call(&token, reqwest::Method::GET, &format!("/zones?per_page=50&page={page}"), None).await?;
        let a = v.as_array().cloned().unwrap_or_default();
        let n = a.len();
        zones.extend(a);
        if n < 50 {
            break;
        }
    }
    let (mut created, mut skipped) = (Vec::new(), Vec::new());
    for rec in dns_records(&state, &user, &domain).await? {
        let (typ, name, content) = (rec["type"].as_str().unwrap_or(""), rec["name"].as_str().unwrap_or(""), rec["content"].as_str().unwrap_or(""));
        let label = format!("{typ} {name}");
        if content.is_empty() {
            skipped.push(format!("{label} (no value: set the server's public IP in Settings)"));
            continue;
        }
        let zone = zone_for(name, &zones).ok_or_else(|| AppError::bad(format!("No Cloudflare zone holds {name}.")))?;
        let zid = zone["id"].as_str().unwrap_or("");
        let existing = crate::routes::cloudflare::call(&token, reqwest::Method::GET, &format!("/zones/{zid}/dns_records?type={typ}&name={name}"), None).await?;
        if record_present(typ, content, existing.as_array().map(|a| a.as_slice()).unwrap_or(&[])) {
            skipped.push(label);
            continue;
        }
        let mut body = json!({"type": typ, "name": name, "content": content, "ttl": 1, "proxied": false, "comment": "Neximus Cockpit mail"});
        if typ == "MX" {
            body["priority"] = json!(10);
        }
        crate::routes::cloudflare::call(&token, reqwest::Method::POST, &format!("/zones/{zid}/dns_records"), Some(body)).await?;
        created.push(label);
    }
    auth::audit(&state, Some(&user), "mail.dns_cloudflare", &domain, &created.join(", "), "").await;
    Ok(Json(json!({"created": created, "skipped": skipped})))
}

// ---- DKIM

async fn dkim_get(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_VIEW).await?;
    let v = state.agent.call(&user.username, Op::MailDkim { domain, generate: false, force: false }).await?;
    Ok(Json(json!({"selector": v["selector"], "public_record": v["public_record"], "exists": v["exists"].as_bool().unwrap_or(false)})))
}

#[derive(Deserialize, Default)]
struct DkimBody {
    #[serde(default)]
    force: bool,
}

async fn dkim_create(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>, body: Option<Json<DkimBody>>) -> AppResult<Json<Value>> {
    check_domain(&state, &user, &domain, act::MAIL_MANAGE).await?;
    let force = body.map(|b| b.0.force).unwrap_or(false);
    let cur = state.agent.call(&user.username, Op::MailDkim { domain: domain.clone(), generate: false, force: false }).await?;
    if cur["exists"].as_bool().unwrap_or(false) && !force {
        return Err(AppError::conflict("This domain already has a DKIM key. Replacing it breaks signatures until the new DNS record is published (use force)."));
    }
    let v = state.agent.call(&user.username, Op::MailDkim { domain: domain.clone(), generate: true, force }).await?;
    auth::audit(&state, Some(&user), "mail.dkim", &domain, if force { "replaced" } else { "created" }, "").await;
    Ok(Json(json!({"selector": v["selector"], "public_record": v["public_record"], "exists": v["exists"].as_bool().unwrap_or(true)})))
}

// ---- mail TLS (admins)

async fn tls_view(state: &AppState, user: &CurrentUser) -> AppResult<Value> {
    let v = state.agent.call(&user.username, Op::MailTlsStatus).await?;
    let cert_id: Option<i64> = crate::db::setting(state, "mail_tls_cert_id").await.and_then(|s| s.parse().ok());
    Ok(json!({
        "hostname": v["hostname"], "cert_file": v["cert_file"], "self_signed": v["self_signed"].as_bool().unwrap_or(false),
        "expires_at": v["expires_at"], "domains": v["domains"].as_array().cloned().unwrap_or_default(), "cert_id": cert_id,
    }))
}

async fn tls_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(tls_view(&state, &user).await?))
}

/// Point postfix and dovecot at a panel certificate.
async fn apply_mail_cert(state: &AppState, actor: &str, cert_id: i64) -> AppResult<()> {
    let (name, kind, status): (String, String, String) = sqlx::query_as("SELECT name, kind, status FROM certificates WHERE id = ?").bind(cert_id).fetch_one(&state.db).await?;
    if kind == "letsencrypt" && (status == "pending" || status == "error") {
        return Err(AppError::bad("This certificate was not issued yet."));
    }
    state.agent.call(actor, Op::MailSetCert { cert: name, letsencrypt: kind == "letsencrypt" }).await?;
    crate::db::set_setting(state, "mail_tls_cert_id", &cert_id.to_string()).await?;
    Ok(())
}

#[derive(Deserialize)]
struct TlsBody {
    cert_id: i64,
}

async fn tls_put(State(state): State<AppState>, user: CurrentUser, Json(b): Json<TlsBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    apply_mail_cert(&state, &user.username, b.cert_id).await?;
    auth::audit(&state, Some(&user), "mail.tls", &b.cert_id.to_string(), "", "").await;
    Ok(Json(tls_view(&state, &user).await?))
}

/// Mail hostname + mail.<domain> of every mail domain, cleaned and deduplicated.
pub fn mail_cert_domains(hostname: &str, mail_domains: &[String]) -> Vec<String> {
    let mut all = vec![hostname.to_string()];
    all.extend(mail_domains.iter().map(|d| format!("mail.{d}")));
    crate::util::clean_domains(&all).into_iter().filter(|d| validate::domain(d).is_ok() && !d.starts_with("*.")).collect()
}

#[derive(Deserialize, Default)]
struct IssueBody {
    challenge: Option<String>,
    cf_config_id: Option<i64>,
}

async fn tls_issue(State(state): State<AppState>, user: CurrentUser, body: Option<Json<IssueBody>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let status = state.agent.call(&user.username, Op::MailTlsStatus).await?;
    let overview = snapshot(&state, &user).await?;
    let mail_domains: Vec<String> = overview["domains"].as_array().map(|a| a.iter().filter_map(|d| d["domain"].as_str().map(String::from)).collect()).unwrap_or_default();
    let domains = mail_cert_domains(status["hostname"].as_str().unwrap_or(""), &mail_domains);
    if domains.is_empty() {
        return Err(AppError::bad("No mail host names to put on a certificate."));
    }
    let ssl = crate::routes::websites::SslRequest { issue: true, challenge: b.challenge, cf_config_id: b.cf_config_id };
    let (cert_id, job_id) = crate::routes::certificates::issue_for(&state, &user, user.id, "mail", &domains, &ssl, crate::routes::certificates::Attach::None).await?;
    auth::audit(&state, Some(&user), "mail.tls_issue", &domains.join(" "), "", "").await;
    // once certbot is done, switch postfix and dovecot to the new certificate
    let st = state.clone();
    let (actor, jid) = (user.username.clone(), job_id.clone());
    tokio::spawn(async move {
        for _ in 0..(40 * 60 / 3) {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            match st.jobs.get(&jid).map(|j| j.status) {
                Some("running") => continue,
                Some("done") => {
                    match apply_mail_cert(&st, &actor, cert_id).await {
                        Ok(()) => tracing::info!("mail TLS now uses certificate {cert_id}"),
                        Err(e) => tracing::warn!("mail TLS: certificate {cert_id} issued but not applied: {e}"),
                    }
                    return;
                }
                _ => return,
            }
        }
    });
    Ok(Json(json!({"certificate_id": cert_id, "job_id": job_id})))
}

#[derive(Deserialize)]
struct DomainBody {
    domain: Option<String>,
    active: Option<bool>,
    quota_mb: Option<u64>,
    mailbox_quota_mb: Option<u64>,
    owner_id: Option<i64>,
}

async fn add_domain(State(state): State<AppState>, user: CurrentUser, Json(b): Json<DomainBody>) -> AppResult<Json<Value>> {
    user.require(Feature::Mail)?;
    let domain = b.domain.unwrap_or_default().trim().to_ascii_lowercase();
    validate::domain(&domain).bad()?;
    if owner_of(&state, &domain).await?.is_some() {
        return Err(AppError::conflict("This mail domain exists."));
    }
    let owner_id = user.owner_for_create(b.owner_id);
    let owner = crate::auth::load_user(&state, owner_id).await?;
    let used = crate::usage::usage(&state, owner_id).await?.mail_domains;
    user.quota("mail domains", used, owner.perms.max_mail_domains)?;
    state
        .agent
        .call(&user.username, Op::MailDomainUpsert { domain: domain.clone(), active: b.active.unwrap_or(true), mailbox_quota_mb: b.mailbox_quota_mb.unwrap_or(5120), quota_mb: b.quota_mb.unwrap_or(10240) })
        .await?;
    sqlx::query("INSERT INTO mail_domains (domain, owner_id, created_at) VALUES (?, ?, ?)").bind(&domain).bind(owner_id).bind(crate::util::now()).execute(&state.db).await?;
    sync_sender_policy(&state).await;
    auth::audit(&state, Some(&user), "mail.domain_add", &domain, "", "").await;
    Ok(Json(json!({"domain": domain})))
}

/// Security review M2: every owner's mail domains to the agent (rspamd signs a tenant's local mail only for its own
/// domains; postfix's sender check and rspamd's DKIM policy are made sure of too). Never fails the caller.
pub async fn sync_sender_policy(state: &AppState) {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT u.username, m.domain FROM mail_domains m JOIN users u ON u.id = m.owner_id ORDER BY u.username, m.domain").fetch_all(&state.db).await.unwrap_or_default();
    let mut senders: Vec<(String, Vec<String>)> = Vec::new();
    for (u, d) in rows {
        if cockpit_proto::validate::username(&u).is_err() || cockpit_proto::validate::domain(&d).is_err() {
            continue;
        }
        match senders.last_mut() {
            Some((lu, ds)) if *lu == u => ds.push(d),
            _ => senders.push((u, vec![d])),
        }
    }
    match state.agent.call("system", Op::MailSenderPolicy { senders: Some(senders) }).await {
        Ok(v) if v["changed"].as_array().is_some_and(|c| !c.is_empty()) => {
            auth::audit(state, None, "mail.sender_policy", "", &v["changed"].to_string(), "").await;
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("mail sender policy: {}", e.message),
    }
}

async fn update_domain(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>, Json(b): Json<DomainBody>) -> AppResult<StatusCode> {
    check_domain(&state, &user, &domain, act::MAIL_MANAGE).await?;
    let v = snapshot(&state, &user).await?;
    let cur = find_domain(&v, &domain).cloned().unwrap_or(Value::Null);
    state
        .agent
        .call(
            &user.username,
            Op::MailDomainUpsert {
                domain: domain.clone(),
                active: b.active.or(cur["active"].as_bool()).unwrap_or(true),
                mailbox_quota_mb: b.mailbox_quota_mb.or(cur["mailbox_quota_mb"].as_u64()).unwrap_or(5120),
                quota_mb: b.quota_mb.or(cur["quota_mb"].as_u64()).unwrap_or(10240),
            },
        )
        .await?;
    if user.is_admin() {
        if let Some(o) = b.owner_id {
            sqlx::query("INSERT INTO mail_domains (domain, owner_id, created_at) VALUES (?, ?, ?) ON CONFLICT(domain) DO UPDATE SET owner_id = excluded.owner_id")
                .bind(&domain)
                .bind(o)
                .bind(crate::util::now())
                .execute(&state.db)
                .await?;
            sync_sender_policy(&state).await;
        }
    }
    auth::audit(&state, Some(&user), "mail.domain_update", &domain, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_domain(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<StatusCode> {
    check_domain(&state, &user, &domain, act::DELETE).await?;
    let v = snapshot(&state, &user).await?;
    if !of_domain(&v, "mailboxes", &domain).is_empty() {
        return Err(AppError::conflict("Delete the mailboxes of this domain first."));
    }
    state.agent.call(&user.username, Op::MailDomainDelete { domain: domain.clone() }).await?;
    sqlx::query("DELETE FROM mail_domains WHERE domain = ?").bind(&domain).execute(&state.db).await?;
    sync_sender_policy(&state).await;
    auth::audit(&state, Some(&user), "mail.domain_delete", &domain, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MailboxBody {
    address: Option<String>,
    password: Option<String>,
    #[serde(default)]
    full_name: Option<String>,
    quota_mb: Option<u64>,
    active: Option<bool>,
}

async fn add_mailbox(State(state): State<AppState>, user: CurrentUser, Json(b): Json<MailboxBody>) -> AppResult<StatusCode> {
    let address = b.address.unwrap_or_default().trim().to_ascii_lowercase();
    mail_address(&address).bad()?;
    check_domain(&state, &user, &domain_of(&address), act::MAIL_MANAGE).await?;
    let pw = b.password.ok_or_else(|| AppError::bad("A new mailbox needs a password."))?;
    state
        .agent
        .call(&user.username, Op::MailboxUpsert { address: address.clone(), password: Some(pw), full_name: b.full_name.unwrap_or_default(), quota_mb: b.quota_mb.unwrap_or(5120), active: b.active.unwrap_or(true) })
        .await?;
    auth::audit(&state, Some(&user), "mail.mailbox_add", &address, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_mailbox(State(state): State<AppState>, user: CurrentUser, Path(address): Path<String>, Json(b): Json<MailboxBody>) -> AppResult<StatusCode> {
    mail_address(&address).bad()?;
    let domain = domain_of(&address);
    check_domain(&state, &user, &domain, act::MAIL_MAILBOX_OPS).await?;
    let v = snapshot(&state, &user).await?;
    let cur = of_domain(&v, "mailboxes", &domain)
        .into_iter()
        .find(|m| m["address"].as_str() == Some(address.as_str()))
        .ok_or_else(|| AppError::not_found("Unknown mailbox."))?;
    state
        .agent
        .call(
            &user.username,
            Op::MailboxUpsert {
                address: address.clone(),
                password: b.password.filter(|p| !p.is_empty()),
                full_name: b.full_name.or(cur["full_name"].as_str().map(String::from)).unwrap_or_default(),
                quota_mb: b.quota_mb.or(cur["quota_mb"].as_u64()).unwrap_or(5120),
                active: b.active.or(cur["active"].as_bool()).unwrap_or(true),
            },
        )
        .await?;
    auth::audit(&state, Some(&user), "mail.mailbox_update", &address, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RemoveMailbox {
    #[serde(default)]
    remove_mail: bool,
}

async fn remove_mailbox(State(state): State<AppState>, user: CurrentUser, Path(address): Path<String>, axum::extract::Query(q): axum::extract::Query<RemoveMailbox>) -> AppResult<StatusCode> {
    mail_address(&address).bad()?;
    check_domain(&state, &user, &domain_of(&address), act::MAIL_MANAGE).await?;
    state.agent.call(&user.username, Op::MailboxDelete { address: address.clone(), remove_mail: q.remove_mail }).await?;
    auth::audit(&state, Some(&user), "mail.mailbox_delete", &address, if q.remove_mail { "mail removed" } else { "" }, "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AliasBody {
    address: Option<String>,
    goto: Vec<String>,
    #[serde(default = "yes")]
    active: bool,
}

fn yes() -> bool {
    true
}

async fn add_alias(State(state): State<AppState>, user: CurrentUser, Json(b): Json<AliasBody>) -> AppResult<StatusCode> {
    let address = b.address.unwrap_or_default().trim().to_ascii_lowercase();
    upsert_alias(state, user, address, b.goto, b.active).await
}

async fn update_alias(State(state): State<AppState>, user: CurrentUser, Path(address): Path<String>, Json(b): Json<AliasBody>) -> AppResult<StatusCode> {
    upsert_alias(state, user, address, b.goto, b.active).await
}

async fn upsert_alias(state: AppState, user: CurrentUser, address: String, goto: Vec<String>, active: bool) -> AppResult<StatusCode> {
    mail_address(&address).bad()?;
    check_domain(&state, &user, &domain_of(&address), act::MAIL_MAILBOX_OPS).await?;
    let goto: Vec<String> = goto.into_iter().map(|g| g.trim().to_ascii_lowercase()).filter(|g| !g.is_empty()).collect();
    state.agent.call(&user.username, Op::MailAliasUpsert { address: address.clone(), goto: goto.clone(), active }).await?;
    auth::audit(&state, Some(&user), "mail.alias", &address, &goto.join(", "), "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_alias(State(state): State<AppState>, user: CurrentUser, Path(address): Path<String>) -> AppResult<StatusCode> {
    mail_address(&address).bad()?;
    check_domain(&state, &user, &domain_of(&address), act::MAIL_MAILBOX_OPS).await?;
    state.agent.call(&user.username, Op::MailAliasDelete { address: address.clone() }).await?;
    auth::audit(&state, Some(&user), "mail.alias_delete", &address, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_and_records() {
        let zones = vec![json!({"id": "a", "name": "example.com"}), json!({"id": "b", "name": "mail.example.com"})];
        assert_eq!(zone_for("mail.example.com", &zones).unwrap()["id"], "b");
        assert_eq!(zone_for("_dmarc.example.com", &zones).unwrap()["id"], "a");
        assert!(zone_for("other.org", &zones).is_none());
        let txt = vec![json!({"content": "google-site-verification=xyz"})];
        assert!(!record_present("TXT", "v=spf1 a mx ~all", &txt));
        let spf = vec![json!({"content": "\"v=spf1 include:_spf.google.com ~all\""})];
        assert!(record_present("TXT", "v=spf1 a mx ~all", &spf));
        assert!(record_present("MX", "mail.example.com", &[json!({})]));
        assert!(!record_present("A", "1.2.3.4", &[]));
        assert_eq!(
            mail_cert_domains("Example.net", &["example.org".into(), "example.com".into()]),
            vec!["example.net", "mail.example.org", "mail.example.com"]
        );
        assert_eq!(mail_cert_domains("localhost", &[]), Vec::<String>::new());
    }
}
