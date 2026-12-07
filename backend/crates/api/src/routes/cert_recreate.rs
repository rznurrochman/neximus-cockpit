//! Recreate certificates: a new Let's Encrypt certificate replaces an existing one (Let's Encrypt or imported),
//! in place and safely: the hosts using it switch only once the new one is issued; on failure nothing changes.
//! Domains default to those of the sites/proxies using the certificate (fixes "wrong name" certificates).
//! Before starting, the plan checks DNS (points here / through Cloudflare), port 80 and Let's Encrypt's weekly
//! duplicate limit.
use super::{challenge_for, email_for, reapply_users, row, used_by};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use crate::util::{clean_domains, json_list, now, to_json_list};
use axum::extract::{Path, State};
use axum::Json;
use cockpit_proto::{validate, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;

/// Let's Encrypt: at most 5 certificates for the exact same set of names per 7 days.
const LE_DUPLICATE_LIMIT: i64 = 5;

/// Domains of every website and proxy that uses a certificate.
pub async fn host_domains(state: &AppState, cert_id: i64) -> AppResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as("SELECT domains FROM websites WHERE cert_id = ?1 UNION ALL SELECT domains FROM proxy_hosts WHERE cert_id = ?1")
        .bind(cert_id)
        .fetch_all(&state.db)
        .await?;
    let all: Vec<String> = rows.into_iter().flat_map(|(d,)| json_list(&d)).collect();
    Ok(clean_domains(&all))
}

/// Does a certificate name cover a host name (exact, or a one-level wildcard)?
pub fn covers(cert: &str, host: &str) -> bool {
    if cert == host {
        return true;
    }
    match cert.strip_prefix("*.") {
        Some(base) => host.strip_suffix(base).and_then(|l| l.strip_suffix('.')).is_some_and(|label| !label.is_empty() && !label.contains('.')),
        None => false,
    }
}

/// Host names the certificate does not cover.
pub fn uncovered(cert_domains: &[String], hosts: &[String]) -> Vec<String> {
    hosts.iter().filter(|h| !cert_domains.iter().any(|c| covers(c, h))).cloned().collect()
}

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else { return false };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits.min(32)) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits.min(128)) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn is_cloudflare(ip: IpAddr) -> bool {
    cockpit_proto::render::CLOUDFLARE_RANGES.iter().any(|c| in_cidr(ip, c))
}

/// Where a name resolves and whether it reaches this server (directly or through Cloudflare's proxy).
pub(crate) async fn dns_check(state: &AppState, domain: &str) -> Value {
    if domain.starts_with("*.") {
        return json!({"domain": domain, "ips": [], "points_here": null, "cloudflare": false, "ok": true, "note": "wildcard: verified with DNS-01"});
    }
    let v4 = crate::routes::admin::get_setting(state, "public_ipv4").await;
    let v6 = crate::routes::admin::get_setting(state, "public_ipv6").await;
    let ips: Vec<IpAddr> = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(format!("{domain}:80"))).await {
        Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
        _ => vec![],
    };
    let here = ips.iter().any(|ip| ip.to_string() == v4 || (!v6.is_empty() && ip.to_string() == v6));
    let cf = !ips.is_empty() && ips.iter().all(|ip| is_cloudflare(*ip));
    let (ok, note) = if ips.is_empty() {
        (false, "does not resolve")
    } else if here {
        (true, "points to this server")
    } else if cf {
        (true, "proxied by Cloudflare (HTTP-01 passes through it)")
    } else if v4.is_empty() {
        (true, "public IP not set in Settings: cannot compare")
    } else {
        (false, "points to another server")
    };
    json!({"domain": domain, "ips": ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(), "points_here": here, "cloudflare": cf, "ok": ok, "note": note})
}

/// Port 80 answers locally and the firewall lets it in (HTTP-01 needs it).
async fn port80(state: &AppState, user: &CurrentUser) -> Value {
    let listening = tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect("127.0.0.1:80")).await.is_ok_and(|r| r.is_ok());
    let fw = state.agent.call(&user.username, Op::FirewallStatus).await.unwrap_or(Value::Null);
    let active = fw["active"].as_bool().unwrap_or(false);
    let allowed = !active
        || fw["rules"].as_array().is_some_and(|rules| {
            rules.iter().any(|r| {
                let to = r["to"].as_str().unwrap_or("");
                let action = r["action"].as_str().unwrap_or("").to_ascii_uppercase();
                action.contains("ALLOW") && (to == "80" || to.starts_with("80/") || to.starts_with("80 ") || to.contains("Nginx"))
            })
        });
    json!({"listening": listening, "firewall_active": active, "firewall_allows": allowed, "ok": listening && allowed})
}

/// The same name set, normalised for comparison (audit "detail" of issue/recreate entries).
fn set_key(domains: &[String]) -> String {
    let mut d: Vec<String> = domains.to_vec();
    d.sort();
    d.join(" ")
}

async fn issued_this_week(state: &AppState, domains: &[String]) -> AppResult<i64> {
    let since = now() - 7 * 86400;
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action IN ('certificate.issue', 'certificate.recreate') AND created_at > ? AND detail = ?")
        .bind(since)
        .bind(set_key(domains))
        .fetch_one(&state.db)
        .await?)
}

/// GET /api/certificates/{id}/recreate-plan
pub async fn plan(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let r = row(&state, id).await?;
    user.check_owner(r.owner_id)?;
    let current = json_list(&r.domains);
    let hosts = host_domains(&state, id).await?;
    let suggested = if hosts.is_empty() { current.clone() } else { hosts.clone() };
    let mut checks = Vec::new();
    for d in &suggested {
        checks.push(dns_check(&state, d).await);
    }
    let wildcard = suggested.iter().any(|d| d.starts_with("*."));
    let week = issued_this_week(&state, &suggested).await?;
    let cf: Vec<(i64, String)> = sqlx::query_as("SELECT id, label FROM cloudflare_configs WHERE (?1 IS NULL OR owner_id = ?1)").bind(user.list_scope(None)).fetch_all(&state.db).await?;
    Ok(Json(json!({
        "certificate": super::to_json(&state, &r).await?,
        "current_domains": current,
        "host_domains": hosts,
        "suggested_domains": suggested,
        "uncovered": uncovered(&current, &hosts),
        "used_by": used_by(&state, id).await?,
        "challenge": if wildcard { "dns01" } else { "http01" },
        "needs_dns01": wildcard,
        "cloudflare_configs": cf.into_iter().map(|(i, l)| json!({"id": i, "label": l})).collect::<Vec<_>>(),
        "dns": checks,
        "port80": port80(&state, &user).await,
        "rate_limit": {"issued_last_7_days": week, "limit": LE_DUPLICATE_LIMIT, "ok": week < LE_DUPLICATE_LIMIT},
        "replaces_imported": r.kind == "custom",
    })))
}

#[derive(Deserialize, Clone)]
pub struct Item {
    id: i64,
    /// None: the suggested ones (hosts using it, else the current ones)
    #[serde(default)]
    domains: Option<Vec<String>>,
    /// "auto" (default: DNS-01 for wildcards), "http01" or "dns01"
    #[serde(default)]
    challenge: Option<String>,
    #[serde(default)]
    cf_config_id: Option<i64>,
}

#[derive(Deserialize)]
pub struct StartBody {
    items: Vec<Item>,
}

/// A prepared recreate: everything checked before the job starts.
struct Prepared {
    id: i64,
    old_name: String,
    new_name: String,
    domains: Vec<String>,
    challenge_label: String,
    cf_config_id: Option<i64>,
    challenge: cockpit_proto::Challenge,
}

async fn prepare(state: &AppState, user: &CurrentUser, item: &Item) -> AppResult<Prepared> {
    let r = row(state, item.id).await?;
    user.check_owner(r.owner_id)?;
    let domains = match &item.domains {
        Some(d) => clean_domains(d),
        None => {
            let hosts = host_domains(state, r.id).await?;
            if hosts.is_empty() { json_list(&r.domains) } else { hosts }
        }
    };
    validate::domains(&domains).bad()?;
    let wildcard = domains.iter().any(|d| d.starts_with("*."));
    let label = match item.challenge.as_deref().unwrap_or("auto") {
        "auto" => if wildcard { "dns01" } else { "http01" },
        "http01" if wildcard => return Err(AppError::bad(format!("{}: wildcard names need the DNS challenge (Cloudflare).", r.name))),
        "http01" => "http01",
        "dns01" => "dns01",
        other => return Err(AppError::bad(format!("Unknown challenge \"{other}\"."))),
    }
    .to_string();
    // DNS-01: the item's Cloudflare config, the certificate's, else the owner's only one
    let mut cf = item.cf_config_id.or(r.cf_config_id);
    if label == "dns01" && cf.is_none() {
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM cloudflare_configs WHERE owner_id = ?").bind(r.owner_id).fetch_all(&state.db).await?;
        if ids.len() == 1 {
            cf = Some(ids[0]);
        }
    }
    let challenge = challenge_for(state, user, &label, cf).await.map_err(|e| AppError::bad(format!("{}: {}", r.name, e.message)))?;
    if issued_this_week(state, &domains).await? >= LE_DUPLICATE_LIMIT {
        return Err(AppError::bad(format!("{}: Let's Encrypt allows {LE_DUPLICATE_LIMIT} certificates for the same names per week; this set reached it.", r.name)));
    }
    // imported certificates get a Let's Encrypt one under a new name (their files live elsewhere)
    let new_name = if r.kind == "letsencrypt" {
        r.name.clone()
    } else {
        let base: String = format!("{}-le", r.name.trim_end_matches("-le")).chars().take(50).collect::<String>().trim_end_matches('-').to_string();
        let mut n = base.clone();
        let mut i = 2;
        while sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM certificates WHERE name = ? AND id != ?").bind(&n).bind(r.id).fetch_one(&state.db).await? > 0 {
            n = format!("{}-{i}", base.chars().take(46).collect::<String>());
            i += 1;
        }
        n
    };
    Ok(Prepared { id: r.id, old_name: r.name, new_name, domains, challenge_label: label, cf_config_id: cf, challenge })
}

/// POST /api/certificates/recreate {items: [{id, domains?, challenge?, cf_config_id?}]} → {job_id}
pub async fn start(State(state): State<AppState>, user: CurrentUser, Json(b): Json<StartBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    if b.items.is_empty() || b.items.len() > 100 {
        return Err(AppError::bad("Choose 1-100 certificates."));
    }
    let email = email_for(&state, &user).await?;
    // every item is checked before anything starts
    let mut plan = Vec::new();
    for it in &b.items {
        plan.push(prepare(&state, &user, it).await?);
    }
    let job = state.jobs.start("certificate.recreate", user.id);
    let job_id = job.id.clone();
    let actor = user.clone();
    tokio::spawn(async move {
        let (mut done, mut failed) = (Vec::new(), Vec::new());
        let total = plan.len();
        for (i, p) in plan.into_iter().enumerate() {
            job.log(format!("[{}/{total}] {} → Let's Encrypt for {} ({})", i + 1, p.old_name, p.domains.join(", "), p.challenge_label));
            let r = state
                .agent
                .call_logged(&actor.username, Op::CertIssue { name: p.new_name.clone(), domains: p.domains.clone(), email: email.clone(), challenge: p.challenge.clone(), force: true }, Some(job.sink()))
                .await;
            match r {
                Ok(_) => {
                    let _ = sqlx::query(
                        "UPDATE certificates SET name = ?, kind = 'letsencrypt', domains = ?, challenge = ?, cf_config_id = ?, status = 'valid', last_error = NULL, auto_renew = 1, updated_at = ? WHERE id = ?",
                    )
                    .bind(&p.new_name)
                    .bind(to_json_list(&p.domains))
                    .bind(&p.challenge_label)
                    .bind(p.cf_config_id)
                    .bind(now())
                    .bind(p.id)
                    .execute(&state.db)
                    .await;
                    // the hosts switch to the new files only now
                    match reapply_users(&state, &actor.username, p.id).await {
                        Ok(()) => {
                            if p.new_name != p.old_name {
                                // the imported files are no longer used
                                if let Err(e) = state.agent.call(&actor.username, Op::CertRemove { name: p.old_name.clone() }).await {
                                    job.log(format!("  note: the old imported files stay ({})", e.message));
                                }
                            }
                            job.log(format!("  ✓ {} done; sites and proxies switched to it", p.new_name));
                            done.push(p.new_name.clone());
                        }
                        Err(e) => {
                            job.log(format!("  ✗ issued, but a host could not switch: {}", e.message));
                            failed.push(json!({"certificate": p.old_name, "error": e.message}));
                        }
                    }
                    auth::audit(&state, Some(&actor), "certificate.recreate", &p.new_name, &set_key(&p.domains), "").await;
                }
                Err(e) => {
                    job.log(format!("  ✗ {} failed (the current certificate stays in use): {}", p.old_name, e.message));
                    let _ = sqlx::query("UPDATE certificates SET last_error = ?, updated_at = ? WHERE id = ?").bind(&e.message).bind(now()).bind(p.id).execute(&state.db).await;
                    failed.push(json!({"certificate": p.old_name, "error": e.message}));
                }
            }
        }
        let _ = super::refresh_status(&state).await;
        let summary = json!({"done": done, "failed": failed});
        if done.is_empty() {
            job.fail(format!("No certificate could be recreated ({} failed).", failed.len()));
        } else {
            job.log(format!("Finished: {} recreated, {} failed.", done.len(), failed.len()));
            job.done(summary);
        }
    });
    Ok(Json(json!({"job_id": job_id})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage() {
        assert!(covers("a.example.com", "a.example.com"));
        assert!(covers("*.example.com", "a.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        let u = uncovered(&["neximus.example.org".into()], &["erp.example.org".into(), "neximus.example.org".into()]);
        assert_eq!(u, vec!["erp.example.org".to_string()]);
    }

    #[test]
    fn cidr() {
        assert!(in_cidr("104.21.14.196".parse().unwrap(), "104.16.0.0/13"));
        assert!(!in_cidr("203.0.113.10".parse().unwrap(), "104.16.0.0/13"));
        assert!(is_cloudflare("172.67.222.186".parse().unwrap()));
        assert!(!is_cloudflare("203.0.113.10".parse().unwrap()));
    }
}
