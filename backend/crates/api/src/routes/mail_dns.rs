//! Email DNS wizard (phase 12 / F7): checks a mail domain's MX, SPF, DKIM, DMARC, reverse DNS and HELO name, with
//! the exact record to publish for each problem, and publishes the selected fixes in Cloudflare when the caller has
//! an account holding the zone. Read-only on the server (postconf/rspamd key via the agent's read ops).
use crate::access::act;
use crate::auth::{self, CurrentUser};
use crate::dnsx::mailcheck::{self, Ctx, Report};
use crate::dnsx::records::{self, RecordInput};
use crate::dnsx::{Dns, LiveDns};
use crate::error::{AppError, AppResult};
use crate::routes::cloudflare::{self, ZoneMatch};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/mail/domains/{domain}/dns/check", get(check)).route("/api/mail/domains/{domain}/dns/fix", post(fix))
}

/// Types the panel can publish through Cloudflare.
const PUBLISHABLE: &[&str] = &["A", "AAAA", "MX", "TXT"];

async fn server_ctx(state: &AppState, user: &CurrentUser, domain: &str) -> Ctx {
    let ipv4 = crate::routes::admin::get_setting(state, "public_ipv4").await.trim().parse().ok();
    let ipv6 = crate::routes::admin::get_setting(state, "public_ipv6").await.trim().parse().ok();
    let helo = state.agent.call(&user.username, Op::MailTlsStatus).await.ok().and_then(|v| v["hostname"].as_str().map(String::from)).unwrap_or_default();
    let dkim = state
        .agent
        .call(&user.username, Op::MailDkim { domain: domain.to_string(), generate: false, force: false })
        .await
        .ok()
        .filter(|v| v["exists"].as_bool().unwrap_or(false))
        .and_then(|v| {
            let rec = v["public_record"].as_str().filter(|s| !s.is_empty())?.to_string();
            let sel = v["selector"].as_str().filter(|s| !s.is_empty()).unwrap_or("default").to_string();
            Some((sel, rec))
        });
    Ctx { domain: domain.to_string(), ipv4, ipv6, helo, dkim }
}

async fn run_checks<D: Dns>(dns: &D, ctx: &Ctx) -> AppResult<Report> {
    tokio::time::timeout(std::time::Duration::from_secs(25), mailcheck::run(dns, ctx))
        .await
        .map_err(|_| AppError::new(StatusCode::GATEWAY_TIMEOUT, "The DNS checks took too long; try again."))
}

/// Names that recommendations would be published under.
fn record_names(rep: &Report) -> Vec<String> {
    let mut names: Vec<String> = rep
        .checks
        .iter()
        .filter_map(|c| c.recommended.as_ref())
        .filter(|r| PUBLISHABLE.contains(&r["type"].as_str().unwrap_or("")))
        .filter_map(|r| r["name"].as_str().map(records::norm_name))
        .collect();
    names.push(rep.domain.clone());
    // the next DMARC step is published there even when the current record is fine
    names.push(format!("_dmarc.{}", rep.domain));
    names.sort();
    names.dedup();
    names
}

/// Zone of each record name among the caller's Cloudflare accounts (only `only` when given).
async fn zones_for(state: &AppState, user: &CurrentUser, names: &[String], only: Option<i64>) -> AppResult<BTreeMap<String, ZoneMatch>> {
    let found = cloudflare::find_zones(state, user, names).await?;
    Ok(names.iter().cloned().zip(found).filter_map(|(n, m)| m.filter(|m| only.is_none_or(|o| m.cf_config_id == o)).map(|m| (n, m))).collect())
}

/// The report as JSON with `fixable` set and the server/Cloudflare context.
pub(crate) fn report_json(rep: &Report, ctx: &Ctx, zones: &BTreeMap<String, ZoneMatch>) -> Value {
    let mut checks = Vec::new();
    let mut summary: BTreeMap<&str, u32> = ["ok", "warn", "error", "info", "unknown"].into_iter().map(|k| (k, 0)).collect();
    for c in &rep.checks {
        let mut c = c.clone();
        c.fixable = c.recommended.as_ref().is_some_and(|r| PUBLISHABLE.contains(&r["type"].as_str().unwrap_or("")) && r["name"].as_str().is_some_and(|n| zones.contains_key(&records::norm_name(n))));
        *summary.entry(c.status).or_default() += 1;
        checks.push(c);
    }
    json!({
        "domain": rep.domain,
        "server": {"ipv4": ctx.ipv4.map(|i| i.to_string()), "ipv6": ctx.ipv6.map(|i| i.to_string()), "helo": ctx.helo},
        "cloudflare": zones.get(&rep.domain).map(ZoneMatch::to_json),
        "checks": checks,
        "dmarc_stage": rep.dmarc_stage,
        "spf_lookups": rep.spf_lookups,
        "summary": summary,
    })
}

async fn check(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>) -> AppResult<Json<Value>> {
    let domain = records::norm_name(&domain);
    crate::routes::mail::check_domain(&state, &user, &domain, act::MAIL_VIEW).await?;
    let ctx = server_ctx(&state, &user, &domain).await;
    let dns = LiveDns::new().map_err(AppError::internal)?;
    let rep = run_checks(&dns, &ctx).await?;
    let zones = zones_for(&state, &user, &record_names(&rep), None).await?;
    Ok(Json(report_json(&rep, &ctx, &zones)))
}

#[derive(Deserialize)]
struct FixBody {
    checks: Vec<String>,
    #[serde(default)]
    cf_config_id: Option<i64>,
}

/// A record to publish: (type, name, content, priority, content of the record it replaces).
type Want = (String, String, String, Option<u16>, Option<String>);

const FIX_IDS: &[&str] = &["mx", "mail_host", "spf", "dkim", "dmarc", "dmarc_next", "helo", "ptr4", "ptr6"];

/// Publish the recommendations of the selected checks.
pub(crate) async fn apply_fixes(state: &AppState, user: &CurrentUser, rep: &Report, selected: &[String], only: Option<i64>) -> AppResult<Value> {
    let zones = zones_for(state, user, &record_names(rep), only).await?;
    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    let mut zone_ids: Vec<String> = Vec::new();
    for id in selected {
        let want: Option<Want> = if id == "dmarc_next" {
            match &rep.dmarc_stage.next_record {
                Some(next) if rep.dmarc_stage.current != "missing" && rep.dmarc_stage.current != "invalid" => {
                    let cur = rep.checks.iter().find(|c| c.id == "dmarc").and_then(|c| c.found.first().cloned());
                    Some(("TXT".into(), format!("_dmarc.{}", rep.domain), next.clone(), None, cur))
                }
                _ => {
                    skipped.push(json!({"id": id, "reason": "There is no next DMARC step to apply."}));
                    continue;
                }
            }
        } else {
            let Some(c) = rep.checks.iter().find(|c| c.id == id) else {
                skipped.push(json!({"id": id, "reason": "No such check for this domain."}));
                continue;
            };
            let Some(r) = &c.recommended else {
                let reason = if c.status == "ok" { "Already correct." } else { "No automatic fix for this check; follow the explanation." };
                skipped.push(json!({"id": id, "reason": reason}));
                continue;
            };
            Some((
                r["type"].as_str().unwrap_or("").to_string(),
                r["name"].as_str().unwrap_or("").to_string(),
                r["content"].as_str().unwrap_or("").to_string(),
                r["priority"].as_u64().map(|p| p as u16),
                c.replaces.clone(),
            ))
        };
        let Some((typ, name, content, priority, replaces)) = want else { continue };
        if typ == "PTR" {
            skipped.push(json!({"id": id, "reason": format!("Reverse DNS is set at your VPS provider: point {name} to {content}.")}));
            continue;
        }
        let Some(m) = zones.get(&records::norm_name(&name)) else {
            skipped.push(json!({"id": id, "reason": format!("None of your Cloudflare accounts holds {name}: publish {typ} {name} → {content} at your DNS provider.")}));
            continue;
        };
        let input = RecordInput { typ: typ.clone(), name: name.clone(), content: content.clone(), proxied: false, ttl: 1, priority, comment: Some("Neximus Cockpit mail".into()) };
        match cloudflare::upsert(state, user, m.cf_config_id, &m.zone_id, &input, replaces.as_deref()).await {
            Ok((action, record)) => {
                if !zone_ids.contains(&m.zone_id) {
                    zone_ids.push(m.zone_id.clone());
                }
                applied.push(json!({"id": id, "action": action, "record": record}));
            }
            Err(e) => skipped.push(json!({"id": id, "reason": e.message})),
        }
    }
    if !applied.is_empty() {
        let ids: Vec<&str> = applied.iter().filter_map(|a| a["id"].as_str()).collect();
        let zones_txt: Vec<String> = zone_ids.iter().map(|z| format!("zone={z}")).collect();
        auth::audit(state, Some(user), "mail.dns_fix", &rep.domain, &format!("{} {}", zones_txt.join(" "), ids.join(",")), "").await;
    }
    Ok(json!({"applied": applied, "skipped": skipped}))
}

async fn fix(State(state): State<AppState>, user: CurrentUser, Path(domain): Path<String>, Json(b): Json<FixBody>) -> AppResult<Json<Value>> {
    let domain = records::norm_name(&domain);
    crate::routes::mail::check_domain(&state, &user, &domain, act::MAIL_MANAGE).await?;
    if b.checks.is_empty() || b.checks.len() > FIX_IDS.len() {
        return Err(AppError::bad("Choose the checks to fix."));
    }
    if let Some(bad) = b.checks.iter().find(|c| !FIX_IDS.contains(&c.as_str())) {
        return Err(AppError::bad(format!("Unknown check \"{bad}\".")));
    }
    if let Some(cid) = b.cf_config_id {
        cloudflare::token(&state, &user, cid).await?;
    }
    let ctx = server_ctx(&state, &user, &domain).await;
    let dns = LiveDns::new().map_err(AppError::internal)?;
    let rep = run_checks(&dns, &ctx).await?;
    Ok(Json(apply_fixes(&state, &user, &rep, &b.checks, b.cf_config_id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsx::FakeDns;
    use crate::routes::cloudflare::test_support as cf;

    const IP: &str = "203.0.113.7";

    fn ctx(domain: &str) -> Ctx {
        Ctx { domain: domain.into(), ipv4: Some(IP.parse().unwrap()), ipv6: None, helo: format!("mail.{domain}"), dkim: Some(("default".into(), "v=DKIM1; k=rsa; p=NEWKEY".into())) }
    }

    #[tokio::test]
    async fn fixes_publish_only_selected_records() {
        let (state, _app, _tok, _cid) = crate::routes::cloudflare::tests::setup("maildns").await;
        let z = "e1000000000000000000000000000001";
        cf::zone(
            z,
            "fix.example",
            vec![
                json!({"type": "TXT", "name": "fix.example", "content": "v=spf1 include:other.example ~all"}),
                json!({"type": "TXT", "name": "_dmarc.fix.example", "content": "v=DMARC1; p=none; rua=mailto:d@fix.example"}),
                json!({"type": "TXT", "name": "default._domainkey.fix.example", "content": "v=DKIM1; k=rsa; p=OLDKEY"}),
            ],
        );
        // what public DNS shows (the same records), nothing pointing here yet
        let dns = FakeDns::default()
            .with_txt("fix.example", "v=spf1 include:other.example ~all")
            .with_txt("other.example", "v=spf1 ip4:198.51.100.0/24 -all")
            .with_txt("_dmarc.fix.example", "v=DMARC1; p=none; rua=mailto:d@fix.example")
            .with_txt("default._domainkey.fix.example", "v=DKIM1; k=rsa; p=OLDKEY");
        let c = ctx("fix.example");
        let rep = mailcheck::run(&dns, &c).await;
        let user = crate::auth::load_user(&state, 1).await.unwrap();
        let zones = zones_for(&state, &user, &record_names(&rep), None).await.unwrap();
        let v = report_json(&rep, &c, &zones);
        let fixable = |id: &str| v["checks"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap()["fixable"].as_bool().unwrap();
        assert!(fixable("spf") && fixable("mx") && fixable("dkim"));
        assert!(!fixable("ptr4"), "reverse DNS is never fixable");
        assert_eq!(v["cloudflare"]["zone_name"], "fix.example");

        let sel: Vec<String> = ["spf", "dkim", "mx", "mail_host", "ptr4", "dmarc_next"].iter().map(|s| s.to_string()).collect();
        let out = apply_fixes(&state, &user, &rep, &sel, None).await.unwrap();
        let applied: BTreeMap<String, String> = out["applied"].as_array().unwrap().iter().map(|a| (a["id"].as_str().unwrap().to_string(), a["action"].as_str().unwrap().to_string())).collect();
        assert_eq!(applied.get("spf").map(String::as_str), Some("updated"), "{out}");
        assert_eq!(applied.get("dkim").map(String::as_str), Some("updated"));
        assert_eq!(applied.get("mx").map(String::as_str), Some("created"));
        assert_eq!(applied.get("mail_host").map(String::as_str), Some("created"));
        assert_eq!(applied.get("dmarc_next").map(String::as_str), Some("updated"));
        assert!(out["skipped"].as_array().unwrap().iter().any(|s| s["id"] == "ptr4"));
        let recs = cf::records(z);
        let txt = |name: &str| recs.iter().filter(|r| r["type"] == "TXT" && r["name"] == name).map(|r| r["content"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(txt("fix.example"), vec![format!("v=spf1 include:other.example ip4:{IP} ~all")]);
        assert_eq!(txt("default._domainkey.fix.example"), vec!["v=DKIM1; k=rsa; p=NEWKEY".to_string()]);
        assert_eq!(txt("_dmarc.fix.example"), vec!["v=DMARC1; p=quarantine; rua=mailto:d@fix.example".to_string()]);
        assert!(recs.iter().any(|r| r["type"] == "MX" && r["content"] == "mail.fix.example" && r["priority"] == 10));
        assert!(recs.iter().any(|r| r["type"] == "A" && r["name"] == "mail.fix.example" && r["content"] == IP));
        let hist: Vec<(String, String)> = sqlx::query_as("SELECT action, detail FROM audit_log WHERE action = 'mail.dns_fix'").fetch_all(&state.db).await.unwrap();
        assert_eq!(hist.len(), 1);
        assert!(hist[0].1.contains(&format!("zone={z}")));
    }

    #[tokio::test]
    async fn without_a_zone_everything_is_skipped_with_the_record() {
        let (state, _app, _tok, _cid) = crate::routes::cloudflare::tests::setup("maildns2").await;
        let rep = mailcheck::run(&FakeDns::default(), &ctx("nozone.invalid")).await;
        let user = crate::auth::load_user(&state, 1).await.unwrap();
        let out = apply_fixes(&state, &user, &rep, &["spf".to_string(), "dmarc".to_string()], None).await.unwrap();
        assert!(out["applied"].as_array().unwrap().is_empty());
        let reasons: Vec<&str> = out["skipped"].as_array().unwrap().iter().map(|s| s["reason"].as_str().unwrap()).collect();
        assert!(reasons.iter().all(|r| r.contains("publish TXT")), "{reasons:?}");
    }
}
