//! Phase 12 F12: mail operations — Postfix queue, rspamd history/learning, deliverability (DNSBL, PTR, HELO, TLS, port
//! 25), mailbox import, per-address delivery log. Never restarts, reloads or reconfigures postfix/dovecot/rspamd.
//! docs/API.md "Phase 12 — F12 Mail operations".
use crate::access::{self, Kind, Level};
use crate::auth::{self, CurrentUser, Feature};
use crate::dnsx::Dns;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::now;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use cockpit_proto::mailops::{self as mo, ImportSource, QueueEntry, QueueSelect, SpamRow};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/mail/queue", get(queue))
        .route("/api/mail/queue/flush", post(queue_flush))
        .route("/api/mail/queue/delete", post(queue_delete))
        .route("/api/mail/queue/{id}/headers", get(queue_headers))
        .route("/api/mail/spam/history", get(spam_history))
        .route("/api/mail/spam/stat", get(spam_stat))
        .route("/api/mail/spam/learn", post(spam_learn).layer(DefaultBodyLimit::max(12 * 1024 * 1024)))
        .route("/api/mail/deliverability", get(deliverability_get))
        .route("/api/mail/deliverability/check", post(deliverability_check))
        .route("/api/mail/import", post(import))
        .route("/api/mail/delivery", get(delivery))
}

// ------------------------------------------------------------------ visibility

/// None = every domain (admin); else the mail domains the user owns or has at least `min` on.
async fn my_domains(state: &AppState, user: &CurrentUser, min: Level) -> AppResult<Option<Vec<String>>> {
    if user.is_admin() {
        return Ok(None);
    }
    user.require(Feature::Mail)?;
    let mut v: Vec<String> = sqlx::query_scalar("SELECT domain FROM mail_domains WHERE owner_id = ?").bind(user.id).fetch_all(&state.db).await?;
    for (d, l) in access::shared_with_me(&state.db, user.id, Kind::MailDomain).await? {
        if l >= min && !v.contains(&d) {
            v.push(d);
        }
    }
    Ok(Some(v))
}

fn visible(entries: Vec<QueueEntry>, domains: &Option<Vec<String>>) -> Vec<QueueEntry> {
    match domains {
        None => entries,
        Some(d) => entries.into_iter().filter(|e| mo::entry_in_domains(e, d)).collect(),
    }
}

async fn entries(state: &AppState, actor: &str) -> AppResult<Vec<QueueEntry>> {
    let v = state.agent.call(actor, Op::MailQueueList).await?;
    Ok(serde_json::from_value(v["entries"].clone()).unwrap_or_default())
}

// ------------------------------------------------------------------ queue

async fn queue(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    let d = my_domains(&state, &user, Level::Viewer).await?;
    let list = visible(entries(&state, &user.username).await?, &d);
    let t = now();
    let mut counts = serde_json::Map::new();
    for e in &list {
        let c = counts.entry(e.queue.clone()).or_insert(json!(0));
        *c = json!(c.as_i64().unwrap_or(0) + 1);
    }
    let rows: Vec<Value> = list
        .into_iter()
        .map(|e| {
            let mut v = serde_json::to_value(&e).unwrap_or_default();
            v["age_s"] = json!((t - e.arrival).max(0));
            v
        })
        .collect();
    Ok(Json(json!({"entries": rows, "counts": counts})))
}

async fn queue_headers(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    mo::queue_id(&id).map_err(AppError::bad)?;
    let d = my_domains(&state, &user, Level::Viewer).await?;
    if d.is_some() && !visible(entries(&state, &user.username).await?, &d).iter().any(|e| e.id == id) {
        return Err(AppError::not_found("Not found."));
    }
    let v = state.agent.call(&user.username, Op::MailQueueHeaders { id: id.clone() }).await?;
    let headers: Vec<Value> = v["headers"].as_array().cloned().unwrap_or_default().into_iter().map(|h| json!({"name": h[0], "value": h[1]})).collect();
    Ok(Json(json!({"id": id, "headers": headers})))
}

async fn queue_flush(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let v = state.agent.call(&user.username, Op::MailQueueFlush).await?;
    auth::audit(&state, Some(&user), "mail.queue_flush", "", "", "").await;
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct DeleteBody {
    ids: Option<Vec<String>>,
    sender: Option<String>,
    domain: Option<String>,
}

impl DeleteBody {
    fn select(self) -> AppResult<QueueSelect> {
        let s = match (self.ids, self.sender, self.domain) {
            (Some(ids), None, None) => QueueSelect::Ids { ids },
            (None, Some(sender), None) => QueueSelect::Sender { sender },
            (None, None, Some(domain)) => QueueSelect::Domain { domain: domain.to_ascii_lowercase() },
            _ => return Err(AppError::bad("Give ids, a sender or a domain.")),
        };
        s.check().map_err(AppError::bad)?;
        Ok(s)
    }
}

/// The selection a caller may run: admins as given; others only on queue entries of their domains (Manager+), and
/// only entries whose deletion drops no delivery to another tenant's mail domain (`mo::entry_deletable`): a mixed
/// entry is refused with an explanation instead of silently removing the other recipients' copies.
pub fn scoped_selection(sel: QueueSelect, all: &[QueueEntry], domains: &Option<Vec<String>>, hosted: &[String]) -> Result<Option<QueueSelect>, String> {
    match domains {
        None => Ok(Some(sel)),
        Some(mine) => {
            let visible_entries = visible(all.to_vec(), domains);
            let ids = sel.select(&visible_entries);
            let refused: Vec<&str> = ids
                .iter()
                .filter_map(|id| visible_entries.iter().find(|e| &e.id == id))
                .filter(|e| !mo::entry_deletable(e, mine, hosted))
                .map(|e| e.id.as_str())
                .collect();
            if !refused.is_empty() {
                return Err(format!(
                    "{} also go(es) to recipients in another account's mail domain on this server; ask an administrator to delete it: {}",
                    if refused.len() == 1 { "This message" } else { "These messages" },
                    refused.join(", ")
                ));
            }
            Ok((!ids.is_empty()).then_some(QueueSelect::Ids { ids }))
        }
    }
}

async fn queue_delete(State(state): State<AppState>, user: CurrentUser, Json(b): Json<DeleteBody>) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    let sel = b.select()?;
    let d = my_domains(&state, &user, Level::Manager).await?;
    let all = if d.is_some() { entries(&state, &user.username).await? } else { vec![] };
    let hosted: Vec<String> = sqlx::query_scalar("SELECT domain FROM mail_domains").fetch_all(&state.db).await?;
    let Some(sel) = scoped_selection(sel.clone(), &all, &d, &hosted).map_err(AppError::forbidden)? else {
        return Ok(Json(json!({"deleted": 0, "ids": []})));
    };
    let v = state.agent.call(&user.username, Op::MailQueueDelete { select: sel }).await?;
    auth::audit(&state, Some(&user), "mail.queue_delete", "", &format!("{} message(s)", v["deleted"]), "").await;
    Ok(Json(v))
}

// ------------------------------------------------------------------ rspamd

#[derive(Deserialize, Default)]
struct HistQ {
    limit: Option<u32>,
}

/// Rows whose recipients are in `domains` (None = all).
pub fn spam_rows_for(rows: Vec<SpamRow>, domains: &Option<Vec<String>>) -> Vec<SpamRow> {
    match domains {
        None => rows,
        Some(d) => rows.into_iter().filter(|r| r.rcpt.iter().any(|a| d.iter().any(|x| x.eq_ignore_ascii_case(&mo::domain_of(a))))).collect(),
    }
}

async fn spam_history(State(state): State<AppState>, user: CurrentUser, Query(q): Query<HistQ>) -> AppResult<Json<Value>> {
    let d = my_domains(&state, &user, Level::Viewer).await?;
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let v = state.agent.call(&user.username, Op::RspamdHistory { limit }).await?;
    let rows: Vec<SpamRow> = serde_json::from_value(v["rows"].clone()).unwrap_or_default();
    Ok(Json(serde_json::to_value(spam_rows_for(rows, &d)).unwrap_or_default()))
}

async fn spam_stat(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(state.agent.call(&user.username, Op::RspamdStat).await?))
}

/// Recipient addresses in the header block of an .eml (To, Cc, Delivered-To, X-Original-To).
#[cfg(test)]
pub fn eml_recipients(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(256 * 1024)]);
    let head = text.split("\r\n\r\n").next().unwrap_or("").split("\n\n").next().unwrap_or("");
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lines: Vec<String> = Vec::new();
    for l in head.lines() {
        if l.starts_with(' ') || l.starts_with('\t') {
            cur.push(' ');
            cur.push_str(l.trim());
        } else {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            cur = l.to_string();
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        if !["to", "cc", "delivered-to", "x-original-to"].contains(&k.trim().to_ascii_lowercase().as_str()) {
            continue;
        }
        for part in v.split(',') {
            let a = part.rsplit('<').next().unwrap_or(part).trim().trim_end_matches('>').trim();
            if a.contains('@') && !a.contains(' ') {
                out.push(a.to_ascii_lowercase());
            }
        }
    }
    out
}

async fn spam_learn(State(state): State<AppState>, user: CurrentUser, mut mp: Multipart) -> AppResult<Json<Value>> {
    // rspamd's Bayes data is shared by every mail domain on the server (no per-user Bayes here): only an administrator
    // may train it, otherwise one tenant could shift spam scoring for everyone
    user.require_admin()?;
    let mut file: Option<Vec<u8>> = None;
    let mut spam: Option<bool> = None;
    while let Some(f) = mp.next_field().await.map_err(|e| AppError::bad(e.to_string()))? {
        match f.name() {
            Some("file") => {
                let b = f.bytes().await.map_err(|e| AppError::bad(e.to_string()))?;
                if b.is_empty() || b.len() > 10 * 1024 * 1024 {
                    return Err(AppError::bad("The message must be 1 byte to 10 MB."));
                }
                file = Some(b.to_vec());
            }
            Some("spam") => spam = Some(matches!(f.text().await.unwrap_or_default().as_str(), "1" | "true" | "spam")),
            _ => {}
        }
    }
    let file = file.ok_or_else(|| AppError::bad("Attach the message (.eml)."))?;
    let spam = spam.ok_or_else(|| AppError::bad("Say whether it is spam (spam=1) or not (spam=0)."))?;
    let message = base64::engine::general_purpose::STANDARD.encode(&file);
    let v = state.agent.call(&user.username, Op::RspamdLearn { spam, message }).await?;
    auth::audit(&state, Some(&user), if spam { "mail.learn_spam" } else { "mail.learn_ham" }, "", &format!("{} bytes", file.len()), "").await;
    Ok(Json(v))
}

// ------------------------------------------------------------------ deliverability

/// What the check looks at besides DNS (gathered first so `evaluate` stays testable).
#[derive(Debug, Clone, Default)]
pub struct DelivInputs {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub hostname: String,
    pub tls: Value,
    pub port25_out: (bool, Option<String>),
    pub zones: Vec<String>,
}

pub async fn evaluate<D: Dns>(dns: &D, i: &DelivInputs) -> Value {
    let mut dnsbl = Vec::new();
    let ips: Vec<IpAddr> = i.ipv4.map(IpAddr::V4).into_iter().chain(i.ipv6.map(IpAddr::V6)).collect();
    for zone in &i.zones {
        for ip in &ips {
            // most lists only cover IPv4; Spamhaus ZEN covers both
            if ip.is_ipv6() && !zone.ends_with("spamhaus.org") {
                continue;
            }
            let q = mo::dnsbl_query(*ip, zone);
            let (listed, codes, note) = match dns.ips(&q).await {
                Ok(a) => {
                    let v4: Vec<Ipv4Addr> = a.into_iter().filter_map(|x| if let IpAddr::V4(v) = x { Some(v) } else { None }).collect();
                    let (l, c) = mo::dnsbl_decode(&v4);
                    let note = c.iter().find_map(|x| mo::spamhaus_note(x).filter(|_| zone.ends_with("spamhaus.org"))).map(String::from);
                    (l, c, note)
                }
                Err(e) => (None, vec![], Some(format!("lookup failed: {e}"))),
            };
            dnsbl.push(json!({"zone": zone, "ip": ip.to_string(), "listed": listed, "codes": codes, "note": note}));
        }
    }
    let host = i.hostname.to_ascii_lowercase();
    let mut ptr = serde_json::Map::new();
    let mut ptr_ok = true;
    for ip in &ips {
        let names = dns.ptr(*ip).await.unwrap_or_default();
        let mut confirmed = false;
        for n in &names {
            if dns.ips(n).await.unwrap_or_default().contains(ip) {
                confirmed = true;
            }
        }
        let matches = names.iter().any(|n| *n == host);
        if !(matches && confirmed) {
            ptr_ok = false;
        }
        ptr.insert(if ip.is_ipv4() { "ipv4".into() } else { "ipv6".into() }, json!({"names": names, "matches_hostname": matches, "forward_confirmed": confirmed}));
    }
    let helo_ips = if host.is_empty() { vec![] } else { dns.ips(&host).await.unwrap_or_default() };
    let helo_ok = ips.iter().any(|ip| helo_ips.contains(ip));
    let mut out = json!({
        "checked_at": now(),
        "ipv4": i.ipv4.map(|x| x.to_string()),
        "ipv6": i.ipv6.map(|x| x.to_string()),
        "hostname": i.hostname,
        "dnsbl": dnsbl,
        "ptr": Value::Object(ptr),
        "ptr_ok": ptr_ok && !ips.is_empty(),
        "helo": {"hostname": i.hostname, "resolves_to_server": helo_ok},
        "tls": i.tls,
        "port25_out": {"ok": i.port25_out.0, "error": i.port25_out.1},
    });
    let (score, advice) = score(&out);
    out["score"] = json!(score);
    out["advice"] = json!(advice);
    out
}

/// 0-100 + what to fix (pure).
pub fn score(r: &Value) -> (i64, Vec<String>) {
    let mut s = 100i64;
    let mut advice = Vec::new();
    let listed: Vec<String> = r["dnsbl"].as_array().map(|a| a.iter().filter(|z| z["listed"] == json!(true)).map(|z| format!("{} ({})", z["zone"].as_str().unwrap_or(""), z["ip"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
    if !listed.is_empty() {
        s -= 40 * listed.len() as i64;
        advice.push(format!("The server is listed on {}: follow that list's delisting procedure after fixing the cause.", listed.join(", ")));
    }
    if r["ipv4"].is_null() {
        advice.push("Set the server's public IPv4 in Settings so the checks know which address to test.".into());
    }
    if r["ptr_ok"] != json!(true) {
        s -= 15;
        advice.push(format!("Ask the hosting provider to set the reverse DNS (PTR) of the server's IP to {} (and point that name back to the IP).", r["hostname"].as_str().unwrap_or("the mail host name")));
    }
    if r["helo"]["resolves_to_server"] != json!(true) {
        s -= 10;
        advice.push("The mail host name (postfix myhostname) should resolve to this server's IP.".into());
    }
    if r["tls"]["starttls"] != json!(true) {
        s -= 15;
        advice.push("STARTTLS is not offered on port 25: enable TLS for the mail server (Mail → TLS).".into());
    } else if r["tls"]["matches_hostname"] != json!(true) {
        s -= 5;
        advice.push("The certificate on port 25 does not cover the mail host name.".into());
    }
    if r["port25_out"]["ok"] != json!(true) {
        s -= 20;
        advice.push("Outgoing connections to port 25 fail: the provider may block SMTP; ask them to open it.".into());
    }
    (s.clamp(0, 100), advice)
}

async fn zones(state: &AppState) -> Vec<String> {
    crate::db::setting(state, "mail_dnsbl_zones")
        .await
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .filter(|v| !v.is_empty() && v.iter().all(|z| mo::dnsbl_zone(z).is_ok()))
        .unwrap_or_else(|| mo::DEFAULT_DNSBL.iter().map(|s| s.to_string()).collect())
}

async fn port25_out() -> (bool, Option<String>) {
    use tokio::io::AsyncReadExt;
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(("gmail-smtp-in.l.google.com", 25)).await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if buf[..n].starts_with(b"220") {
            Ok(())
        } else {
            Err("no SMTP greeting".to_string())
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(10), fut).await {
        Ok(Ok(())) => (true, None),
        Ok(Err(e)) => (false, Some(e)),
        Err(_) => (false, Some("timed out".into())),
    }
}

pub async fn run_check(state: &AppState, actor: &str) -> AppResult<Value> {
    let host = state.agent.call(actor, Op::MailHostInfo).await?;
    let inputs = DelivInputs {
        ipv4: crate::routes::admin::get_setting(state, "public_ipv4").await.parse().ok(),
        ipv6: crate::routes::admin::get_setting(state, "public_ipv6").await.parse().ok(),
        hostname: host["hostname"].as_str().unwrap_or("").to_string(),
        tls: host["tls"].clone(),
        port25_out: port25_out().await,
        zones: zones(state).await,
    };
    let dns = crate::dnsx::LiveDns::new().map_err(AppError::internal)?;
    let r = evaluate(&dns, &inputs).await;
    let prev: Option<Value> = crate::db::setting(state, "mail_deliverability_last").await.and_then(|s| serde_json::from_str(&s).ok());
    crate::db::set_setting(state, "mail_deliverability_last", &r.to_string()).await?;
    let newly = newly_listed(prev.as_ref(), &r);
    if !newly.is_empty() {
        crate::notify::send(state, "mail_blacklisted", "IP server masuk daftar hitam", &format!("{}\nCek Mail → Deliverability.", newly.join("\n"))).await;
    }
    Ok(r)
}

/// "zone (ip)" listed now but not in the previous result.
pub fn newly_listed(prev: Option<&Value>, cur: &Value) -> Vec<String> {
    let key = |z: &Value| format!("{} ({})", z["zone"].as_str().unwrap_or(""), z["ip"].as_str().unwrap_or(""));
    let before: Vec<String> = prev.and_then(|p| p["dnsbl"].as_array()).map(|a| a.iter().filter(|z| z["listed"] == json!(true)).map(key).collect()).unwrap_or_default();
    cur["dnsbl"].as_array().map(|a| a.iter().filter(|z| z["listed"] == json!(true)).map(key).filter(|k| !before.contains(k)).collect()).unwrap_or_default()
}

async fn deliverability_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(crate::db::setting(&state, "mail_deliverability_last").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)))
}

async fn deliverability_check(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = run_check(&state, &user.username).await?;
    auth::audit(&state, Some(&user), "mail.deliverability_check", "", &format!("score {}", r["score"]), "").await;
    Ok(Json(r))
}

/// Daily deliverability check at 06:00 WIB.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        use cockpit_proto::maintenance::{wib_day, wib_minute};
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let t = now();
            if wib_minute(t) < 6 * 60 {
                continue;
            }
            let today = wib_day(t);
            if crate::db::setting(&state, "mail_deliverability_day").await.and_then(|v| v.parse::<i64>().ok()) == Some(today) {
                continue;
            }
            let _ = crate::db::set_setting(&state, "mail_deliverability_day", &today.to_string()).await;
            // only on servers with a mail system
            if state.agent.call("mail-deliverability", Op::MailHostInfo).await.map(|v| v["hostname"].as_str().unwrap_or("").is_empty()).unwrap_or(true) {
                continue;
            }
            if let Err(e) = run_check(&state, "mail-deliverability").await {
                tracing::warn!("mail deliverability check: {e}");
            }
        }
    });
}

// ------------------------------------------------------------------ import

#[derive(Deserialize)]
struct ImportBody {
    mailbox: String,
    host: String,
    port: u16,
    security: mo::ImapSecurity,
    username: String,
    password: String,
}

async fn import(State(state): State<AppState>, user: CurrentUser, Json(b): Json<ImportBody>) -> AppResult<Json<Value>> {
    let mailbox = b.mailbox.trim().to_ascii_lowercase();
    cockpit_proto::validate::email(&mailbox).map_err(AppError::bad)?;
    crate::routes::mail::check_domain(&state, &user, &mo::domain_of(&mailbox), Level::Manager).await?;
    let source = ImportSource { host: b.host.trim().to_string(), port: b.port, security: b.security, username: b.username, password: b.password };
    source.check().map_err(AppError::bad)?;
    let job = state.jobs.start("mail.import", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "mail.import", &mailbox, &format!("from {}:{}", source.host, source.port), "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::MailImport { mailbox, source }, Some(job.sink())).await;
        job.finish(r);
    });
    Ok(Json(json!({"job_id": id})))
}

// ------------------------------------------------------------------ delivery log

#[derive(Deserialize, Default)]
struct DeliveryQ {
    address: String,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<u32>,
}

async fn delivery(State(state): State<AppState>, user: CurrentUser, Query(q): Query<DeliveryQ>) -> AppResult<Json<Value>> {
    let address = q.address.trim().to_ascii_lowercase();
    cockpit_proto::validate::email(&address).map_err(AppError::bad)?;
    crate::routes::mail::check_domain(&state, &user, &mo::domain_of(&address), Level::Viewer).await?;
    // the caller may see this address' lines: read the system mail logs on their behalf, filtered to the address
    let sources = crate::routes::logs::resolve_all(&state, None, "journal:postfix,file:mail").await?;
    let lq = crate::routes::logs::LogQ { q: Some(address.clone()), ..Default::default() };
    let (filter, m) = crate::routes::logs::filter_of(&lq)?;
    let limit = q.limit.unwrap_or(500).clamp(1, 2000) as usize;
    let since = q.since.or(Some((now() - 7 * 86400) * 1000));
    let r = crate::routes::logs::run_query(&state, &user.username, &sources, &filter, &m, since, q.until, None, limit).await?;
    Ok(Json(json!({"address": address, "entries": r.entries, "truncated": r.truncated})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsx::FakeDns;

    fn entry(id: &str, sender: &str, rcpt: &str) -> QueueEntry {
        QueueEntry { id: id.into(), queue: "deferred".into(), arrival: 0, size: 1, sender: sender.into(), recipients: vec![mo::QueueRecipient { address: rcpt.into(), reason: None }] }
    }

    #[test]
    fn tenants_only_touch_their_domains() {
        let all = vec![entry("AAAAAA1", "a@mine.com", "x@gmail.com"), entry("BBBBBB2", "b@other.com", "y@gmail.com"), entry("CCCCCC3", "c@other.com", "z@mine.com")];
        let d = Some(vec!["mine.com".to_string()]);
        assert_eq!(visible(all.clone(), &d).len(), 2);
        let hosted = vec!["mine.com".to_string(), "other.com".to_string()];
        // a tenant asking for every message of gmail.com only gets the ones from/to their domain
        let s = scoped_selection(QueueSelect::Domain { domain: "gmail.com".into() }, &all, &d, &hosted).unwrap().unwrap();
        assert_eq!(s, QueueSelect::Ids { ids: vec!["AAAAAA1".into()] });
        // ids of other tenants are dropped
        assert!(scoped_selection(QueueSelect::Ids { ids: vec!["BBBBBB2".into()] }, &all, &d, &hosted).unwrap().is_none());
        // incoming mail for the tenant's own mailbox: deletable
        assert!(scoped_selection(QueueSelect::Ids { ids: vec!["CCCCCC3".into()] }, &all, &d, &hosted).unwrap().is_some());
        // admins: as given
        assert_eq!(scoped_selection(QueueSelect::Sender { sender: "b@other.com".into() }, &all, &None, &hosted).unwrap(), Some(QueueSelect::Sender { sender: "b@other.com".into() }));
    }

    #[test]
    fn mixed_recipient_entries_are_refused_for_tenants() {
        let mixed = QueueEntry {
            id: "DDDDDD4".into(),
            queue: "deferred".into(),
            arrival: 0,
            size: 1,
            sender: "news@gmail.com".into(),
            recipients: vec![mo::QueueRecipient { address: "a@mine.com".into(), reason: None }, mo::QueueRecipient { address: "b@other.com".into(), reason: None }],
        };
        let own_out = entry("EEEEEE5", "me@mine.com", "friend@other.com");
        let all = vec![mixed.clone(), own_out.clone()];
        let d = Some(vec!["mine.com".to_string()]);
        let hosted = vec!["mine.com".to_string(), "other.com".to_string()];
        // one copy is for another tenant's mailbox: refused with the id
        let e = scoped_selection(QueueSelect::Ids { ids: vec!["DDDDDD4".into()] }, &all, &d, &hosted).unwrap_err();
        assert!(e.contains("DDDDDD4"), "{e}");
        // the tenant's own outgoing mail to another tenant's mailbox: also refused (it removes that delivery)
        assert!(scoped_selection(QueueSelect::Ids { ids: vec!["EEEEEE5".into()] }, &all, &d, &hosted).is_err());
        // to an outside address it is the tenant's own mail
        assert!(mo::entry_deletable(&entry("FFFFFF6", "me@mine.com", "x@gmail.com"), &["mine.com".into()], &hosted));
        // admins may delete anything
        assert!(scoped_selection(QueueSelect::Ids { ids: vec!["DDDDDD4".into()] }, &all, &None, &hosted).unwrap().is_some());
    }

    #[test]
    fn spam_rows_and_eml() {
        let r = |rcpt: &str| SpamRow { time: 0, message_id: None, sender: None, rcpt: vec![rcpt.into()], subject: None, action: "reject".into(), score: 20.0, required: None, symbols: vec![], ip: None, size: None };
        let rows = vec![r("a@mine.com"), r("b@other.com")];
        assert_eq!(spam_rows_for(rows.clone(), &Some(vec!["MINE.com".into()])).len(), 1);
        assert_eq!(spam_rows_for(rows, &None).len(), 2);
        let eml = b"From: x@y.z\r\nTo: Halo <halo@Mine.com>,\r\n\tother@b.c\r\nSubject: hi\r\n\r\nTo: body@evil.com\r\n";
        assert_eq!(eml_recipients(eml), vec!["halo@mine.com".to_string(), "other@b.c".to_string()]);
    }

    #[tokio::test]
    async fn deliverability_evaluation() {
        let ip = "203.0.113.10";
        let dns = FakeDns::default()
            .with_ip("10.113.0.203.zen.spamhaus.org", "127.0.0.10")
            .with_ip("10.113.0.203.bl.spamcop.net", "127.255.255.254")
            .with_ptr(ip, "example.net")
            .with_ip("example.net", ip);
        let i = DelivInputs {
            ipv4: Some(ip.parse().unwrap()),
            ipv6: None,
            hostname: "example.net".into(),
            tls: json!({"starttls": true, "matches_hostname": true}),
            port25_out: (true, None),
            zones: vec!["zen.spamhaus.org".into(), "bl.spamcop.net".into(), "psbl.surriel.com".into()],
        };
        let r = evaluate(&dns, &i).await;
        let z = r["dnsbl"].as_array().unwrap();
        assert_eq!(z[0]["listed"], json!(true));
        assert_eq!(z[0]["note"], json!("Spamhaus PBL (address not meant to send mail directly)"));
        assert_eq!(z[1]["listed"], Value::Null);
        assert_eq!(z[2]["listed"], json!(false));
        assert_eq!(r["ptr_ok"], json!(true));
        assert_eq!(r["helo"]["resolves_to_server"], json!(true));
        assert_eq!(r["score"], json!(60));
        assert_eq!(newly_listed(None, &r), vec!["zen.spamhaus.org (203.0.113.10)".to_string()]);
        assert!(newly_listed(Some(&r), &r).is_empty());
        // nothing configured → low score with advice
        let bad = evaluate(&FakeDns::default(), &DelivInputs { hostname: "mail.x.com".into(), tls: json!({}), zones: vec![], ..Default::default() }).await;
        let (s, adv) = score(&bad);
        assert!(s <= 40);
        assert!(adv.len() >= 4);
    }
}
