//! Phase 12 F12: mail operations — Postfix queue, rspamd history, deliverability checks, mailbox import through dovecot's
//! IMAP client. Parsers and validators shared by the agent and the API (docs/API.md "Phase 12 — F12").
use crate::validate;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};

type V = Result<(), String>;

// ------------------------------------------------------------------ queue

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueRecipient {
    pub address: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub id: String,
    /// active | deferred | hold | incoming | maildrop
    pub queue: String,
    pub arrival: i64,
    pub size: u64,
    pub sender: String,
    pub recipients: Vec<QueueRecipient>,
}

/// `postqueue -j`: one JSON object per line.
pub fn parse_postqueue_json(out: &str) -> Vec<QueueEntry> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Ok(j) = serde_json::from_str::<Value>(line.trim()) else { continue };
        let Some(id) = j["queue_id"].as_str() else { continue };
        if queue_id(id).is_err() {
            continue;
        }
        let recipients = j["recipients"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| {
                        Some(QueueRecipient {
                            address: r["address"].as_str()?.to_string(),
                            reason: r["delay_reason"].as_str().map(|s| s.chars().take(500).collect()),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.push(QueueEntry {
            id: id.to_string(),
            queue: j["queue_name"].as_str().unwrap_or("").to_string(),
            arrival: j["arrival_time"].as_i64().unwrap_or(0),
            size: j["message_size"].as_u64().unwrap_or(0),
            sender: j["sender"].as_str().unwrap_or("").to_string(),
            recipients,
        });
    }
    v
}

/// Postfix queue ids: short (hex, 6-20) or long (base-52 + 'z' separator, 10-24).
pub fn queue_id(id: &str) -> V {
    if (6..=24).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(format!("\"{}\" is not a queue id.", id.chars().take(30).collect::<String>()))
    }
}

/// Domain part of an address, lowercase ("" for the null sender).
pub fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@').map(|(_, d)| d.trim_end_matches('>').to_ascii_lowercase()).unwrap_or_default()
}

/// May a tenant owning `mine` delete this queue entry? Only when it removes no delivery to anyone else hosted here:
/// every recipient is in `mine`, or the tenant's own outgoing mail (sender in `mine`) whose recipients are not in a
/// mail domain of another tenant on this server (`hosted` = every mail domain here).
pub fn entry_deletable(e: &QueueEntry, mine: &[String], hosted: &[String]) -> bool {
    let is = |d: &str, list: &[String]| !d.is_empty() && list.iter().any(|x| x.eq_ignore_ascii_case(d));
    let rdomains: Vec<String> = e.recipients.iter().map(|r| domain_of(&r.address)).collect();
    if !rdomains.is_empty() && rdomains.iter().all(|d| is(d, mine)) {
        return true;
    }
    is(&domain_of(&e.sender), mine) && !rdomains.iter().any(|d| is(d, hosted) && !is(d, mine))
}

/// Does the entry touch one of these domains (sender or any recipient)?
pub fn entry_in_domains(e: &QueueEntry, domains: &[String]) -> bool {
    let has = |a: &str| {
        let d = domain_of(a);
        !d.is_empty() && domains.iter().any(|x| x.eq_ignore_ascii_case(&d))
    };
    has(&e.sender) || e.recipients.iter().any(|r| has(&r.address))
}

/// `postcat -hq <id>`: header lines (folded lines joined), the "*** … ***" markers skipped, at most `max_bytes` of text.
pub fn parse_postcat_headers(out: &str, max_bytes: usize) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> = Vec::new();
    let mut used = 0usize;
    for line in out.lines() {
        if line.starts_with("*** ") {
            continue;
        }
        if line.trim().is_empty() {
            if !h.is_empty() {
                break;
            }
            continue;
        }
        used += line.len() + 1;
        if used > max_bytes {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = h.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, val)) = line.split_once(':') {
            let k = k.trim();
            if !k.is_empty() && !k.contains(' ') {
                h.push((k.to_string(), val.trim().to_string()));
            }
        }
    }
    h
}

/// Who may delete what: ids to pass to `postsuper -d -`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "by")]
pub enum QueueSelect {
    Ids { ids: Vec<String> },
    Sender { sender: String },
    Domain { domain: String },
}

impl QueueSelect {
    pub fn check(&self) -> V {
        match self {
            QueueSelect::Ids { ids } => {
                if ids.is_empty() || ids.len() > 10_000 {
                    return Err("Choose 1-10000 messages.".into());
                }
                ids.iter().try_for_each(|i| queue_id(i))
            }
            QueueSelect::Sender { sender } => {
                if sender.is_empty() {
                    return Err("The null sender cannot be selected this way.".into());
                }
                validate::email(sender)
            }
            QueueSelect::Domain { domain } => validate::domain(domain),
        }
    }

    /// The queue ids of `entries` this selection means.
    pub fn select(&self, entries: &[QueueEntry]) -> Vec<String> {
        match self {
            QueueSelect::Ids { ids } => entries.iter().filter(|e| ids.contains(&e.id)).map(|e| e.id.clone()).collect(),
            QueueSelect::Sender { sender } => entries.iter().filter(|e| e.sender.eq_ignore_ascii_case(sender)).map(|e| e.id.clone()).collect(),
            QueueSelect::Domain { domain } => entries.iter().filter(|e| entry_in_domains(e, std::slice::from_ref(domain))).map(|e| e.id.clone()).collect(),
        }
    }
}

// ------------------------------------------------------------------ rspamd

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpamSymbol {
    pub name: String,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpamRow {
    pub time: i64,
    pub message_id: Option<String>,
    pub sender: Option<String>,
    pub rcpt: Vec<String>,
    pub subject: Option<String>,
    pub action: String,
    pub score: f64,
    pub required: Option<f64>,
    pub symbols: Vec<SpamSymbol>,
    pub ip: Option<String>,
    pub size: Option<u64>,
}

fn str_of(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.chars().take(500).collect())
}

fn list_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Value::String(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    }
}

/// rspamd `/history` (version 2 `{rows: [...]}` or a bare array); symbols sorted by |score| descending.
pub fn parse_rspamd_history(v: &Value) -> Vec<SpamRow> {
    let rows = v.get("rows").and_then(Value::as_array).or_else(|| v.as_array());
    let Some(rows) = rows else { return vec![] };
    rows.iter()
        .map(|r| {
            let mut symbols: Vec<SpamSymbol> = match &r["symbols"] {
                Value::Object(m) => m
                    .iter()
                    .map(|(k, s)| SpamSymbol { name: s["name"].as_str().unwrap_or(k).to_string(), score: s["score"].as_f64().unwrap_or(0.0) })
                    .collect(),
                Value::Array(a) => a.iter().filter_map(|s| Some(SpamSymbol { name: s["name"].as_str()?.to_string(), score: s["score"].as_f64().unwrap_or(0.0) })).collect(),
                _ => vec![],
            };
            symbols.sort_by(|a, b| b.score.abs().partial_cmp(&a.score.abs()).unwrap_or(std::cmp::Ordering::Equal));
            let mut rcpt = list_of(&r["rcpt_smtp"]);
            if rcpt.is_empty() {
                rcpt = list_of(&r["rcpt_mime"]);
            }
            SpamRow {
                time: r["unix_time"].as_f64().map(|t| t as i64).or_else(|| r["time"].as_i64()).unwrap_or(0),
                message_id: str_of(&r["message-id"]).or_else(|| str_of(&r["id"])),
                sender: str_of(&r["sender_smtp"]).or_else(|| str_of(&r["sender_mime"])).or_else(|| str_of(&r["from"])),
                rcpt,
                subject: str_of(&r["subject"]),
                action: r["action"].as_str().unwrap_or("").to_string(),
                score: r["score"].as_f64().unwrap_or(0.0),
                required: r["required_score"].as_f64(),
                symbols,
                ip: str_of(&r["ip"]),
                size: r["size"].as_u64(),
            }
        })
        .collect()
}

/// The controller password from worker-controller.inc when it is in clear text (a "$…" hash cannot be sent).
pub fn controller_password(inc: &str) -> Option<String> {
    for line in inc.lines() {
        let l = line.trim();
        if l.starts_with('#') {
            continue;
        }
        if let Some(rest) = l.strip_prefix("password") {
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix('=') else { continue };
            let val = rest.trim().trim_end_matches(';').trim();
            let val = val.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(val);
            if val.is_empty() || val.starts_with('$') {
                return None;
            }
            return Some(val.to_string());
        }
    }
    None
}

// ------------------------------------------------------------------ deliverability

pub const DEFAULT_DNSBL: &[&str] = &["zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net", "psbl.surriel.com", "dnsbl-1.uceprotect.net"];

/// The query name for `ip` in `zone`: reversed octets (IPv4) or nibbles (IPv6).
pub fn dnsbl_query(ip: IpAddr, zone: &str) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{zone}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            format!("{s}{zone}")
        }
    }
}

/// The answer to a DNSBL query: Some(true) listed (with codes), Some(false) not listed (NXDOMAIN / no A records), None
/// unknown (Spamhaus 127.255.255.x refusal, or answers outside 127/8, e.g. a resolver rewriting NXDOMAIN).
pub fn dnsbl_decode(answers: &[Ipv4Addr]) -> (Option<bool>, Vec<String>) {
    if answers.is_empty() {
        return (Some(false), vec![]);
    }
    if answers.iter().any(|a| a.octets()[..3] == [127, 255, 255]) {
        return (None, answers.iter().map(|a| a.to_string()).collect());
    }
    if answers.iter().all(|a| a.octets()[0] == 127) {
        return (Some(true), answers.iter().map(|a| a.to_string()).collect());
    }
    (None, answers.iter().map(|a| a.to_string()).collect())
}

pub fn dnsbl_zone(z: &str) -> V {
    validate::domain(z)
}

/// A short reason for a Spamhaus ZEN code.
pub fn spamhaus_note(code: &str) -> Option<&'static str> {
    Some(match code {
        "127.0.0.2" | "127.0.0.3" => "Spamhaus SBL (spam source)",
        "127.0.0.4" | "127.0.0.5" | "127.0.0.6" | "127.0.0.7" => "Spamhaus XBL (infected / exploited host)",
        "127.0.0.9" => "Spamhaus DROP",
        "127.0.0.10" | "127.0.0.11" => "Spamhaus PBL (address not meant to send mail directly)",
        "127.255.255.252" | "127.255.255.254" | "127.255.255.255" => "Spamhaus refused the query (public or unregistered resolver)",
        _ => return None,
    })
}

/// `openssl x509 -noout -subject -enddate -ext subjectAltName` → (subject CN, DNS names, notAfter text).
pub fn parse_x509_text(out: &str) -> (Option<String>, Vec<String>, Option<String>) {
    let mut cn = None;
    let mut names = Vec::new();
    let mut not_after = None;
    let mut in_san = false;
    for line in out.lines() {
        let l = line.trim();
        if let Some(s) = l.strip_prefix("subject=") {
            cn = s.split(',').find_map(|p| p.trim().strip_prefix("CN").map(|x| x.trim_start_matches([' ', '=']).trim().to_string()));
            in_san = false;
        } else if let Some(s) = l.strip_prefix("notAfter=") {
            not_after = Some(s.trim().to_string());
            in_san = false;
        } else if l.starts_with("X509v3 Subject Alternative Name") {
            in_san = true;
        } else if in_san {
            for p in l.split(',') {
                if let Some(n) = p.trim().strip_prefix("DNS:") {
                    names.push(n.trim().to_ascii_lowercase());
                }
            }
            in_san = false;
        }
    }
    (cn, names, not_after)
}

/// Does a certificate name (maybe "*.example.com") cover `host`?
pub fn cert_name_matches(name: &str, host: &str) -> bool {
    let (n, h) = (name.to_ascii_lowercase(), host.to_ascii_lowercase());
    if let Some(rest) = n.strip_prefix("*.") {
        return h.split_once('.').is_some_and(|(_, tail)| tail == rest);
    }
    n == h
}

// ------------------------------------------------------------------ mailbox import (doveadm + imapc)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImapSecurity {
    Ssl,
    Starttls,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportSource {
    pub host: String,
    pub port: u16,
    pub security: ImapSecurity,
    pub username: String,
    pub password: String,
}

impl ImportSource {
    pub fn check(&self) -> V {
        let host_ok = self.host.parse::<IpAddr>().is_ok() || validate::domain(&self.host).is_ok();
        if !host_ok || self.host.starts_with("*.") {
            return Err("The IMAP server must be a host name or an IP address.".into());
        }
        if self.port == 0 {
            return Err("Invalid port.".into());
        }
        for (what, v) in [("user name", &self.username), ("password", &self.password)] {
            if v.is_empty() || v.len() > 512 || v.chars().any(|c| c.is_control()) {
                return Err(format!("The {what} must be 1-512 characters without line breaks."));
            }
        }
        Ok(())
    }
}

/// What differs between hosts in the temporary imapc config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImapcHost<'a> {
    /// hashed CA folder (Debian, Arch: /etc/ssl/certs); None = use `ca_file` (RHEL: no hashed folder)
    pub ca_dir: Option<&'a str>,
    /// CA bundle file (`Platform::ca_bundle`)
    pub ca_file: &'a str,
    /// Dovecot 2.4 settings syntax (Arch): `dovecot_config_version` first, no `imapc_ssl_verify` (it is
    /// `ssl_client_require_valid_cert`), no `imapc_features` (fetch-headers and the size are 2.4's defaults)
    pub dovecot24: bool,
}

impl ImapcHost<'static> {
    /// Debian with Dovecot 2.3 (the layout before the port).
    pub const DEBIAN: ImapcHost<'static> = ImapcHost { ca_dir: Some("/etc/ssl/certs"), ca_file: "/etc/ssl/certs/ca-certificates.crt", dovecot24: false };
}

/// The temporary doveadm config: the main dovecot config + imapc settings; user and password are read from files
/// (`setting = <file`, both Dovecot 2.3 and 2.4), so no quoting issue and nothing on a command line.
pub fn imapc_config(main_conf: &str, src: &ImportSource, user_file: &str, pass_file: &str, host: &ImapcHost) -> String {
    let ssl = match src.security {
        ImapSecurity::Ssl => "imaps",
        ImapSecurity::Starttls => "starttls",
    };
    let ca = match host.ca_dir {
        Some(d) => format!("ssl_client_ca_dir = {d}\n"),
        None => format!("ssl_client_ca_file = {}\n", host.ca_file),
    };
    if host.dovecot24 {
        // 2.4: the first setting of the file must be dovecot_config_version (the included file repeats it)
        return format!(
            "# Neximus Cockpit: temporary config of one mailbox import (deleted afterwards)\ndovecot_config_version = 2.4.0\n!include {main_conf}\n\
imapc_host = {h}\nimapc_port = {port}\nimapc_ssl = {ssl}\nssl_client_require_valid_cert = yes\n{ca}\
imapc_user = <{user_file}\nimapc_password = <{pass_file}\nmail_prefetch_count = 20\n",
            h = src.host,
            port = src.port,
        );
    }
    format!(
        "# Neximus Cockpit: temporary config of one mailbox import (deleted afterwards)\n!include {main_conf}\n\
imapc_host = {host}\nimapc_port = {port}\nimapc_ssl = {ssl}\nimapc_ssl_verify = yes\n{ca}\
imapc_user = <{user_file}\nimapc_password = <{pass_file}\nimapc_features = rfc822.size fetch-headers\nmail_prefetch_count = 20\n",
        host = src.host,
        port = src.port,
    )
}

/// `doveadm mailbox status -u <user> messages '*'` → total messages ("INBOX messages=12" per line).
pub fn parse_mailbox_messages(out: &str) -> u64 {
    out.lines()
        .filter_map(|l| l.split_whitespace().find_map(|w| w.strip_prefix("messages=")).and_then(|n| n.parse::<u64>().ok()))
        .sum()
}

/// Hides the password in any text that might be shown (doveadm errors echo settings rarely, but never risk it).
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut t = text.to_string();
    for s in secrets {
        if s.len() >= 3 {
            t = t.replace(s, "••••");
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postqueue_json() {
        let out = r#"{"queue_name": "deferred", "queue_id": "4F2A8C1234", "arrival_time": 1796500000, "message_size": 2048, "forced_expire": false, "sender": "news@shop.com", "recipients": [{"address": "halo@example.com", "delay_reason": "connect to mx.example.net[1.2.3.4]:25: Connection timed out"}]}
{"queue_name": "active", "queue_id": "3hX9kY0Zz1zABC", "arrival_time": 1796500100, "message_size": 512, "sender": "", "recipients": [{"address": "x@y.com"}]}
not json
{"queue_name": "hold", "queue_id": "../etc", "recipients": []}"#;
        let e = parse_postqueue_json(out);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].id, "4F2A8C1234");
        assert_eq!(e[0].queue, "deferred");
        assert_eq!(e[0].recipients[0].reason.as_deref(), Some("connect to mx.example.net[1.2.3.4]:25: Connection timed out"));
        assert_eq!(e[1].sender, "");
        assert!(entry_in_domains(&e[0], &["example.com".into()]));
        assert!(entry_in_domains(&e[0], &["SHOP.com".into()]));
        assert!(!entry_in_domains(&e[1], &["shop.com".into()]));
        let sel = QueueSelect::Domain { domain: "shop.com".into() };
        assert_eq!(sel.select(&e), vec!["4F2A8C1234".to_string()]);
        let sel = QueueSelect::Ids { ids: vec!["3hX9kY0Zz1zABC".into(), "AAAAAAAA".into()] };
        assert_eq!(sel.select(&e), vec!["3hX9kY0Zz1zABC".to_string()]);
        assert!(QueueSelect::Ids { ids: vec!["a;rm".into()] }.check().is_err());
        assert!(QueueSelect::Sender { sender: "".into() }.check().is_err());
    }

    #[test]
    fn postcat_headers() {
        let out = "*** MESSAGE CONTENTS deferred/4F2A8C1234 ***\nReceived: from mail.shop.com (mail.shop.com [1.2.3.4])\n\tby example.net (Postfix) with ESMTPS id 4F2A8C1234\nSubject: =?UTF-8?B?SGFsbw==?=\nFrom: Shop <news@shop.com>\n\nbody line that must not appear\n*** HEADER EXTRACTED deferred/4F2A8C1234 ***\n";
        let h = parse_postcat_headers(out, 65536);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].0, "Received");
        assert!(h[0].1.ends_with("with ESMTPS id 4F2A8C1234"));
        assert_eq!(h[2], ("From".to_string(), "Shop <news@shop.com>".to_string()));
        assert!(parse_postcat_headers(out, 40).len() <= 1);
    }

    #[test]
    fn rspamd_history() {
        let v: Value = serde_json::from_str(
            r#"{"version":2,"rows":[{"unix_time":1796500000.5,"message-id":"<a@b>","sender_smtp":"spam@x.ru","rcpt_smtp":["halo@example.com"],"subject":"WIN","action":"add header","score":9.5,"required_score":15,"symbols":{"BAYES_SPAM":{"name":"BAYES_SPAM","score":5.1},"R_SPF_FAIL":{"name":"R_SPF_FAIL","score":1.0},"MIME_GOOD":{"score":-0.1}},"ip":"5.6.7.8","size":4321}]}"#,
        )
        .unwrap();
        let r = parse_rspamd_history(&v);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].time, 1796500000);
        assert_eq!(r[0].action, "add header");
        assert_eq!(r[0].symbols[0].name, "BAYES_SPAM");
        assert_eq!(r[0].symbols[2].name, "MIME_GOOD");
        assert_eq!(r[0].rcpt, vec!["halo@example.com".to_string()]);
        assert_eq!(r[0].required, Some(15.0));
        // version 1: a bare array, rcpt as a string
        let v: Value = serde_json::from_str(r#"[{"time":5,"rcpt_mime":"a@b.c, d@e.f","action":"reject","score":20}]"#).unwrap();
        let r = parse_rspamd_history(&v);
        assert_eq!(r[0].rcpt.len(), 2);
        assert_eq!(r[0].time, 5);
        assert!(parse_rspamd_history(&Value::Null).is_empty());
    }

    #[test]
    fn controller_password_parsing() {
        assert_eq!(controller_password("password = \"s3cret\";\nsecure_ip = \"127.0.0.1\";"), Some("s3cret".into()));
        assert_eq!(controller_password("# password = \"x\";\nenable_password = \"y\";"), None);
        assert_eq!(controller_password("password = \"$2$abc$def\";"), None);
        assert_eq!(controller_password("secure_ip = \"::1\";"), None);
    }

    #[test]
    fn dnsbl() {
        assert_eq!(dnsbl_query("203.0.113.10".parse().unwrap(), "zen.spamhaus.org"), "10.113.0.203.zen.spamhaus.org");
        let q = dnsbl_query("2001:db8::1".parse().unwrap(), "z.org");
        assert!(q.starts_with("1.0.0.0.0.0.0.0"));
        assert!(q.ends_with("8.b.d.0.1.0.0.2.z.org"));
        assert_eq!(dnsbl_decode(&[]), (Some(false), vec![]));
        assert_eq!(dnsbl_decode(&["127.0.0.2".parse().unwrap()]).0, Some(true));
        assert_eq!(dnsbl_decode(&["127.255.255.254".parse().unwrap()]).0, None);
        assert_eq!(dnsbl_decode(&["92.242.132.24".parse().unwrap()]).0, None);
        assert_eq!(spamhaus_note("127.0.0.10"), Some("Spamhaus PBL (address not meant to send mail directly)"));
    }

    #[test]
    fn x509_and_names() {
        let out = "subject=CN = example.net\nnotAfter=Mar  5 03:11:20 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:example.net, DNS:*.example.net\n";
        let (cn, names, na) = parse_x509_text(out);
        assert_eq!(cn.as_deref(), Some("example.net"));
        assert_eq!(names, vec!["example.net".to_string(), "*.example.net".to_string()]);
        assert_eq!(na.as_deref(), Some("Mar  5 03:11:20 2027 GMT"));
        assert!(cert_name_matches("*.example.net", "mail.example.net"));
        assert!(!cert_name_matches("*.example.net", "a.b.example.net"));
        assert!(cert_name_matches("Example.net", "example.net"));
    }

    #[test]
    fn import_config() {
        let src = ImportSource { host: "imap.gmail.com".into(), port: 993, security: ImapSecurity::Ssl, username: "u@gmail.com".into(), password: "p\"a ss".into() };
        assert!(src.check().is_ok());
        let c = imapc_config("/etc/dovecot/dovecot.conf", &src, "/run/x/user", "/run/x/pass", &ImapcHost::DEBIAN);
        assert!(c.contains("!include /etc/dovecot/dovecot.conf"));
        assert!(c.contains("imapc_ssl = imaps"));
        assert!(c.contains("imapc_password = </run/x/pass"));
        assert!(!c.contains("p\"a ss"));
        // Debian: exactly the file written before the port
        assert_eq!(
            c,
            "# Neximus Cockpit: temporary config of one mailbox import (deleted afterwards)\n!include /etc/dovecot/dovecot.conf\nimapc_host = imap.gmail.com\nimapc_port = 993\nimapc_ssl = imaps\nimapc_ssl_verify = yes\nssl_client_ca_dir = /etc/ssl/certs\nimapc_user = </run/x/user\nimapc_password = </run/x/pass\nimapc_features = rfc822.size fetch-headers\nmail_prefetch_count = 20\n"
        );
        // RHEL (2.3): the CA bundle file, no hashed folder
        let rh = ImapcHost { ca_dir: None, ca_file: "/etc/pki/tls/certs/ca-bundle.crt", dovecot24: false };
        let c = imapc_config("/etc/dovecot/dovecot.conf", &src, "/run/x/user", "/run/x/pass", &rh);
        assert!(c.contains("ssl_client_ca_file = /etc/pki/tls/certs/ca-bundle.crt\n") && !c.contains("ca_dir"));
        assert!(c.contains("imapc_ssl_verify = yes"));
        // Arch (2.4): version first, 2.4 names, no imapc_features
        let ar = ImapcHost { ca_dir: Some("/etc/ssl/certs"), ca_file: "/etc/ssl/certs/ca-certificates.crt", dovecot24: true };
        let c = imapc_config("/etc/dovecot/dovecot.conf", &src, "/run/x/user", "/run/x/pass", &ar);
        let first = c.lines().find(|l| !l.starts_with('#')).unwrap();
        assert_eq!(first, "dovecot_config_version = 2.4.0");
        assert!(c.contains("ssl_client_require_valid_cert = yes") && c.contains("ssl_client_ca_dir = /etc/ssl/certs"));
        assert!(!c.contains("imapc_ssl_verify") && !c.contains("imapc_features"));
        assert!(c.contains("imapc_user = </run/x/user") && c.contains("imapc_ssl = imaps"));
        assert!(ImportSource { host: "bad host".into(), ..src.clone() }.check().is_err());
        assert!(ImportSource { password: "a\nb".into(), ..src.clone() }.check().is_err());
        assert_eq!(parse_mailbox_messages("INBOX messages=12\nSent messages=3\nJunk messages=0\n"), 15);
        assert_eq!(redact("auth failed for p\"a ss", &["p\"a ss"]), "auth failed for ••••");
    }
}
