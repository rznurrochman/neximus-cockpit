//! Phase 12 F12: mail operations. Postfix queue (list, headers, flush, delete), rspamd controller (history, stat, learn),
//! the SMTP certificate, and mailbox import through dovecot's own IMAP client. Nothing here restarts, reloads or
//! reconfigures postfix, dovecot or rspamd.
use crate::cmd::cmd;
use crate::fsx;
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::mailops::{self as mo, ImportSource, QueueSelect};
use serde_json::{json, Value};
use std::path::Path;

const RSPAMD: &str = "http://127.0.0.1:11334";
const CONTROLLER_INC: &[&str] = &["/etc/rspamd/local.d/worker-controller.inc", "/etc/rspamd/override.d/worker-controller.inc"];
const DOVECOT_CONF: &str = "/etc/dovecot/dovecot.conf";

// ------------------------------------------------------------------ queue

async fn entries() -> R<Vec<mo::QueueEntry>> {
    let o = cmd("postqueue").arg("-j").timeout(120).output().await?;
    if !o.ok() {
        return Err(format!("postqueue: {}", o.message()));
    }
    Ok(mo::parse_postqueue_json(&o.stdout))
}

pub async fn queue_list() -> R<Value> {
    Ok(json!({ "entries": entries().await? }))
}

pub async fn queue_headers(id: &str) -> R<Value> {
    mo::queue_id(id)?;
    let o = cmd("postcat").args(["-h", "-q", id]).timeout(60).output().await?;
    if !o.ok() {
        return Err(format!("The message {id} is not in the queue any more."));
    }
    let h = mo::parse_postcat_headers(&o.stdout, 64 * 1024);
    Ok(json!({ "id": id, "headers": h }))
}

pub async fn queue_flush() -> R<Value> {
    cmd("postqueue").arg("-f").timeout(120).ok().await?;
    Ok(json!({ "flushed": true }))
}

pub async fn queue_delete(sel: &QueueSelect) -> R<Value> {
    sel.check()?;
    let ids = sel.select(&entries().await?);
    if ids.is_empty() {
        return Ok(json!({ "deleted": 0, "ids": [] }));
    }
    let mut input = ids.join("\n");
    input.push('\n');
    let o = cmd("postsuper").args(["-d", "-"]).stdin(input).timeout(300).output().await?;
    if !o.ok() {
        return Err(format!("postsuper: {}", o.message()));
    }
    // "postsuper: Deleted: 3 messages"
    let deleted = o
        .stderr
        .lines()
        .chain(o.stdout.lines())
        .find_map(|l| l.split("Deleted:").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()))
        .unwrap_or(ids.len() as u64);
    Ok(json!({ "deleted": deleted, "ids": ids }))
}

// ------------------------------------------------------------------ rspamd

fn password() -> Option<String> {
    CONTROLLER_INC.iter().rev().find_map(|p| std::fs::read_to_string(p).ok().and_then(|t| mo::controller_password(&t)))
}

fn client() -> R<reqwest::Client> {
    reqwest::Client::builder().timeout(std::time::Duration::from_secs(60)).build().map_err(|e| e.to_string())
}

/// One controller call: from 127.0.0.1 rspamd's `secure_ip` usually needs no password; on 403 the clear-text password
/// (if any) is sent. The password is never logged nor returned.
async fn rspamd(method: reqwest::Method, path: &str, body: Option<Vec<u8>>) -> R<Value> {
    let c = client()?;
    let mut tried_password = false;
    loop {
        let mut rq = c.request(method.clone(), format!("{RSPAMD}{path}"));
        if tried_password {
            match password() {
                Some(p) => rq = rq.header("Password", p),
                None => return Err("rspamd refused the request (the controller needs a password the panel cannot read).".into()),
            }
        }
        if let Some(b) = &body {
            rq = rq.body(b.clone());
        }
        let r = rq.send().await.map_err(|e| format!("rspamd controller: {}", e.without_url()))?;
        let st = r.status();
        if (st.as_u16() == 403 || st.as_u16() == 401) && !tried_password {
            tried_password = true;
            continue;
        }
        let text = r.text().await.map_err(|e| e.to_string())?;
        if !st.is_success() {
            let msg = serde_json::from_str::<Value>(&text).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or_else(|| text.chars().take(300).collect());
            return Err(format!("rspamd: {} ({msg})", st.as_u16()));
        }
        return serde_json::from_str(&text).map_err(|e| format!("rspamd answer: {e}"));
    }
}

pub async fn spam_history(limit: u32) -> R<Value> {
    let v = rspamd(reqwest::Method::GET, &format!("/history?from=0&to={}", limit.saturating_sub(1)), None).await?;
    let mut rows = mo::parse_rspamd_history(&v);
    rows.truncate(limit as usize);
    Ok(json!({ "rows": rows }))
}

pub async fn spam_stat() -> R<Value> {
    rspamd(reqwest::Method::GET, "/stat", None).await
}

pub async fn spam_learn(spam: bool, message_b64: &str) -> R<Value> {
    use base64_lite as b64;
    let raw = b64::decode(message_b64).ok_or("The message is not valid base64.")?;
    if raw.is_empty() || raw.len() > 10 * 1024 * 1024 {
        return Err("The message must be 1 byte to 10 MB.".into());
    }
    let path = if spam { "/learnspam" } else { "/learnham" };
    match rspamd(reqwest::Method::POST, path, Some(raw)).await {
        Ok(v) => Ok(json!({ "learned": v["success"].as_bool().unwrap_or(true), "message": if spam { "learned as spam" } else { "learned as not spam" } })),
        // rspamd answers 208 / an error when the message was already learned
        Err(e) if e.contains("already learned") || e.contains("208") => Ok(json!({ "learned": false, "message": "already learned" })),
        Err(e) => Err(e),
    }
}

/// Minimal standard base64 decoder (the agent has no base64 crate).
mod base64_lite {
    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(s.len() * 3 / 4);
        let mut buf = 0u32;
        let mut bits = 0u32;
        for ch in s.bytes() {
            let v = match ch {
                b'A'..=b'Z' => ch - b'A',
                b'a'..=b'z' => ch - b'a' + 26,
                b'0'..=b'9' => ch - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                b'=' => break,
                b'\r' | b'\n' | b' ' | b'\t' => continue,
                _ => return None,
            } as u32;
            buf = (buf << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        Some(out)
    }
}

// ------------------------------------------------------------------ host / TLS

pub async fn host_info() -> R<Value> {
    let hostname = cmd("postconf").args(["-h", "myhostname"]).timeout(30).ok().await.map(|s| s.trim().to_string()).unwrap_or_default();
    let mut tls = json!({ "starttls": false });
    if let Ok(o) = cmd("openssl")
        .args(["s_client", "-starttls", "smtp", "-connect", "127.0.0.1:25", "-servername"])
        .arg(if hostname.is_empty() { "localhost" } else { &hostname })
        .stdin(Vec::new())
        .timeout(30)
        .output()
        .await
    {
        let pem = o.stdout.find("-----BEGIN CERTIFICATE-----").and_then(|a| o.stdout[a..].find("-----END CERTIFICATE-----").map(|b| o.stdout[a..a + b + 25].to_string()));
        if let Some(pem) = pem {
            if let Ok(x) = cmd("openssl").args(["x509", "-noout", "-subject", "-enddate", "-ext", "subjectAltName"]).stdin(pem.into_bytes()).timeout(30).output().await {
                let (cn, names, not_after) = mo::parse_x509_text(&x.stdout);
                let matches = !hostname.is_empty() && (names.iter().any(|n| mo::cert_name_matches(n, &hostname)) || cn.as_deref().is_some_and(|c| mo::cert_name_matches(c, &hostname)));
                tls = json!({ "starttls": true, "subject": cn, "names": names, "not_after": not_after, "matches_hostname": matches });
            }
        }
    }
    Ok(json!({ "hostname": hostname, "tls": tls }))
}

// ------------------------------------------------------------------ mailbox import

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn message_count(mailbox: &str) -> R<u64> {
    let o = cmd("doveadm").args(["mailbox", "status", "-u", mailbox, "messages", "*"]).timeout(300).output().await?;
    if !o.ok() {
        return Err(format!("doveadm: {}", o.message()));
    }
    Ok(mo::parse_mailbox_messages(&o.stdout))
}

/// The mailbox's home folder as dovecot resolves it (`doveadm user -f home`), only when it is inside the vmail
/// folder of the panel.
async fn mailbox_home(mailbox: &str) -> Option<std::path::PathBuf> {
    let o = cmd("doveadm").args(["user", "-f", "home", mailbox]).timeout(60).output().await.ok()?;
    let home = std::path::PathBuf::from(o.stdout.trim());
    let vmail = std::path::PathBuf::from(crate::config::load().vmail_dir);
    (o.ok() && home.is_absolute() && home.starts_with(&vmail) && home != vmail).then_some(home)
}

pub async fn import(mailbox: &str, src: &ImportSource, log: &Log) -> R<Value> {
    src.check()?;
    cockpit_proto::validate::email(mailbox)?;
    let u = cmd("doveadm").args(["user", mailbox]).timeout(60).output().await?;
    if !u.ok() {
        return Err(format!("{mailbox} is not a mailbox on this server."));
    }
    let before = message_count(mailbox).await?;
    log.line(format!("{mailbox}: {before} message(s) before the import"));
    let rnd: String = {
        let mut b = [0u8; 8];
        let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b));
        hex::encode(b)
    };
    let dir = Path::new("/run").join(format!("neximus-import-{rnd}"));
    fsx::ensure_dir(&dir, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    let _guard = TempDir(dir.clone());
    let (uf, pf, cf) = (dir.join("user"), dir.join("pass"), dir.join("dovecot.conf"));
    fsx::write_atomic(&uf, src.username.as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_atomic(&pf, src.password.as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    let p = crate::sys::platform();
    let host = mo::ImapcHost { ca_dir: p.ca_dir(), ca_file: p.ca_bundle(), dovecot24: crate::mail::dovecot24().await };
    let conf = mo::imapc_config(DOVECOT_CONF, src, &uf.to_string_lossy(), &pf.to_string_lossy(), &host);
    fsx::write_atomic(&cf, conf.as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    log.line(format!("copying from {}:{} (this can take a long time for big mailboxes)…", src.host, src.port));
    let o = cmd("doveadm").arg("-c").arg(&cf).args(["import", "-s", "-u", mailbox, "imapc:", "", "ALL"]).timeout(12 * 3600).output().await?;
    let secrets = [src.password.as_str()];
    for l in mo::redact(&o.stderr, &secrets).lines().take(50) {
        log.line(l.to_string());
    }
    if !o.ok() {
        let msg = mo::redact(&o.message(), &secrets);
        return Err(format!("The import failed: {msg}"));
    }
    // SELinux (RHEL): the imported messages live in the mailbox's Maildir (mail_spool_t); no-op elsewhere
    if let Some(home) = mailbox_home(mailbox).await {
        crate::selinux::relabel(&home).await;
    }
    let after = message_count(mailbox).await.unwrap_or(before);
    log.line(format!("{mailbox}: {after} message(s) after the import"));
    Ok(json!({ "before": before, "after": after, "imported": after.saturating_sub(before) }))
}

#[cfg(test)]
mod tests {
    use super::base64_lite::decode;

    #[test]
    fn base64() {
        assert_eq!(decode("SGVsbG8sIHdvcmxkIQ==").unwrap(), b"Hello, world!");
        assert_eq!(decode("SGVs\nbG8=").unwrap(), b"Hello");
        assert_eq!(decode("").unwrap(), b"");
        assert!(decode("@@@").is_none());
    }
}
