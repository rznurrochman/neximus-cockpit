//! Mail TLS status (which certificate postfix and dovecot serve) and DKIM keys for rspamd, in aaPanel's
//! mail_sys layout: keys in /www/server/dkim/<domain>/default.{private,pub}, one `domain { <d> { selectors [...] } }`
//! entry per domain in /etc/rspamd/local.d/dkim_signing.conf.
use crate::cmd::cmd;
use crate::fsx;
use crate::sys::{self, R};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const DKIM_CONF: &str = "/etc/rspamd/local.d/dkim_signing.conf";
pub const DEFAULT_DKIM_DIR: &str = "/www/server/dkim";
pub const SELECTOR: &str = "default";

/// `dkim_dir = ...` in /etc/cockpit/agent.toml, else aaPanel's folder.
pub fn dkim_dir() -> PathBuf {
    let text = std::fs::read_to_string(crate::config::FILE).unwrap_or_default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "dkim_dir" {
                let v = v.trim().trim_matches('"');
                if v.starts_with('/') {
                    return PathBuf::from(v);
                }
            }
        }
    }
    PathBuf::from(DEFAULT_DKIM_DIR)
}

// ---------------------------------------------------------------- TLS status

/// Parse `openssl x509 -noout -subject -issuer -enddate -ext subjectAltName` output:
/// (subject, issuer, expires_at, SAN DNS names).
pub fn parse_cert_text(text: &str) -> (String, String, Option<i64>, Vec<String>) {
    let mut subject = String::new();
    let mut issuer = String::new();
    let (exp, mut names) = crate::certs::parse_x509_text(text);
    for l in text.lines() {
        let t = l.trim();
        if let Some(v) = t.strip_prefix("subject=") {
            subject = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("issuer=") {
            issuer = v.trim().to_string();
        }
    }
    if names.is_empty() {
        // no SAN: the CN
        if let Some(cn) = subject.split(',').find_map(|p| p.trim().strip_prefix("CN").map(|r| r.trim_start_matches([' ', '=']).trim().to_string())) {
            if !cn.is_empty() {
                names.push(cn);
            }
        }
    }
    (subject, issuer, exp, names)
}

pub async fn tls_status() -> R<Value> {
    let pc = cmd("postconf").args(["-h", "myhostname", "smtpd_tls_cert_file", "smtpd_tls_key_file"]).output().await?;
    if !pc.ok() {
        return Err(format!("postfix is not installed or not configured: {}", pc.message()));
    }
    let mut lines = pc.stdout.lines().map(|l| l.trim().to_string());
    let hostname = lines.next().unwrap_or_default();
    let cert_file = lines.next().unwrap_or_default();
    let key_file = lines.next().unwrap_or_default();
    let dovecot_cert = match cmd("doveconf").args(["-h", "ssl_cert"]).output().await {
        Ok(o) if o.ok() => o.stdout.trim().trim_start_matches('<').trim().to_string(),
        _ => String::new(),
    };
    let mut out = json!({
        "hostname": hostname,
        "cert_file": cert_file,
        "key_file": key_file,
        "dovecot_cert_file": dovecot_cert,
        "self_signed": null,
        "expires_at": null,
        "domains": [],
        "subject": null,
        "issuer": null,
    });
    if !cert_file.is_empty() && Path::new(&cert_file).is_file() {
        let o = cmd("openssl").args(["x509", "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName", "-in"]).arg(&cert_file).output().await?;
        if o.ok() {
            let (subject, issuer, exp, names) = parse_cert_text(&o.stdout);
            out["self_signed"] = json!(!subject.is_empty() && subject == issuer);
            out["expires_at"] = json!(exp);
            out["domains"] = json!(names);
            out["subject"] = json!(subject);
            out["issuer"] = json!(issuer);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- DKIM

/// The base64 key body of a PEM block.
fn pem_body(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect()
}

/// TXT value from what is in default.pub: a PEM public key, or rspamadm's record text
/// (`default._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=MII..." ) ;`).
pub fn record_from_pub(text: &str) -> Option<String> {
    if text.contains("BEGIN PUBLIC KEY") {
        let b = pem_body(text);
        return (!b.is_empty()).then(|| format!("v=DKIM1; k=rsa; p={b}"));
    }
    // concatenate every quoted piece
    let mut joined = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        joined.push_str(&after[..end]);
        rest = &after[end + 1..];
    }
    if joined.is_empty() {
        joined = text.trim().to_string();
    }
    let joined: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let p = joined.split(';').map(str::trim).find_map(|kv| kv.strip_prefix("p=").map(|v| v.replace(' ', "")))?;
    if p.is_empty() {
        return None;
    }
    let k = joined.split(';').map(str::trim).find_map(|kv| kv.strip_prefix("k=").map(str::to_string)).unwrap_or_else(|| "rsa".into());
    Some(format!("v=DKIM1; k={k}; p={p}"))
}

/// A simple lexer over rspamd UCL: positions of `{`/`}` outside strings and comments.
fn braces(text: &str) -> Vec<(usize, char)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else if c == b'"' || c == b'\'' {
            in_str = Some(c);
        } else if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'{' || c == b'}' {
            out.push((i, c as char));
        }
        i += 1;
    }
    out
}

/// Top-level (depth `depth` inside `[from, to)`) blocks: (name, open brace pos, close brace pos).
fn blocks_in(text: &str, from: usize, to: usize) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut open_at = 0usize;
    for (pos, c) in braces(text).into_iter().filter(|(p, _)| *p >= from && *p < to) {
        if c == '{' {
            if depth == 0 {
                open_at = pos;
            }
            depth += 1;
        } else {
            depth -= 1;
            if depth == 0 {
                // the name is the last word before the brace (optional quotes and '=')
                let head = text[from..open_at].trim_end().trim_end_matches('=').trim_end();
                let start = head.rfind(|c: char| c.is_whitespace() || c == ';' || c == '{' || c == '}').map(|i| i + 1).unwrap_or(0);
                let name = head[start..].trim_matches(['"', '\'']).to_string();
                out.push((name, open_at, pos));
            }
            if depth < 0 {
                depth = 0;
            }
        }
    }
    out
}

fn domain_entry(domain: &str, key_path: &str, selector: &str) -> String {
    format!("    {domain} {{\n        selectors [\n            {{\n                path: \"{key_path}\";\n                selector: \"{selector}\";\n            }}\n        ]\n    }}\n")
}

/// Add or replace the entry of `domain` in a dkim_signing.conf text.
pub fn upsert_domain(conf: &str, domain: &str, key_path: &str, selector: &str) -> String {
    let entry = domain_entry(domain, key_path, selector);
    let top = blocks_in(conf, 0, conf.len());
    let Some((_, d_open, d_close)) = top.into_iter().find(|(n, _, _)| n == "domain") else {
        let mut out = conf.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("domain {{\n{entry}}}\n"));
        return out;
    };
    let inner = blocks_in(conf, d_open + 1, d_close);
    if let Some((_, o, c)) = inner.into_iter().find(|(n, _, _)| n == domain) {
        // replace from the start of the line holding the name to the end of the line of the closing brace
        let line_start = conf[..o].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line_end = conf[c..].find('\n').map(|i| c + i + 1).unwrap_or(conf.len());
        return format!("{}{}{}", &conf[..line_start], entry, &conf[line_end..]);
    }
    // insert before the closing brace of `domain { }`
    let line_start = conf[..d_close].rfind('\n').map(|i| i + 1).unwrap_or(d_close);
    let before = &conf[..line_start];
    let sep = if before.ends_with('\n') || before.is_empty() { "" } else { "\n" };
    format!("{before}{sep}{entry}{}", &conf[line_start..])
}

const NEW_CONF: &str = "# Managed in part by Neximus Cockpit (domain entries).\nenabled = true;\nallow_username_mismatch = true;\n";

fn rspamd_gid() -> u32 {
    sys::group_gid("_rspamd").or_else(|| sys::group_gid("rspamd")).unwrap_or(0)
}

pub async fn dkim(domain: &str, generate: bool, force: bool) -> R<Value> {
    cockpit_proto::validate::domain(domain)?;
    let dir = dkim_dir().join(domain);
    let private = dir.join(format!("{SELECTOR}.private"));
    let public = dir.join(format!("{SELECTOR}.pub"));
    let exists = private.is_file();
    if generate {
        if exists && !force {
            return Err(format!("{domain} already has a DKIM key. Replace it only if the DNS record will be updated too."));
        }
        make_key(domain, &dir, &private, &public).await?;
        wire_rspamd(domain, &private).await?;
    }
    let exists = private.is_file();
    let mut record = std::fs::read_to_string(&public).ok().and_then(|t| record_from_pub(&t));
    if record.is_none() && exists {
        // derive from the private key
        if let Ok(o) = cmd("openssl").args(["pkey", "-pubout", "-in"]).arg(&private).output().await {
            if o.ok() {
                record = record_from_pub(&o.stdout);
            }
        }
    }
    Ok(json!({
        "domain": domain,
        "selector": SELECTOR,
        "exists": exists,
        "public_record": record,
        "record_name": format!("{SELECTOR}._domainkey.{domain}"),
        "key_path": private.to_string_lossy(),
    }))
}

async fn make_key(domain: &str, dir: &Path, private: &Path, public: &Path) -> R<()> {
    let gid = rspamd_gid();
    fsx::ensure_dir(dir, 0o750, Some((0, gid))).map_err(|e| format!("{}: {e}", dir.display()))?;
    // keep the previous key next to it
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for p in [private, public] {
        if p.exists() {
            let _ = std::fs::rename(p, p.with_extension(format!("{}.bak-{stamp}", p.extension().and_then(|e| e.to_str()).unwrap_or(""))));
        }
    }
    let tmp_priv = dir.join(".cockpit-new.private");
    let _ = std::fs::remove_file(&tmp_priv);
    let pub_text = if sys::which("rspamadm").is_some() {
        cmd("rspamadm").args(["dkim_keygen", "-s", SELECTOR, "-d", domain, "-b", "2048", "-k"]).arg(&tmp_priv).ok().await?
    } else {
        cmd("openssl").args(["genrsa", "-out"]).arg(&tmp_priv).arg("2048").ok().await?;
        cmd("openssl").args(["pkey", "-pubout", "-in"]).arg(&tmp_priv).ok().await?
    };
    let key = std::fs::read(&tmp_priv).map_err(|e| format!("the new key: {e}"))?;
    let _ = std::fs::remove_file(&tmp_priv);
    fsx::write_atomic(private, &key, 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
    fsx::write_atomic(public, pub_text.as_bytes(), 0o644, Some((0, gid))).map_err(|e| e.to_string())?;
    Ok(())
}

/// Make rspamd sign `domain` with the key: edit dkim_signing.conf, configtest, reload; restore on failure.
async fn wire_rspamd(domain: &str, private: &Path) -> R<()> {
    let conf = Path::new(DKIM_CONF);
    let old = fsx::read_opt(conf);
    let text = old.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_else(|| NEW_CONF.to_string());
    let new = upsert_domain(&text, domain, &private.to_string_lossy(), SELECTOR);
    if old.as_deref() == Some(new.as_bytes()) {
        return reload_rspamd().await;
    }
    fsx::write_atomic(conf, new.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    if sys::which("rspamadm").is_some() {
        let t = cmd("rspamadm").arg("configtest").output().await?;
        if !t.ok() {
            match &old {
                Some(b) => {
                    let _ = fsx::write_atomic(conf, b, 0o644, Some((0, 0)));
                }
                None => {
                    let _ = fsx::remove_if_exists(conf);
                }
            }
            return Err(format!("rspamd rejected the DKIM settings: {}", t.message()));
        }
    }
    reload_rspamd().await
}

async fn reload_rspamd() -> R<()> {
    if !crate::cmd::is_active("rspamd").await {
        return Ok(());
    }
    if cmd("systemctl").args(["reload", "rspamd"]).output().await.map(|o| o.ok()).unwrap_or(false) {
        return Ok(());
    }
    cmd("systemctl").args(["restart", "rspamd"]).ok().await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\nhkiG9w0BAQEF\n-----END PUBLIC KEY-----\n";
    const RSPAMADM: &str = "default._domainkey IN TXT ( \"v=DKIM1; k=rsa; \"\n\t\"p=MIIBIjANBgkq\"\n\t\"hkiG9w0BAQEF\" ) ;\n";

    #[test]
    fn records() {
        assert_eq!(record_from_pub(PUB_PEM).unwrap(), "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF");
        assert_eq!(record_from_pub(RSPAMADM).unwrap(), "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF");
        assert!(record_from_pub("nothing").is_none());
    }

    #[test]
    fn conf_editing() {
        // aaPanel-like file with two domains and other settings
        let conf = "allow_username_mismatch = true;\n# a { comment\ndomain {\n    example.org {\n        selectors [\n            {\n                path: \"/www/server/dkim/example.org/default.private\";\n                selector: \"default\"\n            }\n        ]\n    }\n    example.net {\n        selectors [ { path: \"/x\"; selector: \"default\" } ]\n    }\n}\nuse_esld = false;\n";
        // replace an existing entry
        let out = upsert_domain(conf, "example.net", "/www/server/dkim/example.net/default.private", "default");
        assert!(out.contains("path: \"/www/server/dkim/example.net/default.private\";"));
        assert!(!out.contains("\"/x\""));
        assert!(out.contains("example.org {"));
        assert!(out.contains("use_esld = false;"));
        assert_eq!(braces(&out).iter().filter(|b| b.1 == '{').count(), braces(&out).iter().filter(|b| b.1 == '}').count());
        // add a new one inside the domain block
        let out2 = upsert_domain(&out, "example.com", "/k/example.com/default.private", "default");
        let dblock = blocks_in(&out2, 0, out2.len()).into_iter().find(|b| b.0 == "domain").unwrap();
        let inner: Vec<String> = blocks_in(&out2, dblock.1 + 1, dblock.2).into_iter().map(|b| b.0).collect();
        assert_eq!(inner, vec!["example.org", "example.net", "example.com"]);
        // idempotent
        assert_eq!(upsert_domain(&out2, "example.com", "/k/example.com/default.private", "default"), out2);
        // no domain block at all
        let fresh = upsert_domain(NEW_CONF, "a.example.org", "/k", "default");
        assert!(fresh.starts_with(NEW_CONF));
        assert!(fresh.contains("domain {\n    a.example.org {"));
    }

    #[test]
    fn cert_text() {
        let t = "subject=CN = example.net\nissuer=CN = example.net\nnotAfter=Jan 30 14:49:34 2027 GMT\n";
        let (s, i, exp, names) = parse_cert_text(t);
        assert_eq!(s, i);
        assert!(exp.is_some());
        assert_eq!(names, vec!["example.net"]);
        let t2 = "subject=CN = mail.example.com\nissuer=C = US, O = Let's Encrypt, CN = R11\nnotAfter=Jan 30 14:49:34 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:mail.example.com, DNS:example.net\n";
        let (s, i, _, names) = parse_cert_text(t2);
        assert_ne!(s, i);
        assert_eq!(names, vec!["mail.example.com", "example.net"]);
    }
}
