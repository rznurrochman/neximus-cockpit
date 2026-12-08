//! Certificates: Let's Encrypt through certbot (cert names "cockpit-<name>"), imported ones in /etc/neximus/ssl.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::{paths, Challenge};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct CertbotCert {
    pub name: String,
    pub domains: Vec<String>,
    pub expires_at: Option<i64>,
}

/// Output of `certbot certificates`.
pub fn parse_certbot(text: &str) -> Vec<CertbotCert> {
    let mut out: Vec<CertbotCert> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(n) = t.strip_prefix("Certificate Name:") {
            out.push(CertbotCert { name: n.trim().to_string(), domains: vec![], expires_at: None });
        } else if let Some(d) = t.strip_prefix("Domains:") {
            if let Some(c) = out.last_mut() {
                c.domains = d.split_whitespace().map(String::from).collect();
            }
        } else if let Some(e) = t.strip_prefix("Expiry Date:") {
            if let Some(c) = out.last_mut() {
                let date = e.trim().split(" (").next().unwrap_or("");
                c.expires_at = sys::parse_iso_date(date);
            }
        }
    }
    out
}

/// notAfter and SAN DNS names of a PEM certificate.
pub async fn inspect(cert: &Path) -> R<(Option<i64>, Vec<String>)> {
    let o = cmd("openssl").args(["x509", "-noout", "-enddate", "-ext", "subjectAltName", "-in"]).arg(cert).output().await?;
    if !o.ok() {
        return Err(format!("Not a valid certificate: {}", o.message()));
    }
    Ok(parse_x509_text(&o.stdout))
}

pub fn parse_x509_text(text: &str) -> (Option<i64>, Vec<String>) {
    let mut exp = None;
    let mut names = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if let Some(d) = t.strip_prefix("notAfter=") {
            exp = sys::parse_openssl_date(d);
        } else if t.contains("DNS:") {
            for part in t.split(',') {
                if let Some(n) = part.trim().strip_prefix("DNS:") {
                    names.push(n.trim().to_string());
                }
            }
        }
    }
    (exp, names)
}

fn le_dir(name: &str) -> PathBuf {
    Path::new("/etc/letsencrypt/live").join(format!("{}{name}", paths::CERTBOT_PREFIX))
}

pub async fn issue(name: &str, domains: &[String], email: &str, challenge: &Challenge, force: bool, log: &Log) -> R<Value> {
    if sys::which("certbot").is_none() {
        return Err("certbot is not installed (System → Packages → Certbot).".into());
    }
    let cert_name = format!("{}{name}", paths::CERTBOT_PREFIX);
    // recreate: a new certificate now, even when the current one is not due (and with a changed domain list)
    let when = if force { "--force-renewal" } else { "--keep-until-expiring" };
    let mut args: Vec<String> = ["certonly", "--non-interactive", "--agree-tos", when, "--expand", "--email", email, "--cert-name", &cert_name]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut temp_conf: Option<PathBuf> = None;
    let mut cred: Option<PathBuf> = None;
    match challenge {
        Challenge::Http01 => {
            if !is_active("nginx").await {
                return Err("nginx must be running for the HTTP challenge.".into());
            }
            // a server block answering the challenge for names no site serves yet (loaded last: real sites win)
            let ctx = web::detect_ctx().await;
            let p = Path::new(paths::NGINX_SITES).join(format!("zz-acme-{name}.conf"));
            let v6 = if ctx.ipv6 { "    listen [::]:80;\n" } else { "" };
            let text = format!(
                "{}\nserver {{\n    listen 80;\n{v6}    server_name {};\n    include {}/acme.conf;\n    location / {{ return 404; }}\n}}\n",
                cockpit_proto::render::MARK,
                domains.join(" "),
                paths::NGINX_SNIPPETS
            );
            {
                let _g = web::LOCK.lock().await;
                web::nginx_apply(vec![(p.clone(), Some(text))]).await?;
            }
            temp_conf = Some(p);
            args.extend(["--webroot".into(), "-w".into(), paths::ACME_ROOT.into()]);
        }
        Challenge::Dns01Cloudflare { token } => {
            let p = PathBuf::from(format!("/etc/letsencrypt/.cockpit-cf-{name}-{}.ini", std::process::id()));
            fsx::write_atomic(&p, format!("dns_cloudflare_api_token = {token}\n").as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
            cred = Some(p.clone());
            args.extend(["--dns-cloudflare".into(), "--dns-cloudflare-credentials".into(), p.to_string_lossy().into_owned(), "--dns-cloudflare-propagation-seconds".into(), "30".into()]);
        }
    }
    for d in domains {
        args.push("-d".into());
        args.push(d.clone());
    }
    log.line(format!("certbot: requesting a certificate for {}", domains.join(", ")));
    let result = cmd("certbot").args(&args).timeout(900).stream(log).await;
    if let Some(p) = cred {
        let _ = fsx::remove_if_exists(&p);
    }
    if let Some(p) = temp_conf {
        let _g = web::LOCK.lock().await;
        let _ = web::nginx_apply(vec![(p, None)]).await;
    }
    let code = result?;
    if code != 0 {
        return Err("certbot could not get the certificate (see the log above).".into());
    }
    let (exp, names) = inspect(&le_dir(name).join("fullchain.pem")).await?;
    Ok(json!({ "name": name, "expires_at": exp, "domains": names, "kind": "letsencrypt" }))
}

pub async fn renew(name: &str, log: &Log) -> R<Value> {
    if !le_dir(name).exists() {
        return Err("Only Let's Encrypt certificates can be renewed; import a new file for this one.".into());
    }
    let cert_name = format!("{}{name}", paths::CERTBOT_PREFIX);
    cmd("certbot").args(["renew", "--non-interactive", "--force-renewal", "--cert-name", &cert_name]).timeout(900).stream_ok(log).await?;
    {
        let _g = web::LOCK.lock().await;
        web::nginx_apply(vec![]).await?;
    }
    let (exp, names) = inspect(&le_dir(name).join("fullchain.pem")).await?;
    Ok(json!({ "name": name, "expires_at": exp, "domains": names }))
}

pub async fn import(name: &str, cert_pem: &str, key_pem: &str) -> R<Value> {
    let dir = Path::new(paths::CERT_DIR).join(name);
    let staging = Path::new(paths::CERT_DIR).join(format!(".import-{name}-{}", std::process::id()));
    fsx::ensure_dir(&staging, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    let (c, k) = (staging.join("fullchain.pem"), staging.join("privkey.pem"));
    let res: R<Value> = async {
        fsx::write_atomic(&c, cert_pem.trim().as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
        fsx::write_atomic(&k, key_pem.trim().as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
        let a = cmd("openssl").args(["x509", "-noout", "-pubkey", "-in"]).arg(&c).ok().await.map_err(|e| format!("The certificate is not valid: {e}"))?;
        let b = cmd("openssl").args(["pkey", "-pubout", "-in"]).arg(&k).ok().await.map_err(|e| format!("The private key is not valid: {e}"))?;
        if a.trim() != b.trim() {
            return Err("The private key does not belong to this certificate.".into());
        }
        let (exp, names) = inspect(&c).await?;
        fsx::ensure_dir(&dir, 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
        fsx::write_atomic(&dir.join("fullchain.pem"), format!("{}\n", cert_pem.trim()).as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
        fsx::write_atomic(&dir.join("privkey.pem"), format!("{}\n", key_pem.trim()).as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
        Ok(json!({ "name": name, "expires_at": exp, "domains": names, "kind": "custom" }))
    }
    .await;
    let _ = std::fs::remove_dir_all(&staging);
    let v = res?;
    // nginx re-reads certificates on reload
    let _g = web::LOCK.lock().await;
    web::nginx_apply(vec![]).await?;
    Ok(v)
}

pub async fn remove(name: &str) -> R<Value> {
    if le_dir(name).exists() {
        let cert_name = format!("{}{name}", paths::CERTBOT_PREFIX);
        cmd("certbot").args(["delete", "--non-interactive", "--cert-name", &cert_name]).ok().await?;
    }
    let dir = Path::new(paths::CERT_DIR).join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(json!({ "removed": name }))
}

pub async fn list() -> R<Value> {
    let mut out = Vec::new();
    if sys::which("certbot").is_some() {
        let o = cmd("certbot").arg("certificates").timeout(120).output().await?;
        for c in parse_certbot(&o.stdout) {
            if let Some(n) = c.name.strip_prefix(paths::CERTBOT_PREFIX) {
                out.push(json!({ "name": n, "domains": c.domains, "expires_at": c.expires_at, "kind": "letsencrypt" }));
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(paths::CERT_DIR) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n == "panel" || n.starts_with('.') || cockpit_proto::validate::slug(&n).is_err() {
                continue;
            }
            let f = e.path().join("fullchain.pem");
            if let Ok((exp, names)) = inspect(&f).await {
                out.push(json!({ "name": n, "domains": names, "expires_at": exp, "kind": "custom" }));
            }
        }
    }
    Ok(json!(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certbot_output() {
        let text = "Saving debug log\n\n- - - -\nFound the following certs:\n  Certificate Name: cockpit-blog\n    Serial Number: 4a\n    Key Type: ECDSA\n    Domains: blog.example.com www.blog.example.com\n    Expiry Date: 2027-01-30 14:49:34+00:00 (VALID: 57 days)\n    Certificate Path: /etc/letsencrypt/live/cockpit-blog/fullchain.pem\n  Certificate Name: other\n    Domains: x.example.com\n    Expiry Date: 2026-01-01 00:00:00+00:00 (INVALID: EXPIRED)\n";
        let c = parse_certbot(text);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "cockpit-blog");
        assert_eq!(c[0].domains, vec!["blog.example.com", "www.blog.example.com"]);
        assert_eq!(c[0].expires_at, Some(1801320574));
        assert_eq!(c[1].domains, vec!["x.example.com"]);
    }

    #[test]
    fn x509_text() {
        let (e, n) = parse_x509_text("notAfter=Jan 30 14:49:34 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:a.example.com, DNS:*.example.com\n");
        assert_eq!(e, Some(1801320574));
        assert_eq!(n, vec!["a.example.com", "*.example.com"]);
    }
}
