//! Mail on aaPanel's mail_sys layout: postfix and dovecot read domains, mailboxes and aliases from a SQLite file
//! (postfixadmin.db); mail lives in <vmail>/<domain>/<local>/ owned by the vmail user. Passwords: MD5-CRYPT
//! ($1$, dovecot's default_pass_scheme there), made by `openssl passwd -1 -stdin`.
use crate::cmd::cmd;
use crate::config;
use crate::fsx;
use crate::sys::R;
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Row};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MB: i64 = 1024 * 1024;

async fn db() -> R<SqliteConnection> {
    let cfg = config::load();
    if !Path::new(&cfg.mail_db).exists() {
        return Err(format!("No mail server database at {} (mail_db in {}).", cfg.mail_db, config::FILE));
    }
    let opts = SqliteConnectOptions::new().filename(&cfg.mail_db).create_if_missing(false).busy_timeout(std::time::Duration::from_secs(5));
    SqliteConnection::connect_with(&opts).await.map_err(|e| format!("Mail database: {e}"))
}

fn e(err: sqlx::Error) -> String {
    format!("Mail database: {err}")
}

/// vmail uid/gid: from dovecot's user_query ("150 AS uid, 8 AS gid"), else the owner of the vmail folder.
pub fn parse_vmail_ids(sql_conf: &str) -> Option<(u32, u32)> {
    let low = sql_conf.to_ascii_lowercase();
    let find = |key: &str| -> Option<u32> {
        let i = low.find(key)?;
        let before = low[..i].trim_end();
        let num: String = before.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
        num.parse().ok()
    };
    Some((find(" as uid")?, find(" as gid")?))
}

fn vmail_ids() -> (u32, u32) {
    let conf = std::fs::read_to_string("/etc/dovecot/dovecot-sql.conf.ext").unwrap_or_default();
    if let Some(ids) = parse_vmail_ids(&conf) {
        return ids;
    }
    let dir = config::load().vmail_dir;
    std::fs::metadata(dir).map(|m| (m.uid(), m.gid())).unwrap_or((150, 8))
}

fn maildir_path(domain: &str, local: &str) -> PathBuf {
    Path::new(&config::load().vmail_dir).join(domain).join(local)
}

pub async fn overview() -> R<Value> {
    let cfg = config::load();
    if !Path::new(&cfg.mail_db).exists() {
        return Ok(json!({ "installed": false, "domains": [], "mailboxes": [], "aliases": [] }));
    }
    let mut c = db().await?;
    let domains = sqlx::query(
        "SELECT d.domain, d.active, d.quota, d.mailbox_quota, \
         (SELECT COUNT(*) FROM mailbox m WHERE m.domain = d.domain) AS mailboxes, \
         (SELECT COUNT(*) FROM alias a WHERE a.domain = d.domain) AS aliases FROM domain d ORDER BY d.domain",
    )
    .fetch_all(&mut c)
    .await
    .map_err(e)?
    .into_iter()
    .map(|r| {
        json!({
            "domain": r.get::<String, _>("domain"),
            "active": r.get::<i64, _>("active") != 0,
            "quota_mb": r.get::<i64, _>("quota") / MB,
            "mailbox_quota_mb": r.get::<i64, _>("mailbox_quota") / MB,
            "mailboxes": r.get::<i64, _>("mailboxes"),
            "aliases": r.get::<i64, _>("aliases"),
        })
    })
    .collect::<Vec<_>>();
    let mailboxes = sqlx::query("SELECT username, full_name, quota, active, domain FROM mailbox ORDER BY username")
        .fetch_all(&mut c)
        .await
        .map_err(e)?
        .into_iter()
        .map(|r| {
            let addr: String = r.get("username");
            let (local, domain) = addr.split_once('@').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or_default();
            let used = dir_size(&maildir_path(&domain, &local));
            json!({
                "address": addr,
                "full_name": r.get::<String, _>("full_name"),
                "quota_mb": r.get::<i64, _>("quota") / MB,
                "active": r.get::<i64, _>("active") != 0,
                "domain": r.get::<String, _>("domain"),
                "used_bytes": used,
            })
        })
        .collect::<Vec<_>>();
    let aliases = sqlx::query("SELECT address, goto, active, domain FROM alias ORDER BY address")
        .fetch_all(&mut c)
        .await
        .map_err(e)?
        .into_iter()
        .map(|r| {
            let goto: String = r.get("goto");
            json!({
                "address": r.get::<String, _>("address"),
                "goto": goto.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
                "active": r.get::<i64, _>("active") != 0,
                "domain": r.get::<String, _>("domain"),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "installed": true, "domains": domains, "mailboxes": mailboxes, "aliases": aliases }))
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for en in rd.flatten() {
            seen += 1;
            if seen > 200_000 {
                return total;
            }
            if let Ok(m) = en.metadata() {
                if m.is_dir() {
                    stack.push(en.path());
                } else {
                    total += m.len();
                }
            }
        }
    }
    total
}

pub async fn domain_upsert(domain: &str, active: bool, mailbox_quota_mb: u64, quota_mb: u64) -> R<Value> {
    let mut c = db().await?;
    sqlx::query(
        "INSERT INTO domain (domain, a_record, mailboxes, mailbox_quota, quota, rate_limit, created, active) \
         VALUES (?, '', 50, ?, ?, 12, datetime('now','localtime'), ?) \
         ON CONFLICT(domain) DO UPDATE SET mailbox_quota = excluded.mailbox_quota, quota = excluded.quota, active = excluded.active",
    )
    .bind(domain)
    .bind(mailbox_quota_mb as i64 * MB)
    .bind(quota_mb as i64 * MB)
    .bind(active as i64)
    .execute(&mut c)
    .await
    .map_err(e)?;
    Ok(json!({ "domain": domain }))
}

pub async fn domain_delete(domain: &str) -> R<Value> {
    let mut c = db().await?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mailbox WHERE domain = ?").bind(domain).fetch_one(&mut c).await.map_err(e)?;
    if n > 0 {
        return Err(format!("{domain} still has {n} mailbox(es); delete them first."));
    }
    sqlx::query("DELETE FROM alias WHERE domain = ?").bind(domain).execute(&mut c).await.map_err(e)?;
    sqlx::query("DELETE FROM alias_domain WHERE alias_domain = ? OR target_domain = ?").bind(domain).bind(domain).execute(&mut c).await.map_err(e)?;
    sqlx::query("DELETE FROM domain WHERE domain = ?").bind(domain).execute(&mut c).await.map_err(e)?;
    Ok(json!({ "deleted": domain }))
}

async fn md5_crypt(password: &str) -> R<String> {
    let h = cmd("openssl").args(["passwd", "-1", "-stdin"]).stdin(format!("{password}\n")).ok().await?;
    let h = h.trim().to_string();
    cockpit_proto::validate::crypt_hash(&h)?;
    Ok(h)
}

async fn domain_exists(c: &mut SqliteConnection, domain: &str) -> R<()> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM domain WHERE domain = ?").bind(domain).fetch_one(&mut *c).await.map_err(e)?;
    if n == 0 {
        return Err(format!("The mail domain {domain} does not exist."));
    }
    Ok(())
}

pub async fn mailbox_upsert(address: &str, password: Option<&str>, full_name: &str, quota_mb: u64, active: bool) -> R<Value> {
    let address = address.to_ascii_lowercase();
    let (local, domain) = address.split_once('@').ok_or("Invalid address.")?;
    let mut c = db().await?;
    domain_exists(&mut c, domain).await?;
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mailbox WHERE username = ?").bind(&address).fetch_one(&mut c).await.map_err(e)?;
    let hash = match password {
        Some(p) => Some(md5_crypt(p).await?),
        None => None,
    };
    if exists == 0 {
        let hash = hash.ok_or("A new mailbox needs a password.")?;
        sqlx::query(
            "INSERT INTO mailbox (username, password, password_encode, full_name, is_admin, maildir, quota, local_part, domain, created, modified, active, quota_active) \
             VALUES (?, ?, '', ?, 0, ?, ?, ?, ?, datetime('now','localtime'), datetime('now','localtime'), ?, 1)",
        )
        .bind(&address)
        .bind(&hash)
        .bind(full_name)
        .bind(format!("{domain}/{local}/"))
        .bind(quota_mb as i64 * MB)
        .bind(local)
        .bind(domain)
        .bind(active as i64)
        .execute(&mut c)
        .await
        .map_err(e)?;
        let (uid, gid) = vmail_ids();
        let d = maildir_path(domain, local);
        if let Some(parent) = d.parent() {
            fsx::ensure_dir(parent, 0o700, Some((uid, gid))).map_err(|er| er.to_string())?;
        }
        fsx::ensure_dir(&d, 0o700, Some((uid, gid))).map_err(|er| er.to_string())?;
    } else {
        sqlx::query("UPDATE mailbox SET full_name = ?, quota = ?, active = ?, modified = datetime('now','localtime') WHERE username = ?")
            .bind(full_name)
            .bind(quota_mb as i64 * MB)
            .bind(active as i64)
            .bind(&address)
            .execute(&mut c)
            .await
            .map_err(e)?;
        if let Some(h) = hash {
            sqlx::query("UPDATE mailbox SET password = ?, password_encode = '' WHERE username = ?").bind(h).bind(&address).execute(&mut c).await.map_err(e)?;
        }
    }
    Ok(json!({ "address": address }))
}

pub async fn mailbox_delete(address: &str, remove_mail: bool) -> R<Value> {
    let address = address.to_ascii_lowercase();
    let (local, domain) = address.split_once('@').ok_or("Invalid address.")?;
    let mut c = db().await?;
    sqlx::query("DELETE FROM mailbox WHERE username = ?").bind(&address).execute(&mut c).await.map_err(e)?;
    if remove_mail {
        let d = maildir_path(domain, local);
        if std::fs::symlink_metadata(&d).map(|m| m.is_dir()).unwrap_or(false) {
            std::fs::remove_dir_all(&d).map_err(|er| er.to_string())?;
        }
    }
    Ok(json!({ "deleted": address }))
}

pub async fn alias_upsert(address: &str, goto: &[String], active: bool) -> R<Value> {
    let address = address.to_ascii_lowercase();
    let (_, domain) = address.split_once('@').ok_or("Invalid address.")?;
    let mut c = db().await?;
    domain_exists(&mut c, domain).await?;
    let goto = goto.iter().map(|g| g.to_ascii_lowercase()).collect::<Vec<_>>().join(",");
    sqlx::query(
        "INSERT INTO alias (address, goto, domain, created, modified, active) VALUES (?, ?, ?, datetime('now','localtime'), datetime('now','localtime'), ?) \
         ON CONFLICT(address) DO UPDATE SET goto = excluded.goto, active = excluded.active, modified = excluded.modified",
    )
    .bind(&address)
    .bind(&goto)
    .bind(domain)
    .bind(active as i64)
    .execute(&mut c)
    .await
    .map_err(e)?;
    Ok(json!({ "address": address }))
}

pub async fn alias_delete(address: &str) -> R<Value> {
    let mut c = db().await?;
    sqlx::query("DELETE FROM alias WHERE address = ?").bind(address.to_ascii_lowercase()).execute(&mut c).await.map_err(e)?;
    Ok(json!({ "deleted": address }))
}

pub async fn set_cert(cert: &str, letsencrypt: bool) -> R<Value> {
    let (c, k) = cockpit_proto::paths::cert_paths(cert, letsencrypt);
    if !Path::new(&c).exists() || !Path::new(&k).exists() {
        return Err(format!("The certificate \"{cert}\" is not on the server."));
    }
    cmd("postconf").arg("-e").arg(format!("smtpd_tls_cert_file={c}")).arg(format!("smtpd_tls_key_file={k}")).ok().await?;
    let drop_in = Path::new("/etc/dovecot/conf.d/99-cockpit-ssl.conf");
    let old = fsx::read_opt(drop_in);
    fsx::write_atomic(drop_in, format!("# Managed by Neximus Cockpit\nssl_cert = <{c}\nssl_key = <{k}\n").as_bytes(), 0o644, Some((0, 0))).map_err(|er| er.to_string())?;
    let t = cmd("doveconf").arg("-n").output().await?;
    if !t.ok() {
        match old {
            Some(b) => {
                let _ = fsx::write_atomic(drop_in, &b, 0o644, Some((0, 0)));
            }
            None => {
                let _ = fsx::remove_if_exists(drop_in);
            }
        }
        return Err(format!("dovecot rejected the certificate settings: {}", t.message()));
    }
    cmd("systemctl").args(["reload", "postfix"]).ok().await?;
    cmd("systemctl").args(["reload", "dovecot"]).ok().await?;
    Ok(json!({ "cert": cert }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmail_ids_from_dovecot() {
        let q = "user_query = SELECT '/www/vmail/%d/%n' as home, 'maildir:/www/vmail/%d/%n' as mail, 150 AS uid, 8 AS gid, 'maildir:storage=' || quota AS quota FROM mailbox";
        assert_eq!(parse_vmail_ids(q), Some((150, 8)));
        assert_eq!(parse_vmail_ids("nothing"), None);
    }
}
