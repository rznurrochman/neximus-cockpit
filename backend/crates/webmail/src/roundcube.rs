//! `neximus-webmail import-roundcube --config <config.inc.php>`: identities and contacts from a Roundcube database.
use crate::routes::contacts_import;
use crate::sanitize;
use crate::vcard;
use serde_json::json;
use sqlx::mysql::MySqlConnectOptions;
use sqlx::{ConnectOptions, Connection, Row};
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub struct Dsn {
    pub user: String,
    pub pass: String,
    pub host: String,
    pub port: Option<u16>,
    pub socket: Option<String>,
    pub db: String,
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn config_value(php: &str, key: &str) -> Option<String> {
    let re = regex::Regex::new(&format!(r#"\$config\s*\[\s*['"]{}['"]\s*\]\s*=\s*(['"])(.*?)['"]\s*;"#, regex::escape(key))).ok()?;
    re.captures(php).map(|c| c[2].to_string())
}

/// `mysql://user:pass@host[:port]/db` or `mysql://user:pass@unix(/path/to.sock)/db`.
pub fn parse_dsn(php: &str) -> Option<(Dsn, String)> {
    let dsn = config_value(php, "db_dsnw")?;
    let prefix = config_value(php, "db_prefix").unwrap_or_default();
    let rest = dsn.strip_prefix("mysql://").or_else(|| dsn.strip_prefix("mysqli://"))?;
    let (cred, hostdb) = rest.rsplit_once('@')?;
    let (user, pass) = cred.split_once(':').unwrap_or((cred, ""));
    let (host_part, db) = hostdb.rsplit_once('/')?;
    let db = db.split('?').next().unwrap_or(db).to_string();
    let (host, port, socket) = if let Some(sock) = host_part.strip_prefix("unix(").and_then(|s| s.strip_suffix(')')) {
        ("localhost".to_string(), None, Some(sock.to_string()))
    } else if let Some((h, p)) = host_part.rsplit_once(':') {
        (h.to_string(), p.parse().ok(), None)
    } else {
        (host_part.to_string(), None, None)
    };
    Some((Dsn { user: pct_decode(user), pass: pct_decode(pass), host, port, socket, db: pct_decode(&db) }, prefix))
}

fn valid_ident(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub async fn import(config_php: &Path, state_dir: &Path) -> anyhow::Result<serde_json::Value> {
    let php = std::fs::read_to_string(config_php)?;
    let (dsn, prefix) = parse_dsn(&php).ok_or_else(|| anyhow::anyhow!("db_dsnw not found in {}", config_php.display()))?;
    if !valid_ident(&prefix) {
        anyhow::bail!("unexpected db_prefix");
    }
    let mut opts = MySqlConnectOptions::new().username(&dsn.user).password(&dsn.pass).database(&dsn.db);
    // MariaDB's socket: Debian/Ubuntu and Arch, then RHEL's MariaDB RPMs
    let default_sock = ["/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock"].into_iter().map(Path::new).find(|p| p.exists());
    opts = match (&dsn.socket, dsn.host.as_str()) {
        (Some(s), _) => opts.socket(s),
        (None, "localhost") if default_sock.is_some() => opts.socket(default_sock.unwrap_or(Path::new(""))),
        (None, h) => opts.host(h).port(dsn.port.unwrap_or(3306)),
    };
    let mut my = opts.disable_statement_logging().connect().await?;
    let db = crate::state::open_db(state_dir).await?;

    let users: Vec<(i64, String)> = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT CAST(user_id AS SIGNED), CAST(username AS CHAR) FROM {prefix}users")))
        .fetch_all(&mut my)
        .await?
        .into_iter()
        .map(|r| (r.get::<i64, _>(0), r.get::<String, _>(1).to_lowercase()))
        .collect();
    let (mut identities, mut contacts, mut skipped) = (0usize, 0usize, 0usize);
    for (uid, username) in &users {
        if !crate::compose::valid_email(username) {
            continue;
        }
        let ids = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT CAST(name AS CHAR), CAST(email AS CHAR), CAST(`reply-to` AS CHAR), signature, CAST(html_signature AS SIGNED), CAST(standard AS SIGNED) FROM {prefix}identities WHERE user_id = ? AND del = 0 ORDER BY standard DESC, identity_id"
        )))
        .bind(uid)
        .fetch_all(&mut my)
        .await?;
        for r in ids {
            let email: String = r.try_get::<String, _>(1).unwrap_or_default().to_lowercase();
            if email != *username {
                skipped += 1;
                continue;
            }
            let name: String = r.try_get(0).unwrap_or_default();
            let reply_to: Option<String> = r.try_get::<String, _>(2).ok().map(|s| s.trim().to_string()).filter(|s| crate::compose::valid_email(s));
            let sig: String = r.try_get::<Option<String>, _>(3).ok().flatten().unwrap_or_default();
            let html: i64 = r.try_get::<i64, _>(4).or_else(|_| r.try_get::<i8, _>(4).map(i64::from)).unwrap_or(0);
            let standard: i64 = r.try_get::<i64, _>(5).or_else(|_| r.try_get::<i8, _>(5).map(i64::from)).unwrap_or(0);
            let sig_html = if html != 0 { sanitize::sanitize_user_html(&sig) } else { sanitize::escape(&sig).replace('\n', "<br>") };
            let exists: Option<(i64,)> = sqlx::query_as("SELECT id FROM identities WHERE owner = ? AND name = ?").bind(username).bind(&name).fetch_optional(&db).await?;
            if exists.is_some() {
                skipped += 1;
                continue;
            }
            let has_any: (i64,) = sqlx::query_as("SELECT count(*) FROM identities WHERE owner = ?").bind(username).fetch_one(&db).await?;
            let id = sqlx::query("INSERT INTO identities (owner, name, reply_to, signature_html, is_default) VALUES (?, ?, ?, ?, 0)")
                .bind(username)
                .bind(&name)
                .bind(reply_to)
                .bind(sig_html)
                .execute(&db)
                .await?
                .last_insert_rowid();
            if standard != 0 || has_any.0 == 0 {
                sqlx::query("UPDATE identities SET is_default = (id = ?) WHERE owner = ?").bind(id).bind(username).execute(&db).await?;
            }
            identities += 1;
        }
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT CAST(name AS CHAR), CAST(email AS CHAR), CAST(firstname AS CHAR), CAST(surname AS CHAR), vcard FROM {prefix}contacts WHERE user_id = ? AND del = 0"
        )))
        .bind(uid)
        .fetch_all(&mut my)
        .await?;
        let mut cards = Vec::new();
        for r in rows {
            let vc: Option<String> = r.try_get(4).ok().flatten();
            let mut card = vc.as_deref().map(vcard::parse).and_then(|v| v.into_iter().next()).unwrap_or_default();
            let name: String = r.try_get(0).unwrap_or_default();
            let first: String = r.try_get(2).unwrap_or_default();
            let last: String = r.try_get(3).unwrap_or_default();
            if card.name.trim().is_empty() {
                card.name = if name.trim().is_empty() { format!("{first} {last}").trim().to_string() } else { name };
            }
            let emails: String = r.try_get(1).unwrap_or_default();
            for e in emails.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                if !card.emails.iter().any(|x| x.eq_ignore_ascii_case(e)) {
                    card.emails.push(e.to_string());
                }
            }
            cards.push(card);
        }
        let (imported, sk) = contacts_import(&db, username, &cards).await?;
        contacts += imported;
        skipped += sk;
    }
    my.close().await?;
    db.close().await;
    Ok(json!({"users": users.len(), "identities": identities, "contacts": contacts, "skipped": skipped}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsn() {
        let php = "<?php\n$config = [];\n$config['db_dsnw'] = 'mysql://sql_webma:p%40ss:w@localhost/sql_webma_db';\n$config[\"db_prefix\"] = \"rc_\";\n$config['des_key'] = 'x';\n";
        let (d, prefix) = parse_dsn(php).unwrap();
        assert_eq!(d.user, "sql_webma");
        assert_eq!(d.pass, "p@ss:w");
        assert_eq!(d.host, "localhost");
        assert_eq!(d.db, "sql_webma_db");
        assert_eq!(prefix, "rc_");
        let (d, _) = parse_dsn("$config['db_dsnw'] = 'mysql://u:p@127.0.0.1:3307/rc';").unwrap();
        assert_eq!((d.host.as_str(), d.port), ("127.0.0.1", Some(3307)));
        let (d, prefix) = parse_dsn("$config['db_dsnw'] = 'mysql://u:p@unix(/run/mysqld/mysqld.sock)/rc';").unwrap();
        assert_eq!(d.socket.as_deref(), Some("/run/mysqld/mysqld.sock"));
        assert_eq!(prefix, "");
        assert!(parse_dsn("$config['db_dsnw'] = 'sqlite:////var/rc.db';").is_none());
    }
}
