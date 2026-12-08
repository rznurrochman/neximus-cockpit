//! aaPanel inventory import: `neximus import --file inventory.json --owner <user>` (run as the neximus user by
//! scripts/migrate-aapanel.sh). Registers what the inventory describes in the panel database and writes the
//! nginx / PHP-FPM / FTP / cron files through the agent.
//!
//! The script copies the data first (site files to /var/www/users/<owner>/sites/<slug>/, certificate PEMs to
//! /var/lib/neximus/migration/certs/<name>/); this module only reads those copies.
//!
//! Environment:
//! - `COCKPIT_IMPORT_SECRETS`: JSON file with database passwords and FTP hashes (0600, removed by the script after
//!   the cutover). Without it, database users get no stored password and FTP accounts are skipped.
//! - `COCKPIT_IMPORT_CERTS`: folder of the copied certificates (default /var/lib/neximus/migration/certs).
//! - `COCKPIT_IMPORT_NO_APPLY=1`: register only, do not write nginx/PHP files (before the cutover, while aaPanel's
//!   nginx still runs and the distro nginx is not installed yet). Running the import again without it applies
//!   every imported site and proxy; rows that exist already are kept (idempotent).
use crate::error::AppError;
use crate::state::AppState;
use crate::util::{self, now};
use cockpit_proto::spec::{PhpSettings, Preset, ProxySpec, Scheme, SiteKind, SiteSpec, Tls};
use cockpit_proto::{validate, Op};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------- inventory (written by scripts/lib/inventory.py)

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub version: u32,
    pub generated_at: i64,
    pub source: Source,
    pub sites: Vec<InvSite>,
    pub certs: Vec<InvCert>,
    pub databases: Vec<InvDatabase>,
    pub ftp: Vec<InvFtp>,
    pub cron: Vec<InvCron>,
    pub stacks: Vec<InvStack>,
    pub mail: InvMail,
    pub panel_sites_without_vhost: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Source {
    pub hostname: String,
    pub aapanel_version: Option<String>,
    /// the panel the inventory comes from: aapanel (default), 1panel, cpanel, plesk
    pub panel: Option<String>,
}

/// Values of the `source` column for imported rows.
pub const SOURCES: &[&str] = &["aapanel", "1panel", "cpanel", "plesk"];

impl Inventory {
    /// `source` of the rows this import creates (aaPanel when the inventory does not say).
    pub fn source_label(&self) -> anyhow::Result<&'static str> {
        let p = self.source.panel.as_deref().unwrap_or("aapanel");
        SOURCES.iter().copied().find(|s| *s == p).ok_or_else(|| anyhow::anyhow!("Unknown source panel \"{p}\" (expected one of {}).", SOURCES.join(", ")))
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvSite {
    pub name: String,
    pub slug: String,
    pub domains: Vec<String>,
    /// "static" | "php" | "proxy"
    pub kind: String,
    pub root: Option<String>,
    pub base_dir: Option<String>,
    pub web_root: String,
    pub php_version: Option<String>,
    pub proxy: Option<InvProxy>,
    /// folder name in aaPanel's vhost/cert
    pub cert: Option<String>,
    pub ssl: bool,
    pub force_https: bool,
    pub hsts: bool,
    pub http2: bool,
    pub client_max_body_mb: Option<u32>,
    pub rewrite: String,
    pub enabled: bool,
    pub files: InvFiles,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvProxy {
    pub scheme: String,
    pub host: String,
    pub port: u32,
    pub websocket: bool,
    /// proxy_buffering / proxy_request_buffering off in the aaPanel vhost
    #[serde(default)]
    pub streaming: bool,
    /// proxy_read_timeout in seconds when the vhost set one
    #[serde(default)]
    pub read_timeout: Option<u32>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvFiles {
    pub size_mb: Option<u64>,
    pub markers: Vec<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvCert {
    pub name: String,
    pub slug: String,
    pub domains: Vec<String>,
    pub not_after: Option<i64>,
    pub expired: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvDatabase {
    pub name: String,
    pub engine: String,
    pub username: Option<String>,
    pub note: String,
    pub in_panel: bool,
    pub remote: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvFtp {
    pub login: String,
    pub path: Option<String>,
    pub enabled: bool,
    pub note: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvCron {
    pub name: String,
    pub schedule: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub command: String,
    pub enabled: bool,
    pub aapanel_internal: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvStack {
    pub name: String,
    pub dir: String,
    pub compose_file: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvMail {
    pub installed: bool,
    pub domains: Vec<InvMailDomain>,
    /// mailboxes to create on THIS server's mail system (cPanel/Plesk migrations; empty for aaPanel in-place, where
    /// postfix/dovecot keep their own database). New ones get a random password, reported in `mail_passwords`.
    pub mailboxes: Vec<InvMailbox>,
    pub aliases: Vec<InvAlias>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvMailbox {
    pub address: String,
    pub full_name: String,
    /// 0 = no quota
    pub quota_mb: u64,
    pub active: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvAlias {
    pub address: String,
    pub goto: Vec<String>,
    pub active: bool,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct InvMailDomain {
    pub domain: String,
}

/// The secrets part of the inventory (separate 0600 file).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Secrets {
    pub databases: HashMap<String, DbSecret>,
    pub ftp: HashMap<String, FtpSecret>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DbSecret {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct FtpSecret {
    pub hash: Option<String>,
    pub password: Option<String>,
}

// ---------------------------------------------------------------- report

#[derive(Debug, Default, Serialize)]
pub struct Report {
    /// passwords of the mailboxes this run created (the script moves them to a root-only file)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub mail_passwords: BTreeMap<String, String>,
    pub dry_run: bool,
    pub owner: String,
    pub applied: bool,
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct Item {
    pub kind: &'static str,
    pub name: String,
    /// created | exists | skipped | applied | error | would-create
    pub action: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl Report {
    fn add(&mut self, kind: &'static str, name: &str, action: &'static str, detail: impl Into<String>) {
        *self.counts.entry(format!("{kind}.{action}")).or_default() += 1;
        self.items.push(Item { kind, name: name.to_string(), action, detail: detail.into() });
    }
    fn warn(&mut self, w: impl Into<String>) {
        self.warnings.push(w.into());
    }
}

// ---------------------------------------------------------------- pure mapping (tested)

/// Framework guess from the files aaPanel's site folder holds ("parent:" = the folder above the web root).
pub fn detect_preset(markers: &[String]) -> Preset {
    let has = |m: &str| markers.iter().any(|x| x == m || x.strip_prefix("parent:") == Some(m));
    if has("wp-config.php") {
        Preset::Wordpress
    } else if has("artisan") {
        Preset::Laravel
    } else if has("core/lib/Drupal.php") {
        Preset::Drupal
    } else if has("configuration.php") {
        Preset::Joomla
    } else if has("system/core/CodeIgniter.php") {
        Preset::Codeigniter
    } else {
        Preset::None
    }
}

/// The slug of an inventory item: the script's, when it is valid, else computed the same way.
pub fn slug_of(slug: &str, name: &str) -> Option<String> {
    let s = if validate::slug(slug).is_ok() { slug.to_string() } else { util::slugify(name) };
    validate::slug(&s).ok().map(|_| s)
}

/// Valid, cleaned domains; the invalid ones are returned apart.
pub fn split_domains(list: &[String]) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for d in util::clean_domains(list) {
        if validate::domain(&d).is_ok() {
            ok.push(d);
        } else {
            bad.push(d);
        }
    }
    (ok, bad)
}

/// Website spec of an imported static/PHP site.
pub fn site_spec(s: &InvSite, id: i64, slug: &str, owner: &str, tls: Tls) -> SiteSpec {
    let php = s.kind == "php" && s.php_version.is_some();
    let rewrite = if cockpit_proto::rewrite::check(&s.rewrite).is_ok() { s.rewrite.clone() } else { String::new() };
    SiteSpec {
        id,
        name: slug.to_string(),
        owner: owner.to_string(),
        kind: if php { SiteKind::Php } else { SiteKind::Static },
        domains: split_domains(&s.domains).0,
        web_root: validate::clean_rel(&s.web_root),
        php_version: if php { s.php_version.clone() } else { None },
        preset: detect_preset(&s.files.markers),
        php: PhpSettings::default(),
        tls,
        rewrite,
        enabled: s.enabled,
        client_max_body_mb: s.client_max_body_mb,
        waf: Default::default(),
        engine: Default::default(),
        lscache: false,
        hardening: Default::default(),
        app: None,
    }
}

/// Proxy spec of an imported reverse proxy.
pub fn proxy_spec(s: &InvSite, id: i64, slug: &str, owner: &str, tls: Tls) -> Option<ProxySpec> {
    let p = s.proxy.as_ref()?;
    Some(ProxySpec {
        id,
        name: slug.to_string(),
        owner: owner.to_string(),
        domains: split_domains(&s.domains).0,
        scheme: if p.scheme == "https" { Scheme::Https } else { Scheme::Http },
        host: p.host.clone(),
        port: p.port,
        websocket: p.websocket,
        tls,
        client_max_body_mb: s.client_max_body_mb,
        block_exploits: false,
        enabled: s.enabled,
        waf: Default::default(),
        streaming: p.streaming,
        read_timeout: p.read_timeout,
    })
}

/// FTP home relative to the owner's home: a path inside an imported site's folder maps into the new site
/// folder; anything else lands at the home itself.
pub fn ftp_dir(path: &str, sites: &[(String, String)]) -> Option<String> {
    let path = path.trim_end_matches('/');
    for (base, slug) in sites {
        let base = base.trim_end_matches('/');
        if base.is_empty() {
            continue;
        }
        if path == base {
            return Some(format!("sites/{slug}"));
        }
        if let Some(rest) = path.strip_prefix(&format!("{base}/")) {
            return Some(format!("sites/{slug}/{rest}"));
        }
    }
    None
}

// ---------------------------------------------------------------- run

fn agent_err(e: AppError) -> anyhow::Error {
    anyhow::anyhow!(e.message)
}

struct Owner {
    id: i64,
    username: String,
    linux_ready: bool,
}

pub async fn run(state: &AppState, owner: &str, inv: Inventory, dry_run: bool) -> anyhow::Result<Report> {
    let no_apply = std::env::var("COCKPIT_IMPORT_NO_APPLY").is_ok_and(|v| v == "1");
    let certs_dir = PathBuf::from(std::env::var("COCKPIT_IMPORT_CERTS").unwrap_or_else(|_| "/var/lib/neximus/migration/certs".into()));
    let secrets: Secrets = match std::env::var("COCKPIT_IMPORT_SECRETS") {
        Ok(p) if !p.is_empty() => serde_json::from_str(&std::fs::read_to_string(&p)?)?,
        _ => Secrets::default(),
    };
    let mut r = Report { dry_run, owner: owner.to_string(), applied: !no_apply && !dry_run, ..Default::default() };
    if inv.version != 1 {
        anyhow::bail!("Unknown inventory version {} (expected 1).", inv.version);
    }
    let src = inv.source_label()?;

    let row: Option<(i64, String, bool)> = sqlx::query_as("SELECT id, username, linux_ready FROM users WHERE username = ?").bind(owner).fetch_optional(&state.db).await?;
    let Some((id, username, linux_ready)) = row else {
        anyhow::bail!("The panel user \"{owner}\" does not exist: create it first (neximus admin --username {owner}).");
    };
    let o = Owner { id, username, linux_ready };
    let actor = format!("import:{}", o.username);

    // 1. Linux user and home of the owner
    if !o.linux_ready {
        if dry_run {
            r.add("tenant", &o.username, "would-create", "Linux user and home");
        } else {
            state.agent.call(&actor, Op::TenantCreate { username: o.username.clone() }).await.map_err(agent_err)?;
            sqlx::query("UPDATE users SET linux_ready = 1 WHERE id = ?").bind(o.id).execute(&state.db).await?;
            r.add("tenant", &o.username, "created", "Linux user and home");
        }
    }

    // 2. certificates (imported as custom; `migrate-aapanel.sh certs` re-issues them with Let's Encrypt)
    let mut cert_ids: HashMap<String, i64> = HashMap::new();
    for c in &inv.certs {
        let Some(slug) = slug_of(&c.slug, &c.name) else {
            r.add("certificate", &c.name, "skipped", "no usable name");
            continue;
        };
        if let Some(id) = sqlx::query_scalar::<_, i64>("SELECT id FROM certificates WHERE name = ?").bind(&slug).fetch_optional(&state.db).await? {
            cert_ids.insert(c.name.clone(), id);
            r.add("certificate", &slug, "exists", "");
            continue;
        }
        let dir = certs_dir.join(&c.name);
        let (cert_pem, key_pem) = match (read_pem(&dir.join("fullchain.pem")), read_pem(&dir.join("privkey.pem"))) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                r.add("certificate", &slug, "error", format!("copy not found in {}: {e}", dir.display()));
                continue;
            }
        };
        let (domains, _) = split_domains(&c.domains);
        let status = if c.expired { "expired" } else { "valid" };
        if dry_run {
            cert_ids.insert(c.name.clone(), -1);
            r.add("certificate", &slug, "would-create", status);
            continue;
        }
        if let Err(e) = state.agent.call(&actor, Op::CertImport { name: slug.clone(), cert_pem, key_pem }).await {
            r.add("certificate", &slug, "error", e.message);
            continue;
        }
        let t = now();
        let id = sqlx::query(
            "INSERT INTO certificates (owner_id, name, domains, kind, challenge, expires_at, status, auto_renew, created_at, updated_at) VALUES (?, ?, ?, 'custom', NULL, ?, ?, 0, ?, ?)",
        )
        .bind(o.id)
        .bind(&slug)
        .bind(util::to_json_list(&domains))
        .bind(c.not_after)
        .bind(status)
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await?
        .last_insert_rowid();
        cert_ids.insert(c.name.clone(), id);
        r.add("certificate", &slug, "created", if c.expired { "EXPIRED: re-issue with `migrate-aapanel.sh certs`" } else { "" });
    }

    // 3. websites and proxies
    let mut site_dirs: Vec<(String, String)> = Vec::new();
    for s in &inv.sites {
        let Some(slug) = slug_of(&s.slug, &s.name) else {
            r.add("site", &s.name, "skipped", "no usable name");
            continue;
        };
        let (domains, bad) = split_domains(&s.domains);
        if !bad.is_empty() {
            r.warn(format!("{slug}: invalid domain names left out: {}", bad.join(", ")));
        }
        if domains.is_empty() {
            r.add("site", &slug, "skipped", "no valid domain");
            continue;
        }
        for w in &s.warnings {
            r.warn(format!("{slug}: {w}"));
        }
        if !s.rewrite.trim().is_empty() {
            if let Err(e) = cockpit_proto::rewrite::check(&s.rewrite) {
                r.warn(format!("{slug}: rewrite rules not imported ({e}); original kept in the inventory"));
            }
        }
        if let Some(b) = &s.base_dir {
            site_dirs.push((b.clone(), slug.clone()));
        }
        let cert_id = s.cert.as_ref().and_then(|c| cert_ids.get(c)).copied();
        if s.cert.is_some() && cert_id.is_none() {
            r.warn(format!("{slug}: certificate {} was not imported: the host stays HTTP-only until a certificate is issued", s.cert.clone().unwrap_or_default()));
        }
        let taken_site: Option<(i64, i64)> = sqlx::query_as("SELECT id, owner_id FROM websites WHERE name = ?").bind(&slug).fetch_optional(&state.db).await?;
        let taken_proxy: Option<(i64, i64)> = sqlx::query_as("SELECT id, owner_id FROM proxy_hosts WHERE name = ?").bind(&slug).fetch_optional(&state.db).await?;
        if taken_site.is_some() || taken_proxy.is_some() {
            // a certificate that failed on an earlier run and was imported now: attach it
            let mut detail = "";
            if let Some(cid) = cert_id.filter(|id| *id > 0 && !dry_run) {
                let table = if taken_site.is_some() { "websites" } else { "proxy_hosts" };
                let sql = if table == "websites" {
                    "UPDATE websites SET cert_id = ?, updated_at = ? WHERE name = ? AND source = ? AND cert_id IS NULL"
                } else {
                    "UPDATE proxy_hosts SET cert_id = ?, updated_at = ? WHERE name = ? AND source = ? AND cert_id IS NULL"
                };
                if sqlx::query(sql).bind(cid).bind(now()).bind(&slug).bind(src).execute(&state.db).await?.rows_affected() > 0 {
                    detail = "certificate attached";
                }
            }
            r.add(if s.kind == "proxy" { "proxy" } else { "site" }, &slug, "exists", detail);
            continue;
        }
        let t = now();
        if s.kind == "proxy" {
            let Some(p) = &s.proxy else {
                r.add("proxy", &slug, "skipped", "no proxy target");
                continue;
            };
            if validate::upstream_host(&p.host).is_err() || validate::port(p.port).is_err() {
                r.add("proxy", &slug, "skipped", format!("target {}:{} not supported", p.host, p.port));
                continue;
            }
            if let Some(Err(e)) = proxy_spec(s, 0, &slug, &o.username, Tls::default()).map(|spec| spec.check()) {
                r.add("proxy", &slug, "skipped", e);
                continue;
            }
            if dry_run {
                r.add("proxy", &slug, "would-create", format!("{} → {}://{}:{}", domains.join(" "), p.scheme, p.host, p.port));
                continue;
            }
            sqlx::query(
                "INSERT INTO proxy_hosts (owner_id, name, domains, target_kind, scheme, upstream_host, upstream_port, websocket, block_exploits, cert_id, force_https, http2, hsts, client_max_body_mb, enabled, streaming, read_timeout, source, created_at, updated_at)
                 VALUES (?, ?, ?, 'port', ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(o.id)
            .bind(&slug)
            .bind(util::to_json_list(&domains))
            .bind(if p.scheme == "https" { "https" } else { "http" })
            .bind(&p.host)
            .bind(p.port as i64)
            .bind(p.websocket)
            .bind(cert_id)
            .bind(s.force_https)
            .bind(s.http2)
            .bind(s.hsts)
            .bind(s.client_max_body_mb.map(|v| v as i64))
            .bind(s.enabled)
            .bind(p.streaming)
            .bind(p.read_timeout.map(|v| v as i64))
            .bind(src)
            .bind(t)
            .bind(t)
            .execute(&state.db)
            .await?;
            r.add("proxy", &slug, "created", format!("→ {}:{}", p.host, p.port));
        } else {
            let php = s.kind == "php";
            if php && s.php_version.as_deref().is_none_or(|v| validate::php_version(v).is_err()) {
                r.add("site", &slug, "skipped", "PHP version unknown");
                continue;
            }
            let preset = detect_preset(&s.files.markers);
            if let Err(e) = site_spec(s, 0, &slug, &o.username, Tls::default()).check() {
                r.add("site", &slug, "skipped", e);
                continue;
            }
            if dry_run {
                r.add("site", &slug, "would-create", format!("{} {}{}", if php { "php" } else { "static" }, s.php_version.clone().unwrap_or_default(), preset_label(preset)));
                continue;
            }
            let rewrite = if cockpit_proto::rewrite::check(&s.rewrite).is_ok() { s.rewrite.clone() } else { String::new() };
            sqlx::query(
                "INSERT INTO websites (owner_id, name, kind, domains, web_root, php_version, preset, php_settings, cert_id, force_https, http2, hsts, rewrite, client_max_body_mb, enabled, source, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(o.id)
            .bind(&slug)
            .bind(if php { "php" } else { "static" })
            .bind(util::to_json_list(&domains))
            .bind(validate::clean_rel(&s.web_root))
            .bind(if php { s.php_version.clone() } else { None })
            .bind(serde_json::to_value(preset)?.as_str().unwrap_or("none").to_string())
            .bind(serde_json::to_string(&PhpSettings::default())?)
            .bind(cert_id)
            .bind(s.force_https)
            .bind(s.http2)
            .bind(s.hsts)
            .bind(rewrite)
            .bind(s.client_max_body_mb.map(|v| v as i64))
            .bind(s.enabled)
            .bind(src)
            .bind(t)
            .bind(t)
            .execute(&state.db)
            .await?;
            r.add("site", &slug, "created", format!("{}{}", s.php_version.clone().map(|v| format!("PHP {v}")).unwrap_or_else(|| "static".into()), preset_label(preset)));
        }
    }
    for n in &inv.panel_sites_without_vhost {
        r.warn(format!("aaPanel lists the site {n} but it has no nginx vhost: not imported"));
    }

    // 4. databases and their users (the dumps and the MariaDB accounts are restored by the script at cutover)
    for d in &inv.databases {
        if d.remote {
            r.add("database", &d.name, "skipped", "remote database server");
            continue;
        }
        let engine = if d.engine == "postgres" { "postgres" } else { "mariadb" };
        if validate::db_name(&d.name).is_err() {
            r.add("database", &d.name, "skipped", "name not supported by Cockpit");
            continue;
        }
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM databases WHERE engine = ? AND name = ?").bind(engine).bind(&d.name).fetch_optional(&state.db).await?;
        let db_id = match exists {
            Some(id) => {
                r.add("database", &d.name, "exists", "");
                id
            }
            None if dry_run => {
                r.add("database", &d.name, "would-create", engine);
                continue;
            }
            None => {
                let id = sqlx::query("INSERT INTO databases (owner_id, engine, name, note, source, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                    .bind(o.id)
                    .bind(engine)
                    .bind(&d.name)
                    .bind(if d.note.is_empty() { None } else { Some(d.note.clone()) })
                    .bind(src)
                    .bind(now())
                    .execute(&state.db)
                    .await?
                    .last_insert_rowid();
                r.add("database", &d.name, "created", engine);
                id
            }
        };
        let secret = secrets.databases.get(&d.name);
        let Some(user) = d.username.clone().or_else(|| secret.and_then(|s| s.username.clone())) else {
            r.warn(format!("database {}: no user known (not in aaPanel's list); add one in Cockpit", d.name));
            continue;
        };
        let password_enc = secret.and_then(|s| s.password.as_deref()).map(|p| state.vault.encrypt(p));
        if password_enc.is_none() {
            r.warn(format!("database user {user}: no password in the secrets file; it keeps its MariaDB password, but Cockpit cannot show it"));
        }
        let uid: Option<i64> = sqlx::query_scalar("SELECT id FROM database_users WHERE engine = ? AND username = ? AND host = 'localhost'").bind(engine).bind(&user).fetch_optional(&state.db).await?;
        let user_existed = uid.is_some();
        let uid = match uid {
            Some(id) => id,
            None => sqlx::query("INSERT INTO database_users (owner_id, engine, username, password_enc, host, created_at) VALUES (?, ?, ?, ?, 'localhost', ?)")
                .bind(o.id)
                .bind(engine)
                .bind(&user)
                .bind(password_enc)
                .bind(now())
                .execute(&state.db)
                .await?
                .last_insert_rowid(),
        };
        sqlx::query("INSERT OR IGNORE INTO database_grants (db_user_id, database_id, privileges) VALUES (?, ?, 'all')").bind(uid).bind(db_id).execute(&state.db).await?;
        r.add("database_user", &user, if user_existed { "exists" } else { "created" }, format!("all privileges on {}", d.name));
    }

    // 5. FTP accounts (Pure-FTPd keeps the aaPanel password hash: no reset)
    for f in &inv.ftp {
        if validate::ftp_login(&f.login).is_err() {
            r.add("ftp", &f.login, "skipped", "login not supported");
            continue;
        }
        if sqlx::query_scalar::<_, i64>("SELECT id FROM ftp_accounts WHERE login = ?").bind(&f.login).fetch_optional(&state.db).await?.is_some() {
            r.add("ftp", &f.login, "exists", "");
            continue;
        }
        let dir = f.path.as_deref().and_then(|p| ftp_dir(p, &site_dirs)).unwrap_or_default();
        if dir.is_empty() {
            r.warn(format!("ftp {}: its folder {} is not an imported site: it now opens the owner's home", f.login, f.path.clone().unwrap_or_default()));
        }
        let sec = secrets.ftp.get(&f.login);
        let hash = sec.and_then(|s| s.hash.clone()).filter(|h| validate::crypt_hash(h).is_ok());
        let password = if hash.is_none() { sec.and_then(|s| s.password.clone()).filter(|p| validate::password(p).is_ok()) } else { None };
        if hash.is_none() && password.is_none() {
            r.add("ftp", &f.login, "skipped", "no password hash in the secrets file");
            continue;
        }
        if dry_run {
            r.add("ftp", &f.login, "would-create", dir);
            continue;
        }
        let op = Op::FtpUpsert { login: f.login.clone(), owner: o.username.clone(), dir: dir.clone(), password, hash };
        if let Err(e) = state.agent.call(&actor, op).await {
            r.add("ftp", &f.login, "error", e.message);
            continue;
        }
        if !f.enabled {
            let _ = state.agent.call(&actor, Op::FtpSetEnabled { login: f.login.clone(), enabled: false }).await;
        }
        sqlx::query("INSERT INTO ftp_accounts (owner_id, login, dir, enabled, note, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(o.id)
            .bind(&f.login)
            .bind(&dir)
            .bind(f.enabled)
            .bind(if f.note.is_empty() { None } else { Some(f.note.clone()) })
            .bind(now())
            .execute(&state.db)
            .await?;
        r.add("ftp", &f.login, "created", dir);
    }

    // 6. docker compose projects, adopted where they are (never restarted)
    for st in &inv.stacks {
        if st.name.is_empty() || st.dir.is_empty() {
            continue;
        }
        if sqlx::query_scalar::<_, i64>("SELECT id FROM docker_stacks WHERE name = ?").bind(&st.name).fetch_optional(&state.db).await?.is_some() {
            r.add("stack", &st.name, "exists", "");
            continue;
        }
        let file = Path::new(&st.compose_file).file_name().and_then(|f| f.to_str()).unwrap_or("compose.yaml").to_string();
        if dry_run {
            r.add("stack", &st.name, "would-create", format!("{}/{file} (adopted in place)", st.dir));
            continue;
        }
        let t = now();
        sqlx::query("INSERT INTO docker_stacks (owner_id, name, dir, compose_file, external, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)")
            .bind(o.id)
            .bind(&st.name)
            .bind(&st.dir)
            .bind(&file)
            .bind(t)
            .bind(t)
            .execute(&state.db)
            .await?;
        r.add("stack", &st.name, "created", format!("{}/{file}", st.dir));
    }

    // 7. cron jobs: one-line shell jobs only; aaPanel's own jobs (certificate renewal, backups) are replaced by Cockpit
    let mut cron_changed = false;
    for c in &inv.cron {
        if c.aapanel_internal {
            r.add("cron", &c.name, "skipped", "aaPanel's own job: Cockpit renews certificates / runs backups itself");
            continue;
        }
        let Some(schedule) = c.schedule.clone().filter(|s| validate::cron_schedule(s).is_ok()) else {
            r.add("cron", &c.name, "skipped", "schedule not convertible");
            continue;
        };
        let command = c.command.trim().to_string();
        if validate::cron_command(&command).is_err() {
            r.add("cron", &c.name, "skipped", "multi-line script: recreate it by hand");
            continue;
        }
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM cron_jobs WHERE owner_id = ? AND name = ?").bind(o.id).bind(&c.name).fetch_optional(&state.db).await?;
        if exists.is_some() {
            r.add("cron", &c.name, "exists", "");
            continue;
        }
        if dry_run {
            r.add("cron", &c.name, "would-create", schedule);
            continue;
        }
        sqlx::query("INSERT INTO cron_jobs (owner_id, name, schedule, command, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(o.id)
            .bind(&c.name)
            .bind(&schedule)
            .bind(&command)
            .bind(c.enabled)
            .bind(now())
            .execute(&state.db)
            .await?;
        cron_changed = true;
        r.add("cron", &c.name, "created", format!("{schedule} (runs as {})", cockpit_proto::paths::linux_user(&o.username)));
    }
    if cron_changed {
        let jobs: Vec<(i64, String, String, bool)> = sqlx::query_as("SELECT id, schedule, command, enabled FROM cron_jobs WHERE owner_id = ?").bind(o.id).fetch_all(&state.db).await?;
        let jobs = jobs.into_iter().map(|(id, schedule, command, enabled)| cockpit_proto::ops::CronEntry { id, schedule, command, enabled }).collect();
        if let Err(e) = state.agent.call(&actor, Op::CronWrite { owner: o.username.clone(), jobs }).await {
            r.warn(format!("cron jobs saved but not written: {}", e.message));
        }
    }

    // 8. mail domains (postfix + dovecot keep running on /www/vmail; Cockpit records who owns them)
    if inv.mail.installed {
        for m in &inv.mail.domains {
            if validate::domain(&m.domain).is_err() {
                continue;
            }
            let exists: Option<String> = sqlx::query_scalar("SELECT domain FROM mail_domains WHERE domain = ?").bind(&m.domain).fetch_optional(&state.db).await?;
            if exists.is_some() {
                r.add("mail_domain", &m.domain, "exists", "");
            } else if dry_run {
                r.add("mail_domain", &m.domain, "would-create", "");
            } else {
                sqlx::query("INSERT INTO mail_domains (domain, owner_id, created_at) VALUES (?, ?, ?)").bind(&m.domain).bind(o.id).bind(now()).execute(&state.db).await?;
                r.add("mail_domain", &m.domain, "created", "");
            }
        }
        if !inv.mail.mailboxes.is_empty() || !inv.mail.aliases.is_empty() {
            import_mail(state, &actor, &inv.mail, dry_run, &mut r).await?;
        }
        if !dry_run {
            crate::routes::mail::sync_sender_policy(state).await;
        }
    }

    // 9. write nginx + PHP-FPM files for everything imported from aaPanel
    if !dry_run && !no_apply {
        apply_all(state, &o, &actor, src, &mut r).await?;
    } else if no_apply && !dry_run {
        r.warn("COCKPIT_IMPORT_NO_APPLY=1: nothing was written to nginx/PHP-FPM; run the import again at the cutover");
    }
    Ok(r)
}

/// cPanel/Plesk mail on this server's postfix/dovecot: domains, mailboxes (new random password each, existing ones
/// keep theirs) and forwarders. The messages themselves are copied by the migration script.
async fn import_mail(state: &AppState, actor: &str, mail: &InvMail, dry_run: bool, r: &mut Report) -> anyhow::Result<()> {
    let overview = match state.agent.call(actor, Op::MailOverview).await {
        Ok(v) => v,
        Err(e) => {
            r.warn(format!("mail not imported: {}", e.message));
            return Ok(());
        }
    };
    if overview["installed"] != serde_json::json!(true) {
        r.warn("mail not imported: this server has no mail system (install it with: install.sh --with-mail)".to_string());
        return Ok(());
    }
    let list = |k: &str, f: &str| -> std::collections::HashSet<String> {
        overview[k].as_array().into_iter().flatten().filter_map(|x| x[f].as_str().map(str::to_ascii_lowercase)).collect()
    };
    let (have_domains, have_boxes, have_aliases) = (list("domains", "domain"), list("mailboxes", "address"), list("aliases", "address"));
    for m in &mail.domains {
        let d = m.domain.to_ascii_lowercase();
        if validate::domain(&d).is_err() || have_domains.contains(&d) {
            continue;
        }
        if dry_run {
            r.add("mail_server_domain", &d, "would-create", "");
            continue;
        }
        match state.agent.call(actor, Op::MailDomainUpsert { domain: d.clone(), active: true, mailbox_quota_mb: 5120, quota_mb: 0 }).await {
            Ok(_) => r.add("mail_server_domain", &d, "created", ""),
            Err(e) => r.add("mail_server_domain", &d, "error", e.message),
        }
    }
    for b in &mail.mailboxes {
        let addr = b.address.to_ascii_lowercase();
        if validate::email(&addr).is_err() {
            r.add("mailbox", &addr, "skipped", "address not supported");
            continue;
        }
        if have_boxes.contains(&addr) {
            r.add("mailbox", &addr, "exists", "keeps its password");
            continue;
        }
        if dry_run {
            r.add("mailbox", &addr, "would-create", "new password");
            continue;
        }
        let pw = new_mail_password();
        let op = Op::MailboxUpsert { address: addr.clone(), password: Some(pw.clone()), full_name: b.full_name.clone(), quota_mb: b.quota_mb, active: b.active };
        if let Err(e) = op.check() {
            r.add("mailbox", &addr, "skipped", e);
            continue;
        }
        match state.agent.call(actor, op).await {
            Ok(_) => {
                r.mail_passwords.insert(addr.clone(), pw);
                r.add("mailbox", &addr, "created", "new password");
            }
            Err(e) => r.add("mailbox", &addr, "error", e.message),
        }
    }
    for a in &mail.aliases {
        let addr = a.address.to_ascii_lowercase();
        if have_aliases.contains(&addr) {
            r.add("mail_alias", &addr, "exists", "");
            continue;
        }
        let op = Op::MailAliasUpsert { address: addr.clone(), goto: a.goto.clone(), active: a.active };
        if let Err(e) = op.check() {
            r.add("mail_alias", &addr, "skipped", e);
            continue;
        }
        if dry_run {
            r.add("mail_alias", &addr, "would-create", a.goto.join(", "));
            continue;
        }
        match state.agent.call(actor, op).await {
            Ok(_) => r.add("mail_alias", &addr, "created", a.goto.join(", ")),
            Err(e) => r.add("mail_alias", &addr, "error", e.message),
        }
    }
    Ok(())
}

/// 16 characters without look-alikes, from the OS random source.
pub fn new_mail_password() -> String {
    const SET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    let mut out = String::with_capacity(16);
    while out.len() < 16 {
        for b in crate::crypto::random_bytes(32) {
            // rejection sampling: every character equally likely
            if (b as usize) < 256 - 256 % SET.len() && out.len() < 16 {
                out.push(SET[b as usize % SET.len()] as char);
            }
        }
    }
    out
}

fn preset_label(p: Preset) -> String {
    match p {
        Preset::None => String::new(),
        other => format!(", preset {}", serde_json::to_value(other).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()),
    }
}

fn read_pem(p: &Path) -> std::io::Result<String> {
    let t = std::fs::read_to_string(p)?;
    if t.len() > 256 * 1024 {
        return Err(std::io::Error::other("file too large"));
    }
    Ok(t)
}

#[derive(sqlx::FromRow)]
struct IdName {
    id: i64,
    name: String,
}

async fn apply_all(state: &AppState, o: &Owner, actor: &str, src: &str, r: &mut Report) -> anyhow::Result<()> {
    let sites: Vec<IdName> = sqlx::query_as("SELECT id, name FROM websites WHERE owner_id = ? AND source = ? ORDER BY id")
    .bind(o.id)
    .bind(src)
    .fetch_all(&state.db)
    .await?;
    for s in sites {
        // the same path as the panel itself (spec from the row, WAF included)
        match crate::routes::websites::apply(state, actor, s.id).await {
            Ok(_) => r.add("site", &s.name, "applied", ""),
            Err(e) => r.add("site", &s.name, "error", e.message),
        }
    }
    let proxies: Vec<IdName> = sqlx::query_as("SELECT id, name FROM proxy_hosts WHERE owner_id = ? AND source = ? ORDER BY id")
    .bind(o.id)
    .bind(src)
    .fetch_all(&state.db)
    .await?;
    for p in proxies {
        match crate::routes::proxies::apply(state, actor, p.id).await {
            Ok(_) => r.add("proxy", &p.name, "applied", ""),
            Err(e) => r.add("proxy", &p.name, "error", e.message),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shaped like the real 203.0.113.10 inventory (fake values).
    const FIXTURE: &str = r#"{
      "version": 1, "generated_at": 1764800000,
      "source": {"hostname": "srv.example.net", "aapanel_version": "8.0.7", "os": {"id": "ubuntu"}},
      "sites": [
        {"name": "shop.example.com", "slug": "shop-example-com", "kind": "php", "domains": ["shop.example.com", "WWW.shop.example.com."],
         "root": "/www/wwwroot/shop.example.com", "base_dir": "/www/wwwroot/shop.example.com", "web_root": "", "php_version": "8.3",
         "proxy": null, "cert": "shop.example.com", "ssl": true, "force_https": false, "hsts": true, "http2": true,
         "client_max_body_mb": null, "rewrite": "", "enabled": true, "files": {"size_mb": 33, "markers": ["index.php", "wp-config.php"]},
         "warnings": [], "unsupported": [], "in_panel": true},
        {"name": "app.example.com", "slug": "app-example-com", "kind": "proxy", "domains": ["app.example.com", "*.app.example.com"],
         "root": null, "base_dir": null, "web_root": "", "php_version": null,
         "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 5005, "websocket": true, "path": ""},
         "cert": "app.example.com", "ssl": true, "force_https": false, "hsts": true, "http2": true, "client_max_body_mb": 4096,
         "rewrite": "", "enabled": true, "files": {"size_mb": null, "markers": []}, "warnings": ["added by hand"]},
        {"name": "api.example.com", "slug": "", "kind": "static", "domains": ["api.example.com", "bad domain"],
         "root": "/www/wwwroot/api/public", "base_dir": "/www/wwwroot/api", "web_root": "public", "php_version": null,
         "proxy": null, "cert": null, "files": {"markers": ["parent:artisan"]}, "rewrite": "root /etc;"}
      ],
      "certs": [{"name": "shop.example.com", "slug": "shop-example-com", "domains": ["shop.example.com"], "not_after": 1800000000, "expired": false}],
      "databases": [{"name": "sql_shop", "engine": "mariadb", "username": "sql_shop", "note": "shop", "in_panel": true, "remote": false, "size_mb": 0.7}],
      "ftp": [{"login": "shopftp", "path": "/www/wwwroot/shop.example.com/uploads", "enabled": true, "note": ""}],
      "cron": [{"name": "Domain SSL Renew Let's Encrypt Certificate", "schedule": "22 5 * * *", "type": "toShell", "command": "x", "enabled": true, "aapanel_internal": true}],
      "stacks": [{"name": "acme-erp", "dir": "/www/dk_master/neximus_os/releases/20261203-000410", "compose_file": "/www/dk_master/neximus_os/releases/20261203-000410/docker-compose.yml"}],
      "mail": {"installed": true, "domains": [{"domain": "example.com", "active": true, "mailboxes": 1, "aliases": 0}]},
      "dns": {"zones": []}, "listening": []
    }"#;

    fn inv() -> Inventory {
        serde_json::from_str(FIXTURE).unwrap()
    }

    #[test]
    fn parses_inventory() {
        let i = inv();
        assert_eq!(i.sites.len(), 3);
        assert_eq!(i.sites[1].proxy.as_ref().unwrap().port, 5005);
        assert_eq!(i.stacks[0].name, "acme-erp");
        assert!(i.cron[0].aapanel_internal);
        assert!(i.mail.installed);
    }

    #[test]
    fn source_panels_and_mail_lists() {
        assert_eq!(inv().source_label().unwrap(), "aapanel");
        let mut j: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        j["source"]["panel"] = "cpanel".into();
        j["mail"]["mailboxes"] = serde_json::json!([{"address": "info@example.com", "full_name": "Info", "quota_mb": 1024, "active": true}]);
        j["mail"]["aliases"] = serde_json::json!([{"address": "sales@example.com", "goto": ["info@example.com"], "active": true}]);
        let i: Inventory = serde_json::from_value(j.clone()).unwrap();
        assert_eq!(i.source_label().unwrap(), "cpanel");
        assert_eq!(i.mail.mailboxes[0].quota_mb, 1024);
        assert_eq!(i.mail.aliases[0].goto, vec!["info@example.com"]);
        j["source"]["panel"] = "directadmin".into();
        assert!(serde_json::from_value::<Inventory>(j).unwrap().source_label().is_err());
        let a = new_mail_password();
        assert_eq!(a.len(), 16);
        assert_ne!(a, new_mail_password());
        assert!(!a.contains(['0', 'O', 'l', '1', 'I']));
    }

    #[test]
    fn presets() {
        assert_eq!(detect_preset(&["wp-config.php".into()]), Preset::Wordpress);
        assert_eq!(detect_preset(&["parent:artisan".into()]), Preset::Laravel);
        assert_eq!(detect_preset(&["index.html".into()]), Preset::None);
    }

    #[test]
    fn site_mapping() {
        let i = inv();
        let s = &i.sites[0];
        let slug = slug_of(&s.slug, &s.name).unwrap();
        assert_eq!(slug, "shop-example-com");
        let spec = site_spec(s, 7, &slug, "andi", Tls { cert: Some(slug.clone()), letsencrypt: false, force_https: false, http2: true, hsts: true });
        assert_eq!(spec.kind, SiteKind::Php);
        assert_eq!(spec.domains, vec!["shop.example.com", "www.shop.example.com"]);
        assert_eq!(spec.preset, Preset::Wordpress);
        spec.check().unwrap();

        // empty slug from the script → computed; bad domain and refused rewrite left out
        let a = &i.sites[2];
        let slug = slug_of(&a.slug, &a.name).unwrap();
        assert_eq!(slug, "api-example-com");
        let spec = site_spec(a, 9, &slug, "andi", Tls::default());
        assert_eq!(spec.domains, vec!["api.example.com"]);
        assert_eq!(spec.web_root, "public");
        assert_eq!(spec.preset, Preset::Laravel);
        assert!(spec.rewrite.is_empty());
        spec.check().unwrap();
    }

    #[test]
    fn proxy_mapping() {
        let i = inv();
        let s = &i.sites[1];
        let p = proxy_spec(s, 3, "app-example-com", "andi", Tls::default()).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.websocket), ("127.0.0.1", 5005, true));
        assert_eq!(p.domains, vec!["app.example.com", "*.app.example.com"]);
        assert_eq!(p.client_max_body_mb, Some(4096));
        p.check().unwrap();
    }

    #[test]
    fn ftp_paths() {
        let sites = vec![("/www/wwwroot/shop.example.com".to_string(), "shop-example-com".to_string())];
        assert_eq!(ftp_dir("/www/wwwroot/shop.example.com/uploads/", &sites).as_deref(), Some("sites/shop-example-com/uploads"));
        assert_eq!(ftp_dir("/www/wwwroot/shop.example.com", &sites).as_deref(), Some("sites/shop-example-com"));
        assert_eq!(ftp_dir("/www/wwwroot/other", &sites), None);
    }
}
