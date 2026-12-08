//! Phase 12 F8/F10: staging clones (copy, rsync push, replace-from-backup, config rewrite) and the WordPress toolkit
//! (WP-CLI as the tenant, detection, one-click login). Everything that touches site files runs as the site's tenant
//! (fsuid or the process uid), never as root; only the WP-CLI install writes outside a tenant's home.
use crate::cmd::cmd;
use crate::files;
use crate::log::Log;
use crate::sys::{self, UserInfo, R};
use cockpit_proto::wordpress::{self as wp, WpAction, WpSite};
use cockpit_proto::{paths, validate};
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WP_BIN: &str = "/usr/local/bin/wp";
const WP_PHAR_URL: &str = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar";
const PHAR_MAX: u64 = 30 * 1024 * 1024;
/// The site's private folder (login key, nonces): a dot folder nginx never serves, inside open_basedir.
const PRIVATE_DIR: &str = ".cockpit";
const MU_PLUGIN: &str = "wp-content/mu-plugins/cockpit-login.php";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `n` random bytes as hex (kernel CSPRNG).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("random: {e}"))?;
    Ok(hex::encode(b))
}

/// A password WordPress and MariaDB both accept without quoting (letters and digits).
fn random_password(len: usize) -> R<String> {
    use std::io::Read;
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = String::new();
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("random: {e}"))?;
    while out.len() < len {
        let mut b = [0u8; 64];
        f.read_exact(&mut b).map_err(|e| format!("random: {e}"))?;
        for x in b {
            // rejection sampling: no modulo bias
            if (x as usize) < 256 - 256 % A.len() && out.len() < len {
                out.push(A[x as usize % A.len()] as char);
            }
        }
    }
    Ok(out)
}

/// HMAC-SHA256 hex of the login token (the key is the hex text in wp-login.key, as PHP's hash_hmac uses it).
pub fn login_mac(key: &str, msg: &str) -> String {
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key.trim().as_bytes()).expect("hmac key");
    m.update(msg.as_bytes());
    hex::encode(m.finalize().into_bytes())
}

/// A site's tenant, its folder (sites/<name>, canonical) and web root (canonical, inside the folder).
fn site_dirs(owner: &str, name: &str, web_root: &str) -> R<(UserInfo, PathBuf, PathBuf)> {
    validate::owner(owner)?;
    validate::slug(name)?;
    let u = sys::tenant(owner)?;
    // the canonical folders must be exactly where they belong: a tenant that turned `sites` (or the site folder) into
    // a symlink gets a refusal instead of root operating elsewhere. Root-side changes still go through descriptors
    // (tsafe) because the tenant could swap them after this check.
    let expected = Path::new(&paths::tenant_home(owner)).join("sites");
    let sites = std::fs::canonicalize(&expected).map_err(|e| format!("{owner}: {e}"))?;
    if sites != expected {
        return Err("The tenant's sites folder is not where it belongs (a symbolic link?).".into());
    }
    let dir = std::fs::canonicalize(sites.join(name)).map_err(|e| format!("{name}: {e}"))?;
    if dir != sites.join(name) {
        return Err("The site folder is not where it belongs.".into());
    }
    let root = if web_root.is_empty() { dir.clone() } else { files::resolve_in(&dir, web_root, true)? };
    if !root.starts_with(&dir) {
        return Err("The web root leads outside the site folder.".into());
    }
    Ok((u, dir, root))
}

/// PHP CLI for a site: the CLI of its version in the host's PHP layout (Debian /usr/bin/php<v>, Remi
/// /opt/remi/php<XY>/root/usr/bin/php, Arch php / php-legacy), then the LSPHP binary of that version, then the
/// default php (`php::default_cli`).
fn php_cli(version: Option<&str>) -> String {
    if let Some(v) = version.filter(|v| validate::php_version(v).is_ok()) {
        if let Some(c) = crate::php::cli_of(v) {
            return c;
        }
        let ls = format!("/usr/local/lsws/lsphp{}/bin/php", v.replace('.', ""));
        if Path::new(&ls).exists() {
            return ls;
        }
    }
    crate::php::default_cli()
}

/// One WP-CLI run as the tenant. `read_only` skips loading plugins and themes.
async fn run_wp(site: &WpSite, args: &[String], stdin: Option<String>, read_only: bool, timeout: u64) -> R<crate::cmd::Out> {
    site.check()?;
    if !Path::new(WP_BIN).exists() {
        return Err("WP-CLI is not installed: an administrator installs it from Websites → WordPress.".into());
    }
    let (u, _dir, root) = site_dirs(&site.owner, &site.name, &site.web_root)?;
    let cache = Path::new(&paths::tenant_home(&site.owner)).join("tmp/wp-cli");
    let mut c = cmd(&php_cli(site.php_version.as_deref()))
        .arg("-d")
        .arg("memory_limit=512M")
        .arg(WP_BIN)
        .arg(format!("--path={}", root.display()))
        .arg("--no-color");
    if read_only {
        c = c.args(["--skip-plugins", "--skip-themes"]);
    }
    c = c.args(args).run_as(&u).env("WP_CLI_CACHE_DIR", &cache.to_string_lossy()).env("WP_CLI_DISABLE_AUTO_CHECK_UPDATE", "1").env("PAGER", "cat").timeout(timeout);
    if let Some(s) = stdin {
        c = c.stdin(s);
    }
    c.output().await
}

async fn wp_json(site: &WpSite, args: &[&str], read_only: bool) -> Value {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run_wp(site, &a, None, read_only, 120).await {
        Ok(o) if o.ok() => serde_json::from_str(o.stdout.trim()).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

async fn wp_text(site: &WpSite, args: &[&str], read_only: bool) -> Option<String> {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match run_wp(site, &a, None, read_only, 120).await {
        Ok(o) if o.ok() => Some(o.stdout.trim().to_string()),
        _ => None,
    }
}

/// Read a file of a site as its tenant (None when missing).
async fn read_as(owner: &str, rel: String) -> R<Option<String>> {
    files::scope(owner)?
        .blocking(move |s| {
            let p = match s.resolve_follow(&rel) {
                Ok(p) => p,
                Err(_) => return Ok(None),
            };
            match std::fs::read(&p) {
                Ok(b) if b.len() <= 2 * 1024 * 1024 => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
                Ok(_) => Err(format!("{rel}: too large.")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{rel}: {e}")),
            }
        })
        .await
}

fn rel(site: &str, web_root: &str, file: &str) -> String {
    let w = validate::clean_rel(web_root);
    if w.is_empty() {
        format!("sites/{site}/{file}")
    } else {
        format!("sites/{site}/{w}/{file}")
    }
}

/// WordPress version of a site (wp-includes/version.php next to a wp-config.php in the web root or one level up).
async fn version_of(s: &WpSite) -> Option<String> {
    let v = read_as(&s.owner, rel(&s.name, &s.web_root, "wp-includes/version.php")).await.ok().flatten()?;
    let has_config = read_as(&s.owner, rel(&s.name, &s.web_root, "wp-config.php")).await.ok().flatten().is_some()
        || (!s.web_root.is_empty() && read_as(&s.owner, format!("sites/{}/wp-config.php", s.name)).await.ok().flatten().is_some());
    if !has_config {
        return None;
    }
    wp::wp_version(&v)
}

/// The wp-config.php of a site (web root, else the site folder) → (rel path, text).
async fn wp_config(owner: &str, site: &str, web_root: &str) -> R<Option<(String, String)>> {
    let a = rel(site, web_root, "wp-config.php");
    if let Some(t) = read_as(owner, a.clone()).await? {
        return Ok(Some((a, t)));
    }
    if !validate::clean_rel(web_root).is_empty() {
        let b = format!("sites/{site}/wp-config.php");
        if let Some(t) = read_as(owner, b.clone()).await? {
            return Ok(Some((b, t)));
        }
    }
    Ok(None)
}

/// A Laravel .env: the site folder, or the parent of the web root.
async fn laravel_env(owner: &str, site: &str, web_root: &str) -> R<Option<(String, String)>> {
    let mut cands = vec![format!("sites/{site}/.env")];
    let w = validate::clean_rel(web_root);
    if let Some((parent, _)) = w.rsplit_once('/') {
        cands.insert(0, format!("sites/{site}/{parent}/.env"));
    }
    for c in cands {
        if let Some(t) = read_as(owner, c.clone()).await? {
            return Ok(Some((c, t)));
        }
    }
    Ok(None)
}

pub async fn detect(sites: &[WpSite]) -> R<Value> {
    let mut out = Vec::new();
    for s in sites {
        out.push(json!({ "name": s.name, "version": version_of(s).await }));
    }
    Ok(Value::Array(out))
}

pub async fn cli_status() -> R<Value> {
    if !Path::new(WP_BIN).exists() {
        return Ok(json!({ "installed": false, "version": null }));
    }
    // `--allow-root` only for this version print: no WordPress is loaded
    let o = cmd(&crate::php::default_cli()).args([WP_BIN, "--version", "--allow-root", "--no-color"]).timeout(30).output().await?;
    let v = o.stdout.trim().strip_prefix("WP-CLI ").map(|s| s.to_string());
    Ok(json!({ "installed": true, "version": v }))
}

pub async fn cli_install(log: &Log) -> R<Value> {
    use sha2::{Digest, Sha512};
    let c = reqwest::Client::builder()
        .user_agent("NeximusCockpit-Agent")
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    log.line(format!("Downloading {WP_PHAR_URL}"));
    let get = |url: String| {
        let c = c.clone();
        async move {
            let r = c.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("{url}: HTTP {}", r.status().as_u16()));
            }
            if r.content_length().is_some_and(|l| l > PHAR_MAX) {
                return Err(format!("{url}: too large."));
            }
            let b = r.bytes().await.map_err(|e| format!("{url}: {e}"))?;
            if b.len() as u64 > PHAR_MAX {
                return Err(format!("{url}: too large."));
            }
            Ok::<Vec<u8>, String>(b.to_vec())
        }
    };
    let phar = get(WP_PHAR_URL.to_string()).await?;
    let sums = get(format!("{WP_PHAR_URL}.sha512")).await?;
    let want = String::from_utf8_lossy(&sums).split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    let have = hex::encode(Sha512::digest(&phar));
    if want.len() != 128 || want != have {
        return Err("The downloaded WP-CLI does not match its published SHA-512: nothing was installed.".into());
    }
    log.line("SHA-512 checked");
    crate::fsx::write_atomic(Path::new(WP_BIN), &phar, 0o755, Some((0, 0))).map_err(|e| format!("{WP_BIN}: {e}"))?;
    let st = cli_status().await?;
    log.line(format!("Installed {WP_BIN} ({})", st["version"].as_str().unwrap_or("?")));
    Ok(st)
}

/// Read-only overview through WP-CLI (and the files themselves).
pub async fn info(site: &WpSite, check_updates: bool) -> R<Value> {
    let version = version_of(site).await;
    let Some(version) = version else { return Ok(json!({ "detected": false })) };
    let cfg = wp_config(&site.owner, &site.name, &site.web_root).await?.map(|(_, t)| t).unwrap_or_default();
    let (_, _, root) = site_dirs(&site.owner, &site.name, &site.web_root)?;
    let maintenance = read_as(&site.owner, rel(&site.name, &site.web_root, ".maintenance")).await?.is_some();
    let base = json!({
        "detected": true,
        "version": version,
        "debug": wp::config_constant(&cfg, "WP_DEBUG").as_deref() == Some("true"),
        "auto_update": wp::auto_update_policy(&cfg),
        "disallow_file_edit": wp::config_constant(&cfg, "DISALLOW_FILE_EDIT").as_deref() == Some("true"),
        "maintenance": maintenance,
        "root": root.display().to_string(),
    });
    if !Path::new(WP_BIN).exists() {
        let mut b = base;
        b["wp_cli"] = json!(false);
        return Ok(b);
    }
    let skip = if check_updates { None } else { Some("--skip-update-check") };
    let fields = "--fields=name,title,status,version,update,update_version";
    let mut pl = vec!["plugin", "list", "--format=json", fields];
    let mut th = vec!["theme", "list", "--format=json", fields];
    if let Some(s) = skip {
        pl.push(s);
        th.push(s);
    }
    let plugins = wp_json(site, &pl, true).await;
    let themes = wp_json(site, &th, true).await;
    let core_updates = if check_updates { wp_json(site, &["core", "check-update", "--format=json"], true).await } else { Value::Null };
    let admins = wp_json(site, &["user", "list", "--role=administrator", "--format=json", "--fields=ID,user_login,user_email"], true).await;
    let admins: Vec<Value> = admins
        .as_array()
        .map(|a| a.iter().map(|u| json!({ "id": u["ID"].as_u64().or_else(|| u["ID"].as_str().and_then(|s| s.parse().ok())), "login": u["user_login"], "email": u["user_email"] })).collect())
        .unwrap_or_default();
    let home = wp_text(site, &["option", "get", "home"], true).await;
    let siteurl = wp_text(site, &["option", "get", "siteurl"], true).await;
    let db_size = wp_text(site, &["db", "size", "--size_format=b"], true).await.and_then(|s| s.split_whitespace().next().and_then(|n| n.parse::<u64>().ok()));
    let mut b = base;
    let o = b.as_object_mut().expect("object");
    o.insert("wp_cli".into(), json!(true));
    o.insert("plugins".into(), if plugins.is_array() { plugins } else { json!([]) });
    o.insert("themes".into(), if themes.is_array() { themes } else { json!([]) });
    o.insert("core_updates".into(), if core_updates.is_array() { core_updates } else { json!([]) });
    o.insert("admins".into(), json!(admins));
    o.insert("home".into(), json!(home));
    o.insert("siteurl".into(), json!(siteurl));
    o.insert("db_size_bytes".into(), json!(db_size));
    Ok(b)
}

/// One fixed WP-CLI command.
pub async fn run(site: &WpSite, action: &WpAction, log: &Log) -> R<Value> {
    action.check()?;
    let args = action.argv();
    let (stdin, password) = match action {
        WpAction::ResetPassword { .. } => {
            let pw = random_password(24)?;
            (Some(format!("{pw}\n")), Some(pw))
        }
        _ => (None, None),
    };
    if let WpAction::Maintenance { enabled } = action {
        let active = read_as(&site.owner, rel(&site.name, &site.web_root, ".maintenance")).await?.is_some();
        if active == *enabled {
            return Ok(json!({ "maintenance": enabled, "output": "" }));
        }
    }
    let timeout = match action {
        WpAction::CoreUpdate { .. } | WpAction::PluginUpdate { .. } | WpAction::ThemeUpdate { .. } | WpAction::SearchReplace { .. } => 1800,
        _ => 300,
    };
    log.line(format!("wp {}", if password.is_some() { "user update … --prompt=user_pass".to_string() } else { args.join(" ") }));
    let o = run_wp(site, &args, stdin, !action.writes(), timeout).await?;
    for l in o.stderr.lines().chain(o.stdout.lines()).take(400) {
        if !l.trim().is_empty() && !l.trim_start().starts_with('[') {
            log.line(format!("  {l}"));
        }
    }
    if !o.ok() {
        let msg = o.stderr.lines().rev().find(|l| l.contains("Error")).or_else(|| o.stderr.lines().last()).unwrap_or("WP-CLI failed.").trim().to_string();
        return Err(msg.trim_start_matches("Error: ").to_string());
    }
    let out = o.stdout.trim().to_string();
    let mut v = json!({ "output": out.chars().take(20_000).collect::<String>() });
    if let Ok(j) = serde_json::from_str::<Value>(&out) {
        v["json"] = j;
    }
    if let WpAction::SearchReplace { .. } = action {
        v["replacements"] = json!(out.lines().last().and_then(|l| l.trim().parse::<u64>().ok()));
    }
    if let WpAction::Maintenance { enabled } = action {
        v["maintenance"] = json!(enabled);
    }
    if let Some(pw) = password {
        v["password"] = json!(pw);
    }
    Ok(v)
}

/// Write the login mu-plugin and the site key (as the tenant), create a nonce, sign a token valid 60 s.
pub async fn login(site: &WpSite, user_id: u64) -> R<Value> {
    site.check()?;
    if user_id == 0 {
        return Err("Choose an administrator.".into());
    }
    if version_of(site).await.is_none() {
        return Err("This site is not WordPress.".into());
    }
    let (_, dir, root) = site_dirs(&site.owner, &site.name, &site.web_root)?;
    let private = dir.join(PRIVATE_DIR);
    let plugin_text = wp::login_plugin(&private.to_string_lossy());
    let nonce = random_hex(16)?;
    let new_key = random_hex(32)?;
    let expires = now() + 60;
    let sc = files::scope(&site.owner)?;
    let (n2, root2) = (nonce.clone(), root.clone());
    let key = sc
        .blocking(move |_| {
            // private folder: the tenant only
            match std::fs::symlink_metadata(&private) {
                Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err(format!("{PRIVATE_DIR} is not a folder.")),
                Ok(_) => {}
                Err(_) => std::fs::create_dir(&private).map_err(|e| format!("{PRIVATE_DIR}: {e}"))?,
            }
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{PRIVATE_DIR}: {e}"))?;
            let kf = private.join("wp-login.key");
            let key = match std::fs::read_to_string(&kf) {
                Ok(k) if k.trim().len() >= 64 => k.trim().to_string(),
                _ => {
                    write_new(&kf, new_key.as_bytes(), 0o600)?;
                    new_key
                }
            };
            // old nonces go (each is good for 60 s)
            if let Ok(rd) = std::fs::read_dir(&private) {
                for e in rd.flatten() {
                    let old = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).is_some_and(|d| d.as_secs() > 300);
                    if e.file_name().to_string_lossy().ends_with(".nonce") && old {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            write_new(&private.join(format!("{n2}.nonce")), b"", 0o600)?;
            let mu = root2.join("wp-content/mu-plugins");
            if !root2.join("wp-content").is_dir() {
                return Err("wp-content was not found under the web root.".into());
            }
            std::fs::create_dir_all(&mu).map_err(|e| format!("mu-plugins: {e}"))?;
            let pf = root2.join(MU_PLUGIN);
            if std::fs::symlink_metadata(&pf).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err("cockpit-login.php is a symbolic link.".into());
            }
            let tmp = mu.join(format!(".cockpit-login.{}.tmp", std::process::id()));
            std::fs::write(&tmp, plugin_text.as_bytes()).map_err(|e| format!("mu-plugin: {e}"))?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640)).map_err(|e| format!("mu-plugin: {e}"))?;
            std::fs::rename(&tmp, &pf).map_err(|e| format!("mu-plugin: {e}"))?;
            Ok(key)
        })
        .await?;
    let msg = wp::login_message(user_id, expires, &nonce);
    Ok(json!({ "token": format!("{msg}.{}", login_mac(&key, &msg)), "expires": expires }))
}

/// Create a file that must not exist yet (no following symlinks), with `mode`.
fn write_new(p: &Path, data: &[u8], mode: u32) -> R<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(data).map_err(|e| format!("{}: {e}", p.display()))
}

/// (files, bytes) of a folder, symlinks not followed.
fn tally(root: &Path) -> (u64, u64) {
    let (mut n, mut b) = (0u64, 0u64);
    let mut st = vec![root.to_path_buf()];
    while let Some(p) = st.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        n += 1;
        if m.is_file() {
            b += m.len();
        }
        if m.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                st.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
    (n, b)
}

pub async fn site_clone(owner: &str, from: &str, to: &str, web_root: &str) -> R<Value> {
    let (_, src, _) = site_dirs(owner, from, "")?;
    let dst = src.with_file_name(to);
    if std::fs::symlink_metadata(&dst).is_ok() {
        return Err(format!("The folder sites/{to} already exists."));
    }
    files::copy(owner, &format!("sites/{from}"), &format!("sites/{to}")).await?;
    // the copy gets its own login secret later; the copied plugin would point at the original's folder
    files::remove_tree_as(owner, &format!("sites/{to}/{PRIVATE_DIR}")).await?;
    let plugin = rel(to, web_root, MU_PLUGIN);
    let _ = files::delete(owner, vec![plugin]).await;
    // counted as the tenant: nothing outside its own files can be reached
    let d = dst.clone();
    let (n, b) = files::scope(owner)?.blocking(move |_| Ok(tally(&d))).await?;
    Ok(json!({ "path": dst.display().to_string(), "files": n, "bytes": b }))
}

pub async fn site_sync(owner: &str, from: &str, to: &str, exclude: &[String], delete: bool, log: &Log) -> R<Value> {
    wp::push_excludes(exclude)?;
    let (u, src, _) = site_dirs(owner, from, "")?;
    let (_, dst, _) = site_dirs(owner, to, "")?;
    if sys::which("rsync").is_none() {
        return Err("rsync is not installed on this server.".into());
    }
    let args = wp::rsync_args(&src.to_string_lossy(), &dst.to_string_lossy(), exclude, delete);
    log.line(format!("rsync sites/{from}/ → sites/{to}/{}", if delete { " (deleting extra files)" } else { "" }));
    let code = cmd("rsync").args(&args).run_as(&u).timeout(6 * 3600).stream(log).await?;
    // 24: some source files vanished while copying (fine for a live site)
    if code != 0 && code != 24 {
        return Err(format!("rsync failed (exit {code})."));
    }
    Ok(json!({ "ok": true }))
}

pub async fn restore_replace(owner: &str, site: &str, file: &str, log: &Log) -> R<Value> {
    let archive = Path::new(paths::BACKUP_DIR).join(owner).join(file);
    if !archive.is_file() {
        return Err(format!("{file}: not found."));
    }
    let (_, dir, _) = site_dirs(owner, site, "")?;
    let aside_name = format!(".{site}.before-restore-{}", now());
    // both renames happen inside the real sites folder, reached through a descriptor (tsafe): swapping `sites` for a
    // symlink while the restore runs cannot make root rename anything outside it
    let sites_fd = crate::tsafe::open_dir(dir.parent().ok_or("Invalid path.")?)?;
    crate::tsafe::rename_at(&sites_fd, site, &sites_fd, &aside_name).map_err(|e| format!("Could not move the current folder aside: {e}"))?;
    log.line(format!("Current folder kept as sites/{aside_name} until the restore finishes"));
    let restored = crate::backup::restore(owner, file, "", log).await;
    let back = matches!(crate::tsafe::stat_at(&sites_fd, site), Ok(Some(st)) if crate::tsafe::is_dir(&st));
    match restored {
        Ok(_) if back => {
            files::remove_tree_as(owner, &format!("sites/{aside_name}")).await?;
            log.line(format!("sites/{site} restored from {file}"));
            Ok(json!({ "restored": file }))
        }
        r => {
            let why = match r {
                Err(e) => e,
                Ok(_) => format!("{file} does not contain sites/{site}."),
            };
            let _ = files::remove_tree_as(owner, &format!("sites/{site}")).await;
            crate::tsafe::rename_at(&sites_fd, &aside_name, &sites_fd, site).map_err(|e| format!("{why}; putting the old folder back failed too: {e} (it is sites/{aside_name})"))?;
            Err(format!("{why} The previous folder was put back."))
        }
    }
}

pub async fn db_config_read(owner: &str, site: &str, web_root: &str) -> R<Value> {
    if let Some((f, t)) = wp_config(owner, site, web_root).await? {
        if let Some(c) = wp::parse_wp_config(&t) {
            let mut v = serde_json::to_value(c).map_err(|e| e.to_string())?;
            v["file"] = json!(f);
            return Ok(v);
        }
    }
    if let Some((f, t)) = laravel_env(owner, site, web_root).await? {
        if let Some(c) = wp::parse_laravel_env(&t) {
            let mut v = serde_json::to_value(c).map_err(|e| e.to_string())?;
            v["file"] = json!(f);
            return Ok(v);
        }
    }
    Ok(Value::Null)
}

/// Replace a site file's content as the tenant, keeping its mode.
async fn rewrite_as(owner: &str, rel_path: String, text: String) -> R<()> {
    files::scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel_path)?;
            let md = std::fs::symlink_metadata(&p).map_err(|e| format!("{rel_path}: {e}"))?;
            if md.file_type().is_symlink() {
                return Err(format!("{rel_path} is a symbolic link."));
            }
            let tmp = p.with_file_name(format!(".{}.cockpit.tmp", p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
            let _ = std::fs::remove_file(&tmp);
            write_new(&tmp, text.as_bytes(), md.mode() & 0o777)?;
            std::fs::rename(&tmp, &p).map_err(|e| format!("{rel_path}: {e}"))
        })
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn db_config_write(owner: &str, site: &str, web_root: &str, db_name: &str, db_user: &str, db_password: &str, url: Option<&str>) -> R<Value> {
    if let Some((f, t)) = wp_config(owner, site, web_root).await? {
        if wp::parse_wp_config(&t).is_some() {
            let out = wp::rewrite_wp_config(&t, db_name, db_user, db_password)?;
            rewrite_as(owner, f.clone(), out).await?;
            return Ok(json!({ "file": f, "kind": "wordpress" }));
        }
    }
    if let Some((f, t)) = laravel_env(owner, site, web_root).await? {
        let mut set = vec![("DB_DATABASE", db_name), ("DB_USERNAME", db_user), ("DB_PASSWORD", db_password)];
        if let Some(u) = url {
            set.push(("APP_URL", u));
        }
        let out = wp::rewrite_env(&t, &set)?;
        rewrite_as(owner, f.clone(), out).await?;
        return Ok(json!({ "file": f, "kind": "laravel" }));
    }
    Err("No wp-config.php or Laravel .env was found in the site.".into())
}

/// Mode a permission fix gives: folders u=rwx,g=rx (setgid kept/added), files u=rw,g=r (+x for the owner/group when
/// the owner could execute it), nothing for others.
pub fn fixed_mode(is_dir: bool, mode: u32) -> u32 {
    if is_dir {
        0o2750
    } else if mode & 0o100 != 0 {
        0o750
    } else {
        0o640
    }
}

pub async fn fix_permissions(owner: &str, site: &str) -> R<Value> {
    let (u, dir, _) = site_dirs(owner, site, "")?;
    files::scope(owner)?
        .blocking(move |_| {
            let (mut dirs, mut fl, mut skipped) = (0u64, 0u64, 0u64);
            let mut st = vec![dir];
            while let Some(p) = st.pop() {
                let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
                if m.file_type().is_symlink() {
                    continue;
                }
                if m.uid() != u.uid {
                    skipped += 1;
                    continue;
                }
                let want = fixed_mode(m.is_dir(), m.mode());
                if m.mode() & 0o7777 != want && std::fs::set_permissions(&p, std::fs::Permissions::from_mode(want)).is_err() {
                    skipped += 1;
                }
                if m.is_dir() {
                    dirs += 1;
                    if let Ok(rd) = std::fs::read_dir(&p) {
                        st.extend(rd.flatten().map(|e| e.path()));
                    }
                } else {
                    fl += 1;
                }
            }
            Ok(json!({ "dirs": dirs, "files": fl, "skipped": skipped }))
        })
        .await
}

#[cfg(test)]
#[path = "wordpress_it.rs"]
mod it;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_is_hmac_sha256_of_the_key_text() {
        // RFC 4231 test case 2 (= PHP hash_hmac('sha256', 'what do ya want for nothing?', 'Jefe')); the key file's
        // surrounding whitespace is ignored on both sides (PHP trims it too)
        assert_eq!(login_mac(" Jefe\n", "what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn passwords_and_randomness() {
        let a = random_password(24).unwrap();
        assert_eq!(a.len(), 24);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, random_password(24).unwrap());
        assert_eq!(random_hex(16).unwrap().len(), 32);
    }

    #[test]
    fn permission_modes() {
        assert_eq!(fixed_mode(true, 0o40777), 0o2750);
        assert_eq!(fixed_mode(false, 0o100666), 0o640);
        assert_eq!(fixed_mode(false, 0o100755), 0o750);
    }

    #[test]
    fn php_binary() {
        // unknown versions fall back to the default php
        assert_eq!(php_cli(Some("9.9")), "/usr/bin/php");
        assert_eq!(php_cli(Some("x; rm")), "/usr/bin/php");
    }

    #[test]
    fn rel_paths() {
        assert_eq!(rel("blog", "public_html", "wp-config.php"), "sites/blog/public_html/wp-config.php");
        assert_eq!(rel("blog", "", "wp-config.php"), "sites/blog/wp-config.php");
    }
}
