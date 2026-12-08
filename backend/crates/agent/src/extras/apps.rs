//! One-click apps into a site the API already created:
//! - WordPress: latest.tar.gz (sha1 checked) extracted as the tenant into sites/<name>/public_html, wp-config.php
//!   with the database and fresh local salts;
//! - Laravel: `composer create-project laravel/laravel` as the tenant into sites/<name>/app (the site's web root
//!   is app/public), .env pointed at the database, app key generated.
//!
//! Downloads happen as root into a private temp folder; everything inside the tenant's home is written by the
//! tenant's own processes (tar / composer / php run as the tenant, files through `files::scope`).
use crate::cmd::cmd;
use crate::files;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::security::{AppDb, AppKind};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const WP_URL: &str = "https://wordpress.org/latest.tar.gz";
const COMPOSER_INSTALLER: &str = "https://getcomposer.org/installer";
const COMPOSER_SIG: &str = "https://composer.github.io/installer.sig";
const COMPOSER_BIN: &str = "/usr/local/bin/composer";

/// Random bytes from the kernel.
fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let mut done = 0;
    while done < n {
        let r = unsafe { libc::getrandom(b[done..].as_mut_ptr() as *mut _, n - done, 0) };
        if r > 0 {
            done += r as usize;
        }
    }
    b
}

/// A 64-character salt from printable ASCII without quotes and backslashes (safe in a PHP '...' string).
pub fn salt() -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";
    random(64).iter().map(|b| SET[*b as usize % SET.len()] as char).collect()
}

/// Escape for a single-quoted PHP string.
fn php_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

/// wp-config.php from wp-config-sample.php.
pub fn render_wp_config(sample: &str, db: &AppDb, mut salt_fn: impl FnMut() -> String) -> String {
    let mut out = Vec::new();
    let mut fs_method_added = false;
    for line in sample.lines() {
        let l = line
            .replace("'database_name_here'", &format!("'{}'", php_str(&db.name)))
            .replace("'username_here'", &format!("'{}'", php_str(&db.user)))
            .replace("'password_here'", &format!("'{}'", php_str(&db.password)));
        let l = if l.contains("define( 'DB_HOST'") || l.contains("define('DB_HOST'") {
            l.replace("'localhost'", &format!("'{}'", php_str(&db.host)))
        } else {
            l
        };
        let l = if l.contains("'put your unique phrase here'") { l.replace("'put your unique phrase here'", &format!("'{}'", salt_fn())) } else { l };
        if !fs_method_added && (l.contains("That's all, stop editing") || l.contains("require_once ABSPATH")) {
            out.push("define( 'FS_METHOD', 'direct' );".to_string());
            out.push(String::new());
            fs_method_added = true;
        }
        out.push(l);
    }
    if !fs_method_added {
        out.push("define( 'FS_METHOD', 'direct' );".to_string());
    }
    out.join("\n") + "\n"
}

/// Set KEY=value in a .env text: replaces `KEY=...` or a commented `# KEY=...`, else appends.
pub fn set_env(text: &str, key: &str, value: &str) -> String {
    let needs_quotes = value.is_empty() || value.chars().any(|c| c.is_whitespace() || "#\"'$\\`".contains(c));
    let v = if needs_quotes { format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$")) } else { value.to_string() };
    let mut found = false;
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim_start().trim_start_matches('#').trim_start();
            if !found && t.starts_with(&format!("{key}=")) {
                found = true;
                format!("{key}={v}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("{key}={v}"));
    }
    lines.join("\n") + "\n"
}

/// True when a folder is missing, empty, or holds only the agent's placeholder index.html (possibly inside the
/// web root sub-folder `sub`).
fn is_fresh(p: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(p) else { return true };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let path = e.path();
        if n == "index.html" && std::fs::read_to_string(&path).map(|t| t.contains("This site is ready.") && t.len() < 1024).unwrap_or(false) {
            continue;
        }
        if path.is_dir() && is_fresh(&path) {
            continue;
        }
        return false;
    }
    true
}

/// Private temp folder for downloads (root only).
fn temp_dir() -> R<PathBuf> {
    let d = std::env::temp_dir().join(format!("neximus-dl-{}", random(6).iter().map(|b| format!("{b:02x}")).collect::<String>()));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(d)
}

async fn download(url: &str, to: &Path, log: &Log) -> R<()> {
    log.line(format!("Downloading {url}"));
    cmd("curl").args(["-fsSL", "--retry", "3", "--max-time", "900", "-o"]).arg(to).arg(url).timeout(1000).ok().await.map(|_| ())
}

async fn hash_of(tool: &str, file: &Path) -> R<String> {
    let out = cmd(tool).arg(file).ok().await?;
    Ok(out.split_whitespace().next().unwrap_or("").to_ascii_lowercase())
}

/// The newest installed PHP CLI.
fn php_cli() -> R<PathBuf> {
    let mut versions = crate::web::php_installed();
    versions.sort_by(|a, b| {
        let p = |v: &str| v.split('.').map(|x| x.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>();
        p(a).cmp(&p(b))
    });
    for v in versions.iter().rev() {
        // the host's PHP layout: Debian /usr/bin/php<v>, Remi /opt/remi/php<XY>/root/usr/bin/php, Arch php(-legacy)
        if let Some(p) = crate::php::cli_of(v).map(PathBuf::from).filter(|p| p.is_file()) {
            return Ok(p);
        }
    }
    sys::which("php").ok_or_else(|| "No PHP command line is installed (install PHP from the Services page).".into())
}

/// Make the target folder fresh (drop the placeholder) and create it, as the tenant. Returns its absolute path.
async fn prepare_target(owner: &str, rel: &str) -> R<PathBuf> {
    let r = rel.to_string();
    files::scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&r)?;
            if !is_fresh(&p) {
                return Err(format!("{r} is not empty: the app is installed only into an empty site folder."));
            }
            if p.exists() {
                std::fs::remove_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            }
            std::fs::DirBuilder::new().recursive(true).create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(p)
        })
        .await
}

pub async fn install(name: &str, owner: &str, app: AppKind, db: Option<&AppDb>, site_url: &str, log: &Log) -> R<Value> {
    cockpit_proto::validate::slug(name)?;
    cockpit_proto::validate::username(owner)?;
    let user = sys::tenant(owner)?;
    let site_rel = format!("sites/{name}");
    // the site must exist (SiteApply made it)
    let exists_rel = site_rel.clone();
    let site_ok = files::scope(owner)?.blocking(move |s| Ok(s.resolve(&exists_rel)?.is_dir())).await?;
    if !site_ok {
        return Err(format!("The site {name} has no folder yet."));
    }
    match app {
        AppKind::Wordpress => wordpress(owner, &user, &format!("{site_rel}/public_html"), db, site_url, log).await,
        AppKind::Laravel => laravel(owner, &user, &format!("{site_rel}/app"), db, site_url, log).await,
    }
}

async fn wordpress(owner: &str, user: &sys::UserInfo, rel: &str, db: Option<&AppDb>, site_url: &str, log: &Log) -> R<Value> {
    let db = db.ok_or("WordPress needs a database.")?;
    let target = prepare_target(owner, rel).await?;
    let tmp = temp_dir()?;
    let result = async {
        let tgz = tmp.join("wordpress.tar.gz");
        let sum = tmp.join("wordpress.tar.gz.sha1");
        download(WP_URL, &tgz, log).await?;
        download(&format!("{WP_URL}.sha1"), &sum, log).await?;
        let want = std::fs::read_to_string(&sum).map_err(|e| e.to_string())?.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        let got = hash_of("sha1sum", &tgz).await?;
        if want.len() != 40 || want != got {
            return Err("The WordPress download does not match its checksum.".to_string());
        }
        log.line("Checksum OK. Extracting…");
        let f = std::fs::File::open(&tgz).map_err(|e| e.to_string())?;
        cmd("tar")
            .args(["-xz", "-f", "-", "--no-same-owner", "--no-same-permissions", "--strip-components=1", "-C"])
            .arg(&target)
            .stdin_file(f)
            .run_as(user)
            .timeout(1800)
            .stream_ok(log)
            .await?;
        Ok(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&tmp);
    result?;
    // wp-config.php, read and written as the tenant
    let r = rel.to_string();
    let dbc = db.clone();
    files::scope(owner)?
        .blocking(move |s| {
            let sample = s.resolve(&format!("{r}/wp-config-sample.php"))?;
            let text = std::fs::read_to_string(&sample).map_err(|e| format!("{}: {e}", sample.display()))?;
            let cfg = render_wp_config(&text, &dbc, salt);
            let dst = s.resolve(&format!("{r}/wp-config.php"))?;
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
            f.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
            Ok(())
        })
        .await?;
    log.line("WordPress is in place. Finish the setup in the browser.");
    Ok(json!({ "app": "wordpress", "path": rel, "setup_url": format!("{}/wp-admin/install.php", site_url.trim_end_matches('/')) }))
}

async fn ensure_composer(php: &Path, log: &Log) -> R<PathBuf> {
    if Path::new(COMPOSER_BIN).is_file() {
        return Ok(PathBuf::from(COMPOSER_BIN));
    }
    if let Some(p) = sys::which("composer") {
        return Ok(p);
    }
    let tmp = temp_dir()?;
    let r = async {
        let inst = tmp.join("composer-setup.php");
        let sig = tmp.join("installer.sig");
        download(COMPOSER_INSTALLER, &inst, log).await?;
        download(COMPOSER_SIG, &sig, log).await?;
        let want = std::fs::read_to_string(&sig).map_err(|e| e.to_string())?.trim().to_ascii_lowercase();
        let got = hash_of("sha384sum", &inst).await?;
        if want.len() != 96 || want != got {
            return Err("The Composer installer does not match its signature.".to_string());
        }
        cmd(&php.to_string_lossy()).arg(&inst).args(["--install-dir=/usr/local/bin", "--filename=composer", "--quiet"]).cwd(&tmp).timeout(600).stream_ok(log).await?;
        Ok(PathBuf::from(COMPOSER_BIN))
    }
    .await;
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

async fn laravel(owner: &str, user: &sys::UserInfo, rel: &str, db: Option<&AppDb>, site_url: &str, log: &Log) -> R<Value> {
    let php = php_cli()?;
    let composer = ensure_composer(&php, log).await?;
    let target = prepare_target(owner, rel).await?;
    // composer refuses a non-empty folder; prepare_target left it empty
    let home = PathBuf::from(cockpit_proto::paths::tenant_home(owner));
    let ctmp = home.join("tmp");
    let php_s = php.to_string_lossy().into_owned();
    let as_tenant = |prog: &str| {
        cmd(prog)
            .run_as(user)
            .env("COMPOSER_HOME", &ctmp.join(".composer").to_string_lossy())
            .env("COMPOSER_CACHE_DIR", &ctmp.join(".composer-cache").to_string_lossy())
            .env("TMPDIR", &ctmp.to_string_lossy())
            .env("COMPOSER_NO_INTERACTION", "1")
    };
    log.line("composer create-project laravel/laravel (this takes a few minutes)…");
    as_tenant(&php_s)
        .arg(&composer)
        .args(["create-project", "--no-interaction", "--prefer-dist", "--no-progress", "laravel/laravel"])
        .arg(&target)
        .timeout(3600)
        .stream_ok(log)
        .await?;
    // .env
    let r = rel.to_string();
    let url = site_url.trim_end_matches('/').to_string();
    let dbc = db.cloned();
    files::scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&format!("{r}/.env"))?;
            let mut text = std::fs::read_to_string(&p).unwrap_or_default();
            text = set_env(&text, "APP_URL", &url);
            text = set_env(&text, "APP_ENV", "production");
            text = set_env(&text, "APP_DEBUG", "false");
            if let Some(d) = &dbc {
                for (k, v) in [("DB_CONNECTION", "mysql"), ("DB_HOST", "127.0.0.1"), ("DB_PORT", "3306"), ("DB_DATABASE", d.name.as_str()), ("DB_USERNAME", d.user.as_str()), ("DB_PASSWORD", d.password.as_str())] {
                    text = set_env(&text, k, v);
                }
            }
            // replace in place (keeps the tenant as owner)
            std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(())
        })
        .await?;
    as_tenant(&php_s).arg("artisan").args(["key:generate", "--force"]).cwd(&target).timeout(300).stream_ok(log).await?;
    let _ = as_tenant(&php_s).arg("artisan").arg("config:clear").cwd(&target).timeout(300).stream(log).await;
    if db.is_some() {
        match as_tenant(&php_s).arg("artisan").args(["migrate", "--force"]).cwd(&target).timeout(900).stream(log).await {
            Ok(0) => log.line("Database tables created."),
            _ => log.line("Warning: `php artisan migrate` did not succeed; run it later from the terminal."),
        }
    }
    log.line("Laravel is installed.");
    Ok(json!({ "app": "laravel", "path": rel, "url": site_url }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "<?php\ndefine( 'DB_NAME', 'database_name_here' );\ndefine( 'DB_USER', 'username_here' );\ndefine( 'DB_PASSWORD', 'password_here' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( 'AUTH_KEY',         'put your unique phrase here' );\ndefine( 'NONCE_SALT',       'put your unique phrase here' );\n$table_prefix = 'wp_';\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n";

    #[test]
    fn wp_config() {
        let db = AppDb { name: "budi_blog".into(), user: "budi_blog".into(), password: "it's\\secret".into(), host: "localhost".into() };
        let mut n = 0;
        let out = render_wp_config(SAMPLE, &db, || {
            n += 1;
            format!("SALT{n}")
        });
        assert!(out.contains("define( 'DB_NAME', 'budi_blog' );"));
        assert!(out.contains("define( 'DB_PASSWORD', 'it\\'s\\\\secret' );"));
        assert!(out.contains("'SALT1'") && out.contains("'SALT2'"));
        assert!(!out.contains("put your unique phrase here"));
        let fs = out.find("FS_METHOD").unwrap();
        assert!(fs < out.find("That's all").unwrap());
        let s = salt();
        assert_eq!(s.len(), 64);
        assert!(!s.contains('\'') && !s.contains('\\'));
    }

    #[test]
    fn env_edit() {
        let env = "APP_URL=http://localhost\nDB_CONNECTION=sqlite\n# DB_HOST=127.0.0.1\n# DB_PASSWORD=\n";
        let e = set_env(env, "APP_URL", "https://blog.example.com");
        let e = set_env(&e, "DB_HOST", "127.0.0.1");
        let e = set_env(&e, "DB_PASSWORD", "p@ss word$");
        let e = set_env(&e, "NEW_KEY", "x");
        assert!(e.contains("APP_URL=https://blog.example.com\n"));
        assert!(e.contains("\nDB_HOST=127.0.0.1\n"));
        assert!(e.contains("DB_PASSWORD=\"p@ss word\\$\""));
        assert!(e.ends_with("NEW_KEY=x\n"));
    }

    #[test]
    fn freshness() {
        let d = crate::testutil::tempdir("apps");
        assert!(is_fresh(&d.join("missing")));
        std::fs::create_dir_all(d.join("public_html")).unwrap();
        std::fs::write(d.join("public_html/index.html"), "<h1>This site is ready.</h1>").unwrap();
        assert!(is_fresh(&d));
        std::fs::write(d.join("public_html/x.php"), "<?php").unwrap();
        assert!(!is_fresh(&d));
    }
}
