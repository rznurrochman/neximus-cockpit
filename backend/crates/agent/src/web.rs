//! nginx and PHP-FPM: bootstrap files, sites, proxies, logs. Every change is a transaction: back up, write,
//! `nginx -t` (and `php-fpmX.Y -t`), restore on failure; reload only when the service runs (during a migration
//! the new nginx may still be stopped while aaPanel's serves).
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::sys::{self, R};
use cockpit_proto::platform;
use cockpit_proto::render::{self, Ctx};
use cockpit_proto::{paths, Engine, LogKind, ProxySpec, SiteKind, SiteSpec};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

/// One nginx / php-fpm change at a time.
pub static LOCK: Mutex<()> = Mutex::const_new(());

/// "nginx version: nginx/1.26.2" → (1, 26, 2)
pub fn parse_nginx_version(text: &str) -> Option<(u32, u32, u32)> {
    let v = text.split("nginx/").nth(1)?.split_whitespace().next()?;
    let p: Vec<u32> = v.split('.').map(|x| x.trim_matches(|c: char| !c.is_ascii_digit()).parse().unwrap_or(0)).collect();
    Some((*p.first()?, p.get(1).copied().unwrap_or(0), p.get(2).copied().unwrap_or(0)))
}

pub async fn nginx_version() -> Option<(u32, u32, u32)> {
    let o = cmd("nginx").arg("-v").output().await.ok()?;
    parse_nginx_version(&format!("{}{}", o.stderr, o.stdout))
}

/// `user` directive of nginx.conf (main context).
pub fn parse_web_user(conf: &str) -> Option<String> {
    let nodes = cockpit_proto::nginxconf::parse(conf).ok()?;
    nodes.iter().find(|n| n.name == "user").map(|n| n.arg(0).to_string()).filter(|u| !u.is_empty())
}

pub async fn detect_ctx() -> Ctx {
    let http2_directive = nginx_version().await.map(|v| v >= (1, 25, 1)).unwrap_or(true);
    let conf = std::fs::read_to_string("/etc/nginx/nginx.conf").unwrap_or_default();
    let web_user = parse_web_user(&conf)
        .filter(|u| sys::user(u).is_some())
        .or_else(|| ["www-data", "nginx", "http"].iter().find(|u| sys::user(u).is_some()).map(|u| u.to_string()))
        .unwrap_or_else(|| "www-data".into());
    let ipv6 = std::fs::read_to_string("/proc/net/if_inet6").map(|t| !t.trim().is_empty()).unwrap_or(false);
    Ctx { ipv6, http2_directive, web_user, proxy_secret: published_proxy_secret() }
}

/// The published X-Cockpit-Proxy secret (None until `proxy_secret_upgrade` published one).
pub fn published_proxy_secret() -> Option<String> {
    read_secret(Path::new(paths::PROXY_SECRET))
}

fn read_secret(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| render::valid_proxy_secret(s))
}

fn new_secret() -> R<String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(hex::encode(b))
}

/// Make every panel-facing vhost (panel port, panel domain, status pages: our managed files in the http/ dir that
/// proxy to the API port) send the X-Cockpit-Proxy secret, then publish the secret for the API.
///
/// Safe upgrade: the API keeps today's behaviour (trusting X-Real-IP from loopback) while the secret file does not
/// exist, and switches to "only with the secret" once it does. So the secret is published only AFTER nginx was
/// reloaded with the header; on any failure it stays pending and the next start tries again. Idempotent: runs at
/// every agent start (it also refreshes vhosts written by an older agent).
pub async fn proxy_secret_upgrade(api_port: u16) -> R<Value> {
    let _g = LOCK.lock().await;
    let http = Path::new(paths::NGINX_HTTP);
    if !http.is_dir() {
        return Ok(json!({"skipped": "no nginx config dir"}));
    }
    let published = published_proxy_secret();
    let secret = match published.clone().or_else(|| read_secret(Path::new(paths::PROXY_SECRET_PENDING))) {
        Some(s) => s,
        None => {
            let s = new_secret()?;
            fsx::write_atomic(Path::new(paths::PROXY_SECRET_PENDING), format!("{s}\n").as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
            s
        }
    };
    let mut changes = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(http).map_err(|e| e.to_string())?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for f in entries.into_iter().filter(|f| f.extension().is_some_and(|x| x == "conf")) {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        if let Some(new) = render::patch_proxy_secret(&text, api_port, &secret) {
            changes.push((f, Some(new)));
        }
    }
    let patched = changes.len();
    if patched > 0 {
        nginx_apply(changes).await.map_err(|e| format!("adding the proxy secret to the panel vhosts failed (kept the old ones): {e}"))?;
    }
    if published.is_none() {
        let gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
        fsx::write_atomic(Path::new(paths::PROXY_SECRET), format!("{secret}\n").as_bytes(), 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(paths::PROXY_SECRET_PENDING);
    }
    Ok(json!({"patched": patched, "published": published.is_none()}))
}

/// Write/remove files, test nginx, reload when running; restore everything on failure.
pub async fn nginx_apply(mut changes: Vec<(PathBuf, Option<String>)>) -> R<()> {
    // shared files the site configs rely on, when missing (fresh install, restore, before the first site apply)
    let globals = crate::protect::missing_globals(&changes);
    changes.extend(globals);
    let mut saved = Vec::new();
    for (p, _) in &changes {
        saved.push((p.clone(), fsx::read_opt(p)));
    }
    let restore = |saved: &Vec<(PathBuf, Option<Vec<u8>>)>| {
        for (p, old) in saved {
            match old {
                Some(b) => {
                    let _ = fsx::write_atomic(p, b, 0o644, None);
                }
                None => {
                    let _ = fsx::remove_if_exists(p);
                }
            }
        }
    };
    for (p, content) in &changes {
        let r = match content {
            Some(c) => fsx::write_atomic(p, c.as_bytes(), 0o644, None),
            None => fsx::remove_if_exists(p).map(|_| ()),
        };
        if let Err(e) = r {
            restore(&saved);
            return Err(format!("{}: {e}", p.display()));
        }
    }
    let t = cmd("nginx").arg("-t").output().await?;
    if !t.ok() {
        restore(&saved);
        return Err(format!("nginx rejected the configuration (nothing was changed):\n{}", t.message()));
    }
    if is_active("nginx").await {
        if let Err(e) = cmd("systemctl").args(["reload", "nginx"]).ok().await {
            restore(&saved);
            let _ = cmd("systemctl").args(["reload", "nginx"]).ok().await;
            return Err(format!("nginx did not reload: {e}"));
        }
    }
    Ok(())
}

pub async fn bootstrap(panel_port: Option<u16>, api_port: u16) -> R<Value> {
    let _g = LOCK.lock().await;
    let ctx = detect_ctx().await;
    for d in [paths::NGINX_ROOT, paths::NGINX_SITES, paths::NGINX_HTTP, paths::NGINX_SNIPPETS, render::LOG_DIR] {
        fsx::ensure_dir(Path::new(d), 0o755, Some((0, 0))).map_err(|e| format!("{d}: {e}"))?;
    }
    fsx::ensure_dir(&Path::new(paths::ACME_ROOT).join(".well-known/acme-challenge"), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    let _ = fsx::ensure_dir(Path::new(paths::ACME_ROOT), 0o755, Some((0, 0)));
    let _ = fsx::ensure_dir(&Path::new(paths::ACME_ROOT).join(".well-known"), 0o755, Some((0, 0)));
    // Debian's stock default site would fight our default_server
    let stock = Path::new("/etc/nginx/sites-enabled/default");
    if std::fs::read_link(stock).map(|t| t.ends_with("sites-available/default")).unwrap_or(false) {
        let _ = std::fs::remove_file(stock);
    }
    let mut changes: Vec<(PathBuf, Option<String>)> = render::base_files(&ctx).into_iter().map(|(p, c)| (PathBuf::from(p), Some(c))).collect();
    // light WAF variables every site references (the admin's settings are kept when they exist)
    changes.extend(crate::security::global_defaults_if_missing());
    if let Some(port) = panel_port {
        panel_cert().await?;
        changes.push((Path::new(paths::NGINX_HTTP).join("10-panel.conf"), Some(render::panel_config(port, api_port, &ctx))));
    }
    // certbot deploy hook: reload nginx after each renewal
    let hook = "#!/bin/sh\n# Managed by Neximus Cockpit\nnginx -t -q && { systemctl reload nginx 2>/dev/null || nginx -s reload; }\n";
    fsx::write_atomic(Path::new(paths::CERTBOT_DEPLOY_HOOK), hook.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    nginx_apply(changes).await?;
    Ok(json!({ "web_user": ctx.web_user, "ipv6": ctx.ipv6, "http2_directive": ctx.http2_directive }))
}

/// Self-signed certificate for the panel port until a domain is attached.
async fn panel_cert() -> R<()> {
    let dir = Path::new(paths::CERT_DIR).join("panel");
    if dir.join("fullchain.pem").exists() && dir.join("privkey.pem").exists() {
        return Ok(());
    }
    fsx::ensure_dir(&dir, 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    let host = sys::hostname();
    cmd("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj"])
        .arg(format!("/CN={}", if host.is_empty() { "neximus" } else { &host }))
        .arg("-keyout")
        .arg(dir.join("privkey.pem"))
        .arg("-out")
        .arg(dir.join("fullchain.pem"))
        .ok()
        .await?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir.join("privkey.pem"), std::fs::Permissions::from_mode(0o600));
    Ok(())
}

fn conf_path(name: &str) -> PathBuf {
    Path::new(paths::NGINX_SITES).join(format!("{name}.conf"))
}

fn cert_present(tls: &cockpit_proto::Tls) -> R<()> {
    if let Some(name) = &tls.cert {
        let (c, k) = paths::cert_paths(name, tls.letsencrypt);
        if !Path::new(&c).exists() || !Path::new(&k).exists() {
            return Err(format!("The certificate \"{name}\" is not on the server yet ({c})."));
        }
    }
    Ok(())
}

/// Installed PHP-FPM builds of the host's layout (sys::php_slots, synchronous): Debian /usr/sbin/php-fpm<v>, Remi
/// /opt/remi/php<XY>/root/usr/sbin/php-fpm, Arch /usr/bin/php-fpm(-legacy) with the version its CLI reports (cached
/// per binary until the package changes it).
fn php_slots() -> Vec<platform::PhpSlot> {
    php_slots_in(Path::new("/"), &sys::platform().php_with(vec![]), arch_slot_version)
}

/// `php_slots` on a file tree (`root` = "/" on a server, a fixture in tests); `version_of` asks an Arch CLI.
fn php_slots_in(root: &Path, layout: &platform::PhpLayout, version_of: impl Fn(&str) -> Option<String>) -> Vec<platform::PhpSlot> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root.join(layout.probe_dir().trim_start_matches('/'))) else { return out };
    let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for n in names {
        let Some(mut slot) = layout.slot_from_entry(&n) else { continue };
        match layout.kind {
            platform::PhpKind::Sury => {}
            platform::PhpKind::RemiScl => {
                if !root.join(format!("{}/{n}/root/usr/sbin/php-fpm", layout.probe_dir().trim_start_matches('/'))).exists() {
                    continue;
                }
            }
            platform::PhpKind::Arch => {
                let Some(b) = layout.resolve(&slot.id) else { continue };
                match version_of(&b.cli_bin()) {
                    Some(v) => slot.version = v,
                    None => continue,
                }
            }
        }
        out.push(slot);
    }
    out
}

/// x.y of an Arch slot's CLI (`php -n -r`), cached by the binary's modification time.
fn arch_slot_version(cli: &str) -> Option<String> {
    static CACHE: std::sync::Mutex<Vec<(String, std::time::SystemTime, String)>> = std::sync::Mutex::new(Vec::new());
    let mtime = std::fs::metadata(cli).and_then(|m| m.modified()).ok()?;
    if let Ok(c) = CACHE.lock() {
        if let Some((_, _, v)) = c.iter().find(|(p, t, _)| p == cli && *t == mtime) {
            return Some(v.clone());
        }
    }
    let o = std::process::Command::new(cli).args(["-n", "-r", platform::PHP_VERSION_SNIPPET]).env_clear().env("PATH", crate::cmd::PATH).output().ok()?;
    let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if !o.status.success() || cockpit_proto::validate::php_version(&v).is_err() {
        return None;
    }
    if let Ok(mut c) = CACHE.lock() {
        c.retain(|(p, _, _)| p != cli);
        c.push((cli.to_string(), mtime, v.clone()));
    }
    Some(v)
}

/// Installed PHP-FPM versions ("8.3", ...). Also publishes the slots process-wide (paths, units and packages of
/// the host resolve through them on Arch).
pub fn php_installed() -> Vec<String> {
    let slots = php_slots();
    platform::set_host_php_slots(slots.clone());
    let mut out: Vec<String> = slots.into_iter().map(|s| s.version).collect();
    out.sort();
    out.dedup();
    out
}

/// This host's build of an installed version.
fn php_build(v: &str) -> Option<platform::PhpBuild> {
    platform::host_php().resolve(v)
}

/// Pool files of a site in every PHP version.
fn pools_of(name: &str) -> Vec<(String, PathBuf)> {
    php_installed().into_iter().map(|v| (v.clone(), PathBuf::from(paths::php_pool_file(&v, name)))).filter(|(_, p)| p.exists()).collect()
}

async fn php_reload(v: &str) -> R<()> {
    let unit = php_build(v).map(|b| b.unit()).unwrap_or_else(|| format!("php{v}-fpm"));
    if is_active(&unit).await {
        cmd("systemctl").args(["reload", &unit]).ok().await.map_err(|e| format!("{unit} did not reload: {e}"))?;
    } else {
        // a new install may not run yet
        let _ = cmd("systemctl").args(["enable", "--now", &unit]).ok().await;
    }
    Ok(())
}

/// Put the site's pool in `want` (or nowhere), test, reload the versions that changed.
async fn php_apply(site: &SiteSpec, want: Option<(&str, String)>) -> R<()> {
    let old = pools_of(&site.name);
    let mut touched: Vec<String> = Vec::new();
    let mut saved: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    for (v, p) in &old {
        if want.as_ref().map(|(w, _)| *w != v.as_str()).unwrap_or(true) {
            saved.push((p.clone(), fsx::read_opt(p)));
            let _ = fsx::remove_if_exists(p);
            touched.push(v.clone());
        }
    }
    if let Some((v, text)) = &want {
        let p = PathBuf::from(paths::php_pool_file(v, &site.name));
        let fpm = match php_build(v) {
            Some(b) if Path::new(&b.fpm_bin()).exists() => b.fpm_bin(),
            _ => return Err(format!("PHP {v} is not installed. Install it first (System → Packages).")),
        };
        if let Some(b) = php_build(v).filter(|b| b.kind != platform::PhpKind::Sury) {
            // the sites' sockets live in /run/php (Debian's php-fpm creates it; Remi and Arch do not); ensure_dir labels
            // it for SELinux (httpd_var_run_t)
            let _ = fsx::ensure_dir(Path::new(&paths::php_socket(&site.name)).parent().unwrap_or(Path::new("/run/php")), 0o755, None);
            crate::php::selinux_jit_off(&b);
        }
        saved.push((p.clone(), fsx::read_opt(&p)));
        fsx::write_atomic(&p, text.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
        let t = cmd(&fpm).arg("-t").output().await?;
        if !t.ok() {
            for (p, b) in &saved {
                match b {
                    Some(b) => {
                        let _ = fsx::write_atomic(p, b, 0o644, Some((0, 0)));
                    }
                    None => {
                        let _ = fsx::remove_if_exists(p);
                    }
                }
            }
            return Err(format!("PHP-FPM {v} rejected the pool:\n{}", t.message()));
        }
        touched.push(v.to_string());
    }
    touched.sort();
    touched.dedup();
    for v in touched {
        php_reload(&v).await?;
    }
    Ok(())
}

const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>It works</title><style>body{font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0;color:#334}</style><h1>This site is ready.</h1>\n";

pub async fn site_apply(site: &SiteSpec) -> R<Value> {
    let _g = LOCK.lock().await;
    let ctx = detect_ctx().await;
    sys::tenant(&site.owner)?;
    let web = cockpit_proto::validate::clean_rel(&site.web_root);
    let rel_root = if web.is_empty() { format!("sites/{}", site.name) } else { format!("sites/{}/{web}", site.name) };
    // app sites (phase 12 F9) start empty: the app's own files go there
    let placeholder = if site.kind == SiteKind::App { None } else { Some(PLACEHOLDER.to_string()) };
    crate::files::ensure_site_dir(&site.owner, &rel_root, placeholder).await?;
    // PHP-FPM pool for nginx and Apache sites; OpenLiteSpeed starts LSPHP itself
    let php_on = site.enabled && site.kind == SiteKind::Php && site.engine != Engine::Ols;
    let pool = if php_on {
        let v = site.php_version.as_deref().ok_or("Choose a PHP version.")?;
        Some((v, render::php_pool(site, &ctx)))
    } else {
        None
    };
    if site.enabled {
        cert_present(&site.tls)?;
    }
    // WAF/ModSecurity files first: refuses ModSecurity before anything changes when the module is missing
    let mut changes = crate::security::site_changes(&site.name, &site.waf, site.enabled).await?;
    php_apply(site, pool).await?;
    // the engine's own files first (tested, restored on failure), then nginx points at it
    let mut saved = crate::engines::Saved::default();
    if site.enabled && site.engine == Engine::Apache {
        saved.merge(crate::engines::apache_site(&site.name, Some(site)).await?);
    }
    if site.enabled && site.engine == Engine::Ols {
        saved.merge(crate::engines::ols_site(&site.name, Some(site), &ctx).await?);
    }
    // an app's service first (nginx then points at its port); a crashing app is a warning, not an error
    let mut warnings = Vec::new();
    if site.kind == SiteKind::App {
        warnings.extend(crate::apprun::apply(site).await?);
    }
    let content = if site.enabled { Some(render::site_config(site, &ctx)) } else { None };
    changes.push((conf_path(&site.name), content));
    if let Err(e) = nginx_apply(changes).await {
        saved.restore().await;
        return Err(e);
    }
    if site.kind != SiteKind::App {
        if let Err(e) = crate::apprun::remove(&site.name).await {
            warnings.push(format!("App service: {e}"));
        }
    }
    // the engines the site left (or all of them when disabled)
    if !(site.enabled && site.engine == Engine::Apache) {
        if let Err(e) = crate::engines::apache_site(&site.name, None).await {
            warnings.push(format!("Apache: {e}"));
        }
    }
    if !(site.enabled && site.engine == Engine::Ols) {
        if let Err(e) = crate::engines::ols_site(&site.name, None, &ctx).await {
            warnings.push(format!("OpenLiteSpeed: {e}"));
        }
    }
    Ok(json!({ "root": render::site_root(site), "enabled": site.enabled, "engine": site.engine, "warnings": warnings }))
}

pub async fn site_remove(name: &str, owner: &str, remove_files: bool) -> R<Value> {
    let _g = LOCK.lock().await;
    let mut changes = vec![(conf_path(name), None)];
    changes.extend(crate::security::removal_changes(name));
    nginx_apply(changes).await?;
    let mut touched = Vec::new();
    for (v, p) in pools_of(name) {
        let _ = fsx::remove_if_exists(&p);
        touched.push(v);
    }
    for v in touched {
        let _ = php_reload(&v).await;
    }
    let ctx = detect_ctx().await;
    let _ = crate::engines::apache_site(name, None).await;
    let _ = crate::engines::ols_site(name, None, &ctx).await;
    let _ = crate::apprun::remove(name).await;
    for kind in ["access", "error"] {
        for e in [Engine::Nginx, Engine::Apache, Engine::Ols] {
            let _ = fsx::remove_if_exists(&crate::engines::log_path(e, name, kind));
        }
    }
    if remove_files && owner != "root" {
        crate::files::remove_tree_as(owner, &format!("sites/{name}")).await?;
    }
    Ok(json!({ "removed": name }))
}

pub async fn proxy_apply(p: &ProxySpec) -> R<Value> {
    let _g = LOCK.lock().await;
    let ctx = detect_ctx().await;
    if p.enabled {
        cert_present(&p.tls)?;
    }
    let mut changes = crate::security::site_changes(&p.name, &p.waf, p.enabled).await?;
    let content = if p.enabled { Some(render::proxy_config(p, &ctx)) } else { None };
    changes.push((conf_path(&p.name), content));
    nginx_apply(changes).await?;
    Ok(json!({ "enabled": p.enabled }))
}

pub async fn proxy_remove(name: &str) -> R<Value> {
    let _g = LOCK.lock().await;
    let mut changes = vec![(conf_path(name), None)];
    changes.extend(crate::security::removal_changes(name));
    nginx_apply(changes).await?;
    for kind in ["access", "error"] {
        let _ = fsx::remove_if_exists(&Path::new(render::LOG_DIR).join(format!("{name}.{kind}.log")));
    }
    Ok(json!({ "removed": name }))
}

pub fn config_read(name: &str) -> R<Value> {
    match std::fs::read_to_string(conf_path(name)) {
        Ok(t) => Ok(json!({ "text": t, "written": true })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({ "text": "", "written": false })),
        Err(e) => Err(e.to_string()),
    }
}

pub async fn read_log(owner: &str, site: &str, kind: LogKind, lines: u32, source: Engine) -> R<Value> {
    let text = match kind {
        LogKind::Access | LogKind::Error => {
            let k = if kind == LogKind::Access { "access" } else { "error" };
            let p = crate::engines::log_path(source, site, k);
            match fsx::tail(&p, lines as usize) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e.to_string()),
            }
        }
        LogKind::Php => crate::files::tail_as(owner, &format!("logs/{site}.php-error.log"), lines as usize).await?,
    };
    Ok(json!({ "text": text }))
}

/// Installed and offered PHP versions (`Op::PhpVersions`). Debian: the static lists, as before the port. RHEL: the
/// versions Remi builds; Arch: the php / php-legacy slots with their real versions (both probed in the background,
/// cached for hours; the first answer after a start may still be the static list / the installed slots).
pub fn php_versions() -> Value {
    let installed = php_installed();
    crate::php::ensure_default_cli(&installed);
    let layout = platform::host_php();
    if layout.kind != platform::PhpKind::Sury {
        crate::php::spawn_repo_refresh();
    }
    let lsphp_available: &[&str] = if sys::platform().supports(platform::Feature::Lsphp) { cockpit_proto::php::LSPHP_VERSIONS } else { &[] };
    json!({
        "cli_default": crate::php::cli_default_version(&installed),
        "installed": installed,
        "available": layout.offered_versions(),
        "lsphp": crate::engines::lsphp_installed(),
        "lsphp_available": lsphp_available,
        "layout": layout.kind,
        // Arch: which slot ("current" / "legacy") carries a version
        "slots": layout.slots.iter().chain(layout.repo.iter()).map(|s| json!({"id": s.id, "version": s.version, "installed": layout.slots.contains(s)})).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_nginx_version("nginx version: nginx/1.26.2\n"), Some((1, 26, 2)));
        assert_eq!(parse_nginx_version("nginx version: nginx/1.18.0 (Ubuntu)"), Some((1, 18, 0)));
        assert!(parse_nginx_version("nginx version: nginx/1.25.1").unwrap() >= (1, 25, 1));
        assert_eq!(parse_nginx_version("bash: nginx: not found"), None);
    }

    #[test]
    fn web_user() {
        assert_eq!(parse_web_user("user www-data;\nworker_processes auto;\nevents {}\n").as_deref(), Some("www-data"));
        assert_eq!(parse_web_user("user  nginx nginx;\n").as_deref(), Some("nginx"));
        assert_eq!(parse_web_user("events {}\n"), None);
    }

    fn touch(root: &Path, rel: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }

    /// Installed builds per family, from file trees laid out like the real packages (ondrej php8.3-fpm; Remi
    /// php83-php-fpm + php82-php-fpm and the unrelated /opt/remi/libzip seen on Rocky 9; Arch php-fpm +
    /// php-legacy-fpm, where /usr/sbin is a link to /usr/bin).
    #[test]
    fn php_slots_per_family() {
        use cockpit_proto::platform::{Family, Platform, PhpSlot};
        let slot = |id: &str, v: &str| PhpSlot { id: id.into(), version: v.into() };
        let d = crate::testutil::tempdir("slots-deb");
        for f in ["usr/sbin/php-fpm8.3", "usr/sbin/php-fpm7.4", "usr/sbin/php-fpm", "usr/sbin/nginx"] {
            touch(&d, f);
        }
        let deb = Platform::generic(Family::Debian).php_with(vec![]);
        assert_eq!(php_slots_in(&d, &deb, |_| None), [slot("7.4", "7.4"), slot("8.3", "8.3")]);

        let r = crate::testutil::tempdir("slots-remi");
        for f in ["opt/remi/php83/root/usr/sbin/php-fpm", "opt/remi/php82/root/usr/sbin/php-fpm", "opt/remi/php81/root/usr/bin/php", "opt/remi/libzip/lib64/libzip.so"] {
            touch(&r, f);
        }
        let remi = Platform::generic(Family::Rhel).php_with(vec![]);
        assert_eq!(php_slots_in(&r, &remi, |_| None), [slot("8.2", "8.2"), slot("8.3", "8.3")], "CLI-only php81 is not an FPM build");

        let a = crate::testutil::tempdir("slots-arch");
        for f in ["usr/bin/php-fpm", "usr/bin/php-fpm-legacy", "usr/bin/php", "usr/bin/php-legacy", "usr/bin/php-config"] {
            touch(&a, f);
        }
        let arch = Platform::generic(Family::Arch).php_with(vec![]);
        // what `php -n -r` printed on archlinux (php 8.5.13, php-legacy 8.3.37)
        let ask = |cli: &str| match cli {
            "/usr/bin/php" => Some("8.5".to_string()),
            "/usr/bin/php-legacy" => Some("8.3".to_string()),
            _ => None,
        };
        assert_eq!(php_slots_in(&a, &arch, ask), [slot("current", "8.5"), slot("legacy", "8.3")]);
        assert_eq!(php_slots_in(&a, &arch, |_| None), [], "a CLI that does not answer is not a slot");
        for x in [d, r, a] {
            let _ = std::fs::remove_dir_all(x);
        }
    }
}

/// The panel on its own domain (render::panel_domain_config), with an optional basic auth gate.
pub async fn panel_domain_apply(domain: Option<&str>, cert: Option<&str>, user: Option<&str>, password: Option<&str>, waf: bool) -> R<Value> {
    let _g = LOCK.lock().await;
    let conf = PathBuf::from(render::PANEL_DOMAIN_CONF);
    let htp = PathBuf::from(render::PANEL_HTPASSWD);
    let Some(domain) = domain else {
        nginx_apply(vec![(conf, None)]).await?;
        let _ = fsx::remove_if_exists(&htp);
        return Ok(json!({ "removed": true }));
    };
    let ctx = detect_ctx().await;
    let cert_paths = match cert {
        Some(c) => {
            let (f, k) = paths::cert_paths(c, true);
            if !Path::new(&f).exists() || !Path::new(&k).exists() {
                return Err(format!("The certificate {c} has no files yet: issue it first."));
            }
            Some((f, k))
        }
        None => None,
    };
    // htpasswd first (restored if nginx refuses the new configuration)
    let old_htp = fsx::read_opt(&htp);
    if let Some(u) = user {
        match password {
            Some(pw) => {
                // apr1 hash from openssl, the password through stdin
                let hash = cmd("openssl").args(["passwd", "-apr1", "-stdin"]).stdin(format!("{pw}\n")).ok().await?;
                let gid = sys::user(&ctx.web_user).map(|u| u.gid).unwrap_or(0);
                fsx::write_atomic(&htp, format!("{u}:{}\n", hash.trim()).as_bytes(), 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
            }
            None if old_htp.is_none() => return Err("Set a basic auth password.".into()),
            None => {
                // same password, maybe another user name: rewrite the user part only
                let text = String::from_utf8_lossy(old_htp.as_deref().unwrap_or_default()).to_string();
                if let Some((_, hash)) = text.trim().split_once(':') {
                    let gid = sys::user(&ctx.web_user).map(|u| u.gid).unwrap_or(0);
                    fsx::write_atomic(&htp, format!("{u}:{hash}\n").as_bytes(), 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    let content = render::panel_domain_config(domain, cert_paths, user.is_some(), waf, crate::config::load().api_port, &ctx);
    if let Err(e) = nginx_apply(vec![(conf, Some(content))]).await {
        match old_htp {
            Some(b) => {
                let gid = sys::user(&ctx.web_user).map(|u| u.gid).unwrap_or(0);
                let _ = fsx::write_atomic(&htp, &b, 0o640, Some((0, gid)));
            }
            None => {
                let _ = fsx::remove_if_exists(&htp);
            }
        }
        return Err(e);
    }
    if user.is_none() {
        let _ = fsx::remove_if_exists(&htp);
    }
    Ok(json!({ "domain": domain, "https": cert.is_some(), "basic_auth": user.is_some(), "waf": waf }))
}

// ---- webmail hosts (phase 6): http/30-webmail-<host>.conf → neximus-webmail on 127.0.0.1:7810

pub async fn webmail_apply(domain: &str, cert: Option<&str>, waf: bool, upload_mb: u32) -> R<Value> {
    let _g = LOCK.lock().await;
    let ctx = detect_ctx().await;
    let cert_paths = match cert {
        Some(c) => {
            let (f, k) = paths::cert_paths(c, true);
            if !Path::new(&f).exists() || !Path::new(&k).exists() {
                return Err(format!("The certificate {c} has no files yet: issue it first."));
            }
            Some((f, k))
        }
        None => None,
    };
    let content = render::webmail_config(domain, cert_paths, waf, upload_mb, &ctx);
    nginx_apply(vec![
        (PathBuf::from(render::WEBMAIL_ZONE_CONF), Some(render::webmail_zone_config())),
        (PathBuf::from(render::webmail_conf_path(domain)), Some(content)),
    ])
    .await?;
    Ok(json!({ "domain": domain, "https": cert.is_some(), "waf": waf }))
}

pub async fn webmail_remove(domain: &str) -> R<Value> {
    let _g = LOCK.lock().await;
    nginx_apply(vec![(PathBuf::from(render::webmail_conf_path(domain)), None)]).await?;
    Ok(json!({ "removed": domain }))
}
