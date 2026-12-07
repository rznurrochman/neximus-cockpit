//! Apache and OpenLiteSpeed behind nginx (phase 8): install and lock them to the loopback, write a site's engine
//! files (validated, restored on failure), engine status, HTTP probes, .htaccess as the tenant, LSCache purge.
//! Called from web.rs (site apply/remove) under its lock.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::engines::{self as eng, OlsSite, Probe};
use cockpit_proto::render::Ctx;
use cockpit_proto::{paths, Engine, SiteKind, SiteSpec};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const APACHECTL: &str = "/usr/sbin/apache2ctl";
const APACHE_BIN: &str = "/usr/sbin/apache2";
const OLS_BIN: &str = "/usr/local/lsws/bin/openlitespeed";
const LSWSCTRL: &str = "/usr/local/lsws/bin/lswsctrl";
const OLS_UNIT: &str = "lshttpd";
const HTACCESS_BACKUPS: &str = "/var/lib/cockpit/htaccess";
const LITESPEED_KEYRING: &str = "/usr/share/keyrings/litespeed-archive-keyring.gpg";

pub fn apache_installed() -> bool {
    Path::new(APACHE_BIN).exists()
}

pub fn ols_installed() -> bool {
    Path::new(OLS_BIN).exists()
}

/// Installed LSPHP versions ("8.3", ...).
pub fn lsphp_installed() -> Vec<String> {
    cockpit_proto::php::LSPHP_VERSIONS.iter().filter(|v| Path::new(&cockpit_proto::php::lsphp_bin(v)).exists()).map(|v| v.to_string()).collect()
}

// ------------------------------------------------------------------------------------------ file transactions

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Owner and mode of a new file: OpenLiteSpeed's configuration belongs to lsadm (its WebAdmin user), the rest to
/// root. Not changed when not running as root (tests).
fn defaults_for(p: &Path) -> (u32, Option<(u32, u32)>) {
    if !is_root() {
        return (0o644, None);
    }
    if p.starts_with(eng::OLS_ROOT) {
        if let Some(u) = sys::user("lsadm") {
            return (0o640, Some((u.uid, u.gid)));
        }
    }
    (0o644, Some((0, 0)))
}

/// Keep the owner and mode of a file that exists (httpd_config.conf is lsadm 0600).
fn meta_of(p: &Path) -> Option<(u32, Option<(u32, u32)>)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p).ok().filter(|m| m.is_file())?;
    Some((m.mode() & 0o7777, is_root().then_some((m.uid(), m.gid()))))
}

/// What a path held before a change: restored when a later step fails.
enum Old {
    File(Vec<u8>, u32, Option<(u32, u32)>),
    Link(PathBuf),
    Missing,
}

#[derive(Default)]
pub struct Saved {
    entries: Vec<(PathBuf, Old)>,
    /// engine to reload after a restore
    engine: Option<Engine>,
}

fn snapshot(p: &Path) -> Old {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => std::fs::read_link(p).map(Old::Link).unwrap_or(Old::Missing),
        Ok(_) => {
            let (mode, owner) = meta_of(p).unwrap_or_else(|| defaults_for(p));
            std::fs::read(p).map(|b| Old::File(b, mode, owner)).unwrap_or(Old::Missing)
        }
        Err(_) => Old::Missing,
    }
}

impl Saved {
    fn keep(&mut self, p: &Path) {
        if !self.entries.iter().any(|(q, _)| q == p) {
            self.entries.push((p.to_path_buf(), snapshot(p)));
        }
    }

    fn put_back(&self) {
        for (p, old) in self.entries.iter().rev() {
            let _ = fsx::remove_if_exists(p);
            match old {
                Old::File(b, mode, owner) => {
                    let _ = fsx::write_atomic(p, b, *mode, *owner);
                }
                Old::Link(t) => {
                    let _ = std::os::unix::fs::symlink(t, p);
                }
                Old::Missing => {}
            }
        }
    }

    /// Put every file back and reload the engine with its old configuration.
    pub async fn restore(self) {
        self.put_back();
        match self.engine {
            Some(Engine::Apache) => {
                if is_active("apache2").await {
                    let _ = cmd("systemctl").args(["reload", "apache2"]).timeout(60).ok().await;
                }
            }
            Some(Engine::Ols) => {
                let _ = ols_graceful().await;
            }
            _ => {}
        }
    }

    pub fn merge(&mut self, other: Saved) {
        self.entries.extend(other.entries);
        if self.engine.is_none() {
            self.engine = other.engine;
        }
    }
}

fn write(saved: &mut Saved, p: &Path, content: Option<&str>) -> R<()> {
    saved.keep(p);
    match content {
        Some(c) => {
            if let Some(d) = p.parent() {
                if !d.exists() {
                    let (mode, owner) = defaults_for(d);
                    let dir_mode = if mode == 0o640 { 0o750 } else { 0o755 };
                    fsx::ensure_dir(d, dir_mode, owner).map_err(|e| format!("{}: {e}", d.display()))?;
                }
            }
            // a symlink in the way (sites-enabled) is replaced by the file
            if std::fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                let _ = std::fs::remove_file(p);
            }
            let (mode, owner) = meta_of(p).unwrap_or_else(|| defaults_for(p));
            fsx::write_atomic(p, c.as_bytes(), mode, owner).map_err(|e| format!("{}: {e}", p.display()))
        }
        None => fsx::remove_if_exists(p).map(|_| ()).map_err(|e| format!("{}: {e}", p.display())),
    }
}

fn link(saved: &mut Saved, p: &Path, target: &str) -> R<()> {
    saved.keep(p);
    if std::fs::read_link(p).map(|t| t == Path::new(target)).unwrap_or(false) {
        return Ok(());
    }
    let _ = fsx::remove_if_exists(p);
    std::os::unix::fs::symlink(target, p).map_err(|e| format!("{}: {e}", p.display()))
}

// ------------------------------------------------------------------------------------------ Apache

async fn apache_test() -> R<()> {
    let o = cmd(APACHECTL).arg("-t").timeout(60).output().await?;
    if !o.ok() {
        return Err(format!("Apache rejected the configuration (nothing was changed):\n{}", o.message()));
    }
    Ok(())
}

/// ports.conf (loopback only), the panel's global conf, enabled; idempotent.
fn apache_base(saved: &mut Saved) -> R<()> {
    for (p, c) in eng::apache_base_files() {
        let cur = std::fs::read_to_string(&p).unwrap_or_default();
        if cur != c {
            write(saved, Path::new(&p), Some(&c))?;
        }
    }
    link(saved, Path::new(eng::APACHE_COCKPIT_CONF_ENABLED), "../conf-available/cockpit.conf")?;
    // Debian's default site would answer every unknown host
    let def = Path::new("/etc/apache2/sites-enabled/000-default.conf");
    if std::fs::symlink_metadata(def).is_ok() {
        saved.keep(def);
        let _ = std::fs::remove_file(def);
    }
    Ok(())
}

/// Write (Some) or remove (None) a site's Apache vhost; test; reload (start Apache when it is needed and stopped).
pub async fn apache_site(name: &str, site: Option<&SiteSpec>) -> R<Saved> {
    let avail = PathBuf::from(eng::apache_vhost_path(name));
    let enabled = PathBuf::from(eng::apache_vhost_enabled(name));
    let mut saved = Saved { engine: Some(Engine::Apache), ..Default::default() };
    if site.is_none() && std::fs::symlink_metadata(&avail).is_err() && std::fs::symlink_metadata(&enabled).is_err() {
        return Ok(saved);
    }
    if site.is_some() && !apache_installed() {
        return Err("Apache is not installed (System → Packages → Apache).".into());
    }
    let r = async {
        if let Some(s) = site {
            apache_base(&mut saved)?;
            write(&mut saved, &avail, Some(&eng::apache_vhost(s)))?;
            link(&mut saved, &enabled, &format!("../sites-available/cockpit-{name}.conf"))?;
        } else {
            write(&mut saved, &enabled, None)?;
            write(&mut saved, &avail, None)?;
        }
        if apache_installed() {
            apache_test().await?;
            if is_active("apache2").await {
                cmd("systemctl").args(["reload", "apache2"]).timeout(120).ok().await.map_err(|e| format!("Apache did not reload: {e}"))?;
            } else if site.is_some() {
                cmd("systemctl").args(["enable", "--now", "apache2"]).timeout(120).ok().await.map_err(|e| format!("Apache did not start: {e}"))?;
            }
        }
        Ok::<(), String>(())
    }
    .await;
    match r {
        Ok(()) => Ok(saved),
        Err(e) => {
            saved.restore().await;
            Err(e)
        }
    }
}

/// After installing apache2 (services kept from starting): lock it to the loopback, modules, web group.
pub async fn configure_apache(ctx: &Ctx, log: &Log) -> R<()> {
    let mut saved = Saved::default();
    apache_base(&mut saved)?;
    for m in ["mpm_prefork", "mpm_worker", "php8.1", "php8.2", "php8.3", "php8.4", "php8.5", "cgi", "cgid"] {
        let _ = cmd("a2dismod").args(["-q", "-f", m]).timeout(60).output().await;
    }
    for m in eng::APACHE_MODULES {
        cmd("a2enmod").args(["-q", m]).timeout(60).ok().await.map_err(|e| format!("a2enmod {m}: {e}"))?;
    }
    // Apache reads the tenants' sites through the web server's group (sites are 2750 root:<web group>)
    if ctx.web_user != "www-data" && sys::group_gid(&ctx.web_user).is_some() && sys::user("www-data").is_some() {
        cmd("usermod").args(["-aG", &ctx.web_user, "www-data"]).ok().await?;
        log.line(format!("www-data added to the group {} (reads the sites like nginx does).", ctx.web_user));
    }
    apache_test().await?;
    log.line(format!("Apache listens on 127.0.0.1:{} only.", eng::APACHE_PORT));
    Ok(())
}

// ------------------------------------------------------------------------------------------ OpenLiteSpeed

async fn ols_running() -> bool {
    if is_active(OLS_UNIT).await {
        return true;
    }
    cmd(LSWSCTRL).arg("status").timeout(30).output().await.map(|o| o.stdout.contains("is running")).unwrap_or(false)
}

/// Graceful restart (reloads the configuration, restarts LSPHP) when running.
pub async fn ols_graceful() -> R<()> {
    if !ols_installed() || !ols_running().await {
        return Ok(());
    }
    cmd(LSWSCTRL).arg("restart").timeout(120).ok().await.map(|_| ())
}

async fn ols_listening() -> bool {
    cmd("curl").args(["-s", "-o", "/dev/null", "--max-time", "3", "-w", "%{http_code}"]).arg(format!("http://127.0.0.1:{}/", eng::OLS_PORT)).timeout(10).output().await.map(|o| o.stdout.trim() != "000" && !o.stdout.trim().is_empty()).unwrap_or(false)
}

/// Start or gracefully restart, then wait for the cockpit listener (up to ~10 s).
async fn ols_reload_and_wait() -> R<()> {
    if ols_running().await {
        cmd(LSWSCTRL).arg("restart").timeout(120).ok().await?;
    } else {
        cmd("systemctl").args(["enable", "--now", OLS_UNIT]).timeout(120).ok().await.map_err(|e| format!("OpenLiteSpeed did not start: {e}"))?;
    }
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if ols_listening().await {
            return Ok(());
        }
    }
    let tail = fsx::tail(Path::new("/usr/local/lsws/logs/error.log"), 15).unwrap_or_default();
    Err(format!("OpenLiteSpeed did not come back on 127.0.0.1:{}.\n{tail}", eng::OLS_PORT))
}

fn ols_sites_on_disk(skip: &str) -> Vec<OlsSite> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(eng::OLS_VHOSTS) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let Some(name) = n.strip_prefix("cockpit-") else { continue };
            if name == skip {
                continue;
            }
            if let Ok(t) = std::fs::read_to_string(eng::ols_meta_path(name)) {
                if let Ok(site) = serde_json::from_str::<OlsSite>(&t) {
                    if site.name == name {
                        out.push(site);
                    }
                }
            }
        }
    }
    out
}

/// The panel's block in httpd_config.conf + the admin console on the loopback (idempotent).
fn ols_main(saved: &mut Saved, sites: &[OlsSite], ctx: &Ctx) -> R<()> {
    let main = std::fs::read_to_string(eng::OLS_MAIN_CONF).map_err(|e| format!("{}: {e}", eng::OLS_MAIN_CONF))?;
    // OpenLiteSpeed refuses to start with a group that does not exist
    let mut c = ctx.clone();
    if sys::group_gid(&c.web_user).is_none() {
        c.web_user = if sys::group_gid("nogroup").is_some() { "nogroup".into() } else { "nobody".into() };
    }
    let merged = eng::ols_merge_main(&main, &eng::ols_main_block(sites, &c));
    if merged != main {
        write(saved, Path::new(eng::OLS_MAIN_CONF), Some(&merged))?;
    }
    if let Ok(admin) = std::fs::read_to_string(eng::OLS_ADMIN_CONF) {
        let local = eng::ols_admin_localhost(&admin);
        if local != admin {
            write(saved, Path::new(eng::OLS_ADMIN_CONF), Some(&local))?;
        }
    }
    let public: Vec<String> = eng::ols_listen_addresses(&merged).into_iter().filter(|a| !eng::is_loopback_address(a)).collect();
    if !public.is_empty() {
        return Err(format!("OpenLiteSpeed would listen on {}: refused.", public.join(", ")));
    }
    Ok(())
}

fn ols_cache_dir(name: &str, ctx: &Ctx) -> R<()> {
    let dir = PathBuf::from(eng::ols_cache_dir(name));
    let uid = sys::user("nobody").map(|u| u.uid).unwrap_or(65534);
    let gid = sys::group_gid(&ctx.web_user).unwrap_or(0);
    fsx::ensure_dir(Path::new(eng::OLS_CACHE_DIR), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::ensure_dir(&dir, 0o770, Some((uid, gid))).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Write (Some) or remove (None) a site's OpenLiteSpeed virtual host; graceful restart and wait; restore on failure.
pub async fn ols_site(name: &str, site: Option<&SiteSpec>, ctx: &Ctx) -> R<Saved> {
    let dir = PathBuf::from(eng::ols_vhost_dir(name));
    let mut saved = Saved { engine: Some(Engine::Ols), ..Default::default() };
    if site.is_none() && !dir.exists() {
        return Ok(saved);
    }
    if site.is_some() && !ols_installed() {
        return Err("OpenLiteSpeed is not installed (System → Packages → OpenLiteSpeed).".into());
    }
    if let Some(s) = site {
        if s.kind == SiteKind::Php {
            let v = s.php_version.as_deref().unwrap_or("");
            if !Path::new(&cockpit_proto::php::lsphp_bin(v)).exists() {
                return Err(format!("LSPHP {v} is not installed (System → Packages → LSPHP {v})."));
            }
        }
    }
    let r = async {
        let mut sites = ols_sites_on_disk(name);
        match site {
            Some(s) => {
                write(&mut saved, Path::new(&eng::ols_vhconf_path(name)), Some(&eng::ols_vhconf(s)))?;
                let meta = serde_json::to_string_pretty(&OlsSite::of(s)).map_err(|e| e.to_string())?;
                write(&mut saved, Path::new(&eng::ols_meta_path(name)), Some(&meta))?;
                ols_cache_dir(name, ctx)?;
                sites.push(OlsSite::of(s));
            }
            None => {
                write(&mut saved, Path::new(&eng::ols_vhconf_path(name)), None)?;
                write(&mut saved, Path::new(&eng::ols_meta_path(name)), None)?;
            }
        }
        ols_main(&mut saved, &sites, ctx)?;
        if ols_installed() {
            ols_reload_and_wait().await?;
        }
        Ok::<(), String>(())
    }
    .await;
    match r {
        Ok(()) => {
            if site.is_none() {
                let _ = std::fs::remove_dir(&dir);
                let _ = std::fs::remove_dir_all(eng::ols_cache_dir(name));
            }
            Ok(saved)
        }
        Err(e) => {
            saved.restore().await;
            Err(e)
        }
    }
}

/// After installing openlitespeed (kept from starting): stop it if a package script started it anyway, put every
/// listener on the loopback and the panel's block in place, then start.
pub async fn configure_ols(ctx: &Ctx, log: &Log) -> R<()> {
    if ols_running().await {
        log.line("OpenLiteSpeed was started by its package: stopping it until it is locked to the loopback.");
        let _ = cmd(LSWSCTRL).arg("stop").timeout(60).output().await;
        let _ = cmd("systemctl").args(["stop", OLS_UNIT]).timeout(60).output().await;
    }
    let mut saved = Saved::default();
    let sites = ols_sites_on_disk("");
    ols_main(&mut saved, &sites, ctx)?;
    log.line(format!("OpenLiteSpeed listens on 127.0.0.1:{}; WebAdmin on 127.0.0.1:{} only.", eng::OLS_PORT, eng::OLS_ADMIN_PORT));
    Ok(())
}

/// Start OpenLiteSpeed after its install when systemd did not (unit names differ between package versions).
pub async fn ensure_ols_started(log: &Log) {
    if ols_running().await {
        return;
    }
    match cmd(LSWSCTRL).arg("start").timeout(120).output().await {
        Ok(o) if o.ok() => log.line("OpenLiteSpeed started."),
        Ok(o) => log.line(format!("OpenLiteSpeed did not start: {}", o.message())),
        Err(e) => log.line(format!("OpenLiteSpeed did not start: {e}")),
    }
}

/// The LiteSpeed apt repository (signed; no install script piped into a shell).
pub async fn litespeed_repo(codename: &str, log: &Log) -> R<()> {
    let list = "/etc/apt/sources.list.d/litespeed.list";
    if Path::new(list).exists() && Path::new(LITESPEED_KEYRING).exists() {
        return Ok(());
    }
    let mut keyring: Vec<u8> = Vec::new();
    for (i, url) in ["https://rpms.litespeedtech.com/debian/lst_repo.gpg", "https://rpms.litespeedtech.com/debian/lst_debian_repo.gpg"].iter().enumerate() {
        let tmp = format!("{LITESPEED_KEYRING}.{i}.download");
        cmd("curl").args(["-fsSL", "--retry", "3", "-o", &tmp, url]).timeout(120).stream_ok(log).await?;
        let raw = std::fs::read(&tmp).map_err(|e| e.to_string())?;
        let bin = if raw.starts_with(b"-----BEGIN") {
            let out = format!("{tmp}.bin");
            cmd("gpg").args(["--batch", "--yes", "--dearmor", "-o", &out, &tmp]).ok().await?;
            let b = std::fs::read(&out).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&out);
            b
        } else {
            raw
        };
        let _ = std::fs::remove_file(&tmp);
        keyring.extend(bin);
    }
    fsx::write_atomic(Path::new(LITESPEED_KEYRING), &keyring, 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_str(list, &format!("deb [signed-by={LITESPEED_KEYRING}] https://rpms.litespeedtech.com/debian/ {codename} main\n"), 0o644)?;
    crate::services::apt_pub(&["update"]).stream_ok(log).await
}

/// LSPHP packages to install for a version: the base set plus common extensions the repository has.
pub async fn lsphp_packages(version: &str) -> Vec<String> {
    let t = cockpit_proto::php::lsphp_tag(version);
    let base = cockpit_proto::Component::Lsphp { version: version.to_string() }.packages();
    let extra: Vec<String> = ["imap", "redis", "imagick", "memcached", "igbinary", "sqlite3", "pgsql"].iter().map(|e| format!("lsphp{t}-{e}")).collect();
    let mut all = base.clone();
    all.extend(extra);
    let mut c = cmd("apt-cache").arg("policy");
    for p in &all {
        c = c.arg(p);
    }
    let pol = c.timeout(120).output().await.map(|o| crate::services::parse_policy(&o.stdout)).unwrap_or_default();
    all.into_iter().filter(|p| pol.get(p).is_some_and(|x| x.1.is_some())).collect()
}

/// Sites of an engine on disk (removal guards).
pub fn apache_site_names() -> Vec<String> {
    std::fs::read_dir("/etc/apache2/sites-enabled")
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_string_lossy().strip_prefix("cockpit-").and_then(|n| n.strip_suffix(".conf")).map(String::from)).collect())
        .unwrap_or_default()
}

pub fn ols_site_names() -> Vec<String> {
    ols_sites_on_disk("").into_iter().map(|s| s.name).collect()
}

/// OpenLiteSpeed sites whose virtual host runs this LSPHP version.
pub fn lsphp_users(version: &str) -> Vec<String> {
    let bin = cockpit_proto::php::lsphp_bin(version);
    ols_site_names().into_iter().filter(|n| std::fs::read_to_string(eng::ols_vhconf_path(n)).map(|t| t.contains(&bin)).unwrap_or(false)).collect()
}

// ------------------------------------------------------------------------------------------ status, restart

fn parse_apache_version(text: &str) -> Option<String> {
    text.split("Apache/").nth(1).map(|r| r.split_whitespace().next().unwrap_or("").to_string()).filter(|v| !v.is_empty())
}

pub async fn status() -> R<Value> {
    let nginx_v = crate::web::nginx_version().await.map(|(a, b, c)| format!("{a}.{b}.{c}"));
    let mut out = vec![json!({
        "engine": "nginx", "installed": nginx_v.is_some(), "running": is_active("nginx").await, "version": nginx_v,
        "listen": "80, 443", "status": Value::Null,
    })];
    let a_inst = apache_installed();
    let a_run = a_inst && is_active("apache2").await;
    let a_ver = if a_inst { cmd(APACHE_BIN).arg("-v").timeout(20).output().await.ok().and_then(|o| parse_apache_version(&o.stdout)) } else { None };
    let a_stat = if a_run {
        cmd("curl")
            .args(["-s", "--max-time", "3", "-H"])
            .arg(format!("Host: {}", eng::APACHE_DEFAULT_HOST))
            .arg(format!("http://127.0.0.1:{}/server-status?auto", eng::APACHE_PORT))
            .timeout(10)
            .output()
            .await
            .ok()
            .filter(|o| o.stdout.contains("BusyWorkers"))
            .map(|o| json!(eng::parse_apache_status(&o.stdout)))
    } else {
        None
    };
    out.push(json!({
        "engine": "apache", "installed": a_inst, "running": a_run, "version": a_ver,
        "listen": format!("127.0.0.1:{}", eng::APACHE_PORT), "status": a_stat,
    }));
    let o_inst = ols_installed();
    let o_run = o_inst && ols_running().await;
    let o_ver = std::fs::read_to_string("/usr/local/lsws/VERSION").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let o_stat = if o_run {
        let mut total = eng::EngineStats::default();
        let mut any = false;
        if let Ok(rd) = std::fs::read_dir(eng::OLS_RTREPORT_DIR) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(".rtreport") {
                    if let Ok(t) = std::fs::read_to_string(e.path()) {
                        total.add(&eng::parse_rtreport(&t));
                        any = true;
                    }
                }
            }
        }
        any.then(|| json!(total))
    } else {
        None
    };
    out.push(json!({
        "engine": "ols", "installed": o_inst, "running": o_run, "version": o_ver,
        "listen": format!("127.0.0.1:{}", eng::OLS_PORT), "status": o_stat,
    }));
    Ok(Value::Array(out))
}

pub async fn restart(engine: Engine) -> R<Value> {
    match engine {
        Engine::Nginx => {
            cmd("nginx").arg("-t").ok().await?;
            cmd("systemctl").args(["reload", "nginx"]).timeout(120).ok().await?;
        }
        Engine::Apache => {
            if !apache_installed() {
                return Err("Apache is not installed.".into());
            }
            apache_test().await?;
            cmd("systemctl").args(["restart", "apache2"]).timeout(120).ok().await?;
        }
        Engine::Ols => {
            if !ols_installed() {
                return Err("OpenLiteSpeed is not installed.".into());
            }
            ols_reload_and_wait().await?;
        }
    }
    Ok(json!({ "restarted": engine.as_str() }))
}

// ------------------------------------------------------------------------------------------ probes, .htaccess, cache

/// "200 1234" → (200, 1234); "000 0" → (0, 0)
pub fn parse_probe(out: &str) -> (u16, u64) {
    let mut it = out.split_whitespace();
    let status = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let size = it.next().and_then(|s| s.split('.').next().and_then(|x| x.parse().ok())).unwrap_or(0);
    (status, size)
}

pub async fn probe(domains: &[String], https: bool) -> Vec<Probe> {
    let mut out = Vec::new();
    for d in eng::probe_domains(domains) {
        let (port, scheme) = if https { (443, "https") } else { (80, "http") };
        let o = cmd("curl")
            .args(["-k", "-s", "-o", "/dev/null", "--max-time", "20", "-w", "%{http_code} %{size_download}", "-A", "NeximusCockpit-HealthCheck"])
            .arg("--resolve")
            .arg(format!("{d}:{port}:127.0.0.1"))
            .arg(format!("{scheme}://{d}/"))
            .timeout(30)
            .output()
            .await;
        let (status, size) = o.map(|o| parse_probe(&o.stdout)).unwrap_or((0, 0));
        out.push(Probe { domain: d, status, size });
    }
    out
}

pub async fn probe_op(domains: &[String], https: bool) -> R<Value> {
    Ok(json!(probe(domains, https).await))
}

fn htaccess_rel(site: &str, web_root: &str) -> String {
    let web = cockpit_proto::validate::clean_rel(web_root);
    if web.is_empty() {
        format!("sites/{site}/.htaccess")
    } else {
        format!("sites/{site}/{web}/.htaccess")
    }
}

/// Read a file as the tenant (no symlink at the end), None when missing.
async fn read_as(owner: &str, rel: &str) -> R<Option<String>> {
    let rel = rel.to_string();
    crate::files::scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            match std::fs::symlink_metadata(&p) {
                Err(_) => return Ok(None),
                Ok(m) if m.file_type().is_symlink() => return Err(".htaccess is a symbolic link: edit the real file.".into()),
                Ok(m) if m.len() > 1024 * 1024 => return Err(".htaccess is larger than 1 MB.".into()),
                Ok(_) => {}
            }
            std::fs::read_to_string(&p).map(Some).map_err(|e| format!(".htaccess: {e}"))
        })
        .await
}

/// Write (Some) or delete (None) a file as the tenant, never through a symlink.
async fn write_as(owner: &str, rel: &str, content: Option<String>) -> R<()> {
    let rel = rel.to_string();
    crate::files::scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                return Err(".htaccess is a symbolic link: edit the real file.".into());
            }
            match content {
                None => match std::fs::remove_file(&p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(format!(".htaccess: {e}")),
                },
                Some(c) => {
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o644)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&p)
                        .map_err(|e| format!(".htaccess: {e}"))?;
                    f.write_all(c.as_bytes()).map_err(|e| format!(".htaccess: {e}"))
                }
            }
        })
        .await
}

pub async fn htaccess_read(owner: &str, site: &str, web_root: &str) -> R<Value> {
    let rel = htaccess_rel(site, web_root);
    let content = read_as(owner, &rel).await?;
    Ok(json!({
        "path": format!("{}/{rel}", paths::tenant_home(owner)),
        "exists": content.is_some(),
        "content": content.unwrap_or_default(),
    }))
}

fn keep_backup(site: &str, old: &Option<String>) {
    let dir = Path::new(HTACCESS_BACKUPS).join(site);
    if fsx::ensure_dir(Path::new(HTACCESS_BACKUPS), 0o700, Some((0, 0))).is_err() || fsx::ensure_dir(&dir, 0o700, Some((0, 0))).is_err() {
        return;
    }
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let body = old.clone().unwrap_or_default();
    let _ = fsx::write_atomic(&dir.join(format!("htaccess.{stamp}")), body.as_bytes(), 0o600, Some((0, 0)));
    // the newest 10 copies
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("htaccess.")).collect();
        names.sort_by_key(|n| n.trim_start_matches("htaccess.").parse::<u64>().unwrap_or(0));
        while names.len() > 10 {
            let _ = std::fs::remove_file(dir.join(names.remove(0)));
        }
    }
}

fn engine_error_tail(site: &SiteSpec) -> String {
    let p = match site.engine {
        Engine::Apache => eng::apache_log(&site.name, "error"),
        Engine::Ols => eng::ols_log(&site.name, "error"),
        Engine::Nginx => return String::new(),
    };
    fsx::tail(Path::new(&p), 10).unwrap_or_default()
}

/// Write the .htaccess; with Apache/OpenLiteSpeed probe the domains before and after and put the old file back
/// when one starts answering 500.
pub async fn htaccess_write(site: &SiteSpec, content: &str) -> R<Value> {
    sys::tenant(&site.owner)?;
    let rel = htaccess_rel(&site.name, &site.web_root);
    let old = read_as(&site.owner, &rel).await?;
    let https = site.tls.cert.is_some();
    let check = site.engine.reads_htaccess() && site.enabled;
    let before = if check { probe(&site.domains, https).await } else { vec![] };
    keep_backup(&site.name, &old);
    let new = if content.trim().is_empty() { None } else { Some(content.to_string()) };
    write_as(&site.owner, &rel, new).await?;
    if check {
        // OpenLiteSpeed notices a changed .htaccess on the next request; give both a moment
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let after = probe(&site.domains, https).await;
        let broke = eng::htaccess_broke(&before, &after);
        if !broke.is_empty() {
            write_as(&site.owner, &rel, old).await?;
            let tail = engine_error_tail(site);
            return Err(format!("The new .htaccess broke the site ({}); the previous file was put back.\n{tail}", broke.join(", ")));
        }
        return Ok(json!({ "ok": true, "checked": after }));
    }
    Ok(json!({ "ok": true, "checked": [] }))
}

pub async fn lscache_purge(name: &str) -> R<Value> {
    let dir = PathBuf::from(eng::ols_cache_dir(name));
    let mut removed = 0u64;
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            let r = if std::fs::symlink_metadata(&p).map(|m| m.is_dir()).unwrap_or(false) { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            if r.is_ok() {
                removed += 1;
            }
        }
    }
    Ok(json!({ "ok": true, "removed": removed }))
}

/// Log file of a site for a server.
pub fn log_path(engine: Engine, site: &str, kind: &str) -> PathBuf {
    match engine {
        Engine::Nginx => Path::new(cockpit_proto::render::LOG_DIR).join(format!("{site}.{kind}.log")),
        Engine::Apache => PathBuf::from(eng::apache_log(site, kind)),
        Engine::Ols => PathBuf::from(eng::ols_log(site, kind)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_output() {
        assert_eq!(parse_probe("200 5123"), (200, 5123));
        assert_eq!(parse_probe("000 0"), (0, 0));
        assert_eq!(parse_probe("301 162.000"), (301, 162));
        assert_eq!(parse_probe(""), (0, 0));
    }

    #[test]
    fn apache_version() {
        assert_eq!(parse_apache_version("Server version: Apache/2.4.52 (Ubuntu)\nServer built:   2024"), Some("2.4.52".into()));
        assert_eq!(parse_apache_version("nothing"), None);
    }

    #[test]
    fn htaccess_paths() {
        assert_eq!(htaccess_rel("blog", "public_html"), "sites/blog/public_html/.htaccess");
        assert_eq!(htaccess_rel("blog", ""), "sites/blog/.htaccess");
    }

    #[test]
    fn saved_restores() {
        let d = crate::testutil::tempdir("engines");
        let f = d.join("a.conf");
        let l = d.join("link.conf");
        std::fs::write(&f, "old").unwrap();
        std::os::unix::fs::symlink("a.conf", &l).unwrap();
        let mut s = Saved::default();
        write(&mut s, &f, Some("new")).unwrap();
        write(&mut s, &l, None).unwrap();
        let n = d.join("new.conf");
        write(&mut s, &n, Some("x")).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "new");
        s.put_back();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "old");
        assert_eq!(std::fs::read_link(&l).unwrap(), PathBuf::from("a.conf"));
        assert!(!n.exists());
        std::fs::remove_dir_all(d).unwrap();
    }
}
