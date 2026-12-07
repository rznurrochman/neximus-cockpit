//! systemd services, apt packages, and the host inventory.
use crate::cmd::{cmd, Run};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::{controllable_service, Component, ServiceVerb};
use serde_json::{json, Value};
use std::path::Path;
use tokio::sync::Mutex;

pub(crate) static APT: Mutex<()> = Mutex::const_new(());
const POLICY_RC: &str = "/usr/sbin/policy-rc.d";

pub async fn status(services: &[String]) -> R<Value> {
    let mut out = Vec::new();
    for s in services {
        let o = cmd("systemctl").args(["show", "--property=ActiveState,UnitFileState,LoadState", "--", s]).output().await?;
        let mut active = "inactive".to_string();
        let mut enabled = false;
        let mut load = String::new();
        for l in o.stdout.lines() {
            match l.split_once('=') {
                Some(("ActiveState", v)) => active = v.to_string(),
                Some(("UnitFileState", v)) => enabled = v == "enabled" || v == "static" || v == "alias",
                Some(("LoadState", v)) => load = v.to_string(),
                _ => {}
            }
        }
        if load == "not-found" {
            active = "missing".into();
        } else if active != "active" && active != "failed" {
            active = "inactive".into();
        }
        out.push(json!({ "name": s, "active": active, "enabled": enabled, "controllable": controllable_service(s) }));
    }
    Ok(json!(out))
}

pub async fn action(service: &str, verb: ServiceVerb) -> R<Value> {
    if !controllable_service(service) {
        return Err(format!("The panel does not control {service}."));
    }
    cmd("systemctl").args([verb.as_str(), "--", service]).timeout(180).ok().await?;
    Ok(json!({ "service": service, "verb": verb.as_str() }))
}

fn apt(args: &[&str]) -> Run {
    cmd("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        // needrestart would restart services that use an upgraded library (the mail server among them)
        .env("NEEDRESTART_MODE", "l")
        .env("NEEDRESTART_SUSPEND", "1")
        .args(["-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"])
        // wait for apt-daily / unattended-upgrades instead of failing on their lock
        .args(["-o", "DPkg::Lock::Timeout=600", "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30"])
        .args(args)
        .timeout(3600)
}

pub(crate) fn apt_pub(args: &[&str]) -> Run {
    apt(args)
}

/// Keeps freshly installed services from starting (and failing on a busy port) during install.
struct NoAutostart(bool);

impl NoAutostart {
    fn on() -> NoAutostart {
        if Path::new(POLICY_RC).exists() {
            return NoAutostart(false);
        }
        let ok = fsx::write_atomic(Path::new(POLICY_RC), b"#!/bin/sh\n# Neximus Cockpit: no service starts during package installs\nexit 101\n", 0o755, Some((0, 0))).is_ok();
        NoAutostart(ok)
    }
}

impl Drop for NoAutostart {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::fs::remove_file(POLICY_RC);
        }
    }
}

fn distro() -> (String, String) {
    let os = sys::os_release();
    (os.get("ID").cloned().unwrap_or_default(), os.get("VERSION_CODENAME").cloned().unwrap_or_default())
}

async fn fetch_key(url: &str, dest: &str, dearmor: bool, log: &Log) -> R<()> {
    let tmp = format!("{dest}.download");
    cmd("curl").args(["-fsSL", "--retry", "3", "-o", &tmp, url]).timeout(120).stream_ok(log).await?;
    if dearmor {
        cmd("gpg").args(["--batch", "--yes", "--dearmor", "-o", dest, &tmp]).ok().await?;
        let _ = std::fs::remove_file(&tmp);
    } else {
        std::fs::rename(&tmp, dest).map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn start_units(units: &[String], log: &Log) {
    for u in units {
        match cmd("systemctl").args(["enable", "--now", u]).timeout(120).output().await {
            Ok(o) if o.ok() => log.line(format!("{u}: enabled and started")),
            Ok(o) => log.line(format!("{u}: installed but not started ({}) — is its port in use?", o.message())),
            Err(e) => log.line(format!("{u}: {e}")),
        }
    }
}

pub async fn install(c: &Component, log: &Log) -> R<Value> {
    let _g = APT.lock().await;
    let (id, codename) = distro();
    if id != "ubuntu" && id != "debian" {
        return Err(format!("Package installs support Ubuntu and Debian (this is {id})."));
    }
    let _guard = NoAutostart::on();
    let mut units: Vec<String> = Vec::new();
    let base = ["ca-certificates", "curl", "gnupg"];
    if *c == Component::Modsecurity {
        return crate::security::modsec_install(log).await;
    }
    match c {
        Component::Modsecurity => unreachable!(),
        Component::Nginx => {
            apt(&["install"]).args(base).stream_ok(log).await?;
            let key = "/usr/share/keyrings/nginx-archive-keyring.gpg";
            fetch_key("https://nginx.org/keys/nginx_signing.key", key, true, log).await?;
            fsx::write_str("/etc/apt/sources.list.d/nginx.list", &format!("deb [signed-by={key}] http://nginx.org/packages/{id} {codename} nginx\n"), 0o644)?;
            fsx::write_str("/etc/apt/preferences.d/99nginx", "Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n", 0o644)?;
            apt(&["update"]).stream_ok(log).await?;
            apt(&["install", "nginx"]).stream_ok(log).await?;
            units.push("nginx".into());
        }
        Component::Php { version: v } => {
            let probe = cmd("apt-cache").args(["show", &format!("php{v}-fpm")]).output().await?;
            if !probe.ok() || probe.stdout.trim().is_empty() {
                if id == "ubuntu" {
                    apt(&["install", "software-properties-common"]).stream_ok(log).await?;
                    cmd("add-apt-repository").args(["-y", "ppa:ondrej/php"]).env("DEBIAN_FRONTEND", "noninteractive").timeout(600).stream_ok(log).await?;
                } else {
                    apt(&["install"]).args(base).stream_ok(log).await?;
                    let key = "/usr/share/keyrings/deb.sury.org-php.gpg";
                    fetch_key("https://packages.sury.org/php/apt.gpg", key, false, log).await?;
                    fsx::write_str("/etc/apt/sources.list.d/sury-php.list", &format!("deb [signed-by={key}] https://packages.sury.org/php/ {codename} main\n"), 0o644)?;
                }
                apt(&["update"]).stream_ok(log).await?;
            }
            let mut pkgs: Vec<String> = ["fpm", "cli", "mysql", "pgsql", "mbstring", "xml", "curl", "zip", "gd", "intl", "bcmath", "redis"].iter().map(|e| format!("php{v}-{e}")).collect();
            // opcache is built into PHP 8.5+
            if v.as_str() < "8.5" {
                pkgs.push(format!("php{v}-opcache"));
            }
            apt(&["install"]).args(&pkgs).stream_ok(log).await?;
            units.push(format!("php{v}-fpm"));
        }
        Component::Mariadb => {
            apt(&["install", "mariadb-server", "mariadb-client"]).stream_ok(log).await?;
            units.push("mariadb".into());
        }
        Component::Postgresql => {
            apt(&["install", "postgresql", "postgresql-contrib"]).stream_ok(log).await?;
            units.push("postgresql".into());
        }
        Component::PureFtpd => {
            apt(&["install", "pure-ftpd"]).stream_ok(log).await?;
            configure_pureftpd()?;
            units.push("pure-ftpd".into());
        }
        Component::Certbot => {
            apt(&["install", "certbot", "python3-certbot-dns-cloudflare"]).stream_ok(log).await?;
            let hook = "#!/bin/sh\n# Managed by Neximus Cockpit\nnginx -t -q && { systemctl reload nginx 2>/dev/null || nginx -s reload; }\n";
            fsx::write_atomic(Path::new(cockpit_proto::paths::CERTBOT_DEPLOY_HOOK), hook.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
            units.push("certbot.timer".into());
        }
        Component::Docker => {
            apt(&["install"]).args(base).stream_ok(log).await?;
            std::fs::create_dir_all("/etc/apt/keyrings").map_err(|e| e.to_string())?;
            let key = "/etc/apt/keyrings/docker.asc";
            fetch_key(&format!("https://download.docker.com/linux/{id}/gpg"), key, false, log).await?;
            let arch = cmd("dpkg").arg("--print-architecture").ok().await?.trim().to_string();
            fsx::write_str("/etc/apt/sources.list.d/docker.list", &format!("deb [arch={arch} signed-by={key}] https://download.docker.com/linux/{id} {codename} stable\n"), 0o644)?;
            apt(&["update"]).stream_ok(log).await?;
            apt(&["install", "docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"]).stream_ok(log).await?;
            units.push("docker".into());
        }
        Component::Ufw => apt(&["install", "ufw"]).stream_ok(log).await?,
        Component::Fail2ban => {
            // python3-systemd: the journal-based jails (sshd, panel, mail, FTP)
            apt(&["install", "fail2ban", "python3-systemd"]).stream_ok(log).await?;
            crate::security::f2b_defaults_after_install(log).await?;
            units.push("fail2ban".into());
        }
        Component::Zstd => apt(&["install", "zstd"]).stream_ok(log).await?,
        Component::Apache => {
            apt(&["install", "apache2"]).stream_ok(log).await?;
            let ctx = web::detect_ctx().await;
            crate::engines::configure_apache(&ctx, log).await?;
            units.push("apache2".into());
        }
        Component::Openlitespeed => {
            apt(&["install"]).args(base).stream_ok(log).await?;
            crate::engines::litespeed_repo(&codename, log).await?;
            apt(&["install", "openlitespeed"]).stream_ok(log).await?;
            let ctx = web::detect_ctx().await;
            crate::engines::configure_ols(&ctx, log).await?;
            units.push("lshttpd".into());
        }
        Component::Lsphp { version: v } => {
            apt(&["install"]).args(base).stream_ok(log).await?;
            crate::engines::litespeed_repo(&codename, log).await?;
            let pkgs = crate::engines::lsphp_packages(v).await;
            if !pkgs.iter().any(|p| *p == format!("lsphp{}", cockpit_proto::php::lsphp_tag(v))) {
                return Err(format!("LSPHP {v} is not in the LiteSpeed repository for {codename} (yet)."));
            }
            apt(&["install"]).args(&pkgs).stream_ok(log).await?;
        }
    }
    drop(_guard);
    start_units(&units, log).await;
    if *c == Component::Openlitespeed {
        crate::engines::ensure_ols_started(log).await;
    }
    Ok(json!({ "installed": c }))
}

/// Debian's pure-ftpd reads one file per option in /etc/pure-ftpd/conf.
fn configure_pureftpd() -> R<()> {
    let conf = Path::new("/etc/pure-ftpd/conf");
    let set = |k: &str, v: &str| fsx::write_str(&conf.join(k).to_string_lossy(), &format!("{v}\n"), 0o644);
    set("PureDB", cockpit_proto::paths::PUREFTPD_PDB)?;
    set("ChrootEveryone", "yes")?;
    set("NoAnonymous", "yes")?;
    set("PassivePortRange", "39000 39100")?;
    set("UnixAuthentication", "no")?;
    set("PAMAuthentication", "no")?;
    set("CreateHomeDir", "no")?;
    let auth = Path::new("/etc/pure-ftpd/auth/50puredb");
    if std::fs::symlink_metadata(auth).is_err() {
        let _ = std::fs::create_dir_all("/etc/pure-ftpd/auth");
        std::os::unix::fs::symlink("../conf/PureDB", auth).map_err(|e| e.to_string())?;
    }
    let passwd = Path::new(cockpit_proto::paths::PUREFTPD_PASSWD);
    if !passwd.exists() {
        fsx::write_atomic(passwd, b"", 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn update(upgrade: bool, log: &Log) -> R<Value> {
    let _g = APT.lock().await;
    apt(&["update"]).stream_ok(log).await?;
    if upgrade {
        apt(&["upgrade"]).stream_ok(log).await?;
    }
    let o = cmd("apt-get").args(["-s", "upgrade"]).env("DEBIAN_FRONTEND", "noninteractive").output().await?;
    let pending = o.stdout.lines().filter(|l| l.starts_with("Inst ")).count();
    Ok(json!({ "upgraded": upgrade, "pending": pending, "reboot_required": Path::new("/var/run/reboot-required").exists() }))
}

async fn pkg_version(pkg: &str) -> Option<String> {
    let o = cmd("dpkg-query").args(["-W", "-f=${Status}|${Version}", pkg]).output().await.ok()?;
    let (status, version) = o.stdout.split_once('|')?;
    (o.ok() && status.ends_with("installed")).then(|| version.to_string())
}

pub async fn inventory() -> R<Value> {
    let os = sys::os_release();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let ctx = web::detect_ctx().await;
    let nginx = web::nginx_version().await.map(|(a, b, c)| format!("{a}.{b}.{c}"));
    let mariadb = match pkg_version("mariadb-server").await {
        Some(v) => Some(v),
        None => pkg_version("mysql-server").await,
    };
    let docker = match pkg_version("docker-ce").await {
        Some(v) => Some(v),
        None => pkg_version("docker.io").await,
    };
    Ok(json!({
        "hostname": sys::hostname(),
        "os": { "id": os.get("ID"), "version_id": os.get("VERSION_ID"), "codename": os.get("VERSION_CODENAME"), "pretty": os.get("PRETTY_NAME") },
        "kernel": kernel,
        "versions": {
            "nginx": nginx,
            "php": web::php_installed(),
            "mariadb": mariadb,
            "postgres": pkg_version("postgresql").await,
            "pure_ftpd": pkg_version("pure-ftpd").await,
            "docker": docker,
            "certbot": pkg_version("certbot").await,
            "ufw": pkg_version("ufw").await,
            "zstd": sys::which("zstd").is_some(),
        },
        "web": { "user": ctx.web_user, "ipv6": ctx.ipv6, "http2_directive": ctx.http2_directive },
    }))
}

// ------------------------------------------------------------------ packages status, upgrade, remove (phase 5)

/// policy-rc.d that keeps the listed services as they are (no stop/start/restart from package scripts) while apt
/// runs: the mail server always, Docker unless Docker itself is being upgraded. Other services (the component
/// being upgraded) restart normally.
pub(crate) struct HoldServices(bool);

impl HoldServices {
    pub(crate) fn on(keep_docker: bool) -> HoldServices {
        if Path::new(POLICY_RC).exists() {
            return HoldServices(false);
        }
        let docker = if keep_docker { "|docker|containerd" } else { "" };
        let body = format!("#!/bin/sh\n# Neximus Cockpit: leave these services alone during this apt run\ncase \"$1\" in postfix|postfix@*|dovecot|rspamd|redis-server{docker}) exit 101 ;; esac\nexit 0\n");
        let ok = fsx::write_atomic(Path::new(POLICY_RC), body.as_bytes(), 0o755, Some((0, 0))).is_ok();
        HoldServices(ok)
    }
}

impl Drop for HoldServices {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::fs::remove_file(POLICY_RC);
        }
    }
}

/// `dpkg-query -W -f '${Package}\t${db:Status-Abbrev}\t${Version}\n'` → package → version (installed ones only)
pub fn parse_dpkg(text: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 3 && f[1].starts_with("ii") && !f[2].is_empty() {
            out.insert(f[0].split(':').next().unwrap_or(f[0]).to_string(), f[2].to_string());
        }
    }
    out
}

/// `apt-cache policy <pkgs>` → package → (installed, candidate); "(none)" becomes None.
pub fn parse_policy(text: &str) -> std::collections::HashMap<String, (Option<String>, Option<String>)> {
    let mut out = std::collections::HashMap::new();
    let mut cur: Option<String> = None;
    let val = |l: &str| {
        let v = l.split_once(':').map(|x| x.1.trim()).unwrap_or("");
        if v.is_empty() || v == "(none)" { None } else { Some(v.to_string()) }
    };
    for line in text.lines() {
        if !line.starts_with(' ') && line.trim_end().ends_with(':') {
            let name = line.trim_end().trim_end_matches(':').to_string();
            out.insert(name.clone(), (None, None));
            cur = Some(name);
            continue;
        }
        let t = line.trim();
        if let Some(name) = &cur {
            if t.starts_with("Installed:") {
                if let Some(e) = out.get_mut(name) {
                    e.0 = val(t);
                }
            } else if t.starts_with("Candidate:") {
                if let Some(e) = out.get_mut(name) {
                    e.1 = val(t);
                }
            }
        }
    }
    out
}

async fn installed_versions(pkgs: &[String]) -> std::collections::HashMap<String, String> {
    let mut c = cmd("dpkg-query").args(["-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"]);
    for p in pkgs {
        c = c.arg(p);
    }
    // exit 1 when some packages are unknown: the known ones are still printed
    c.timeout(60).output().await.map(|o| parse_dpkg(&o.stdout)).unwrap_or_default()
}

async fn policy(pkgs: &[String]) -> std::collections::HashMap<String, (Option<String>, Option<String>)> {
    let mut c = cmd("apt-cache").arg("policy");
    for p in pkgs {
        c = c.arg(p);
    }
    c.timeout(120).output().await.map(|o| parse_policy(&o.stdout)).unwrap_or_default()
}

async fn held() -> std::collections::HashSet<String> {
    cmd("apt-mark").arg("showhold").timeout(60).output().await.map(|o| o.stdout.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()).unwrap_or_default()
}

pub async fn package_status() -> R<Value> {
    let comps = Component::all();
    let mut all: Vec<String> = comps.iter().flat_map(|c| c.packages()).collect();
    all.push("docker.io".into());
    all.sort();
    all.dedup();
    let inst = installed_versions(&all).await;
    let pol = policy(&all).await;
    let hold = held().await;
    let mut rows = Vec::new();
    for c in comps {
        let mut pkgs = c.packages();
        // Debian's docker.io instead of Docker's own packages
        if c == Component::Docker && !inst.contains_key("docker-ce") && inst.contains_key("docker.io") {
            pkgs = vec!["docker.io".into()];
        }
        let main = &pkgs[0];
        let version = inst.get(main).cloned();
        let candidate = pol.get(main).and_then(|p| p.1.clone());
        let installed_pkgs: Vec<&String> = pkgs.iter().filter(|p| inst.contains_key(*p)).collect();
        // only an installed component can be upgraded (a leftover -common package does not count)
        let upgradable = version.is_some() && installed_pkgs.iter().any(|p| {
            let cand = pol.get(*p).and_then(|x| x.1.clone());
            cand.is_some_and(|c| Some(&c) != inst.get(*p)) && !hold.contains(*p)
        });
        rows.push(json!({
            "component": c,
            "label": c.label(),
            "installed": version.is_some(),
            "version": version,
            "candidate": candidate,
            "upgradable": upgradable,
            "held": pkgs.iter().any(|p| hold.contains(p)),
            "packages": installed_pkgs,
        }));
    }
    Ok(Value::Array(rows))
}

pub async fn package_upgrade(c: &Component, force: bool, log: &Log) -> R<Value> {
    let _g = APT.lock().await;
    let pkgs = c.packages();
    let inst = installed_versions(&pkgs).await;
    let targets: Vec<String> = pkgs.iter().filter(|p| inst.contains_key(*p)).cloned().collect();
    if targets.is_empty() {
        return Err(format!("{} is not installed.", c.label()));
    }
    let hold = held().await;
    let nginx_held = *c == Component::Nginx && hold.contains("nginx");
    if nginx_held && !force {
        return Err("nginx is held for ModSecurity: upgrading it disables ModSecurity until the module is rebuilt (Security → WAF → Install ModSecurity). Use force to upgrade anyway.".into());
    }
    if *c == Component::Docker {
        log.line("WARNING: upgrading Docker restarts the Docker daemon and every container.");
    }
    let _guard = HoldServices::on(*c != Component::Docker);
    if nginx_held {
        cmd("apt-mark").args(["unhold", "nginx"]).ok().await?;
    }
    apt(&["update"]).stream_ok(log).await?;
    let mut args: Vec<&str> = vec!["install", "--only-upgrade"];
    args.extend(targets.iter().map(String::as_str));
    let r = apt(&args).stream_ok(log).await;
    if nginx_held {
        let _ = cmd("apt-mark").args(["hold", "nginx"]).ok().await;
        log.line("nginx is held again; rebuild ModSecurity for the new nginx (Security → WAF).");
    }
    r?;
    let after = installed_versions(&targets).await;
    Ok(json!({ "component": c, "versions": after }))
}

pub async fn package_remove(c: &Component, log: &Log) -> R<Value> {
    let _g = APT.lock().await;
    if *c == Component::Nginx {
        return Err("nginx serves every site and the panel: it cannot be removed here.".into());
    }
    if let Component::Php { version } = c {
        let pools: Vec<String> = std::fs::read_dir(format!("/etc/php/{version}/fpm/pool.d"))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("cockpit-")).collect())
            .unwrap_or_default();
        if !pools.is_empty() {
            return Err(format!("PHP {version} still serves {} site(s): move them to another version first.", pools.len()));
        }
    }
    if *c == Component::Apache {
        let sites = crate::engines::apache_site_names();
        if !sites.is_empty() {
            return Err(format!("Apache still serves {} site(s): {}. Move them to another engine first.", sites.len(), sites.join(", ")));
        }
    }
    if *c == Component::Openlitespeed {
        let sites = crate::engines::ols_site_names();
        if !sites.is_empty() {
            return Err(format!("OpenLiteSpeed still serves {} site(s): {}. Move them to another engine first.", sites.len(), sites.join(", ")));
        }
    }
    if let Component::Lsphp { version } = c {
        let sites = crate::engines::lsphp_users(version);
        if !sites.is_empty() {
            return Err(format!("LSPHP {version} still runs {} site(s): {}.", sites.len(), sites.join(", ")));
        }
    }
    if *c == Component::Docker {
        let running = cmd("docker").args(["ps", "-q"]).timeout(30).output().await.map(|o| o.stdout.lines().count()).unwrap_or(0);
        if running > 0 {
            return Err(format!("{running} container(s) are running: stop them first."));
        }
    }
    let mut pkgs = c.packages();
    if *c == Component::Docker {
        pkgs.push("docker.io".into());
    }
    let inst = installed_versions(&pkgs).await;
    let targets: Vec<String> = pkgs.into_iter().filter(|p| inst.contains_key(p)).collect();
    if targets.is_empty() {
        return Err(format!("{} is not installed.", c.label()));
    }
    let _guard = HoldServices::on(*c != Component::Docker);
    // remove, never purge (configuration and data stay), never autoremove
    let mut args: Vec<&str> = vec!["remove"];
    args.extend(targets.iter().map(String::as_str));
    apt(&args).stream_ok(log).await?;
    Ok(json!({ "component": c, "removed": targets }))
}

#[cfg(test)]
mod pkg_tests {
    use super::*;

    #[test]
    fn dpkg_and_policy() {
        let d = parse_dpkg("nginx\tii \t1.30.8-1~jammy\nphp8.3-fpm\tii \t8.3.37-2+ubuntu22.04.1+deb.sury.org+1\nmariadb-server\trc \t1:10.6.23\npure-ftpd\tun \t\n");
        assert_eq!(d.get("nginx").map(String::as_str), Some("1.30.8-1~jammy"));
        assert!(d.contains_key("php8.3-fpm"));
        assert!(!d.contains_key("mariadb-server"));
        assert!(!d.contains_key("pure-ftpd"));
        let p = parse_policy(
            "nginx:\n  Installed: 1.30.8-1~jammy\n  Candidate: 1.30.9-1~jammy\n  Version table:\n *** 1.30.8-1~jammy 100\npostgresql:\n  Installed: (none)\n  Candidate: 14+238\n  Version table:\n",
        );
        assert_eq!(p["nginx"], (Some("1.30.8-1~jammy".into()), Some("1.30.9-1~jammy".into())));
        assert_eq!(p["postgresql"], (None, Some("14+238".into())));
    }
}
