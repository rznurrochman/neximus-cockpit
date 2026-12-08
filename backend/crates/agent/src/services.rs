//! systemd services, packages of the components (through `crate::pkg`: apt, dnf or pacman), and the host inventory.
//! Debian/Ubuntu keep exactly the commands of release 0.2 (scripts/tests check the argv); RHEL and Arch follow
//! docs/PLATFORMS.md.
use crate::cmd::{cmd, Run};
use crate::fsx;
use crate::log::Log;
use crate::pkg;
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::platform::{Family, Feature, PgInit, PhpSlot, Platform};
use cockpit_proto::{controllable_service, Component, ServiceVerb};
use serde_json::{json, Value};
use std::path::Path;

// ------------------------------------------------------------------ names kept for the other modules (use crate::pkg)

/// The package lock (now `pkg::LOCK`).
pub(crate) use crate::pkg::LOCK as APT;
/// dpkg / apt-cache parsers (now in `pkg::apt`).
#[allow(unused_imports)]
pub(crate) use crate::pkg::apt::{parse_dpkg, parse_policy};

/// The platform's package tool with its fixed options followed by `args` (Debian: apt-get as before the port).
/// Prefer `pkg::install` / `pkg::run`.
pub(crate) fn apt_pub(args: &[&str]) -> Run {
    pkg::run(args)
}

/// Service hold during package jobs (now `pkg::hold_services`).
pub(crate) struct HoldServices;

impl HoldServices {
    pub(crate) fn on(keep_docker: bool) -> pkg::ServiceHold {
        pkg::hold_services(keep_docker)
    }
}

// ------------------------------------------------------------------ services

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
    if !controllable_service(service) && !controllable_service(&sys::logical(service)) {
        return Err(format!("The panel does not control {service}."));
    }
    cmd("systemctl").args([verb.as_str(), "--", service]).timeout(180).ok().await?;
    Ok(json!({ "service": service, "verb": verb.as_str() }))
}

fn apt(args: &[&str]) -> Run {
    pkg::run(args)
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

/// After a PHP build was installed or removed: the process-wide slots (Arch) and the managed default CLI
/// (/usr/local/bin/php on RHEL/Arch; Debian keeps update-alternatives, nothing changes there).
async fn php_changed() {
    let slots = sys::php_slots(sys::platform()).await;
    cockpit_proto::platform::set_host_php_slots(slots);
    crate::php::ensure_default_cli(&web::php_installed());
}

const CERTBOT_HOOK: &str = "#!/bin/sh\n# Managed by Neximus Cockpit\nnginx -t -q && { systemctl reload nginx 2>/dev/null || nginx -s reload; }\n";

pub async fn install(c: &Component, log: &Log) -> R<Value> {
    let _g = pkg::LOCK.lock().await;
    let p = sys::platform();
    if p.family != Family::Debian {
        return install_other(p, c, log).await;
    }
    let (id, codename) = distro();
    if id != "ubuntu" && id != "debian" {
        return Err(format!("Package installs support Ubuntu and Debian (this is {id})."));
    }
    let _guard = pkg::no_autostart();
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
            let pkgs = p.component_install_packages(c);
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
            // configuration, enable and (re)start: the FTP module (after the no-autostart guard, below)
        }
        Component::Certbot => {
            apt(&["install", "certbot", "python3-certbot-dns-cloudflare"]).stream_ok(log).await?;
            fsx::write_atomic(Path::new(cockpit_proto::paths::CERTBOT_DEPLOY_HOOK), CERTBOT_HOOK.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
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
    if *c == Component::PureFtpd {
        crate::ftp::configure(log).await?;
    }
    if matches!(c, Component::Php { .. }) {
        php_changed().await;
    }
    start_units(&units, log).await;
    if *c == Component::Openlitespeed {
        crate::engines::ensure_ols_started(log).await;
    }
    Ok(json!({ "installed": c }))
}

/// RHEL family and Arch: repositories per docs/PLATFORMS.md, packages from `Platform::component_install_packages`,
/// units through the logical names. Caller holds `pkg::LOCK`.
async fn install_other(p: &Platform, c: &Component, log: &Log) -> R<Value> {
    let rhel = p.family == Family::Rhel;
    let mut units: Vec<String> = Vec::new();
    let mut pkgs = p.component_install_packages(c);
    match c {
        Component::Modsecurity => return crate::security::modsec_install(log).await,
        Component::Openlitespeed | Component::Lsphp { .. } => {
            if !p.supports(Feature::Openlitespeed) {
                return Err("OpenLiteSpeed is not available on Arch Linux (not in the official repositories).".into());
            }
            // RHEL family: LiteSpeed's RPM repository (repo, packages, lock to the loopback, start: engines.rs)
            return crate::engines::install_rpm(p, c, log).await;
        }
        Component::Nginx => {
            if let (true, Some((baseurl, key))) = (rhel, p.repos().nginx) {
                pkg::dnf::ensure_repo_file("nginx", "nginx stable repo", &baseurl, &key, true)?;
            }
            units.push(sys::unit("nginx"));
        }
        Component::Php { version: v } => {
            let build = if rhel {
                pkg::dnf::ensure_remi(p, log).await?;
                let fpm = format!("php{}-php-fpm", cockpit_proto::platform::php_tag(v));
                let found = cmd("dnf").args(["-q", "repoquery", "--latest-limit", "1", "--qf", "%{name}\n", &fpm]).timeout(300).output().await.map(|o| o.stdout.contains(&fpm)).unwrap_or(false);
                if !found {
                    return Err(format!("PHP {v} is not available from Remi for EL{} (package {fpm}).", p.major));
                }
                p.php().resolve(v)
            } else {
                // Arch: no versioned packages; the slot whose repository version is v
                let si = cmd("pacman").args(["-Si", "php", "php-legacy"]).timeout(60).output().await.map(|o| pkg::pacman::parse_si(&o.stdout)).unwrap_or_default();
                let slot = pkg::pacman::php_slot_for(v, &si).ok_or_else(|| {
                    let offered: Vec<String> = ["php", "php-legacy"].iter().filter_map(|n| si.get(*n).map(|ver| format!("{n} {ver}"))).collect();
                    format!("Arch Linux ships PHP only as php and php-legacy ({}); PHP {v} is not one of them.", offered.join(", "))
                })?;
                p.php_with(vec![PhpSlot { id: slot.into(), version: v.clone() }]).resolve(v)
            };
            let build = build.ok_or_else(|| format!("PHP {v}: unknown version."))?;
            pkgs = build.install_packages();
            units.push(build.unit());
        }
        Component::Mariadb => {
            if rhel {
                let r = p.repos();
                if let Some((baseurl, key)) = r.mariadb {
                    if r.mariadb_module_disable {
                        let _ = cmd("dnf").args(["-y", "-q", "module", "disable", "mariadb", "mysql"]).timeout(300).stream(log).await;
                    }
                    pkg::dnf::ensure_repo_file("MariaDB", "MariaDB 10.11", &baseurl, &key, true)?;
                }
            }
            units.push(sys::unit("mariadb"));
        }
        Component::Postgresql => {
            if let (true, Some(m)) = (rhel, p.repos().postgresql_module) {
                cmd("dnf").args(["-y", "-q", "module", "enable", &m]).timeout(300).stream_ok(log).await?;
            }
            units.push(sys::unit("postgresql"));
        }
        Component::PureFtpd => {
            // native (EPEL) on RHEL; Arch: Docker here, the container is built by ftp::configure below
            if rhel {
                pkg::dnf::ensure_epel(p, log).await?;
            }
        }
        Component::Certbot => {
            if rhel {
                pkg::dnf::ensure_epel(p, log).await?;
            }
            units.push(sys::unit("certbot.timer"));
        }
        Component::Docker => {
            if rhel {
                let r = p.repos();
                let conflicts: Vec<String> = pkg::installed_versions(&r.docker_conflicts).await.into_keys().collect();
                if !conflicts.is_empty() {
                    log.line(format!("Removing {} (they conflict with Docker CE)", conflicts.join(", ")));
                    pkg::remove_locked(&conflicts, log).await?;
                }
                if let Some(url) = r.docker {
                    pkg::dnf::ensure_repo_url(&url, log).await?;
                }
            }
            units.push(sys::unit("docker"));
        }
        Component::Ufw | Component::Zstd => {}
        Component::Fail2ban => {
            if rhel {
                pkg::dnf::ensure_epel(p, log).await?;
            }
            units.push(sys::unit("fail2ban"));
        }
        Component::Apache => units.push(sys::unit("apache2")),
    }
    // services keep running during the install (RPM and pacman never start what they install)
    let hold = pkg::hold_services(*c != Component::Docker);
    pkg::install_locked(&pkgs, log).await?;
    drop(hold);
    match c {
        Component::Mariadb if p.family == Family::Arch && !Path::new("/var/lib/mysql/mysql").exists() => {
            cmd("mariadb-install-db").args(["--user=mysql", "--basedir=/usr", "--datadir=/var/lib/mysql"]).timeout(600).stream_ok(log).await?;
        }
        Component::Postgresql => init_postgres(p, log).await?,
        Component::PureFtpd => {
            if p.ftp().is_container() {
                start_units(&[sys::unit("docker")], log).await;
            }
            crate::ftp::configure(log).await?;
        }
        Component::Certbot => {
            fsx::write_atomic(Path::new(cockpit_proto::paths::CERTBOT_DEPLOY_HOOK), CERTBOT_HOOK.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
        }
        Component::Fail2ban => crate::security::f2b_defaults_after_install(log).await?,
        Component::Apache => {
            let ctx = web::detect_ctx().await;
            crate::engines::configure_apache(&ctx, log).await?;
        }
        Component::Php { .. } => php_changed().await,
        _ => {}
    }
    start_units(&units, log).await;
    Ok(json!({ "installed": c }))
}

/// RHEL: `postgresql-setup --initdb`; Arch: `initdb` as postgres. Then `include_dir = 'conf.d'` (the panel's
/// tuning drop-ins), as the installer does.
/// initdb authentication of a new PostgreSQL cluster (never initdb's default `trust`)
const PG_INIT_AUTH: [&str; 2] = ["--auth-local=peer", "--auth-host=scram-sha-256"];

async fn init_postgres(p: &Platform, log: &Log) -> R<()> {
    let pg = p.pg("");
    let empty = std::fs::read_dir(&pg.data_dir).map(|mut rd| rd.next().is_none()).unwrap_or(true);
    if empty {
        match pg.init {
            PgInit::Package => {}
            // same authentication as the installer: peer for local sockets, scram for TCP (initdb's default is
            // `trust` on Arch — anyone on the host could log in — and RHEL's `ident` breaks the panel's password logins)
            PgInit::PostgresqlSetup => {
                cmd("postgresql-setup").arg("--initdb").env("PGSETUP_INITDB_OPTIONS", &PG_INIT_AUTH.join(" ")).timeout(600).stream_ok(log).await?
            }
            PgInit::Initdb => {
                cmd("runuser")
                    .args(["-u", "postgres", "--", "initdb", "--locale=C.UTF-8", "--encoding=UTF8"])
                    .args(PG_INIT_AUTH)
                    .args(["-D", &pg.data_dir])
                    .timeout(600)
                    .stream_ok(log)
                    .await?
            }
        }
    }
    if pg.needs_include_dir {
        let conf = format!("{}/postgresql.conf", pg.conf_dir);
        let text = std::fs::read_to_string(&conf).unwrap_or_default();
        if !text.is_empty() && !text.lines().any(|l| l.trim_start().starts_with("include_dir")) {
            let dir = format!("{}/conf.d", pg.conf_dir);
            let owner = sys::user("postgres").map(|u| (u.uid, u.gid));
            fsx::ensure_dir(Path::new(&dir), 0o700, owner).map_err(|e| e.to_string())?;
            let mut f = std::fs::OpenOptions::new().append(true).open(&conf).map_err(|e| e.to_string())?;
            std::io::Write::write_all(&mut f, b"\n# Neximus Cockpit drop-ins\ninclude_dir = 'conf.d'\n").map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub async fn update(upgrade: bool, log: &Log) -> R<Value> {
    let _g = pkg::LOCK.lock().await;
    pkg::refresh_locked(log).await?;
    if upgrade {
        if pkg::mgr() == cockpit_proto::platform::PkgMgr::Pacman {
            log.line("Arch Linux: a full system upgrade (pacman -Syu); check the Arch news before rebooting.");
        }
        pkg::upgrade_all_locked(log).await?;
    }
    let pending = pkg::pending_count().await;
    let (reboot_required, _) = pkg::reboot_required().await;
    Ok(json!({ "upgraded": upgrade, "pending": pending, "reboot_required": reboot_required }))
}

/// First package of a component on this platform ("is it installed, which version").
fn main_package(c: &Component) -> String {
    c.packages().into_iter().next().unwrap_or_default()
}

pub async fn inventory() -> R<Value> {
    let os = sys::os_release();
    let debian = sys::platform().family == Family::Debian;
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let ctx = web::detect_ctx().await;
    let nginx = web::nginx_version().await.map(|(a, b, c)| format!("{a}.{b}.{c}"));
    let mariadb = match pkg::installed(&main_package(&Component::Mariadb)).await {
        Some(v) => Some(v),
        None if debian => pkg::installed("mysql-server").await,
        None => None,
    };
    let docker = match pkg::installed(&main_package(&Component::Docker)).await {
        Some(v) => Some(v),
        None if debian => pkg::installed("docker.io").await,
        None => None,
    };
    Ok(json!({
        "hostname": sys::hostname(),
        "os": { "id": os.get("ID"), "version_id": os.get("VERSION_ID"), "codename": os.get("VERSION_CODENAME"), "pretty": os.get("PRETTY_NAME") },
        "kernel": kernel,
        "versions": {
            "nginx": nginx,
            "php": web::php_installed(),
            "mariadb": mariadb,
            "postgres": pkg::installed(&main_package(&Component::Postgresql)).await,
            "pure_ftpd": pkg::installed("pure-ftpd").await,
            "docker": docker,
            "certbot": pkg::installed("certbot").await,
            "ufw": pkg::installed(&main_package(&Component::Ufw)).await,
            "zstd": sys::which("zstd").is_some(),
        },
        "web": { "user": ctx.web_user, "ipv6": ctx.ipv6, "http2_directive": ctx.http2_directive },
    }))
}

// ------------------------------------------------------------------ packages status, upgrade, remove (phase 5)

pub async fn package_status() -> R<Value> {
    let debian = sys::platform().family == Family::Debian;
    pkg::release_stale_masks();
    let comps = Component::all();
    let mut all: Vec<String> = comps.iter().flat_map(|c| c.packages()).collect();
    if debian {
        all.push("docker.io".into());
    }
    all.sort();
    all.dedup();
    let inst = pkg::installed_versions(&all).await;
    let pol = pkg::policy(&all).await;
    let hold = pkg::held().await;
    let mut rows = Vec::new();
    for c in comps {
        let mut pkgs = c.packages();
        // Debian's docker.io instead of Docker's own packages
        if debian && c == Component::Docker && !inst.contains_key("docker-ce") && inst.contains_key("docker.io") {
            pkgs = vec!["docker.io".into()];
        }
        let main = &pkgs[0];
        let mut version = inst.get(main).cloned();
        // EL10: no package, the library built by the ModSecurity install
        if c == Component::Modsecurity && crate::security::lib_from_source(sys::platform()) {
            version = crate::security::lib_built_version();
        }
        let candidate = pol.get(main).and_then(|p| p.1.clone());
        let installed_pkgs: Vec<&String> = pkgs.iter().filter(|p| inst.contains_key(*p)).collect();
        // only an installed component can be upgraded (a leftover -common package does not count)
        let upgradable = version.is_some()
            && installed_pkgs.iter().any(|p| {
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
    let _g = pkg::LOCK.lock().await;
    let pkgs = c.packages();
    let inst = pkg::installed_versions(&pkgs).await;
    let targets: Vec<String> = pkgs.iter().filter(|p| inst.contains_key(*p)).cloned().collect();
    if targets.is_empty() {
        return Err(format!("{} is not installed.", c.label()));
    }
    let hold = pkg::held().await;
    let nginx_held = *c == Component::Nginx && hold.contains("nginx");
    if nginx_held && !force {
        return Err("nginx is held for ModSecurity: upgrading it disables ModSecurity until the module is rebuilt (Security → WAF → Install ModSecurity). Use force to upgrade anyway.".into());
    }
    if *c == Component::Docker {
        log.line("WARNING: upgrading Docker restarts the Docker daemon and every container.");
    }
    if pkg::mgr() == cockpit_proto::platform::PkgMgr::Pacman {
        log.line("Arch Linux has no partial upgrades: this upgrades the whole system (pacman -Syu).");
    }
    let _guard = pkg::hold_services(*c != Component::Docker);
    if nginx_held {
        pkg::set_hold("nginx", false).await?;
    }
    pkg::refresh_locked(log).await?;
    let r = pkg::upgrade_locked(&targets, log).await;
    if nginx_held {
        let _ = pkg::set_hold("nginx", true).await;
        log.line("nginx is held again; rebuild ModSecurity for the new nginx (Security → WAF).");
    }
    r?;
    let after = pkg::installed_versions(&targets).await;
    Ok(json!({ "component": c, "versions": after }))
}

pub async fn package_remove(c: &Component, log: &Log) -> R<Value> {
    let _g = pkg::LOCK.lock().await;
    if *c == Component::Nginx {
        return Err("nginx serves every site and the panel: it cannot be removed here.".into());
    }
    if let Component::Php { version } = c {
        let pool_dir = cockpit_proto::platform::host_php().resolve(version).map(|b| b.pool_dir()).unwrap_or_else(|| format!("/etc/php/{version}/fpm/pool.d"));
        let pools: Vec<String> = std::fs::read_dir(pool_dir)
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
    if *c == Component::Modsecurity && crate::security::lib_from_source(sys::platform()) {
        return Err("ModSecurity is built from source on this system (EL10 has no package for it): switch it off per site under Security → WAF instead.".into());
    }
    let mut pkgs = c.packages();
    if *c == Component::Docker && sys::platform().family == Family::Debian {
        pkgs.push("docker.io".into());
    }
    let inst = pkg::installed_versions(&pkgs).await;
    let targets: Vec<String> = pkgs.into_iter().filter(|p| inst.contains_key(p)).collect();
    if targets.is_empty() {
        return Err(format!("{} is not installed.", c.label()));
    }
    let _guard = pkg::hold_services(*c != Component::Docker);
    // remove, never purge (configuration and data stay), never autoremove
    pkg::remove_locked(&targets, log).await?;
    if matches!(c, Component::Php { .. }) {
        php_changed().await;
    }
    Ok(json!({ "component": c, "removed": targets }))
}
