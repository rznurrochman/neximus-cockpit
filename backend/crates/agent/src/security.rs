//! Light WAF (nginx rules, see `cockpit_proto::render`), ModSecurity v3 + OWASP CRS, and Fail2ban.
//!
//! ModSecurity is a dynamic nginx module built here for the exact nginx that is installed (`--with-compat`):
//! the nginx source of that version from nginx.org + the ModSecurity-nginx connector (pinned release, sha256
//! checked) against the distro's libmodsecurity3; CRS 3.3 comes from the distro package `modsecurity-crs`.
//! nginx is then held (`apt-mark hold nginx`): a module built for another nginx version stops nginx from
//! starting. An apt hook (`neximus-modsec-check`) still guards a forced upgrade: when the versions differ it
//! empties the module and per-site ModSecurity includes (sites keep working without ModSecurity) and
//! `modsec_status` reports `needs_rebuild` until the install is run again.
//!
//! Per platform (docs/PLATFORMS.md): RHEL builds the same way against nginx.org's nginx with EPEL's libmodsecurity,
//! holds nginx with `dnf versionlock` and guards with a post-transaction-actions hook. EL10 has no libmodsecurity
//! package (EPEL 10 only has Apache's mod_security 2): libmodsecurity itself is built here too, from a pinned release
//! (sha256 checked) with a pinned yajl linked in statically, into /usr/local/lib64 (`libmodsecurity_build`). Arch uses the distribution's nginx-mod-modsecurity (pacman upgrades it with nginx; no build, no hold).
//! RHEL and Arch have no CRS package for nginx: the panel unpacks a pinned CRS 3.3 release (`render::CRS_*`).
//!
//! Fail2ban: the same jails everywhere (journal backend where it can); RHEL bans through firewalld rich rules,
//! Arch through nftables, Debian keeps the distribution's banaction (`cockpit_proto::security::f2b_platform`).
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::web;
use crate::pkg;
use cockpit_proto::platform::{CrsLayout, Family, Platform};
use cockpit_proto::security::{f2b_log, f2b_logtarget, f2b_platform, F2bJail, F2bLog, F2bSettings, WafGlobal, WafMode, WafSite, F2B_DEFAULT_LOG, F2B_JAILS};
use cockpit_proto::{paths, render, Component};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Debian's module path (release 0.2); `module_path(platform)` for this host.
#[allow(dead_code)]
pub const MODULE: &str = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so";
const MODULE_FILE: &str = "ngx_http_modsecurity_module.so";
/// Arch's nginx.conf loads every module of this folder (`include modules.d/*.conf;`)
const ARCH_MODULES_D: &str = "/etc/nginx/modules.d";
pub const MODULES_CONF: &str = "/etc/nginx/neximus/modules.conf";
const NGINX_CONF: &str = "/etc/nginx/nginx.conf";
const BUILT_FOR: &str = "/etc/neximus/modsec/built-for";
const BUILD_DIR: &str = "/var/lib/neximus/modsec-build";
const CONNECTOR_VERSION: &str = "1.0.4";
const CONNECTOR_URL: &str = "https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v1.0.4/ModSecurity-nginx-v1.0.4.tar.gz";
/// sha256 of ModSecurity-nginx-v1.0.4.tar.gz (the release's own .sha256 file, checked 2026-12-04)
const CONNECTOR_SHA256: &str = "6bdc7570911be884c1e43aaf85046137f9fde0cfa0dd4a55b853c81c45a13313";
const HOOK_SCRIPT: &str = "/usr/local/sbin/neximus-modsec-check";
/// EL10: libmodsecurity built from this release (the release's own .sha256 file, checked 2026-12-08)
const LIB_VERSION: &str = "3.0.17";
const LIB_URL: &str = "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v3.0.17/modsecurity-v3.0.17.tar.gz";
const LIB_SHA256: &str = "f283b33d5c21130fd3a15c84a93a1abe12bd1949edaf44288b12af571b671a50";
/// yajl (JSON request bodies; EL10 has no yajl package at all): the last release, GitHub's tag archive, sha256 of
/// the download of 2026-12-08. Compiled into a static PIC archive in the build folder, linked into libmodsecurity.
const YAJL_VERSION: &str = "2.1.0";
const YAJL_URL: &str = "https://github.com/lloyd/yajl/archive/refs/tags/2.1.0.tar.gz";
const YAJL_SHA256: &str = "3fb73364a5a30efe615046d07e6db9d09fd2b41c763c5f7d3bfb121cd5c5ac5a";
/// where the built libmodsecurity goes (`/usr/local/lib64` is labelled lib_t by the SELinux policy, so nginx may
/// map it); the module finds it through its rpath (the connector adds it for MODSECURITY_LIB)
const LIB_PREFIX: &str = "/usr/local";
const LIB_DIR: &str = "/usr/local/lib64";
const LIB_SO: &str = "/usr/local/lib64/libmodsecurity.so.3";
const LIB_BUILT: &str = "/etc/neximus/modsec/libmodsecurity-built";
const APT_HOOK: &str = "/etc/apt/apt.conf.d/99neximus-modsec";
/// python3-dnf-plugin-post-transaction-actions: `<package>:<in|out|any>:<command>` lines
const DNF_ACTION: &str = "/etc/dnf/plugins/post-transaction-actions.d/neximus-modsec.action";

const JAIL_FILE: &str = "/etc/fail2ban/jail.d/neximus.local";
const FILTER_DIR: &str = "/etc/fail2ban/filter.d";
/// What release 0.1 wrote under the old names: removed whenever the jails are written (the upgrade step
/// renames them; two copies of a jail would watch the same log twice, a filter-less one stops fail2ban).
const LEGACY_F2B_FILES: [&str; 3] = ["/etc/fail2ban/jail.d/cockpit.local", "/etc/fail2ban/filter.d/cockpit-panel.conf", "/etc/fail2ban/filter.d/cockpit-waf.conf"];

// ---------------------------------------------------------------------------------------------- light WAF

fn changes_of(files: Vec<(String, String)>) -> Vec<(PathBuf, Option<String>)> {
    files.into_iter().map(|(p, c)| (PathBuf::from(p), Some(c))).collect()
}

/// The default global WAF files that are missing (sites reference their variables). Files that exist are left
/// alone: they hold the administrator's settings (IP lists, rule groups).
pub fn global_defaults_if_missing() -> Vec<(PathBuf, Option<String>)> {
    let files = render::waf_global_files(&WafGlobal::default());
    changes_of(files.into_iter().filter(|(p, _)| !Path::new(p).exists()).collect())
}

pub async fn waf_global_apply(waf: &WafGlobal) -> R<Value> {
    waf.check()?;
    let _g = web::LOCK.lock().await;
    web::nginx_apply(changes_of(render::waf_global_files(waf))).await?;
    let rules = render::waf_patterns(waf).len();
    Ok(json!({ "applied": true, "rules": rules, "blacklist": waf.blacklist.len(), "whitelist": waf.whitelist.len() }))
}

/// Files of one site's or proxy's WAF (rate-limit zone, ModSecurity) to write with its config.
pub async fn site_changes(name: &str, waf: &WafSite, enabled: bool) -> R<Vec<(PathBuf, Option<String>)>> {
    let mut out = global_defaults_if_missing();
    if !enabled {
        out.extend(removal_changes(name));
        return Ok(out);
    }
    out.push((PathBuf::from(render::waf_zone_path(name)), render::waf_zone_file(name, waf)));
    if waf.modsecurity != WafMode::Off && !module_loaded().await {
        return Err("ModSecurity is not installed for this nginx (Security → ModSecurity → Install), or nginx was upgraded and the module must be rebuilt. Turn ModSecurity off for this site or install it first.".into());
    }
    out.push((PathBuf::from(render::modsec_snippet_path(name)), render::modsec_snippet(name, waf)));
    out.push((PathBuf::from(render::modsec_rules_path(name)), render::modsec_rules(name, waf)));
    // per-site protection (F6) and the shared files it relies on (log format, geo maps)
    out.extend(crate::protect::site_changes(name, waf, true).await?);
    Ok(out)
}

/// Files to remove with a site or proxy.
pub fn removal_changes(name: &str) -> Vec<(PathBuf, Option<String>)> {
    let mut out = vec![
        (PathBuf::from(render::waf_zone_path(name)), None),
        (PathBuf::from(render::modsec_snippet_path(name)), None),
        (PathBuf::from(render::modsec_rules_path(name)), None),
    ];
    out.extend(crate::protect::removal_changes(name));
    out
}

/// One line of waf.log (JSON written by nginx's `cockpit_waf` log format).
pub fn parse_waf_line(line: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    Some(json!({
        "time": sys::parse_iso_date(&s("time")).unwrap_or(0),
        "ip": s("ip"),
        "site": s("site"),
        "host": s("host"),
        "method": s("method"),
        "uri": s("uri"),
        "reason": s("reason"),
        "status": s("status").parse::<u16>().unwrap_or(0),
        "ua": s("ua"),
    }))
}

pub fn filter_waf_log(text: &str, site: Option<&str>, lines: usize) -> Vec<Value> {
    let mut out = Vec::new();
    for l in text.lines().rev() {
        let Some(v) = parse_waf_line(l) else { continue };
        if site.is_some_and(|s| v["site"].as_str() != Some(s)) {
            continue;
        }
        out.push(v);
        if out.len() >= lines {
            break;
        }
    }
    out
}

pub async fn waf_log(site: Option<&str>, lines: u32) -> R<Value> {
    // a site filter needs more of the file than the number of lines asked for
    let want = if site.is_some() { 200_000 } else { lines as usize };
    let text = match fsx::tail(Path::new(render::WAF_LOG), want) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    Ok(Value::Array(filter_waf_log(&text, site, lines as usize)))
}

// --------------------------------------------------------------------------------------------- ModSecurity

/// How this platform gets the ModSecurity nginx module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModsecSource {
    /// built here against the running nginx.org nginx (Debian/Ubuntu, RHEL family); nginx is then held
    Build,
    /// the distribution's module package, upgraded together with nginx (Arch: nginx-mod-modsecurity depends on
    /// nginx=<exact version>), no build, no hold
    Packaged,
}

pub fn modsec_source(p: &Platform) -> ModsecSource {
    match p.family {
        Family::Arch => ModsecSource::Packaged,
        _ => ModsecSource::Build,
    }
}

/// libmodsecurity is built here as well (EL10): EPEL 10 has no libmodsecurity (ModSecurity v3), only Apache's
/// mod_security 2 (checked 2026-12-07); EPEL's nginx-mod-modsecurity of EL9 is built for AppStream's nginx
/// (`nginx(abi) = 1.20.1`) and cannot load into nginx.org's nginx either.
pub fn lib_from_source(p: &Platform) -> bool {
    p.family == Family::Rhel && p.major >= 10
}

/// The built libmodsecurity's version when it is there (EL10).
pub fn lib_built_version() -> Option<String> {
    Path::new(LIB_SO).exists().then(|| read_trim(LIB_BUILT)).flatten()
}

/// Where the module is (Debian: `MODULE`; RHEL: nginx.org's /usr/lib64/nginx/modules; Arch: the package's file).
pub fn module_path(p: &Platform) -> String {
    format!("{}/{MODULE_FILE}", p.nginx_modules_dir())
}

/// Packages of the ModSecurity install. Debian: exactly the list of release 0.2.
pub fn modsec_packages(p: &Platform) -> Vec<String> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    match p.family {
        Family::Debian => s(&["libmodsecurity3", "libmodsecurity-dev", "modsecurity-crs", "build-essential", "libpcre2-dev", "zlib1g-dev", "libssl-dev", "curl", "ca-certificates", "tar"]),
        Family::Rhel => {
            let mut v = p.component_install_packages(&Component::Modsecurity);
            // the nginx hold and the post-upgrade guard (dnf has no generic post-transaction hook of its own)
            v.extend(s(&["curl", "ca-certificates", "tar", "python3-dnf-plugin-versionlock", "python3-dnf-plugin-post-transaction-actions"]));
            v
        }
        Family::Arch => {
            let mut v = p.component_install_packages(&Component::Modsecurity);
            v.extend(s(&["curl", "ca-certificates", "tar"]));
            v
        }
    }
}

/// `apt-mark hold|unhold nginx` (Debian, as before the port), `dnf versionlock add|delete nginx` (RHEL); None on Arch.
pub fn nginx_hold_argv(p: &Platform, hold: bool) -> Option<Vec<String>> {
    if modsec_source(p) == ModsecSource::Packaged {
        return None;
    }
    let c = p.pkg_commands();
    let a = if hold { c.hold } else { c.unhold }?;
    Some(a.iter().map(|s| s.to_string()).chain(std::iter::once("nginx".to_string())).collect())
}

/// The package manager's hook that runs `HOOK_SCRIPT` after nginx changes: (file, content). Debian: apt's
/// DPkg::Post-Invoke (release 0.2); RHEL: python3-dnf-plugin-post-transaction-actions; Arch: none (module package and
/// nginx move together).
pub fn upgrade_hook(p: &Platform) -> Option<(&'static str, String)> {
    match p.family {
        Family::Debian => Some((APT_HOOK, format!("// Managed by Neximus Cockpit\nDPkg::Post-Invoke {{ \"[ -x {HOOK_SCRIPT} ] && {HOOK_SCRIPT} || true\"; }};\n"))),
        Family::Rhel => Some((DNF_ACTION, format!("# Managed by Neximus Cockpit: after nginx is installed or upgraded, check the ModSecurity module\nnginx:in:{HOOK_SCRIPT}\n"))),
        Family::Arch => None,
    }
}

/// nginx.conf includes /etc/nginx/modules.d and one of its files loads ModSecurity (Arch's nginx.conf + the
/// nginx-mod-modsecurity package): the panel must not load the module a second time.
pub fn distro_loads_module(nginx_conf: &str, modules_d: &[String]) -> bool {
    let active = |text: &str, pred: &dyn Fn(&str) -> bool| text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).any(pred);
    let includes = active(nginx_conf, &|l| {
        let l = l.replace('"', "");
        l == "include modules.d/*.conf;" || l == format!("include {ARCH_MODULES_D}/*.conf;")
    });
    includes && modules_d.iter().any(|t| active(t, &|l| l.starts_with("load_module") && l.contains(MODULE_FILE)))
}

/// The panel's modules file: `load_module` of the module, or only the mark when the distribution loads it.
pub fn modules_conf(module: &str, distro_loads: bool) -> String {
    if distro_loads {
        format!("{}\n# ModSecurity is loaded by {ARCH_MODULES_D} (package nginx-mod-modsecurity)\n", render::MARK)
    } else {
        format!("{}\nload_module {module};\n", render::MARK)
    }
}

/// Entries of the CRS directory to remove once `version` is current (older releases, unfinished unpacks).
pub fn crs_prune(entries: &[String], version: &str) -> Vec<String> {
    entries.iter().filter(|e| e.as_str() != version && e.as_str() != "current").cloned().collect()
}

fn version_string(v: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The rule set the site rules include is there (Debian: the package, not checked, as before the port).
fn crs_ready(p: &Platform) -> bool {
    match p.crs() {
        CrsLayout::Packaged { .. } => true,
        CrsLayout::Owned { dir } => Path::new(&dir).join("current/rules").is_dir() && Path::new(&dir).join("current/crs-setup.conf").is_file(),
    }
}

/// Version of the panel's CRS copy (the target of `<dir>/current`).
fn crs_owned_version(dir: &str) -> Option<String> {
    let t = std::fs::read_link(Path::new(dir).join("current")).ok()?;
    t.file_name().map(|n| n.to_string_lossy().into_owned())
}

fn modules_d_texts() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ARCH_MODULES_D) {
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "conf") {
                out.push(std::fs::read_to_string(e.path()).unwrap_or_default());
            }
        }
    }
    out
}

fn distro_loads_now() -> bool {
    distro_loads_module(&std::fs::read_to_string(NGINX_CONF).unwrap_or_default(), &modules_d_texts())
}

/// The module exists, nginx loads it, and it was built for the nginx that runs now (Arch: the package keeps the two
/// in step; RHEL/Arch: the panel's CRS copy is there too).
pub async fn module_loaded() -> bool {
    let p = sys::platform();
    let Some(now) = web::nginx_version().await.map(version_string) else { return false };
    let module = module_path(p);
    let load = read_trim(MODULES_CONF).is_some_and(|c| c.contains("load_module"));
    match modsec_source(p) {
        ModsecSource::Build => Path::new(&module).exists() && load && read_trim(BUILT_FOR).as_deref() == Some(now.as_str()) && crs_ready(p),
        ModsecSource::Packaged => Path::new(&module).exists() && read_trim(MODULES_CONF).is_some() && (load || distro_loads_now()) && crs_ready(p),
    }
}

async fn pkg_version(pkg: &str) -> Option<String> {
    let o = cmd("dpkg-query").args(["-W", "-f", "${Status} ${Version}", pkg]).output().await.ok()?;
    let t = o.stdout.trim();
    t.strip_prefix("install ok installed ").map(|v| v.to_string())
}

pub async fn modsec_status() -> R<Value> {
    let p = sys::platform();
    let nginx = web::nginx_version().await.map(version_string);
    let built_for = read_trim(BUILT_FOR);
    let module = module_path(p);
    let installed = Path::new(&module).exists();
    let loaded = module_loaded().await;
    if p.family == Family::Debian {
        // release 0.2's answer, unchanged
        return Ok(json!({
            "installed": installed,
            "module_loaded": loaded,
            "needs_rebuild": installed && built_for.is_some() && built_for != nginx,
            "built_for": built_for,
            "nginx_version": nginx,
            "crs_version": pkg_version("modsecurity-crs").await,
            "libmodsecurity": pkg_version("libmodsecurity3").await,
            "connector": CONNECTOR_VERSION,
        }));
    }
    let crs_version = match p.crs() {
        CrsLayout::Owned { dir } => crs_owned_version(&dir),
        CrsLayout::Packaged { .. } => None,
    };
    let source = modsec_source(p);
    let (installed, needs_rebuild, connector) = match source {
        ModsecSource::Build => (installed, installed && built_for.is_some() && built_for != nginx, Some(CONNECTOR_VERSION.to_string())),
        // the package's file exists as soon as it is installed; "installed" = the panel set it up (CRS + modules file)
        ModsecSource::Packaged => (installed && crs_version.is_some() && Path::new(MODULES_CONF).exists(), false, pkg::installed("nginx-mod-modsecurity").await),
    };
    let mut v = json!({
        "installed": installed,
        "module_loaded": loaded,
        "needs_rebuild": needs_rebuild,
        "built_for": if source == ModsecSource::Build { built_for } else { None },
        "nginx_version": nginx,
        "crs_version": crs_version,
        "libmodsecurity": pkg::installed("libmodsecurity").await,
        "connector": connector,
        "source": match source { ModsecSource::Build => "build", ModsecSource::Packaged => "package" },
        "held": source == ModsecSource::Build && pkg::held().await.contains("nginx"),
    });
    if lib_from_source(p) {
        v["libmodsecurity"] = json!(lib_built_version().map(|v| format!("{v} (built)")));
    }
    Ok(v)
}

/// Shell hook run by the package manager after nginx changes (apt: after every dpkg run; dnf: after a transaction
/// that installed nginx). No input from anyone: fixed text.
pub const HOOK: &str = r#"#!/bin/sh
# Managed by Neximus Cockpit. After apt: when nginx no longer matches the ModSecurity module it was built for,
# switch the module and every site's ModSecurity include off, so nginx keeps starting (rebuild from the panel).
built=$(cat /etc/neximus/modsec/built-for 2>/dev/null) || exit 0
now=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
[ -n "$now" ] || exit 0
[ "$now" = "$built" ] && exit 0
: > /etc/nginx/neximus/modules.conf
for f in /etc/nginx/neximus/modsec/*.conf; do [ -f "$f" ] && : > "$f"; done
echo "$now" > /etc/neximus/modsec/mismatch
if nginx -t -q 2>/dev/null; then
    if systemctl is-active -q nginx; then systemctl reload nginx; else systemctl restart nginx; fi
fi
exit 0
"#;

/// `include` of the modules file as the first directive of nginx.conf (main context).
pub fn with_modules_include(conf: &str) -> Option<String> {
    let line = format!("include {MODULES_CONF};");
    if conf.lines().any(|l| l.trim() == line) {
        return None;
    }
    // the same include under the folder's name before release 0.2 (/etc/nginx/cockpit): point it at the new one
    let legacy = format!("include {}/modules.conf;", paths::legacy::NGINX_ROOT);
    if conf.lines().any(|l| l.trim() == legacy) {
        let mut out: String = conf.lines().map(|l| if l.trim() == legacy { line.clone() } else { l.to_string() }).collect::<Vec<_>>().join("\n");
        if conf.ends_with('\n') {
            out.push('\n');
        }
        return Some(out);
    }
    Some(format!("# Neximus Cockpit: dynamic modules it builds (ModSecurity)\n{line}\n{conf}"))
}

fn apt_get() -> crate::cmd::Run {
    cmd("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"])
        .timeout(3600)
}

async fn sha256_of(path: &Path) -> R<String> {
    let out = cmd("sha256sum").arg(path).ok().await?;
    Ok(out.split_whitespace().next().unwrap_or("").to_string())
}

async fn run_argv(argv: &[String]) -> R<String> {
    cmd(&argv[0]).args(&argv[1..]).timeout(600).ok().await
}

/// RHEL/Arch: the pinned CRS release in `<dir>/<version>` (sha256 checked; `crs-setup.conf` from the example), then
/// `<dir>/current` points at it and older releases are removed. Kept when already there.
async fn crs_install(dir: &str, build: &Path, log: &Log) -> R<()> {
    let root = Path::new(dir);
    let target = root.join(render::CRS_VERSION);
    fsx::ensure_dir(root, 0o755, Some((0, 0))).map_err(|e| format!("{dir}: {e}"))?;
    if !(target.join("rules").is_dir() && target.join("crs-setup.conf").is_file()) {
        let tgz = build.join("crs.tar.gz");
        log.line(format!("Downloading OWASP CRS {}", render::CRS_VERSION));
        cmd("curl").args(["-fsSL", "--proto", "=https", "--retry", "3", "-o"]).arg(&tgz).arg(render::CRS_URL).timeout(600).stream_ok(log).await?;
        let sum = sha256_of(&tgz).await?;
        if sum != render::CRS_SHA256 {
            return Err(format!("The OWASP CRS download does not match its checksum (got {sum}). Nothing was installed."));
        }
        let tmp = root.join(format!(".{}.unpack", render::CRS_VERSION));
        let _ = std::fs::remove_dir_all(&tmp);
        fsx::ensure_dir(&tmp, 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
        cmd("tar").args(["-xzf"]).arg(&tgz).arg("-C").arg(&tmp).args(["--strip-components=1", "--no-same-owner", "--no-same-permissions"]).ok().await?;
        std::fs::copy(tmp.join("crs-setup.conf.example"), tmp.join("crs-setup.conf")).map_err(|e| format!("crs-setup.conf: {e}"))?;
        let _ = std::fs::remove_dir_all(&target);
        std::fs::rename(&tmp, &target).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    let link = root.join("current");
    if crs_owned_version(dir).as_deref() != Some(render::CRS_VERSION) {
        let new = root.join(".current.new");
        let _ = std::fs::remove_file(&new);
        std::os::unix::fs::symlink(render::CRS_VERSION, &new).map_err(|e| e.to_string())?;
        std::fs::rename(&new, &link).map_err(|e| format!("{}: {e}", link.display()))?;
    }
    let entries: Vec<String> = std::fs::read_dir(root).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    for old in crs_prune(&entries, render::CRS_VERSION) {
        let _ = std::fs::remove_dir_all(root.join(&old));
    }
    crate::selinux::relabel(root).await;
    Ok(())
}

/// nginx side of the install, shared by both sources: base rules, the modules file, the include in nginx.conf, tested
/// and reloaded by `web::nginx_apply`. Caller holds `web::LOCK`.
async fn modsec_nginx_setup(modules: String) -> R<()> {
    for d in [render::MODSEC_DIR, &format!("{}/sites", render::MODSEC_DIR), render::MODSEC_NGINX_DIR] {
        fsx::ensure_dir(Path::new(d), 0o755, Some((0, 0))).map_err(|e| format!("{d}: {e}"))?;
    }
    fsx::write_atomic(&Path::new(render::MODSEC_DIR).join("base.conf"), render::modsec_base().as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    let conf = std::fs::read_to_string(NGINX_CONF).map_err(|e| format!("{NGINX_CONF}: {e}"))?;
    let mut changes = vec![(PathBuf::from(MODULES_CONF), Some(modules))];
    if let Some(c) = with_modules_include(&conf) {
        changes.push((PathBuf::from(NGINX_CONF), Some(c)));
    }
    web::nginx_apply(changes).await
}

/// `Component::Modsecurity` (called by services::install with the package lock held).
pub async fn modsec_install(log: &Log) -> R<Value> {
    let p = sys::platform();
    let v = web::nginx_version().await.ok_or("Install nginx first.")?;
    if modsec_source(p) == ModsecSource::Packaged {
        return modsec_install_packaged(p, log).await;
    }
    let version = version_string(v);
    let vv = cmd("nginx").arg("-V").output().await?;
    if !format!("{}{}", vv.stderr, vv.stdout).contains("--with-compat") {
        return Err("This nginx was built without --with-compat: dynamic modules cannot be added to it.".into());
    }
    log.line(format!("nginx {version}: building the ModSecurity module (connector {CONNECTOR_VERSION})"));
    // nginx itself must not move while it has a module built for it
    if let Some(a) = nginx_hold_argv(p, false) {
        let _ = cmd(&a[0]).args(&a[1..]).output().await;
    }
    if p.family == Family::Debian {
        apt_get().arg("install").args(modsec_packages(p)).stream_ok(log).await?;
    } else {
        pkg::dnf::ensure_epel(p, log).await?;
        let _hold = pkg::hold_services(true);
        pkg::install_locked(&modsec_packages(p), log).await?;
    }

    let build = Path::new(BUILD_DIR);
    let _ = std::fs::remove_dir_all(build);
    fsx::ensure_dir(build, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    let nginx_tgz = build.join(format!("nginx-{version}.tar.gz"));
    let conn_tgz = build.join("connector.tar.gz");
    log.line(format!("Downloading nginx-{version}.tar.gz from nginx.org"));
    cmd("curl").args(["-fsSL", "--proto", "=https", "--retry", "3", "-o"]).arg(&nginx_tgz).arg(format!("https://nginx.org/download/nginx-{version}.tar.gz")).timeout(600).stream_ok(log).await?;
    log.line(format!("Downloading ModSecurity-nginx {CONNECTOR_VERSION}"));
    cmd("curl").args(["-fsSL", "--proto", "=https", "--retry", "3", "-o"]).arg(&conn_tgz).arg(CONNECTOR_URL).timeout(600).stream_ok(log).await?;
    let sum = sha256_of(&conn_tgz).await?;
    if sum != CONNECTOR_SHA256 {
        return Err(format!("The ModSecurity-nginx download does not match its checksum (got {sum}). Nothing was installed."));
    }
    if let CrsLayout::Owned { dir } = p.crs() {
        crs_install(&dir, build, log).await?;
    }
    if lib_from_source(p) {
        if lib_built_version().as_deref() == Some(LIB_VERSION) {
            log.line(format!("libmodsecurity {LIB_VERSION} is already built ({LIB_SO})"));
        } else {
            libmodsecurity_build(build, log).await?;
        }
    }
    cmd("tar").args(["-xzf"]).arg(&nginx_tgz).arg("-C").arg(build).ok().await?;
    cmd("tar").args(["-xzf"]).arg(&conn_tgz).arg("-C").arg(build).ok().await?;
    let src = build.join(format!("nginx-{version}"));
    let conn = build.join(format!("ModSecurity-nginx-v{CONNECTOR_VERSION}"));
    log.line("configure --with-compat --add-dynamic-module");
    let mut configure = cmd("./configure").arg("--with-compat").arg(format!("--add-dynamic-module={}", conn.display())).cwd(&src).timeout(900);
    if lib_from_source(p) {
        configure = configure.env("MODSECURITY_INC", &format!("{LIB_PREFIX}/include")).env("MODSECURITY_LIB", LIB_DIR);
    }
    configure.stream_ok(log).await?;
    log.line("make modules");
    cmd("make").arg("modules").cwd(&src).timeout(3600).stream_ok(log).await?;
    let so = std::fs::read(src.join("objs/ngx_http_modsecurity_module.so")).map_err(|e| format!("The module was not built: {e}"))?;

    let module = module_path(p);
    let _g = web::LOCK.lock().await;
    fsx::write_atomic(Path::new(&module), &so, 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    crate::selinux::relabel(Path::new(&module)).await;
    if let Err(e) = modsec_nginx_setup(modules_conf(&module, false)).await {
        let _ = fsx::remove_if_exists(Path::new(&module));
        return Err(format!("nginx did not accept the ModSecurity module: {e}"));
    }
    fsx::write_str(BUILT_FOR, &format!("{version}\n"), 0o644)?;
    let _ = fsx::remove_if_exists(&Path::new(render::MODSEC_DIR).join("mismatch"));
    crate::selinux::relabel(Path::new(render::MODSEC_DIR)).await;
    fsx::write_atomic(Path::new(HOOK_SCRIPT), HOOK.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    if let Some((file, content)) = upgrade_hook(p) {
        fsx::write_str(file, &content, 0o644)?;
    }
    // the same hook under its name before release 0.2 (the upgrade renames it; this is for one that slipped through)
    let _ = fsx::remove_if_exists(Path::new("/etc/apt/apt.conf.d/99cockpit-modsec"));
    let _ = fsx::remove_if_exists(Path::new("/usr/local/sbin/cockpit-modsec-check"));
    if let Some(a) = nginx_hold_argv(p, true) {
        run_argv(&a).await?;
    }
    if p.family == Family::Debian {
        log.line("ModSecurity is installed. nginx is held at this version: upgrade it from the panel, then run this install again.");
    } else {
        log.line("ModSecurity is installed. nginx is version-locked (dnf versionlock): upgrade it from the panel, then run this install again.");
    }
    let _ = std::fs::remove_dir_all(build);
    drop(_g);
    modsec_status().await
}

/// Downloads `url` to `dst` and checks its sha256 (nothing is unpacked from a download that does not match).
async fn fetch_checked(url: &str, dst: &Path, sha256: &str, what: &str, log: &Log) -> R<()> {
    log.line(format!("Downloading {what}"));
    cmd("curl").args(["-fsSL", "--proto", "=https", "--retry", "3", "-o"]).arg(dst).arg(url).timeout(600).stream_ok(log).await?;
    let sum = sha256_of(dst).await?;
    if sum != sha256 {
        return Err(format!("The {what} download does not match its checksum (got {sum}). Nothing was installed."));
    }
    Ok(())
}

/// yajl_buf.c grows its buffer by doubling without an overflow check (CVE-2022-24795; unreachable behind nginx's
/// and ModSecurity's body limits, patched anyway the way the distributions do: stop instead of wrapping around).
pub fn yajl_buf_patched(src: &str) -> Option<String> {
    let old = "while (want >= (need - buf->used)) need <<= 1;";
    (src.matches(old).count() == 1)
        .then(|| src.replace(old, "while (want >= (need - buf->used)) { if (need > ((size_t)-1) / 2) abort(); need <<= 1; }"))
}

/// yajl's version header (CMake would write it from yajl_version.h.cmake).
pub fn yajl_version_h(template: &str) -> String {
    let mut it = YAJL_VERSION.split('.');
    let (ma, mi, pa) = (it.next().unwrap_or("0"), it.next().unwrap_or("0"), it.next().unwrap_or("0"));
    template.replace("${YAJL_MAJOR}", ma).replace("${YAJL_MINOR}", mi).replace("${YAJL_MICRO}", pa)
}

/// The pkg-config file ModSecurity's configure looks for in `--with-yajl=<prefix>`.
pub fn yajl_pc(prefix: &Path) -> String {
    format!(
        "prefix={}\nlibdir=${{prefix}}/lib\nincludedir=${{prefix}}/include\n\nName: Yet Another JSON Library\nDescription: A Portable JSON parsing and serialization library in ANSI C\nVersion: {YAJL_VERSION}\nCflags: -I${{includedir}}\nLibs: -L${{libdir}} -lyajl\n",
        prefix.display()
    )
}

/// EL10: libmodsecurity from its pinned release into /usr/local (shared library only), with yajl compiled into a
/// static PIC archive first (no CMake needed: nine C files). The libraries it links against come from the
/// distribution (pcre2, libxml2, curl, Lua, libmaxminddb; `component_install_packages`).
async fn libmodsecurity_build(build: &Path, log: &Log) -> R<()> {
    let err = |e: std::io::Error| e.to_string();
    // yajl
    let ytgz = build.join("yajl.tar.gz");
    fetch_checked(YAJL_URL, &ytgz, YAJL_SHA256, &format!("yajl {YAJL_VERSION}"), log).await?;
    cmd("tar").args(["-xzf"]).arg(&ytgz).arg("-C").arg(build).ok().await?;
    let ysrc = build.join(format!("yajl-{YAJL_VERSION}/src"));
    let yprefix = build.join("yajl");
    let yinc = yprefix.join("include/yajl");
    let ylib = yprefix.join("lib");
    std::fs::create_dir_all(&yinc).map_err(err)?;
    std::fs::create_dir_all(ylib.join("pkgconfig")).map_err(err)?;
    let buf_c = ysrc.join("yajl_buf.c");
    let patched = yajl_buf_patched(&std::fs::read_to_string(&buf_c).map_err(err)?).ok_or("yajl_buf.c is not the expected source: not building it.")?;
    std::fs::write(&buf_c, patched).map_err(err)?;
    for e in std::fs::read_dir(ysrc.join("api")).map_err(err)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".h") {
            std::fs::copy(e.path(), yinc.join(&name)).map_err(err)?;
        }
    }
    let tmpl = std::fs::read_to_string(ysrc.join("api/yajl_version.h.cmake")).map_err(err)?;
    std::fs::write(yinc.join("yajl_version.h"), yajl_version_h(&tmpl)).map_err(err)?;
    log.line(format!("Compiling yajl {YAJL_VERSION} (static, position independent)"));
    let mut objs = Vec::new();
    for f in ["yajl.c", "yajl_alloc.c", "yajl_buf.c", "yajl_encode.c", "yajl_gen.c", "yajl_lex.c", "yajl_parser.c", "yajl_tree.c", "yajl_version.c"] {
        let o = build.join(f.replace(".c", ".o"));
        cmd("gcc").args(["-O2", "-fPIC", "-std=c99"]).arg(format!("-I{}", yprefix.join("include").display())).arg("-c").arg(ysrc.join(f)).arg("-o").arg(&o).timeout(300).stream_ok(log).await?;
        objs.push(o);
    }
    cmd("ar").arg("rcs").arg(ylib.join("libyajl.a")).args(&objs).timeout(120).ok().await?;
    std::fs::write(ylib.join("pkgconfig/yajl.pc"), yajl_pc(&yprefix)).map_err(err)?;

    // libmodsecurity
    let mtgz = build.join("modsecurity.tar.gz");
    fetch_checked(LIB_URL, &mtgz, LIB_SHA256, &format!("ModSecurity {LIB_VERSION}"), log).await?;
    cmd("tar").args(["-xzf"]).arg(&mtgz).arg("-C").arg(build).ok().await?;
    let msrc = build.join(format!("modsecurity-v{LIB_VERSION}"));
    log.line(format!("Building libmodsecurity {LIB_VERSION} (this takes a few minutes)"));
    cmd("./configure")
        .arg(format!("--prefix={LIB_PREFIX}"))
        .arg(format!("--libdir={LIB_DIR}"))
        .arg(format!("--with-yajl={}", yprefix.display()))
        .args(["--disable-static", "--disable-examples", "--disable-doxygen-doc"])
        .cwd(&msrc)
        .timeout(900)
        .stream_ok(log)
        .await?;
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).to_string();
    cmd("make").arg(format!("-j{jobs}")).cwd(&msrc).timeout(5400).stream_ok(log).await?;
    cmd("make").arg("install").cwd(&msrc).timeout(600).stream_ok(log).await?;
    if !Path::new(LIB_SO).exists() {
        return Err(format!("libmodsecurity was built but {LIB_SO} is missing."));
    }
    crate::selinux::relabel(Path::new(LIB_DIR)).await;
    crate::selinux::relabel(Path::new(&format!("{LIB_PREFIX}/include/modsecurity"))).await;
    fsx::write_str(LIB_BUILT, &format!("{LIB_VERSION}\n"), 0o644)?;
    log.line(format!("libmodsecurity {LIB_VERSION} is installed in {LIB_DIR}"));
    Ok(())
}

/// Arch: nginx-mod-modsecurity from the official repositories (pacman -Syu: it may upgrade nginx as well) + the CRS.
async fn modsec_install_packaged(p: &Platform, log: &Log) -> R<Value> {
    let before = pkg::installed("nginx").await;
    log.line("Installing nginx-mod-modsecurity (the distribution's module, kept in step with nginx by pacman)");
    {
        let _hold = pkg::hold_services(true);
        pkg::install_locked(&modsec_packages(p), log).await?;
    }
    let module = module_path(p);
    if !Path::new(&module).exists() {
        return Err(format!("{module} is missing after the install of nginx-mod-modsecurity."));
    }
    let build = Path::new(BUILD_DIR);
    let _ = std::fs::remove_dir_all(build);
    fsx::ensure_dir(build, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    if let CrsLayout::Owned { dir } = p.crs() {
        crs_install(&dir, build, log).await?;
    }
    let _ = std::fs::remove_dir_all(build);
    let _g = web::LOCK.lock().await;
    // a running nginx master cannot reload a module of the next nginx version: start the new binary first
    if pkg::installed("nginx").await != before && is_active("nginx").await {
        log.line("nginx was upgraded with the module: restarting it");
        cmd("systemctl").args(["restart", "nginx"]).timeout(120).ok().await?;
    }
    modsec_nginx_setup(modules_conf(&module, distro_loads_now())).await.map_err(|e| format!("nginx did not accept the ModSecurity module: {e}"))?;
    // a build's leftovers would make the status report a rebuild
    let _ = fsx::remove_if_exists(Path::new(BUILT_FOR));
    let _ = fsx::remove_if_exists(&Path::new(render::MODSEC_DIR).join("mismatch"));
    log.line("ModSecurity is installed. pacman upgrades nginx and nginx-mod-modsecurity together (no hold needed).");
    drop(_g);
    modsec_status().await
}

// ------------------------------------------------------------------------------------------------ Fail2ban

/// The panel's own filters (the others ship with fail2ban).
pub fn filters() -> Vec<(String, String)> {
    vec![
        (
            format!("{FILTER_DIR}/neximus-panel.conf"),
            // "cockpit: login failed" is the API's log message (unchanged by the rename), the unit is the new one
            format!("# Managed by Neximus Cockpit: failed logins on the panel (journal of {unit})\n[Definition]\nfailregex = cockpit: login failed ip=<HOST> user=\\S*\nignoreregex =\njournalmatch = _SYSTEMD_UNIT={unit}\n", unit = paths::PANEL_UNIT),
        ),
        (
            format!("{FILTER_DIR}/neximus-waf.conf"),
            // fail2ban cuts the date out of a line before the failregex runs: match after it
            "# Managed by Neximus Cockpit: requests the WAF blocked (/var/log/nginx/cockpit/waf.log, JSON lines)\n[Definition]\nfailregex = \"ip\":\"<HOST>\",\"site\":\nignoreregex =\ndatepattern = \"time\":\"%%Y-%%m-%%dT%%H:%%M:%%S\n".into(),
        ),
    ]
}

/// What differs per platform in the jail file (`cockpit_proto::security::f2b_platform` + fail2ban's own log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailEnv {
    /// `[DEFAULT] banaction` / `banaction_allports` (None: the distribution's default)
    pub banaction: Option<(&'static str, &'static str)>,
    /// where fail2ban logs (the recidive jail reads it)
    pub fail2ban_log: F2bLog,
}

impl JailEnv {
    /// Debian/Ubuntu: release 0.2's jail file (no banaction line, recidive on /var/log/fail2ban.log).
    pub fn debian() -> JailEnv {
        JailEnv { banaction: None, fail2ban_log: F2bLog::File(F2B_DEFAULT_LOG.into()) }
    }

    pub fn of(p: &Platform, logtarget: Option<&str>) -> JailEnv {
        let fp = f2b_platform(p);
        let fail2ban_log = if fp.detect_logtarget { f2b_log(logtarget) } else { F2bLog::File(F2B_DEFAULT_LOG.into()) };
        JailEnv { banaction: fp.banaction, fail2ban_log }
    }
}

/// Built-in settings of each jail: (lines, default maxretry, default findtime, default bantime, log needs).
struct JailDef {
    lines: Vec<String>,
    maxretry: Option<u32>,
    findtime: Option<u32>,
    bantime: Option<i64>,
    /// glob that must match at least one file (file-based jails), None = journal
    needs: Option<String>,
}

fn jail_def(name: &str, ssh_ports: &[String], env: &JailEnv) -> JailDef {
    let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let nginx_logs = "/var/log/nginx/cockpit/*.error.log";
    match name {
        "sshd" => JailDef { lines: vec!["backend = systemd".into(), format!("port = {}", ssh_ports.join(","))], maxretry: None, findtime: None, bantime: None, needs: None },
        "neximus-panel" => JailDef { lines: l(&["filter = neximus-panel", "backend = systemd", "port = http,https,7843"]), maxretry: Some(10), findtime: None, bantime: None, needs: None },
        "neximus-waf" => JailDef {
            lines: l(&["filter = neximus-waf", "logpath = /var/log/nginx/cockpit/waf.log", "backend = auto", "port = http,https"]),
            maxretry: Some(20),
            findtime: Some(60),
            bantime: None,
            needs: Some("/var/log/nginx/cockpit/waf.log".into()),
        },
        "nginx-limit-req" => JailDef { lines: vec![format!("logpath = {nginx_logs}"), "backend = auto".into(), "port = http,https".into()], maxretry: Some(10), findtime: Some(60), bantime: None, needs: Some(nginx_logs.into()) },
        "nginx-botsearch" => JailDef {
            lines: l(&["logpath = /var/log/nginx/cockpit/*.access.log", "          /var/log/nginx/cockpit/*.error.log", "backend = auto", "port = http,https"]),
            maxretry: Some(5),
            findtime: None,
            bantime: None,
            needs: Some("/var/log/nginx/cockpit/*.access.log".into()),
        },
        "pure-ftpd" => JailDef { lines: l(&["backend = systemd", "port = ftp,ftp-data,ftps,ftps-data"]), maxretry: None, findtime: None, bantime: None, needs: None },
        "postfix" => JailDef {
            lines: l(&[
                "filter = postfix[mode=auth]",
                "backend = systemd",
                "journalmatch = SYSLOG_IDENTIFIER=postfix/smtpd + SYSLOG_IDENTIFIER=postfix/submission/smtpd + SYSLOG_IDENTIFIER=postfix/smtps/smtpd",
                "port = smtp,465,submission",
            ]),
            maxretry: None,
            findtime: None,
            bantime: None,
            needs: None,
        },
        "dovecot" => JailDef { lines: l(&["backend = systemd", "port = pop3,pop3s,imap,imaps,submission,465,sieve"]), maxretry: None, findtime: None, bantime: None, needs: None },
        "recidive" => match &env.fail2ban_log {
            F2bLog::File(path) => JailDef {
                lines: vec![format!("logpath = {path}"), "backend = auto".into(), "banaction = %(banaction_allports)s".into()],
                maxretry: Some(5),
                findtime: Some(86_400),
                bantime: Some(604_800),
                needs: Some(path.clone()),
            },
            // fail2ban logs to the journal: the recidive filter's own journalmatch (_SYSTEMD_UNIT=fail2ban.service)
            F2bLog::Journal => JailDef {
                lines: l(&["backend = systemd", "banaction = %(banaction_allports)s"]),
                maxretry: Some(5),
                findtime: Some(86_400),
                bantime: Some(604_800),
                needs: None,
            },
        },
        _ => JailDef { lines: vec![], maxretry: None, findtime: None, bantime: None, needs: None },
    }
}

/// /etc/fail2ban/jail.d/neximus.local. `has_logs` says whether a file-based jail's logs exist yet (fail2ban
/// refuses a jail whose log glob matches nothing); such jails are written disabled with a note.
pub fn render_jails(s: &F2bSettings, ssh_ports: &[String], env: &JailEnv, has_logs: &dyn Fn(&str) -> bool) -> (String, Vec<String>) {
    let mut out = format!(
        "# Managed by Neximus Cockpit. Changes made here are overwritten.\n[DEFAULT]\nbantime = {}\nfindtime = {}\nmaxretry = {}\nignoreip = {}\n# repeat offenders are banned longer each time\nbantime.increment = true\n",
        s.bantime,
        s.findtime,
        s.maxretry,
        s.ignoreip.join(" ")
    );
    if let Some((ports, all)) = env.banaction {
        out.push_str(&format!("# bans go to the firewall of this platform (runtime only, never in the saved firewall rules)\nbanaction = {ports}\nbanaction_allports = {all}\n"));
    }
    let mut skipped = Vec::new();
    let by_name: BTreeMap<&str, &F2bJail> = s.jails.iter().map(|j| (j.name.as_str(), j)).collect();
    for name in F2B_JAILS {
        let def = jail_def(name, ssh_ports, env);
        let j = by_name.get(name);
        let mut enabled = j.is_some_and(|j| j.enabled);
        out.push_str(&format!("\n[{name}]\n"));
        if enabled {
            if let Some(glob) = &def.needs {
                if !has_logs(glob) {
                    enabled = false;
                    skipped.push(name.to_string());
                    out.push_str(&format!("# waiting for {glob} to exist\n"));
                }
            }
        }
        out.push_str(&format!("enabled = {enabled}\n"));
        for l in &def.lines {
            out.push_str(l);
            out.push('\n');
        }
        let maxretry = j.and_then(|j| j.maxretry).or(def.maxretry);
        let findtime = j.and_then(|j| j.findtime).or(def.findtime);
        let bantime = j.and_then(|j| j.bantime).or(def.bantime);
        if let Some(m) = maxretry {
            out.push_str(&format!("maxretry = {m}\n"));
        }
        if let Some(f) = findtime {
            out.push_str(&format!("findtime = {f}\n"));
        }
        if let Some(b) = bantime {
            out.push_str(&format!("bantime = {b}\n"));
        }
    }
    (out, skipped)
}

fn glob_matches(glob: &str) -> bool {
    let Some((dir, pat)) = glob.rsplit_once('/') else { return false };
    if !pat.contains('*') {
        return Path::new(glob).exists();
    }
    let (pre, suf) = pat.split_once('*').unwrap_or((pat, ""));
    std::fs::read_dir(dir)
        .map(|rd| rd.flatten().any(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(pre) && n.ends_with(suf)
        }))
        .unwrap_or(false)
}

fn ssh_ports_now() -> Vec<String> {
    let mut conf = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "conf") {
                conf.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
            }
        }
    }
    crate::firewall::ssh_ports(&conf)
}

/// The interpreter of a script from its first line ("#!/usr/bin/python3 -s" → /usr/bin/python3).
pub fn shebang_program(script: &str) -> Option<String> {
    let first = script.lines().next()?.strip_prefix("#!")?.trim();
    let mut it = first.split_whitespace();
    let prog = it.next()?;
    // "#!/usr/bin/env python3"
    if prog.ends_with("/env") {
        return it.find(|a| !a.starts_with('-')).map(String::from);
    }
    Some(prog.to_string())
}

/// The Python fail2ban runs with (EL8: platform-python vs python3; Debian: python3 as before the port).
fn f2b_python(p: &Platform) -> String {
    if p.family == Family::Debian {
        return "python3".into();
    }
    sys::which("fail2ban-server")
        .and_then(|b| std::fs::read(b).ok())
        .and_then(|b| shebang_program(&String::from_utf8_lossy(&b[..b.len().min(256)])))
        .unwrap_or_else(|| "python3".into())
}

async fn journal_backend_ok(python: &str) -> bool {
    cmd(python).args(["-c", "import systemd.journal"]).output().await.map(|o| o.ok()).unwrap_or(false)
}

/// fail2ban's configuration files in reading order (for the effective logtarget).
fn f2b_conf_texts() -> Vec<String> {
    let dir = Path::new("/etc/fail2ban");
    let listed = |ext: &str| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir.join("fail2ban.d")).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == ext)).collect()).unwrap_or_default();
        v.sort();
        v
    };
    let mut files = vec![dir.join("fail2ban.conf")];
    files.extend(listed("conf"));
    files.push(dir.join("fail2ban.local"));
    files.extend(listed("local"));
    files.iter().filter_map(|f| std::fs::read_to_string(f).ok()).collect()
}

/// Install a missing package for Fail2ban outside the package queue (as release 0.2 did with apt-get on Debian: this
/// also runs from the component install, which holds the queue).
async fn f2b_pkg(p: &Platform, name: &str, log: &Log) -> R<()> {
    if p.family == Family::Debian {
        return apt_get().args(["install", name]).stream_ok(log).await;
    }
    pkg::command(p, &pkg::install_argv(p, &[name])).stream_ok(log).await
}

/// Write filters + jails, test, (re)load. `start` = also enable the service.
pub async fn f2b_write(s: &F2bSettings, log: &Log) -> R<Value> {
    s.check()?;
    if sys::which("fail2ban-client").is_none() {
        return Err("Fail2ban is not installed (Security → Fail2ban → Install).".into());
    }
    let p = sys::platform();
    let fp = f2b_platform(p);
    if !journal_backend_ok(&f2b_python(p)).await {
        log.line(format!("Installing {} (Fail2ban reads the systemd journal)", fp.journal_pkg));
        f2b_pkg(p, fp.journal_pkg, log).await.map_err(|e| format!("{} is needed for the journal-based jails: {e}", fp.journal_pkg))?;
    }
    if let Some((tool, package)) = fp.action_tool {
        if sys::which(tool).is_none() {
            log.line(format!("Installing {package} (Fail2ban's ban action needs {tool})"));
            f2b_pkg(p, package, log).await.map_err(|e| format!("{package} is needed for Fail2ban's bans: {e}"))?;
        }
    }
    if p.family == Family::Rhel && !is_active(&sys::unit("firewall")).await {
        log.line("firewalld is not running: Fail2ban detects attacks but its bans (firewalld rich rules) cannot be applied until it runs.");
    }
    let env = if fp.detect_logtarget {
        let texts = f2b_conf_texts();
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        JailEnv::of(p, f2b_logtarget(&refs).as_deref())
    } else {
        JailEnv::debian()
    };
    // the WAF log is created by nginx on the first block; create it so its jail can start now
    let waf_log = Path::new(render::WAF_LOG);
    if !waf_log.exists() && waf_log.parent().is_some_and(|p| p.is_dir()) {
        let _ = fsx::write_atomic(waf_log, b"", 0o640, Some((0, 0)));
    }
    // RHEL/Arch packages do not start fail2ban, so its own log (recidive) does not exist yet on a fresh install
    if let (true, F2bLog::File(f)) = (fp.detect_logtarget, &env.fail2ban_log) {
        let f = Path::new(f);
        if !f.exists() && f.parent().is_some_and(|p| p.is_dir()) && fsx::write_atomic(f, b"", 0o600, Some((0, 0))).is_ok() {
            crate::selinux::relabel(f).await;
        }
    }
    let (jails, skipped) = render_jails(s, &ssh_ports_now(), &env, &glob_matches);
    let mut saved: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let mut files = filters();
    files.push((JAIL_FILE.to_string(), jails));
    for (p, c) in &files {
        let p = PathBuf::from(p);
        saved.push((p.clone(), fsx::read_opt(&p)));
        fsx::write_atomic(&p, c.as_bytes(), 0o644, Some((0, 0))).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    for old in LEGACY_F2B_FILES {
        let p = PathBuf::from(old);
        if let Some(b) = fsx::read_opt(&p) {
            saved.push((p.clone(), Some(b)));
            let _ = fsx::remove_if_exists(&p);
        }
    }
    let t = cmd("fail2ban-client").arg("-t").output().await?;
    if !t.ok() {
        for (p, old) in &saved {
            match old {
                Some(b) => {
                    let _ = fsx::write_atomic(p, b, 0o644, Some((0, 0)));
                }
                None => {
                    let _ = fsx::remove_if_exists(p);
                }
            }
        }
        return Err(format!("Fail2ban rejected the configuration (nothing was changed):\n{}", t.message()));
    }
    if is_active("fail2ban").await {
        cmd("fail2ban-client").arg("reload").ok().await?;
    } else {
        cmd("systemctl").args(["enable", "--now", "fail2ban"]).timeout(120).ok().await?;
    }
    Ok(json!({ "applied": true, "skipped": skipped }))
}

pub async fn f2b_configure(s: &F2bSettings) -> R<Value> {
    f2b_write(s, &Log::none()).await
}

/// After `apt install fail2ban`: our default jails unless the panel already wrote some.
pub async fn f2b_defaults_after_install(log: &Log) -> R<()> {
    if Path::new(JAIL_FILE).exists() {
        return Ok(());
    }
    f2b_write(&F2bSettings::default(), log).await.map(|_| ())
}

/// "Jail list:\tsshd, neximus-waf"
pub fn parse_jail_list(text: &str) -> Vec<String> {
    text.lines()
        .find_map(|l| l.split_once("Jail list:").map(|(_, r)| r.trim().to_string()))
        .map(|r| r.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// `fail2ban-client status <jail>` → counters and banned IPs.
pub fn parse_jail_status(text: &str) -> Value {
    let field = |k: &str| text.lines().find_map(|l| l.split_once(k).map(|(_, r)| r.trim().to_string())).unwrap_or_default();
    let num = |k: &str| field(k).parse::<u64>().unwrap_or(0);
    let ips: Vec<String> = field("Banned IP list:").split_whitespace().map(String::from).collect();
    json!({
        "currently_failed": num("Currently failed:"),
        "total_failed": num("Total failed:"),
        "currently_banned": num("Currently banned:"),
        "total_banned": num("Total banned:"),
        "banned_ips": ips,
    })
}

pub async fn f2b_status() -> R<Value> {
    let installed = sys::which("fail2ban-client").is_some();
    let running = installed && is_active("fail2ban").await;
    let mut active = Vec::new();
    if running {
        if let Ok(t) = cmd("fail2ban-client").arg("status").ok().await {
            active = parse_jail_list(&t);
        }
    }
    let mut jails = Vec::new();
    let mut names: Vec<String> = F2B_JAILS.iter().map(|s| s.to_string()).collect();
    for a in &active {
        if !names.contains(a) {
            names.push(a.clone());
        }
    }
    for name in names {
        let on = active.contains(&name);
        let mut v = if on {
            match cmd("fail2ban-client").args(["status", &name]).ok().await {
                Ok(t) => parse_jail_status(&t),
                Err(_) => json!({}),
            }
        } else {
            json!({ "currently_failed": 0, "total_failed": 0, "currently_banned": 0, "total_banned": 0, "banned_ips": [] })
        };
        v["name"] = json!(name);
        v["enabled"] = json!(on);
        jails.push(v);
    }
    Ok(json!({ "installed": installed, "running": running, "jails": jails }))
}

pub async fn f2b_ban(jail: &str, ip: &str) -> R<Value> {
    cmd("fail2ban-client").args(["set", jail, "banip", ip]).ok().await?;
    Ok(json!({ "banned": ip, "jail": jail }))
}

pub async fn f2b_unban(jail: Option<&str>, ip: &str) -> R<Value> {
    match jail {
        Some(j) => cmd("fail2ban-client").args(["set", j, "unbanip", ip]).ok().await?,
        None => cmd("fail2ban-client").args(["unban", ip]).ok().await?,
    };
    Ok(json!({ "unbanned": ip, "jail": jail }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jail_status_parsing() {
        let list = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, neximus-waf\n";
        assert_eq!(parse_jail_list(list), vec!["sshd", "neximus-waf"]);
        assert!(parse_jail_list("Status\n|- Number of jail:\t0\n`- Jail list:\t\n").is_empty());
        let one = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t3\n|  |- Total failed:\t57\n|  `- Journal matches:\t_SYSTEMD_UNIT=sshd.service + _COMM=sshd\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t9\n   `- Banned IP list:\t203.0.113.5 2001:db8::1\n";
        let v = parse_jail_status(one);
        assert_eq!(v["currently_failed"], 3);
        assert_eq!(v["total_failed"], 57);
        assert_eq!(v["currently_banned"], 2);
        assert_eq!(v["total_banned"], 9);
        assert_eq!(v["banned_ips"], json!(["203.0.113.5", "2001:db8::1"]));
    }

    #[test]
    fn jail_file() {
        let mut s = F2bSettings::default();
        s.ignoreip.push("203.0.113.0/24".into());
        if let Some(j) = s.jails.iter_mut().find(|j| j.name == "sshd") {
            j.maxretry = Some(3);
            j.bantime = Some(-1);
        }
        let (text, skipped) = render_jails(&s, &["22".into(), "2222".into()], &JailEnv::debian(), &|g| g != "/var/log/nginx/cockpit/*.error.log");
        // Debian/Ubuntu: no banaction of the panel's (the distribution's, or the administrator's jail.local)
        assert!(text.contains("bantime.increment = true\n\n[sshd]\n") && !text.contains("banaction_allports ="));
        assert_eq!(JailEnv::of(&Platform::generic(Family::Debian), Some("SYSTEMD-JOURNAL")), JailEnv::debian());
        assert!(text.contains("[DEFAULT]\nbantime = 3600\nfindtime = 600\nmaxretry = 5\nignoreip = 127.0.0.1/8 ::1 203.0.113.0/24\n"));
        assert!(text.contains("[sshd]\nenabled = true\nbackend = systemd\nport = 22,2222\nmaxretry = 3\nbantime = -1\n"));
        assert!(text.contains("[neximus-panel]\nenabled = true\nfilter = neximus-panel\n"));
        assert!(!text.contains("cockpit-"));
        assert!(text.contains("[neximus-waf]\nenabled = true\nfilter = neximus-waf\nlogpath = /var/log/nginx/cockpit/waf.log"));
        assert!(text.contains("maxretry = 20\nfindtime = 60\n"));
        // logs missing: written disabled, reported
        assert!(text.contains("[nginx-limit-req]\n# waiting for /var/log/nginx/cockpit/*.error.log to exist\nenabled = false\n"));
        assert_eq!(skipped, vec!["nginx-limit-req"]);
        // off by default
        assert!(text.contains("[nginx-botsearch]\nenabled = false\n"));
        assert!(text.contains("[recidive]\nenabled = true\nlogpath = /var/log/fail2ban.log"));
        assert!(text.contains("filter = postfix[mode=auth]"));
        for name in F2B_JAILS {
            assert!(text.contains(&format!("[{name}]")));
        }
    }

    #[test]
    fn jail_file_rhel_and_arch() {
        let s = F2bSettings::default();
        let ports = ["22".to_string()];
        // RHEL: firewalld rich rules (runtime only), fail2ban.log as on EPEL (logtarget in [DEFAULT])
        let epel = "[DEFAULT]\nloglevel = INFO\nlogtarget = /var/log/fail2ban.log\n[Definition]\n";
        let env = JailEnv::of(&Platform::generic(Family::Rhel), f2b_logtarget(&[epel]).as_deref());
        assert_eq!(env.fail2ban_log, F2bLog::File("/var/log/fail2ban.log".into()));
        let (text, skipped) = render_jails(&s, &ports, &env, &|_| true);
        assert!(skipped.is_empty());
        assert!(text.contains("bantime.increment = true\n# bans go to the firewall of this platform (runtime only, never in the saved firewall rules)\nbanaction = firewallcmd-rich-rules\nbanaction_allports = firewallcmd-rich-rules\n\n[sshd]\n"));
        // journal backend for sshd (no /var/log/secure), the mail and FTP jails
        assert!(text.contains("[sshd]\nenabled = true\nbackend = systemd\nport = 22\n"));
        assert!(text.contains("[pure-ftpd]\nenabled = true\nbackend = systemd\n"));
        assert!(text.contains("[dovecot]\nenabled = true\nbackend = systemd\n"));
        assert!(text.contains("journalmatch = SYSLOG_IDENTIFIER=postfix/smtpd"));
        assert!(text.contains("[recidive]\nenabled = true\nlogpath = /var/log/fail2ban.log\nbackend = auto\nbanaction = %(banaction_allports)s\n"));
        assert!(!text.contains("/var/log/secure") && !text.contains("/var/log/auth.log"));

        // Arch: nftables; fail2ban switched to the journal → recidive reads the journal, never waits for a file
        let env = JailEnv::of(&Platform::generic(Family::Arch), Some("SYSTEMD-JOURNAL"));
        assert_eq!(env.banaction, Some(("nftables-multiport", "nftables-allports")));
        let (text, skipped) = render_jails(&s, &ports, &env, &|g| !g.contains("fail2ban"));
        assert!(skipped.is_empty());
        assert!(text.contains("banaction = nftables-multiport\nbanaction_allports = nftables-allports\n"));
        assert!(text.contains("[recidive]\nenabled = true\nbackend = systemd\nbanaction = %(banaction_allports)s\nmaxretry = 5\nfindtime = 86400\nbantime = 604800\n"));
        // Arch's own default (fail2ban.conf: logtarget = /var/log/fail2ban.log): the file, written disabled until it exists
        let env = JailEnv::of(&Platform::generic(Family::Arch), None);
        let (text, skipped) = render_jails(&s, &ports, &env, &|g| !g.contains("fail2ban"));
        assert_eq!(skipped, vec!["recidive"]);
        assert!(text.contains("[recidive]\n# waiting for /var/log/fail2ban.log to exist\nenabled = false\nlogpath = /var/log/fail2ban.log\n"));
        for name in F2B_JAILS {
            assert!(text.contains(&format!("[{name}]")));
        }
    }

    #[test]
    fn shebang() {
        assert_eq!(shebang_program("#!/usr/bin/python3 -s\nimport sys\n").as_deref(), Some("/usr/bin/python3"));
        assert_eq!(shebang_program("#!/usr/libexec/platform-python -s\n").as_deref(), Some("/usr/libexec/platform-python"));
        assert_eq!(shebang_program("#!/usr/bin/env -S python3\n").as_deref(), Some("python3"));
        assert_eq!(shebang_program("\x7fELF"), None);
    }

    fn rhel(major: u32) -> Platform {
        Platform { major, ..Platform::generic(Family::Rhel) }
    }

    #[test]
    fn yajl_sources() {
        // the lines of yajl 2.1.0 these touch (src/yajl_buf.c, src/api/yajl_version.h.cmake)
        let buf = "    need = buf->len;\n\n    while (want >= (need - buf->used)) need <<= 1;\n\n    if (need != buf->len) {\n";
        let p = yajl_buf_patched(buf).unwrap();
        assert!(p.contains("if (need > ((size_t)-1) / 2) abort(); need <<= 1; }") && !p.contains("used)) need <<= 1;"));
        assert!(yajl_buf_patched("something else").is_none());
        assert!(yajl_buf_patched(&format!("{buf}{buf}")).is_none());
        let h = yajl_version_h("#define YAJL_MAJOR ${YAJL_MAJOR}\n#define YAJL_MINOR ${YAJL_MINOR}\n#define YAJL_MICRO ${YAJL_MICRO}\n");
        assert_eq!(h, "#define YAJL_MAJOR 2\n#define YAJL_MINOR 1\n#define YAJL_MICRO 0\n");
        let pc = yajl_pc(Path::new("/var/lib/neximus/modsec-build/yajl"));
        assert!(pc.starts_with("prefix=/var/lib/neximus/modsec-build/yajl\nlibdir=${prefix}/lib\n"));
        assert!(pc.contains("\nVersion: 2.1.0\n") && pc.ends_with("Libs: -L${libdir} -lyajl\n"));
    }

    #[test]
    fn modsec_per_family() {
        let deb = Platform::generic(Family::Debian);
        let arch = Platform::generic(Family::Arch);
        // Debian: release 0.2's paths, packages, hold and apt hook
        assert_eq!(module_path(&deb), MODULE);
        assert_eq!(modsec_source(&deb), ModsecSource::Build);
        assert_eq!(
            modsec_packages(&deb),
            ["libmodsecurity3", "libmodsecurity-dev", "modsecurity-crs", "build-essential", "libpcre2-dev", "zlib1g-dev", "libssl-dev", "curl", "ca-certificates", "tar"]
        );
        assert_eq!(nginx_hold_argv(&deb, false).unwrap(), ["apt-mark", "unhold", "nginx"]);
        assert_eq!(nginx_hold_argv(&deb, true).unwrap(), ["apt-mark", "hold", "nginx"]);
        let (f, c) = upgrade_hook(&deb).unwrap();
        assert_eq!(f, "/etc/apt/apt.conf.d/99neximus-modsec");
        assert_eq!(c, "// Managed by Neximus Cockpit\nDPkg::Post-Invoke { \"[ -x /usr/local/sbin/neximus-modsec-check ] && /usr/local/sbin/neximus-modsec-check || true\"; };\n");
        assert_eq!(modules_conf(MODULE, false), format!("{}\nload_module {MODULE};\n", render::MARK));

        // RHEL 8/9: build against nginx.org's nginx (lib64 modules), dnf versionlock, post-transaction action
        for m in [8, 9] {
            let r = rhel(m);
            assert_eq!(module_path(&r), "/usr/lib64/nginx/modules/ngx_http_modsecurity_module.so");
            assert_eq!(modsec_source(&r), ModsecSource::Build);
            let pk = modsec_packages(&r);
            for want in ["libmodsecurity", "libmodsecurity-devel", "gcc", "make", "pcre2-devel", "zlib-devel", "python3-dnf-plugin-versionlock", "python3-dnf-plugin-post-transaction-actions", "curl", "tar"] {
                assert!(pk.iter().any(|x| x == want), "{want} missing on EL{m}");
            }
            assert_eq!(nginx_hold_argv(&r, true).unwrap(), ["dnf", "-y", "versionlock", "add", "nginx"]);
            assert_eq!(nginx_hold_argv(&r, false).unwrap(), ["dnf", "-y", "versionlock", "delete", "nginx"]);
            let (f, c) = upgrade_hook(&r).unwrap();
            assert_eq!(f, "/etc/dnf/plugins/post-transaction-actions.d/neximus-modsec.action");
            assert!(c.ends_with("\nnginx:in:/usr/local/sbin/neximus-modsec-check\n"));
        }
        // EL10: libmodsecurity built here (EPEL 10 has none), nginx held and guarded like EL8/9
        let r10 = rhel(10);
        assert!(lib_from_source(&r10) && !lib_from_source(&rhel(9)) && !lib_from_source(&deb) && !lib_from_source(&arch));
        assert_eq!(modsec_source(&r10), ModsecSource::Build);
        let pk = modsec_packages(&r10);
        for want in ["gcc-c++", "pcre2-devel", "libxml2-devel", "libcurl-devel", "lua-devel", "libmaxminddb-devel", "zlib-ng-compat-devel", "python3-dnf-plugin-versionlock"] {
            assert!(pk.iter().any(|x| x == want), "{want} missing on EL10");
        }
        assert!(!pk.iter().any(|x| x.starts_with("libmodsecurity") || x == "zlib-devel"));
        assert!(LIB_URL.contains(&format!("/v{LIB_VERSION}/modsecurity-v{LIB_VERSION}.tar.gz")) && LIB_SHA256.len() == 64);
        assert!(YAJL_URL.ends_with(&format!("/{YAJL_VERSION}.tar.gz")) && YAJL_SHA256.len() == 64);
        assert_eq!(LIB_SO, format!("{LIB_DIR}/libmodsecurity.so.3"));

        // Arch: the distribution's module, no hold, no hook
        assert_eq!(module_path(&arch), "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so");
        assert_eq!(modsec_source(&arch), ModsecSource::Packaged);
        assert!(nginx_hold_argv(&arch, true).is_none() && upgrade_hook(&arch).is_none());
        assert_eq!(modsec_packages(&arch), ["libmodsecurity", "nginx-mod-modsecurity", "curl", "ca-certificates", "tar"]);
    }

    #[test]
    fn arch_modules_d() {
        // Arch's nginx.conf and the file nginx-mod-modsecurity 1:1.0.4-15 ships (archlinux container, 2026-12-07)
        let conf = "\n#user http;\nworker_processes  1;\n\n# Load all installed modules\ninclude modules.d/*.conf;\n\nevents {\n    worker_connections  1024;\n}\n";
        let pkg = vec!["load_module \"/usr/lib/nginx/modules/ngx_http_modsecurity_module.so\";\n".to_string()];
        assert!(distro_loads_module(conf, &pkg));
        // the panel's include in front does not change that
        assert!(distro_loads_module(&with_modules_include(conf).unwrap(), &pkg));
        // include commented out, or no modsecurity file: the panel loads it
        assert!(!distro_loads_module(&conf.replace("include modules.d", "#include modules.d"), &pkg));
        assert!(!distro_loads_module(conf, &["load_module /usr/lib/nginx/modules/ngx_stream_module.so;".to_string()]));
        assert!(!distro_loads_module(conf, &["# load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;".to_string()]));
        assert!(distro_loads_module("include /etc/nginx/modules.d/*.conf;\n", &pkg));
        let m = modules_conf("/usr/lib/nginx/modules/ngx_http_modsecurity_module.so", true);
        assert!(m.starts_with(render::MARK) && !m.contains("load_module"));
    }

    #[test]
    fn crs_pruning() {
        let e: Vec<String> = ["3.3.10", "current", "3.3.8", ".3.3.10.unpack", ".current.new"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crs_prune(&e, "3.3.10"), ["3.3.8", ".3.3.10.unpack", ".current.new"]);
        assert!(crs_prune(&["3.3.10".into(), "current".into()], "3.3.10").is_empty());
    }

    /// Files for the container checks (scripts in ~/.cache/neximus-port/wp10): NX_WP10_DUMP=<dir> cargo test -- --ignored dump
    #[test]
    #[ignore]
    fn dump_for_containers() {
        let Ok(dir) = std::env::var("NX_WP10_DUMP") else { return };
        let s = F2bSettings::default();
        let w = WafSite { modsecurity: WafMode::Block, paranoia: 1, app_exclusions: vec!["wordpress".into()], ..WafSite::default() };
        for (name, p, logtarget) in [("rhel", rhel(9), Some("/var/log/fail2ban.log")), ("arch", Platform::generic(Family::Arch), None), ("arch-journal", Platform::generic(Family::Arch), Some("SYSTEMD-JOURNAL"))] {
            let d = std::path::Path::new(&dir).join(name);
            std::fs::create_dir_all(&d).unwrap();
            let (jails, _) = render_jails(&s, &["22".into()], &JailEnv::of(&p, logtarget), &|_| true);
            std::fs::write(d.join("neximus.local"), jails).unwrap();
            for (f, c) in filters() {
                std::fs::write(d.join(std::path::Path::new(&f).file_name().unwrap()), c).unwrap();
            }
            std::fs::write(d.join("site-rules.conf"), render::modsec_rules_with("shop", &w, &p.crs()).unwrap()).unwrap();
            std::fs::write(d.join("site-snippet.conf"), render::modsec_snippet("shop", &w).unwrap()).unwrap();
            std::fs::write(d.join("base.conf"), render::modsec_base()).unwrap();
            std::fs::write(d.join("modules.conf"), modules_conf(&module_path(&p), p.family == Family::Arch)).unwrap();
            std::fs::write(d.join("hook.sh"), HOOK).unwrap();
            if let Some((f, c)) = upgrade_hook(&p) {
                std::fs::write(d.join(std::path::Path::new(f).file_name().unwrap()), c).unwrap();
            }
        }
    }

    #[test]
    fn filters_match_the_api_and_nginx_lines() {
        let f = filters();
        let panel = &f[0].1;
        assert!(panel.contains("failregex = cockpit: login failed ip=<HOST> user=\\S*"));
        assert!(panel.contains("journalmatch = _SYSTEMD_UNIT=neximus-panel.service\n"));
        assert!(f[0].0.ends_with("/neximus-panel.conf") && f[1].0.ends_with("/neximus-waf.conf"));
        // the fail2ban regex, with <HOST> as an IP, must match a real waf.log line
        let waf = &f[1].1;
        let rx = waf.lines().find_map(|l| l.strip_prefix("failregex = ")).unwrap().replace("<HOST>", r"(?P<host>[0-9a-f.:]+)");
        let line = r#"{"time":"2026-12-04T15:56:07+00:00","ip":"203.0.113.9","site":"shop","host":"shop.example.com","method":"GET","uri":"/.env","reason":"sensitive","status":"403","ua":"x"}"#;
        let caps = regex::Regex::new(&rx).unwrap().captures(line).unwrap();
        assert_eq!(&caps["host"], "203.0.113.9");
    }

    #[test]
    fn waf_log_lines() {
        let text = concat!(
            r#"{"time":"2026-12-04T15:56:07+00:00","ip":"::1","site":"a","host":"a.test","method":"GET","uri":"/.env","reason":"sensitive","status":"403","ua":"x"}"#,
            "\nnot json\n",
            r#"{"time":"2026-12-04T15:56:08+00:00","ip":"1.2.3.4","site":"b","host":"b.test","method":"POST","uri":"/x?id=1+union+select","reason":"sqli","status":"403","ua":"y"}"#,
            "\n"
        );
        let all = filter_waf_log(text, None, 10);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["site"], "b");
        assert_eq!(all[0]["status"], 403);
        assert_eq!(all[0]["time"], sys::parse_iso_date("2026-12-04T15:56:08+00:00").unwrap());
        let a = filter_waf_log(text, Some("a"), 10);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0]["reason"], "sensitive");
        assert_eq!(filter_waf_log(text, None, 1).len(), 1);
    }

    #[test]
    fn nginx_conf_include() {
        let c = "user www-data;\nworker_processes auto;\nevents {}\n";
        let n = with_modules_include(c).unwrap();
        assert!(n.starts_with("# Neximus Cockpit"));
        assert!(n.contains("include /etc/nginx/neximus/modules.conf;\nuser www-data;"));
        assert!(with_modules_include(&n).is_none());
        cockpit_proto::nginxconf::parse(&n).unwrap();
        // written by release 0.1: repointed in place, never added twice
        let old = "# Neximus Cockpit: dynamic modules it builds (ModSecurity)\ninclude /etc/nginx/cockpit/modules.conf;\nuser www-data;\n";
        let m = with_modules_include(old).unwrap();
        assert_eq!(m, "# Neximus Cockpit: dynamic modules it builds (ModSecurity)\ninclude /etc/nginx/neximus/modules.conf;\nuser www-data;\n");
        assert!(with_modules_include(&m).is_none());
    }

    #[test]
    fn hook_is_posix_sh() {
        assert!(HOOK.starts_with("#!/bin/sh\n"));
        assert!(HOOK.contains(": > /etc/nginx/neximus/modules.conf"));
    }
}
