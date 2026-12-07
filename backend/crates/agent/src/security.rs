//! Light WAF (nginx rules, see `cockpit_proto::render`), ModSecurity v3 + OWASP CRS, and Fail2ban.
//!
//! ModSecurity is a dynamic nginx module built here for the exact nginx that is installed (`--with-compat`):
//! the nginx source of that version from nginx.org + the ModSecurity-nginx connector (pinned release, sha256
//! checked) against the distro's libmodsecurity3; CRS 3.3 comes from the distro package `modsecurity-crs`.
//! nginx is then held (`apt-mark hold nginx`): a module built for another nginx version stops nginx from
//! starting. An apt hook (`cockpit-modsec-check`) still guards a forced upgrade: when the versions differ it
//! empties the module and per-site ModSecurity includes (sites keep working without ModSecurity) and
//! `modsec_status` reports `needs_rebuild` until the install is run again.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::render;
use cockpit_proto::security::{F2bJail, F2bSettings, WafGlobal, WafMode, WafSite, F2B_JAILS};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MODULE: &str = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so";
pub const MODULES_CONF: &str = "/etc/nginx/cockpit/modules.conf";
const NGINX_CONF: &str = "/etc/nginx/nginx.conf";
const BUILT_FOR: &str = "/etc/cockpit/modsec/built-for";
const BUILD_DIR: &str = "/var/lib/cockpit/modsec-build";
const CONNECTOR_VERSION: &str = "1.0.4";
const CONNECTOR_URL: &str = "https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v1.0.4/ModSecurity-nginx-v1.0.4.tar.gz";
/// sha256 of ModSecurity-nginx-v1.0.4.tar.gz (the release's own .sha256 file, checked 2026-12-04)
const CONNECTOR_SHA256: &str = "6bdc7570911be884c1e43aaf85046137f9fde0cfa0dd4a55b853c81c45a13313";
const HOOK_SCRIPT: &str = "/usr/local/sbin/cockpit-modsec-check";
const APT_HOOK: &str = "/etc/apt/apt.conf.d/99cockpit-modsec";

const JAIL_FILE: &str = "/etc/fail2ban/jail.d/cockpit.local";
const FILTER_DIR: &str = "/etc/fail2ban/filter.d";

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

fn version_string(v: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// The module exists, nginx loads it, and it was built for the nginx that runs now.
pub async fn module_loaded() -> bool {
    let Some(now) = web::nginx_version().await.map(version_string) else { return false };
    Path::new(MODULE).exists()
        && read_trim(MODULES_CONF).is_some_and(|c| c.contains("load_module"))
        && read_trim(BUILT_FOR).as_deref() == Some(now.as_str())
}

async fn pkg_version(pkg: &str) -> Option<String> {
    let o = cmd("dpkg-query").args(["-W", "-f", "${Status} ${Version}", pkg]).output().await.ok()?;
    let t = o.stdout.trim();
    t.strip_prefix("install ok installed ").map(|v| v.to_string())
}

pub async fn modsec_status() -> R<Value> {
    let nginx = web::nginx_version().await.map(version_string);
    let built_for = read_trim(BUILT_FOR);
    let installed = Path::new(MODULE).exists();
    let loaded = module_loaded().await;
    Ok(json!({
        "installed": installed,
        "module_loaded": loaded,
        "needs_rebuild": installed && built_for.is_some() && built_for != nginx,
        "built_for": built_for,
        "nginx_version": nginx,
        "crs_version": pkg_version("modsecurity-crs").await,
        "libmodsecurity": pkg_version("libmodsecurity3").await,
        "connector": CONNECTOR_VERSION,
    }))
}

/// Shell hook run by apt after every dpkg run (no input from anyone: fixed text).
pub const HOOK: &str = r#"#!/bin/sh
# Managed by Neximus Cockpit. After apt: when nginx no longer matches the ModSecurity module it was built for,
# switch the module and every site's ModSecurity include off, so nginx keeps starting (rebuild from the panel).
built=$(cat /etc/cockpit/modsec/built-for 2>/dev/null) || exit 0
now=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
[ -n "$now" ] || exit 0
[ "$now" = "$built" ] && exit 0
: > /etc/nginx/cockpit/modules.conf
for f in /etc/nginx/cockpit/modsec/*.conf; do [ -f "$f" ] && : > "$f"; done
echo "$now" > /etc/cockpit/modsec/mismatch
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

/// `Component::Modsecurity` (called by services::install with the apt lock held).
pub async fn modsec_install(log: &Log) -> R<Value> {
    let v = web::nginx_version().await.ok_or("Install nginx first.")?;
    let version = version_string(v);
    let vv = cmd("nginx").arg("-V").output().await?;
    if !format!("{}{}", vv.stderr, vv.stdout).contains("--with-compat") {
        return Err("This nginx was built without --with-compat: dynamic modules cannot be added to it.".into());
    }
    log.line(format!("nginx {version}: building the ModSecurity module (connector {CONNECTOR_VERSION})"));
    // nginx itself must not move while it has a module built for it
    let _ = cmd("apt-mark").args(["unhold", "nginx"]).output().await;
    apt_get()
        .args(["install", "libmodsecurity3", "libmodsecurity-dev", "modsecurity-crs", "build-essential", "libpcre2-dev", "zlib1g-dev", "libssl-dev", "curl", "ca-certificates", "tar"])
        .stream_ok(log)
        .await?;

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
    cmd("tar").args(["-xzf"]).arg(&nginx_tgz).arg("-C").arg(build).ok().await?;
    cmd("tar").args(["-xzf"]).arg(&conn_tgz).arg("-C").arg(build).ok().await?;
    let src = build.join(format!("nginx-{version}"));
    let conn = build.join(format!("ModSecurity-nginx-v{CONNECTOR_VERSION}"));
    log.line("configure --with-compat --add-dynamic-module");
    cmd("./configure").arg("--with-compat").arg(format!("--add-dynamic-module={}", conn.display())).cwd(&src).timeout(900).stream_ok(log).await?;
    log.line("make modules");
    cmd("make").arg("modules").cwd(&src).timeout(3600).stream_ok(log).await?;
    let so = std::fs::read(src.join("objs/ngx_http_modsecurity_module.so")).map_err(|e| format!("The module was not built: {e}"))?;

    let _g = web::LOCK.lock().await;
    fsx::write_atomic(Path::new(MODULE), &so, 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    for d in [render::MODSEC_DIR, &format!("{}/sites", render::MODSEC_DIR), render::MODSEC_NGINX_DIR] {
        fsx::ensure_dir(Path::new(d), 0o755, Some((0, 0))).map_err(|e| format!("{d}: {e}"))?;
    }
    fsx::write_atomic(&Path::new(render::MODSEC_DIR).join("base.conf"), render::modsec_base().as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    let conf = std::fs::read_to_string(NGINX_CONF).map_err(|e| format!("{NGINX_CONF}: {e}"))?;
    let mut changes = vec![(PathBuf::from(MODULES_CONF), Some(format!("{}\nload_module {MODULE};\n", render::MARK)))];
    if let Some(c) = with_modules_include(&conf) {
        changes.push((PathBuf::from(NGINX_CONF), Some(c)));
    }
    if let Err(e) = web::nginx_apply(changes).await {
        let _ = fsx::remove_if_exists(Path::new(MODULE));
        return Err(format!("nginx did not accept the ModSecurity module: {e}"));
    }
    fsx::write_str(BUILT_FOR, &format!("{version}\n"), 0o644)?;
    let _ = fsx::remove_if_exists(&Path::new(render::MODSEC_DIR).join("mismatch"));
    fsx::write_atomic(Path::new(HOOK_SCRIPT), HOOK.as_bytes(), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_str(APT_HOOK, &format!("// Managed by Neximus Cockpit\nDPkg::Post-Invoke {{ \"[ -x {HOOK_SCRIPT} ] && {HOOK_SCRIPT} || true\"; }};\n"), 0o644)?;
    cmd("apt-mark").args(["hold", "nginx"]).ok().await?;
    log.line("ModSecurity is installed. nginx is held at this version: upgrade it from the panel, then run this install again.");
    let _ = std::fs::remove_dir_all(build);
    drop(_g);
    modsec_status().await
}

// ------------------------------------------------------------------------------------------------ Fail2ban

/// cockpit filters (the others ship with fail2ban).
pub fn filters() -> Vec<(String, String)> {
    vec![
        (
            format!("{FILTER_DIR}/cockpit-panel.conf"),
            "# Managed by Neximus Cockpit: failed logins on the panel (journal of cockpit.service)\n[Definition]\nfailregex = cockpit: login failed ip=<HOST> user=\\S*\nignoreregex =\njournalmatch = _SYSTEMD_UNIT=cockpit.service\n".into(),
        ),
        (
            format!("{FILTER_DIR}/cockpit-waf.conf"),
            // fail2ban cuts the date out of a line before the failregex runs: match after it
            "# Managed by Neximus Cockpit: requests the WAF blocked (/var/log/nginx/cockpit/waf.log, JSON lines)\n[Definition]\nfailregex = \"ip\":\"<HOST>\",\"site\":\nignoreregex =\ndatepattern = \"time\":\"%%Y-%%m-%%dT%%H:%%M:%%S\n".into(),
        ),
    ]
}

/// Built-in settings of each jail: (lines, default maxretry, default findtime, default bantime, log needs).
struct JailDef {
    lines: Vec<String>,
    maxretry: Option<u32>,
    findtime: Option<u32>,
    bantime: Option<i64>,
    /// glob that must match at least one file (file-based jails), None = journal
    needs: Option<&'static str>,
}

fn jail_def(name: &str, ssh_ports: &[String]) -> JailDef {
    let l = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let nginx_logs = "/var/log/nginx/cockpit/*.error.log";
    match name {
        "sshd" => JailDef { lines: vec!["backend = systemd".into(), format!("port = {}", ssh_ports.join(","))], maxretry: None, findtime: None, bantime: None, needs: None },
        "cockpit-panel" => JailDef { lines: l(&["filter = cockpit-panel", "backend = systemd", "port = http,https,7843"]), maxretry: Some(10), findtime: None, bantime: None, needs: None },
        "cockpit-waf" => JailDef {
            lines: l(&["filter = cockpit-waf", "logpath = /var/log/nginx/cockpit/waf.log", "backend = auto", "port = http,https"]),
            maxretry: Some(20),
            findtime: Some(60),
            bantime: None,
            needs: Some("/var/log/nginx/cockpit/waf.log"),
        },
        "nginx-limit-req" => JailDef { lines: vec![format!("logpath = {nginx_logs}"), "backend = auto".into(), "port = http,https".into()], maxretry: Some(10), findtime: Some(60), bantime: None, needs: Some(nginx_logs) },
        "nginx-botsearch" => JailDef {
            lines: l(&["logpath = /var/log/nginx/cockpit/*.access.log", "          /var/log/nginx/cockpit/*.error.log", "backend = auto", "port = http,https"]),
            maxretry: Some(5),
            findtime: None,
            bantime: None,
            needs: Some("/var/log/nginx/cockpit/*.access.log"),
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
        "recidive" => JailDef {
            lines: l(&["logpath = /var/log/fail2ban.log", "backend = auto", "banaction = %(banaction_allports)s"]),
            maxretry: Some(5),
            findtime: Some(86_400),
            bantime: Some(604_800),
            needs: Some("/var/log/fail2ban.log"),
        },
        _ => JailDef { lines: vec![], maxretry: None, findtime: None, bantime: None, needs: None },
    }
}

/// /etc/fail2ban/jail.d/cockpit.local. `has_logs` says whether a file-based jail's logs exist yet (fail2ban
/// refuses a jail whose log glob matches nothing); such jails are written disabled with a note.
pub fn render_jails(s: &F2bSettings, ssh_ports: &[String], has_logs: &dyn Fn(&str) -> bool) -> (String, Vec<String>) {
    let mut out = format!(
        "# Managed by Neximus Cockpit. Changes made here are overwritten.\n[DEFAULT]\nbantime = {}\nfindtime = {}\nmaxretry = {}\nignoreip = {}\n# repeat offenders are banned longer each time\nbantime.increment = true\n",
        s.bantime,
        s.findtime,
        s.maxretry,
        s.ignoreip.join(" ")
    );
    let mut skipped = Vec::new();
    let by_name: BTreeMap<&str, &F2bJail> = s.jails.iter().map(|j| (j.name.as_str(), j)).collect();
    for name in F2B_JAILS {
        let def = jail_def(name, ssh_ports);
        let j = by_name.get(name);
        let mut enabled = j.is_some_and(|j| j.enabled);
        out.push_str(&format!("\n[{name}]\n"));
        if enabled {
            if let Some(glob) = def.needs {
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

async fn journal_backend_ok() -> bool {
    cmd("python3").args(["-c", "import systemd.journal"]).output().await.map(|o| o.ok()).unwrap_or(false)
}

/// Write filters + jails, test, (re)load. `start` = also enable the service.
pub async fn f2b_write(s: &F2bSettings, log: &Log) -> R<Value> {
    s.check()?;
    if sys::which("fail2ban-client").is_none() {
        return Err("Fail2ban is not installed (Security → Fail2ban → Install).".into());
    }
    if !journal_backend_ok().await {
        log.line("Installing python3-systemd (Fail2ban reads the systemd journal)");
        apt_get().args(["install", "python3-systemd"]).stream_ok(log).await.map_err(|e| format!("python3-systemd is needed for the journal-based jails: {e}"))?;
    }
    // the WAF log is created by nginx on the first block; create it so its jail can start now
    let waf_log = Path::new(render::WAF_LOG);
    if !waf_log.exists() && waf_log.parent().is_some_and(|p| p.is_dir()) {
        let _ = fsx::write_atomic(waf_log, b"", 0o640, Some((0, 0)));
    }
    let (jails, skipped) = render_jails(s, &ssh_ports_now(), &glob_matches);
    let mut saved: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let mut files = filters();
    files.push((JAIL_FILE.to_string(), jails));
    for (p, c) in &files {
        let p = PathBuf::from(p);
        saved.push((p.clone(), fsx::read_opt(&p)));
        fsx::write_atomic(&p, c.as_bytes(), 0o644, Some((0, 0))).map_err(|e| format!("{}: {e}", p.display()))?;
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

/// "Jail list:\tsshd, cockpit-waf"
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
        let list = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, cockpit-waf\n";
        assert_eq!(parse_jail_list(list), vec!["sshd", "cockpit-waf"]);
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
        let (text, skipped) = render_jails(&s, &["22".into(), "2222".into()], &|g| g != "/var/log/nginx/cockpit/*.error.log");
        assert!(text.contains("[DEFAULT]\nbantime = 3600\nfindtime = 600\nmaxretry = 5\nignoreip = 127.0.0.1/8 ::1 203.0.113.0/24\n"));
        assert!(text.contains("[sshd]\nenabled = true\nbackend = systemd\nport = 22,2222\nmaxretry = 3\nbantime = -1\n"));
        assert!(text.contains("[cockpit-panel]\nenabled = true\nfilter = cockpit-panel\n"));
        assert!(text.contains("[cockpit-waf]\nenabled = true\nfilter = cockpit-waf\nlogpath = /var/log/nginx/cockpit/waf.log"));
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
    fn filters_match_the_api_and_nginx_lines() {
        let f = filters();
        let panel = &f[0].1;
        assert!(panel.contains("failregex = cockpit: login failed ip=<HOST> user=\\S*"));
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
        assert!(n.contains("include /etc/nginx/cockpit/modules.conf;\nuser www-data;"));
        assert!(with_modules_include(&n).is_none());
        cockpit_proto::nginxconf::parse(&n).unwrap();
    }

    #[test]
    fn hook_is_posix_sh() {
        assert!(HOOK.starts_with("#!/bin/sh\n"));
        assert!(HOOK.contains(": > /etc/nginx/cockpit/modules.conf"));
    }
}
