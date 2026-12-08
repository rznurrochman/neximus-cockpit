//! Phase 12: health probe, unattended-upgrades drop-in, security updates, reboots (F1); disk cleanup and the move
//! of aaPanel's Redis 7.4 to redis-server 7.4 from packages.redis.io (F14). See docs/API.md.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::maintenance::{self as m, CleanupItem, OldRedisConf, RedisState};
use cockpit_proto::paths;
use cockpit_proto::platform::{AutoUpdates, Feature, PkgMgr, Platform, SelinuxMode};
use crate::pkg;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::Mutex;

static REDIS: Mutex<()> = Mutex::const_new(());
const POLICY_RC: &str = "/usr/sbin/policy-rc.d";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Every service start/restart from package scripts is refused while this lives (the new Redis must not start
/// before its data and config are in place).
struct DenyStarts(bool);

impl DenyStarts {
    fn on() -> R<DenyStarts> {
        if Path::new(POLICY_RC).exists() {
            return Err("Another package job is running (policy-rc.d is present). Try again later.".into());
        }
        fsx::write_atomic(Path::new(POLICY_RC), b"#!/bin/sh\n# Neximus Cockpit: no service starts during the Redis migration\nexit 101\n", 0o755, Some((0, 0)))
            .map_err(|e| e.to_string())?;
        Ok(DenyStarts(true))
    }
}

impl Drop for DenyStarts {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::fs::remove_file(POLICY_RC);
        }
    }
}

fn apt() -> crate::cmd::Run {
    cmd("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("NEEDRESTART_MODE", "l")
        .env("NEEDRESTART_SUSPEND", "1")
        .args(["-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"])
        .args(["-o", "DPkg::Lock::Timeout=600", "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30"])
        .timeout(3600)
}

// ------------------------------------------------------------------ F1 health probe

fn platform() -> &'static Platform {
    sys::platform()
}

/// Debian: unattended-upgrades as before the port.
async fn unattended_state() -> Value {
    let installed = cmd("dpkg-query").args(["-W", "-f=${db:Status-Abbrev}", "unattended-upgrades"]).output().await.map(|o| o.ok() && o.stdout.starts_with("ii")).unwrap_or(false);
    let dump = cmd("apt-config").arg("dump").output().await.map(|o| o.stdout).unwrap_or_default();
    let periodic = m::apt_config_value(&dump, "APT::Periodic::Unattended-Upgrade").unwrap_or_default();
    json!({
        "installed": installed,
        "enabled": installed && periodic != "0" && !periodic.is_empty(),
        "dropin": Path::new(m::UNATTENDED_DROPIN).exists(),
        "blacklist": m::apt_config_list(&dump, "Unattended-Upgrade::Package-Blacklist"),
        "mechanism": AutoUpdates::Unattended,
    })
}

async fn unit_enabled(unit: &str) -> bool {
    cmd("systemctl").args(["is-enabled", "--quiet", unit]).output().await.map(|o| o.ok()).unwrap_or(false)
}

/// RHEL: dnf-automatic (installed, the panel's file, the timer).
async fn automatic_state() -> Value {
    let installed = pkg::installed("dnf-automatic").await.is_some();
    let conf = m::parse_automatic(&std::fs::read_to_string(m::AUTOMATIC_CONF).unwrap_or_default());
    let timer = unit_enabled(m::AUTOMATIC_TIMER).await;
    let install_timer = unit_enabled(m::AUTOMATIC_INSTALL_TIMER).await;
    json!({
        "installed": installed,
        "enabled": installed && ((timer && conf.apply_updates && conf.upgrade_type == "security") || install_timer),
        "dropin": conf.managed,
        "blacklist": conf.excludes,
        "mechanism": AutoUpdates::DnfAutomatic,
        "upgrade_type": conf.upgrade_type,
    })
}

/// Tools the check of a notify-only platform needs (Arch: checkupdates from pacman-contrib, which needs fakeroot;
/// arch-audit for the security advisories). Package names.
fn checker_missing(p: &Platform) -> Vec<&'static str> {
    if p.pkg() != PkgMgr::Pacman {
        return vec![];
    }
    [("checkupdates", "pacman-contrib"), ("fakeroot", "fakeroot"), ("arch-audit", "arch-audit")].into_iter().filter(|(bin, _)| sys::which(bin).is_none()).map(|(_, pkg)| pkg).collect()
}

/// CentOS Stream and Arch: no automatic updates (owner decision), only the check and a notification.
fn notify_state(p: &Platform) -> Value {
    let missing = checker_missing(p);
    json!({
        "installed": missing.is_empty(),
        "enabled": false,
        "dropin": false,
        "blacklist": Vec::<String>::new(),
        "mechanism": AutoUpdates::NotifyOnly,
        "missing": missing,
    })
}

async fn auto_state(p: &Platform) -> Value {
    match p.auto_updates() {
        AutoUpdates::Unattended => unattended_state().await,
        AutoUpdates::DnfAutomatic => automatic_state().await,
        AutoUpdates::NotifyOnly => notify_state(p),
    }
}

/// Arch's check needs the network (a temporary database sync, the security tracker): done in the background at
/// most every 6 hours, the probe answers from the last result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ArchCheck {
    at: i64,
    /// name → (installed, new)
    updates: BTreeMap<String, (String, String)>,
    vulnerable: Vec<String>,
    error: Option<String>,
}

const ARCH_CHECK_EVERY: i64 = 6 * 3600;
static ARCH_CHECKING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn arch_check_path() -> PathBuf {
    Path::new(paths::STATE_DIR).join("update-check.json")
}

fn arch_check_read() -> ArchCheck {
    std::fs::read(arch_check_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

async fn arch_check_run() -> ArchCheck {
    let mut c = ArchCheck { at: now(), ..Default::default() };
    match cmd("checkupdates").timeout(600).output().await {
        // 0: updates, 2: none
        Ok(o) if o.code == 0 || o.code == 2 => c.updates = pkg::pacman::parse_checkupdates(&o.stdout).into_iter().collect(),
        Ok(o) => c.error = Some(format!("checkupdates: {}", o.message())),
        Err(e) => c.error = Some(e),
    }
    if sys::which("arch-audit").is_some() {
        if let Ok(o) = cmd("arch-audit").args(["-u", "-f", "%n"]).timeout(300).output().await {
            c.vulnerable = pkg::pacman::parse_arch_audit(&o.stdout);
        }
    }
    let _ = fsx::write_atomic(&arch_check_path(), serde_json::to_vec(&c).unwrap_or_default().as_slice(), 0o600, Some((0, 0)));
    c
}

/// The last Arch check; a stale one starts a new check in the background (`force`: wait for it).
async fn arch_check(force: bool) -> ArchCheck {
    let last = arch_check_read();
    if force {
        return arch_check_run().await;
    }
    if now() - last.at >= ARCH_CHECK_EVERY && !ARCH_CHECKING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        tokio::spawn(async {
            arch_check_run().await;
            ARCH_CHECKING.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }
    last
}

/// Pending updates with the security flag and the exclusion mark, plus when they were checked (None: now).
async fn pending_updates(p: &Platform, blacklist: &[String]) -> (Vec<m::Upgradable>, Option<i64>) {
    let mech = p.auto_updates();
    match p.pkg() {
        PkgMgr::Apt => {
            let upgradable = cmd("apt").args(["list", "--upgradable"]).timeout(120).output().await.map(|o| o.stdout).unwrap_or_default();
            (m::parse_upgradable(&upgradable, blacklist), None)
        }
        PkgMgr::Dnf => {
            // the cache dnf-makecache.timer keeps fresh: no network in a probe
            let upd = cmd("dnf").args(["-q", "-C", "check-update"]).timeout(300).output().await.map(|o| pkg::dnf::parse_check_update(&o.stdout)).unwrap_or_default();
            let sec = cmd("dnf").args(["-q", "-C", "updateinfo", "list", "--security"]).timeout(300).output().await.map(|o| pkg::dnf::parse_updateinfo(&o.stdout)).unwrap_or_default();
            let mut seen = HashSet::new();
            let rows = upd
                .into_iter()
                .filter(|u| seen.insert(u.name.clone()))
                .map(|u| m::Upgradable { security: sec.contains(&u.name), held: m::excluded(mech, blacklist, &u.name), package: u.name, version: u.version, suites: vec![u.repo] })
                .collect();
            (rows, None)
        }
        PkgMgr::Pacman => {
            let c = arch_check(false).await;
            let vulnerable: HashSet<&String> = c.vulnerable.iter().collect();
            let rows = c
                .updates
                .iter()
                .map(|(name, (_, new))| m::Upgradable { package: name.clone(), version: new.clone(), suites: vec![], security: vulnerable.contains(name), held: m::excluded(mech, blacklist, name) })
                .collect();
            (rows, (c.at > 0).then_some(c.at))
        }
    }
}

/// `ausearch --format raw` output → AVC / USER_AVC records.
fn count_avc(raw: &str) -> u64 {
    raw.lines().filter(|l| l.starts_with("type=AVC ") || l.starts_with("type=USER_AVC ")).count() as u64
}

/// RHEL: SELinux mode and today's denials (reported only; labels and booleans are selinux.rs's business).
async fn selinux_state(p: &Platform) -> Value {
    if !p.selinux_applicable() {
        return Value::Null;
    }
    let mode = cockpit_proto::platform::HostFacts::parse_selinux(std::fs::read_to_string("/sys/fs/selinux/enforce").ok().as_deref());
    let denials = match sys::which("ausearch") {
        Some(_) if mode != SelinuxMode::Disabled => {
            // exit 1 with "<no matches>": none today
            cmd("ausearch").args(["-m", "AVC,USER_AVC", "-ts", "today", "--format", "raw"]).timeout(60).output().await.ok().map(|o| count_avc(&o.stdout))
        }
        _ => None,
    };
    // the panel's own rules: file contexts, ports, booleans, module, mislabeled paths (selinux.rs)
    let setup = crate::selinux::status(crate::config::load().panel_port).await;
    json!({ "mode": mode, "denials_today": denials, "problems": setup["problems"].clone() })
}

pub async fn health_probe(blacklist: &[String]) -> R<Value> {
    let p = platform();
    let (pending, checked_at) = pending_updates(p, blacklist).await;
    // ufw or firewalld (firewall module); None = not installed
    let firewall = crate::firewall::active().await;
    let uptime = std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok())).unwrap_or(0.0);
    let (reboot_required, reboot_packages) = pkg::reboot_required().await;
    let redis = p.supports(Feature::RedisMigration);
    Ok(json!({
        "reboot_required": reboot_required,
        "reboot_packages": reboot_packages,
        "boot_id": std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim(),
        "uptime_s": uptime as i64,
        "pending": pending,
        "unattended": auto_state(p).await,
        "apt_busy": pkg::busy(),
        "password_file": Path::new(m::ADMIN_PASSWORD_FILE).exists(),
        "ufw_active": firewall,
        "fail2ban_installed": sys::which("fail2ban-client").is_some(),
        "redis_old_running": redis && redis_old_pid().is_some(),
        "redis_old_present": redis && Path::new(m::REDIS_OLD_DIR).exists(),
        // RHEL / Arch port
        "pkg": p.pkg(),
        "auto_updates": p.auto_updates(),
        "firewall": p.firewall(),
        "selinux": selinux_state(p).await,
        "updates_checked_at": checked_at,
    }))
}

/// Same entries, compared loosely (apt keeps backslashes as written, but be tolerant either way).
fn same_list(want: &[String], got: &[String]) -> bool {
    let norm = |s: &String| s.replace('\\', "");
    want.len() == got.len() && want.iter().zip(got).all(|(a, b)| a == b || norm(a) == norm(b))
}

/// The mechanism must exist before it is switched on: installing it is part of switching it on (a drop-in for a
/// tool that is not there would report success and do nothing).
async fn ensure_installed(pkgs: &[&str]) -> R<()> {
    let have = pkg::installed_versions(pkgs).await;
    let missing: Vec<&str> = pkgs.iter().copied().filter(|p| !have.contains_key(*p)).collect();
    if missing.is_empty() {
        return Ok(());
    }
    {
        let _g = pkg::LOCK.lock().await;
        let _hold = pkg::hold_services(true);
        let log = Log::none();
        // stale or empty package lists (a fresh server): refresh once and try again
        if pkg::install_locked(&missing, &log).await.is_err() {
            pkg::refresh_locked(&log).await.map_err(|e| format!("Refreshing the package lists failed: {e}"))?;
            pkg::install_locked(&missing, &log).await.map_err(|e| format!("Installing {} failed: {e}", missing.join(", ")))?;
        }
    }
    let have = pkg::installed_versions(&missing).await;
    match missing.iter().find(|p| !have.contains_key(**p)) {
        Some(p) => Err(format!("{p} is still not installed.")),
        None => Ok(()),
    }
}

pub async fn unattended_config(enabled: bool, blacklist: &[String]) -> R<Value> {
    let p = platform();
    m::blacklist_for(p.auto_updates(), blacklist)?;
    match p.auto_updates() {
        AutoUpdates::Unattended => {}
        AutoUpdates::DnfAutomatic => return automatic_config(enabled, blacklist).await,
        AutoUpdates::NotifyOnly => {
            // nothing is installed automatically here: "on" means "make sure the check can run"
            let missing = checker_missing(p);
            if enabled && !missing.is_empty() {
                ensure_installed(&missing).await?;
            }
            return Ok(notify_state(p));
        }
    }
    if enabled {
        ensure_installed(&["unattended-upgrades"]).await?;
    }
    let path = Path::new(m::UNATTENDED_DROPIN);
    let old = fsx::read_opt(path);
    fsx::write_atomic(path, m::render_unattended(enabled, blacklist).as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    let restore = || match &old {
        Some(b) => {
            let _ = fsx::write_atomic(path, b, 0o644, Some((0, 0)));
        }
        None => {
            let _ = fsx::remove_if_exists(path);
        }
    };
    let dump = match cmd("apt-config").arg("dump").output().await {
        Ok(o) if o.ok() => o.stdout,
        Ok(o) => {
            restore();
            return Err(format!("apt refused the settings (restored): {}", o.message()));
        }
        Err(e) => {
            restore();
            return Err(e);
        }
    };
    let flag = m::apt_config_value(&dump, "APT::Periodic::Unattended-Upgrade").unwrap_or_default();
    let got = m::apt_config_list(&dump, "Unattended-Upgrade::Package-Blacklist");
    if flag != if enabled { "1" } else { "0" } || !same_list(blacklist, &got) {
        restore();
        return Err("Another apt configuration file overrides these settings; nothing was changed.".into());
    }
    let state = unattended_state().await;
    if enabled && state["enabled"] != true {
        return Err("unattended-upgrades does not report the automatic updates as active; check /etc/apt/apt.conf.d.".into());
    }
    Ok(state)
}

/// RHEL: /etc/dnf/automatic.conf (security updates, the exclusions in [base], no reboot by dnf-automatic) and
/// dnf-automatic.timer.
async fn automatic_config(enabled: bool, excludes: &[String]) -> R<Value> {
    if enabled {
        ensure_installed(&["dnf-automatic"]).await?;
    }
    let path = Path::new(m::AUTOMATIC_CONF);
    let old = fsx::read_opt(path);
    if old.is_none() && !enabled {
        // not installed and switched off: nothing to write
        return Ok(automatic_state().await);
    }
    let orig = String::from_utf8_lossy(old.as_deref().unwrap_or_default()).into_owned();
    let keep = path.with_extension("conf.neximus-orig");
    if old.is_some() && !keep.exists() && !m::parse_automatic(&orig).managed {
        let _ = std::fs::copy(path, &keep);
    }
    let text = m::render_automatic(&orig, enabled, excludes);
    let check = m::parse_automatic(&text);
    if check.apply_updates != enabled || check.excludes != excludes || check.upgrade_type != "security" {
        return Err("The dnf-automatic configuration could not be written as asked; nothing was changed.".into());
    }
    fsx::write_atomic(path, text.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    let r = if enabled {
        cmd("systemctl").args(["enable", "--now", m::AUTOMATIC_TIMER]).timeout(60).ok().await.map(|_| ())
    } else {
        let _ = cmd("systemctl").args(["disable", "--now", m::AUTOMATIC_TIMER, m::AUTOMATIC_INSTALL_TIMER]).timeout(60).output().await;
        Ok(())
    };
    if let Err(e) = r {
        if let Some(b) = &old {
            let _ = fsx::write_atomic(path, b, 0o644, Some((0, 0)));
        }
        return Err(format!("{} could not be enabled (settings restored): {e}", m::AUTOMATIC_TIMER));
    }
    let state = automatic_state().await;
    if enabled && state["enabled"] != true {
        return Err(format!("dnf-automatic does not report the automatic updates as active (is {} enabled?).", m::AUTOMATIC_TIMER));
    }
    Ok(state)
}

/// `dnf upgrade --security` with one `--exclude=` per glob (pure, tested).
pub fn dnf_security_argv(p: &Platform, excludes: &[String]) -> Vec<String> {
    let c = p.pkg_commands();
    let mut a: Vec<String> = c.base.iter().map(|s| s.to_string()).collect();
    a.extend(["upgrade".to_string(), "--security".to_string()]);
    a.extend(excludes.iter().map(|g| format!("--exclude={g}")));
    a
}

pub async fn security_updates(log: &Log) -> R<Value> {
    let p = platform();
    match p.auto_updates() {
        AutoUpdates::Unattended => {}
        AutoUpdates::NotifyOnly if p.is_arch() => {
            return Err("Arch Linux: updates are checked and notified only (a partial upgrade is not supported); upgrade the whole system from Services → Packages when convenient.".into())
        }
        AutoUpdates::NotifyOnly => return Err("CentOS Stream publishes no security errata: updates are checked and notified only; upgrade from Services → Packages.".into()),
        AutoUpdates::DnfAutomatic => {
            let conf = m::parse_automatic(&std::fs::read_to_string(m::AUTOMATIC_CONF).unwrap_or_default());
            let excludes = if conf.managed { conf.excludes } else { m::default_blacklist(p) };
            let _lock = pkg::LOCK.lock().await;
            let _hold = pkg::hold_services(true);
            log.line(format!("Installing security updates (dnf upgrade --security, excluded: {})", if excludes.is_empty() { "-".into() } else { excludes.join(" ") }));
            pkg::command(p, &dnf_security_argv(p, &excludes)).stream_ok(log).await?;
            let (required, pkgs) = pkg::reboot_required().await;
            if required {
                log.line("A reboot is required to finish (packages: kernel/glibc/openssl...).");
            }
            return Ok(json!({ "reboot_required": required, "reboot_packages": pkgs }));
        }
    }
    if sys::which("unattended-upgrade").is_none() {
        return Err("unattended-upgrades is not installed.".into());
    }
    let _apt = pkg::LOCK.lock().await;
    // mail, Redis and Docker keep running; the blacklist keeps their packages out anyway
    let _hold = pkg::hold_services(true);
    log.line("Installing security updates (unattended-upgrade, blacklisted packages excluded)");
    let code = cmd("unattended-upgrade")
        .arg("-v")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("NEEDRESTART_MODE", "l")
        .env("NEEDRESTART_SUSPEND", "1")
        .timeout(3600)
        .stream(log)
        .await?;
    if code != 0 {
        return Err(format!("unattended-upgrade failed (exit {code})."));
    }
    let (required, pkgs) = pkg::reboot_required().await;
    if required {
        log.line("A reboot is required to finish (packages: kernel/libc/libssl...).");
    }
    Ok(json!({ "reboot_required": required, "reboot_packages": pkgs }))
}

/// Transient units of a scheduled reboot: "neximus-reboot" (and "cockpit-reboot", scheduled before the upgrade).
fn reboot_units() -> [String; 2] {
    [paths::os_name("reboot"), paths::legacy_os_name("reboot")]
}

pub async fn reboot_schedule(delay_secs: u32) -> R<Value> {
    for u in reboot_units() {
        let _ = cmd("systemctl").args(["stop", &format!("{u}.timer")]).output().await;
        let _ = cmd("systemctl").args(["reset-failed", &format!("{u}.timer"), &format!("{u}.service")]).output().await;
    }
    let unit = paths::os_name("reboot");
    cmd("systemd-run")
        .args([&format!("--unit={unit}"), "--description=Neximus Cockpit scheduled reboot", &format!("--on-active={delay_secs}s"), "--timer-property=AccuracySec=1s", "/bin/systemctl", "reboot"])
        .ok()
        .await?;
    Ok(json!({ "scheduled_in": delay_secs }))
}

pub async fn reboot_cancel() -> R<Value> {
    let mut cancelled = false;
    for u in reboot_units() {
        let timer = format!("{u}.timer");
        let was = is_active(&timer).await;
        let o = cmd("systemctl").args(["stop", &timer]).output().await?;
        cancelled |= was && o.ok();
        let _ = cmd("systemctl").args(["reset-failed", &timer, &format!("{u}.service")]).output().await;
    }
    Ok(json!({ "cancelled": cancelled }))
}

// ------------------------------------------------------------------ F14-A cleanup

const DIR_WALK_LIMIT: usize = 2_000_000;

/// Size of a file or a folder (symlinks not followed, other file systems included as they come).
fn size_of(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if !md.is_dir() {
        return md.len();
    }
    let mut total = 0u64;
    let mut stack = vec![p.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > DIR_WALK_LIMIT {
                return total;
            }
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                stack.push(e.path());
            } else if md.is_file() {
                total += md.len();
            }
        }
    }
    total
}

fn mtime(p: &Path) -> i64 {
    std::fs::symlink_metadata(p).map(|m| m.mtime()).unwrap_or(0)
}

fn glob_children(dir: &str, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<PathBuf> = rd.flatten().filter(|e| keep(&e.file_name().to_string_lossy())).map(|e| e.path()).collect();
    v.sort();
    v
}

/// Rotated logs under /var/log older than `days` (regular files only).
fn rotated_logs(days: u32) -> Vec<(PathBuf, u64)> {
    let family = platform().family;
    let cutoff = now() - days as i64 * 86400;
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::from("/var/log")];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(md) = e.path().symlink_metadata() else { continue };
            if md.is_dir() {
                stack.push(e.path());
            } else if md.is_file() && m::is_rotated_log_on(family, &e.file_name().to_string_lossy()) && md.mtime() < cutoff {
                out.push((e.path(), md.len()));
            }
        }
    }
    out
}

fn candidate_paths(known: &HashSet<String>, owners: &[String]) -> Vec<(&'static str, PathBuf)> {
    let mut out: Vec<(&'static str, PathBuf)> = Vec::new();
    let old = now() - 14 * 86400;
    for u in glob_children("/var/www/users", |_| true) {
        for p in glob_children(&format!("{}/sites", u.display()), |n| n.contains(".before-restore-")) {
            out.push(("leftovers", p));
        }
    }
    for p in glob_children("/usr/local/bin", m::is_bin_leftover) {
        out.push(("leftovers", p));
    }
    for p in glob_children("/root", m::is_deploy_leftover) {
        out.push(("leftovers", p));
    }
    for p in glob_children("/var/lib/neximus", |n| n.starts_with("cockpit.db.pre-")) {
        if mtime(&p) < old {
            out.push(("leftovers", p));
        }
    }
    // nginx.org keeps its *_temp folders here: requests in flight use them
    for p in glob_children("/var/cache/nginx", |n| !n.ends_with("_temp")).into_iter().chain(glob_children("/var/cache/lsws", |_| true)) {
        if p.is_dir() {
            out.push(("caches", p));
        }
    }
    let hour_ago = now() - 3600;
    for owner in glob_children(cockpit_proto::paths::BACKUP_DIR, |n| n != "full" && owners.iter().any(|o| o == n)) {
        let o = owner.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        for f in glob_children(&owner.to_string_lossy(), |n| !n.starts_with('.')) {
            let name = f.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if f.is_file() && !known.contains(&format!("{o}/{name}")) && mtime(&f) < hour_ago {
                out.push(("orphan_backups", f));
            }
        }
    }
    out.into_iter().filter(|(_, p)| m::cleanup_path(&p.to_string_lossy()).is_ok()).collect()
}

async fn journal_bytes() -> u64 {
    let o = cmd("journalctl").arg("--disk-usage").output().await.map(|o| o.stdout).unwrap_or_default();
    m::parse_journal_usage(&o).unwrap_or(0)
}

pub async fn cleanup_scan(known: &[String], owners: &[String]) -> R<Value> {
    let known: HashSet<String> = known.iter().cloned().collect();
    let owners = owners.to_vec();
    let journal = journal_bytes().await;
    let rotated = tokio::task::spawn_blocking(|| rotated_logs(7)).await.unwrap_or_default();
    let paths = tokio::task::spawn_blocking(move || {
        candidate_paths(&known, &owners).into_iter().map(|(c, p)| json!({ "category": c, "path": p, "bytes": size_of(&p), "mtime": mtime(&p) })).collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    let largest = cmd("find")
        .args(["/", "-xdev", "-type", "f", "-size", "+50M", "-not", "-path", "/proc/*", "-printf", "%s\t%T@\t%p\n"])
        .timeout(180)
        .output()
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();
    let mut big: Vec<(u64, i64, String)> = largest
        .lines()
        .filter_map(|l| {
            let mut p = l.splitn(3, '\t');
            Some((p.next()?.parse().ok()?, p.next()?.split('.').next()?.parse().ok()?, p.next()?.to_string()))
        })
        .collect();
    big.sort_by_key(|x| std::cmp::Reverse(x.0));
    big.truncate(50);
    let tenants = tokio::task::spawn_blocking(|| {
        glob_children(cockpit_proto::paths::TENANT_BASE, |_| true)
            .into_iter()
            .filter(|p| p.is_dir())
            .map(|p| json!({ "username": p.file_name().map(|s| s.to_string_lossy().to_string()), "bytes": size_of(&p) }))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    Ok(json!({
        "journal_bytes": journal,
        "rotated": { "bytes": rotated.iter().map(|r| r.1).sum::<u64>(), "count": rotated.len() },
        "apt_bytes": pkg::cache_bytes().await,
        "pkg_cache": { "pkg": platform().pkg(), "path": platform().pkg_commands().cache_dir, "command": pkg::clean_command(platform()) },
        "paths": paths,
        "largest": big.into_iter().map(|(b, t, p)| json!({ "path": p, "bytes": b, "mtime": t })).collect::<Vec<_>>(),
        "tenants": tenants,
    }))
}

/// Caches are emptied, not removed: nginx/OpenLiteSpeed expect their cache roots to exist.
fn empty_dir(p: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(p)?.flatten() {
        let md = e.path().symlink_metadata()?;
        if md.is_dir() {
            std::fs::remove_dir_all(e.path())?;
        } else {
            std::fs::remove_file(e.path())?;
        }
    }
    Ok(())
}

fn remove_path(path: &str) -> R<u64> {
    m::cleanup_path(path)?;
    let p = Path::new(path);
    // inside a tenant's home (e.g. sites/.x.before-restore-*): through descriptors, never a path the tenant can
    // redirect with a symlink swap (docs/SECURITY.md)
    if crate::tsafe::is_tenant_path(p) {
        let (dir, name) = crate::tsafe::open_parent(p)?;
        crate::tsafe::stat_at(&dir, &name)?.ok_or_else(|| format!("{path}: not found."))?;
        let (_, bytes) = crate::tsafe::tally_at(&dir, &name);
        crate::tsafe::remove_tree_at(&dir, &name).map_err(|e| format!("{path}: {e}"))?;
        return Ok(bytes);
    }
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("{path}: {e}"))?;
    let bytes = size_of(p);
    let cache = path.starts_with("/var/cache/nginx/") || path.starts_with("/var/cache/lsws/");
    let r = if cache && md.is_dir() {
        empty_dir(p)
    } else if md.is_dir() {
        // std::fs::remove_dir_all never follows symlinks
        std::fs::remove_dir_all(p)
    } else {
        std::fs::remove_file(p)
    };
    r.map_err(|e| format!("{path}: {e}"))?;
    Ok(bytes)
}

pub async fn cleanup_run(items: &[CleanupItem], log: &Log) -> R<Value> {
    let mut freed = 0u64;
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for item in items {
        if let Err(e) = m::cleanup_item(item) {
            failed.push(json!({ "item": item, "error": e }));
            continue;
        }
        let r: R<u64> = match item {
            CleanupItem::Journal { keep_mb } => {
                let before = journal_bytes().await;
                log.line(format!("journalctl --vacuum-size={keep_mb}M"));
                match cmd("journalctl").arg(format!("--vacuum-size={keep_mb}M")).timeout(600).stream(log).await {
                    Ok(0) => Ok(before.saturating_sub(journal_bytes().await)),
                    Ok(c) => Err(format!("journalctl failed (exit {c}).")),
                    Err(e) => Err(e),
                }
            }
            CleanupItem::RotatedLogs { days } => {
                let days = *days;
                let files = tokio::task::spawn_blocking(move || rotated_logs(days)).await.unwrap_or_default();
                log.line(format!("Removing {} rotated log file(s) older than {days} days", files.len()));
                let mut n = 0u64;
                for (p, b) in files {
                    if std::fs::remove_file(&p).is_ok() {
                        n += b;
                    }
                }
                Ok(n)
            }
            CleanupItem::AptCache => {
                let before = pkg::cache_bytes().await;
                let _apt = pkg::LOCK.lock().await;
                log.line(pkg::clean_command(platform()));
                match pkg::clean_cache_locked().await {
                    Ok(()) => Ok(before.saturating_sub(pkg::cache_bytes().await)),
                    Err(e) => Err(e),
                }
            }
            CleanupItem::Path { path } => {
                log.line(format!("rm -rf {path}"));
                let path = path.clone();
                tokio::task::spawn_blocking(move || remove_path(&path)).await.map_err(|e| e.to_string()).and_then(|r| r)
            }
        };
        match r {
            Ok(b) => {
                freed += b;
                done.push(json!({ "item": item, "freed_bytes": b }));
            }
            Err(e) => {
                log.line(format!("  failed: {e}"));
                failed.push(json!({ "item": item, "error": e }));
            }
        }
    }
    Ok(json!({ "freed_bytes": freed, "done": done, "failed": failed }))
}

// ------------------------------------------------------------------ F14-B Redis migration

fn old_bin(name: &str) -> PathBuf {
    Path::new(m::REDIS_OLD_DIR).join("src").join(name)
}

/// The aaPanel redis-server process, found by its executable.
fn redis_old_pid() -> Option<u32> {
    let target = old_bin("redis-server");
    let rd = std::fs::read_dir("/proc").ok()?;
    rd.flatten().find_map(|e| {
        let pid: u32 = e.file_name().to_string_lossy().parse().ok()?;
        let exe = std::fs::read_link(e.path().join("exe")).ok()?;
        (exe == target).then_some(pid)
    })
}

fn old_conf() -> R<OldRedisConf> {
    let text = std::fs::read_to_string(m::REDIS_OLD_CONF).map_err(|e| format!("{}: {e}", m::REDIS_OLD_CONF))?;
    Ok(m::parse_redis_conf(&text))
}

/// redis-cli against 127.0.0.1:<port>; the password travels in the environment, never on the command line.
async fn rcli(bin: &Path, conf: &OldRedisConf, args: &[&str]) -> R<String> {
    let mut c = cmd(&bin.to_string_lossy()).args(["-h", "127.0.0.1", "-p", &conf.port.to_string(), "--no-auth-warning"]).args(args).timeout(60);
    if let Some(p) = &conf.password {
        c = c.env("REDISCLI_AUTH", p);
    }
    let o = c.output().await?;
    if !o.ok() || o.stdout.starts_with("ERR") || o.stdout.contains("NOAUTH") || o.stdout.contains("WRONGPASS") {
        return Err(format!("redis-cli {}: {}", args.first().unwrap_or(&""), o.message()));
    }
    Ok(o.stdout)
}

async fn wait_ping(bin: &Path, conf: &OldRedisConf, secs: u64) -> bool {
    for _ in 0..secs * 2 {
        if rcli(bin, conf, &["PING"]).await.map(|s| s.trim() == "PONG").unwrap_or(false) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    false
}

async fn port_free(port: u16) -> bool {
    let out = cmd("ss").args(["-ltnH"]).output().await.map(|o| o.stdout).unwrap_or_default();
    crate::webmail::listeners(&out, port).is_empty()
}

fn state_path() -> PathBuf {
    Path::new(m::REDIS_STATE_DIR).join("state.json")
}

fn read_state() -> RedisState {
    std::fs::read(state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_state(s: &RedisState) {
    let _ = fsx::ensure_dir(Path::new(m::REDIS_STATE_DIR), 0o700, Some((0, 0)));
    let _ = fsx::write_atomic(&state_path(), serde_json::to_vec_pretty(s).unwrap_or_default().as_slice(), 0o600, Some((0, 0)));
}

async fn pkg_version(pkg: &str) -> Option<String> {
    let o = cmd("dpkg-query").args(["-W", "-f=${db:Status-Abbrev}|${Version}", pkg]).output().await.ok()?;
    let (s, v) = o.stdout.split_once('|')?;
    (o.ok() && s.starts_with("ii")).then(|| v.to_string())
}

/// The aaPanel Redis move uses packages.redis.io's apt repository: Debian/Ubuntu only.
fn redis_supported() -> R<()> {
    if platform().supports(Feature::RedisMigration) {
        Ok(())
    } else {
        Err("The Redis migration is for Debian/Ubuntu servers migrated from aaPanel only.".into())
    }
}

pub async fn redis_status() -> R<Value> {
    if redis_supported().is_err() {
        return Ok(json!({ "supported": false, "old": { "present": false, "running": false, "path": m::REDIS_OLD_DIR }, "new": { "installed": null, "running": false }, "state": RedisState::default() }));
    }
    let conf = old_conf().ok();
    let old_version = if old_bin("redis-server").exists() {
        cmd(&old_bin("redis-server").to_string_lossy()).arg("--version").output().await.ok().and_then(|o| o.stdout.split_whitespace().find_map(|w| w.strip_prefix("v=")).map(str::to_string))
    } else {
        None
    };
    Ok(json!({
        "old": {
            "present": Path::new(m::REDIS_OLD_DIR).exists(),
            "running": redis_old_pid().is_some(),
            "version": old_version,
            "port": conf.as_ref().map(|c| c.port),
            "dir": conf.as_ref().map(|c| c.dir.clone()),
            "path": m::REDIS_OLD_DIR,
        },
        "new": { "installed": pkg_version("redis-server").await, "running": is_active("redis-server").await },
        "state": read_state(),
    }))
}

/// Add the redis.io repository (key fingerprint checked), pin 7.4, refresh only that list, download the packages.
async fn prepare_packages(log: &Log) -> R<String> {
    let codename = sys::os_release().get("VERSION_CODENAME").cloned().unwrap_or_default();
    if codename.is_empty() || !codename.chars().all(|c| c.is_ascii_lowercase()) {
        return Err("Unknown distribution codename.".into());
    }
    let tmp = format!("{}.download", m::REDIS_KEYRING);
    log.line(format!("Downloading the Redis package key ({})", m::REDIS_KEY_URL));
    cmd("curl").args(["-fsSL", "--retry", "3", "-o", &tmp, m::REDIS_KEY_URL]).timeout(120).ok().await?;
    let colons = cmd("gpg").args(["--batch", "--show-keys", "--with-colons", &tmp]).ok().await;
    let fpr_ok = colons.as_deref().map(|c| c.lines().any(|l| l.starts_with("fpr:") && l.contains(m::REDIS_KEY_FINGERPRINT))).unwrap_or(false);
    if !fpr_ok {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("The Redis package key does not have the expected fingerprint {}; nothing was installed.", m::REDIS_KEY_FINGERPRINT));
    }
    cmd("gpg").args(["--batch", "--yes", "--dearmor", "-o", m::REDIS_KEYRING, &tmp]).ok().await?;
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::set_permissions(m::REDIS_KEYRING, std::fs::Permissions::from_mode(0o644));
    fsx::write_atomic(Path::new(m::REDIS_SOURCE), m::redis_source(&codename).as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_atomic(Path::new(m::REDIS_PIN), m::redis_pin().as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    let _apt = pkg::LOCK.lock().await;
    log.line("apt-get update (packages.redis.io only)");
    apt()
        .args(["-o", &format!("Dir::Etc::sourcelist={}", m::REDIS_SOURCE), "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0", "update"])
        .stream_ok(log)
        .await?;
    let policy = cmd("apt-cache").args(["policy", "redis-server"]).output().await?.stdout;
    let cand = policy.lines().find_map(|l| l.trim().strip_prefix("Candidate:")).map(|s| s.trim().to_string()).unwrap_or_default();
    if !cand.starts_with("6:7.4.") {
        return Err(format!("redis-server 7.4 is not available from packages.redis.io (candidate: {cand})."));
    }
    log.line(format!("Downloading redis-server {cand}"));
    apt().args(["install", "--download-only", &format!("redis-server={cand}"), &format!("redis-tools={cand}")]).stream_ok(log).await?;
    Ok(cand)
}

fn keys_total(k: &BTreeMap<String, u64>) -> u64 {
    k.values().sum()
}

/// Steps after the old server stopped. Any error here is followed by `rollback`.
async fn switch(old: &OldRedisConf, version: &str, started: i64, log: &Log) -> R<(BTreeMap<String, u64>, String)> {
    // the old init script goes aside: the package's redis-server.service has `Alias=redis.service`
    let dir = Path::new(m::REDIS_STATE_DIR);
    fsx::ensure_dir(dir, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    if Path::new(m::REDIS_OLD_INITD).exists() {
        std::fs::copy(m::REDIS_OLD_INITD, dir.join("redis.initd")).map_err(|e| e.to_string())?;
        std::fs::remove_file(m::REDIS_OLD_INITD).map_err(|e| e.to_string())?;
        let _ = cmd("update-rc.d").args(["-f", "redis", "remove"]).output().await;
        let _ = cmd("systemctl").arg("daemon-reload").output().await;
        let _ = cmd("systemctl").args(["reset-failed", "redis.service"]).output().await;
        log.line("aaPanel's /etc/init.d/redis moved aside (kept for a rollback)");
    }
    {
        let _apt = pkg::LOCK.lock().await;
        let _deny = DenyStarts::on()?;
        log.line(format!("Installing redis-server {version} (downloaded; no service starts yet)"));
        apt().args(["install", "--no-download", &format!("redis-server={version}"), &format!("redis-tools={version}")]).stream_ok(log).await?;
    }
    let _ = cmd("systemctl").args(["stop", "redis-server"]).output().await;
    // config: ours includes the package's file and overrides it; AOF comes back later, after the RDB is loaded
    let first = OldRedisConf { appendonly: false, ..old.clone() };
    let gid = sys::group_gid("redis").ok_or("The redis group does not exist after the install.")?;
    let uid = sys::user("redis").map(|u| u.uid).ok_or("The redis user does not exist after the install.")?;
    fsx::write_atomic(Path::new(m::REDIS_NEW_CONF), m::render_redis_conf(&first)?.as_bytes(), 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
    fsx::ensure_dir(Path::new(m::REDIS_UNIT_DROPIN).parent().unwrap_or(Path::new("/")), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_atomic(Path::new(m::REDIS_UNIT_DROPIN), m::redis_unit_dropin().as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    cmd("systemctl").arg("daemon-reload").ok().await?;
    // data
    let src = Path::new(&old.dir).join(&old.dbfilename);
    let dst = Path::new("/var/lib/redis/dump.rdb");
    fsx::ensure_dir(Path::new("/var/lib/redis"), 0o750, Some((uid, gid))).map_err(|e| e.to_string())?;
    if src.exists() {
        std::fs::copy(&src, dst).map_err(|e| format!("copy {}: {e}", src.display()))?;
        std::os::unix::fs::chown(dst, Some(uid), Some(gid)).map_err(|e| e.to_string())?;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        log.line(format!("Data copied: {} → {}", src.display(), dst.display()));
    } else {
        log.line("The old server had no data file: starting empty");
    }
    cmd("systemctl").args(["enable", "redis-server"]).ok().await?;
    cmd("systemctl").args(["start", "redis-server"]).timeout(120).ok().await?;
    let new_cli = Path::new("/usr/bin/redis-cli");
    if !wait_ping(new_cli, old, 30).await {
        return Err("The new Redis does not answer PING.".into());
    }
    let after = m::parse_keyspace(&rcli(new_cli, old, &["INFO", "keyspace"]).await?);
    let v = rcli(new_cli, old, &["INFO", "server"]).await.ok().and_then(|s| s.lines().find_map(|l| l.trim().strip_prefix("redis_version:").map(str::to_string))).unwrap_or_default();
    log.line(format!("New Redis {v} is up with {} keys", keys_total(&after)));
    if old.appendonly {
        log.line("Turning the append-only file back on");
        rcli(new_cli, old, &["CONFIG", "SET", "appendonly", "yes"]).await?;
        let mut ok = false;
        for _ in 0..240 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let p = rcli(new_cli, old, &["INFO", "persistence"]).await.unwrap_or_default();
            if p.contains("aof_enabled:1") && p.contains("aof_rewrite_in_progress:0") && !p.contains("aof_rewrite_scheduled:1") {
                ok = p.contains("aof_last_bgrewrite_status:ok");
                break;
            }
        }
        if !ok {
            return Err("The append-only file could not be written.".into());
        }
        fsx::write_atomic(Path::new(m::REDIS_NEW_CONF), m::render_redis_conf(old)?.as_bytes(), 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
    }
    // rspamd must keep using Redis without errors
    log.line("Watching rspamd for 20 seconds");
    tokio::time::sleep(Duration::from_secs(20)).await;
    if sys::which("rspamd").is_some() || is_active("rspamd").await {
        if !is_active("rspamd").await {
            return Err("rspamd is not running after the switch.".into());
        }
        let j = cmd("journalctl").args(["-u", "rspamd", &format!("--since=@{started}"), "-o", "cat", "--no-pager"]).output().await.map(|o| o.stdout).unwrap_or_default();
        if let Some(l) = j.lines().find(|l| m::rspamd_redis_error(l)) {
            return Err(format!("rspamd reports a Redis problem: {}", l.chars().take(300).collect::<String>()));
        }
    }
    Ok((after, v))
}

pub async fn redis_migrate(log: &Log) -> R<Value> {
    redis_supported()?;
    let _g = REDIS.lock().await;
    let st = read_state();
    if st.state == "done" && is_active("redis-server").await {
        return Err("Redis was already migrated.".into());
    }
    let old = old_conf()?;
    m::render_redis_conf(&old)?; // refuses unsupported values before anything changes
    if redis_old_pid().is_none() {
        return Err("The aaPanel Redis is not running: nothing to migrate.".into());
    }
    let old_cli = old_bin("redis-cli");
    if !wait_ping(&old_cli, &old, 5).await {
        return Err("The aaPanel Redis does not answer (password or port mismatch); nothing was changed.".into());
    }
    if Path::new(POLICY_RC).exists() {
        return Err("Another package job is running (policy-rc.d is present); nothing was changed. Try again later.".into());
    }
    write_state(&RedisState { state: "running".into(), at: now(), ..st.clone() });
    // 1) packages, while the old server keeps running
    let version = match prepare_packages(log).await {
        Ok(v) => v,
        Err(e) => {
            write_state(&RedisState { state: "failed".into(), at: now(), error: Some(e.clone()), ..st.clone() });
            return Err(e);
        }
    };
    // 2) downtime starts: save + stop the old server
    let before = m::parse_keyspace(&rcli(&old_cli, &old, &["INFO", "keyspace"]).await.unwrap_or_default());
    log.line(format!("Old Redis holds {} keys; saving and stopping it", keys_total(&before)));
    let started = now();
    let _ = rcli(&old_cli, &old, &["SHUTDOWN", "SAVE"]).await; // the connection drops: no answer expected
    let mut stopped = false;
    for _ in 0..60 {
        if redis_old_pid().is_none() && port_free(old.port).await {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if !stopped {
        let e = "The old Redis did not stop; nothing was changed.".to_string();
        write_state(&RedisState { state: "failed".into(), at: now(), error: Some(e.clone()), ..st.clone() });
        return Err(e);
    }
    // keep a copy of the saved data and config next to the state (0600)
    let dir = Path::new(m::REDIS_STATE_DIR);
    let _ = fsx::ensure_dir(dir, 0o700, Some((0, 0)));
    let _ = std::fs::copy(Path::new(&old.dir).join(&old.dbfilename), dir.join("old-dump.rdb"));
    let _ = std::fs::copy(m::REDIS_OLD_CONF, dir.join("old-redis.conf"));
    for f in ["old-dump.rdb", "old-redis.conf"] {
        let _ = std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o600));
    }
    // 3) switch, or go back
    match switch(&old, &version, started, log).await {
        Ok((after, v)) => {
            if let Err(e) = m::keyspace_ok(&before, &after) {
                log.line(format!("Data check failed: {e}"));
                let rb = rollback_inner(&old, false, log).await;
                let msg = format!("{e} Rolled back to the aaPanel Redis{}.", rb.err().map(|x| format!(" (rollback problem: {x})")).unwrap_or_default());
                write_state(&RedisState { state: "rolled_back".into(), at: now(), error: Some(msg.clone()), keys_before: keys_total(&before), ..st });
                return Err(msg);
            }
            let s = RedisState {
                state: "done".into(),
                at: now(),
                keys_before: keys_total(&before),
                keys_after: keys_total(&after),
                version: Some(v.clone()),
                error: None,
                old_backup: None,
                old_removed_at: None,
            };
            write_state(&s);
            log.line(format!("Done: Redis {v}, {} of {} keys, downtime about {} s", s.keys_after, s.keys_before, now() - started));
            Ok(json!({ "state": s, "downtime_s": now() - started }))
        }
        Err(e) => {
            log.line(format!("Failed: {e} — rolling back"));
            let rb = rollback_inner(&old, false, log).await;
            let msg = format!("{e} Rolled back to the aaPanel Redis{}.", rb.err().map(|x| format!(" (rollback problem: {x})")).unwrap_or_default());
            write_state(&RedisState { state: "rolled_back".into(), at: now(), error: Some(msg.clone()), keys_before: keys_total(&before), ..st });
            Err(msg)
        }
    }
}

/// Back to the aaPanel Redis. `keep_new_data`: save the new server's data into the old folder first (a manual
/// rollback days later must not lose what rspamd wrote since).
async fn rollback_inner(old: &OldRedisConf, keep_new_data: bool, log: &Log) -> R<()> {
    if !old_bin("redis-server").exists() {
        return Err("The aaPanel Redis folder is gone: no rollback possible.".into());
    }
    let new_cli = Path::new("/usr/bin/redis-cli");
    if keep_new_data && is_active("redis-server").await {
        log.line("Saving the new Redis data for the old server");
        let _ = rcli(new_cli, old, &["SAVE"]).await;
    }
    let _ = cmd("systemctl").args(["stop", "redis-server"]).timeout(120).output().await;
    let _ = cmd("systemctl").args(["disable", "redis-server"]).output().await;
    if keep_new_data {
        let src = Path::new("/var/lib/redis/dump.rdb");
        let dst = Path::new(&old.dir).join(&old.dbfilename);
        if src.exists() {
            let _ = std::fs::copy(&dst, Path::new(m::REDIS_STATE_DIR).join(format!("old-dump-before-rollback-{}.rdb", now())));
            std::fs::copy(src, &dst).map_err(|e| format!("copy back: {e}"))?;
        }
    }
    let saved = Path::new(m::REDIS_STATE_DIR).join("redis.initd");
    if !Path::new(m::REDIS_OLD_INITD).exists() && saved.exists() {
        std::fs::copy(&saved, m::REDIS_OLD_INITD).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(m::REDIS_OLD_INITD, std::fs::Permissions::from_mode(0o755));
        let _ = cmd("update-rc.d").args(["redis", "defaults"]).output().await;
    }
    let _ = cmd("systemctl").arg("daemon-reload").output().await;
    for _ in 0..20 {
        if port_free(old.port).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    log.line("Starting the aaPanel Redis again");
    let _ = cmd("systemctl").args(["start", "redis"]).timeout(120).output().await;
    if !wait_ping(&old_bin("redis-cli"), old, 30).await {
        // last resort: the init script itself, without systemctl's redirect
        let _ = cmd(m::REDIS_OLD_INITD).arg("start").env("SYSTEMCTL_SKIP_REDIRECT", "1").timeout(120).output().await;
        if !wait_ping(&old_bin("redis-cli"), old, 30).await {
            return Err("The aaPanel Redis does not answer after the rollback.".into());
        }
    }
    log.line("The aaPanel Redis answers again");
    Ok(())
}

pub async fn redis_rollback(log: &Log) -> R<Value> {
    redis_supported()?;
    let _g = REDIS.lock().await;
    let old = old_conf()?;
    rollback_inner(&old, true, log).await?;
    let st = read_state();
    write_state(&RedisState { state: "rolled_back".into(), at: now(), error: Some("Rolled back by an administrator.".into()), ..st });
    Ok(json!({ "state": "rolled_back" }))
}

pub async fn redis_remove_old(log: &Log) -> R<Value> {
    redis_supported()?;
    let _g = REDIS.lock().await;
    let st = read_state();
    if st.state != "done" {
        return Err("The migration is not finished: the aaPanel Redis folder stays.".into());
    }
    if !is_active("redis-server").await || redis_old_pid().is_some() {
        return Err("redis-server must be running and the aaPanel Redis stopped before its folder is removed.".into());
    }
    if !Path::new(m::REDIS_OLD_DIR).exists() {
        return Ok(json!({ "removed": false, "reason": "already gone" }));
    }
    let day = cmd("date").args(["+%Y%m%d-%H%M%S"]).ok().await?.trim().to_string();
    let archive = format!("/var/backups/redis-aapanel-{day}.tar.zst");
    fsx::ensure_dir(Path::new("/var/backups"), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    log.line(format!("Archiving {} to {archive}", m::REDIS_OLD_DIR));
    cmd("tar").args(["--zstd", "-cf", &archive, "-C", "/www/server", "redis"]).timeout(1800).stream_ok(log).await?;
    let _ = std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600));
    cmd("zstd").args(["-tq", &archive]).timeout(600).ok().await.map_err(|e| format!("The archive does not verify ({e}); the folder stays."))?;
    std::fs::remove_dir_all(m::REDIS_OLD_DIR).map_err(|e| e.to_string())?;
    let s = RedisState { old_backup: Some(archive.clone()), old_removed_at: Some(now()), ..st };
    write_state(&s);
    log.line("Removed; the archive is kept");
    Ok(json!({ "removed": true, "archive": archive }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_comparison_tolerates_backslashes() {
        let a = vec!["^containerd\\.io$".to_string()];
        assert!(same_list(&a, &["^containerd.io$".to_string()]));
        assert!(same_list(&a, &a));
        assert!(!same_list(&a, &[]));
    }

    fn rocky9() -> Platform {
        cockpit_proto::platform::detect("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n").unwrap()
    }

    #[test]
    fn dnf_security_command() {
        let ex: Vec<String> = ["docker-ce*", "nginx*"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            dnf_security_argv(&rocky9(), &ex),
            vec!["dnf", "-y", "--setopt=timeout=30", "--setopt=retries=3", "upgrade", "--security", "--exclude=docker-ce*", "--exclude=nginx*"]
        );
    }

    #[test]
    fn avc_count() {
        let raw = "type=AVC msg=audit(1765100000.123:456): avc:  denied  { read } for  pid=1 comm=\"nginx\"\ntype=SYSCALL msg=audit(1765100000.123:456): arch=c000003e\ntype=USER_AVC msg=audit(1765100001.1:457): pid=1\n";
        assert_eq!(count_avc(raw), 2);
        assert_eq!(count_avc(""), 0);
    }

    /// The panel's policy on the automatic.conf files the distributions ship (rockylinux 8/9, almalinux 10).
    #[test]
    fn automatic_conf_on_real_files() {
        let ex: Vec<String> = cockpit_proto::platform::DNF_CRITICAL_EXCLUDES.iter().map(|s| s.to_string()).collect();
        for (name, text) in [
            ("rocky8", include_str!("pkg/fixtures/rocky8-automatic.conf")),
            ("rocky9", include_str!("pkg/fixtures/rocky9-automatic.conf")),
            ("alma10", include_str!("pkg/fixtures/alma10-automatic.conf")),
        ] {
            let shipped = m::parse_automatic(text);
            assert!(!shipped.apply_updates && !shipped.managed, "{name}");
            let out = m::render_automatic(text, true, &ex);
            let c = m::parse_automatic(&out);
            assert!(c.apply_updates && c.download_updates && c.managed && c.upgrade_type == "security", "{name}");
            assert_eq!(c.excludes, ex, "{name}");
            // emitters and e-mail settings are kept
            assert!(out.contains("emit_via = stdio") && out.contains("email_to = root"), "{name}");
            assert_eq!(out.matches("upgrade_type =").count(), 1, "{name}");
            assert_eq!(out.contains("reboot = never"), name != "rocky8", "{name}");
        }
    }

    /// dnf-automatic on rockylinux:9 reads the panel's file and honours `[base] exclude` (nothing is installed:
    /// apply_updates = no, download_updates = no). Needs the local image nxtest-port-img-rocky-9.
    /// `cargo test -p cockpit-agent automatic_conf_live -- --ignored`
    #[test]
    #[ignore]
    fn automatic_conf_live() {
        let ex: Vec<String> = ["expat*", "vim-*"].iter().map(|s| s.to_string()).collect();
        let text = m::render_automatic(include_str!("pkg/fixtures/rocky9-automatic.conf"), false, &ex);
        let dir = std::env::temp_dir().join(format!("nxtest-automatic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("automatic.conf"), &text).unwrap();
        let script = "dnf -y -q install dnf-automatic >/dev/null 2>&1; cp /t/automatic.conf /etc/dnf/automatic.conf; dnf-automatic 2>&1; echo rc=$?; echo @@SECURITY@@; dnf -q -C updateinfo list --security";
        let o = docker(&["run", "--rm", "--name", "nxtest-port-wp3-automatic", "-v", &format!("{}:/t:ro", dir.display()), "--entrypoint", "/bin/bash", "nxtest-port-img-rocky-9", "-c", script]);
        let _ = std::fs::remove_dir_all(&dir);
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        let (auto, sec) = out.split_once("@@SECURITY@@").unwrap();
        assert!(auto.contains("rc=0"), "{out}");
        // the advisories exist, but dnf-automatic's list leaves the excluded packages out
        assert!(sec.contains("expat") && sec.contains("vim-minimal"), "{out}");
        assert!(!auto.contains("expat") && !auto.contains("vim-minimal"), "{out}");
    }

    #[test]
    fn size_and_empty_dir() {
        let d = std::env::temp_dir().join(format!("cockpit-mt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), vec![0u8; 1000]).unwrap();
        std::fs::write(d.join("g"), vec![0u8; 24]).unwrap();
        std::os::unix::fs::symlink("/etc", d.join("link")).unwrap();
        assert_eq!(size_of(&d), 1024);
        empty_dir(&d).unwrap();
        assert!(d.exists());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        assert!(Path::new("/etc/hostname").exists() || Path::new("/etc").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn docker(args: &[&str]) -> std::process::Output {
        std::process::Command::new("docker").args(args).output().expect("docker")
    }

    fn redis_cli(container: &str, pass: &str, args: &[&str]) -> String {
        let env = format!("REDISCLI_AUTH={pass}");
        let mut a = vec!["exec", "-e", env.as_str(), container, "redis-cli", "--no-auth-warning"];
        a.extend_from_slice(args);
        String::from_utf8_lossy(&docker(&a).stdout).to_string()
    }

    /// Moves real data between two throwaway Redis 7.4 servers the way the migration does (SHUTDOWN SAVE, copy
    /// the RDB, start, compare keyspace). `cargo test -p cockpit-agent redis_rdb_move_live -- --ignored`
    #[test]
    #[ignore]
    fn redis_rdb_move_live() {
        let pass = "nxtest-Pa55-word";
        let image = "redis:7.4.12-alpine";
        for c in ["nxtest-redis-old", "nxtest-redis-new"] {
            let _ = docker(&["rm", "-f", c]);
        }
        let _ = docker(&["volume", "rm", "-f", "nxtest-redis-data"]);
        let o = docker(&["run", "-d", "--name", "nxtest-redis-old", image, "redis-server", "--requirepass", pass, "--appendonly", "yes"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        std::thread::sleep(std::time::Duration::from_secs(2));
        for db in ["0", "1"] {
            for i in 0..300 {
                redis_cli("nxtest-redis-old", pass, &["-n", db, "SET", &format!("k{i}"), "v"]);
            }
        }
        redis_cli("nxtest-redis-old", pass, &["-n", "0", "SET", "ttl", "x", "EX", "3600"]);
        let before = m::parse_keyspace(&redis_cli("nxtest-redis-old", pass, &["INFO", "keyspace"]));
        assert_eq!(before.get("db0"), Some(&301));
        redis_cli("nxtest-redis-old", pass, &["SHUTDOWN", "SAVE"]);
        std::thread::sleep(std::time::Duration::from_secs(1));
        let tmp = std::env::temp_dir().join(format!("nxtest-dump-{}.rdb", std::process::id()));
        let o = docker(&["cp", "nxtest-redis-old:/data/dump.rdb", &tmp.to_string_lossy()]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let o = docker(&["create", "--name", "nxtest-redis-new", "-v", "nxtest-redis-data:/data", image, "redis-server", "--requirepass", pass, "--appendonly", "no"]);
        assert!(o.status.success());
        assert!(docker(&["cp", &tmp.to_string_lossy(), "nxtest-redis-new:/data/dump.rdb"]).status.success());
        assert!(docker(&["start", "nxtest-redis-new"]).status.success());
        std::thread::sleep(std::time::Duration::from_secs(2));
        let after = m::parse_keyspace(&redis_cli("nxtest-redis-new", pass, &["INFO", "keyspace"]));
        let ok = m::keyspace_ok(&before, &after);
        // AOF back on, live
        redis_cli("nxtest-redis-new", pass, &["CONFIG", "SET", "appendonly", "yes"]);
        std::thread::sleep(std::time::Duration::from_secs(2));
        let pers = redis_cli("nxtest-redis-new", pass, &["INFO", "persistence"]);
        for c in ["nxtest-redis-old", "nxtest-redis-new"] {
            let _ = docker(&["rm", "-f", c]);
        }
        let _ = docker(&["volume", "rm", "-f", "nxtest-redis-data"]);
        let _ = std::fs::remove_file(&tmp);
        assert!(ok.is_ok(), "{ok:?} {before:?} {after:?}");
        assert_eq!(after.get("db1"), Some(&300));
        assert!(pers.contains("aof_enabled:1"), "{pers}");
    }
}
