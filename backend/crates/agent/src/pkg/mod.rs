//! Package managers behind one interface: apt (Debian/Ubuntu), dnf (RHEL family), pacman (Arch), chosen by the
//! platform of this host (`sys::platform()`, docs/PLATFORMS.md). Command lines come from
//! `Platform::pkg_commands()`; the parsers of each tool live in `apt.rs`, `dnf.rs`, `pacman.rs` (pure, unit tested
//! with real outputs).
//!
//! Contract for the other modules:
//! - `pkg::installed(name)`: the installed version of one package (None: not installed).
//! - `pkg::install(names, log)`: queue behind `LOCK`, keep the mail server / Redis / Docker running
//!   (`hold_services(true)`), install. No metadata refresh (call `refresh` first when the caller always did).
//! - `pkg::hold_services(keep_docker)`: a guard that keeps package scripts from restarting the mail server, Redis
//!   and (with `keep_docker`) Docker while it lives. Debian: /usr/sbin/policy-rc.d (as before the port); RHEL:
//!   `systemctl mask --runtime` of those units (RPM scriptlets cannot restart a masked unit); Arch: nothing (pacman
//!   never restarts services).
//! - Multi-step jobs take `LOCK` themselves and use the `*_locked` functions (the lock is not reentrant).
pub mod apt;
pub mod dnf;
pub mod pacman;

use crate::cmd::{cmd, Run};
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::platform::{PkgCommands, PkgMgr, Platform};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tokio::sync::Mutex;

/// One package job of the panel at a time (the tools have their own locks; this one queues the panel's jobs instead
/// of failing on them).
pub static LOCK: Mutex<()> = Mutex::const_new(());

/// installed version and candidate (newest available) of a package
pub type Policy = HashMap<String, (Option<String>, Option<String>)>;

fn host() -> &'static Platform {
    crate::sys::platform()
}

pub fn mgr() -> PkgMgr {
    host().pkg()
}

// ------------------------------------------------------------------ argv builders (pure)

fn join(c: &PkgCommands, action: &[&str], names: &[String]) -> Vec<String> {
    c.base.iter().chain(action.iter()).map(|s| s.to_string()).chain(names.iter().cloned()).collect()
}

fn owned<S: AsRef<str>>(names: &[S]) -> Vec<String> {
    names.iter().map(|s| s.as_ref().to_string()).collect()
}

/// `install` (pacman: `-Syu --needed`, Arch does not support partial upgrades).
pub fn install_argv<S: AsRef<str>>(p: &Platform, names: &[S]) -> Vec<String> {
    let c = p.pkg_commands();
    join(&c, c.install, &owned(names))
}

/// Upgrade the named packages (pacman: the whole system, `-Syu`, the names are not needed).
pub fn upgrade_argv<S: AsRef<str>>(p: &Platform, names: &[S]) -> Vec<String> {
    let c = p.pkg_commands();
    match p.pkg() {
        PkgMgr::Pacman => join(&c, c.upgrade_all, &[]),
        _ => join(&c, c.upgrade_pkgs, &owned(names)),
    }
}

/// Upgrade everything.
pub fn upgrade_all_argv(p: &Platform) -> Vec<String> {
    let c = p.pkg_commands();
    join(&c, c.upgrade_all, &[])
}

/// Remove, keeping configuration, data and dependencies.
pub fn remove_argv<S: AsRef<str>>(p: &Platform, names: &[S]) -> Vec<String> {
    let c = p.pkg_commands();
    join(&c, c.remove, &owned(names))
}

/// Refresh the metadata (None on Arch: `-Syu` does it with the install).
pub fn refresh_argv(p: &Platform) -> Option<Vec<String>> {
    let c = p.pkg_commands();
    c.refresh.map(|r| join(&c, r, &[]))
}

/// A full argv of the platform's tool, with its environment (DEBIAN_FRONTEND, NEEDRESTART_* on Debian) and the
/// one-hour limit of package jobs.
pub fn command(p: &Platform, argv: &[String]) -> Run {
    let c = p.pkg_commands();
    let mut r = cmd(&argv[0]);
    for (k, v) in c.env {
        r = r.env(k, v);
    }
    r.args(&argv[1..]).timeout(3600)
}

/// The tool with its fixed options followed by `args` (Debian: what `services::apt_pub(args)` ran before the port).
pub fn run(args: &[&str]) -> Run {
    let c = host().pkg_commands();
    command(host(), &join(&c, args, &[]))
}

// ------------------------------------------------------------------ jobs

/// Refresh the package metadata (apt-get update, dnf makecache). Caller holds `LOCK`.
pub async fn refresh_locked(log: &Log) -> R<()> {
    match refresh_argv(host()) {
        Some(a) => command(host(), &a).stream_ok(log).await,
        None => Ok(()),
    }
}

/// `refresh_locked` behind `LOCK` (contract for the other modules).
#[allow(dead_code)]
pub async fn refresh(log: &Log) -> R<()> {
    let _g = LOCK.lock().await;
    refresh_locked(log).await
}

/// Install packages. Caller holds `LOCK` (and decides about `hold_services`).
pub async fn install_locked<S: AsRef<str>>(names: &[S], log: &Log) -> R<()> {
    if names.is_empty() {
        return Ok(());
    }
    command(host(), &install_argv(host(), names)).stream_ok(log).await
}

/// Install packages: queued behind `LOCK`, the mail server, Redis and Docker keep running (contract for the other
/// modules).
#[allow(dead_code)]
pub async fn install<S: AsRef<str>>(names: &[S], log: &Log) -> R<()> {
    let _g = LOCK.lock().await;
    let _hold = hold_services(true);
    install_locked(names, log).await
}

/// Upgrade the named packages. Caller holds `LOCK`.
pub async fn upgrade_locked<S: AsRef<str>>(names: &[S], log: &Log) -> R<()> {
    command(host(), &upgrade_argv(host(), names)).stream_ok(log).await
}

/// Upgrade everything. Caller holds `LOCK`.
pub async fn upgrade_all_locked(log: &Log) -> R<()> {
    command(host(), &upgrade_all_argv(host())).stream_ok(log).await
}

/// Remove packages (never purge, never their dependencies). Caller holds `LOCK`.
pub async fn remove_locked<S: AsRef<str>>(names: &[S], log: &Log) -> R<()> {
    command(host(), &remove_argv(host(), names)).stream_ok(log).await
}

// ------------------------------------------------------------------ queries

/// Installed versions of the named packages (the ones that are not installed are missing from the map).
pub async fn installed_versions<S: AsRef<str>>(names: &[S]) -> HashMap<String, String> {
    if names.is_empty() {
        return HashMap::new();
    }
    let c = host().pkg_commands();
    let mut q = cmd(c.query_installed[0]).args(&c.query_installed[1..]);
    for n in names {
        q = q.arg(n.as_ref());
    }
    // exit 1 when some packages are unknown: the known ones are still printed
    let out = q.timeout(60).output().await.map(|o| o.stdout).unwrap_or_default();
    match mgr() {
        PkgMgr::Apt => apt::parse_dpkg(&out),
        PkgMgr::Dnf => dnf::parse_rpm_q(&out),
        PkgMgr::Pacman => pacman::parse_q(&out),
    }
}

/// The installed version of one package (None: not installed).
pub async fn installed(name: &str) -> Option<String> {
    installed_versions(&[name]).await.remove(name)
}

/// Installed version and candidate of each named package. A candidate that differs from the installed version is
/// an upgrade (dnf and pacman: only real upgrades are reported, never an older repository version).
pub async fn policy<S: AsRef<str>>(names: &[S]) -> Policy {
    let names = owned(names);
    if names.is_empty() {
        return Policy::new();
    }
    match mgr() {
        PkgMgr::Apt => {
            let out = cmd("apt-cache").arg("policy").args(&names).timeout(120).output().await.map(|o| o.stdout).unwrap_or_default();
            apt::parse_policy(&out)
        }
        PkgMgr::Dnf => {
            let inst = installed_versions(&names).await;
            let c = host().pkg_commands();
            let latest = cmd(c.query_candidate[0]).args(&c.query_candidate[1..]).args(&names).timeout(300).output().await.map(|o| dnf::parse_repoquery(&o.stdout)).unwrap_or_default();
            let upgrades = cmd("dnf").args(dnf::REPOQUERY_UPGRADES).args(&names).timeout(300).output().await.map(|o| dnf::parse_repoquery(&o.stdout)).unwrap_or_default();
            dnf::merge_policy(&names, &inst, &latest, &upgrades)
        }
        PkgMgr::Pacman => {
            let inst = installed_versions(&names).await;
            let si = cmd("pacman").arg("-Si").args(&names).timeout(120).output().await.map(|o| pacman::parse_si(&o.stdout)).unwrap_or_default();
            // a fresh temporary database, the real one stays as it is (no partial upgrades)
            let upd = cmd("checkupdates").timeout(300).output().await.map(|o| pacman::parse_checkupdates(&o.stdout)).unwrap_or_default();
            pacman::merge_policy(&names, &inst, &si, &upd)
        }
    }
}

/// Packages held back from upgrades (apt-mark hold, dnf versionlock; Arch: none).
pub async fn held() -> HashSet<String> {
    let Some(l) = host().pkg_commands().list_held else { return HashSet::new() };
    let out = cmd(l[0]).args(&l[1..]).timeout(60).output().await;
    let Ok(o) = out else { return HashSet::new() };
    match mgr() {
        PkgMgr::Apt => o.stdout.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(),
        PkgMgr::Dnf => dnf::parse_versionlock(&o.stdout),
        PkgMgr::Pacman => HashSet::new(),
    }
}

/// Hold / release one package (Err on Arch: no holds there).
pub async fn set_hold(name: &str, hold: bool) -> R<()> {
    let c = host().pkg_commands();
    let argv = if hold { c.hold } else { c.unhold };
    let Some(a) = argv else { return Err("This platform has no package holds.".into()) };
    cmd(a[0]).args(&a[1..]).arg(name).timeout(120).ok().await.map(|_| ())
}

/// Number of pending upgrades (apt-get -s upgrade, dnf check-update, checkupdates).
pub async fn pending_count() -> usize {
    match mgr() {
        PkgMgr::Apt => {
            let o = cmd("apt-get").args(["-s", "upgrade"]).env("DEBIAN_FRONTEND", "noninteractive").output().await;
            o.map(|o| o.stdout.lines().filter(|l| l.starts_with("Inst ")).count()).unwrap_or(0)
        }
        // exit 100: updates available
        PkgMgr::Dnf => cmd("dnf").args(["-q", "check-update"]).timeout(600).output().await.map(|o| dnf::parse_check_update(&o.stdout).len()).unwrap_or(0),
        PkgMgr::Pacman => cmd("checkupdates").timeout(600).output().await.map(|o| pacman::parse_checkupdates(&o.stdout).len()).unwrap_or(0),
    }
}

/// A reboot is needed to finish updates, and why (packages). Debian: /var/run/reboot-required(.pkgs); RHEL:
/// `dnf needs-restarting -r` (exit 1); Arch: the running kernel's modules are gone.
pub async fn reboot_required() -> (bool, Vec<String>) {
    use cockpit_proto::platform::RebootProbe;
    match host().reboot_probe() {
        RebootProbe::File(f) => {
            let pkgs = apt::reboot_packages(&std::fs::read_to_string(format!("{f}.pkgs")).unwrap_or_default());
            (Path::new(&f).exists(), pkgs)
        }
        RebootProbe::NeedsRestarting => match cmd("dnf").args(["-q", "-C", "needs-restarting", "-r"]).timeout(120).output().await {
            Ok(o) => dnf::parse_needs_restarting(o.code, &o.stdout),
            Err(_) => (false, vec![]),
        },
        RebootProbe::KernelModules => {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
            let modules = std::fs::read_dir("/usr/lib/modules").map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect::<Vec<_>>()).unwrap_or_default();
            pacman::kernel_reboot(kernel.trim(), &modules)
        }
    }
}

/// A package job runs right now (ours or anyone's: apt/dpkg/unattended-upgrades, dnf/rpm/dnf-automatic, pacman).
pub fn busy() -> bool {
    let fam = mgr();
    if fam == PkgMgr::Pacman && pacman::LOCK_FILES.iter().any(|f| Path::new(f).exists()) {
        return true;
    }
    let Ok(rd) = std::fs::read_dir("/proc") else { return false };
    rd.flatten().any(|e| {
        if !e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) else { return false };
        let cmdline = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        match fam {
            PkgMgr::Apt => apt::is_apt_process(comm.trim(), &cmdline),
            PkgMgr::Dnf => dnf::is_dnf_process(comm.trim()),
            PkgMgr::Pacman => pacman::is_pacman_process(comm.trim()),
        }
    })
}

// ------------------------------------------------------------------ package cache (cleanup)

/// Bytes the cache cleanup frees (Debian: .deb files + partial/; RHEL: downloaded .rpm files; Arch: all but the
/// newest version of each package, as `paccache -rk1` removes).
pub async fn cache_bytes() -> u64 {
    match mgr() {
        PkgMgr::Apt => apt::cache_bytes(),
        PkgMgr::Dnf => dnf::cache_bytes(Path::new(host().pkg_commands().cache_dir)),
        PkgMgr::Pacman => match cmd("paccache").args(["-dk1"]).timeout(120).output().await {
            Ok(o) => pacman::parse_paccache_saved(&o.stdout).unwrap_or(0),
            Err(_) => 0,
        },
    }
}

/// `apt-get clean`, `dnf clean packages`, `paccache -rk1`. Caller holds `LOCK`.
pub async fn clean_cache_locked() -> R<()> {
    let c = host().pkg_commands().clean;
    cmd(c[0]).args(&c[1..]).timeout(300).ok().await.map(|_| ())
}

/// The cleanup command as shown to the admin.
pub fn clean_command(p: &Platform) -> String {
    p.pkg_commands().clean.join(" ")
}

// ------------------------------------------------------------------ service hold

/// Mail server, Redis (rspamd's) and, with `keep_docker`, Docker: units package scripts must leave alone.
pub fn held_logical(keep_docker: bool) -> Vec<&'static str> {
    let mut v = vec!["postfix", "dovecot", "rspamd", "redis-server"];
    if keep_docker {
        v.extend(["docker", "containerd"]);
    }
    v
}

const POLICY_RC: &str = "/usr/sbin/policy-rc.d";

/// Debian's policy-rc.d while services are held (byte-for-byte what services.rs wrote before the port).
pub fn policy_rc_hold(keep_docker: bool) -> String {
    let docker = if keep_docker { "|docker|containerd" } else { "" };
    format!("#!/bin/sh\n# Neximus Cockpit: leave these services alone during this apt run\ncase \"$1\" in postfix|postfix@*|dovecot|rspamd|redis-server{docker}) exit 101 ;; esac\nexit 0\n")
}

/// Keeps package scripts from restarting the held services while it lives (see the module text).
pub struct ServiceHold(HoldKind);

enum HoldKind {
    None,
    PolicyRc,
    Masked(Vec<String>),
}

/// Units this process masked (`Masked` holds), so a hold inside a hold is a no-op as on Debian.
static MASKED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

pub fn hold_services(keep_docker: bool) -> ServiceHold {
    match mgr() {
        PkgMgr::Apt => {
            if Path::new(POLICY_RC).exists() {
                return ServiceHold(HoldKind::None);
            }
            let ok = crate::fsx::write_atomic(Path::new(POLICY_RC), policy_rc_hold(keep_docker).as_bytes(), 0o755, Some((0, 0))).is_ok();
            ServiceHold(if ok { HoldKind::PolicyRc } else { HoldKind::None })
        }
        PkgMgr::Dnf => {
            let Ok(mut active) = MASKED.lock() else { return ServiceHold(HoldKind::None) };
            if *active {
                return ServiceHold(HoldKind::None);
            }
            release_stale_masks();
            let units: Vec<String> = held_logical(keep_docker).into_iter().map(crate::sys::unit).collect();
            let masked = dnf::mask_runtime(&units);
            if masked.is_empty() {
                return ServiceHold(HoldKind::None);
            }
            *active = true;
            ServiceHold(HoldKind::Masked(masked))
        }
        PkgMgr::Pacman => ServiceHold(HoldKind::None),
    }
}

impl Drop for ServiceHold {
    fn drop(&mut self) {
        match &self.0 {
            HoldKind::None => {}
            HoldKind::PolicyRc => {
                let _ = std::fs::remove_file(POLICY_RC);
            }
            HoldKind::Masked(units) => {
                dnf::unmask_runtime(units);
                if let Ok(mut a) = MASKED.lock() {
                    *a = false;
                }
            }
        }
    }
}

/// Runtime masks left by an agent that died during a package job (they would last until the next reboot).
/// Called before every new hold; harmless when there are none.
pub fn release_stale_masks() {
    dnf::release_stale();
}

/// Keeps freshly installed services from starting (and failing on a busy port) during an install. Debian only:
/// RPM and pacman never start what they install.
pub struct NoAutostart(bool);

pub fn no_autostart() -> NoAutostart {
    if mgr() != PkgMgr::Apt || Path::new(POLICY_RC).exists() {
        return NoAutostart(false);
    }
    let ok = crate::fsx::write_atomic(Path::new(POLICY_RC), b"#!/bin/sh\n# Neximus Cockpit: no service starts during package installs\nexit 101\n", 0o755, Some((0, 0))).is_ok();
    NoAutostart(ok)
}

impl Drop for NoAutostart {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::fs::remove_file(POLICY_RC);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cockpit_proto::platform::{detect, Family};

    fn p(os: &str) -> Platform {
        detect(os).unwrap()
    }
    fn rocky9() -> Platform {
        p("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\nPLATFORM_ID=\"platform:el9\"\n")
    }
    fn arch() -> Platform {
        p("ID=arch\n")
    }

    #[test]
    fn debian_argv_is_what_services_rs_ran() {
        let d = Platform::generic(Family::Debian);
        let base = [
            "apt-get",
            "-y",
            "-q",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "-o",
            "DPkg::Lock::Timeout=600",
            "-o",
            "Acquire::http::Timeout=30",
            "-o",
            "Acquire::https::Timeout=30",
        ];
        let with = |extra: &[&str]| base.iter().chain(extra).map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(install_argv(&d, &["nginx"]), with(&["install", "nginx"]));
        assert_eq!(upgrade_argv(&d, &["nginx", "nginx-module"]), with(&["install", "--only-upgrade", "nginx", "nginx-module"]));
        assert_eq!(remove_argv(&d, &["pure-ftpd"]), with(&["remove", "pure-ftpd"]));
        assert_eq!(refresh_argv(&d), Some(with(&["update"])));
        assert_eq!(upgrade_all_argv(&d), with(&["upgrade"]));
        assert_eq!(d.pkg_commands().env, &[("DEBIAN_FRONTEND", "noninteractive"), ("NEEDRESTART_MODE", "l"), ("NEEDRESTART_SUSPEND", "1")]);
        assert_eq!(clean_command(&d), "apt-get clean");
    }

    #[test]
    fn dnf_argv() {
        let r = rocky9();
        let base = ["dnf", "-y", "--setopt=timeout=30", "--setopt=retries=3"];
        let with = |extra: &[&str]| base.iter().chain(extra).map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(install_argv(&r, &["nginx"]), with(&["install", "nginx"]));
        assert_eq!(upgrade_argv(&r, &["nginx"]), with(&["upgrade", "nginx"]));
        assert_eq!(remove_argv(&r, &["pure-ftpd"]), with(&["--setopt=clean_requirements_on_remove=False", "remove", "pure-ftpd"]));
        assert_eq!(refresh_argv(&r), Some(with(&["-q", "makecache"])));
        assert_eq!(clean_command(&r), "dnf clean packages");
    }

    #[test]
    fn pacman_argv_never_partial() {
        let a = arch();
        assert_eq!(install_argv(&a, &["nginx"]), vec!["pacman", "--noconfirm", "-Syu", "--needed", "nginx"]);
        // an upgrade of one component is a full system upgrade
        assert_eq!(upgrade_argv(&a, &["nginx"]), vec!["pacman", "--noconfirm", "-Syu"]);
        assert_eq!(remove_argv(&a, &["nginx"]), vec!["pacman", "--noconfirm", "-R", "nginx"]);
        assert_eq!(refresh_argv(&a), None);
        assert_eq!(clean_command(&a), "paccache -rk1");
    }

    #[test]
    fn policy_rc_text_unchanged() {
        assert_eq!(
            policy_rc_hold(true),
            "#!/bin/sh\n# Neximus Cockpit: leave these services alone during this apt run\ncase \"$1\" in postfix|postfix@*|dovecot|rspamd|redis-server|docker|containerd) exit 101 ;; esac\nexit 0\n"
        );
        assert!(!policy_rc_hold(false).contains("docker"));
        assert_eq!(held_logical(false), vec!["postfix", "dovecot", "rspamd", "redis-server"]);
        // the RHEL units of the held services
        let r = rocky9();
        let units: Vec<String> = held_logical(true).into_iter().filter_map(|l| r.unit(l)).collect();
        assert_eq!(units, vec!["postfix", "dovecot", "rspamd", "redis", "docker", "containerd"]);
    }
}
