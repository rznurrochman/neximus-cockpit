//! dnf / rpm (Rocky, AlmaLinux, RHEL, CentOS Stream 8-10; dnf 4 on all of them): output parsers, repository
//! setup, runtime masking of held services. Fixtures in ./fixtures are real outputs (rockylinux 8/9, almalinux 10).
use crate::cmd::{cmd, PATH};
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::platform::{CrbTool, Platform};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// `dnf -q repoquery --upgrades`: the newest upgrade of each named installed package (nothing when up to date).
pub const REPOQUERY_UPGRADES: &[&str] = &["-q", "repoquery", "--upgrades", "--latest-limit", "1", "--qf", "%{name}\t%{evr}\n"];

/// "(none):5.1.8-9.el9" / "0:5.1.8" → "5.1.8-9.el9"; "1:3.5.9-1.el9_9" stays (the epoch matters).
pub fn norm_evr(v: &str) -> String {
    let v = v.trim();
    v.strip_prefix("(none):").or_else(|| v.strip_prefix("0:")).unwrap_or(v).to_string()
}

/// `rpm -q --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n' <names>` → name → version. "package X is not installed"
/// lines (exit 1) are skipped. Several installed versions (kernel): the last one printed.
pub fn parse_rpm_q(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(n, v)| !n.is_empty() && !v.trim().is_empty())
        .map(|(n, v)| (n.to_string(), norm_evr(v)))
        .collect()
}

/// `dnf -q repoquery --qf '%{name}\t%{evr}\n'` (dnf adds an empty line after each entry) → name → evr. The first
/// line of a name wins (one per architecture).
pub fn parse_repoquery(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (n, v) in text.lines().filter_map(|l| l.split_once('\t')) {
        if !n.is_empty() && !v.trim().is_empty() {
            out.entry(n.to_string()).or_insert_with(|| norm_evr(v));
        }
    }
    out
}

/// (installed, candidate) per name: the candidate is the upgrade when there is one, else the installed version,
/// else the newest repository version (not installed). Names dnf knows nothing about are left out.
pub fn merge_policy(names: &[String], inst: &HashMap<String, String>, latest: &HashMap<String, String>, upgrades: &HashMap<String, String>) -> super::Policy {
    let mut out = super::Policy::new();
    for n in names {
        let i = inst.get(n).cloned();
        let c = upgrades.get(n).cloned().or_else(|| i.clone()).or_else(|| latest.get(n).cloned());
        if i.is_some() || c.is_some() {
            out.insert(n.clone(), (i, c));
        }
    }
    out
}

/// One line of `dnf check-update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub name: String,
    pub arch: String,
    pub version: String,
    pub repo: String,
}

/// `dnf -q check-update` (exit 100 when there are updates): "name.arch  version  repo" columns. dnf wraps a long
/// name onto its own line, so the words are read three at a time; the "Obsoleting Packages" part is ignored.
pub fn parse_check_update(text: &str) -> Vec<Update> {
    let mut words = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with("Obsoleting") || t.starts_with("Security:") {
            break;
        }
        if t.starts_with("Last metadata") {
            continue;
        }
        words.extend(t.split_whitespace());
    }
    words
        .chunks(3)
        .filter(|c| c.len() == 3)
        .filter_map(|c| {
            let (name, arch) = c[0].rsplit_once('.')?;
            Some(Update { name: name.into(), arch: arch.into(), version: norm_evr(c[1]), repo: c[2].into() })
        })
        .collect()
}

const ARCHES: &[&str] = &["x86_64", "noarch", "i686", "aarch64", "ppc64le", "s390x", "src"];

/// "openssl-libs-1:3.0.7-27.el9.x86_64" → "openssl-libs" (also without the architecture).
pub fn nevra_name(nevra: &str) -> Option<String> {
    let s = match nevra.rsplit_once('.') {
        Some((rest, a)) if ARCHES.contains(&a) => rest,
        _ => nevra,
    };
    let mut parts = s.rsplitn(3, '-');
    let (_rel, _ver, name) = (parts.next()?, parts.next()?, parts.next()?);
    (!name.is_empty()).then(|| name.to_string())
}

/// `dnf -q updateinfo list --security`: "RLSA-2026:100679 Important/Sec. expat-2.5.0-9.el9_9.8.x86_64" → the
/// package names with a pending security advisory.
pub fn parse_updateinfo(text: &str) -> HashSet<String> {
    text.lines().filter(|l| l.split_whitespace().count() >= 2).filter_map(|l| l.split_whitespace().last().and_then(nevra_name)).collect()
}

/// `dnf needs-restarting -r`: exit 1 = reboot needed, the "  * name" lines say why. A missing plugin also exits 1
/// ("No such command: needs-restarting"), so the text must say a reboot is required; anything else is "unknown" = no.
pub fn parse_needs_restarting(code: i32, stdout: &str) -> (bool, Vec<String>) {
    if code != 1 || !stdout.contains("Reboot is required") {
        return (false, vec![]);
    }
    let pkgs = stdout.lines().filter_map(|l| l.trim_start().strip_prefix("* ")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    (true, pkgs)
}

/// `dnf -q versionlock list`: "bash-0:5.1.8-9.el9.*" → "bash" (exclusions "!…" are not holds).
pub fn parse_versionlock(text: &str) -> HashSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!') && !l.starts_with("Last metadata"))
        .filter_map(|l| nevra_name(l.trim_end_matches(".*")))
        .collect()
}

/// A process of a running package job. packagekitd is left out on purpose: when installed it runs all the time
/// and would postpone every automatic reboot.
pub fn is_dnf_process(comm: &str) -> bool {
    ["dnf", "dnf-3", "dnf5", "dnf-automatic", "yum", "rpm", "rpmdb"].contains(&comm)
}

/// Downloaded .rpm files under <cache>/<repo>/packages (what `dnf clean packages` frees).
pub fn cache_bytes(cache: &Path) -> u64 {
    let Ok(repos) = std::fs::read_dir(cache) else { return 0 };
    repos
        .flatten()
        .map(|r| {
            std::fs::read_dir(r.path().join("packages"))
                .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".rpm")).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum::<u64>())
                .unwrap_or(0)
        })
        .sum()
}

// ------------------------------------------------------------------ runtime masking (service hold)

/// Units masked by a hold, so a crashed agent's masks are released by the next hold (they live in /run).
fn marker() -> String {
    format!("/run/{}", cockpit_proto::paths::os_name("pkg-held-units"))
}

fn systemctl(args: &[&str]) -> Option<std::process::Output> {
    std::process::Command::new("systemctl").env_clear().env("PATH", PATH).env("LANG", "C.UTF-8").args(args).output().ok()
}

fn load_state(unit: &str) -> (String, String) {
    let o = systemctl(&["show", "--property=LoadState,UnitFileState", "--", unit]).map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let get = |k: &str| o.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
    (get("LoadState"), get("UnitFileState"))
}

/// `systemctl mask --runtime` for each existing, not already masked unit; the units that are masked now.
pub fn mask_runtime(units: &[String]) -> Vec<String> {
    let mut done = Vec::new();
    for u in units {
        let (load, file) = load_state(u);
        if load != "loaded" || file.starts_with("masked") {
            continue;
        }
        let ok = systemctl(&["mask", "--runtime", "--quiet", "--", u]).is_some_and(|o| o.status.success());
        if ok && load_state(u).0 == "masked" {
            done.push(u.clone());
        } else if ok {
            // an /etc unit file wins over a /run mask: nothing held, undo
            let _ = systemctl(&["unmask", "--runtime", "--quiet", "--", u]);
        }
    }
    if !done.is_empty() {
        let _ = std::fs::write(marker(), done.join("\n"));
    }
    done
}

pub fn unmask_runtime(units: &[String]) {
    if !units.is_empty() {
        let mut a = vec!["unmask", "--runtime", "--quiet", "--"];
        a.extend(units.iter().map(String::as_str));
        let _ = systemctl(&a);
    }
    let _ = std::fs::remove_file(marker());
}

/// Masks of a previous agent run (see `super::release_stale_masks`).
pub fn release_stale() {
    let Ok(text) = std::fs::read_to_string(marker()) else { return };
    let units: Vec<String> = text.lines().map(str::trim).filter(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))).map(str::to_string).collect();
    unmask_runtime(&units);
}

// ------------------------------------------------------------------ repositories (component installs)

async fn rpm_installed(name: &str) -> bool {
    cmd("rpm").args(["-q", "--quiet", name]).output().await.map(|o| o.ok()).unwrap_or(false)
}

/// EPEL and CRB / PowerTools (EPEL packages need it). RHEL proper: subscription-manager.
pub async fn ensure_epel(p: &Platform, log: &Log) -> R<()> {
    let repos = p.repos();
    if !rpm_installed("epel-release").await {
        if let Some(e) = &repos.epel {
            log.line("Enabling EPEL");
            super::command(p, &super::install_argv(p, &[e])).stream_ok(log).await?;
        }
    }
    match &repos.crb {
        Some((CrbTool::DnfConfigManager, id)) => cmd("dnf").args(["config-manager", "--set-enabled", id]).timeout(120).stream_ok(log).await?,
        Some((CrbTool::SubscriptionManager, id)) => cmd("subscription-manager")
            .args(["repos", "--enable", id])
            .timeout(300)
            .stream_ok(log)
            .await
            .map_err(|e| format!("{e} (RHEL needs a registered subscription for CodeReady Builder)"))?,
        None => {}
    }
    Ok(())
}

/// Remi (SCL PHP packages phpXY-php-*), after EPEL.
pub async fn ensure_remi(p: &Platform, log: &Log) -> R<()> {
    if rpm_installed("remi-release").await {
        return Ok(());
    }
    ensure_epel(p, log).await?;
    if let Some(r) = p.repos().remi {
        log.line("Enabling the Remi repository");
        super::command(p, &super::install_argv(p, &[r])).stream_ok(log).await?;
    }
    Ok(())
}

/// /etc/yum.repos.d/<id>.repo with one repository (kept when it exists).
pub fn ensure_repo_file(id: &str, name: &str, baseurl: &str, gpgkey: &str, module_hotfixes: bool) -> R<()> {
    let path = format!("/etc/yum.repos.d/{id}.repo");
    if Path::new(&path).exists() {
        return Ok(());
    }
    crate::fsx::write_str(&path, &cockpit_proto::platform::yum_repo_file(id, name, baseurl, gpgkey, module_hotfixes), 0o644)
}

/// `dnf config-manager --add-repo <url>` unless a repository file with that name exists.
pub async fn ensure_repo_url(url: &str, log: &Log) -> R<()> {
    let file = url.rsplit('/').next().unwrap_or("");
    if !file.is_empty() && Path::new(&format!("/etc/yum.repos.d/{file}")).exists() {
        return Ok(());
    }
    cmd("dnf").args(["config-manager", "--add-repo", url]).timeout(300).stream_ok(log).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpm_q_rocky9() {
        let m = parse_rpm_q(include_str!("fixtures/rocky9-rpm-q.txt"));
        assert_eq!(m.get("bash").map(String::as_str), Some("5.1.8-9.el9"));
        assert_eq!(m.get("openssl-libs").map(String::as_str), Some("1:3.5.9-1.el9_9"));
        assert!(!m.contains_key("nonexistent-pkg"));
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn repoquery_and_policy() {
        let latest = parse_repoquery(include_str!("fixtures/rocky8-repoquery.txt"));
        assert_eq!(latest.get("nginx").map(String::as_str), Some("1:1.14.1-9.module+el8.4.0+542+81547229"));
        let up = parse_repoquery(include_str!("fixtures/rocky8-repoquery-upgrades.txt"));
        assert_eq!(up.get("glibc").map(String::as_str), Some("2.28-251.el8_10.53"));
        let inst: HashMap<String, String> = [("bash".to_string(), "4.4.20-5.el8".to_string()), ("dnf".into(), "4.7.0-21.el8_10".into())].into();
        let names: Vec<String> = ["bash", "nginx", "dnf", "nope"].iter().map(|s| s.to_string()).collect();
        let p = merge_policy(&names, &inst, &latest, &up);
        assert_eq!(p["bash"], (Some("4.4.20-5.el8".into()), Some("4.4.20-6.el8_10".into())));
        assert_eq!(p["nginx"], (None, Some("1:1.14.1-9.module+el8.4.0+542+81547229".into())));
        // installed and up to date: no older repository version shown as a "candidate"
        assert_eq!(p["dnf"], (Some("4.7.0-21.el8_10".into()), Some("4.7.0-21.el8_10".into())));
        assert!(!p.contains_key("nope"));
    }

    #[test]
    fn check_update() {
        let u = parse_check_update(include_str!("fixtures/rocky9-check-update.txt"));
        assert_eq!(u.len(), 6);
        assert_eq!(u[0], Update { name: "expat".into(), arch: "x86_64".into(), version: "2.5.0-9.el9_9.8".into(), repo: "baseos".into() });
        assert_eq!(u[5].version, "2:8.2.2637-44.el9_9");
        assert_eq!(parse_check_update(include_str!("fixtures/rocky8-check-update.txt")).len(), 73);
        // dnf wraps long names onto their own line; obsoletes are not updates
        let wrapped = "\npython3-dnf-plugin-versionlock.noarch\n                         4.3.0-16.el9             baseos\nkernel.x86_64   5.14.0-570.el9   baseos\nObsoleting Packages\ngrub2-tools.x86_64  1:2.06-94.el9  baseos\n";
        let u = parse_check_update(wrapped);
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].name, "python3-dnf-plugin-versionlock");
        assert_eq!(u[1].name, "kernel");
        assert!(parse_check_update("").is_empty());
    }

    #[test]
    fn updateinfo_security() {
        let s = parse_updateinfo(include_str!("fixtures/rocky9-updateinfo-security.txt"));
        assert_eq!(s.len(), 6);
        assert!(s.contains("vim-minimal") && s.contains("python3-libs") && s.contains("expat"));
        let s = parse_updateinfo(include_str!("fixtures/alma10-updateinfo-security.txt"));
        assert!(s.contains("krb5-libs") && s.contains("vim-data"));
        let s8 = parse_updateinfo(include_str!("fixtures/rocky8-updateinfo-security.txt"));
        assert!(s8.contains("ca-certificates") && s8.contains("binutils"));
        assert_eq!(nevra_name("openssl-libs-1:3.0.7-27.el9.x86_64").as_deref(), Some("openssl-libs"));
        assert_eq!(nevra_name("nginx-1.26.2-1.el9.ngx").as_deref(), Some("nginx"));
        assert_eq!(nevra_name("x"), None);
    }

    #[test]
    fn needs_restarting() {
        assert_eq!(parse_needs_restarting(0, include_str!("fixtures/rocky9-needs-restarting-no.txt")), (false, vec![]));
        // rockylinux:8 after `dnf upgrade glibc`
        assert_eq!(parse_needs_restarting(1, include_str!("fixtures/rocky8-needs-restarting-yes.txt")), (true, vec!["glibc".to_string()]));
        // the plugin is missing: unknown, not "reboot now"
        assert_eq!(parse_needs_restarting(2, "No such command: needs-restarting."), (false, vec![]));
        // real rockylinux:8 output without dnf-plugins-core: exit 1 too
        let missing = "No such command: needs-restarting. Please use /usr/bin/dnf --help\nIt could be a DNF plugin command, try: \"dnf install 'dnf-command(needs-restarting)'\"\n";
        assert_eq!(parse_needs_restarting(1, missing), (false, vec![]));
    }

    #[test]
    fn versionlock_and_busy() {
        let h = parse_versionlock(include_str!("fixtures/rocky9-versionlock-list.txt"));
        assert_eq!(h, HashSet::from(["bash".to_string()]));
        assert!(parse_versionlock("nginx-1:1.26.2-1.el9.ngx.*\n!kernel-0:5.14.0-1.el9.*\n").contains("nginx"));
        assert_eq!(parse_versionlock("nginx-1:1.26.2-1.el9.ngx.*\n!kernel-0:5.14.0-1.el9.*\n").len(), 1);
        assert!(is_dnf_process("dnf") && is_dnf_process("dnf-automatic") && is_dnf_process("rpm"));
        assert!(!is_dnf_process("packagekitd") && !is_dnf_process("bash"));
    }

    #[test]
    fn evr_normalised() {
        assert_eq!(norm_evr("(none):5.1.8-9.el9"), "5.1.8-9.el9");
        assert_eq!(norm_evr("0:5.1.8-9.el9"), "5.1.8-9.el9");
        assert_eq!(norm_evr("2:1.20.1-32.el9"), "2:1.20.1-32.el9");
    }
}
