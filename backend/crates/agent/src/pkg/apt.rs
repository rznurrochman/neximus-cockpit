//! apt / dpkg (Debian, Ubuntu): output parsers and probes. The command lines are `Platform::pkg_commands()`.
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// `dpkg-query -W -f '${Package}\t${db:Status-Abbrev}\t${Version}\n'` → package → version (installed ones only).
/// The second letter of the status is the state: "ii" installed, "hi" installed and held (apt-mark hold), "rc"
/// removed with its configuration left, "un" unknown.
pub fn parse_dpkg(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 3 && f[1].as_bytes().get(1) == Some(&b'i') && !f[2].is_empty() {
            out.insert(f[0].split(':').next().unwrap_or(f[0]).to_string(), f[2].to_string());
        }
    }
    out
}

/// `apt-cache policy <pkgs>` → package → (installed, candidate); "(none)" becomes None.
pub fn parse_policy(text: &str) -> HashMap<String, (Option<String>, Option<String>)> {
    let mut out = HashMap::new();
    let mut cur: Option<String> = None;
    let val = |l: &str| {
        let v = l.split_once(':').map(|x| x.1.trim()).unwrap_or("");
        if v.is_empty() || v == "(none)" {
            None
        } else {
            Some(v.to_string())
        }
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

/// Processes that hold (or are about to take) the dpkg lock. `comm` is cut to 15 bytes, so the always-running
/// `unattended-upgrade-shutdown --wait-for-signal` helper (it only waits for a shutdown) shows up as
/// `unattended-upgr` like the real upgrade run: the command line tells them apart.
pub fn is_apt_process(comm: &str, cmdline: &[u8]) -> bool {
    const NAMES: &[&str] = &["apt", "apt-get", "dpkg", "unattended-upgr", "aptitude"];
    if !NAMES.contains(&comm) {
        return false;
    }
    if comm == "unattended-upgr" {
        return !cmdline.split(|b| *b == 0).any(|a| a.ends_with(b"unattended-upgrade-shutdown"));
    }
    true
}

/// /var/run/reboot-required.pkgs → the packages, once each, in order.
pub fn reboot_packages(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    text.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty() && seen.insert(l.clone())).collect()
}

fn size_of(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if !md.is_dir() {
        return md.len();
    }
    std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| size_of(&e.path())).sum()).unwrap_or(0)
}

/// .deb files in /var/cache/apt/archives plus partial/ (what `apt-get clean` frees).
pub fn cache_bytes() -> u64 {
    let dir = Path::new("/var/cache/apt/archives");
    let debs: u64 = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".deb")).map(|e| size_of(&e.path())).sum())
        .unwrap_or(0);
    debs + size_of(&dir.join("partial"))
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn held_package_is_installed() {
        // nginx held for ModSecurity (apt-mark hold): "hi"
        let d = parse_dpkg("nginx\thi \t1.30.8-1~jammy\nlibc6:amd64\tii \t2.35-0ubuntu3.8\n");
        assert_eq!(d.get("nginx").map(String::as_str), Some("1.30.8-1~jammy"));
        assert!(d.contains_key("libc6"));
    }

    #[test]
    fn shutdown_helper_is_not_busy() {
        assert!(!is_apt_process("unattended-upgr", b"/usr/bin/python3\0/usr/share/unattended-upgrades/unattended-upgrade-shutdown\0--wait-for-signal\0"));
        assert!(is_apt_process("unattended-upgr", b"/usr/bin/python3\0/usr/bin/unattended-upgrade\0"));
        assert!(is_apt_process("dpkg", b"/usr/bin/dpkg\0--configure\0-a\0"));
        assert!(is_apt_process("unattended-upgr", b""));
        assert!(!is_apt_process("bash", b"bash\0"));
    }

    #[test]
    fn reboot_package_list() {
        assert_eq!(reboot_packages("libc6\nlinux-image-6.8.0-90-generic\nlibc6\n\n"), vec!["libc6", "linux-image-6.8.0-90-generic"]);
    }
}
