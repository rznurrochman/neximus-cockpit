//! pacman (Arch Linux): output parsers. Arch is rolling and does not support partial upgrades, so every install is
//! `pacman -Syu --needed` and updates are checked with `checkupdates` (pacman-contrib, a temporary database copy;
//! it needs `fakeroot`) and `arch-audit` (security advisories). Fixtures in ./fixtures are real outputs.
use std::collections::HashMap;

pub const LOCK_FILES: &[&str] = &["/var/lib/pacman/db.lck"];

/// `pacman -Q <names>` → name → version ("error: package 'x' was not found" goes to stderr).
pub fn parse_q(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (n, v) = (w.next()?, w.next()?);
            (w.next().is_none() && !n.ends_with(':')).then(|| (n.to_string(), v.to_string()))
        })
        .collect()
}

/// `pacman -Si <names>` (the local sync database) → name → version.
pub fn parse_si(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut name: Option<String> = None;
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        match k.trim() {
            "Name" => name = Some(v.trim().to_string()),
            "Version" => {
                if let Some(n) = name.take() {
                    out.entry(n).or_insert_with(|| v.trim().to_string());
                }
            }
            _ => {}
        }
    }
    out
}

/// `checkupdates` (exit 0: updates, 2: none, 1: error) → name → (installed, new): "bash 5.2.0-1 -> 5.3.20-1".
pub fn parse_checkupdates(text: &str) -> HashMap<String, (String, String)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 4 && w[2] == "->").then(|| (w[0].to_string(), (w[1].to_string(), w[3].to_string())))
        })
        .collect()
}

/// (installed, candidate) per name: the checkupdates version when there is one, else the installed version, else
/// the sync database's (not installed).
pub fn merge_policy(names: &[String], inst: &HashMap<String, String>, si: &HashMap<String, String>, upd: &HashMap<String, (String, String)>) -> super::Policy {
    let mut out = super::Policy::new();
    for n in names {
        let i = inst.get(n).cloned();
        let c = upd.get(n).map(|u| u.1.clone()).or_else(|| i.clone()).or_else(|| si.get(n).cloned());
        if i.is_some() || c.is_some() {
            out.insert(n.clone(), (i, c));
        }
    }
    out
}

/// `arch-audit -u` (or `-u -f %n`, `-uq`): the packages with a fixed security issue waiting for an upgrade.
/// "bash is affected by … Critical risk! Update to at least 4.3.027-1!" / "bash>=4.3.027-1" / "bash".
pub fn parse_arch_audit(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let w = l.split_whitespace().next()?;
            let name = w.split(['>', '<', '=']).next()?;
            (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.+@".contains(c))).then(|| name.to_string())
        })
        .collect();
    out.dedup();
    out
}

/// `paccache -dk1`: "==> finished dry run: 2 candidates (disk space saved: 3.81 MiB)" → bytes; None when nothing
/// would be removed.
pub fn parse_paccache_saved(text: &str) -> Option<u64> {
    let rest = text.split("disk space saved:").nth(1)?;
    let rest = rest.trim().trim_end_matches(')');
    let mut w = rest.split_whitespace();
    let n: f64 = w.next()?.parse().ok()?;
    let mult = match w.next()?.trim_end_matches(')') {
        "B" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0_f64.powi(4),
        _ => return None,
    };
    Some((n * mult) as u64)
}

/// The running kernel's modules directory is gone: the kernel was upgraded, a reboot finishes it.
pub fn kernel_reboot(running: &str, modules: &[String]) -> (bool, Vec<String>) {
    if running.is_empty() || modules.is_empty() {
        return (false, vec![]);
    }
    if modules.iter().any(|m| m == running) {
        (false, vec![])
    } else {
        (true, vec!["linux".into()])
    }
}

pub fn is_pacman_process(comm: &str) -> bool {
    ["pacman", "paccache"].contains(&comm)
}

/// Arch has no versioned PHP packages: the slot ("current" = php, "legacy" = php-legacy) whose repository version
/// is `version` (x.y), from `pacman -Si php php-legacy`.
pub fn php_slot_for(version: &str, si: &HashMap<String, String>) -> Option<&'static str> {
    let xy = |v: &str| v.split('.').take(2).collect::<Vec<_>>().join(".");
    [("php", "current"), ("php-legacy", "legacy")].into_iter().find(|(p, _)| si.get(*p).is_some_and(|v| xy(v) == version)).map(|(_, s)| s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q_and_si() {
        let q = parse_q(include_str!("fixtures/arch-pacman-Q.txt"));
        assert_eq!(q.get("bash").map(String::as_str), Some("5.3.20-1"));
        assert_eq!(q.get("pacman").map(String::as_str), Some("7.1.0.r9.g54d9411-4"));
        assert_eq!(q.len(), 2);
        assert!(parse_q("error: package 'nope' was not found\n").is_empty());
        let si = parse_si(include_str!("fixtures/arch-pacman-Si.txt"));
        assert_eq!(si.get("php").map(String::as_str), Some("8.5.13-1"));
        assert_eq!(si.get("php-legacy").map(String::as_str), Some("8.3.37-1"));
        assert_eq!(php_slot_for("8.3", &si), Some("legacy"));
        assert_eq!(php_slot_for("8.5", &si), Some("current"));
        assert_eq!(php_slot_for("7.4", &si), None);
    }

    #[test]
    fn checkupdates_and_policy() {
        let u = parse_checkupdates(include_str!("fixtures/arch-checkupdates.txt"));
        assert_eq!(u["bash"], ("2.9.0-1".to_string(), "5.3.20-1".to_string()));
        assert_eq!(u.len(), 2);
        assert!(parse_checkupdates("==> ERROR: Cannot find the fakeroot binary\n").is_empty());
        let inst: HashMap<String, String> = [("bash".to_string(), "2.9.0-1".to_string()), ("pacman".into(), "7.1.0-4".into())].into();
        let si: HashMap<String, String> = [("nginx".to_string(), "1.28.0-1".to_string()), ("pacman".into(), "7.0.0-1".into())].into();
        let names: Vec<String> = ["bash", "nginx", "pacman", "nope"].iter().map(|s| s.to_string()).collect();
        let p = merge_policy(&names, &inst, &si, &u);
        assert_eq!(p["bash"], (Some("2.9.0-1".into()), Some("5.3.20-1".into())));
        assert_eq!(p["nginx"], (None, Some("1.28.0-1".into())));
        // a stale sync database never makes an installed package "upgradable"
        assert_eq!(p["pacman"], (Some("7.1.0-4".into()), Some("7.1.0-4".into())));
        assert!(!p.contains_key("nope"));
    }

    #[test]
    fn arch_audit_formats() {
        assert_eq!(parse_arch_audit(include_str!("fixtures/arch-audit-u.txt")), vec!["bash", "libxml2"]);
        assert_eq!(parse_arch_audit("bash>=4.3.027-1\nlibxml2>=2.14.4-1\n"), vec!["bash", "libxml2"]);
        assert_eq!(parse_arch_audit("bash\nlibxml2\n"), vec!["bash", "libxml2"]);
        assert!(parse_arch_audit("").is_empty());
    }

    #[test]
    fn paccache_and_kernel() {
        assert_eq!(parse_paccache_saved(include_str!("fixtures/arch-paccache-dk1.txt")), Some((3.81 * 1024.0 * 1024.0) as u64));
        assert_eq!(parse_paccache_saved(include_str!("fixtures/arch-paccache-dk1-none.txt")), None);
        let mods = vec!["6.12.10-arch1-1".to_string()];
        assert_eq!(kernel_reboot("6.12.10-arch1-1", &mods), (false, vec![]));
        assert_eq!(kernel_reboot("6.12.9-arch1-1", &mods), (true, vec!["linux".to_string()]));
        // a container without /usr/lib/modules: unknown, no reboot
        assert_eq!(kernel_reboot("6.12.9-arch1-1", &[]), (false, vec![]));
        assert!(is_pacman_process("pacman") && !is_pacman_process("bash"));
    }
}
