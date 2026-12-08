//! Strict input checks, run by the API (to answer early) and again by the agent (the trust boundary). Everything
//! that reaches a file name, a config file or a command argument passes one of these.
use regex::Regex;
use std::sync::OnceLock;

pub type V = Result<(), String>;

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("valid regex"))
}

macro_rules! pattern {
    ($fn:ident, $pat:expr) => {
        fn $fn() -> &'static Regex {
            static C: OnceLock<Regex> = OnceLock::new();
            re(&C, $pat)
        }
    };
}

pattern!(re_username, r"^[a-z][a-z0-9_]{2,30}$");
pattern!(re_slug, r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$");
pattern!(re_label, r"^(?:\*|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$");
pattern!(re_dbname, r"^[A-Za-z][A-Za-z0-9_]{0,47}$");
pattern!(re_ftp, r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$");
pattern!(re_php, r"^[5-9]\.[0-9]$");
pattern!(re_email, r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$");
pattern!(re_cron_field, r"^[0-9A-Za-z*/,\-]+$");
pattern!(re_service, r"^[a-z0-9][a-z0-9@._-]{0,62}$");
pattern!(re_mode, r"^[0-7]{3,4}$");
pattern!(re_hash, r"^\$[0-9a-z]{1,2}\$[./A-Za-z0-9$]{8,120}$");

pub const RESERVED_USERNAMES: &[&str] = &[
    "root", "admin", "cockpit", "neximus", "www", "www_data", "nginx", "mysql", "postgres", "ftp", "daemon", "nobody", "system",
];

pub fn username(v: &str) -> V {
    if !re_username().is_match(v) {
        return Err("Username: 3-31 characters, lowercase letters, digits and _, starting with a letter.".into());
    }
    if RESERVED_USERNAMES.contains(&v) {
        return Err(format!("The username \"{v}\" is reserved."));
    }
    Ok(())
}

/// An owner as the agent sees it: a tenant username, or "root" for the admin's whole-server scope.
pub fn owner(v: &str) -> V {
    if v == "root" {
        return Ok(());
    }
    if !re_username().is_match(v) {
        return Err(format!("Invalid owner \"{v}\"."));
    }
    Ok(())
}

/// File manager owner: a tenant, "root", or "<tenant>:sites/<site>" — a website's folder (shared with collaborators,
/// phase 9): the agent confines every path to that folder and works as the tenant.
pub fn fs_owner(v: &str) -> V {
    match v.split_once(':') {
        Some((o, sub)) => {
            if o == "root" {
                return Err("Invalid owner.".into());
            }
            owner(o)?;
            let site = sub.strip_prefix("sites/").ok_or_else(|| format!("Invalid owner \"{v}\"."))?;
            slug(site)
        }
        None => owner(v),
    }
}

/// Names of sites, proxies, certificates, stacks: they become file names.
pub fn slug(v: &str) -> V {
    if !re_slug().is_match(v) {
        return Err("Name: 1-50 characters, lowercase letters, digits and -, not starting or ending with -.".into());
    }
    Ok(())
}

pub fn domain(v: &str) -> V {
    let v = v.trim_end_matches('.');
    if v.is_empty() || v.len() > 253 || !v.contains('.') {
        return Err(format!("\"{v}\" is not a domain name."));
    }
    for (i, label) in v.split('.').enumerate() {
        if !re_label().is_match(label) || (label == "*" && i != 0) {
            return Err(format!("\"{v}\" is not a domain name."));
        }
    }
    if v.rsplit('.').next().is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit())) {
        return Err(format!("\"{v}\" is an IP address, not a domain name."));
    }
    Ok(())
}

pub fn domains(list: &[String]) -> V {
    if list.is_empty() {
        return Err("Add at least one domain.".into());
    }
    if list.len() > 100 {
        return Err("At most 100 domains.".into());
    }
    for d in list {
        domain(d)?;
    }
    Ok(())
}

pub fn db_name(v: &str) -> V {
    if !re_dbname().is_match(v) {
        return Err("Database names: 1-48 characters, letters, digits and _, starting with a letter.".into());
    }
    Ok(())
}

pub fn ftp_login(v: &str) -> V {
    if !re_ftp().is_match(v) {
        return Err("FTP login: 3-32 characters, letters, digits, . _ and -.".into());
    }
    Ok(())
}

pub fn crypt_hash(v: &str) -> V {
    if !re_hash().is_match(v) {
        return Err("Not a crypt(3) password hash.".into());
    }
    Ok(())
}

pub fn php_version(v: &str) -> V {
    if !re_php().is_match(v) {
        return Err(format!("\"{v}\" is not a PHP version (like 8.3)."));
    }
    Ok(())
}

pub fn email(v: &str) -> V {
    if !re_email().is_match(v) || v.len() > 254 {
        return Err(format!("\"{v}\" is not an email address."));
    }
    Ok(())
}

pub fn service(v: &str) -> V {
    if !re_service().is_match(v) {
        return Err(format!("\"{v}\" is not a service name."));
    }
    Ok(())
}

pub fn file_mode(v: &str) -> V {
    if !re_mode().is_match(v) {
        return Err("Mode: octal like 644 or 0755.".into());
    }
    Ok(())
}

pub fn password(v: &str) -> V {
    if v.len() < 8 || v.len() > 128 {
        return Err("Passwords need 8-128 characters.".into());
    }
    if v.chars().any(|c| c.is_control()) {
        return Err("Passwords cannot contain control characters.".into());
    }
    Ok(())
}

/// A path relative to an owner's root: no absolute paths, no "..", no NUL, no control characters.
/// "" and "." mean the root itself.
pub fn rel_path(v: &str) -> V {
    if v.len() > 4096 || v.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("Invalid path.".into());
    }
    if v.split('/').any(|part| part == "..") {
        return Err("Paths cannot contain \"..\".".into());
    }
    Ok(())
}

/// Clean a relative path: strip leading "/" and "./", collapse "//". Call `rel_path` first.
pub fn clean_rel(v: &str) -> String {
    v.split('/').filter(|p| !p.is_empty() && *p != ".").collect::<Vec<_>>().join("/")
}

pub fn port(p: u32) -> V {
    if p == 0 || p > 65535 {
        return Err("Ports are 1-65535.".into());
    }
    Ok(())
}

/// Upstream host of a proxy: an IPv4/IPv6 address or a host name (never a path or a URL).
pub fn upstream_host(v: &str) -> V {
    if v.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if v == "localhost" {
        return Ok(());
    }
    let ok = !v.is_empty()
        && v.len() <= 253
        && v.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    if !ok {
        return Err(format!("\"{v}\" is not a host name or IP address."));
    }
    Ok(())
}

/// Five cron fields or an @macro.
pub fn cron_schedule(v: &str) -> V {
    let v = v.trim();
    const MACROS: &[&str] = &["@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"];
    if v.starts_with('@') {
        return if MACROS.contains(&v) { Ok(()) } else { Err(format!("Unknown schedule {v}.")) };
    }
    let fields: Vec<&str> = v.split_whitespace().collect();
    if fields.len() != 5 || !fields.iter().all(|f| re_cron_field().is_match(f)) {
        return Err("A schedule has 5 fields: minute hour day month weekday (like */5 * * * *).".into());
    }
    Ok(())
}

/// A cron command: one line, no NUL; cron treats % specially, so it must be escaped by the caller (\%).
pub fn cron_command(v: &str) -> V {
    if v.trim().is_empty() || v.len() > 2000 || v.contains('\n') || v.contains('\r') || v.contains('\0') {
        return Err("A command is one line of at most 2000 characters.".into());
    }
    Ok(())
}

/// ufw port spec: "80", "8000:8100" or "80,443".
pub fn fw_port(v: &str) -> V {
    let ok = !v.is_empty()
        && v.len() <= 64
        && v.split(',').all(|p| {
            let mut parts = p.split(':');
            let a = parts.next().and_then(|x| x.parse::<u32>().ok());
            let b = parts.next().map(|x| x.parse::<u32>().ok());
            parts.next().is_none() && a.is_some_and(|a| (1..=65535).contains(&a)) && b.is_none_or(|b| b.is_some_and(|b| (1..=65535).contains(&b)))
        });
    if !ok {
        return Err("Port: like 80, 8000:8100 or 80,443.".into());
    }
    Ok(())
}

pub fn cidr(v: &str) -> V {
    let (ip, mask) = v.split_once('/').unwrap_or((v, ""));
    let ip_ok = ip.parse::<std::net::IpAddr>().is_ok();
    let mask_ok = mask.is_empty() || mask.parse::<u8>().is_ok_and(|m| m <= 128);
    if !ip_ok || !mask_ok {
        return Err(format!("\"{v}\" is not an IP address or network."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_ok() {
        assert!(domain("example.com").is_ok());
        assert!(domain("*.example.com").is_ok());
        assert!(domain("a-b.c.example.co.id").is_ok());
        assert!(domain("ex ample.com").is_err());
        assert!(domain("a.*.com").is_err());
        assert!(domain("1.2.3.4").is_err());
        assert!(domain("example.com;rm").is_err());
        assert!(domain("localhost").is_err());
    }

    #[test]
    fn paths() {
        assert!(rel_path("a/b/c.txt").is_ok());
        assert!(rel_path("../etc").is_err());
        assert!(rel_path("a/../../b").is_err());
        assert_eq!(clean_rel("/a//./b/"), "a/b");
    }

    #[test]
    fn misc() {
        assert!(username("budi").is_ok());
        assert!(username("root").is_err());
        assert!(username("Budi").is_err());
        assert!(cron_schedule("*/5 * * * *").is_ok());
        assert!(cron_schedule("* * *").is_err());
        assert!(fw_port("8000:8100").is_ok());
        assert!(fw_port("80,443").is_ok());
        assert!(fw_port("0").is_err());
        assert!(cidr("10.0.0.0/8").is_ok());
        assert!(crypt_hash("$1$abcdefgh$abcdefghijklmnopqrstuv").is_ok());
        assert!(crypt_hash("plain").is_err());
    }
}
