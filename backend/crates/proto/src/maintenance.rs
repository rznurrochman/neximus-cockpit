//! Phase 12 (F1 health center, F14 cleanup + Redis migration): shapes shared by the API and the agent, and the
//! pure parts (apt output parsing, the unattended-upgrades drop-in, health scoring, Redis config and keyspace
//! handling, cleanup path rules) so they can be unit-tested without a server.
use crate::validate::V;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ------------------------------------------------------------------ unattended-upgrades

pub const UNATTENDED_DROPIN: &str = "/etc/apt/apt.conf.d/52cockpit-unattended";
pub const REBOOT_REQUIRED: &str = "/var/run/reboot-required";
pub const REBOOT_REQUIRED_PKGS: &str = "/var/run/reboot-required.pkgs";
pub const ADMIN_PASSWORD_FILE: &str = "/root/cockpit-admin-password.txt";

/// Packages kept out of automatic security updates (owner decision, 6 Dec 2026): their updates restart services
/// that must not go down unannounced. Regexes, as unattended-upgrades matches them.
pub const CRITICAL_BLACKLIST: &[&str] = &["^docker-ce", "^containerd\\.io$", "^mariadb-", "^postfix", "^dovecot-", "^rspamd$", "^nginx", "^redis"];

pub fn blacklist_entry(e: &str) -> V {
    let ok = !e.is_empty()
        && e.len() <= 100
        && e.chars().all(|c| c.is_ascii_alphanumeric() || "^$.*+_-[]()|?\\".contains(c))
        && regex::Regex::new(e).is_ok();
    if !ok {
        return Err(format!("\"{e}\" is not a valid package pattern."));
    }
    Ok(())
}

pub fn blacklist(list: &[String]) -> V {
    if list.len() > 50 {
        return Err("At most 50 package patterns.".into());
    }
    list.iter().try_for_each(|e| blacklist_entry(e))
}

/// The apt.conf drop-in. Reboots are left to the panel (at the owner's chosen time), never to unattended-upgrades.
pub fn render_unattended(enabled: bool, list: &[String]) -> String {
    let flag = if enabled { "1" } else { "0" };
    let mut s = String::from("// Managed by Neximus Cockpit (Health center): edit it from the panel, not by hand.\n");
    s.push_str(&format!("APT::Periodic::Update-Package-Lists \"{flag}\";\nAPT::Periodic::Unattended-Upgrade \"{flag}\";\n"));
    s.push_str("#clear Unattended-Upgrade::Package-Blacklist;\nUnattended-Upgrade::Package-Blacklist {\n");
    for e in list {
        // apt.conf strings: backslashes are taken literally, quotes are refused by `blacklist_entry`
        s.push_str(&format!("    \"{e}\";\n"));
    }
    s.push_str("};\nUnattended-Upgrade::Automatic-Reboot \"false\";\n");
    s
}

/// `apt-config dump` → the value of a scalar key (`APT::Periodic::Unattended-Upgrade "1";`).
pub fn apt_config_value(dump: &str, key: &str) -> Option<String> {
    let prefix = format!("{key} ");
    dump.lines().rev().find_map(|l| l.strip_prefix(&prefix)).map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string())
}

/// `apt-config dump` → the entries of a list key (`Unattended-Upgrade::Package-Blacklist:: "^nginx";`).
pub fn apt_config_list(dump: &str, key: &str) -> Vec<String> {
    let prefix = format!("{key}:: ");
    dump.lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upgradable {
    pub package: String,
    pub version: String,
    pub suites: Vec<String>,
    pub security: bool,
    /// matches the blacklist: not updated automatically
    pub held: bool,
}

/// `apt list --upgradable` lines: `nginx/jammy-updates,jammy-security 1.2-1 amd64 [upgradable from: 1.1-1]`.
pub fn parse_upgradable(text: &str, list: &[String]) -> Vec<Upgradable> {
    let res: Vec<regex::Regex> = list.iter().filter_map(|e| regex::Regex::new(e).ok()).collect();
    let mut out = Vec::new();
    for l in text.lines() {
        if !l.contains("[upgradable from") {
            continue;
        }
        let mut parts = l.split_whitespace();
        let (Some(name), Some(version)) = (parts.next(), parts.next()) else { continue };
        let Some((package, suites)) = name.split_once('/') else { continue };
        let suites: Vec<String> = suites.split(',').map(str::to_string).collect();
        let security = suites.iter().any(|s| s.ends_with("-security"));
        let held = res.iter().any(|r| r.is_match(package));
        out.push(Upgradable { package: package.to_string(), version: version.to_string(), suites, security, held });
    }
    out
}

// ------------------------------------------------------------------ health

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthCheck {
    pub id: String,
    pub group: String,
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub fix: Option<serde_json::Value>,
}

/// 100 − 15 per error − 5 per warning, at least 0.
pub fn score(checks: &[HealthCheck]) -> u8 {
    let lost: i64 = checks
        .iter()
        .map(|c| match c.level {
            Level::Error => 15,
            Level::Warn => 5,
            Level::Ok => 0,
        })
        .sum();
    (100 - lost).clamp(0, 100) as u8
}

pub fn worst(checks: &[HealthCheck]) -> Level {
    checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok)
}

/// End of security support per PHP branch (php.net) as (year, month, day).
pub fn php_eol(version: &str) -> Option<(i64, i64, i64)> {
    Some(match version {
        "5.6" => (2018, 12, 31),
        "7.0" => (2019, 1, 10),
        "7.1" => (2019, 12, 1),
        "7.2" => (2020, 11, 30),
        "7.3" => (2021, 12, 6),
        "7.4" => (2022, 11, 28),
        "8.0" => (2023, 11, 26),
        "8.1" => (2025, 12, 31),
        "8.2" => (2026, 12, 31),
        "8.3" => (2027, 12, 31),
        "8.4" => (2028, 12, 31),
        "8.5" => (2029, 12, 31),
        _ => return None,
    })
}

/// Unix time (00:00 UTC) of the day PHP `version` loses security support.
pub fn php_eol_unix(version: &str) -> Option<i64> {
    let (y, m, d) = php_eol(version)?;
    // days from civil (Howard Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86400)
}

/// "HH:MM" → minutes after midnight.
pub fn hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// WIB = UTC+7, no daylight saving.
pub const WIB_OFFSET: i64 = 7 * 3600;

/// Unix time of the next `minute_of_day` WIB strictly after `now`.
pub fn next_wib(now: i64, minute_of_day: u32) -> i64 {
    let local = now + WIB_OFFSET;
    let day_start = local - local.rem_euclid(86400);
    let mut t = day_start + minute_of_day as i64 * 60;
    if t <= local {
        t += 86400;
    }
    t - WIB_OFFSET
}

/// Minute of the day (WIB) of a unix time.
pub fn wib_minute(t: i64) -> u32 {
    ((t + WIB_OFFSET).rem_euclid(86400) / 60) as u32
}

/// "YYYY-MM-DD" (WIB) of a unix time.
pub fn wib_day(t: i64) -> i64 {
    (t + WIB_OFFSET).div_euclid(86400)
}

// ------------------------------------------------------------------ cleanup

/// What the agent may remove. Each item is checked again by the agent against the allowed patterns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanupItem {
    /// `journalctl --vacuum-size=<keep_mb>M`
    Journal { keep_mb: u32 },
    /// rotated logs under /var/log older than `days`
    RotatedLogs { days: u32 },
    /// `apt-get clean`
    AptCache,
    /// explicit files/folders found by the scan (leftovers, caches, orphan backups)
    Path { path: String },
}

/// Paths the cleanup may delete: leftovers of restores and deploys, caches, panel backups unknown to the panel.
pub fn cleanup_path(p: &str) -> V {
    let bad = || Err(format!("The cleanup may not delete \"{p}\"."));
    if p.len() > 512 || !p.starts_with('/') || p.contains("/../") || p.ends_with("/..") || p.contains("/./") || p.contains('\0') || p.contains("//") {
        return bad();
    }
    let parts: Vec<&str> = p.trim_end_matches('/').split('/').skip(1).collect();
    let name = parts.last().copied().unwrap_or("");
    let ok = match parts.as_slice() {
        // /var/www/users/<u>/sites/<site>.before-restore-<ts>
        ["var", "www", "users", u, "sites", s] => crate::validate::username(u).is_ok() && s.contains(".before-restore-") && !s.starts_with('.'),
        ["usr", "local", "bin", f] => f.starts_with("cockpit") && f.ends_with(".prev") && !f.contains('/'),
        ["root", f] => {
            (f.starts_with("cockpit-") && (f.ends_with(".prev") || f.starts_with("cockpit-deploy-")))
                || (f.ends_with(".new.tar.gz") && f.starts_with("cockpit"))
        }
        ["var", "lib", "cockpit", f] => f.starts_with("cockpit.db.pre-"),
        ["var", "cache", "nginx", rest @ ..] | ["var", "cache", "lsws", rest @ ..] => !rest.is_empty(),
        ["var", "lib", "cockpit", "backups", owner, f] => {
            *owner != "full" && crate::validate::username(owner).is_ok() && !f.starts_with('.') && !f.is_empty()
        }
        _ => false,
    };
    if !ok || name == "." || name == ".." {
        return bad();
    }
    Ok(())
}

pub fn cleanup_item(i: &CleanupItem) -> V {
    match i {
        CleanupItem::Journal { keep_mb } if (50..=10_000).contains(keep_mb) => Ok(()),
        CleanupItem::Journal { .. } => Err("Keep 50-10000 MB of journal.".into()),
        CleanupItem::RotatedLogs { days } if (1..=3650).contains(days) => Ok(()),
        CleanupItem::RotatedLogs { .. } => Err("Rotated logs: 1-3650 days.".into()),
        CleanupItem::AptCache => Ok(()),
        CleanupItem::Path { path } => cleanup_path(path),
    }
}

/// A rotated log file name (`syslog.1`, `mail.log.2.gz`, `nginx/access.log-20261201.gz`).
pub fn is_rotated_log(name: &str) -> bool {
    if name.ends_with(".gz") || name.ends_with(".xz") || name.ends_with(".zst") || name.ends_with(".bz2") {
        return true;
    }
    match name.rsplit_once('.') {
        Some((_, n)) => !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `journalctl --disk-usage`: "Archived and active journals take up 1.2G in the file system." → bytes
pub fn parse_journal_usage(text: &str) -> Option<u64> {
    let w = text.split_whitespace().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    parse_size(w)
}

/// "1.2G", "512.0M", "800K", "123B" → bytes
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches('.');
    let (num, unit) = s.split_at(s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len()));
    let n: f64 = num.parse().ok()?;
    let mult = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0_f64.powi(4),
        _ => return None,
    };
    Some((n * mult) as u64)
}

// ------------------------------------------------------------------ Redis migration

pub const REDIS_OLD_DIR: &str = "/www/server/redis";
pub const REDIS_OLD_CONF: &str = "/www/server/redis/redis.conf";
pub const REDIS_OLD_INITD: &str = "/etc/init.d/redis";
pub const REDIS_STATE_DIR: &str = "/var/lib/cockpit/redis-migration";
pub const REDIS_NEW_CONF: &str = "/etc/redis/cockpit.conf";
pub const REDIS_UNIT_DROPIN: &str = "/etc/systemd/system/redis-server.service.d/cockpit.conf";
pub const REDIS_KEYRING: &str = "/usr/share/keyrings/redis-archive-keyring.gpg";
pub const REDIS_SOURCE: &str = "/etc/apt/sources.list.d/redis.list";
pub const REDIS_PIN: &str = "/etc/apt/preferences.d/cockpit-redis";
/// packages.redis.io signing key (Redis (Package Signing) <redis-packages@redis.io>)
pub const REDIS_KEY_FINGERPRINT: &str = "54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C";
pub const REDIS_KEY_URL: &str = "https://packages.redis.io/gpg";
pub const REDIS_PIN_VERSION: &str = "6:7.4.*";

/// The parts of the old redis.conf the new server keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldRedisConf {
    pub port: u16,
    #[serde(skip_serializing)]
    pub password: Option<String>,
    pub dir: String,
    pub dbfilename: String,
    pub appendonly: bool,
    pub databases: Option<u32>,
    pub maxmemory: Option<String>,
    pub maxmemory_policy: Option<String>,
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// redis.conf → the settings we carry over (the last occurrence wins, like Redis).
pub fn parse_redis_conf(text: &str) -> OldRedisConf {
    let mut c = OldRedisConf { port: 6379, dir: "./".into(), dbfilename: "dump.rdb".into(), ..Default::default() };
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, v) = match l.split_once(char::is_whitespace) {
            Some((k, v)) => (k.to_ascii_lowercase(), v.trim()),
            None => continue,
        };
        match k.as_str() {
            "port" => c.port = v.parse().unwrap_or(c.port),
            "requirepass" => c.password = Some(unquote(v)).filter(|p| !p.is_empty()),
            "dir" => c.dir = unquote(v),
            "dbfilename" => c.dbfilename = unquote(v),
            "appendonly" => c.appendonly = v.eq_ignore_ascii_case("yes"),
            "databases" => c.databases = v.parse().ok(),
            "maxmemory" => c.maxmemory = Some(unquote(v)),
            "maxmemory-policy" => c.maxmemory_policy = Some(unquote(v)),
            _ => {}
        }
    }
    c
}

fn redis_value_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 200 && !v.chars().any(|c| c.is_control() || c == '"' || c == '\\')
}

/// /etc/redis/cockpit.conf: the package's config first, then ours (later directives win).
pub fn render_redis_conf(old: &OldRedisConf) -> Result<String, String> {
    let mut s = String::from("# Managed by Neximus Cockpit: Redis for rspamd, moved from aaPanel. Loopback only.\ninclude /etc/redis/redis.conf\n");
    s.push_str(&format!("bind 127.0.0.1 -::1\nport {}\nprotected-mode yes\n", old.port));
    if let Some(p) = &old.password {
        if !redis_value_ok(p) {
            return Err("The old Redis password has characters this migration cannot carry over safely.".into());
        }
        s.push_str(&format!("requirepass \"{p}\"\n"));
    }
    s.push_str("daemonize no\nsupervised systemd\npidfile /run/redis/redis-server.pid\nlogfile /var/log/redis/redis-server.log\n");
    s.push_str("dir /var/lib/redis\ndbfilename dump.rdb\n");
    s.push_str(&format!("appendonly {}\n", if old.appendonly { "yes" } else { "no" }));
    if let Some(d) = old.databases {
        s.push_str(&format!("databases {d}\n"));
    }
    for (k, v) in [("maxmemory", &old.maxmemory), ("maxmemory-policy", &old.maxmemory_policy)] {
        if let Some(v) = v {
            if !redis_value_ok(v) || v.contains(char::is_whitespace) {
                return Err(format!("Unexpected {k} value in the old redis.conf."));
            }
            s.push_str(&format!("{k} {v}\n"));
        }
    }
    Ok(s)
}

pub fn redis_unit_dropin() -> String {
    format!("# Managed by Neximus Cockpit\n[Service]\nExecStart=\nExecStart=/usr/bin/redis-server {REDIS_NEW_CONF}\n")
}

pub fn redis_pin() -> String {
    format!("# Managed by Neximus Cockpit: Redis stays on 7.4 (the data of the old aaPanel Redis 7.4)\nPackage: redis redis-server redis-tools redis-sentinel\nPin: version {REDIS_PIN_VERSION}\nPin-Priority: 1001\n")
}

pub fn redis_source(codename: &str) -> String {
    format!("# Managed by Neximus Cockpit\ndeb [signed-by={REDIS_KEYRING}] https://packages.redis.io/deb {codename} main\n")
}

/// `INFO keyspace` → db → keys
pub fn parse_keyspace(info: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for l in info.lines() {
        let l = l.trim();
        let Some((db, rest)) = l.split_once(':') else { continue };
        if !db.starts_with("db") || db[2..].parse::<u32>().is_err() {
            continue;
        }
        if let Some(keys) = rest.split(',').find_map(|p| p.strip_prefix("keys=")) {
            if let Ok(n) = keys.parse() {
                out.insert(db.to_string(), n);
            }
        }
    }
    out
}

/// The data arrived: every db with keys is there and the total is at least 95 % (TTL keys expire meanwhile).
pub fn keyspace_ok(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Result<(), String> {
    let total_b: u64 = before.values().sum();
    let total_a: u64 = after.values().sum();
    for (db, n) in before {
        if *n > 20 && !after.contains_key(db) {
            return Err(format!("{db} ({n} keys) is missing after the move."));
        }
    }
    if total_b > 0 && total_a * 100 < total_b * 95 {
        return Err(format!("Only {total_a} of {total_b} keys arrived."));
    }
    Ok(())
}

/// rspamd journal lines that mean it cannot use Redis.
pub fn rspamd_redis_error(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("redis") && ["noauth", "wrongpass", "connection refused", "cannot connect", "connection error", "auth failed", "invalid password"].iter().any(|e| l.contains(e))
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RedisState {
    /// idle | running | done | failed | rolled_back
    pub state: String,
    pub at: i64,
    pub keys_before: u64,
    pub keys_after: u64,
    pub version: Option<String>,
    pub error: Option<String>,
    pub old_backup: Option<String>,
    pub old_removed_at: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bl() -> Vec<String> {
        CRITICAL_BLACKLIST.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn default_blacklist_is_valid_and_rendered() {
        assert!(blacklist(&bl()).is_ok());
        let s = render_unattended(true, &bl());
        assert!(s.contains("APT::Periodic::Unattended-Upgrade \"1\";"));
        assert!(s.contains("#clear Unattended-Upgrade::Package-Blacklist;"));
        assert!(s.contains("    \"^containerd\\.io$\";\n"));
        assert!(s.contains("Automatic-Reboot \"false\""));
        assert!(render_unattended(false, &[]).contains("Unattended-Upgrade \"0\";"));
    }

    #[test]
    fn blacklist_refuses_quotes_and_bad_regex() {
        assert!(blacklist_entry("a\";").is_err());
        assert!(blacklist_entry("(").is_err());
        assert!(blacklist_entry("").is_err());
        assert!(blacklist_entry("^php8\\.3-").is_ok());
        assert!(blacklist(&vec!["x".to_string(); 51]).is_err());
    }

    #[test]
    fn apt_config_dump() {
        let dump = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Package-Blacklist \"\";\nUnattended-Upgrade::Package-Blacklist:: \"^nginx\";\nUnattended-Upgrade::Package-Blacklist:: \"^containerd\\.io$\";\n";
        assert_eq!(apt_config_value(dump, "APT::Periodic::Unattended-Upgrade").as_deref(), Some("1"));
        assert_eq!(apt_config_list(dump, "Unattended-Upgrade::Package-Blacklist"), vec!["^nginx", "^containerd\\.io$"]);
        assert_eq!(apt_config_value(dump, "Nope"), None);
    }

    #[test]
    fn upgradable_security_and_held() {
        let t = "Listing...\nnginx/jammy 1.30.9-1~jammy amd64 [upgradable from: 1.30.8-1~jammy]\nlibssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.20 amd64 [upgradable from: 3.0.2-0ubuntu1.19]\ncontainerd.io/jammy 2.4.3-1 amd64 [upgradable from: 2.4.2-4]\n";
        let u = parse_upgradable(t, &bl());
        assert_eq!(u.len(), 3);
        assert!(u[0].held && !u[0].security);
        assert!(u[1].security && !u[1].held);
        assert_eq!(u[1].version, "3.0.2-0ubuntu1.20");
        assert!(u[2].held);
    }

    fn check(level: Level) -> HealthCheck {
        HealthCheck { id: "x".into(), group: "setup".into(), level, title: String::new(), detail: String::new(), fix: None }
    }

    #[test]
    fn scoring() {
        assert_eq!(score(&[]), 100);
        assert_eq!(score(&[check(Level::Ok), check(Level::Warn), check(Level::Error)]), 80);
        assert_eq!(score(&vec![check(Level::Error); 10]), 0);
        assert_eq!(worst(&[check(Level::Ok), check(Level::Warn)]), Level::Warn);
        assert_eq!(worst(&[]), Level::Ok);
    }

    #[test]
    fn times_in_wib() {
        assert_eq!(hhmm("03:00"), Some(180));
        assert_eq!(hhmm("3:00"), None);
        assert_eq!(hhmm("24:00"), None);
        // 2026-12-06 00:00:00 UTC = 07:00 WIB
        let t = 1796515200;
        assert_eq!(wib_minute(t), 7 * 60);
        // next 03:00 WIB = 2026-12-06 20:00 UTC
        assert_eq!(next_wib(t, 180), t + 20 * 3600);
        // next 07:00 WIB when it is exactly 07:00 → tomorrow
        assert_eq!(next_wib(t, 420), t + 86400);
        assert_eq!(wib_day(t), wib_day(t + 16 * 3600));
        assert_ne!(wib_day(t), wib_day(t + 17 * 3600));
    }

    #[test]
    fn php_end_of_life() {
        assert_eq!(php_eol("8.1"), Some((2025, 12, 31)));
        assert!(php_eol("9.9").is_none());
        assert_eq!(php_eol_unix("8.1"), Some(1767139200)); // 2025-12-31 00:00 UTC
        assert_eq!(php_eol_unix("7.4"), Some(1669593600)); // 2022-11-28
    }

    #[test]
    fn cleanup_paths() {
        for ok in [
            "/var/www/users/andi/sites/shop.before-restore-20261201-1200",
            "/usr/local/bin/cockpit.prev",
            "/usr/local/bin/cockpit-agent.prev",
            "/root/cockpit-0.1.0-x86_64.prev",
            "/root/cockpit-deploy-20261205-103508",
            "/root/cockpit-0.1.0-x86_64.new.tar.gz",
            "/var/lib/cockpit/cockpit.db.pre-20261205-103508",
            "/var/cache/nginx/fastcgi",
            "/var/cache/lsws/cockpit-shop",
            "/var/lib/cockpit/backups/andi/site-shop-20260101.tar.zst",
        ] {
            assert!(cleanup_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/",
            "/var/www/users/andi/sites/shop",
            "/usr/local/bin/cockpit",
            "/root/.ssh",
            "/var/lib/cockpit/cockpit.db",
            "/var/cache/nginx",
            "/var/lib/cockpit/backups/full/20261205-111016",
            "/var/lib/cockpit/backups/andi/../x",
            "/var/www/users/../sites/a.before-restore-1",
            "relative/path",
            "/var/lib/cockpit//cockpit.db.pre-1",
        ] {
            assert!(cleanup_path(bad).is_err(), "{bad}");
        }
        assert!(cleanup_item(&CleanupItem::Journal { keep_mb: 10 }).is_err());
        assert!(cleanup_item(&CleanupItem::Journal { keep_mb: 200 }).is_ok());
    }

    #[test]
    fn rotated_logs_and_sizes() {
        assert!(is_rotated_log("syslog.1"));
        assert!(is_rotated_log("mail.log.2.gz"));
        assert!(!is_rotated_log("syslog"));
        assert!(!is_rotated_log("auth.log"));
        assert_eq!(parse_size("1.5G"), Some(1610612736));
        assert_eq!(parse_size("800K"), Some(819200));
        assert_eq!(parse_journal_usage("Archived and active journals take up 2.0G in the file system."), Some(2147483648));
    }

    #[test]
    fn redis_conf_round_trip() {
        let old = parse_redis_conf("# x\nbind 127.0.0.1\nport 6379\nrequirepass \"s3cr3t-Pa55\"\ndir /www/server/redis/\ndbfilename dump.rdb\nappendonly no\nmaxmemory 512mb\nmaxmemory-policy allkeys-lru\n");
        assert_eq!(old.port, 6379);
        assert_eq!(old.password.as_deref(), Some("s3cr3t-Pa55"));
        assert_eq!(old.dir, "/www/server/redis/");
        assert!(!old.appendonly);
        let conf = render_redis_conf(&old).unwrap();
        assert!(conf.starts_with("# Managed by Neximus Cockpit"));
        assert!(conf.contains("include /etc/redis/redis.conf\n"));
        assert!(conf.contains("requirepass \"s3cr3t-Pa55\"\n"));
        assert!(conf.contains("bind 127.0.0.1 -::1\n"));
        assert!(conf.contains("maxmemory 512mb\n"));
        // the password never appears in the serialized state
        assert!(!serde_json::to_string(&old).unwrap().contains("s3cr3t"));
        let mut bad = old.clone();
        bad.password = Some("a\"b".into());
        assert!(render_redis_conf(&bad).is_err());
    }

    #[test]
    fn keyspace() {
        let before = parse_keyspace("# Keyspace\r\ndb0:keys=1000,expires=40,avg_ttl=0\r\ndb1:keys=10,expires=0,avg_ttl=0\r\n");
        assert_eq!(before.get("db0"), Some(&1000));
        assert!(keyspace_ok(&before, &parse_keyspace("db0:keys=990,expires=30\ndb1:keys=10")).is_ok());
        assert!(keyspace_ok(&before, &parse_keyspace("db0:keys=900")).is_err());
        assert!(keyspace_ok(&before, &parse_keyspace("db1:keys=10")).is_err());
        assert!(keyspace_ok(&BTreeMap::new(), &BTreeMap::new()).is_ok());
    }

    #[test]
    fn rspamd_errors() {
        assert!(rspamd_redis_error("lua; redis: NOAUTH Authentication required"));
        assert!(rspamd_redis_error("cannot connect to redis server 127.0.0.1:6379: Connection refused"));
        assert!(!rspamd_redis_error("rspamd_redis_learned: learned 3 tokens"));
    }
}
