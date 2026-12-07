//! Logs system (phase 11): the fixed source whitelist, the entry shape, filters, timestamp and level heuristics.
//! Shared by the agent (reads journal/files as root) and the API (containers, audit, merging, alerts).
use crate::validate::V;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Longest message kept per entry.
pub const MAX_MESSAGE: usize = 8 * 1024;
/// Longest filter text / regex.
pub const MAX_PATTERN: usize = 200;
/// Entries per query page, per source.
pub const MAX_LIMIT: u32 = 2000;
/// Bytes one source may scan for one query.
pub const MAX_SCAN: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Some(Level::Error),
            "warn" | "warning" => Some(Level::Warn),
            "info" => Some(Level::Info),
            "debug" => Some(Level::Debug),
            _ => None,
        }
    }

    /// syslog/journal PRIORITY: 0-3 error, 4 warn, 5-6 info, 7 debug.
    pub fn from_priority(p: u8) -> Level {
        match p {
            0..=3 => Level::Error,
            4 => Level::Warn,
            5 | 6 => Level::Info,
            _ => Level::Debug,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    /// unix milliseconds
    pub ts: i64,
    /// the source id the client asked for ("journal:nginx", "site:12:error", ...); filled by the API
    #[serde(default)]
    pub source: String,
    pub level: Level,
    pub unit: Option<String>,
    pub message: String,
    /// position of this entry in its source (journal cursor, file offset, ...): continuation of paging. Never sent to
    /// the browser (the API turns it into an opaque cursor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pos: Option<String>,
}

/// Cut a message to `MAX_MESSAGE` bytes on a character boundary.
pub fn clip(mut s: String) -> String {
    if s.len() > MAX_MESSAGE {
        let mut end = MAX_MESSAGE;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    s
}

// ---------------------------------------------------------------- filters

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Filter {
    /// text (or a regex when `regex`)
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub regex: bool,
    /// case-sensitive
    #[serde(default)]
    pub case: bool,
    /// keep only these levels (empty = all)
    #[serde(default)]
    pub levels: Vec<Level>,
}

impl Filter {
    pub fn check(&self) -> V {
        self.compile().map(|_| ())
    }

    /// The text when it is a plain substring (no regex): journalctl may search it itself.
    pub fn plain(&self) -> Option<&str> {
        self.q.as_deref().filter(|q| !q.is_empty() && !self.regex)
    }

    pub fn compile(&self) -> Result<Matcher, String> {
        let re = match self.q.as_deref().filter(|q| !q.is_empty()) {
            None => None,
            Some(q) => {
                if q.chars().count() > MAX_PATTERN {
                    return Err(format!("The search text is longer than {MAX_PATTERN} characters."));
                }
                if q.contains('\0') {
                    return Err("The search text contains a NUL character.".into());
                }
                let pat = if self.regex { q.to_string() } else { regex::escape(q) };
                // the regex crate never backtracks (linear time); the size limits refuse patterns that explode
                let re = RegexBuilder::new(&pat)
                    .case_insensitive(!self.case)
                    .size_limit(1 << 20)
                    .dfa_size_limit(2 << 20)
                    .nest_limit(64)
                    .build()
                    .map_err(|e| format!("Invalid regular expression: {}", first_line(&e.to_string())))?;
                Some(re)
            }
        };
        Ok(Matcher { re, levels: self.levels.clone() })
    }
}

fn first_line(s: &str) -> String {
    s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(s).trim().to_string()
}

/// A compiled filter.
#[derive(Debug, Clone)]
pub struct Matcher {
    re: Option<Regex>,
    levels: Vec<Level>,
}

impl Matcher {
    pub fn all() -> Matcher {
        Matcher { re: None, levels: vec![] }
    }

    pub fn is_all(&self) -> bool {
        self.re.is_none() && self.levels.is_empty()
    }

    pub fn level_ok(&self, l: Level) -> bool {
        self.levels.is_empty() || self.levels.contains(&l)
    }

    pub fn text_ok(&self, s: &str) -> bool {
        self.re.as_ref().is_none_or(|r| r.is_match(s))
    }

    pub fn matches(&self, e: &LogEntry) -> bool {
        self.level_ok(e.level) && (self.text_ok(&e.message) || e.unit.as_deref().is_some_and(|u| self.re.is_some() && self.text_ok(u)))
    }
}

// ---------------------------------------------------------------- the source whitelist

/// Journal sources: name → units. `kernel` = the kernel ring (`journalctl -k`).
const JOURNAL: &[(&str, &[&str])] = &[
    ("nginx", &["nginx.service"]),
    ("mariadb", &["mariadb.service", "mysql.service"]),
    ("postgresql", &["postgresql.service", "postgresql@*.service"]),
    ("postfix", &["postfix.service", "postfix@*.service"]),
    ("dovecot", &["dovecot.service"]),
    ("rspamd", &["rspamd.service"]),
    ("redis", &["redis-server.service", "redis.service"]),
    ("docker", &["docker.service"]),
    ("containerd", &["containerd.service"]),
    ("pure-ftpd", &["pure-ftpd.service", "pure-ftpd-mysql.service"]),
    ("fail2ban", &["fail2ban.service"]),
    ("cockpit", &["cockpit.service"]),
    ("cockpit-agent", &["cockpit-agent.service"]),
    ("cockpit-webmail", &["cockpit-webmail.service"]),
    ("cron", &["cron.service"]),
    ("ssh", &["ssh.service", "sshd.service"]),
    ("apache2", &["apache2.service"]),
    ("lshttpd", &["lshttpd.service", "lsws.service"]),
    ("ufw", &["ufw.service"]),
    ("kernel", &[]),
];

/// The fixed journal names, then one `php<v>-fpm` per supported PHP version.
pub fn journal_names() -> Vec<String> {
    let mut v: Vec<String> = JOURNAL.iter().map(|(n, _)| n.to_string()).collect();
    v.extend(crate::php::PHP_VERSIONS.iter().map(|x| format!("php{x}-fpm")));
    v
}

/// Units of a journal source (empty = the kernel), None = not in the whitelist.
pub fn journal_units(name: &str) -> Option<Vec<String>> {
    if let Some((_, u)) = JOURNAL.iter().find(|(n, _)| *n == name) {
        return Some(u.iter().map(|s| s.to_string()).collect());
    }
    // an app site's service (phase 12 F9): "app-<site>"
    if let Some(site) = name.strip_prefix("app-") {
        crate::validate::slug(site).ok()?;
        return Some(vec![crate::apprun::unit_name(site)]);
    }
    let v = name.strip_prefix("php")?.strip_suffix("-fpm")?;
    crate::validate::php_version(v).ok()?;
    Some(vec![format!("php{v}-fpm.service")])
}

/// File sources under /var/log: id → (path, label).
pub const FILES: &[(&str, &str, &str)] = &[
    ("syslog", "/var/log/syslog", "syslog"),
    ("auth", "/var/log/auth.log", "auth.log (SSH, sudo)"),
    ("kern", "/var/log/kern.log", "kern.log"),
    ("mail", "/var/log/mail.log", "mail.log"),
    ("mail.err", "/var/log/mail.err", "mail.err"),
    ("nginx-error", "/var/log/nginx/error.log", "nginx error.log"),
    ("nginx-access", "/var/log/nginx/access.log", "nginx access.log"),
    ("apt-history", "/var/log/apt/history.log", "apt history"),
    ("apt-term", "/var/log/apt/term.log", "apt terminal output"),
    ("dpkg", "/var/log/dpkg.log", "dpkg.log"),
    ("letsencrypt", "/var/log/letsencrypt/letsencrypt.log", "Let's Encrypt"),
    ("ufw", "/var/log/ufw.log", "ufw.log"),
    ("fail2ban", "/var/log/fail2ban.log", "fail2ban.log"),
];

pub fn file_path(id: &str) -> Option<&'static str> {
    FILES.iter().find(|(i, _, _)| *i == id).map(|(_, p, _)| *p)
}

/// Access logs: the level comes from the HTTP status.
pub fn file_is_access(id: &str) -> bool {
    id == "nginx-access"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteLog {
    Error,
    Access,
}

/// What the agent reads (containers and the audit log are read by the API itself).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LogSrc {
    Journal { name: String },
    File { id: String },
    /// a website's log: error = the site's engine (nginx / Apache / OpenLiteSpeed), access = nginx (always in front)
    Site { owner: String, site: String, log: SiteLog, #[serde(default)] engine: crate::spec::Engine },
}

impl LogSrc {
    pub fn check(&self) -> V {
        match self {
            LogSrc::Journal { name } => journal_units(name).map(|_| ()).ok_or_else(|| format!("Unknown journal source \"{name}\".")),
            LogSrc::File { id } => file_path(id).map(|_| ()).ok_or_else(|| format!("Unknown log file \"{id}\".")),
            LogSrc::Site { owner, site, .. } => crate::validate::owner(owner).and(crate::validate::slug(site)),
        }
    }

    pub fn is_access(&self) -> bool {
        match self {
            LogSrc::File { id } => file_is_access(id),
            LogSrc::Site { log, .. } => *log == SiteLog::Access,
            LogSrc::Journal { .. } => false,
        }
    }
}

/// Shape checks for the query/tail ops.
pub fn check_query(src: &LogSrc, filter: &Filter, limit: u32, max_bytes: u64, pos: Option<&str>) -> V {
    src.check()?;
    filter.check()?;
    if limit == 0 || limit > 5000 {
        return Err("1-5000 entries.".into());
    }
    if max_bytes == 0 || max_bytes > MAX_SCAN {
        return Err("Scan limit: 1 byte to 200 MB.".into());
    }
    if let Some(p) = pos {
        if p.len() > 512 || p.contains(['\n', '\0']) {
            return Err("Invalid log position.".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- levels

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("static regex"))
}

/// Level of a log line from its text. `access`: an access log line (level from the HTTP status).
pub fn level_of(line: &str, access: bool) -> Level {
    if access {
        static STATUS: OnceLock<Regex> = OnceLock::new();
        if let Some(c) = re(&STATUS, r#""\s(\d{3})\s"#).captures(line) {
            return match c[1].as_bytes()[0] {
                b'5' => Level::Error,
                b'4' => Level::Warn,
                _ => Level::Info,
            };
        }
        return Level::Info;
    }
    // [error] / [warn] / [notice] (nginx, Apache "[core:error]", OpenLiteSpeed "[ERROR]")
    static BRACKET: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&BRACKET, r"(?i)\[(?:[a-z_]+:)?(emerg|alert|crit|error|warn|warning|notice|info|debug)\]").captures(line) {
        return match c[1].to_ascii_lowercase().as_str() {
            "emerg" | "alert" | "crit" | "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "debug" => Level::Debug,
            _ => Level::Info,
        };
    }
    static ERR: OnceLock<Regex> = OnceLock::new();
    if re(&ERR, r"(?i)\b(emerg|emergency|alert|crit|critical|fatal|panic|error|err)\b").is_match(line) {
        return Level::Error;
    }
    static WARN: OnceLock<Regex> = OnceLock::new();
    if re(&WARN, r"(?i)\b(warn|warning)\b").is_match(line) {
        return Level::Warn;
    }
    static DEBUG: OnceLock<Regex> = OnceLock::new();
    if re(&DEBUG, r":DEBUG:|\bDEBUG\b").is_match(line) {
        return Level::Debug;
    }
    Level::Info
}

// ---------------------------------------------------------------- journal JSON

/// One `journalctl -o json` line → entry (no source; `pos` = the cursor).
pub fn journal_entry(v: &serde_json::Value) -> Option<LogEntry> {
    let us: i64 = v["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
    let message = match &v["MESSAGE"] {
        serde_json::Value::String(s) => s.clone(),
        // binary messages come as an array of bytes
        serde_json::Value::Array(a) => String::from_utf8_lossy(&a.iter().filter_map(|b| b.as_u64().map(|x| x as u8)).collect::<Vec<_>>()).into_owned(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    };
    let level = v["PRIORITY"].as_str().and_then(|p| p.parse::<u8>().ok()).map(Level::from_priority).unwrap_or_else(|| level_of(&message, false));
    let unit = v["SYSLOG_IDENTIFIER"]
        .as_str()
        .or_else(|| v["_SYSTEMD_UNIT"].as_str())
        .or_else(|| v["_COMM"].as_str())
        .map(|s| s.to_string());
    Some(LogEntry { ts: us / 1000, source: String::new(), level, unit, message: clip(message), pos: v["__CURSOR"].as_str().map(str::to_string) })
}

// ---------------------------------------------------------------- timestamps

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The year of a unix time (ms).
pub fn year_of(ms: i64) -> i64 {
    let days = ms.div_euclid(86_400_000);
    // inverse of days_from_civil
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y + 1
    } else {
        y
    }
}

fn month(s: &str) -> Option<u32> {
    const M: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let l = s.to_ascii_lowercase();
    M.iter().position(|x| *x == l).map(|i| i as u32 + 1)
}

#[allow(clippy::too_many_arguments)]
fn to_ms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, frac: &str, offset_secs: i64) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let ms_frac: i64 = if frac.is_empty() { 0 } else { format!("{:0<3}", &frac[..frac.len().min(3)]).parse().ok()? };
    let secs = days_from_civil(y, mo, d) * 86400 + h as i64 * 3600 + mi as i64 * 60 + s as i64 - offset_secs;
    Some(secs * 1000 + ms_frac)
}

fn offset_of(z: &str) -> Option<i64> {
    if z.is_empty() {
        return None;
    }
    if z == "Z" || z == "z" {
        return Some(0);
    }
    let sign = if z.starts_with('-') { -1 } else { 1 };
    let digits: String = z[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 4 {
        return None;
    }
    let h: i64 = digits[..2].parse().ok()?;
    let m: i64 = digits[2..].parse().ok()?;
    Some(sign * (h * 3600 + m * 60))
}

/// The time at the start of a log line, in unix ms. Times without a zone are local (`local_offset` seconds east of
/// UTC); syslog lines without a year get the year of `now_ms` (the previous one when that lands in the future).
pub fn parse_ts(line: &str, now_ms: i64, local_offset: i64) -> Option<i64> {
    let l = line.trim_start();
    // 2026-12-05T13:26:23.123+07:00 / 2026-12-05 13:26:23,123 / 2026/12/05 13:26:23 / Start-Date: 2026-12-05  08:51:14
    static ISO: OnceLock<Regex> = OnceLock::new();
    let iso = re(
        &ISO,
        r"^(?:(?:Start-Date|End-Date|Log started|Log ended|Commandline-Date):\s+)?(\d{4})[-/](\d{2})[-/](\d{2})[T ]+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?",
    );
    if let Some(c) = iso.captures(l) {
        let off = c.get(8).and_then(|z| offset_of(z.as_str())).unwrap_or(local_offset);
        return to_ms(c[1].parse().ok()?, c[2].parse().ok()?, c[3].parse().ok()?, c[4].parse().ok()?, c[5].parse().ok()?, c[6].parse().ok()?, c.get(7).map_or("", |m| m.as_str()), off);
    }
    // Apache: [Sat Dec 05 13:26:23.123456 2026]
    static APACHE: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&APACHE, r"^\[[A-Za-z]{3} ([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))? (\d{4})\]").captures(l) {
        return to_ms(c[7].parse().ok()?, month(&c[1])?, c[2].parse().ok()?, c[3].parse().ok()?, c[4].parse().ok()?, c[5].parse().ok()?, c.get(6).map_or("", |m| m.as_str()), local_offset);
    }
    // syslog: Dec  5 13:26:23
    static SYSLOG: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&SYSLOG, r"^([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s").captures(l) {
        let mo = month(&c[1])?;
        let mut y = year_of(now_ms + local_offset * 1000);
        let mut t = to_ms(y, mo, c[2].parse().ok()?, c[3].parse().ok()?, c[4].parse().ok()?, c[5].parse().ok()?, c.get(6).map_or("", |m| m.as_str()), local_offset)?;
        if t > now_ms + 2 * 86_400_000 {
            y -= 1;
            t = to_ms(y, mo, c[2].parse().ok()?, c[3].parse().ok()?, c[4].parse().ok()?, c[5].parse().ok()?, c.get(6).map_or("", |m| m.as_str()), local_offset)?;
        }
        return Some(t);
    }
    // access logs: ... [05/Dec/2026:01:51:52 +0000] ...
    static CLF: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(&CLF, r"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]").captures(l) {
        let off = offset_of(&c[7]).unwrap_or(local_offset);
        return to_ms(c[3].parse().ok()?, month(&c[2])?, c[1].parse().ok()?, c[4].parse().ok()?, c[5].parse().ok()?, c[6].parse().ok()?, "", off);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_796_450_000_000; // 2026-12-05 ~05:53 UTC
    const WIB: i64 = 7 * 3600;

    #[test]
    fn civil_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11017);
        assert_eq!(year_of(NOW), 2026);
        assert_eq!(year_of(0), 1970);
        assert_eq!(year_of(days_from_civil(2024, 12, 31) * 86_400_000), 2024);
        assert_eq!(year_of(days_from_civil(2025, 1, 1) * 86_400_000), 2025);
    }

    #[test]
    fn timestamps() {
        let base = days_from_civil(2026, 12, 5) * 86_400_000;
        let at = |h: i64, m: i64, s: i64| base + (h * 3600 + m * 60 + s) * 1000;
        // local times are WIB (UTC+7)
        assert_eq!(parse_ts("Dec  5 13:26:23 vps1 sshd[1]: Failed password", NOW, WIB), Some(at(6, 26, 23)));
        assert_eq!(parse_ts("2026/12/05 07:59:58 [notice] 268#268: signal", NOW, WIB), Some(at(0, 59, 58)));
        assert_eq!(parse_ts("2026-12-05 11:09:58,123:DEBUG:certbot._internal.main", NOW, WIB), Some(at(4, 9, 58) + 123));
        assert_eq!(parse_ts("2026-12-05T13:26:23.5+07:00 host x", NOW, 0), Some(at(6, 26, 23) + 500));
        assert_eq!(parse_ts("2026-12-05T06:26:23Z x", NOW, WIB), Some(at(6, 26, 23)));
        assert_eq!(parse_ts("Start-Date: 2026-12-05  08:51:14", NOW, WIB), Some(at(1, 51, 14)));
        assert_eq!(parse_ts("Log started: 2026-12-05  13:26:23", NOW, WIB), Some(at(6, 26, 23)));
        assert_eq!(parse_ts("[Sat Dec 05 13:26:23.123456 2026] [core:error] [pid 1] x", NOW, WIB), Some(at(6, 26, 23) + 123));
        assert_eq!(parse_ts(r#"1.2.3.4 - - [05/Dec/2026:01:51:52 +0000] "GET / HTTP/1.1" 200 3459"#, NOW, WIB), Some(at(1, 51, 52)));
        assert_eq!(parse_ts("2026-12-05 13:26:23.123456 [INFO] [ols]", NOW, WIB), Some(at(6, 26, 23) + 123));
        // a syslog line from late December read in early January belongs to the previous year
        let jan2 = days_from_civil(2027, 1, 2) * 86_400_000;
        let dec31 = days_from_civil(2026, 12, 31) * 86_400_000 + (23 * 3600 - WIB) * 1000;
        assert_eq!(parse_ts("Dec 31 23:00:00 h x: y", jan2, WIB), Some(dec31));
        assert_eq!(parse_ts("  at java.lang.Thread.run", NOW, WIB), None);
        assert_eq!(parse_ts("Feb 30 10:00:00 bad", NOW, WIB).is_some(), true); // day validity is not calendar-exact; harmless
        assert_eq!(parse_ts("Foo  5 13:26:23 x", NOW, WIB), None);
    }

    #[test]
    fn levels() {
        assert_eq!(level_of("2026/12/05 07:59:58 [error] 1#1: open() failed", false), Level::Error);
        assert_eq!(level_of("2026/12/05 07:59:58 [warn] 1#1: upstream response is buffered", false), Level::Warn);
        assert_eq!(level_of("2026/12/05 07:59:58 [notice] 1#1: signal process started", false), Level::Info);
        assert_eq!(level_of("[Sat Dec 05 13:26:23 2026] [core:error] [pid 1] AH00126", false), Level::Error);
        assert_eq!(level_of("kernel: Out of memory: Killed process 123 (php-fpm)", false), Level::Info);
        assert_eq!(level_of("postfix/smtpd[1]: fatal: no SASL authentication mechanisms", false), Level::Error);
        assert_eq!(level_of("dovecot: master: Warning: SIGHUP received", false), Level::Warn);
        assert_eq!(level_of("2026-12-05 11:09:58,123:DEBUG:certbot", false), Level::Debug);
        assert_eq!(level_of("errors=0 reported", false), Level::Info); // whole words only
        assert_eq!(level_of(r#"1.2.3.4 - - [05/Dec/2026:01:51:52 +0000] "GET / HTTP/1.1" 502 157 "-" "curl""#, true), Level::Error);
        assert_eq!(level_of(r#"1.2.3.4 - - [05/Dec/2026:01:51:52 +0000] "GET /x HTTP/1.1" 404 0 "-" "curl""#, true), Level::Warn);
        assert_eq!(level_of(r#"1.2.3.4 - - [05/Dec/2026:01:51:52 +0000] "GET / HTTP/1.1" 200 3459 "-" "error-bot""#, true), Level::Info);
        assert_eq!(Level::from_priority(3), Level::Error);
        assert_eq!(Level::from_priority(4), Level::Warn);
        assert_eq!(Level::from_priority(6), Level::Info);
        assert_eq!(Level::from_priority(7), Level::Debug);
    }

    #[test]
    fn journal_json() {
        let v = json!({"__REALTIME_TIMESTAMP": "1796452697246289", "PRIORITY": "3", "MESSAGE": "boom", "SYSLOG_IDENTIFIER": "nginx", "__CURSOR": "s=1;i=2"});
        let e = journal_entry(&v).unwrap();
        assert_eq!(e.ts, 1796452697246);
        assert_eq!(e.level, Level::Error);
        assert_eq!(e.unit.as_deref(), Some("nginx"));
        assert_eq!(e.message, "boom");
        assert_eq!(e.pos.as_deref(), Some("s=1;i=2"));
        // binary message, no priority: level from the text
        let v = json!({"__REALTIME_TIMESTAMP": "1000", "MESSAGE": [104, 105, 32, 119, 97, 114, 110, 105, 110, 103], "_SYSTEMD_UNIT": "x.service"});
        let e = journal_entry(&v).unwrap();
        assert_eq!(e.message, "hi warning");
        assert_eq!(e.level, Level::Warn);
        assert_eq!(e.unit.as_deref(), Some("x.service"));
        assert!(journal_entry(&json!({"MESSAGE": "no time"})).is_none());
        let long = "x".repeat(MAX_MESSAGE + 50);
        let e = journal_entry(&json!({"__REALTIME_TIMESTAMP": "1", "MESSAGE": long})).unwrap();
        assert!(e.message.len() <= MAX_MESSAGE + 3);
        // the cursor never reaches the browser
        let mut e2 = e.clone();
        e2.pos = None;
        assert!(!serde_json::to_string(&e2).unwrap().contains("pos"));
    }

    #[test]
    fn filters() {
        let f = Filter { q: Some("Failed password".into()), ..Default::default() };
        let m = f.compile().unwrap();
        let e = |msg: &str, level| LogEntry { ts: 0, source: String::new(), level, unit: None, message: msg.into(), pos: None };
        assert!(m.matches(&e("sshd: failed PASSWORD for root", Level::Info)));
        assert!(!m.matches(&e("accepted publickey", Level::Info)));
        // plain text is not a regex
        let m = Filter { q: Some("a.c(".into()), ..Default::default() }.compile().unwrap();
        assert!(m.matches(&e("xa.c(y", Level::Info)));
        assert!(!m.matches(&e("abc(", Level::Info)));
        // case-sensitive regex + levels
        let m = Filter { q: Some(r"^Out of memory".into()), regex: true, case: true, levels: vec![Level::Error] }.compile().unwrap();
        assert!(m.matches(&e("Out of memory: Killed", Level::Error)));
        assert!(!m.matches(&e("out of memory: Killed", Level::Error)));
        assert!(!m.matches(&e("Out of memory: Killed", Level::Info)));
        // limits
        assert!(Filter { q: Some("x".repeat(MAX_PATTERN + 1)), ..Default::default() }.check().is_err());
        assert!(Filter { q: Some("(".into()), regex: true, ..Default::default() }.check().is_err());
        assert!(Filter { q: Some("a{1000}{1000}".into()), regex: true, ..Default::default() }.check().is_err());
        assert!(Filter { q: Some("(a+)+$".into()), regex: true, ..Default::default() }.check().is_ok()); // linear time anyway
        assert!(Filter::default().compile().unwrap().is_all());
    }

    #[test]
    fn whitelist() {
        assert_eq!(journal_units("nginx"), Some(vec!["nginx.service".to_string()]));
        assert_eq!(journal_units("kernel"), Some(vec![]));
        assert_eq!(journal_units("php8.3-fpm"), Some(vec!["php8.3-fpm.service".to_string()]));
        for bad in ["sshd; rm -rf /", "php9-fpm", "php8.3-fpm.service", "systemd-logind", "../nginx", ""] {
            assert!(journal_units(bad).is_none(), "{bad}");
            assert!(LogSrc::Journal { name: bad.into() }.check().is_err(), "{bad}");
        }
        assert!(journal_names().contains(&"php8.3-fpm".to_string()));
        assert_eq!(file_path("auth"), Some("/var/log/auth.log"));
        assert!(LogSrc::File { id: "/etc/shadow".into() }.check().is_err());
        assert!(LogSrc::File { id: "shadow".into() }.check().is_err());
        assert!(LogSrc::Site { owner: "andi".into(), site: "shop".into(), log: SiteLog::Error, engine: Default::default() }.check().is_ok());
        assert!(LogSrc::Site { owner: "andi".into(), site: "../x".into(), log: SiteLog::Error, engine: Default::default() }.check().is_err());
        let src = LogSrc::Journal { name: "nginx".into() };
        assert!(check_query(&src, &Filter::default(), 500, 1 << 20, Some("s=1;i=2")).is_ok());
        assert!(check_query(&src, &Filter::default(), 0, 1 << 20, None).is_err());
        assert!(check_query(&src, &Filter::default(), 500, MAX_SCAN + 1, None).is_err());
        assert!(check_query(&src, &Filter::default(), 500, 1, Some("a\nb")).is_err());
        // JSON shape the API sends
        assert_eq!(serde_json::to_value(&src).unwrap(), json!({"kind": "journal", "name": "nginx"}));
    }
}
