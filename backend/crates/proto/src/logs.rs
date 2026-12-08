//! Logs system (phase 11): the fixed source whitelist, the entry shape, filters, timestamp and level heuristics.
//! Shared by the agent (reads journal/files as root) and the API (containers, audit, merging, alerts).
use crate::platform::{self, Family, Feature, FirewallKind, PhpLayout, Platform};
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

/// What a journal source reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalSel {
    /// the kernel ring (`journalctl -k`)
    Kernel,
    /// the whole journal (the journal side of `file:syslog` where the family writes no such file)
    All,
    /// `-u <unit>` each (globs allowed)
    Units(Vec<String>),
    /// journal field matches, any of them (`journalctl A + B`): syslog facilities, an identifier
    Any(Vec<String>),
}

impl JournalSel {
    /// Units whose presence makes the source available (empty: always available).
    pub fn units(&self) -> Vec<String> {
        match self {
            JournalSel::Units(u) => u.clone(),
            JournalSel::Any(m) => m.iter().filter_map(|x| x.strip_prefix("_SYSTEMD_UNIT=")).map(str::to_string).collect(),
            JournalSel::Kernel | JournalSel::All => vec![],
        }
    }
}

/// Journal sources, as named and mapped on Debian/Ubuntu (the list before the port): name → units. Other families
/// map every unit that is a logical service name (`ssh.service`, `cron.service`, `redis-server.service`,
/// `ufw.service`, `apache2.service`, `pure-ftpd.service`) through `Platform::unit` (`journal_sel_on`).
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
    ("neximus-panel", &["neximus-panel.service"]),
    ("neximus-agent", &["neximus-agent.service"]),
    ("neximus-webmail", &["neximus-webmail.service"]),
    ("cron", &["cron.service"]),
    ("ssh", &["ssh.service", "sshd.service"]),
    ("apache2", &["apache2.service"]),
    ("lshttpd", &["lshttpd.service", "lsws.service"]),
    ("ufw", &["ufw.service"]),
    ("kernel", &[]),
];

/// The listed name of a fixed journal source on a platform; None = not offered there. The firewall source is named
/// after the firewall (`ufw` / `firewalld`); OpenLiteSpeed is not offered on Arch.
fn listed_name(p: &Platform, name: &'static str) -> Option<&'static str> {
    match name {
        "ufw" if p.firewall() == FirewallKind::Firewalld => Some("firewalld"),
        "lshttpd" if !p.supports(Feature::Openlitespeed) => None,
        n => Some(n),
    }
}

/// The fixed journal names of this host, then one `php<v>-fpm` per PHP version it offers.
pub fn journal_names() -> Vec<String> {
    let p = platform::host();
    journal_names_on(p, &p.php())
}

/// `journal_names` of a platform. Debian: the fixed list, then every supported PHP version (as before the port; the
/// agent greys out those without a unit). RHEL/Arch: the PHP builds installed on the host (`host_php()` slots; Arch
/// units php-fpm / php-fpm-legacy, Remi php<XY>-php-fpm), or what the platform offers while they are not known yet.
pub fn journal_names_on(p: &Platform, php: &PhpLayout) -> Vec<String> {
    let mut v: Vec<String> = JOURNAL.iter().filter_map(|(n, _)| listed_name(p, n)).map(str::to_string).collect();
    let versions: Vec<String> = match p.family {
        Family::Debian => crate::php::PHP_VERSIONS.iter().map(|x| x.to_string()).collect(),
        _ if !php.slots.is_empty() => {
            let mut x: Vec<String> = php.slots.iter().map(|s| s.version.clone()).filter(|v| php.resolve(v).is_some()).collect();
            x.sort_by_key(|v| v.split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
            x.dedup();
            x
        }
        _ => php.offered_versions(),
    };
    v.extend(versions.iter().map(|x| format!("php{x}-fpm")));
    v
}

/// Units of a journal source on this host (empty = not a unit source: the kernel, field matches), None = not in the
/// whitelist. Kept for callers that only validate a name; readers use `journal_sel`.
pub fn journal_units(name: &str) -> Option<Vec<String>> {
    journal_sel(name).map(|s| match s {
        JournalSel::Units(u) => u,
        _ => vec![],
    })
}

/// What a journal source reads on this host; None = not in the whitelist.
pub fn journal_sel(name: &str) -> Option<JournalSel> {
    let p = platform::host();
    journal_sel_on(p, &p.php(), name)
}

pub fn journal_sel_on(p: &Platform, php: &PhpLayout, name: &str) -> Option<JournalSel> {
    // the panel's own sources as release 0.1 named them (saved log alerts may still use these ids)
    let name = match name {
        "cockpit" => "neximus-panel",
        "cockpit-agent" => "neximus-agent",
        "cockpit-webmail" => "neximus-webmail",
        // the firewall under any of its names, outside Debian (Debian keeps exactly its old whitelist)
        "firewall" | "firewalld" if p.family != Family::Debian => "ufw",
        n => n,
    };
    if name == "kernel" {
        return Some(JournalSel::Kernel);
    }
    if let Some((n, units)) = JOURNAL.iter().find(|(n, _)| *n == name) {
        listed_name(p, n)?;
        if p.family == Family::Debian {
            return Some(JournalSel::Units(units.iter().map(|s| s.to_string()).collect()));
        }
        // Arch's FTP server runs in a container: it logs through /dev/log under its own identifier, not the unit's
        if *n == "pure-ftpd" && p.ftp().is_container() {
            let unit = p.unit("pure-ftpd").unwrap_or_default();
            return Some(JournalSel::Any(vec![format!("_SYSTEMD_UNIT={unit}.service"), "SYSLOG_IDENTIFIER=pure-ftpd".into()]));
        }
        let mut out: Vec<String> = Vec::new();
        for u in units.iter() {
            let base = u.strip_suffix(".service").unwrap_or(u);
            // logical names (and `ufw`, the firewall's old name) map to this platform's unit; others stay as they are
            let unit = p.unit_with(base, php).map(|x| format!("{x}.service")).unwrap_or_else(|| u.to_string());
            if !out.contains(&unit) {
                out.push(unit);
            }
        }
        // RHEL 10 / Arch replaced Redis by Valkey; RHEL 8/9 name the unit redis: either may be installed
        if *n == "redis" {
            for alt in ["redis.service", "valkey.service"] {
                if !out.iter().any(|x| x == alt) {
                    out.push(alt.to_string());
                }
            }
        }
        return Some(JournalSel::Units(out));
    }
    // an app site's service (phase 12 F9): "app-<site>"
    if let Some(site) = name.strip_prefix("app-") {
        crate::validate::slug(site).ok()?;
        return Some(JournalSel::Units(vec![crate::apprun::unit_name(site)]));
    }
    let v = name.strip_prefix("php")?.strip_suffix("-fpm")?;
    crate::validate::php_version(v).ok()?;
    if p.family == Family::Debian {
        return Some(JournalSel::Units(vec![format!("php{v}-fpm.service")]));
    }
    // RHEL: php83-php-fpm; Arch: php-fpm / php-fpm-legacy of the slot that has this version (unknown: not offered)
    let unit = p.unit_with(&format!("php{v}-fpm"), php)?;
    Some(JournalSel::Units(vec![format!("{unit}.service")]))
}

/// File sources of a platform: (id, path, label). Debian = the list before the port; RHEL = `Platform::log_files`;
/// Arch = `Platform::log_files` plus the shared ids `syslog`, `auth` and `mail`, read from the journal (Arch writes no
/// such files), so saved alerts, default views and links work on every family. Their "path" is a description.
pub fn files_on(p: &Platform) -> &'static [(&'static str, &'static str, &'static str)] {
    match p.family {
        Family::Arch => {
            static ARCH: OnceLock<Vec<(&'static str, &'static str, &'static str)>> = OnceLock::new();
            ARCH.get_or_init(|| {
                let mut v = vec![
                    ("syslog", JOURNAL_ALL, "system journal"),
                    ("auth", JOURNAL_AUTH, "auth (SSH, sudo)"),
                    ("mail", JOURNAL_MAIL, "mail"),
                ];
                v.extend(p.log_files().iter().copied().filter(|f| !["syslog", "auth", "mail"].contains(&f.0)));
                v
            })
        }
        _ => p.log_files(),
    }
}

const JOURNAL_ALL: &str = "journal: every message";
const JOURNAL_AUTH: &str = "journal: facilities auth, authpriv";
const JOURNAL_MAIL: &str = "journal: facility mail";

/// File sources of this host (see `files_on`).
pub fn files() -> &'static [(&'static str, &'static str, &'static str)] {
    files_on(platform::host())
}

/// The file sources of this host as a value that iterates like the old `FILES` slice (`for (id, path, label) in
/// logs::FILES`), so existing callers list the host's files without a change. Debian: the list before the port.
pub const FILES: HostFiles = HostFiles;

#[derive(Clone, Copy)]
pub struct HostFiles;

impl HostFiles {
    pub fn as_slice(self) -> &'static [(&'static str, &'static str, &'static str)] {
        files()
    }
}

impl IntoIterator for HostFiles {
    type Item = &'static (&'static str, &'static str, &'static str);
    type IntoIter = std::slice::Iter<'static, (&'static str, &'static str, &'static str)>;
    fn into_iter(self) -> Self::IntoIter {
        files().iter()
    }
}

impl std::fmt::Debug for HostFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(files().iter()).finish()
    }
}

impl PartialEq<HostFiles> for &[(&str, &str, &str)] {
    fn eq(&self, _: &HostFiles) -> bool {
        *self == files()
    }
}

/// How a file source is read on a platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSource {
    /// the file (None: the family writes none, the journal is read instead)
    pub path: Option<&'static str>,
    /// read from the journal when the file does not exist (outside Debian: no rsyslog installed, Arch)
    pub journal: Option<JournalSel>,
}

/// The journal side of a shared file id outside Debian.
fn journal_twin(p: &Platform, id: &str) -> Option<JournalSel> {
    if p.family == Family::Debian {
        return None;
    }
    match id {
        "syslog" => Some(JournalSel::All),
        "auth" => Some(JournalSel::Any(vec!["SYSLOG_FACILITY=4".into(), "SYSLOG_FACILITY=10".into()])),
        "mail" => Some(JournalSel::Any(vec!["SYSLOG_FACILITY=2".into()])),
        "kern" => Some(JournalSel::Kernel),
        _ => None,
    }
}

pub fn file_source_on(p: &Platform, id: &str) -> Option<FileSource> {
    let (_, path, _) = files_on(p).iter().find(|(i, _, _)| *i == id)?;
    Some(FileSource { path: path.starts_with('/').then_some(*path), journal: journal_twin(p, id) })
}

/// How a file source of this host is read; None = not in the whitelist.
pub fn file_source(id: &str) -> Option<FileSource> {
    file_source_on(platform::host(), id)
}

/// The listed path of a file source of this host (a description for journal-read ones); None = not in the whitelist.
pub fn file_path(id: &str) -> Option<&'static str> {
    files().iter().find(|(i, _, _)| *i == id).map(|(_, p, _)| *p)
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
            LogSrc::Journal { name } => journal_sel(name).map(|_| ()).ok_or_else(|| format!("Unknown journal source \"{name}\".")),
            LogSrc::File { id } => file_source(id).map(|_| ()).ok_or_else(|| format!("Unknown log file \"{id}\".")),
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
    // 2026-12-05T13:26:23.123+07:00 / 2026-12-05 13:26:23,123 / 2026/12/05 13:26:23 / Start-Date: 2026-12-05  08:51:14 /
    // [2026-12-05T13:26:23+0700] (pacman.log)
    static ISO: OnceLock<Regex> = OnceLock::new();
    let iso = re(
        &ISO,
        r"^\[?(?:(?:Start-Date|End-Date|Log started|Log ended|Commandline-Date):\s+)?(\d{4})[-/](\d{2})[-/](\d{2})[T ]+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?",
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
    use crate::platform::PhpSlot;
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
        // Arch: pacman.log; RHEL: dnf.log
        assert_eq!(parse_ts("[2026-12-05T13:26:23+0700] [ALPM] installed nginx (1.29.3-1)", NOW, 0), Some(at(6, 26, 23)));
        assert_eq!(parse_ts("2026-12-05T06:26:23+0000 DDEBUG Plugins were unloaded.", NOW, WIB), Some(at(6, 26, 23)));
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
        assert_eq!(journal_units("neximus-panel"), Some(vec!["neximus-panel.service".to_string()]));
        assert_eq!(journal_units("cockpit"), Some(vec!["neximus-panel.service".to_string()]));
        assert_eq!(journal_units("cockpit-webmail"), Some(vec!["neximus-webmail.service".to_string()]));
        assert!(!journal_names().iter().any(|n| n.starts_with("cockpit")));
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

    fn os(text: &str) -> Platform {
        platform::detect(text).unwrap()
    }
    fn deb() -> Platform {
        os(include_str!("../tests/fixtures/os-release/ubuntu2204"))
    }
    fn r9() -> Platform {
        os(include_str!("../tests/fixtures/os-release/rocky9"))
    }
    fn r10() -> Platform {
        os(include_str!("../tests/fixtures/os-release/alma10"))
    }
    fn arch() -> Platform {
        os(include_str!("../tests/fixtures/os-release/arch"))
    }
    fn units(p: &Platform, php: &PhpLayout, name: &str) -> Vec<String> {
        match journal_sel_on(p, php, name) {
            Some(JournalSel::Units(u)) => u,
            other => panic!("{name}: {other:?}"),
        }
    }

    /// Debian/Ubuntu: exactly the whitelist of release 0.2 (names, order, units, files).
    #[test]
    fn debian_sources_unchanged() {
        let p = deb();
        let php = p.php_with(vec![]);
        let names = journal_names_on(&p, &php);
        let fixed: Vec<&str> = JOURNAL.iter().map(|(n, _)| *n).collect();
        assert_eq!(names[..fixed.len()], fixed.iter().map(|s| s.to_string()).collect::<Vec<_>>()[..]);
        assert_eq!(names.len(), fixed.len() + crate::php::PHP_VERSIONS.len());
        for (n, u) in JOURNAL {
            let want = if u.is_empty() { JournalSel::Kernel } else { JournalSel::Units(u.iter().map(|s| s.to_string()).collect()) };
            assert_eq!(journal_sel_on(&p, &php, n), Some(want), "{n}");
        }
        assert_eq!(units(&p, &php, "php7.4-fpm"), ["php7.4-fpm.service"]);
        for bad in ["firewall", "firewalld", "php9-fpm"] {
            assert_eq!(journal_sel_on(&p, &php, bad), None, "{bad}");
        }
        assert_eq!(files_on(&p), p.log_files());
        assert_eq!(files_on(&p)[0], ("syslog", "/var/log/syslog", "syslog"));
        assert_eq!(file_source_on(&p, "auth"), Some(FileSource { path: Some("/var/log/auth.log"), journal: None }));
        assert_eq!(file_source_on(&p, "dnf"), None);
        // the host in unit tests is the generic Debian family: the compatibility value iterates the same list
        assert_eq!(FILES.into_iter().count(), p.log_files().len());
        assert_eq!(p.log_files(), FILES);
    }

    #[test]
    fn rhel_sources() {
        let p = r9();
        let php = p.php_with(vec![]);
        let names = journal_names_on(&p, &php);
        assert!(names.contains(&"firewalld".to_string()) && !names.contains(&"ufw".to_string()));
        assert!(names.contains(&"lshttpd".to_string()) && names.contains(&"php8.3-fpm".to_string()));
        assert_eq!(units(&p, &php, "firewalld"), ["firewalld.service"]);
        assert_eq!(units(&p, &php, "ufw"), ["firewalld.service"]); // saved alerts of a moved panel
        assert_eq!(units(&p, &php, "firewall"), ["firewalld.service"]);
        assert_eq!(units(&p, &php, "ssh"), ["sshd.service"]);
        assert_eq!(units(&p, &php, "cron"), ["crond.service"]);
        assert_eq!(units(&p, &php, "apache2"), ["httpd.service"]);
        assert_eq!(units(&p, &php, "redis"), ["redis.service", "valkey.service"]);
        assert_eq!(units(&r10(), &php, "redis"), ["valkey.service", "redis.service"]);
        assert_eq!(units(&p, &php, "pure-ftpd"), ["pure-ftpd.service", "pure-ftpd-mysql.service"]);
        assert_eq!(units(&p, &php, "php8.3-fpm"), ["php83-php-fpm.service"]);
        assert_eq!(units(&p, &php, "nginx"), ["nginx.service"]);
        assert_eq!(units(&p, &php, "neximus-panel"), ["neximus-panel.service"]);
        assert_eq!(units(&p, &php, "cockpit-agent"), ["neximus-agent.service"]);
        assert_eq!(journal_sel_on(&p, &php, "kernel"), Some(JournalSel::Kernel));
        // Remi offers fewer versions once the repositories were probed
        let probed = p.php_with(vec![]).with_repo(vec![PhpSlot { id: "8.3".into(), version: "8.3".into() }]);
        let names = journal_names_on(&p, &probed);
        assert!(names.contains(&"php8.3-fpm".to_string()) && !names.contains(&"php7.4-fpm".to_string()));
        // once the installed builds are known: exactly those
        let installed = p.php_with(vec![PhpSlot { id: "8.4".into(), version: "8.4".into() }, PhpSlot { id: "8.2".into(), version: "8.2".into() }]);
        let php_names: Vec<String> = journal_names_on(&p, &installed).into_iter().filter(|n| n.starts_with("php")).collect();
        assert_eq!(php_names, ["php8.2-fpm", "php8.4-fpm"]);
        assert_eq!(units(&p, &installed, "php8.4-fpm"), ["php84-php-fpm.service"]);
        // files: RHEL's own paths under the shared ids, the journal when rsyslog is missing
        let f = files_on(&p);
        assert_eq!(f, p.log_files());
        assert_eq!(file_source_on(&p, "syslog"), Some(FileSource { path: Some("/var/log/messages"), journal: Some(JournalSel::All) }));
        assert_eq!(file_source_on(&p, "auth").unwrap().path, Some("/var/log/secure"));
        assert_eq!(file_source_on(&p, "auth").unwrap().journal, Some(JournalSel::Any(vec!["SYSLOG_FACILITY=4".into(), "SYSLOG_FACILITY=10".into()])));
        assert_eq!(file_source_on(&p, "mail").unwrap().path, Some("/var/log/maillog"));
        assert_eq!(file_source_on(&p, "dnf").unwrap(), FileSource { path: Some("/var/log/dnf.log"), journal: None });
        for gone in ["apt-history", "dpkg", "kern", "ufw", "mail.err"] {
            assert_eq!(file_source_on(&p, gone), None, "{gone}");
        }
    }

    #[test]
    fn arch_sources() {
        let p = arch();
        let none = p.php_with(vec![]);
        let names = journal_names_on(&p, &none);
        assert!(!names.contains(&"lshttpd".to_string()), "OpenLiteSpeed is not offered on Arch");
        assert!(names.contains(&"ufw".to_string()));
        assert!(!names.iter().any(|n| n.starts_with("php")), "no PHP slot known: no PHP source");
        assert_eq!(journal_sel_on(&p, &none, "lshttpd"), None);
        assert_eq!(journal_sel_on(&p, &none, "php8.4-fpm"), None);
        let slots = p.php_with(vec![PhpSlot { id: "current".into(), version: "8.5".into() }, PhpSlot { id: "legacy".into(), version: "8.3".into() }]);
        let names = journal_names_on(&p, &slots);
        assert_eq!(names.iter().filter(|n| n.starts_with("php")).collect::<Vec<_>>(), ["php8.3-fpm", "php8.5-fpm"]);
        assert_eq!(units(&p, &slots, "php8.5-fpm"), ["php-fpm.service"]);
        assert_eq!(units(&p, &slots, "php8.3-fpm"), ["php-fpm-legacy.service"]);
        assert_eq!(units(&p, &slots, "cron"), ["cronie.service"]);
        assert_eq!(units(&p, &slots, "ufw"), ["ufw.service"]);
        assert_eq!(units(&p, &slots, "redis"), ["valkey.service", "redis.service"]);
        // the FTP container logs through /dev/log under its identifier
        assert_eq!(
            journal_sel_on(&p, &slots, "pure-ftpd"),
            Some(JournalSel::Any(vec![format!("_SYSTEMD_UNIT={}.service", crate::paths::os_name("pure-ftpd")), "SYSLOG_IDENTIFIER=pure-ftpd".into()]))
        );
        assert_eq!(journal_sel_on(&p, &slots, "pure-ftpd").unwrap().units(), [format!("{}.service", crate::paths::os_name("pure-ftpd"))]);
        // files: the shared ids come from the journal, then the platform's files
        let ids: Vec<&str> = files_on(&p).iter().map(|f| f.0).collect();
        assert_eq!(ids, ["syslog", "auth", "mail", "nginx-error", "nginx-access", "pacman", "letsencrypt", "fail2ban"]);
        assert_eq!(file_source_on(&p, "syslog"), Some(FileSource { path: None, journal: Some(JournalSel::All) }));
        assert_eq!(file_source_on(&p, "mail"), Some(FileSource { path: None, journal: Some(JournalSel::Any(vec!["SYSLOG_FACILITY=2".into()])) }));
        assert_eq!(file_source_on(&p, "pacman").unwrap().path, Some("/var/log/pacman.log"));
        assert_eq!(file_source_on(&p, "kern"), None);
        assert_eq!(file_source_on(&p, "secure"), None);
        assert!(JournalSel::All.units().is_empty() && JournalSel::Kernel.units().is_empty());
    }
}
