//! WAF and Fail2ban settings shared by the API and the agent.
//!
//! Two WAF layers, both per site/proxy:
//! - the light WAF: nginx-native rules (maps on URI/args/user agent, rate limit, IP allow/deny), almost free;
//! - ModSecurity v3 + OWASP CRS (optional, needs the dynamic module built by `Component::Modsecurity`).
//!
//! Blocks are logged to /var/log/nginx/cockpit/waf.log; Fail2ban's `neximus-waf` jail bans repeat offenders.
use crate::validate::{self, V};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WafMode {
    #[default]
    Off,
    /// detect and log only
    Log,
    Block,
}

/// WAF of one site or proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WafSite {
    /// light WAF (nginx rules)
    pub mode: WafMode,
    /// requests per second per IP, 0 = no rate limit
    pub rate_limit_rps: u32,
    pub burst: u32,
    /// only these IPs/networks may connect (empty = everyone)
    pub allow: Vec<String>,
    /// these IPs/networks are refused
    pub deny: Vec<String>,
    /// ModSecurity + OWASP CRS
    pub modsecurity: WafMode,
    /// CRS paranoia level 1-4
    pub paranoia: u8,
    /// CRS application exclusions: "wordpress", "nextcloud", "drupal", "phpmyadmin", "xenforo", "cpanel", "dokuwiki"
    pub app_exclusions: Vec<String>,
    /// CRS rule ids switched off for this site (false positives)
    pub disabled_rules: Vec<u32>,
    /// countries, bots, path limits, hotlink, password-protected paths (F6); missing in old rows = the safe preset
    pub protection: crate::protect::Protection,
}

impl Default for WafSite {
    fn default() -> Self {
        WafSite {
            mode: WafMode::Off,
            rate_limit_rps: 0,
            burst: 20,
            allow: vec![],
            deny: vec![],
            modsecurity: WafMode::Off,
            paranoia: 1,
            app_exclusions: vec![],
            disabled_rules: vec![],
            protection: Default::default(),
        }
    }
}

pub const CRS_EXCLUSIONS: &[&str] = &["wordpress", "nextcloud", "drupal", "phpmyadmin", "xenforo", "cpanel", "dokuwiki"];

impl WafSite {
    pub fn check(&self) -> V {
        if self.rate_limit_rps > 10_000 || self.burst > 100_000 {
            return Err("WAF: rate limit 0-10000 requests/s, burst 0-100000.".into());
        }
        if !(1..=4).contains(&self.paranoia) {
            return Err("WAF: paranoia level 1-4.".into());
        }
        if self.allow.len() > 500 || self.deny.len() > 5000 || self.disabled_rules.len() > 500 {
            return Err("WAF: too many entries.".into());
        }
        for c in self.allow.iter().chain(self.deny.iter()) {
            validate::cidr(c)?;
        }
        for e in &self.app_exclusions {
            if !CRS_EXCLUSIONS.contains(&e.as_str()) {
                return Err(format!("WAF: unknown application exclusion \"{e}\"."));
            }
        }
        if self.disabled_rules.iter().any(|r| !(900_000..=999_999).contains(r)) {
            return Err("WAF: CRS rule ids are 900000-999999.".into());
        }
        self.protection.check()
    }
}

/// Server-wide WAF settings (light WAF rule groups and global IP lists).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WafGlobal {
    /// refused on every site and proxy
    pub blacklist: Vec<String>,
    /// never blocked by the WAF or rate limits
    pub whitelist: Vec<String>,
    pub block_sqli: bool,
    pub block_xss: bool,
    pub block_traversal: bool,
    /// .env, .git, backups, dumps, wp-config.bak ...
    pub block_sensitive_files: bool,
    /// sqlmap, nikto, masscan, zgrab, ...
    pub block_scanners: bool,
    /// php in upload folders, eval-ish payloads, shell commands in args
    pub block_rce: bool,
}

impl Default for WafGlobal {
    fn default() -> Self {
        WafGlobal { blacklist: vec![], whitelist: vec![], block_sqli: true, block_xss: true, block_traversal: true, block_sensitive_files: true, block_scanners: true, block_rce: true }
    }
}

impl WafGlobal {
    pub fn check(&self) -> V {
        if self.blacklist.len() > 20_000 || self.whitelist.len() > 1000 {
            return Err("WAF: too many IP entries.".into());
        }
        for c in self.blacklist.iter().chain(self.whitelist.iter()) {
            validate::cidr(c)?;
        }
        Ok(())
    }
}

/// Jails the panel manages (filters written by the agent where the distro has none).
pub const F2B_JAILS: &[&str] = &["sshd", "neximus-panel", "neximus-waf", "nginx-limit-req", "nginx-botsearch", "pure-ftpd", "postfix", "dovecot", "recidive"];

/// A jail name as settings saved before release 0.2 spell it ("cockpit-panel", "cockpit-waf") → today's name.
pub fn f2b_jail_name(name: &str) -> &str {
    match name {
        "cockpit-panel" => "neximus-panel",
        "cockpit-waf" => "neximus-waf",
        other => other,
    }
}

/// What Fail2ban needs per platform family (docs/PLATFORMS.md): how bans reach the firewall and which packages the
/// journal backend and the ban action need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F2bPlatform {
    /// `[DEFAULT] banaction` / `banaction_allports` written to the panel's jail file. None: the distribution's default
    /// (Debian/Ubuntu, unchanged since before the port).
    /// - RHEL: firewalld rich rules, the same actions as `fail2ban-firewalld`'s jail.d/00-firewalld.conf. They live in
    ///   firewalld's runtime configuration only, the panel never runs `firewall-cmd --reload` (which would drop them)
    ///   and its Firewall page lists the permanent configuration, so bans never show up there. The ipset actions are
    ///   not used: they go through firewalld's deprecated direct (iptables) interface.
    /// - Arch: nftables (table `f2b-table`, separate from ufw's rules; a drop in either table wins). The ufw action
    ///   would add persistent rules to the list the panel's Firewall page numbers and deletes by number.
    pub banaction: Option<(&'static str, &'static str)>,
    /// package of the Python systemd bindings (the journal backend of the sshd, panel, mail and FTP jails)
    pub journal_pkg: &'static str,
    /// a command the ban action needs and the package that has it (Arch: `nft` from nftables)
    pub action_tool: Option<(&'static str, &'static str)>,
    /// read the effective `logtarget` (fail2ban.conf + fail2ban.d) for the recidive jail. Debian: always
    /// /var/log/fail2ban.log, as before the port.
    pub detect_logtarget: bool,
}

pub fn f2b_platform(p: &crate::platform::Platform) -> F2bPlatform {
    use crate::platform::Family;
    match p.family {
        Family::Debian => F2bPlatform { banaction: None, journal_pkg: "python3-systemd", action_tool: None, detect_logtarget: false },
        Family::Rhel => F2bPlatform {
            banaction: Some(("firewallcmd-rich-rules", "firewallcmd-rich-rules")),
            journal_pkg: "python3-systemd",
            action_tool: None,
            detect_logtarget: true,
        },
        Family::Arch => F2bPlatform {
            banaction: Some(("nftables-multiport", "nftables-allports")),
            journal_pkg: "python-systemd",
            action_tool: Some(("nft", "nftables")),
            detect_logtarget: true,
        },
    }
}

/// Where Fail2ban writes its own log (what the recidive jail reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum F2bLog {
    File(String),
    /// SYSTEMD-JOURNAL, SYSLOG, STDOUT/STDERR (under systemd): the journal of fail2ban.service
    Journal,
}

pub const F2B_DEFAULT_LOG: &str = "/var/log/fail2ban.log";

/// The effective `logtarget` from fail2ban's configuration texts in reading order (fail2ban.conf, fail2ban.d/*.conf,
/// fail2ban.local, fail2ban.d/*.local), as fail2ban's config parser sees it: `[Definition]` wins over `[DEFAULT]`, a
/// later file over an earlier one. None: not set.
pub fn f2b_logtarget(texts: &[&str]) -> Option<String> {
    let (mut default, mut definition) = (None, None);
    for t in texts {
        let mut section = String::new();
        for line in t.lines() {
            let l = line.trim();
            if l.starts_with('#') || l.starts_with(';') || l.is_empty() {
                continue;
            }
            if l.starts_with('[') && l.ends_with(']') {
                section = l[1..l.len() - 1].trim().to_string();
                continue;
            }
            let Some((k, v)) = l.split_once('=') else { continue };
            if k.trim() != "logtarget" {
                continue;
            }
            match section.as_str() {
                "DEFAULT" => default = Some(v.trim().to_string()),
                "Definition" => definition = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    definition.or(default)
}

/// A `logtarget` value → where the recidive jail reads (default: /var/log/fail2ban.log).
pub fn f2b_log(logtarget: Option<&str>) -> F2bLog {
    match logtarget.map(str::trim) {
        None | Some("") => F2bLog::File(F2B_DEFAULT_LOG.into()),
        Some(t) if t.starts_with('/') => F2bLog::File(t.split_whitespace().next().unwrap_or(t).to_string()),
        Some(_) => F2bLog::Journal,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct F2bJail {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub maxretry: Option<u32>,
    #[serde(default)]
    pub findtime: Option<u32>,
    /// seconds, -1 = forever
    #[serde(default)]
    pub bantime: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct F2bSettings {
    pub bantime: i64,
    pub findtime: u32,
    pub maxretry: u32,
    /// never banned (the admin's own IPs, monitoring)
    pub ignoreip: Vec<String>,
    pub jails: Vec<F2bJail>,
}

impl Default for F2bSettings {
    fn default() -> Self {
        let on = ["sshd", "neximus-panel", "neximus-waf", "nginx-limit-req", "pure-ftpd", "postfix", "dovecot", "recidive"];
        F2bSettings {
            bantime: 3600,
            findtime: 600,
            maxretry: 5,
            ignoreip: vec!["127.0.0.1/8".into(), "::1".into()],
            jails: F2B_JAILS.iter().map(|j| F2bJail { name: j.to_string(), enabled: on.contains(j), maxretry: None, findtime: None, bantime: None }).collect(),
        }
    }
}

impl F2bSettings {
    pub fn check(&self) -> V {
        if self.bantime != -1 && !(60..=31_536_000).contains(&self.bantime) {
            return Err("Fail2ban: ban time 60 s to 1 year, or -1 (forever).".into());
        }
        if !(60..=604_800).contains(&self.findtime) || !(1..=100).contains(&self.maxretry) {
            return Err("Fail2ban: find time 60 s-7 days, max retry 1-100.".into());
        }
        for ip in &self.ignoreip {
            validate::cidr(ip)?;
        }
        for j in &self.jails {
            if !F2B_JAILS.contains(&j.name.as_str()) {
                return Err(format!("Fail2ban: unknown jail \"{}\".", j.name));
            }
            if j.maxretry.is_some_and(|m| !(1..=100).contains(&m)) || j.findtime.is_some_and(|f| !(60..=604_800).contains(&f)) {
                return Err(format!("Fail2ban: bad values for {}.", j.name));
            }
            if j.bantime.is_some_and(|b| b != -1 && !(60..=31_536_000).contains(&b)) {
                return Err(format!("Fail2ban: bad ban time for {}.", j.name));
            }
        }
        Ok(())
    }
}

/// One-click applications installed into an existing site's web root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Wordpress,
    Laravel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDb {
    pub name: String,
    pub user: String,
    pub password: String,
    #[serde(default = "localhost")]
    pub host: String,
}

fn localhost() -> String {
    "localhost".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Family, Platform};

    #[test]
    fn f2b_per_family() {
        let d = f2b_platform(&Platform::generic(Family::Debian));
        // Debian/Ubuntu: nothing new in the jail file (the distribution's banaction, the file log)
        assert_eq!(d.banaction, None);
        assert_eq!(d.journal_pkg, "python3-systemd");
        assert!(!d.detect_logtarget && d.action_tool.is_none());
        let r = f2b_platform(&Platform::generic(Family::Rhel));
        assert_eq!(r.banaction, Some(("firewallcmd-rich-rules", "firewallcmd-rich-rules")));
        assert_eq!(r.journal_pkg, "python3-systemd");
        assert!(r.detect_logtarget && r.action_tool.is_none());
        let a = f2b_platform(&Platform::generic(Family::Arch));
        assert_eq!(a.banaction, Some(("nftables-multiport", "nftables-allports")));
        assert_eq!(a.journal_pkg, "python-systemd");
        assert_eq!(a.action_tool, Some(("nft", "nftables")));
    }

    #[test]
    fn logtarget() {
        // fail2ban.conf of EPEL 9 / Arch (the relevant lines)
        let conf = "[DEFAULT]\n# Option: logtarget\n#   Values: [ STDOUT | STDERR | SYSLOG | SYSOUT | SYSTEMD-JOURNAL | FILE ]  Default: STDERR\nloglevel = INFO\nlogtarget = /var/log/fail2ban.log\nsyslogsocket = auto\n[Definition]\n";
        // upstream (EPEL 9, Arch) ships it in [DEFAULT], which [Definition] inherits
        assert_eq!(f2b_logtarget(&[conf]).as_deref(), Some("/var/log/fail2ban.log"));
        assert_eq!(f2b_log(None), F2bLog::File("/var/log/fail2ban.log".into()));
        // [Definition] wins over [DEFAULT], in a later file too
        assert_eq!(f2b_logtarget(&["[Definition]\nlogtarget = STDOUT\n[DEFAULT]\nlogtarget = /x.log\n"]).as_deref(), Some("STDOUT"));
        let def = "[Definition]\nloglevel = INFO\nlogtarget = /var/log/fail2ban.log\n";
        assert_eq!(f2b_logtarget(&[def]).as_deref(), Some("/var/log/fail2ban.log"));
        // a later file (fail2ban.d/*.local) wins
        let local = "# admin\n[Definition]\nlogtarget = SYSTEMD-JOURNAL\n";
        let t = f2b_logtarget(&[def, local]);
        assert_eq!(t.as_deref(), Some("SYSTEMD-JOURNAL"));
        assert_eq!(f2b_log(t.as_deref()), F2bLog::Journal);
        assert_eq!(f2b_log(Some("SYSLOG")), F2bLog::Journal);
        assert_eq!(f2b_log(Some("/var/log/f2b.log")), F2bLog::File("/var/log/f2b.log".into()));
        // other sections are ignored
        assert_eq!(f2b_logtarget(&["[Thread]\nlogtarget = STDOUT\n"]), None);
    }
}
