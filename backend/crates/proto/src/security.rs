//! WAF and Fail2ban settings shared by the API and the agent.
//!
//! Two WAF layers, both per site/proxy:
//! - the light WAF: nginx-native rules (maps on URI/args/user agent, rate limit, IP allow/deny), almost free;
//! - ModSecurity v3 + OWASP CRS (optional, needs the dynamic module built by `Component::Modsecurity`).
//!
//! Blocks are logged to /var/log/nginx/cockpit/waf.log; Fail2ban's `cockpit-waf` jail bans repeat offenders.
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
pub const F2B_JAILS: &[&str] = &["sshd", "cockpit-panel", "cockpit-waf", "nginx-limit-req", "nginx-botsearch", "pure-ftpd", "postfix", "dovecot", "recidive"];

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
        let on = ["sshd", "cockpit-panel", "cockpit-waf", "nginx-limit-req", "pure-ftpd", "postfix", "dovecot", "recidive"];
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
