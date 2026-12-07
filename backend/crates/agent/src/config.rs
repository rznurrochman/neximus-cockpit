//! Optional /etc/cockpit/agent.toml (flat `key = value` lines; a tiny reader, no TOML dependency needed).
use std::collections::HashMap;

pub const FILE: &str = "/etc/cockpit/agent.toml";

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub allow_root_terminal: bool,
    pub mail_db: String,
    pub vmail_dir: String,
    pub panel_port: u16,
    pub api_port: u16,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig { allow_root_terminal: true, mail_db: "/www/vmail/postfixadmin.db".into(), vmail_dir: "/www/vmail".into(), panel_port: 7843, api_port: 7800 }
    }
}

pub fn load() -> AgentConfig {
    parse(&std::fs::read_to_string(FILE).unwrap_or_default())
}

pub fn parse(text: &str) -> AgentConfig {
    let mut m: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let d = AgentConfig::default();
    AgentConfig {
        allow_root_terminal: m.get("allow_root_terminal").map(|v| v != "false").unwrap_or(d.allow_root_terminal),
        mail_db: m.get("mail_db").cloned().unwrap_or(d.mail_db),
        vmail_dir: m.get("vmail_dir").cloned().unwrap_or(d.vmail_dir),
        panel_port: m.get("panel_port").and_then(|v| v.parse().ok()).unwrap_or(d.panel_port),
        api_port: m.get("api_port").and_then(|v| v.parse().ok()).unwrap_or(d.api_port),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        let c = super::parse("allow_root_terminal = false # no\npanel_port = 8443\nmail_db = \"/x.db\"\n");
        assert!(!c.allow_root_terminal);
        assert_eq!(c.panel_port, 8443);
        assert_eq!(c.mail_db, "/x.db");
        assert_eq!(c.api_port, 7800);
    }
}
