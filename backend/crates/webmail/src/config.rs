//! `/etc/neximus/webmail.toml` (every key optional).
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DEFAULT_PATH: &str = "/etc/neximus/webmail.toml";
/// System user of the service (owns the state folder; systemd unit neximus-webmail.service).
pub const SERVICE_USER: &str = "neximus-webmail";

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    /// IMAP server, implicit TLS unless `imap_tls = false` (plain is only accepted for loopback addresses).
    pub imap: String,
    pub imap_tls: bool,
    /// SMTP submission: port 465 = implicit TLS, otherwise STARTTLS (required unless loopback).
    pub smtp: String,
    /// ManageSieve; Filters / vacation are disabled when it does not answer.
    pub sieve: String,
    pub max_upload_mb: u64,
    pub session_idle_minutes: i64,
    pub remember_days: i64,
    pub state_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7810".into(),
            imap: "127.0.0.1:993".into(),
            imap_tls: true,
            smtp: "127.0.0.1:587".into(),
            sieve: "127.0.0.1:4190".into(),
            max_upload_mb: 25,
            session_idle_minutes: 120,
            remember_days: 14,
            state_dir: PathBuf::from("/var/lib/neximus-webmail"),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let mut cfg = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str::<Config>(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => return Err(anyhow::anyhow!("{}: {e}", path.display())),
        };
        if let Ok(dir) = std::env::var("STATE_DIRECTORY") {
            // systemd StateDirectory= wins when the config does not set one explicitly.
            if cfg.state_dir == Config::default().state_dir && !dir.is_empty() {
                cfg.state_dir = PathBuf::from(dir.split(':').next().unwrap_or(&dir));
            }
        }
        cfg.max_upload_mb = cfg.max_upload_mb.clamp(1, 200);
        cfg.session_idle_minutes = cfg.session_idle_minutes.clamp(5, 24 * 60);
        cfg.remember_days = cfg.remember_days.clamp(1, 90);
        Ok(cfg)
    }

    pub fn max_upload_bytes(&self) -> u64 {
        self.max_upload_mb * 1024 * 1024
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_config() {
        let c: Config = toml::from_str("imap = \"127.0.0.1:1993\"\nmax_upload_mb = 10").unwrap();
        assert_eq!(c.imap, "127.0.0.1:1993");
        assert_eq!(c.smtp, "127.0.0.1:587");
        assert_eq!(c.max_upload_mb, 10);
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
    }
}
