//! Shared state of the web API.
use crate::agent::AgentClient;
use crate::crypto::Vault;
use crate::jobs::Jobs;
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Config {
    /// address the API listens on (nginx proxies the panel port to it)
    pub listen: String,
    pub db_path: PathBuf,
    pub key_file: PathBuf,
    pub agent_socket: PathBuf,
    /// cookies get `Secure` (off only for local development over http)
    pub secure_cookies: bool,
    /// development: allow the Vite dev server origin
    pub dev_origin: Option<String>,
}

impl Config {
    pub fn from_env() -> Config {
        let var = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        Config {
            listen: var("COCKPIT_LISTEN", "127.0.0.1:7800"),
            db_path: var("COCKPIT_DB", "/var/lib/cockpit/cockpit.db").into(),
            key_file: var("COCKPIT_KEY_FILE", "/etc/cockpit/secret.key").into(),
            agent_socket: var("COCKPIT_AGENT_SOCKET", cockpit_proto::paths::AGENT_SOCKET).into(),
            secure_cookies: var("COCKPIT_SECURE_COOKIES", "1") != "0",
            dev_origin: std::env::var("COCKPIT_DEV_ORIGIN").ok(),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: SqlitePool,
    pub agent: AgentClient,
    pub vault: Vault,
    /// HS256 key of access tokens (derived from the vault key, so restarts keep sessions)
    pub jwt_key: Arc<Vec<u8>>,
    pub jobs: Jobs,
    pub docker: Option<bollard::Docker>,
    pub limiter: crate::util::RateLimiter,
    pub stats: crate::system::StatsHub,
}
