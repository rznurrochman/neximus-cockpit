//! Shared state of the web API.
use crate::agent::AgentClient;
use crate::crypto::Vault;
use crate::jobs::Jobs;
use cockpit_proto::platform::{self, PlatformInfo};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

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
            db_path: var("COCKPIT_DB", "/var/lib/neximus/cockpit.db").into(),
            key_file: var("COCKPIT_KEY_FILE", "/etc/neximus/secret.key").into(),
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

// ------------------------------------------------------------------ platform (proto/src/platform.rs, docs/PLATFORMS.md)

/// Local detection (no facts), made once at startup by `init_platform`.
static LOCAL_PLATFORM: OnceLock<PlatformInfo> = OnceLock::new();
/// The agent's last `Op::Platform` answer (with facts) and when it came.
static AGENT_PLATFORM: RwLock<Option<(PlatformInfo, Instant)>> = RwLock::new(None);

/// Detects the platform from /etc/os-release and makes it cockpit_proto's host platform, so the API names services,
/// packages and paths like the agent does. Called by main before anything else; tests never call it (generic
/// Debian family).
pub fn init_platform() -> &'static PlatformInfo {
    LOCAL_PLATFORM.get_or_init(|| {
        let (p, supported, reason) = platform::detect_or_fallback(&std::fs::read_to_string("/etc/os-release").unwrap_or_default());
        if let Some(r) = &reason {
            tracing::warn!("{r} Continuing as the {} family.", p.family.as_str());
        }
        platform::set_host(p.clone());
        p.info(supported, reason, None)
    })
}

impl AppState {
    /// The platform of this server: the agent's last answer (with facts), else the local detection (facts: null).
    pub fn platform(&self) -> PlatformInfo {
        if let Some((p, _)) = AGENT_PLATFORM.read().ok().and_then(|g| g.clone()) {
            return p;
        }
        LOCAL_PLATFORM.get().cloned().unwrap_or_else(|| platform::host().info(true, None, None))
    }

    /// Asks the agent again (systemd, SELinux, cgroup v2, installed PHP builds). False when it did not answer.
    pub async fn refresh_platform(&self) -> bool {
        let answer = self.agent.call("system", cockpit_proto::Op::Platform).await.ok().and_then(|v| serde_json::from_value::<PlatformInfo>(v).ok());
        let Some(p) = answer else { return false };
        // the API's PHP layout follows the installed builds too (Arch slots)
        platform::set_host_php_slots(p.facts.as_ref().map(|f| f.php_slots.clone()).unwrap_or_default());
        if let Ok(mut g) = AGENT_PLATFORM.write() {
            *g = Some((p, Instant::now()));
        }
        true
    }

    /// The cached answer when it is younger than `max_age`, else a refresh first (local detection when the agent is
    /// down).
    pub async fn platform_fresh(&self, max_age: Duration) -> PlatformInfo {
        let fresh = AGENT_PLATFORM.read().ok().is_some_and(|g| g.as_ref().is_some_and(|(_, at)| at.elapsed() < max_age));
        if !fresh {
            self.refresh_platform().await;
        }
        self.platform()
    }
}
