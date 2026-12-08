//! The contract between the web API (`neximus`, non-root) and the root agent (`neximus-agent`): typed operations
//! (never shell text), the specs of what the agent writes (sites, proxies, PHP pools), input validation shared by
//! both sides, and the nginx / PHP-FPM templates. The agent validates every request again: the API is not trusted
//! to have done it.
pub mod apprun;
pub mod archive;
pub mod bot;
pub mod cfiles;
pub mod dbtune;
pub mod engines;
pub mod fullbackup;
pub mod imgupd;
pub mod logs;
pub mod mailops;
pub mod maintenance;
pub mod malware;
pub mod nginxconf;
pub mod ops;
pub mod paths;
pub mod php;
pub mod platform;
pub mod protect;
pub mod render;
pub mod rewrite;
pub mod security;
pub mod spec;
pub mod uptime;
pub mod validate;
pub mod wire;
pub mod wordpress;

pub use ops::*;
pub use spec::*;
