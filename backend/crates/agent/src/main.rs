//! cockpit-agent: the root half of Neximus Cockpit. It performs typed operations (`cockpit_proto::Op`) for the
//! web API over a Unix socket; nothing it receives is ever run as shell text.
//!
//!   cockpit-agent [serve]                      the daemon (systemd: cockpit-agent.service)
//!   cockpit-agent op '<json Op>'               one op, here, as root; frames on stdout (installer, migration)
//!   cockpit-agent bootstrap [--panel-port N]   nginx base files + the panel's own HTTPS port
//!   cockpit-agent backup-fetch --spec F --out D [--set latest|ID] [--hostname H] [--list]   disaster recovery
mod apprun;
mod backup;
mod botops;
mod certs;
mod cfiles;
mod cmd;
mod config;
mod cron;
mod dbadmin;
mod dbtune;
mod dispatch;
mod engines;
mod extras;
mod files;
mod firewall;
mod fsx;
mod ftp;
mod fullbackup;
mod imgupd;
mod log;
mod logs;
mod mail;
mod maintenance;
mod php;
mod protect;
mod remote;
mod s3;
mod security;
mod server;
mod services;
mod sys;
mod mailops;
mod malware;
mod tenants;
mod terminal;
mod transfer;
mod tsafe;
#[cfg(test)]
mod testutil;
mod web;
mod uptime;
mod webmail;
mod wordpress;

fn usage() -> ! {
    eprintln!("usage: cockpit-agent [serve] | op '<json>' | bootstrap [--panel-port N] [--api-port N] | --version");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time() // journald adds the time
        .init();
    unsafe {
        libc::umask(0o022);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let need_root = || {
        if unsafe { libc::geteuid() } != 0 {
            // development: an agent on another socket may run as a normal user (it can only do what that user can)
            if std::env::var_os("COCKPIT_AGENT_SOCKET").is_some() {
                eprintln!("cockpit-agent: not root, development mode (most operations will fail).");
                return;
            }
            eprintln!("cockpit-agent must run as root.");
            std::process::exit(1);
        }
    };
    match args.first().map(String::as_str) {
        None | Some("serve") => {
            need_root();
            if let Err(e) = server::serve().await {
                eprintln!("cockpit-agent: {e:#}");
                std::process::exit(1);
            }
        }
        Some("op") => {
            need_root();
            let Some(json) = args.get(1) else { usage() };
            std::process::exit(server::run_local(json).await);
        }
        Some("bootstrap") => {
            need_root();
            let cfg = config::load();
            let mut panel = cfg.panel_port;
            let mut api = cfg.api_port;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--panel-port" => panel = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
                    "--api-port" => api = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
                    _ => usage(),
                }
                i += 2;
            }
            match web::bootstrap(Some(panel), api).await {
                Ok(v) => println!("{v}"),
                Err(e) => {
                    eprintln!("bootstrap failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("backup-fetch") => {
            // disaster recovery (scripts/restore-server.sh): fetch + decrypt + check a set from a destination
            need_root();
            std::process::exit(fullbackup::cli_fetch(&args[1..]).await);
        }
        Some("--version") | Some("-V") => println!("cockpit-agent {}", env!("CARGO_PKG_VERSION")),
        _ => usage(),
    }
}
