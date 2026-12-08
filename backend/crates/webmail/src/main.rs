//! Cockpit Webmail: a small webmail service for mailbox owners (IMAP/SMTP/ManageSieve on the local mail server).
mod compose;
mod config;
mod crypto;
mod error;
mod imap;
#[cfg(test)]
mod itest;
mod mailview;
mod managesieve;
mod net;
mod roundcube;
mod routes;
mod sanitize;
mod session;
mod sieve;
mod smtp;
mod spa;
mod state;
mod totp;
mod utf7;
mod vcard;

use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "neximus-webmail", version, about = "Neximus Cockpit Webmail service")]
struct Cli {
    /// Service configuration (TOML).
    #[arg(long = "conf", env = "COCKPIT_WEBMAIL_CONFIG", default_value = config::DEFAULT_PATH, global = true)]
    conf: PathBuf,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the HTTP service (default).
    Serve,
    /// Import identities and contacts from a Roundcube installation (run as root).
    ImportRoundcube {
        /// Roundcube's config/config.inc.php
        #[arg(long)]
        config: PathBuf,
    },
    /// Check IMAP, SMTP and ManageSieve reachability; prints JSON.
    Check,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .init();
    let cli = Cli::parse();
    // systemd < 250 has no %d specifier: under LoadCredential= the default path becomes $CREDENTIALS_DIRECTORY/webmail.toml
    let conf = match std::env::var_os("CREDENTIALS_DIRECTORY") {
        Some(dir) if cli.conf == std::path::Path::new(config::DEFAULT_PATH) && std::path::Path::new(&dir).join("webmail.toml").is_file() => {
            std::path::Path::new(&dir).join("webmail.toml")
        }
        _ => cli.conf.clone(),
    };
    let cfg = config::Config::load(&conf)?;
    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => serve(cfg).await,
        Cmd::Check => {
            let imap_ok = match net::Endpoint::parse(&cfg.imap) {
                Ok(ep) => imap::Imap::connect(&ep, cfg.imap_tls).await.map(|i| tokio::spawn(i.logout())).is_ok(),
                Err(_) => false,
            };
            let smtp_ok = match net::Endpoint::parse(&cfg.smtp) {
                Ok(ep) => smtp::probe(&ep).await,
                Err(_) => false,
            };
            let sieve_ok = match net::Endpoint::parse(&cfg.sieve) {
                Ok(ep) => managesieve::probe(&ep).await,
                Err(_) => false,
            };
            println!("{}", serde_json::json!({"imap_ok": imap_ok, "smtp_ok": smtp_ok, "sieve_ok": sieve_ok, "version": env!("CARGO_PKG_VERSION")}));
            Ok(())
        }
        Cmd::ImportRoundcube { config } => {
            let result = roundcube::import(&config, &cfg.state_dir).await?;
            chown_state(&cfg.state_dir);
            println!("{result}");
            Ok(())
        }
    }
}

/// After running as root, hand the database back to the service user.
fn chown_state(dir: &Path) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let name = std::ffi::CString::new(config::SERVICE_USER).expect("name");
    let pw = unsafe { libc::getpwnam(name.as_ptr()) };
    if pw.is_null() {
        return;
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    for f in ["webmail.db", "webmail.db-wal", "webmail.db-shm", "server.key"] {
        let p = dir.join(f);
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) {
            unsafe {
                libc::chown(c.as_ptr(), uid, gid);
            }
        }
    }
}

async fn serve(cfg: config::Config) -> anyhow::Result<()> {
    let listen = cfg.listen.clone();
    let state = Arc::new(state::AppState::new(cfg).await?);
    state.clone().spawn_housekeeping();
    let app = routes::router(state);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!("neximus-webmail {} listening on {listen}", env!("CARGO_PKG_VERSION"));
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        })
        .await?;
    Ok(())
}
