//! Neximus Cockpit web API: `neximus serve` (runs as the `neximus` user), plus admin commands for the installer
//! and the aaPanel migration.
mod access;
mod agent;
mod auth;
mod cronexpr;
mod ctar;
mod crypto;
mod db;
mod dnsx;
mod error;
mod import;
mod jobs;
mod login_security;
mod notify;
mod probe;
mod registry;
mod routes;
mod state;
mod system;
mod tasks;
mod tgbot;
mod totp;
mod usage;
mod util;
mod webauthn;

use clap::{Parser, Subcommand};
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "neximus", version, about = "Neximus Cockpit web hosting panel")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the web API and the SPA
    Serve,
    /// Create or reset an administrator (installer, lost password); `--allow-ip-reset` switches the panel IP allowlist off
    Admin {
        /// required unless --allow-ip-reset
        #[arg(long, required_unless_present = "allow_ip_reset")]
        username: Option<String>,
        /// read from stdin when omitted
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// emergency: disable the panel IP allowlist and drop an unconfirmed change (locked out)
        #[arg(long)]
        allow_ip_reset: bool,
    },
    /// Send a Telegram notification (scripts: migration steps). Exits 0 even when Telegram is not configured.
    Notify {
        #[arg(long, default_value = "migration")]
        event: String,
        /// first line = title, the rest = body
        text: Vec<String>,
    },
    /// Issue a short-lived API token for an existing user (server-side automation, run as root).
    /// Prints only the token; it is listed under the user's API tokens and can be revoked there.
    Token {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "cli")]
        name: String,
        /// lifetime in minutes (1-1440)
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
    },
    /// Import an aaPanel inventory (JSON written by scripts/migrate-aapanel.sh)
    Import {
        #[arg(long)]
        file: std::path::PathBuf,
        /// owner of everything imported (an existing panel user)
        #[arg(long)]
        owner: String,
        /// only print what would happen
        #[arg(long)]
        dry_run: bool,
    },
    /// Telegram bot (run as root): `set-token` reads the token from stdin, `status` shows the bot and its recipients
    Telegram {
        #[command(subcommand)]
        action: TelegramAction,
    },
    /// Move of the aaPanel Redis to redis-server 7.4 (phase 12 F14): status, schedule (01:00–01:50 WIB), cancel
    RedisMigration {
        #[command(subcommand)]
        action: RedisAction,
    },
}

#[derive(Subcommand)]
enum TelegramAction {
    /// save the bot token read from stdin (never from the command line: it would show in `ps` and the shell history)
    SetToken,
    /// bot username, recipients, poller state (no secret is printed)
    Status,
}

#[derive(Subcommand)]
enum RedisAction {
    /// migration state and the old/new servers
    Status,
    /// schedule the migration (default: the next 01:00 WIB); the running panel starts it
    Schedule {
        /// unix time inside 01:00-01:50 WIB
        #[arg(long)]
        at: Option<i64>,
    },
    /// cancel a scheduled migration
    Cancel,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into())).init();
    let cli = Cli::parse();
    // the distribution decides service, package and path names (proto/src/platform.rs)
    state::init_platform();
    let cfg = state::Config::from_env();
    let state = build_state(cfg).await?;
    match cli.cmd {
        Cmd::Serve => {
            // the agent's platform answer adds the probed facts (SELinux, systemd, PHP builds); it may start later
            let s = state.clone();
            tokio::spawn(async move {
                for _ in 0..20 {
                    if s.refresh_platform().await {
                        // once per server: cron files written before the no-new-privileges change get it now
                        routes::cron::resync_once(&s).await;
                        // security review M2: tenants' mail domains for DKIM signing of local mail, sender checks
                        routes::mail::sync_sender_policy(&s).await;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                }
            });
            routes::serve(state).await
        }
        Cmd::Admin { allow_ip_reset: true, .. } => {
            login_security::reset_allowlist(&state.db).await?;
            println!("The panel IP allowlist is switched off.");
            Ok(())
        }
        Cmd::Admin { username, password, email, .. } => {
            let username = username.ok_or_else(|| anyhow::anyhow!("--username is required"))?;
            let password = match password {
                Some(p) => p,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_line(&mut s)?;
                    s.trim_end_matches(['\n', '\r']).to_string()
                }
            };
            db::upsert_admin(&state, &username, &password, email.as_deref()).await?;
            println!("Administrator {username} is ready.");
            Ok(())
        }
        Cmd::Notify { event, text } => {
            let text = text.join(" ").replace("\\n", "\n");
            let (title, body) = text.split_once('\n').unwrap_or((text.as_str(), ""));
            notify::send(&state, &event, title.trim(), body.trim()).await;
            Ok(())
        }
        Cmd::Token { username, name, ttl_minutes } => {
            anyhow::ensure!((1..=1440).contains(&ttl_minutes), "ttl-minutes: 1-1440");
            let name = name.trim();
            anyhow::ensure!(!name.is_empty() && name.len() <= 60 && !name.chars().any(|c| c.is_control()), "name: 1-60 characters");
            let uid: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE username = ? AND active = 1").bind(&username).fetch_optional(&state.db).await?;
            let uid = uid.ok_or_else(|| anyhow::anyhow!("no active user {username}"))?;
            let now = util::now();
            let (prefix, token) = routes::account::new_api_token();
            sqlx::query("INSERT INTO api_tokens (user_id, name, prefix, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                .bind(uid)
                .bind(name)
                .bind(&prefix)
                .bind(crypto::sha256_hex(&token))
                .bind(now + ttl_minutes * 60)
                .bind(now)
                .execute(&state.db)
                .await?;
            sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (?, ?, 'account.token_create', ?, ?, 'cli', ?)")
                .bind(uid)
                .bind(&username)
                .bind(name)
                .bind(format!("{prefix} (cli, {ttl_minutes} min)"))
                .bind(now)
                .execute(&state.db)
                .await?;
            println!("{token}");
            Ok(())
        }
        Cmd::Import { file, owner, dry_run } => {
            let text = std::fs::read_to_string(&file)?;
            let inv: import::Inventory = serde_json::from_str(&text)?;
            let report = import::run(&state, &owner, inv, dry_run).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Cmd::Telegram { action: TelegramAction::SetToken } => {
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            let token = s.trim();
            anyhow::ensure!(routes::notifications::valid_bot_token(token), "that does not look like a Telegram bot token (123456:ABC...)");
            db::set_setting(&state, "telegram_bot_token", &state.vault.encrypt(token)).await?;
            let bot_id = token.split_once(':').map(|(id, _)| id).unwrap_or_default();
            sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (NULL, 'root', 'notifications.update', 'telegram_bot_token', ?, 'cli', ?)")
                .bind(format!("bot {bot_id} (cli)"))
                .bind(util::now())
                .execute(&state.db)
                .await?;
            // check it with getMe and cache the @username (the running panel's poller picks the token up by itself)
            let tg = tgbot::Tg::new(&tgbot::api_base(), token);
            match tgbot::refresh_username(&state, &tg).await {
                Ok(name) => println!("Saved. Bot @{name} (id {bot_id})."),
                Err(e) => println!("Saved, but Telegram did not accept it yet: {e}"),
            }
            Ok(())
        }
        Cmd::Telegram { action: TelegramAction::Status } => {
            let v = routes::notifications::settings_json(&state).await.map_err(|e| anyhow::anyhow!("{e:?}"))?;
            println!("{}", serde_json::to_string_pretty(&v["telegram"])?);
            Ok(())
        }
        Cmd::RedisMigration { action } => {
            use routes::maintenance as mt;
            let v = match action {
                RedisAction::Status => mt::cli_status(&state).await?,
                RedisAction::Schedule { at } => mt::cli_schedule(&state, at).await?,
                RedisAction::Cancel => mt::cli_cancel(&state).await?,
            };
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
    }
}

async fn build_state(cfg: state::Config) -> anyhow::Result<state::AppState> {
    let vault = crypto::Vault::open(&cfg.key_file)?;
    let pool = db::open(&cfg.db_path).await?;
    // the JWT key is derived from the vault key: a restart keeps sessions, a new key logs everyone out
    let jwt_key = {
        use hmac::{KeyInit, Mac};
        let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(vault.key()).expect("hmac key");
        m.update(b"cockpit-jwt-v1");
        m.finalize().into_bytes().to_vec()
    };
    let docker = bollard::Docker::connect_with_unix_defaults().ok();
    Ok(state::AppState {
        agent: agent::AgentClient::new(cfg.agent_socket.clone()),
        cfg: Arc::new(cfg),
        db: pool,
        vault,
        jwt_key: Arc::new(jwt_key),
        jobs: jobs::Jobs::default(),
        docker,
        limiter: util::RateLimiter::default(),
        stats: system::StatsHub::default(),
    })
}

#[cfg(test)]
mod cli_tests {
    use super::{Cli, Cmd};
    use clap::Parser;

    #[test]
    fn admin_allow_ip_reset_needs_no_username() {
        let c = Cli::try_parse_from(["neximus", "admin", "--allow-ip-reset"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Admin { allow_ip_reset: true, username: None, .. }));
        assert!(Cli::try_parse_from(["neximus", "admin"]).is_err(), "--username is still required otherwise");
        let c = Cli::try_parse_from(["neximus", "admin", "--username", "andi"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Admin { allow_ip_reset: false, .. }));
    }
}
