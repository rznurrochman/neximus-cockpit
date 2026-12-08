//! neximus-agent: the root half of Neximus Cockpit. It performs typed operations (`cockpit_proto::Op`) for the
//! web API over a Unix socket; nothing it receives is ever run as shell text.
//!
//!   neximus-agent [serve]                      the daemon (systemd: neximus-agent.service)
//!   neximus-agent op '<json Op>'               one op, here, as root; frames on stdout (installer, migration)
//!   neximus-agent bootstrap [--panel-port N]   nginx base files + the panel's own HTTPS port
//!   neximus-agent backup-fetch --spec F --out D [--set latest|ID] [--hostname H] [--list]   disaster recovery
//!   neximus-agent platform [--format sh|json] [--os-release FILE] [--force-os] [--no-facts]
//!                                              names/paths of this distribution (install.sh evals the sh form)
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
mod dockerbinds;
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
mod pkg;
mod protect;
mod remote;
mod s3;
mod security;
mod selinux;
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
    eprintln!(
        "usage: neximus-agent [serve] | op '<json>' | bootstrap [--panel-port N] [--api-port N] | platform [--format sh|json] [--os-release FILE] [--force-os] [--no-facts] | --version"
    );
    std::process::exit(2);
}

/// `neximus-agent platform`: the platform table of this (or a given) os-release, for scripts/install.sh
/// (`eval "$(neximus-agent platform --format sh)"`: every value single-quoted) and for people (json).
/// Exit 3 when the system is not supported and --force-os was not given (reason on stderr, nothing on stdout).
async fn platform_cli(args: &[String]) -> i32 {
    use cockpit_proto::platform;
    let (mut format, mut file, mut force, mut facts) = ("json".to_string(), "/etc/os-release".to_string(), false, true);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                format = args.get(i + 1).cloned().unwrap_or_default();
                i += 1;
            }
            "--os-release" => {
                file = args.get(i + 1).cloned().unwrap_or_else(|| usage());
                i += 1;
            }
            "--force-os" => force = true,
            "--no-facts" => facts = false,
            _ => usage(),
        }
        i += 1;
    }
    if format != "sh" && format != "json" {
        usage();
    }
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("neximus-agent: {file}: {e}");
            return 1;
        }
    };
    let (p, supported, reason) = match platform::detect(&text) {
        Ok(p) => (p, true, None),
        Err(e) => match (e.guess, force) {
            (Some(g), true) => (*g, false, Some(e.reason)),
            (g, _) => {
                let hint = if g.is_some() { " (--force-os tries the closest supported family, untested)" } else { "" };
                eprintln!("neximus-agent: {}{hint}", e.reason);
                return 3;
            }
        },
    };
    let f = if facts { Some(sys::host_facts(&p).await) } else { None };
    if format == "sh" {
        let mut vars = p.sh_vars(supported, f.as_ref());
        vars.push(("COCKPIT_OS_UNSUPPORTED_REASON".into(), reason.unwrap_or_default()));
        print!("{}", platform::render_sh(&vars));
    } else {
        match serde_json::to_string_pretty(&p.info(supported, reason, f)) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("neximus-agent: {e}");
                return 1;
            }
        }
    }
    0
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
    // the distribution decides package, unit and path names everywhere (proto/src/platform.rs)
    if !matches!(args.first().map(String::as_str), Some("platform" | "--version" | "-V")) {
        sys::init_platform();
    }
    let need_root = || {
        if unsafe { libc::geteuid() } != 0 {
            // development: an agent on another socket may run as a normal user (it can only do what that user can)
            if std::env::var_os("COCKPIT_AGENT_SOCKET").is_some() {
                eprintln!("neximus-agent: not root, development mode (most operations will fail).");
                return;
            }
            eprintln!("neximus-agent must run as root.");
            std::process::exit(1);
        }
    };
    match args.first().map(String::as_str) {
        None | Some("serve") => {
            need_root();
            if let Err(e) = server::serve().await {
                eprintln!("neximus-agent: {e:#}");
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
        Some("platform") => std::process::exit(platform_cli(&args[1..]).await),
        // the ExecStartPost of a socket-mode app unit (security review L5)
        Some("app-socket-link") => {
            need_root();
            std::process::exit(apprun::link_socket_cli(&args[1..]).await);
        }
        Some("--version") | Some("-V") => println!("neximus-agent {}", env!("CARGO_PKG_VERSION")),
        _ => usage(),
    }
}
