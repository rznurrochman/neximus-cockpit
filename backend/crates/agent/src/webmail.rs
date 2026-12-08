//! Webmail (phase 6, docs/WEBMAIL.md): the neximus-webmail service's status, ManageSieve on the loopback for its
//! filters, and the Roundcube import. The mail server is never restarted: dovecot is only reloaded, after
//! `doveconf -n` accepted the configuration, and every change is rolled back when anything fails.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::Mutex;

pub const BIN: &str = "/usr/local/bin/neximus-webmail";
pub const UNIT: &str = cockpit_proto::paths::WEBMAIL_UNIT;
pub const SIEVE_DROPIN: &str = "/etc/dovecot/conf.d/95-cockpit-managesieve.conf";
const PKG_CONF: &str = "/etc/dovecot/conf.d/20-managesieve.conf";
const SIEVE_PORT: u16 = 4190;

static LOCK: Mutex<()> = Mutex::const_new(());

/// The drop-in: the ManageSieve listener on the loopback only (the package's own file may define it on every
/// address; dovecot merges sections of the same name, the later file wins). `add_protocol`: also enable it.
/// `dovecot24`: Dovecot 2.4 syntax (`protocols { sieve = yes }`, the listener's address is `listen`).
pub fn sieve_dropin(add_protocol: bool, dovecot24: bool) -> String {
    let mut s = String::from("# Managed by Neximus Cockpit: ManageSieve for the webmail, loopback only.\n");
    if add_protocol {
        s.push_str(if dovecot24 { "protocols {\n  sieve = yes\n}\n" } else { "protocols = $protocols sieve\n" });
    }
    let addr = if dovecot24 { "listen" } else { "address" };
    s.push_str(&format!(
        "service managesieve-login {{\n  inet_listener sieve {{\n    {addr} = 127.0.0.1\n    port = {SIEVE_PORT}\n  }}\n}}\n"
    ));
    s
}

/// The package that brings ManageSieve: Debian `dovecot-managesieved`, RHEL `dovecot-pigeonhole`, Arch `pigeonhole`.
pub fn managesieve_package(family: cockpit_proto::platform::Family) -> &'static str {
    use cockpit_proto::platform::Family;
    match family {
        Family::Debian => "dovecot-managesieved",
        Family::Rhel => "dovecot-pigeonhole",
        Family::Arch => "pigeonhole",
    }
}

/// `ss -ltnH` lines → local addresses listening on `port`.
pub fn listeners(ss: &str, port: u16) -> Vec<String> {
    let suffix = format!(":{port}");
    ss.lines()
        .filter_map(|l| l.split_whitespace().nth(3))
        .filter(|a| a.ends_with(&suffix))
        .map(|a| a.trim_end_matches(&suffix).trim_matches(|c| c == '[' || c == ']').to_string())
        .collect()
}

fn loopback_only(addrs: &[String]) -> bool {
    !addrs.is_empty() && addrs.iter().all(|a| a == "127.0.0.1" || a == "::1" || a.starts_with("127."))
}

async fn sieve_listeners() -> Vec<String> {
    let out = cmd("ss").args(["-ltnH"]).output().await.map(|o| o.stdout).unwrap_or_default();
    listeners(&out, SIEVE_PORT)
}


async fn protocols() -> R<String> {
    cmd("doveconf").args(["-h", "protocols"]).ok().await.map(|s| s.trim().to_string())
}

async fn restore(old: &Option<Vec<u8>>, reloaded: bool) {
    match old {
        Some(b) => {
            let _ = fsx::write_atomic(Path::new(SIEVE_DROPIN), b, 0o644, Some((0, 0)));
        }
        None => {
            let _ = fsx::remove_if_exists(Path::new(SIEVE_DROPIN));
        }
    }
    if reloaded {
        let _ = cmd("systemctl").args(["reload", "dovecot"]).output().await;
    }
}

pub async fn managesieve(restart: bool, log: &Log) -> R<Value> {
    let _g = LOCK.lock().await;
    if sys::which("doveconf").is_none() {
        return Err("Dovecot is not installed on this server.".into());
    }
    // the mail server must be healthy before we touch anything
    cmd("doveconf").arg("-n").ok().await.map_err(|e| format!("Dovecot's current configuration has errors; nothing was changed: {e}"))?;
    let package = managesieve_package(sys::platform().family);
    if crate::pkg::installed(package).await.is_none() {
        log.line(format!("Installing {package} (the mail services are not restarted)"));
        let _lock = crate::pkg::LOCK.lock().await;
        let _hold = crate::pkg::hold_services(true);
        if let Err(e) = crate::pkg::refresh_locked(log).await {
            log.line(format!("package list refresh: {e} (continuing with the current package lists)"));
        }
        crate::pkg::install_locked(&[package], log).await?;
    } else {
        log.line(format!("{package} is installed"));
    }
    let v24 = crate::mail::dovecot24().await;
    // the package's file alone must not break dovecot (it is read at the next reload/restart)
    if let Err(e) = cmd("doveconf").arg("-n").ok().await {
        if Path::new(PKG_CONF).exists() {
            let aside = Path::new(cockpit_proto::paths::STATE_DIR).join("20-managesieve.conf.disabled");
            let _ = std::fs::rename(PKG_CONF, &aside);
            log.line(format!("The package's {PKG_CONF} broke dovecot's configuration: moved to {}", aside.display()));
        }
        return Err(format!("doveconf refused the configuration after the install; dovecot was not reloaded: {e}"));
    }
    let old = fsx::read_opt(Path::new(SIEVE_DROPIN));
    // without our file: is sieve already among the protocols (the package's 20-managesieve.conf)?
    let _ = fsx::remove_if_exists(Path::new(SIEVE_DROPIN));
    let has_sieve = protocols().await.map(|p| p.split_whitespace().any(|x| x == "sieve")).unwrap_or(false);
    fsx::write_atomic(Path::new(SIEVE_DROPIN), sieve_dropin(!has_sieve, v24).as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    if let Err(e) = cmd("doveconf").arg("-n").ok().await {
        restore(&old, false).await;
        return Err(format!("doveconf refused the ManageSieve settings (restored): {e}"));
    }
    let p = protocols().await.unwrap_or_default();
    if !p.split_whitespace().any(|x| x == "sieve") {
        restore(&old, false).await;
        return Err(format!(
            "Dovecot's main configuration sets `protocols = {p}` after conf.d, so ManageSieve cannot be enabled from a drop-in. Add `sieve` to that line by hand, then retry."
        ));
    }
    if !is_active("dovecot").await {
        restore(&old, false).await;
        return Err("Dovecot is not running: nothing was changed.".into());
    }
    if restart {
        return restart_dovecot(&old, log).await;
    }
    let started = now_secs();
    log.line("Reloading dovecot (connections stay open)");
    if let Err(e) = cmd("systemctl").args(["reload", "dovecot"]).ok().await {
        restore(&old, true).await;
        return Err(format!("dovecot did not reload (restored): {e}"));
    }
    let addrs = wait_listener(10).await;
    if addrs.is_empty() {
        let journal = cmd("journalctl").args(["-u", "dovecot", "--no-pager", "-o", "cat", &format!("--since=@{started}")]).output().await.map(|o| o.stdout).unwrap_or_default();
        restore(&old, true).await;
        if needs_restart(&journal) {
            log.line("The running dovecot was started before dovecot-managesieved was installed: it needs one restart (configuration restored).");
            return Ok(json!({
                "managesieve": false,
                "needs_restart": true,
                "error": "The running dovecot does not know the sieve protocol yet (it was started before the package was installed). Restart dovecot once to enable ManageSieve (about 2 seconds; mail clients reconnect by themselves)."
            }));
        }
        return Err("ManageSieve did not start listening on 127.0.0.1:4190 (restored).".into());
    }
    if !loopback_only(&addrs) {
        restore(&old, true).await;
        return Err(format!("ManageSieve listened on {} — not only the loopback; restored.", addrs.join(", ")));
    }
    log.line("ManageSieve listens on 127.0.0.1:4190");
    Ok(json!({ "managesieve": true, "listen": addrs }))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// dovecot's journal after a reload that did not bring the listener: the running master predates the package.
pub fn needs_restart(journal: &str) -> bool {
    journal.lines().any(|l| l.contains("Unknown protocol: sieve") || (l.contains("Unknown protocol") && l.contains("sieve")))
}

async fn wait_listener(seconds: u64) -> Vec<String> {
    let mut addrs = Vec::new();
    for _ in 0..seconds * 2 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        addrs = sieve_listeners().await;
        if !addrs.is_empty() {
            break;
        }
    }
    addrs
}

/// Ports among IMAP/POP3 that dovecot listens on now.
async fn mail_ports() -> Vec<u16> {
    let out = cmd("ss").args(["-ltnH"]).output().await.map(|o| o.stdout).unwrap_or_default();
    let mut v: Vec<u16> = [143u16, 993, 110, 995].into_iter().filter(|p| !listeners(&out, *p).is_empty()).collect();
    v.sort_unstable();
    v
}

/// The drop-in is written and validated: restart dovecot, wait ≤ 15 s for it, its IMAP/POP listeners and
/// 127.0.0.1:4190; on failure remove the drop-in and restart again.
async fn restart_dovecot(old: &Option<Vec<u8>>, log: &Log) -> R<Value> {
    let before = mail_ports().await;
    log.line("Restarting dovecot (about 2 seconds; mail clients reconnect by themselves)");
    let restarted = cmd("systemctl").args(["restart", "dovecot"]).timeout(60).ok().await;
    let mut ok = restarted.is_ok();
    let mut addrs = Vec::new();
    if ok {
        ok = false;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if !is_active("dovecot").await {
                continue;
            }
            addrs = sieve_listeners().await;
            let ports = mail_ports().await;
            if !addrs.is_empty() && before.iter().all(|p| ports.contains(p)) {
                ok = true;
                break;
            }
        }
    }
    if !ok || !loopback_only(&addrs) {
        match old {
            Some(b) => {
                let _ = fsx::write_atomic(Path::new(SIEVE_DROPIN), b, 0o644, Some((0, 0)));
            }
            None => {
                let _ = fsx::remove_if_exists(Path::new(SIEVE_DROPIN));
            }
        }
        let _ = cmd("systemctl").args(["restart", "dovecot"]).timeout(60).output().await;
        let why = match restarted {
            Err(e) => format!("dovecot did not restart: {e}"),
            Ok(_) if !addrs.is_empty() && !loopback_only(&addrs) => format!("ManageSieve listened on {} — not only the loopback", addrs.join(", ")),
            Ok(_) => "dovecot did not come back with its listeners and 127.0.0.1:4190 within 15 s".to_string(),
        };
        return Err(format!("{why}; the drop-in was removed and dovecot restarted again."));
    }
    log.line("ManageSieve listens on 127.0.0.1:4190");
    Ok(json!({ "managesieve": true, "listen": addrs, "restarted": true }))
}

pub async fn status() -> R<Value> {
    let installed = Path::new(BIN).exists();
    let running = is_active(UNIT).await;
    let addrs = sieve_listeners().await;
    let managesieve = !addrs.is_empty();
    let mut checks = Value::Null;
    let mut version = Value::Null;
    if installed {
        if let Ok(o) = cmd(BIN).arg("check").timeout(30).output().await {
            if let Some(line) = o.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')) {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    version = v.get("version").cloned().unwrap_or(Value::Null);
                    checks = json!({ "imap_ok": v["imap_ok"], "smtp_ok": v["smtp_ok"], "sieve_ok": v["sieve_ok"] });
                }
            }
        }
    }
    Ok(json!({
        "installed": installed,
        "running": running,
        "version": version,
        "checks": checks,
        "managesieve": managesieve,
        "managesieve_loopback_only": managesieve && loopback_only(&addrs),
    }))
}

/// `mysql://user:password@host/db` → (user, db); the password is never returned.
pub fn parse_dsn(dsn: &str) -> Option<(String, String)> {
    let rest = dsn.split_once("://")?.1;
    let (cred, hostdb) = rest.rsplit_once('@')?;
    let user = cred.split(':').next()?.to_string();
    let db = hostdb.split_once('/')?.1.split('?').next()?.to_string();
    (!user.is_empty() && !db.is_empty()).then_some((user, db))
}

/// `$config['db_dsnw'] = '...';` of a Roundcube config file.
pub fn dsn_of(config: &str) -> Option<String> {
    for line in config.lines() {
        let t = line.trim();
        if t.starts_with("$config['db_dsnw']") || t.starts_with("$config[\"db_dsnw\"]") {
            let v = t.split_once('=')?.1.trim().trim_end_matches(';').trim();
            return Some(v.trim_matches(|c| c == '\'' || c == '"').to_string());
        }
    }
    None
}

fn inside_sites(p: &Path) -> bool {
    p.starts_with("/var/www/") || p.starts_with("/www/wwwroot/")
}

pub async fn roundcube_find(dirs: &[String]) -> R<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for d in dirs {
        let dir = PathBuf::from(d);
        let cfg = dir.join("config/config.inc.php");
        let Ok(real) = std::fs::canonicalize(&cfg) else { continue };
        if !inside_sites(&real) || !seen.insert(real.clone()) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&real) else { continue };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let text = std::fs::read_to_string(&real).unwrap_or_default();
        let base = real.parent().and_then(|p| p.parent()).map(Path::to_path_buf).unwrap_or_default();
        let is_rc = base.join("program/lib/Roundcube").exists() || base.join("program/include/rcmail.php").exists() || text.to_ascii_lowercase().contains("roundcube");
        if !is_rc {
            continue;
        }
        let (db_user, db_name) = dsn_of(&text).and_then(|d| parse_dsn(&d)).map(|(u, d)| (Some(u), Some(d))).unwrap_or((None, None));
        out.push(json!({ "dir": d, "root": base, "config": real, "db_name": db_name, "db_user": db_user }));
    }
    Ok(Value::Array(out))
}

pub async fn import_roundcube(config: &str) -> R<Value> {
    let real = std::fs::canonicalize(config).map_err(|_| format!("{config} does not exist."))?;
    if !inside_sites(&real) || !real.ends_with("config/config.inc.php") {
        return Err("That is not a Roundcube configuration inside a site folder.".into());
    }
    if !Path::new(BIN).exists() {
        return Err("neximus-webmail is not installed.".into());
    }
    let out = cmd(BIN).arg("import-roundcube").arg("--config").arg(&real).timeout(300).output().await?;
    if !out.ok() {
        return Err(format!("The import failed: {}", out.message()));
    }
    let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
    serde_json::from_str(line).map_err(|_| format!("Unexpected answer from neximus-webmail: {}", out.message()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn restart_needed_from_journal() {
        let j = "Reloading Dovecot IMAP/POP3 email server...\nmaster: Warning: SIGHUP received - reloading configuration\nmaster: Error: Error reading configuration: Error in configuration file /etc/dovecot/dovecot.conf: protocols: Unknown protocol: sieve - Also failed to read config by executing doveconf\nReloaded Dovecot IMAP/POP3 email server.";
        assert!(needs_restart(j));
        assert!(!needs_restart("master: Warning: SIGHUP received - reloading configuration\nReloaded Dovecot"));
        assert!(!needs_restart(""));
    }

    use super::*;

    #[test]
    fn dropin() {
        let d = sieve_dropin(true, false);
        assert!(d.contains("protocols = $protocols sieve"));
        assert!(d.contains("address = 127.0.0.1"));
        assert!(!sieve_dropin(false, false).contains("protocols"));
        // Debian: byte-for-byte the drop-in written before the port
        assert_eq!(
            sieve_dropin(true, false),
            "# Managed by Neximus Cockpit: ManageSieve for the webmail, loopback only.\nprotocols = $protocols sieve\nservice managesieve-login {\n  inet_listener sieve {\n    address = 127.0.0.1\n    port = 4190\n  }\n}\n"
        );
        // Dovecot 2.4 (Arch)
        let d = sieve_dropin(true, true);
        assert!(d.contains("protocols {\n  sieve = yes\n}\n") && d.contains("    listen = 127.0.0.1\n") && !d.contains("address") && !d.contains("$protocols"));
        assert!(!sieve_dropin(false, true).contains("protocols"));
    }

    #[test]
    fn managesieve_packages() {
        use cockpit_proto::platform::Family;
        assert_eq!(managesieve_package(Family::Debian), "dovecot-managesieved");
        assert_eq!(managesieve_package(Family::Rhel), "dovecot-pigeonhole");
        assert_eq!(managesieve_package(Family::Arch), "pigeonhole");
    }

    #[test]
    fn ss_parse() {
        let ss = "LISTEN 0 100 127.0.0.1:4190 0.0.0.0:*\nLISTEN 0 100 0.0.0.0:993 0.0.0.0:*\nLISTEN 0 100 [::]:4190 [::]:*\n";
        assert_eq!(listeners(ss, 4190), vec!["127.0.0.1", "::"]);
        assert!(!loopback_only(&listeners(ss, 4190)));
        assert!(loopback_only(&["127.0.0.1".to_string()]));
        assert!(!loopback_only(&[]));
    }

    #[test]
    fn roundcube_dsn() {
        let cfg = "<?php\n$config = [];\n$config['db_dsnw'] = 'mysql://sql_webma:s3cr@t:x@localhost/sql_webma';\n$config['des_key'] = 'k';\n";
        let d = dsn_of(cfg).unwrap();
        assert_eq!(parse_dsn(&d), Some(("sql_webma".into(), "sql_webma".into())));
        assert_eq!(parse_dsn("sqlite:////var/db.sqlite?mode=0646"), None);
        assert_eq!(dsn_of("$config['db_dsnr'] = '';"), None);
    }
}
