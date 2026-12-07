//! Database servers (phase 6): the panel's drop-in (`99-cockpit.cnf` / `conf.d/99-cockpit.conf`), validated
//! before anything restarts; restarts with a health wait and a rollback to the last configuration the server
//! started with; the 01:00 schedule; slow logs; TLS files; remote access (ufw rules tagged
//! `cockpit-db-<engine>`, listen address, pg_hba block). SQL (SET GLOBAL, users, KILL) is the API's job.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::dbtune::{self as dt, HbaEntry, UfwRule};
use cockpit_proto::{DbEngine, DbRestartWhen, Op};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::Mutex;

const STATE: &str = "/var/lib/cockpit/db";
const SLOW_TAIL: u64 = 4 * 1024 * 1024;
static LOCK: Mutex<()> = Mutex::const_new(());

fn ename(e: DbEngine) -> &'static str {
    match e {
        DbEngine::Mariadb => "mariadb",
        DbEngine::Postgres => "postgres",
    }
}

pub fn tag(e: DbEngine) -> String {
    format!("cockpit-db-{}", ename(e))
}

#[derive(Debug, Clone)]
struct Server {
    engine: DbEngine,
    dropin: PathBuf,
    unit: String,
    /// PostgreSQL: major version and /etc/postgresql/<v>/main
    pg: Option<(String, PathBuf)>,
}

impl Server {
    fn good(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-dropin.good", ename(self.engine)))
    }
    fn good_absent(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-dropin.good-absent", ename(self.engine)))
    }
    fn restart_unit(&self) -> String {
        format!("cockpit-db-restart-{}", ename(self.engine))
    }
    fn restart_at_file(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-restart-at", ename(self.engine)))
    }
    fn service_user(&self) -> &'static str {
        match self.engine {
            DbEngine::Mariadb => "mysql",
            DbEngine::Postgres => "postgres",
        }
    }
    fn tls_dir(&self) -> PathBuf {
        match self.engine {
            DbEngine::Mariadb => PathBuf::from("/etc/mysql/cockpit-ssl"),
            DbEngine::Postgres => PathBuf::from("/etc/postgresql/cockpit-ssl"),
        }
    }
}

async fn unit_loaded(unit: &str) -> bool {
    cmd("systemctl").args(["show", "-p", "LoadState", "--value", unit]).output().await.map(|o| o.stdout.trim() == "loaded").unwrap_or(false)
}

/// The directory MariaDB reads last (`!includedir` of my.cnf and the files it includes).
fn my_dropin_dir() -> R<PathBuf> {
    let main = ["/etc/mysql/my.cnf", "/etc/my.cnf"].into_iter().find(|p| Path::new(p).exists()).ok_or("MariaDB's my.cnf was not found.")?;
    let text = std::fs::read_to_string(main).map_err(|e| format!("{main}: {e}"))?;
    let mut texts = vec![(main.to_string(), text.clone())];
    for inc in dt::includes(&text) {
        if let Ok(t) = std::fs::read_to_string(&inc) {
            for inc2 in dt::includes(&t) {
                if let Ok(t2) = std::fs::read_to_string(&inc2) {
                    texts.push((inc2, t2));
                }
            }
            texts.push((inc, t));
        }
    }
    let dir = dt::last_includedir(&texts).ok_or("my.cnf includes no configuration directory: the panel cannot add its settings safely.")?;
    Ok(PathBuf::from(dir))
}

/// Highest installed PostgreSQL cluster `main`.
fn pg_cluster() -> R<(String, PathBuf)> {
    let mut best: Option<(f64, String)> = None;
    for e in std::fs::read_dir("/etc/postgresql").map_err(|_| "PostgreSQL is not installed.")?.flatten() {
        let v = e.file_name().to_string_lossy().into_owned();
        if let Ok(n) = v.parse::<f64>() {
            if e.path().join("main/postgresql.conf").exists() && best.as_ref().is_none_or(|b| n > b.0) {
                best = Some((n, v));
            }
        }
    }
    let (_, v) = best.ok_or("No PostgreSQL cluster (/etc/postgresql/<version>/main) was found.")?;
    let dir = PathBuf::from(format!("/etc/postgresql/{v}/main"));
    Ok((v, dir))
}

/// `include_dir = 'conf.d'` (uncommented) in postgresql.conf?
pub fn pg_includes_confd(conf: &str) -> bool {
    conf.lines().any(|l| {
        let t = l.trim();
        t.starts_with("include_dir") && t.split_once('=').is_some_and(|(_, v)| v.split('#').next().unwrap_or("").trim().trim_matches('\'') == "conf.d")
    })
}

async fn server(e: DbEngine) -> R<Server> {
    match e {
        DbEngine::Mariadb => {
            if sys::which("mariadbd").is_none() && !Path::new("/usr/sbin/mariadbd").exists() && !Path::new("/usr/sbin/mysqld").exists() {
                return Err("MariaDB is not installed.".into());
            }
            let dir = my_dropin_dir()?;
            let unit = if unit_loaded("mariadb.service").await { "mariadb" } else { "mysql" };
            Ok(Server { engine: e, dropin: dir.join("99-cockpit.cnf"), unit: unit.into(), pg: None })
        }
        DbEngine::Postgres => {
            let (v, dir) = pg_cluster()?;
            let conf = std::fs::read_to_string(dir.join("postgresql.conf")).unwrap_or_default();
            if !pg_includes_confd(&conf) {
                return Err(format!("{}/postgresql.conf has no `include_dir = 'conf.d'`: add it first.", dir.display()));
            }
            Ok(Server { engine: e, dropin: dir.join("conf.d/99-cockpit.conf"), unit: format!("postgresql@{v}-main"), pg: Some((v, dir)) })
        }
    }
}

fn read_dropin(s: &Server) -> String {
    std::fs::read_to_string(&s.dropin).unwrap_or_default()
}

fn write_dropin(s: &Server, content: &str) -> R<()> {
    if let Some(dir) = s.dropin.parent() {
        if !dir.exists() {
            fsx::ensure_dir(dir, 0o755, Some((0, 0))).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
    }
    fsx::write_atomic(&s.dropin, content.as_bytes(), 0o644, Some((0, 0))).map_err(|e| format!("{}: {e}", s.dropin.display()))
}

fn restore_dropin(s: &Server, old: &Option<Vec<u8>>) {
    match old {
        Some(b) => {
            let _ = fsx::write_atomic(&s.dropin, b, 0o644, Some((0, 0)));
        }
        None => {
            let _ = fsx::remove_if_exists(&s.dropin);
        }
    }
}

fn my_bin() -> &'static str {
    if Path::new("/usr/sbin/mariadbd").exists() {
        "/usr/sbin/mariadbd"
    } else {
        "/usr/sbin/mysqld"
    }
}

/// The server accepts the whole configuration (not only our file).
async fn validate(s: &Server, keys: &BTreeMap<String, Option<String>>) -> R<()> {
    match s.engine {
        DbEngine::Mariadb => {
            let o = cmd(my_bin()).args(["--help", "--verbose", "--user=mysql"]).timeout(60).output().await?;
            let errors: Vec<&str> = o.stderr.lines().chain(o.stdout.lines()).filter(|l| l.contains("[ERROR]") || l.contains("unknown variable") || l.contains("unknown option")).collect();
            if !o.ok() || !errors.is_empty() {
                let msg = if errors.is_empty() { o.message() } else { errors.join("\n") };
                return Err(format!("MariaDB rejected the configuration: {msg}"));
            }
            // our values must be the effective ones (no later file overrides them)
            let printer = ["my_print_defaults", "mariadb-print-defaults"].into_iter().find(|p| sys::which(p).is_some());
            if let Some(p) = printer {
                let out = cmd(p).args(["--mysqld"]).timeout(30).output().await?.stdout;
                let mut eff: BTreeMap<String, String> = BTreeMap::new();
                for l in out.lines() {
                    if let Some(kv) = l.strip_prefix("--") {
                        let (k, v) = kv.split_once('=').unwrap_or((kv, "ON"));
                        eff.insert(dt::norm_key(k), v.to_string());
                    }
                }
                for (k, v) in keys {
                    let k = dt::norm_key(k);
                    if let Some(v) = v {
                        if eff.get(&k).is_some_and(|got| !dt::same_value(DbEngine::Mariadb, &k, got, v) && got != v) {
                            return Err(format!("Another MariaDB option file sets {k} = {} after the panel's file; change it there first.", eff[&k]));
                        }
                    }
                }
            }
            Ok(())
        }
        DbEngine::Postgres => {
            let (v, dir) = s.pg.clone().ok_or("no cluster")?;
            let bin = format!("/usr/lib/postgresql/{v}/bin/postgres");
            let conf = dir.join("postgresql.conf");
            let o = cmd("runuser")
                .args(["-u", "postgres", "--", &bin])
                .arg(format!("--config-file={}", conf.display()))
                .args(["-C", "data_directory"])
                .cwd("/tmp")
                .timeout(60)
                .output()
                .await?;
            if !o.ok() {
                return Err(format!("PostgreSQL rejected the configuration: {}", o.message()));
            }
            Ok(())
        }
    }
}

async fn healthy(s: &Server) -> bool {
    match s.engine {
        DbEngine::Mariadb => {
            let admin = ["mariadb-admin", "mysqladmin"].into_iter().find(|p| sys::which(p).is_some()).unwrap_or("mysqladmin");
            // exit 0 whenever the server answers (even "access denied")
            cmd(admin).args(["--protocol=socket", "-u", "root", "--connect-timeout=3", "ping"]).timeout(10).output().await.map(|o| o.ok()).unwrap_or(false)
        }
        DbEngine::Postgres => cmd("pg_isready").args(["-q", "-t", "3"]).timeout(10).output().await.map(|o| o.ok()).unwrap_or(false),
    }
}

async fn wait_healthy(s: &Server, secs: u64) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        if is_active(&s.unit).await && healthy(s).await {
            return true;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    false
}

/// Remember the drop-in the server runs with (rollback target). Only once a start succeeded, or initially.
fn save_good(s: &Server) {
    let _ = fsx::ensure_dir(Path::new(STATE), 0o700, Some((0, 0)));
    match fsx::read_opt(&s.dropin) {
        Some(b) => {
            let _ = fsx::write_atomic(&s.good(), &b, 0o600, Some((0, 0)));
            let _ = fsx::remove_if_exists(&s.good_absent());
        }
        None => {
            let _ = fsx::write_atomic(&s.good_absent(), b"", 0o600, Some((0, 0)));
            let _ = fsx::remove_if_exists(&s.good());
        }
    }
}

fn good_known(s: &Server) -> bool {
    s.good().exists() || s.good_absent().exists()
}

fn restore_good(s: &Server) -> bool {
    if s.good_absent().exists() {
        let _ = fsx::remove_if_exists(&s.dropin);
        return true;
    }
    match fsx::read_opt(&s.good()) {
        Some(b) => fsx::write_atomic(&s.dropin, &b, 0o644, Some((0, 0))).is_ok(),
        None => false,
    }
}

async fn journal_tail(unit: &str) -> String {
    cmd("journalctl").args(["-u", unit, "-n", "15", "--no-pager", "-o", "cat"]).timeout(15).output().await.map(|o| o.stdout.trim().to_string()).unwrap_or_default()
}

async fn restart_now(s: &Server, log: &Log) -> R<()> {
    cancel_schedule(s).await;
    log.line(format!("Restarting {} …", s.unit));
    let r = cmd("systemctl").args(["restart", &s.unit]).timeout(300).output().await;
    if r.as_ref().is_ok_and(|o| o.ok()) && wait_healthy(s, 60).await {
        save_good(s);
        log.line(format!("{} is back", s.unit));
        return Ok(());
    }
    let tail = journal_tail(&s.unit).await;
    log.line("The server did not come back: restoring the previous settings");
    if restore_good(s) {
        let _ = cmd("systemctl").args(["restart", &s.unit]).timeout(300).output().await;
        let back = wait_healthy(s, 90).await;
        return Err(format!(
            "{} did not start with the new settings; the previous settings were restored{}.\n{tail}",
            s.unit,
            if back { " and it runs again" } else { " but it is STILL DOWN — check the server" }
        ));
    }
    Err(format!("{} did not start with the new settings and no previous configuration was recorded.\n{tail}", s.unit))
}

/// Next 01:00 in Asia/Jakarta (UTC+7, no daylight saving), at least a minute away.
pub fn next_0100_jakarta(now: i64) -> i64 {
    let off = 7 * 3600;
    let day = (now + off).div_euclid(86400);
    let mut t = day * 86400 + 3600 - off;
    if t <= now + 60 {
        t += 86400;
    }
    t
}

async fn cancel_schedule(s: &Server) {
    let u = s.restart_unit();
    let _ = cmd("systemctl").args(["stop", &format!("{u}.timer")]).output().await;
    let _ = cmd("systemctl").args(["reset-failed", &format!("{u}.timer"), &format!("{u}.service")]).output().await;
    let _ = fsx::remove_if_exists(&s.restart_at_file());
}

async fn scheduled_at(s: &Server) -> Option<i64> {
    if !is_active(&format!("{}.timer", s.restart_unit())).await {
        return None;
    }
    std::fs::read_to_string(s.restart_at_file()).ok()?.trim().parse().ok()
}

async fn schedule(s: &Server) -> R<i64> {
    cancel_schedule(s).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let at = next_0100_jakarta(now);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let op = serde_json::to_string(&Op::DbRestart { engine: s.engine, when: DbRestartWhen::Now }).map_err(|e| e.to_string())?;
    cmd("systemd-run")
        .arg(format!("--unit={}", s.restart_unit()))
        .arg(format!("--on-active={}s", at - now))
        .args(["--timer-property=AccuracySec=1s", "--collect"])
        .arg(exe)
        .args(["op", &op])
        .ok()
        .await?;
    let _ = fsx::ensure_dir(Path::new(STATE), 0o700, Some((0, 0)));
    let _ = fsx::write_atomic(&s.restart_at_file(), at.to_string().as_bytes(), 0o600, Some((0, 0)));
    Ok(at)
}

async fn after_write(s: &Server, restart: DbRestartWhen, log: &Log) -> R<Value> {
    // PostgreSQL: reloadable parameters apply now
    if s.engine == DbEngine::Postgres && is_active(&s.unit).await {
        let _ = cmd("systemctl").args(["reload", &s.unit]).output().await;
    }
    let mut restarted = false;
    let mut at = None;
    match restart {
        DbRestartWhen::Now => {
            restart_now(s, log).await?;
            restarted = true;
        }
        DbRestartWhen::Schedule => at = Some(schedule(s).await?),
        DbRestartWhen::None | DbRestartWhen::Cancel => {}
    }
    let content = read_dropin(s);
    Ok(json!({
        "dropin_path": s.dropin,
        "content": content,
        "values": dt::parse(s.engine, &content),
        "restarted": restarted,
        "scheduled_at": at.or(None),
    }))
}

/// Write `content`, validate; restore the previous file when the server refuses it.
async fn write_validated(s: &Server, content: &str, keys: &BTreeMap<String, Option<String>>) -> R<()> {
    if !good_known(s) && is_active(&s.unit).await {
        save_good(s); // the file the running server started with
    }
    let old = fsx::read_opt(&s.dropin);
    write_dropin(s, content)?;
    if let Err(e) = validate(s, keys).await {
        restore_dropin(s, &old);
        return Err(format!("{e}\nNothing was changed."));
    }
    Ok(())
}

pub async fn tune_read(e: DbEngine) -> R<Value> {
    let s = server(e).await?;
    let content = read_dropin(&s);
    Ok(json!({
        "engine": ename(e),
        "dropin_path": s.dropin,
        "content": content,
        "values": dt::parse(e, &content),
        "service": s.unit,
        "running": is_active(&s.unit).await,
        "pg_version": s.pg.as_ref().map(|p| p.0.clone()),
        "scheduled_restart": scheduled_at(&s).await,
    }))
}

pub async fn tune_set(e: DbEngine, values: &BTreeMap<String, Option<String>>, restart: DbRestartWhen, log: &Log) -> R<Value> {
    let _g = LOCK.lock().await;
    let s = server(e).await?;
    let mut clean: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in values {
        let key = dt::setting(e, k).ok_or_else(|| format!("\"{k}\" is not a setting the panel manages."))?.key.to_string();
        let v = match v {
            Some(v) => Some(dt::check_value(e, k, v)?),
            None => None,
        };
        clean.insert(key, v);
    }
    let content = dt::merge(e, &read_dropin(&s), &clean);
    write_validated(&s, &content, &clean).await?;
    after_write(&s, restart, log).await
}

pub async fn tune_raw(e: DbEngine, content: &str, restart: DbRestartWhen, log: &Log) -> R<Value> {
    let _g = LOCK.lock().await;
    dt::check_raw(e, content)?;
    let s = server(e).await?;
    let mut text = content.replace("\r\n", "\n");
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    write_validated(&s, &text, &BTreeMap::new()).await?;
    after_write(&s, restart, log).await
}

pub async fn restart(e: DbEngine, when: DbRestartWhen, log: &Log) -> R<Value> {
    let _g = LOCK.lock().await;
    let s = server(e).await?;
    match when {
        DbRestartWhen::Now => {
            if !good_known(&s) && is_active(&s.unit).await {
                save_good(&s);
            }
            restart_now(&s, log).await?;
            Ok(json!({ "restarted": true }))
        }
        DbRestartWhen::Schedule => Ok(json!({ "scheduled_at": schedule(&s).await? })),
        DbRestartWhen::Cancel => {
            cancel_schedule(&s).await;
            Ok(json!({ "scheduled_at": null }))
        }
        DbRestartWhen::None => Ok(json!({})),
    }
}

fn read_tail(path: &Path, max: u64) -> R<String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max {
        f.seek(SeekFrom::Start(len - max)).map_err(|e| e.to_string())?;
    }
    let mut buf = Vec::new();
    f.take(max).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub async fn slow_log(e: DbEngine, path: Option<&str>, limit: u32) -> R<Value> {
    let file = match e {
        DbEngine::Mariadb => {
            let p = path.ok_or("The slow log path is missing.")?;
            let real = match std::fs::canonicalize(p) {
                Ok(r) => r,
                Err(_) => return Ok(json!({ "path": p, "exists": false, "entries": [] })),
            };
            if !(real.starts_with("/var/lib/mysql") || real.starts_with("/var/log/mysql")) {
                return Err("The slow log must be inside /var/lib/mysql or /var/log/mysql.".into());
            }
            real
        }
        DbEngine::Postgres => {
            let (v, _) = pg_cluster()?;
            PathBuf::from(format!("/var/log/postgresql/postgresql-{v}-main.log"))
        }
    };
    if !file.exists() {
        return Ok(json!({ "path": file, "exists": false, "entries": [] }));
    }
    let text = read_tail(&file, SLOW_TAIL)?;
    let entries = match e {
        DbEngine::Mariadb => dt::parse_my_slow(&text, limit as usize),
        DbEngine::Postgres => dt::parse_pg_slow(&text, limit as usize),
    };
    Ok(json!({ "path": file, "exists": true, "entries": entries }))
}

// ------------------------------------------------------------------ TLS

fn serial() -> String {
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b[0] &= 0x7f;
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

pub fn san_line(san: &[String]) -> String {
    san.iter().map(|n| if n.parse::<std::net::IpAddr>().is_ok() { format!("IP:{n}") } else { format!("DNS:{n}") }).collect::<Vec<_>>().join(",")
}

/// CA (kept forever: clients trust it) and a server certificate for `san` (re-issued when the names change).
async fn ensure_tls(s: &Server, san: &[String]) -> R<()> {
    let user = sys::user(s.service_user()).ok_or_else(|| format!("The {} system user does not exist.", s.service_user()))?;
    let dir = s.tls_dir();
    fsx::ensure_dir(&dir, 0o750, Some((0, user.gid))).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (ca, ca_key, cert, key, san_file) = (dir.join("ca.pem"), dir.join("ca-key.pem"), dir.join("server-cert.pem"), dir.join("server-key.pem"), dir.join("san.txt"));
    if !ca.exists() || !ca_key.exists() {
        cmd("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-sha256", "-subj", "/CN=Neximus Cockpit database CA"])
            .arg("-keyout")
            .arg(&ca_key)
            .arg("-out")
            .arg(&ca)
            .ok()
            .await?;
        let _ = fsx::remove_if_exists(&cert); // a new CA needs a new server certificate
    }
    let mut names: Vec<String> = san.to_vec();
    if names.is_empty() {
        names.push(sys::hostname());
    }
    let want = san_line(&names);
    let have = std::fs::read_to_string(&san_file).unwrap_or_default();
    if !cert.exists() || !key.exists() || have.trim() != want {
        let csr = dir.join("server.csr");
        let ext = dir.join("server.ext");
        fsx::write_atomic(&ext, format!("subjectAltName={want}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n").as_bytes(), 0o600, Some((0, 0)))
            .map_err(|e| e.to_string())?;
        let cn = names[0].clone();
        let r = async {
            cmd("openssl").args(["req", "-newkey", "rsa:2048", "-nodes", "-subj"]).arg(format!("/CN={cn}")).arg("-keyout").arg(&key).arg("-out").arg(&csr).ok().await?;
            cmd("openssl")
                .args(["x509", "-req", "-days", "3650", "-sha256"])
                .arg("-in")
                .arg(&csr)
                .arg("-CA")
                .arg(&ca)
                .arg("-CAkey")
                .arg(&ca_key)
                .args(["-set_serial", &serial()])
                .arg("-extfile")
                .arg(&ext)
                .arg("-out")
                .arg(&cert)
                .ok()
                .await
        }
        .await;
        let _ = fsx::remove_if_exists(&csr);
        let _ = fsx::remove_if_exists(&ext);
        r?;
        let _ = fsx::write_atomic(&san_file, want.as_bytes(), 0o644, Some((0, 0)));
    }
    use std::os::unix::fs::PermissionsExt;
    let set = |p: &Path, mode: u32, uid: u32, gid: u32| -> R<()> {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
        std::os::unix::fs::chown(p, Some(uid), Some(gid)).map_err(|e| e.to_string())
    };
    set(&ca_key, 0o600, 0, 0)?;
    set(&ca, 0o644, 0, 0)?;
    set(&cert, 0o644, 0, 0)?;
    set(&key, 0o600, user.uid, user.gid)?;
    Ok(())
}

async fn fingerprint(ca: &Path) -> Option<String> {
    let o = cmd("openssl").args(["x509", "-noout", "-fingerprint", "-sha256", "-in"]).arg(ca).output().await.ok()?;
    o.stdout.trim().split_once('=').map(|(_, f)| f.to_string())
}

fn tls_keys(s: &Server) -> BTreeMap<String, Option<String>> {
    let d = s.tls_dir();
    let p = |f: &str| Some(d.join(f).to_string_lossy().into_owned());
    let mut m = BTreeMap::new();
    match s.engine {
        DbEngine::Mariadb => {
            m.insert("ssl_ca".into(), p("ca.pem"));
            m.insert("ssl_cert".into(), p("server-cert.pem"));
            m.insert("ssl_key".into(), p("server-key.pem"));
        }
        DbEngine::Postgres => {
            m.insert("ssl".into(), Some("on".into()));
            m.insert("ssl_ca_file".into(), p("ca.pem"));
            m.insert("ssl_cert_file".into(), p("server-cert.pem"));
            m.insert("ssl_key_file".into(), p("server-key.pem"));
        }
    }
    m
}

// ------------------------------------------------------------------ remote access

async fn ufw_rules() -> R<(bool, Vec<UfwRule>)> {
    let o = cmd("ufw").args(["status", "numbered"]).output().await?;
    let (active, rules) = crate::firewall::parse_numbered(&o.stdout);
    Ok((active, rules.into_iter().map(|r| UfwRule { number: r.number, to: r.to, from: r.from, comment: r.comment }).collect()))
}

fn listen_key(e: DbEngine) -> &'static str {
    match e {
        DbEngine::Mariadb => "bind_address",
        DbEngine::Postgres => "listen_addresses",
    }
}

pub async fn remote_apply(e: DbEngine, sources: &[String], port: u16, hba: &[HbaEntry], san: &[String]) -> R<Value> {
    let _g = LOCK.lock().await;
    let s = server(e).await?;
    let ufw = sys::which("ufw").is_some();
    if !sources.is_empty() {
        if !ufw {
            return Err("ufw is not installed: remote database access relies on the firewall (System → Packages → Ufw).".into());
        }
        let (active, _) = ufw_rules().await?;
        if !active {
            return Err("The firewall is off: turn it on (Firewall page) before opening database access, or the port would be open to everyone.".into());
        }
        ensure_tls(&s, san).await?;
    }
    // listen address + TLS in the drop-in (no restart here)
    let mut changes = BTreeMap::new();
    if sources.is_empty() {
        changes.insert(listen_key(e).to_string(), None);
    } else {
        let v4_only = sources.iter().all(|x| !x.contains(':'));
        let listen = match e {
            DbEngine::Mariadb if v4_only => "0.0.0.0",
            _ => "*",
        };
        changes.insert(listen_key(e).to_string(), Some(listen.to_string()));
        changes.extend(tls_keys(&s));
    }
    let content = dt::merge(e, &read_dropin(&s), &changes);
    if content != read_dropin(&s) {
        // the TLS/listen keys are ours: validate the whole file without the "effective value" check
        write_validated(&s, &content, &BTreeMap::new()).await?;
    }
    // pg_hba block + reload (ssl and hba are reloadable)
    if let Some((_, dir)) = &s.pg {
        let hba_path = dir.join("pg_hba.conf");
        let old = std::fs::read_to_string(&hba_path).map_err(|e| format!("{}: {e}", hba_path.display()))?;
        let new = dt::hba_rewrite(&old, hba);
        if new != old {
            let meta = std::fs::metadata(&hba_path).map_err(|e| e.to_string())?;
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            fsx::write_atomic(&hba_path, new.as_bytes(), meta.permissions().mode() & 0o777, Some((meta.uid(), meta.gid()))).map_err(|e| e.to_string())?;
        }
        if is_active(&s.unit).await {
            let _ = cmd("systemctl").args(["reload", &s.unit]).output().await;
        }
    }
    // firewall
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    if ufw {
        let (_, rules) = ufw_rules().await?;
        let (add, del) = dt::ufw_diff(&rules, sources, port, &tag(e));
        for n in del {
            cmd("ufw").args(["--force", "delete", &n.to_string()]).ok().await?;
            removed.push(n);
        }
        for src in add {
            cmd("ufw").args(["allow", "proto", "tcp", "from", &src, "to", "any", "port", &port.to_string(), "comment", &tag(e)]).ok().await?;
            added.push(src);
        }
    }
    let content = read_dropin(&s);
    Ok(json!({
        "listen_configured": dt::parse(e, &content).get(listen_key(e)).cloned(),
        "ufw": { "added": added, "removed": removed },
        "tls": !sources.is_empty(),
    }))
}

pub async fn remote_status(e: DbEngine, port: u16) -> R<Value> {
    let s = server(e).await?;
    let ca = s.tls_dir().join("ca.pem");
    let tls_on = ca.exists() && s.tls_dir().join("server-cert.pem").exists();
    let ca_pem = if tls_on { std::fs::read_to_string(&ca).ok() } else { None };
    let fp = if tls_on { fingerprint(&ca).await } else { None };
    let (ufw_active, rules) = if sys::which("ufw").is_some() { ufw_rules().await.unwrap_or((false, vec![])) } else { (false, vec![]) };
    let t = tag(e);
    let port_to = format!("{port}/tcp");
    let mut sources: Vec<String> = rules
        .iter()
        .filter(|r| r.comment.as_deref() == Some(t.as_str()) && r.to.trim_end_matches(" (v6)") == port_to)
        .map(|r| r.from.trim_end_matches(" (v6)").to_string())
        .collect();
    sources.sort();
    sources.dedup();
    let content = read_dropin(&s);
    Ok(json!({
        "listen_configured": dt::parse(e, &content).get(listen_key(e)).cloned(),
        "tls": { "enabled": tls_on, "ca_pem": ca_pem, "fingerprint": fp },
        "rules": sources,
        "ufw_installed": sys::which("ufw").is_some(),
        "ufw_active": ufw_active,
        "service": s.unit,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_time() {
        // 2026-12-05 08:50 WIB = 01:50 UTC → next 01:00 WIB = 2026-12-05 18:00 UTC
        let now = sys::unix_time(2026, 12, 5, 1, 50, 0);
        assert_eq!(next_0100_jakarta(now), sys::unix_time(2026, 12, 5, 18, 0, 0));
        // 00:30 WIB (17:30 UTC the day before) → the same night's 01:00
        let now = sys::unix_time(2026, 12, 4, 17, 30, 0);
        assert_eq!(next_0100_jakarta(now), sys::unix_time(2026, 12, 4, 18, 0, 0));
        // 00:59:30 WIB → too close: tomorrow
        let now = sys::unix_time(2026, 12, 4, 17, 59, 30);
        assert_eq!(next_0100_jakarta(now), sys::unix_time(2026, 12, 5, 18, 0, 0));
    }

    #[test]
    fn pg_confd() {
        assert!(pg_includes_confd("include_dir = 'conf.d'\t# include files ending in '.conf'\n"));
        assert!(!pg_includes_confd("#include_dir = 'conf.d'\n"));
        assert!(!pg_includes_confd("include_dir = 'other'\n"));
    }

    #[test]
    fn san() {
        assert_eq!(san_line(&["203.0.113.10".into(), "db.example.com".into(), "2001:db8::1".into()]), "IP:203.0.113.10,DNS:db.example.com,IP:2001:db8::1");
    }
}
