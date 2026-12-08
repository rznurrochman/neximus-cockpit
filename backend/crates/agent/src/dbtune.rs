//! Database servers (phase 6): the panel's drop-in (`99-cockpit.cnf` / `conf.d/99-cockpit.conf`), validated
//! before anything restarts; restarts with a health wait and a rollback to the last configuration the server
//! started with; the 01:00 schedule; slow logs; TLS files; remote access (firewall rules tagged
//! `neximus-db-<engine>` through `crate::firewall` (ufw or firewalld), listen address, pg_hba block). SQL
//! (SET GLOBAL, users, KILL) is the API's job. Paths and units per platform: `Platform::mysql_conf`,
//! `mysql_tls_dir`, `pg` (Debian: clusters /etc/postgresql/<v>/main; RHEL /var/lib/pgsql/data or PGDG
//! /var/lib/pgsql/<v>/data; Arch /var/lib/postgres/data).
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::firewall;
use cockpit_proto::dbtune::{self as dt, HbaEntry};
use cockpit_proto::platform::{Family, FirewallKind, PgLayout, Platform};
use cockpit_proto::{paths, DbEngine, DbRestartWhen, Op};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::Mutex;

const STATE: &str = "/var/lib/neximus/db";
const SLOW_TAIL: u64 = 4 * 1024 * 1024;
static LOCK: Mutex<()> = Mutex::const_new(());

fn ename(e: DbEngine) -> &'static str {
    match e {
        DbEngine::Mariadb => "mariadb",
        DbEngine::Postgres => "postgres",
    }
}

/// ufw comment of the remote-access rules ("neximus-db-mariadb"; rules from release 0.1 say "cockpit-db-mariadb",
/// see `dt::is_tagged`).
pub fn tag(e: DbEngine) -> String {
    paths::os_name(&format!("db-{}", ename(e)))
}

#[derive(Debug, Clone)]
struct Server {
    engine: DbEngine,
    dropin: PathBuf,
    unit: String,
    /// owner and mode of the drop-in (and its directory when the panel creates it)
    dropin_owner: (u32, u32),
    dropin_mode: u32,
    /// MariaDB: the panel's TLS directory (PostgreSQL: `pg.tls_dir`)
    my_tls_dir: PathBuf,
    pg: Option<PgServer>,
}

/// Where the PostgreSQL server of this host lives (Debian: the highest cluster `main`; RHEL / Arch: the one data
/// directory of the distribution package, RHEL also a versioned PGDG cluster).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PgServer {
    version: String,
    /// postgresql.conf, pg_hba.conf, conf.d
    conf_dir: PathBuf,
    data_dir: PathBuf,
    bin_dir: PathBuf,
    unit: String,
    log: PgLog,
    tls_dir: PathBuf,
    /// Debian: validate with `--config-file` (config outside the data directory); else `-D data_dir`
    split_conf: bool,
}

/// The server log that holds the slow statements.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PgLog {
    /// Debian: /var/log/postgresql/postgresql-<v>-main.log
    File(PathBuf),
    /// RHEL: logging_collector files (data/log/postgresql-<day>.log), the newest one
    Dir(PathBuf),
    /// Arch: stderr → the journal of the unit
    Journal(String),
}

impl Server {
    fn good(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-dropin.good", ename(self.engine)))
    }
    fn good_absent(&self) -> PathBuf {
        Path::new(STATE).join(format!("{}-dropin.good-absent", ename(self.engine)))
    }
    fn restart_unit(&self) -> String {
        paths::os_name(&format!("db-restart-{}", ename(self.engine)))
    }
    /// the unit and its name before release 0.2 (a restart scheduled before the upgrade still fires under it)
    fn restart_units(&self) -> [String; 2] {
        [self.restart_unit(), paths::legacy_os_name(&format!("db-restart-{}", ename(self.engine)))]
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
    /// /etc/mysql/cockpit-ssl, /etc/postgresql/cockpit-ssl (Debian); /etc/my.cnf.d/cockpit-ssl,
    /// /var/lib/pgsql/cockpit-ssl (RHEL); /etc/my.cnf.d/cockpit-ssl, /var/lib/postgres/cockpit-ssl (Arch)
    fn tls_dir(&self) -> PathBuf {
        match &self.pg {
            Some(pg) => pg.tls_dir.clone(),
            None => self.my_tls_dir.clone(),
        }
    }
}

async fn unit_loaded(unit: &str) -> bool {
    cmd("systemctl").args(["show", "-p", "LoadState", "--value", unit]).output().await.map(|o| o.stdout.trim() == "loaded").unwrap_or(false)
}

/// `path` under `root` (unit tests use a fixture tree; the agent uses "/").
fn at(root: &Path, path: impl AsRef<Path>) -> PathBuf {
    let p = path.as_ref();
    root.join(p.strip_prefix("/").unwrap_or(p))
}

/// my.cnf candidates, this platform's first (Debian /etc/mysql/my.cnf, else /etc/my.cnf).
fn my_cnf_candidates(p: &Platform) -> Vec<&'static str> {
    let mut v = vec![p.mysql_conf().0];
    for c in ["/etc/mysql/my.cnf", "/etc/my.cnf"] {
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// The directory MariaDB reads last (`!includedir` of my.cnf and the files it includes).
fn my_dropin_dir(p: &Platform, root: &Path) -> R<PathBuf> {
    let main = my_cnf_candidates(p).into_iter().find(|c| at(root, c).exists()).ok_or("MariaDB's my.cnf was not found.")?;
    let text = std::fs::read_to_string(at(root, main)).map_err(|e| format!("{main}: {e}"))?;
    let mut texts = vec![(main.to_string(), text.clone())];
    for inc in dt::includes(&text) {
        if let Ok(t) = std::fs::read_to_string(at(root, &inc)) {
            for inc2 in dt::includes(&t) {
                if let Ok(t2) = std::fs::read_to_string(at(root, &inc2)) {
                    texts.push((inc2, t2));
                }
            }
            texts.push((inc, t));
        }
    }
    let dir = dt::last_includedir(&texts).ok_or("my.cnf includes no configuration directory: the panel cannot add its settings safely.")?;
    Ok(PathBuf::from(dir))
}

/// Highest installed Debian PostgreSQL cluster `main`.
fn pg_cluster_debian(root: &Path) -> R<String> {
    let mut best: Option<(f64, String)> = None;
    for e in std::fs::read_dir(at(root, "/etc/postgresql")).map_err(|_| "PostgreSQL is not installed.")?.flatten() {
        let v = e.file_name().to_string_lossy().into_owned();
        if let Ok(n) = v.parse::<f64>() {
            if e.path().join("main/postgresql.conf").exists() && best.as_ref().is_none_or(|b| n > b.0) {
                best = Some((n, v));
            }
        }
    }
    let (_, v) = best.ok_or("No PostgreSQL cluster (/etc/postgresql/<version>/main) was found.")?;
    Ok(v)
}

/// Major version of an initialised data directory (`PG_VERSION`).
fn pg_version_of(root: &Path, data_dir: &str) -> Option<String> {
    let v = std::fs::read_to_string(at(root, Path::new(data_dir).join("PG_VERSION"))).ok()?;
    let v = v.trim().to_string();
    (!v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(v)
}

/// RHEL with the PGDG packages instead of AppStream: /var/lib/pgsql/<v>/data, /usr/pgsql-<v>/bin, postgresql-<v>.
fn pg_pgdg(root: &Path) -> Option<String> {
    let mut best: Option<(f64, String)> = None;
    for e in std::fs::read_dir(at(root, "/var/lib/pgsql")).ok()?.flatten() {
        let v = e.file_name().to_string_lossy().into_owned();
        if let Ok(n) = v.parse::<f64>() {
            if e.path().join("data/PG_VERSION").exists() && at(root, format!("/usr/pgsql-{v}/bin/postgres")).exists() && best.as_ref().is_none_or(|b| n > b.0) {
                best = Some((n, v));
            }
        }
    }
    best.map(|b| b.1)
}

/// The PostgreSQL server of platform `p`, probed under `root`.
fn pg_locate(p: &Platform, root: &Path) -> R<PgServer> {
    if p.family == Family::Debian {
        let v = pg_cluster_debian(root)?;
        let l = p.pg(&v);
        return Ok(PgServer {
            conf_dir: l.conf_dir.into(),
            data_dir: l.data_dir.into(),
            bin_dir: l.bin_dir.into(),
            unit: l.unit,
            log: PgLog::File(l.log_file.unwrap_or_else(|| format!("/var/log/postgresql/postgresql-{v}-main.log")).into()),
            tls_dir: l.tls_dir.into(),
            split_conf: true,
            version: v,
        });
    }
    let l = p.pg("");
    let from_layout = |v: String, l: PgLayout| PgServer {
        log: match (&l.log_file, &l.log_dir) {
            (Some(f), _) => PgLog::File(f.into()),
            (None, Some(d)) => PgLog::Dir(d.into()),
            (None, None) => PgLog::Journal(l.unit.clone()),
        },
        conf_dir: l.conf_dir.into(),
        data_dir: l.data_dir.into(),
        bin_dir: l.bin_dir.into(),
        unit: l.unit,
        tls_dir: l.tls_dir.into(),
        split_conf: false,
        version: v,
    };
    if let Some(v) = pg_version_of(root, &l.data_dir) {
        return Ok(from_layout(v, l));
    }
    if p.family == Family::Rhel {
        if let Some(v) = pg_pgdg(root) {
            let data = format!("/var/lib/pgsql/{v}/data");
            let pgdg = PgLayout {
                conf_dir: data.clone(),
                log_dir: Some(format!("{data}/log")),
                log_file: None,
                data_dir: data,
                unit: format!("postgresql-{v}"),
                bin_dir: format!("/usr/pgsql-{v}/bin"),
                ..l
            };
            return Ok(from_layout(v, pgdg));
        }
    }
    if !at(root, Path::new(&l.bin_dir).join("postgres")).exists() {
        return Err("PostgreSQL is not installed.".into());
    }
    Err(format!("No PostgreSQL cluster ({}) was found: it is created when PostgreSQL is installed through the panel (System → Packages) or the installer.", l.data_dir))
}

/// `include_dir = 'conf.d'` (uncommented) in postgresql.conf?
pub fn pg_includes_confd(conf: &str) -> bool {
    conf.lines().any(|l| {
        let t = l.trim();
        t.starts_with("include_dir") && t.split_once('=').is_some_and(|(_, v)| v.split('#').next().unwrap_or("").trim().trim_matches('\'') == "conf.d")
    })
}

async fn server(e: DbEngine) -> R<Server> {
    let p = sys::platform();
    let root = Path::new("/");
    match e {
        DbEngine::Mariadb => {
            if sys::which("mariadbd").is_none() && !Path::new("/usr/sbin/mariadbd").exists() && !Path::new("/usr/sbin/mysqld").exists() {
                return Err("MariaDB is not installed.".into());
            }
            let dir = my_dropin_dir(p, root)?;
            let unit = if unit_loaded("mariadb.service").await { "mariadb" } else { "mysql" };
            Ok(Server { engine: e, dropin: dir.join("99-cockpit.cnf"), unit: unit.into(), dropin_owner: (0, 0), dropin_mode: 0o644, my_tls_dir: p.mysql_tls_dir().into(), pg: None })
        }
        DbEngine::Postgres => {
            let pg = pg_locate(p, root)?;
            let conf_file = pg.conf_dir.join("postgresql.conf");
            let conf = std::fs::read_to_string(&conf_file).unwrap_or_default();
            if !pg_includes_confd(&conf) {
                return Err(format!("{} has no `include_dir = 'conf.d'`: add it first.", conf_file.display()));
            }
            // Debian: /etc/postgresql/<v>/main/conf.d (root's); elsewhere conf.d is inside the data directory
            let (owner, mode) = if pg.split_conf {
                ((0, 0), 0o644)
            } else {
                let u = sys::user("postgres").ok_or("The postgres system user does not exist.")?;
                ((u.uid, u.gid), 0o600)
            };
            Ok(Server { engine: e, dropin: pg.conf_dir.join("conf.d/99-cockpit.conf"), unit: pg.unit.clone(), dropin_owner: owner, dropin_mode: mode, my_tls_dir: PathBuf::new(), pg: Some(pg) })
        }
    }
}

fn read_dropin(s: &Server) -> String {
    std::fs::read_to_string(&s.dropin).unwrap_or_default()
}

fn write_dropin(s: &Server, content: &str) -> R<()> {
    if let Some(dir) = s.dropin.parent() {
        if !dir.exists() {
            let mode = if s.dropin_mode & 0o004 != 0 { 0o755 } else { 0o700 };
            fsx::ensure_dir(dir, mode, Some(s.dropin_owner)).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
    }
    fsx::write_atomic(&s.dropin, content.as_bytes(), s.dropin_mode, Some(s.dropin_owner)).map_err(|e| format!("{}: {e}", s.dropin.display()))
}

fn restore_dropin(s: &Server, old: &Option<Vec<u8>>) {
    match old {
        Some(b) => {
            let _ = fsx::write_atomic(&s.dropin, b, s.dropin_mode, Some(s.dropin_owner));
        }
        None => {
            let _ = fsx::remove_if_exists(&s.dropin);
        }
    }
}

fn my_bin() -> String {
    if Path::new("/usr/sbin/mariadbd").exists() {
        "/usr/sbin/mariadbd".into()
    } else if let Some(p) = sys::which("mariadbd") {
        p.to_string_lossy().into_owned()
    } else {
        "/usr/sbin/mysqld".into()
    }
}

/// `postgres -C data_directory` arguments that load the whole configuration: Debian keeps it outside the data
/// directory (`--config-file`), RHEL / Arch inside (`-D`).
fn pg_check_args(pg: &PgServer) -> Vec<String> {
    let bin = pg.bin_dir.join("postgres").to_string_lossy().into_owned();
    let mut v = vec!["-u".to_string(), "postgres".into(), "--".into(), bin];
    if pg.split_conf {
        v.push(format!("--config-file={}", pg.conf_dir.join("postgresql.conf").display()));
    } else {
        v.push("-D".into());
        v.push(pg.data_dir.to_string_lossy().into_owned());
    }
    v.extend(["-C".to_string(), "data_directory".into()]);
    v
}

/// The server accepts the whole configuration (not only our file).
async fn validate(s: &Server, keys: &BTreeMap<String, Option<String>>) -> R<()> {
    match s.engine {
        DbEngine::Mariadb => {
            let o = cmd(&my_bin()).args(["--help", "--verbose", "--user=mysql"]).timeout(60).output().await?;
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
            let pg = s.pg.as_ref().ok_or("no cluster")?;
            let o = cmd("runuser")
                .args(pg_check_args(pg))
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
        Some(b) => fsx::write_atomic(&s.dropin, &b, s.dropin_mode, Some(s.dropin_owner)).is_ok(),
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
    for u in s.restart_units() {
        let _ = cmd("systemctl").args(["stop", &format!("{u}.timer")]).output().await;
        let _ = cmd("systemctl").args(["reset-failed", &format!("{u}.timer"), &format!("{u}.service")]).output().await;
    }
    let _ = fsx::remove_if_exists(&s.restart_at_file());
}

async fn scheduled_at(s: &Server) -> Option<i64> {
    let mut active = false;
    for u in s.restart_units() {
        active |= is_active(&format!("{u}.timer")).await;
    }
    if !active {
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
        "pg_version": s.pg.as_ref().map(|p| p.version.clone()),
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
        DbEngine::Postgres => match pg_locate(sys::platform(), Path::new("/"))?.log {
            PgLog::File(f) => f,
            PgLog::Dir(d) => match newest_log(&d) {
                Some(f) => f,
                None => return Ok(json!({ "path": d, "exists": false, "entries": [] })),
            },
            PgLog::Journal(unit) => {
                let o = cmd("journalctl").args(["-u", &unit, "-o", "cat", "--no-pager", "-n", "20000"]).timeout(60).output().await?;
                let text = tail_bytes(&o.stdout, SLOW_TAIL as usize);
                return Ok(json!({ "path": format!("journalctl -u {unit}"), "exists": true, "entries": dt::parse_pg_slow(text, limit as usize) }));
            }
        },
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

/// The newest `*.log` of a logging_collector directory (RHEL: postgresql-Mon.log … postgresql-Sun.log).
fn newest_log(dir: &Path) -> Option<PathBuf> {
    let files: Vec<(PathBuf, std::time::SystemTime)> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            (m.is_file() && e.path().extension().is_some_and(|x| x == "log")).then(|| (e.path(), m.modified().unwrap_or(std::time::UNIX_EPOCH)))
        })
        .collect();
    files.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0))).map(|f| f.0)
}

/// The last `max` bytes of `text`, starting at a line.
fn tail_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    match text[start..].find('\n') {
        Some(i) => &text[start + i + 1..],
        None => &text[start..],
    }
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

/// Why remote access cannot be opened with this firewall state (`firewall::active()`), if it cannot.
fn firewall_refusal(fw: Option<bool>, backend: FirewallKind) -> Option<String> {
    match fw {
        None => Some(match backend {
            FirewallKind::Ufw => "ufw is not installed: remote database access relies on the firewall (System → Packages → Ufw).".to_string(),
            FirewallKind::Firewalld => "firewalld is not installed: remote database access relies on the firewall (System → Packages → Firewall).".to_string(),
        }),
        Some(false) => Some("The firewall is off: turn it on (Firewall page) before opening database access, or the port would be open to everyone.".into()),
        Some(true) => None,
    }
}

/// Sources of the panel's rules for `port`/tcp (tagged rules of the firewall backend), sorted, without duplicates.
fn tagged_sources(rules: &[firewall::Tagged], port: u16) -> Vec<String> {
    let port_to = format!("{port}/tcp");
    let mut v: Vec<String> = rules.iter().filter(|r| r.port == port_to).map(|r| r.source.clone()).collect();
    v.sort();
    v.dedup();
    v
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
    let fw = firewall::active().await;
    if !sources.is_empty() {
        if let Some(why) = firewall_refusal(fw, firewall::backend()) {
            return Err(why);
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
    if let Some(pg) = &s.pg {
        let hba_path = pg.conf_dir.join("pg_hba.conf");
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
    // firewall (ufw or firewalld): exactly `sources` through the rules tagged neximus-db-<engine>; installed but
    // off still reconciles (closing access works while the firewall is down)
    let sync = if fw.is_some() { firewall::tagged_sync(&tag(e), sources, port).await? } else { firewall::TagSync::default() };
    let content = read_dropin(&s);
    let fw_json = json!({ "added": sync.added, "removed": sync.removed });
    Ok(json!({
        "listen_configured": dt::parse(e, &content).get(listen_key(e)).cloned(),
        "ufw": fw_json,
        "firewall": fw_json,
        "firewall_backend": firewall::backend().as_str(),
        "tls": !sources.is_empty(),
    }))
}

pub async fn remote_status(e: DbEngine, port: u16) -> R<Value> {
    let s = server(e).await?;
    let ca = s.tls_dir().join("ca.pem");
    let tls_on = ca.exists() && s.tls_dir().join("server-cert.pem").exists();
    let ca_pem = if tls_on { std::fs::read_to_string(&ca).ok() } else { None };
    let fp = if tls_on { fingerprint(&ca).await } else { None };
    let fw = firewall::active().await;
    let rules = if fw.is_some() { firewall::tagged_list(&tag(e)).await.unwrap_or_default() } else { vec![] };
    let sources = tagged_sources(&rules, port);
    let content = read_dropin(&s);
    Ok(json!({
        "listen_configured": dt::parse(e, &content).get(listen_key(e)).cloned(),
        "tls": { "enabled": tls_on, "ca_pem": ca_pem, "fingerprint": fp },
        "rules": sources,
        // ufw_* = the release-0.1 names of firewall_* (whatever the backend)
        "ufw_installed": fw.is_some(),
        "ufw_active": fw == Some(true),
        "firewall_installed": fw.is_some(),
        "firewall_active": fw == Some(true),
        "firewall_backend": firewall::backend().as_str(),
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

    // ---- per-platform layouts (fixtures recorded in rockylinux:9 with MariaDB 10.11 from rpm.mariadb.org +
    // AppStream postgresql-server 16, and archlinux with mariadb 13.1 + postgresql 18, 2026-12-07)

    fn plat(os_release: &str) -> Platform {
        cockpit_proto::platform::detect(os_release).unwrap()
    }
    fn debian() -> Platform {
        plat(include_str!("../../proto/tests/fixtures/os-release/ubuntu2204"))
    }
    fn rocky() -> Platform {
        plat(include_str!("../../proto/tests/fixtures/os-release/rocky9"))
    }
    fn arch() -> Platform {
        plat(include_str!("../../proto/tests/fixtures/os-release/arch"))
    }

    /// A throwaway root with `files` (path, content).
    fn tree(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("nxtest-wp7-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (p, c) in files {
            let f = at(&root, p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
        root
    }

    /// /etc/my.cnf of the MariaDB RPMs (rpm.mariadb.org) and of Arch's mariadb package (identical)
    const MY_CNF_RPM: &str = "#\n# This group is read both by the client and the server\n# use it for options that affect everything\n#\n[client-server]\n\n#\n# include *.cnf from the config directory\n#\n!includedir /etc/my.cnf.d\n\n";
    const MY_CNF_DEBIAN: &str = "[client-server]\nsocket = /run/mysqld/mysqld.sock\n!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mariadb.conf.d/\n";

    #[test]
    fn mariadb_dropin_dir_per_family() {
        let root = tree("my-deb", &[("/etc/mysql/my.cnf", MY_CNF_DEBIAN), ("/etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\n")]);
        assert_eq!(my_dropin_dir(&debian(), &root).unwrap(), PathBuf::from("/etc/mysql/mariadb.conf.d"));
        let root = tree("my-rpm", &[("/etc/my.cnf", MY_CNF_RPM), ("/etc/my.cnf.d/server.cnf", "[server]\n[mysqld]\n")]);
        assert_eq!(my_dropin_dir(&rocky(), &root).unwrap(), PathBuf::from("/etc/my.cnf.d"));
        assert_eq!(my_dropin_dir(&arch(), &root).unwrap(), PathBuf::from("/etc/my.cnf.d"));
        // Debian's my.cnf wins over a stray /etc/my.cnf there (release 0.1 order); RHEL/Arch read /etc/my.cnf first
        assert_eq!(my_cnf_candidates(&debian()), vec!["/etc/mysql/my.cnf", "/etc/my.cnf"]);
        assert_eq!(my_cnf_candidates(&rocky()), vec!["/etc/my.cnf", "/etc/mysql/my.cnf"]);
        assert_eq!(my_cnf_candidates(&arch()), vec!["/etc/my.cnf", "/etc/mysql/my.cnf"]);
        let root = tree("my-none", &[]);
        assert_eq!(my_dropin_dir(&rocky(), &root).unwrap_err(), "MariaDB's my.cnf was not found.");
        let root = tree("my-noinc", &[("/etc/my.cnf", "[mysqld]\n")]);
        assert!(my_dropin_dir(&arch(), &root).unwrap_err().contains("includes no configuration directory"));
    }

    #[test]
    fn mariadb_paths_per_family() {
        // socket (API default), TLS dir of remote access
        assert_eq!(debian().mariadb_socket(), "/run/mysqld/mysqld.sock");
        assert_eq!(rocky().mariadb_socket(), "/var/lib/mysql/mysql.sock"); // @@socket on rpm.mariadb.org 10.11
        assert_eq!(arch().mariadb_socket(), "/run/mysqld/mysqld.sock");
        assert_eq!(debian().mysql_tls_dir(), "/etc/mysql/cockpit-ssl");
        assert_eq!(rocky().mysql_tls_dir(), "/etc/my.cnf.d/cockpit-ssl");
        assert_eq!(arch().mysql_tls_dir(), "/etc/my.cnf.d/cockpit-ssl");
    }

    #[test]
    fn postgres_debian_highest_cluster() {
        let root = tree(
            "pg-deb",
            &[("/etc/postgresql/14/main/postgresql.conf", ""), ("/etc/postgresql/16/main/postgresql.conf", ""), ("/etc/postgresql/17/other/postgresql.conf", "")],
        );
        let pg = pg_locate(&debian(), &root).unwrap();
        assert_eq!(
            pg,
            PgServer {
                version: "16".into(),
                conf_dir: "/etc/postgresql/16/main".into(),
                data_dir: "/var/lib/postgresql/16/main".into(),
                bin_dir: "/usr/lib/postgresql/16/bin".into(),
                unit: "postgresql@16-main".into(),
                log: PgLog::File("/var/log/postgresql/postgresql-16-main.log".into()),
                tls_dir: "/etc/postgresql/cockpit-ssl".into(),
                split_conf: true,
            }
        );
        assert_eq!(
            pg_check_args(&pg),
            ["-u", "postgres", "--", "/usr/lib/postgresql/16/bin/postgres", "--config-file=/etc/postgresql/16/main/postgresql.conf", "-C", "data_directory"]
        );
        assert_eq!(pg_locate(&debian(), &tree("pg-deb-none", &[])).unwrap_err(), "PostgreSQL is not installed.");
        assert!(pg_locate(&debian(), &tree("pg-deb-empty", &[("/etc/postgresql/16/README", "")])).unwrap_err().starts_with("No PostgreSQL cluster"));
    }

    #[test]
    fn postgres_rhel_appstream_and_pgdg() {
        let root = tree("pg-rhel", &[("/usr/bin/postgres", ""), ("/var/lib/pgsql/data/PG_VERSION", "16\n"), ("/var/lib/pgsql/data/postgresql.conf", "")]);
        let pg = pg_locate(&rocky(), &root).unwrap();
        assert_eq!(
            pg,
            PgServer {
                version: "16".into(),
                conf_dir: "/var/lib/pgsql/data".into(),
                data_dir: "/var/lib/pgsql/data".into(),
                bin_dir: "/usr/bin".into(),
                unit: "postgresql".into(),
                log: PgLog::Dir("/var/lib/pgsql/data/log".into()),
                tls_dir: "/var/lib/pgsql/cockpit-ssl".into(),
                split_conf: false,
            }
        );
        assert_eq!(pg_check_args(&pg), ["-u", "postgres", "--", "/usr/bin/postgres", "-D", "/var/lib/pgsql/data", "-C", "data_directory"]);
        // PGDG (postgresql16-server …): versioned data directory, binaries and unit; the highest initialised one
        let root = tree(
            "pg-pgdg",
            &[("/usr/pgsql-15/bin/postgres", ""), ("/var/lib/pgsql/15/data/PG_VERSION", "15\n"), ("/usr/pgsql-17/bin/postgres", ""), ("/var/lib/pgsql/17/data/PG_VERSION", "17\n"), ("/var/lib/pgsql/18/data/README", "")],
        );
        let pg = pg_locate(&rocky(), &root).unwrap();
        assert_eq!((pg.version.as_str(), pg.unit.as_str()), ("17", "postgresql-17"));
        assert_eq!(pg.data_dir, PathBuf::from("/var/lib/pgsql/17/data"));
        assert_eq!(pg.bin_dir, PathBuf::from("/usr/pgsql-17/bin"));
        assert_eq!(pg.log, PgLog::Dir("/var/lib/pgsql/17/data/log".into()));
        assert_eq!(pg.tls_dir, PathBuf::from("/var/lib/pgsql/cockpit-ssl"));
        // installed, no cluster yet / not installed
        let e = pg_locate(&rocky(), &tree("pg-rhel-noinit", &[("/usr/bin/postgres", "")])).unwrap_err();
        assert!(e.starts_with("No PostgreSQL cluster (/var/lib/pgsql/data) was found"), "{e}");
        assert_eq!(pg_locate(&rocky(), &tree("pg-rhel-none", &[])).unwrap_err(), "PostgreSQL is not installed.");
    }

    #[test]
    fn postgres_arch() {
        let root = tree("pg-arch", &[("/usr/bin/postgres", ""), ("/var/lib/postgres/data/PG_VERSION", "18\n")]);
        let pg = pg_locate(&arch(), &root).unwrap();
        assert_eq!(
            pg,
            PgServer {
                version: "18".into(),
                conf_dir: "/var/lib/postgres/data".into(),
                data_dir: "/var/lib/postgres/data".into(),
                bin_dir: "/usr/bin".into(),
                unit: "postgresql".into(),
                log: PgLog::Journal("postgresql".into()),
                tls_dir: "/var/lib/postgres/cockpit-ssl".into(),
                split_conf: false,
            }
        );
        // the PGDG layout is a RHEL thing
        let root = tree("pg-arch-pgdg", &[("/usr/pgsql-17/bin/postgres", ""), ("/var/lib/pgsql/17/data/PG_VERSION", "17\n")]);
        assert_eq!(pg_locate(&arch(), &root).unwrap_err(), "PostgreSQL is not installed.");
        // a broken PG_VERSION is not a cluster
        let root = tree("pg-arch-bad", &[("/usr/bin/postgres", ""), ("/var/lib/postgres/data/PG_VERSION", "../x\n")]);
        assert!(pg_locate(&arch(), &root).is_err());
    }

    #[test]
    fn postgres_logs() {
        let d = tree("pg-logs", &[("/log/postgresql-Sun.log", "a"), ("/log/postgresql-Mon.log", "b"), ("/log/notes.txt", "c")]);
        let dir = at(&d, "/log");
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options().write(true).open(dir.join("postgresql-Sun.log")).unwrap().set_modified(old).unwrap();
        assert_eq!(newest_log(&dir), Some(dir.join("postgresql-Mon.log")));
        assert_eq!(newest_log(&at(&d, "/nothing")), None);
        // RHEL logging_collector file and Arch journal (-o cat) lines, as recorded: default prefix '%m [%p] '
        let rhel = "2026-12-07 12:41:01.935 UTC [1398] LOG:  duration: 206.207 ms  statement: SELECT pg_sleep(0.2), 'wp7-slow-marker'\n";
        let e = dt::parse_pg_slow(rhel, 5);
        assert_eq!((e.len(), e[0].sql.as_str(), e[0].time_text.as_deref()), (1, "SELECT pg_sleep(0.2), 'wp7-slow-marker'", Some("2026-12-07 12:41:01.935 UTC")));
        assert!((e[0].query_time - 0.206207).abs() < 1e-9);
        assert_eq!(tail_bytes("line1\nline2\nline3\n", 8), "line3\n");
        assert_eq!(tail_bytes("abc\n", 100), "abc\n");
        assert_eq!(tail_bytes("ééé\nx\n", 4), "x\n");
    }

    #[test]
    fn remote_firewall_gate() {
        // the release-0.1 texts stay for ufw (Debian, Arch)
        assert_eq!(
            firewall_refusal(None, FirewallKind::Ufw).unwrap(),
            "ufw is not installed: remote database access relies on the firewall (System → Packages → Ufw)."
        );
        assert!(firewall_refusal(None, FirewallKind::Firewalld).unwrap().starts_with("firewalld is not installed"));
        for b in [FirewallKind::Ufw, FirewallKind::Firewalld] {
            assert!(firewall_refusal(Some(false), b).unwrap().starts_with("The firewall is off"));
            assert_eq!(firewall_refusal(Some(true), b), None);
        }
        let t = |id: &str, port: &str, src: &str| firewall::Tagged { id: id.into(), port: port.into(), source: src.into() };
        // ufw lists v4 and v6 rules apart; firewalld one rich rule each
        let rules = [t("2", "3306/tcp", "203.0.113.7"), t("4", "3306/tcp", "2001:db8::1"), t("5", "3306/tcp", "203.0.113.7"), t("6", "5432/tcp", "198.51.100.0/24")];
        assert_eq!(tagged_sources(&rules, 3306), vec!["2001:db8::1", "203.0.113.7"]);
        assert_eq!(tagged_sources(&rules, 5432), vec!["198.51.100.0/24"]);
        assert!(tagged_sources(&rules, 3307).is_empty());
        assert_eq!(tag(DbEngine::Mariadb), "neximus-db-mariadb");
        assert_eq!(tag(DbEngine::Postgres), "neximus-db-postgres");
    }

    #[test]
    fn hba_on_the_rhel_default() {
        // pg_hba.conf of `postgresql-setup --initdb` with the installer's PGSETUP_INITDB_OPTIONS (Arch's initdb
        // writes the same lines): the panel's block goes after them and comes out cleanly
        let base = "local   all             all                                     peer\nhost    all             all             127.0.0.1/32            scram-sha-256\nhost    all             all             ::1/128                 scram-sha-256\nlocal   replication     all                                     peer\n";
        let e = [HbaEntry { db: "shop".into(), user: "shop_app".into(), source: "203.0.113.7/32".into() }];
        let with = dt::hba_rewrite(base, &e);
        assert!(with.starts_with(base));
        assert!(with.ends_with("# BEGIN cockpit (managed by Neximus Cockpit: remote database access)\nhostssl\t\"shop\"\t\"shop_app\"\t203.0.113.7/32\tscram-sha-256\n# END cockpit\n"));
        let without = dt::hba_rewrite(&with, &[]);
        assert_eq!(without.trim_end(), base.trim_end());
        assert_eq!(dt::hba_rewrite(&without, &e), with);
    }

    #[test]
    fn san() {
        assert_eq!(san_line(&["203.0.113.10".into(), "db.example.com".into(), "2001:db8::1".into()]), "IP:203.0.113.10,DNS:db.example.com,IP:2001:db8::1");
    }
}
