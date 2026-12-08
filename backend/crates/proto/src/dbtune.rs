//! Database servers (phase 6): curated tuning settings with types and ranges, profiles computed from the server's
//! RAM/CPUs, the panel's drop-in file (parse, merge, raw checks), slow-log parsers, and the remote-access helpers
//! (strict CIDR parsing, MariaDB host patterns, the ufw rule diff, the pg_hba block, privilege whitelists).
//!
//! Shared by the API (validation, profiles, display) and the agent (files): pure functions only.
use crate::DbEngine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const MARK: &str = "# Managed by Neximus Cockpit (Databases → Tuning). Edit it from the panel.";

/// MariaDB option file sections the drop-in may use (all read by the server).
pub const MY_SECTIONS: &[&str] = &["mysqld", "mariadbd", "mariadb", "server"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// bytes with an optional unit (MariaDB K/M/G, PostgreSQL kB/MB/GB/TB)
    Size,
    Int,
    Float,
    Bool,
    Select,
    String,
    /// PostgreSQL time in ms or with a unit (ms, s, min); -1 = off
    Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct Setting {
    pub key: &'static str,
    pub kind: Kind,
    pub group: &'static str,
    /// can change without a restart (SET GLOBAL / pg_reload_conf)
    pub dynamic: bool,
    pub default: &'static str,
    /// bytes for sizes, the number itself otherwise
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub options: &'static [&'static str],
    pub description: &'static str,
}

const K: f64 = 1024.0;
const M: f64 = 1024.0 * 1024.0;
const G: f64 = 1024.0 * 1024.0 * 1024.0;

macro_rules! s {
    ($key:expr, $kind:ident, $group:expr, $dyn:expr, $def:expr, $min:expr, $max:expr, $opts:expr, $desc:expr) => {
        Setting { key: $key, kind: Kind::$kind, group: $group, dynamic: $dyn, default: $def, min: $min, max: $max, options: $opts, description: $desc }
    };
}

pub const MARIADB: &[Setting] = &[
    s!("innodb_buffer_pool_size", Size, "memory", true, "128M", Some(8.0 * M), Some(1024.0 * G), &[], "Memory for InnoDB data and indexes: the most important setting. 30–70% of RAM depending on what else runs on the server."),
    s!("innodb_log_file_size", Size, "innodb", false, "96M", Some(4.0 * M), Some(64.0 * G), &[], "Size of the redo log. Bigger = fewer checkpoints on write-heavy sites, slower crash recovery. About 25% of the buffer pool."),
    s!("innodb_log_buffer_size", Size, "innodb", false, "16M", Some(256.0 * K), Some(4.0 * G), &[], "Memory for redo log writes before they reach the disk."),
    s!("innodb_flush_log_at_trx_commit", Select, "innodb", true, "1", None, None, &["1", "2", "0"], "1 = every commit is on disk (safest). 2 = flushed once a second (faster, up to 1 s of commits lost on a power cut)."),
    s!("innodb_flush_method", Select, "innodb", false, "O_DIRECT", None, None, &["O_DIRECT", "fsync", "O_DSYNC", "O_DIRECT_NO_FSYNC"], "How InnoDB writes data files. O_DIRECT avoids caching the data twice."),
    s!("innodb_file_per_table", Bool, "innodb", true, "ON", None, None, &[], "One file per table: space comes back when a table is dropped or optimized."),
    s!("innodb_io_capacity", Int, "innodb", true, "200", Some(100.0), Some(100000.0), &[], "Background I/O operations per second. SSD: 1000–2000, NVMe: more."),
    s!("max_connections", Int, "connections", true, "151", Some(10.0), Some(10000.0), &[], "Simultaneous client connections. Each one can use the per-connection buffers below."),
    s!("max_connect_errors", Int, "connections", true, "100", Some(1.0), Some(4294967295.0), &[], "Failed handshakes from one host before it is blocked (FLUSH HOSTS unblocks)."),
    s!("thread_cache_size", Int, "connections", true, "151", Some(0.0), Some(16384.0), &[], "Threads kept for reuse: fewer thread creations with many short connections (PHP)."),
    s!("wait_timeout", Int, "connections", true, "28800", Some(1.0), Some(31536000.0), &[], "Seconds an idle connection stays open. Lower (600) frees connections leaked by apps."),
    s!("interactive_timeout", Int, "connections", true, "28800", Some(1.0), Some(31536000.0), &[], "Same for interactive clients (mariadb shell)."),
    s!("max_allowed_packet", Size, "network", true, "16M", Some(1.0 * K), Some(1.0 * G), &[], "Biggest query or row sent at once (imports, BLOBs)."),
    s!("skip_name_resolve", Bool, "network", false, "OFF", None, None, &[], "Do not look up client host names (faster connects; accounts must use IPs, not names)."),
    s!("tmp_table_size", Size, "memory", true, "16M", Some(1.0 * K), Some(64.0 * G), &[], "Largest in-memory temporary table (GROUP BY, ORDER BY); bigger ones go to disk. Keep equal to max_heap_table_size."),
    s!("max_heap_table_size", Size, "memory", true, "16M", Some(16.0 * K), Some(64.0 * G), &[], "Largest MEMORY table, also limits in-memory temporary tables."),
    s!("sort_buffer_size", Size, "memory", true, "2M", Some(32.0 * K), Some(1.0 * G), &[], "Per-connection sort memory. Large values hurt with many connections."),
    s!("join_buffer_size", Size, "memory", true, "256K", Some(128.0), Some(1.0 * G), &[], "Per-join memory for joins without indexes."),
    s!("key_buffer_size", Size, "memory", true, "128M", Some(8.0), Some(64.0 * G), &[], "MyISAM index cache. Small (16–32M) when every table is InnoDB."),
    s!("table_open_cache", Int, "query", true, "2000", Some(10.0), Some(1048576.0), &[], "Open tables kept in cache. Raise when Opened_tables keeps growing."),
    s!("table_definition_cache", Int, "query", true, "400", Some(400.0), Some(2097152.0), &[], "Table definitions kept in cache (many databases/tables → raise)."),
    s!("query_cache_type", Select, "query", false, "OFF", None, None, &["OFF", "ON", "DEMAND"], "Query cache. Usually OFF: it serializes writes. Turning it on needs a restart."),
    s!("query_cache_size", Size, "query", true, "1M", Some(0.0), Some(4.0 * G), &[], "Memory of the query cache (0 when it is off)."),
    s!("character_set_server", Select, "query", true, "utf8mb4", None, None, &["utf8mb4", "utf8mb3", "latin1"], "Default character set of new databases."),
    s!("collation_server", Select, "query", true, "utf8mb4_general_ci", None, None, &["utf8mb4_general_ci", "utf8mb4_unicode_ci", "utf8mb4_unicode_520_ci", "utf8mb3_general_ci", "latin1_swedish_ci"], "Default collation (must belong to the character set)."),
    s!("slow_query_log", Bool, "logging", true, "OFF", None, None, &[], "Log queries slower than long_query_time (Databases → Slow queries)."),
    s!("long_query_time", Float, "logging", true, "10", Some(0.0), Some(3600.0), &[], "Seconds after which a query counts as slow."),
    s!("log_queries_not_using_indexes", Bool, "logging", true, "OFF", None, None, &[], "Also log queries that scan without an index (noisy)."),
    s!("performance_schema", Bool, "logging", false, "OFF", None, None, &[], "Detailed instrumentation (uses about 100–400 MB of RAM)."),
];

pub const POSTGRES: &[Setting] = &[
    s!("shared_buffers", Size, "memory", false, "128MB", Some(128.0 * K), Some(1024.0 * G), &[], "PostgreSQL's own cache. About 25% of RAM on a database server, less on a shared one."),
    s!("effective_cache_size", Size, "memory", true, "4GB", Some(8.0 * K), Some(1024.0 * 1024.0 * G), &[], "Planner hint: memory available for caching (shared_buffers + OS cache). 50–75% of RAM."),
    s!("work_mem", Size, "memory", true, "4MB", Some(64.0 * K), Some(2.0 * G), &[], "Memory per sort/hash operation (several per query, per connection)."),
    s!("maintenance_work_mem", Size, "memory", true, "64MB", Some(1.0 * M), Some(2.0 * G), &[], "Memory for VACUUM, CREATE INDEX, ALTER TABLE."),
    s!("max_connections", Int, "connections", false, "100", Some(10.0), Some(10000.0), &[], "Simultaneous connections. Use a pooler rather than very high values."),
    s!("wal_buffers", Size, "wal", false, "-1", Some(-1.0), Some(2.0 * G), &[], "WAL memory; -1 = automatic (1/32 of shared_buffers)."),
    s!("max_wal_size", Size, "wal", true, "1GB", Some(2.0 * M), Some(1024.0 * G), &[], "WAL size that triggers a checkpoint."),
    s!("min_wal_size", Size, "wal", true, "80MB", Some(2.0 * M), Some(1024.0 * G), &[], "WAL kept for reuse."),
    s!("checkpoint_completion_target", Float, "wal", true, "0.9", Some(0.0), Some(1.0), &[], "Spread checkpoint writes over this fraction of the interval."),
    s!("random_page_cost", Float, "query", true, "4", Some(0.0), Some(1000.0), &[], "Cost of a random read. SSD: 1.1."),
    s!("effective_io_concurrency", Int, "query", true, "1", Some(0.0), Some(1000.0), &[], "Concurrent I/O the disk handles. SSD: 200."),
    s!("default_statistics_target", Int, "query", true, "100", Some(1.0), Some(10000.0), &[], "Statistics detail for the planner."),
    s!("log_min_duration_statement", Duration, "logging", true, "-1", None, None, &[], "Log statements slower than this (e.g. 2s); -1 = off (Databases → Slow queries)."),
    s!("autovacuum", Bool, "autovacuum", true, "on", None, None, &[], "Automatic VACUUM/ANALYZE. Keep it on."),
];

pub fn settings(e: DbEngine) -> &'static [Setting] {
    match e {
        DbEngine::Mariadb => MARIADB,
        DbEngine::Postgres => POSTGRES,
    }
}

/// MariaDB treats `-` and `_` alike in option names.
pub fn norm_key(k: &str) -> String {
    k.trim().to_ascii_lowercase().replace('-', "_")
}

pub fn setting(e: DbEngine, key: &str) -> Option<&'static Setting> {
    let k = norm_key(key);
    settings(e).iter().find(|s| s.key == k)
}

// ------------------------------------------------------------------ values

/// Bytes of a size value ("256M", "1G", "131072" / "128MB", "4GB", "-1").
pub fn size_bytes(e: DbEngine, v: &str) -> Option<f64> {
    let v = v.trim();
    let digits = v.trim_start_matches('-');
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let n: f64 = digits[..end].parse().ok()?;
    let n = if v.starts_with('-') { -n } else { n };
    let unit = digits[end..].trim();
    let mul = match (e, unit.to_ascii_lowercase().as_str()) {
        (_, "") => {
            if e == DbEngine::Postgres {
                // PostgreSQL sizes without a unit are in the setting's own unit; we only ever write units
                return Some(n);
            }
            1.0
        }
        (DbEngine::Mariadb, "k") => K,
        (DbEngine::Mariadb, "m") => M,
        (DbEngine::Mariadb, "g") => G,
        (DbEngine::Mariadb, "t") => G * 1024.0,
        (DbEngine::Postgres, "kb") => K,
        (DbEngine::Postgres, "mb") => M,
        (DbEngine::Postgres, "gb") => G,
        (DbEngine::Postgres, "tb") => G * 1024.0,
        _ => return None,
    };
    Some(n * mul)
}

/// Bytes → the shortest exact MariaDB notation ("134217728" → "128M").
pub fn human_size_my(bytes: i64) -> String {
    for (u, m) in [("G", 1i64 << 30), ("M", 1 << 20), ("K", 1 << 10)] {
        if bytes != 0 && bytes % m == 0 {
            return format!("{}{u}", bytes / m);
        }
    }
    bytes.to_string()
}

fn bool_value(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "yes" => Some(true),
        "off" | "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn in_range(s: &Setting, n: f64) -> Result<(), String> {
    if !n.is_finite() {
        return Err(format!("{}: not a number.", s.key));
    }
    if let Some(min) = s.min {
        if n < min {
            return Err(format!("{}: at least {}.", s.key, show_bound(s, min)));
        }
    }
    if let Some(max) = s.max {
        if n > max {
            return Err(format!("{}: at most {}.", s.key, show_bound(s, max)));
        }
    }
    Ok(())
}

fn show_bound(s: &Setting, n: f64) -> String {
    if s.kind == Kind::Size && n >= 1024.0 {
        human_size_my(n as i64)
    } else {
        format!("{n}")
    }
}

/// Check a value and return it in the form written to the drop-in.
pub fn check_value(e: DbEngine, key: &str, value: &str) -> Result<String, String> {
    let s = setting(e, key).ok_or_else(|| format!("\"{key}\" is not a setting the panel manages."))?;
    let v = value.trim();
    if v.is_empty() || v.len() > 64 || v.chars().any(|c| c.is_control() || "'\"\\#;=`$".contains(c)) {
        return Err(format!("{}: invalid value.", s.key));
    }
    match s.kind {
        Kind::Size => {
            let ok_shape = match e {
                DbEngine::Mariadb => regex_lite(v, false),
                DbEngine::Postgres => regex_lite(v, true),
            };
            if !ok_shape {
                return Err(format!("{}: a size like {}.", s.key, if e == DbEngine::Mariadb { "256M or 1G" } else { "256MB or 1GB" }));
            }
            if e == DbEngine::Postgres && v != "-1" && v != "0" && v.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("{}: add a unit (kB, MB, GB).", s.key));
            }
            let b = size_bytes(e, v).ok_or_else(|| format!("{}: invalid size.", s.key))?;
            if b < 0.0 && !(s.min == Some(-1.0) && b == -1.0) {
                return Err(format!("{}: must be positive.", s.key));
            }
            if b != -1.0 {
                in_range(s, b)?;
            }
            Ok(canonical_size(e, v))
        }
        Kind::Int => {
            let n: i64 = v.parse().map_err(|_| format!("{}: a whole number.", s.key))?;
            in_range(s, n as f64)?;
            Ok(n.to_string())
        }
        Kind::Float => {
            let n: f64 = v.parse().map_err(|_| format!("{}: a number.", s.key))?;
            in_range(s, n)?;
            Ok(v.to_string())
        }
        Kind::Bool => {
            let b = bool_value(v).ok_or_else(|| format!("{}: ON or OFF.", s.key))?;
            Ok(match (e, b) {
                (DbEngine::Mariadb, true) => "ON",
                (DbEngine::Mariadb, false) => "OFF",
                (DbEngine::Postgres, true) => "on",
                (DbEngine::Postgres, false) => "off",
            }
            .to_string())
        }
        Kind::Select => s
            .options
            .iter()
            .find(|o| o.eq_ignore_ascii_case(v))
            .map(|o| o.to_string())
            .ok_or_else(|| format!("{}: one of {}.", s.key, s.options.join(", "))),
        Kind::String => {
            if !v.chars().all(|c| c.is_ascii_alphanumeric() || "._-,/: ".contains(c)) {
                return Err(format!("{}: invalid characters.", s.key));
            }
            Ok(v.to_string())
        }
        Kind::Duration => {
            if v == "-1" || v == "0" {
                return Ok(v.to_string());
            }
            let end = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
            let n: i64 = v[..end].parse().map_err(|_| format!("{}: a time like 500ms, 2s or -1.", s.key))?;
            let unit = &v[end..];
            if !["", "ms", "s", "min"].contains(&unit) || n > 86_400_000 {
                return Err(format!("{}: a time like 500ms, 2s or -1.", s.key));
            }
            Ok(v.to_string())
        }
    }
}

/// `^\d+(unit)?$` without pulling the regex crate's compile cost into hot paths.
fn regex_lite(v: &str, pg: bool) -> bool {
    let body = if pg { v.strip_prefix('-').filter(|r| *r == "1").map(|_| "1").unwrap_or(v) } else { v };
    let end = body.find(|c: char| !c.is_ascii_digit()).unwrap_or(body.len());
    if end == 0 {
        return false;
    }
    let unit = body[end..].to_ascii_lowercase();
    if pg {
        ["", "kb", "mb", "gb", "tb"].contains(&unit.as_str())
    } else {
        ["", "k", "m", "g"].contains(&unit.as_str())
    }
}

fn canonical_size(e: DbEngine, v: &str) -> String {
    let end = v.trim_start_matches('-').find(|c: char| !c.is_ascii_digit()).map(|i| i + usize::from(v.starts_with('-'))).unwrap_or(v.len());
    let (n, unit) = v.split_at(end);
    let unit = match (e, unit.to_ascii_lowercase().as_str()) {
        (DbEngine::Mariadb, u) => u.to_ascii_uppercase(),
        (DbEngine::Postgres, "kb") => "kB".into(),
        (DbEngine::Postgres, u) => u.to_ascii_uppercase(),
    };
    format!("{n}{unit}")
}

/// Do two spellings mean the same value ("128M" vs "134217728", "ON" vs "1")?
pub fn same_value(e: DbEngine, key: &str, a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    let Some(s) = setting(e, key) else { return false };
    match s.kind {
        Kind::Size => match (size_bytes(e, a), size_bytes(e, b)) {
            (Some(x), Some(y)) => (x - y).abs() < 0.5,
            _ => false,
        },
        Kind::Bool => bool_value(a).is_some() && bool_value(a) == bool_value(b),
        Kind::Int | Kind::Float => matches!((a.parse::<f64>(), b.parse::<f64>()), (Ok(x), Ok(y)) if (x - y).abs() < 1e-9),
        Kind::Duration => duration_ms(a).is_some() && duration_ms(a) == duration_ms(b),
        _ => false,
    }
}

fn duration_ms(v: &str) -> Option<i64> {
    let end = v.trim_start_matches('-').find(|c: char| !c.is_ascii_digit()).map(|i| i + usize::from(v.starts_with('-'))).unwrap_or(v.len());
    let n: i64 = v[..end].parse().ok()?;
    Some(match &v[end..] {
        "" | "ms" => n,
        "s" => n * 1000,
        "min" => n * 60_000,
        _ => return None,
    })
}

/// SQL literal for `SET GLOBAL key = …` (sizes in bytes, booleans ON/OFF, selects as strings).
pub fn set_global_literal(key: &str, value: &str) -> Option<String> {
    let s = setting(DbEngine::Mariadb, key)?;
    Some(match s.kind {
        Kind::Size => format!("{}", size_bytes(DbEngine::Mariadb, value)? as i64),
        Kind::Int | Kind::Float => value.to_string(),
        Kind::Bool => if bool_value(value)? { "ON".into() } else { "OFF".into() },
        _ => format!("'{}'", value.replace('\'', "")),
    })
}

// ------------------------------------------------------------------ profiles

#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub values: BTreeMap<String, String>,
}

pub const PROFILE_IDS: &[&str] = &["small", "balanced", "heavy", "dedicated"];

/// Which profile fits a server that also runs web sites, mail and containers.
pub fn recommended(ram_mb: u64) -> &'static str {
    if ram_mb < 2048 {
        "small"
    } else {
        "balanced"
    }
}

fn round_down(mb: u64, step: u64) -> u64 {
    (mb / step).max(1) * step
}

pub fn profiles(e: DbEngine, ram_mb: u64, cpus: u64) -> Vec<Profile> {
    let ram = ram_mb.max(256);
    let cpus = cpus.max(1);
    let meta = [
        ("small", "Small", "Low memory or few small sites: frees RAM for PHP and containers."),
        ("balanced", "Balanced", "Web sites, mail and containers on the same server (recommended)."),
        ("heavy", "Heavy", "Busy shops / apps where the database does most of the work."),
        ("dedicated", "Dedicated", "This server mostly runs the database."),
    ];
    let mut out = Vec::new();
    for (i, (id, label, description)) in meta.into_iter().enumerate() {
        let mut v: BTreeMap<String, String> = BTreeMap::new();
        let mut put = |k: &str, val: String| {
            v.insert(k.to_string(), val);
        };
        match e {
            DbEngine::Mariadb => {
                let frac = [0.20, 0.35, 0.50, 0.70][i];
                let bp = round_down((ram as f64 * frac) as u64, 128).max(128);
                let log = round_down((bp / 4).clamp(64, 2048), 64);
                let conns = [100u64, 200, 400, 600][i].min((ram / 8).max(50));
                put("innodb_buffer_pool_size", mb_my(bp));
                put("innodb_log_file_size", mb_my(log));
                put("innodb_log_buffer_size", ["16M", "16M", "32M", "64M"][i].into());
                put("innodb_flush_log_at_trx_commit", "1".into());
                put("innodb_flush_method", "O_DIRECT".into());
                put("innodb_file_per_table", "ON".into());
                put("innodb_io_capacity", ["200", "400", "1000", "2000"][i].into());
                put("max_connections", conns.to_string());
                put("thread_cache_size", ([8u64, 16, 32, 64][i] * cpus.min(8)).min(256).to_string());
                put("wait_timeout", "600".into());
                put("max_allowed_packet", "64M".into());
                put("skip_name_resolve", "ON".into());
                let tmp = ["16M", "32M", "64M", "128M"][i];
                put("tmp_table_size", tmp.into());
                put("max_heap_table_size", tmp.into());
                put("sort_buffer_size", "2M".into());
                put("join_buffer_size", ["256K", "512K", "1M", "2M"][i].into());
                put("key_buffer_size", ["16M", "32M", "32M", "32M"][i].into());
                put("table_open_cache", ["1000", "2000", "4000", "8000"][i].into());
                put("table_definition_cache", ["400", "800", "1600", "2000"][i].into());
                put("query_cache_type", "OFF".into());
                put("query_cache_size", "0".into());
                put("slow_query_log", "ON".into());
                put("long_query_time", "2".into());
            }
            DbEngine::Postgres => {
                let sb = round_down(((ram as f64 * [0.15, 0.25, 0.25, 0.25][i]) as u64).min(8192), 16).max(128);
                let ec = round_down((ram as f64 * [0.40, 0.50, 0.60, 0.75][i]) as u64, 64).max(256);
                let conns = [100u64, 150, 200, 300][i];
                let work = (((ram as f64 * 0.25) / conns as f64) as u64).clamp(4, 256);
                let maint = ((ram as f64 * 0.05) as u64).clamp(64, 2048);
                put("shared_buffers", mb_pg(sb));
                put("effective_cache_size", mb_pg(ec));
                put("work_mem", mb_pg(work));
                put("maintenance_work_mem", mb_pg(maint));
                put("max_connections", conns.to_string());
                put("wal_buffers", "16MB".into());
                put("max_wal_size", ["1GB", "2GB", "4GB", "8GB"][i].into());
                put("min_wal_size", ["80MB", "512MB", "1GB", "2GB"][i].into());
                put("checkpoint_completion_target", "0.9".into());
                put("random_page_cost", "1.1".into());
                put("effective_io_concurrency", "200".into());
                put("default_statistics_target", "100".into());
                put("log_min_duration_statement", "2s".into());
                put("autovacuum", "on".into());
            }
        }
        out.push(Profile { id, label, description, values: v });
    }
    out
}

fn mb_my(mb: u64) -> String {
    if mb.is_multiple_of(1024) {
        format!("{}G", mb / 1024)
    } else {
        format!("{mb}M")
    }
}

fn mb_pg(mb: u64) -> String {
    if mb.is_multiple_of(1024) {
        format!("{}GB", mb / 1024)
    } else {
        format!("{mb}MB")
    }
}

// ------------------------------------------------------------------ drop-in files

/// Settings of a MariaDB option file (server sections only). Keys normalized.
pub fn parse_my(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut in_server = true; // lines before any section are ignored by MariaDB; treat as ours for display
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(sec) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            in_server = MY_SECTIONS.contains(&sec.trim().to_ascii_lowercase().as_str());
            continue;
        }
        if !in_server {
            continue;
        }
        let (k, v) = match t.split_once('=') {
            Some((k, v)) => (k, v.trim()),
            None => (t, "ON"),
        };
        let v = v.split(" #").next().unwrap_or(v).trim().trim_matches('"').trim_matches('\'');
        out.insert(norm_key(k), v.to_string());
    }
    out
}

/// Settings of a PostgreSQL configuration file.
pub fn parse_pg(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=').or_else(|| t.split_once(' ')) else { continue };
        let v = strip_pg_comment(v.trim());
        out.insert(k.trim().to_ascii_lowercase(), v.trim_matches('\'').to_string());
    }
    out
}

fn strip_pg_comment(v: &str) -> &str {
    let mut quoted = false;
    for (i, c) in v.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '#' if !quoted => return v[..i].trim(),
            _ => {}
        }
    }
    v.trim()
}

pub fn parse(e: DbEngine, text: &str) -> BTreeMap<String, String> {
    match e {
        DbEngine::Mariadb => parse_my(text),
        DbEngine::Postgres => parse_pg(text),
    }
}

fn line_key(e: DbEngine, t: &str) -> Option<String> {
    if t.is_empty() || t.starts_with('#') || t.starts_with(';') || t.starts_with('[') {
        return None;
    }
    let k = t.split('=').next().unwrap_or(t);
    let k = if e == DbEngine::Postgres { k.split_whitespace().next().unwrap_or(k) } else { k };
    Some(match e {
        DbEngine::Mariadb => norm_key(k),
        DbEngine::Postgres => k.trim().to_ascii_lowercase(),
    })
}

fn render_line(e: DbEngine, k: &str, v: &str) -> String {
    match e {
        DbEngine::Mariadb => format!("{} = {v}", k.replace('_', "-")),
        DbEngine::Postgres => format!("{k} = '{v}'"),
    }
}

/// Apply `changes` (None = remove) to a drop-in, keeping comments and other lines. New keys go at the end.
pub fn merge(e: DbEngine, text: &str, changes: &BTreeMap<String, Option<String>>) -> String {
    let norm = |k: &str| match e {
        DbEngine::Mariadb => norm_key(k),
        DbEngine::Postgres => k.trim().to_ascii_lowercase(),
    };
    let changes: BTreeMap<String, Option<String>> = changes.iter().map(|(k, v)| (norm(k), v.clone())).collect();
    let mut done: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut lines: Vec<String> = Vec::new();
    let mut has_section = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            has_section = true;
        }
        match line_key(e, t) {
            Some(k) if changes.contains_key(&k) => {
                if done.contains(&k) {
                    continue; // duplicate: the merged value is written once
                }
                done.insert(k.clone());
                if let Some(Some(v)) = changes.get(&k) {
                    lines.push(render_line(e, &k, v));
                }
            }
            _ => lines.push(line.to_string()),
        }
    }
    let mut out = if lines.is_empty() { format!("{MARK}\n") } else { String::new() };
    if e == DbEngine::Mariadb && !has_section {
        if lines.is_empty() {
            out.push_str("[mysqld]\n");
        } else {
            // keys before a section are ignored: put the header right after the leading comments
            let first = lines.iter().position(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).unwrap_or(lines.len());
            lines.insert(first, "[mysqld]".into());
        }
    }
    for l in &lines {
        out.push_str(l);
        out.push('\n');
    }
    for (k, v) in &changes {
        if let Some(v) = v {
            if !done.contains(k) {
                out.push_str(&render_line(e, k, v));
                out.push('\n');
            }
        }
    }
    out
}

/// Options that would move data, sockets or load code: never through the drop-in.
const MY_DENY: &[&str] = &[
    "datadir", "socket", "user", "port", "plugin_dir", "plugin_load", "plugin_load_add", "init_file", "pid_file", "basedir",
    "tmpdir", "secure_file_priv", "skip_grant_tables", "log_error", "general_log_file", "innodb_data_home_dir", "innodb_log_group_home_dir",
];
const PG_DENY: &[&str] = &[
    "include", "include_dir", "include_if_exists", "data_directory", "hba_file", "ident_file", "external_pid_file", "port",
    "unix_socket_directories", "unix_socket_group", "unix_socket_permissions", "shared_preload_libraries", "local_preload_libraries",
    "session_preload_libraries", "dynamic_library_path", "archive_command", "restore_command", "ssl_passphrase_command",
];

/// Checks of a drop-in edited as text (64 KB, server sections only, no includes, nothing that moves files).
pub fn check_raw(e: DbEngine, text: &str) -> Result<(), String> {
    if text.len() > 64 * 1024 || text.contains('\0') {
        return Err("At most 64 KB of text.".into());
    }
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || (e == DbEngine::Mariadb && t.starts_with(';')) {
            continue;
        }
        match e {
            DbEngine::Mariadb => {
                if t.starts_with('!') {
                    return Err(format!("Line {n}: !include is not allowed here."));
                }
                if let Some(sec) = t.strip_prefix('[') {
                    let sec = sec.strip_suffix(']').ok_or_else(|| format!("Line {n}: bad section header."))?.trim().to_ascii_lowercase();
                    if !MY_SECTIONS.contains(&sec.as_str()) {
                        return Err(format!("Line {n}: only the [mysqld] / [mariadbd] server sections belong here."));
                    }
                    continue;
                }
                let k = norm_key(t.split('=').next().unwrap_or(t));
                let k = k.strip_prefix("loose_").unwrap_or(&k).to_string();
                if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    return Err(format!("Line {n}: \"{t}\" is not an option."));
                }
                if MY_DENY.contains(&k.as_str()) {
                    return Err(format!("Line {n}: {k} cannot be changed from the panel."));
                }
            }
            DbEngine::Postgres => {
                let Some((k, v)) = t.split_once('=') else { return Err(format!("Line {n}: expected name = value.")) };
                let k = k.trim().to_ascii_lowercase();
                if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    return Err(format!("Line {n}: \"{k}\" is not a parameter."));
                }
                if PG_DENY.contains(&k.as_str()) {
                    return Err(format!("Line {n}: {k} cannot be changed from the panel."));
                }
                let v = strip_pg_comment(v.trim());
                if !v.matches('\'').count().is_multiple_of(2) {
                    return Err(format!("Line {n}: unbalanced quote."));
                }
            }
        }
    }
    Ok(())
}

/// The drop-in directory a MariaDB configuration reads last: the last `!includedir` of my.cnf and of the files
/// it `!include`s (`texts` = (path, content) pairs, my.cnf first).
pub fn last_includedir(texts: &[(String, String)]) -> Option<String> {
    let mut last = None;
    for (_, t) in texts {
        for line in t.lines() {
            if let Some(d) = line.trim().strip_prefix("!includedir") {
                let d = d.trim().trim_end_matches('/');
                if !d.is_empty() {
                    last = Some(d.to_string());
                }
            }
        }
    }
    last
}

/// `!include <file>` lines of an option file.
pub fn includes(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("!include ").map(|f| f.trim().to_string())).filter(|f| !f.is_empty()).collect()
}

// ------------------------------------------------------------------ slow logs

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SlowEntry {
    /// unix time when known
    pub time: Option<i64>,
    pub time_text: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
    pub db: Option<String>,
    pub query_time: f64,
    pub lock_time: f64,
    pub rows_sent: i64,
    pub rows_examined: i64,
    pub sql: String,
}

const SQL_MAX: usize = 4096;

fn cut(s: &str) -> String {
    if s.len() <= SQL_MAX {
        return s.to_string();
    }
    let mut end = SQL_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let i = line.find(name)?;
    line[i + name.len()..].split_whitespace().next()
}

/// MariaDB slow query log → entries, newest first.
pub fn parse_my_slow(text: &str, limit: usize) -> Vec<SlowEntry> {
    let mut out: Vec<SlowEntry> = Vec::new();
    let mut cur: Option<SlowEntry> = None;
    let mut sql = String::new();
    let mut last_time_text: Option<String> = None;
    let flush = |cur: &mut Option<SlowEntry>, sql: &mut String, out: &mut Vec<SlowEntry>| {
        if let Some(mut e) = cur.take() {
            let s = sql.trim();
            if !s.is_empty() {
                e.sql = cut(s);
                out.push(e);
            }
        }
        sql.clear();
    };
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("# Time:") {
            flush(&mut cur, &mut sql, &mut out);
            last_time_text = Some(t.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("# User@Host:") {
            flush(&mut cur, &mut sql, &mut out);
            let user = rest.split('[').next().map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
            let host = rest.split_once(" @ ").map(|(_, h)| {
                let (name, ip) = h.split_once('[').unwrap_or((h, ""));
                let ip = ip.trim_end_matches(']').trim();
                if ip.is_empty() { name.trim().to_string() } else { ip.to_string() }
            });
            cur = Some(SlowEntry { user, host: host.filter(|h| !h.is_empty()), time_text: last_time_text.clone(), ..Default::default() });
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        if line.starts_with('#') {
            if let Some(db) = field(line, "Schema:") {
                e.db = Some(db.to_string()).filter(|d| !d.is_empty());
            }
            if let Some(q) = field(line, "Query_time:") {
                e.query_time = q.parse().unwrap_or(0.0);
            }
            if let Some(q) = field(line, "Lock_time:") {
                e.lock_time = q.parse().unwrap_or(0.0);
            }
            if let Some(q) = field(line, "Rows_sent:") {
                e.rows_sent = q.parse().unwrap_or(0);
            }
            if let Some(q) = field(line, "Rows_examined:") {
                e.rows_examined = q.parse().unwrap_or(0);
            }
            continue;
        }
        if let Some(ts) = line.strip_prefix("SET timestamp=") {
            e.time = ts.trim_end_matches(';').trim().parse().ok();
            continue;
        }
        if line.starts_with("use ") && sql.is_empty() {
            continue;
        }
        // server start banners between entries
        if line.contains(", Version: ") && line.contains("started with:") || line.starts_with("Tcp port:") || line.starts_with("Time ") {
            continue;
        }
        if sql.len() < SQL_MAX + 16 {
            sql.push_str(line);
            sql.push('\n');
        }
    }
    flush(&mut cur, &mut sql, &mut out);
    out.reverse();
    out.truncate(limit);
    out
}

/// PostgreSQL server log (`log_min_duration_statement`) → entries, newest first. Expects Debian's prefix
/// `%m [%p] %q%u@%d ` or PostgreSQL's default `%m [%p] ` (RHEL log files, Arch journal: no user/database).
pub fn parse_pg_slow(text: &str, limit: usize) -> Vec<SlowEntry> {
    let mut out: Vec<SlowEntry> = Vec::new();
    let mut cur: Option<SlowEntry> = None;
    for line in text.lines() {
        if line.starts_with('\t') {
            if let Some(e) = cur.as_mut() {
                if e.sql.len() < SQL_MAX {
                    e.sql.push('\n');
                    e.sql.push_str(line.trim_start_matches('\t'));
                }
            }
            continue;
        }
        if let Some(e) = cur.take() {
            out.push(e);
        }
        let Some(i) = line.find("duration: ") else { continue };
        let rest = &line[i + 10..];
        let Some((ms, after)) = rest.split_once(" ms") else { continue };
        let Ok(ms) = ms.trim().parse::<f64>() else { continue };
        let after = after.trim_start();
        let sql = match after.split_once(": ") {
            Some((kind, s)) if kind.starts_with("statement") || kind.starts_with("execute") => s,
            _ => continue,
        };
        let prefix = &line[..i];
        let time_text = prefix.split(" [").next().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        let (user, db) = prefix
            .split("] ")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|ud| ud.split_once('@'))
            .map(|(u, d)| (Some(u.to_string()).filter(|u| !u.is_empty()), Some(d.to_string()).filter(|d| !d.is_empty())))
            .unwrap_or((None, None));
        cur = Some(SlowEntry { time: None, time_text, user, host: None, db, query_time: ms / 1000.0, sql: sql.to_string(), ..Default::default() });
    }
    if let Some(e) = cur.take() {
        out.push(e);
    }
    for e in &mut out {
        e.sql = cut(&e.sql);
    }
    out.reverse();
    out.truncate(limit);
    out
}

// ------------------------------------------------------------------ remote access

/// A whitelisted source: one address or a network (host bits zero).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Source {
    pub fn is_any(&self) -> bool {
        self.prefix == 0
    }
    pub fn single(&self) -> bool {
        self.prefix == if self.ip.is_ipv4() { 32 } else { 128 }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.single() {
            write!(f, "{}", self.ip)
        } else {
            write!(f, "{}/{}", self.ip, self.prefix)
        }
    }
}

/// Strict parse: "203.0.113.7", "203.0.113.0/24", "2001:db8::1", "2001:db8::/48". Host bits must be zero; the
/// "any" networks need `allow_any`; loopback/unspecified/multicast addresses are refused.
pub fn parse_source(v: &str, allow_any: bool) -> Result<Source, String> {
    let v = v.trim();
    let bad = || format!("\"{v}\" is not an IP address or network (e.g. 203.0.113.7 or 203.0.113.0/24).");
    if v.is_empty() || v.len() > 64 || v.chars().any(|c| c.is_whitespace()) {
        return Err(bad());
    }
    let (ip_s, prefix_s) = match v.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (v, None),
    };
    let ip: IpAddr = ip_s.parse().map_err(|_| bad())?;
    let max: u8 = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_s {
        None => max,
        Some(p) => {
            if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
                return Err(bad());
            }
            let n: u8 = p.parse().map_err(|_| bad())?;
            if n > max {
                return Err(bad());
            }
            n
        }
    };
    let host_bits_zero = match ip {
        IpAddr::V4(a) => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
            u32::from(a) & !mask == 0
        }
        IpAddr::V6(a) => {
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
            u128::from(a) & !mask == 0
        }
    };
    if !host_bits_zero {
        return Err(format!("\"{v}\": the address has bits outside the network mask; use the network address."));
    }
    if prefix == 0 && !allow_any {
        return Err("Opening the database port to every address needs an administrator's explicit confirmation.".into());
    }
    if prefix > 0 && (ip.is_loopback() || ip.is_multicast() || (ip.is_unspecified())) {
        return Err(format!("\"{v}\" is not a remote address."));
    }
    Ok(Source { ip, prefix })
}

/// MariaDB account host for a source: an address, or `network/netmask` (IPv4 only; MariaDB has no IPv6 masks).
pub fn mariadb_host(s: &Source) -> Result<String, String> {
    match s.ip {
        _ if s.single() => Ok(s.ip.to_string()),
        IpAddr::V4(a) => {
            let mask = if s.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(s.prefix)) };
            if s.prefix == 0 {
                return Ok("%".into());
            }
            Ok(format!("{}/{}", a, std::net::Ipv4Addr::from(mask)))
        }
        IpAddr::V6(_) => Err("MariaDB accounts cannot use IPv6 networks: add single IPv6 addresses.".into()),
    }
}

/// One ufw rule as `ufw status numbered` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwRule {
    pub number: u32,
    pub to: String,
    pub from: String,
    pub comment: Option<String>,
}

/// Rules to add (sources) and rule numbers to delete (highest first) so that exactly `wanted` may reach
/// `port`/tcp through rules tagged `tag`. Rules without the tag are never touched.
/// Is a ufw rule comment the panel's `tag` ("neximus-db-mariadb"), or the same tag as release 0.1 wrote it
/// ("cockpit-db-mariadb")? Rules tagged before the upgrade stay the panel's: read both, write only the new one.
pub fn is_tagged(comment: Option<&str>, tag: &str) -> bool {
    let Some(c) = comment else { return false };
    c == tag
        || tag
            .strip_prefix(crate::paths::OS_PREFIX)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|rest| c == crate::paths::legacy_os_name(rest))
}

pub fn ufw_diff(rules: &[UfwRule], wanted: &[String], port: u16, tag: &str) -> (Vec<String>, Vec<u32>) {
    let port_to = format!("{port}/tcp");
    let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut delete = Vec::new();
    for r in rules {
        if !is_tagged(r.comment.as_deref(), tag) {
            continue;
        }
        let to = r.to.trim_end_matches(" (v6)").trim();
        let from = r.from.trim_end_matches(" (v6)").trim();
        let from_norm = parse_source(from, true).map(|s| s.to_string()).unwrap_or_else(|_| from.to_string());
        if to == port_to && wanted.contains(&from_norm) && !keep.contains(&from_norm) {
            keep.insert(from_norm);
        } else {
            delete.push(r.number);
        }
    }
    let add: Vec<String> = wanted.iter().filter(|w| !keep.contains(*w)).cloned().collect();
    delete.sort_unstable_by(|a, b| b.cmp(a));
    delete.dedup();
    (add, delete)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HbaEntry {
    pub db: String,
    pub user: String,
    pub source: String,
}

pub const HBA_BEGIN: &str = "# BEGIN cockpit (managed by Neximus Cockpit: remote database access)";
pub const HBA_END: &str = "# END cockpit";

/// pg_hba.conf with the panel's block replaced (appended at the end; removed when `entries` is empty).
pub fn hba_rewrite(text: &str, entries: &[HbaEntry]) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("# BEGIN cockpit") {
            inside = true;
            continue;
        }
        if inside {
            if t == HBA_END {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if entries.is_empty() {
        return out;
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(HBA_BEGIN);
    out.push('\n');
    for e in entries {
        out.push_str(&format!("hostssl\t\"{}\"\t\"{}\"\t{}\tscram-sha-256\n", e.db, e.user, e.source));
    }
    out.push_str(HBA_END);
    out.push('\n');
    out
}

// ------------------------------------------------------------------ privileges

/// Database-level privileges a user may get one by one: (name, group, description). Never global ones.
pub const MY_PRIVILEGES: &[(&str, &str, &str)] = &[
    ("SELECT", "data", "Read rows"),
    ("INSERT", "data", "Add rows"),
    ("UPDATE", "data", "Change rows"),
    ("DELETE", "data", "Remove rows"),
    ("LOCK TABLES", "data", "LOCK TABLES (dumps)"),
    ("EXECUTE", "data", "Run stored procedures"),
    ("SHOW VIEW", "data", "SHOW CREATE VIEW"),
    ("CREATE TEMPORARY TABLES", "data", "Temporary tables"),
    ("DELETE HISTORY", "data", "Purge system-versioned history"),
    ("CREATE", "structure", "Create tables"),
    ("ALTER", "structure", "Change tables"),
    ("DROP", "structure", "Drop tables"),
    ("INDEX", "structure", "Create/drop indexes"),
    ("REFERENCES", "structure", "Foreign keys"),
    ("CREATE VIEW", "structure", "Create views"),
    ("CREATE ROUTINE", "structure", "Create procedures/functions"),
    ("ALTER ROUTINE", "structure", "Change/drop procedures/functions"),
    ("TRIGGER", "structure", "Triggers"),
    ("EVENT", "admin", "Scheduled events"),
];

pub const PG_PRIVILEGES: &[(&str, &str, &str)] = &[
    ("CONNECT", "data", "Connect to the database (always given)"),
    ("SELECT", "data", "Read rows"),
    ("INSERT", "data", "Add rows"),
    ("UPDATE", "data", "Change rows"),
    ("DELETE", "data", "Remove rows"),
    ("TRUNCATE", "data", "Empty tables"),
    ("TEMPORARY", "data", "Temporary tables"),
    ("REFERENCES", "structure", "Foreign keys"),
    ("TRIGGER", "structure", "Triggers"),
    ("CREATE", "structure", "Create tables in the public schema"),
];

pub fn privileges(e: DbEngine) -> &'static [(&'static str, &'static str, &'static str)] {
    match e {
        DbEngine::Mariadb => MY_PRIVILEGES,
        DbEngine::Postgres => PG_PRIVILEGES,
    }
}

/// Whitelisted, upper-cased, de-duplicated, in the table's order.
pub fn check_privileges(e: DbEngine, list: &[String]) -> Result<Vec<String>, String> {
    let wanted: Vec<String> = list.iter().map(|p| p.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_uppercase()).collect();
    for w in &wanted {
        if !privileges(e).iter().any(|p| p.0 == w) {
            return Err(format!("\"{w}\" is not a database privilege the panel grants."));
        }
    }
    let out: Vec<String> = privileges(e).iter().filter(|p| wanted.contains(&p.0.to_string())).map(|p| p.0.to_string()).collect();
    if out.is_empty() {
        return Err("Choose at least one privilege.".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use DbEngine::{Mariadb as My, Postgres as Pg};

    #[test]
    fn values() {
        assert_eq!(check_value(My, "innodb-buffer-pool-size", "1g").unwrap(), "1G");
        assert_eq!(check_value(My, "innodb_buffer_pool_size", "536870912").unwrap(), "536870912");
        assert!(check_value(My, "innodb_buffer_pool_size", "1M").is_err()); // below 8M
        assert!(check_value(My, "innodb_buffer_pool_size", "1 G").is_err());
        assert!(check_value(My, "innodb_buffer_pool_size", "1G; DROP").is_err());
        assert!(check_value(My, "datadir", "/tmp").is_err());
        assert_eq!(check_value(My, "slow_query_log", "1").unwrap(), "ON");
        assert_eq!(check_value(My, "query_cache_type", "demand").unwrap(), "DEMAND");
        assert!(check_value(My, "max_connections", "5").is_err());
        assert_eq!(check_value(My, "long_query_time", "0.5").unwrap(), "0.5");
        assert!(check_value(My, "long_query_time", "NaN").is_err());
        assert_eq!(check_value(Pg, "shared_buffers", "256mb").unwrap(), "256MB");
        assert_eq!(check_value(Pg, "work_mem", "64kb").unwrap(), "64kB");
        assert_eq!(check_value(Pg, "wal_buffers", "-1").unwrap(), "-1");
        assert!(check_value(Pg, "work_mem", "-1").is_err());
        assert!(check_value(Pg, "shared_buffers", "256M").is_err());
        assert_eq!(check_value(Pg, "autovacuum", "ON").unwrap(), "on");
        assert_eq!(check_value(Pg, "log_min_duration_statement", "2s").unwrap(), "2s");
        assert!(check_value(Pg, "log_min_duration_statement", "2h").is_err());
        assert!(check_value(Pg, "checkpoint_completion_target", "1.5").is_err());
    }

    #[test]
    fn sizes_and_equality() {
        assert_eq!(human_size_my(134217728), "128M");
        assert_eq!(human_size_my(1 << 30), "1G");
        assert_eq!(human_size_my(1000), "1000");
        assert!(same_value(My, "innodb_buffer_pool_size", "128M", "134217728"));
        assert!(same_value(My, "slow_query_log", "ON", "1"));
        assert!(!same_value(My, "max_connections", "151", "200"));
        assert!(same_value(Pg, "log_min_duration_statement", "2s", "2000"));
        assert_eq!(set_global_literal("innodb_buffer_pool_size", "1G").as_deref(), Some("1073741824"));
        assert_eq!(set_global_literal("collation_server", "utf8mb4_unicode_ci").as_deref(), Some("'utf8mb4_unicode_ci'"));
    }

    #[test]
    fn profile_math() {
        let p = profiles(My, 8192, 4);
        assert_eq!(p.len(), 4);
        let bal = &p[1].values;
        assert_eq!(bal["innodb_buffer_pool_size"], "2816M"); // 35% of 8 GB, 128M steps
        assert_eq!(bal["innodb_log_file_size"], "704M");
        assert_eq!(bal["max_connections"], "200");
        assert_eq!(bal["thread_cache_size"], "64");
        let small = profiles(My, 1024, 1);
        assert_eq!(small[0].values["innodb_buffer_pool_size"], "128M");
        assert_eq!(small[0].values["max_connections"], "100");
        assert_eq!(small[3].values["max_connections"], "128"); // capped by RAM
        assert_eq!(recommended(1024), "small");
        assert_eq!(recommended(8192), "balanced");
        for (e, list) in [(My, profiles(My, 16384, 8)), (Pg, profiles(Pg, 16384, 8)), (My, profiles(My, 512, 1)), (Pg, profiles(Pg, 512, 1))] {
            for prof in list {
                for (k, v) in &prof.values {
                    check_value(e, k, v).unwrap_or_else(|err| panic!("{} {k}={v}: {err}", prof.id));
                }
            }
        }
        let pg = profiles(Pg, 4096, 2);
        assert_eq!(pg[1].values["shared_buffers"], "1GB");
        assert_eq!(pg[1].values["work_mem"], "6MB");
    }

    #[test]
    fn dropin_merge_and_parse() {
        let mut ch = BTreeMap::new();
        ch.insert("innodb_buffer_pool_size".to_string(), Some("1G".to_string()));
        ch.insert("max_connections".to_string(), Some("200".to_string()));
        let t = merge(My, "", &ch);
        assert!(t.starts_with(MARK));
        assert!(t.contains("[mysqld]\ninnodb-buffer-pool-size = 1G\nmax-connections = 200\n"));
        let p = parse_my(&t);
        assert_eq!(p["innodb_buffer_pool_size"], "1G");
        // replace, remove, keep comments and unknown keys, drop duplicates
        let before = "# mine\n[mysqld]\nmax_connections=100\n# note\nmax-connections = 120\nevent_scheduler = ON\nbind-address = 0.0.0.0\n";
        let mut ch = BTreeMap::new();
        ch.insert("max-connections".to_string(), Some("300".to_string()));
        ch.insert("bind_address".to_string(), None);
        ch.insert("slow_query_log".to_string(), Some("ON".to_string()));
        let t = merge(My, before, &ch);
        assert_eq!(t, "# mine\n[mysqld]\nmax-connections = 300\n# note\nevent_scheduler = ON\nslow-query-log = ON\n");
        // keys outside server sections are ignored by parse
        assert!(!parse_my("[client]\nport=1\n").contains_key("port"));
        assert_eq!(parse_my("[mysqld]\nskip-name-resolve\n")["skip_name_resolve"], "ON");
        // no section yet: header inserted after leading comments
        let t = merge(My, "# hello\nmax_connections = 5\n", &BTreeMap::new());
        assert_eq!(t, "# hello\n[mysqld]\nmax_connections = 5\n");
        // postgres
        let mut ch = BTreeMap::new();
        ch.insert("shared_buffers".to_string(), Some("1GB".to_string()));
        let t = merge(Pg, "work_mem = '8MB' # tuned\nshared_buffers = 128MB\n", &ch);
        assert_eq!(t, "work_mem = '8MB' # tuned\nshared_buffers = '1GB'\n");
        let p = parse_pg(&t);
        assert_eq!(p["work_mem"], "8MB");
        assert_eq!(p["shared_buffers"], "1GB");
    }

    #[test]
    fn raw_checks() {
        assert!(check_raw(My, "# c\n[mysqld]\nmax_connections = 10\nskip-name-resolve\n").is_ok());
        assert!(check_raw(My, "[client]\nuser=root\n").is_err());
        assert!(check_raw(My, "!includedir /tmp\n").is_err());
        assert!(check_raw(My, "[mysqld]\ndatadir=/tmp\n").is_err());
        assert!(check_raw(My, "[mysqld]\nloose-plugin-load-add=x.so\n").is_err());
        assert!(check_raw(My, "[mysqld]\nbad key here = 1\n").is_err());
        assert!(check_raw(Pg, "work_mem = '8MB'\nlisten_addresses = '*' # remote\n").is_ok());
        assert!(check_raw(Pg, "include_dir = '/tmp'\n").is_err());
        assert!(check_raw(Pg, "work_mem '8MB'\n").is_err());
        assert!(check_raw(Pg, "work_mem = '8MB\n").is_err());
        assert_eq!(
            last_includedir(&[
                ("/etc/mysql/my.cnf".into(), "!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mariadb.conf.d/\n".into()),
            ]),
            Some("/etc/mysql/mariadb.conf.d".into())
        );
        // RHEL (rpm.mariadb.org MariaDB-server) and Arch (mariadb): /etc/my.cnf → /etc/my.cnf.d, no trailing slash
        assert_eq!(
            last_includedir(&[("/etc/my.cnf".into(), "[client-server]\n\n#\n# include *.cnf from the config directory\n#\n!includedir /etc/my.cnf.d\n\n".into())]),
            Some("/etc/my.cnf.d".into())
        );
        assert_eq!(last_includedir(&[("a".into(), "[mysqld]\n".into())]), None);
        assert_eq!(includes("!include /etc/mysql/mariadb.cnf\n!includedir /x\n"), vec!["/etc/mysql/mariadb.cnf"]);
    }

    #[test]
    fn pg_slow_default_prefix() {
        // RHEL data/log/postgresql-Mon.log and Arch `journalctl -u postgresql -o cat` (recorded 2026-12-07)
        let t = "2026-12-07 12:41:21.239 UTC [1945] LOG:  duration: 201.816 ms  statement: SELECT pg_sleep(0.2), 'wp7-slow-marker'\n2026-12-07 12:41:22.000 UTC [1945] LOG:  checkpoint starting: time\n";
        let e = parse_pg_slow(t, 10);
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].user.as_deref(), e[0].db.as_deref()), (None, None));
        assert_eq!(e[0].time_text.as_deref(), Some("2026-12-07 12:41:21.239 UTC"));
        assert_eq!(e[0].sql, "SELECT pg_sleep(0.2), 'wp7-slow-marker'");
    }

    #[test]
    fn slow_logs() {
        let my = "/usr/sbin/mariadbd, Version: 10.11.20-MariaDB-log (mariadb.org binary distribution). started with:\nTcp port: 3306  Unix socket: /run/mysqld/mysqld.sock\nTime\t\t    Id Command\tArgument\n# Time: 261205  8:30:01\n# User@Host: shop[shop] @ localhost []\n# Thread_id: 12  Schema: shop  QC_hit: No\n# Query_time: 2.500123  Lock_time: 0.000100  Rows_sent: 1  Rows_examined: 100000\n# Rows_affected: 0  Bytes_sent: 56\nuse shop;\nSET timestamp=1796435507;\nSELECT * FROM orders\nWHERE x = 1;\n# User@Host: app[app] @  [10.0.0.5]\n# Thread_id: 13  Schema: app  QC_hit: No\n# Query_time: 5.1  Lock_time: 0.0  Rows_sent: 10  Rows_examined: 5\nSET timestamp=1796435600;\nSELECT SLEEP(5);\n";
        let e = parse_my_slow(my, 100);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].user.as_deref(), Some("app"));
        assert_eq!(e[0].host.as_deref(), Some("10.0.0.5"));
        assert_eq!(e[0].query_time, 5.1);
        assert_eq!(e[0].time, Some(1796435600));
        assert_eq!(e[1].db.as_deref(), Some("shop"));
        assert_eq!(e[1].host.as_deref(), Some("localhost"));
        assert_eq!(e[1].rows_examined, 100000);
        assert_eq!(e[1].sql, "SELECT * FROM orders\nWHERE x = 1;");
        assert_eq!(e[1].time_text.as_deref(), Some("261205  8:30:01"));
        assert_eq!(parse_my_slow(my, 1).len(), 1);
        let pg = "2026-12-05 08:30:01.123 WIB [1234] shop@shopdb LOG:  duration: 2501.500 ms  statement: SELECT *\n\tFROM orders\n2026-12-05 08:31:00.000 WIB [1235] LOG:  checkpoint starting: time\n2026-12-05 08:32:00.000 WIB [1236] app@app LOG:  duration: 3000.000 ms  execute <unnamed>: SELECT 1\n";
        let e = parse_pg_slow(pg, 10);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].user.as_deref(), Some("app"));
        assert_eq!(e[0].query_time, 3.0);
        assert_eq!(e[1].sql, "SELECT *\nFROM orders");
        assert_eq!(e[1].db.as_deref(), Some("shopdb"));
        assert_eq!(e[1].time_text.as_deref(), Some("2026-12-05 08:30:01.123 WIB"));
    }

    #[test]
    fn sources_and_hosts() {
        let s = parse_source("203.0.113.7", false).unwrap();
        assert_eq!(s.to_string(), "203.0.113.7");
        assert_eq!(mariadb_host(&s).unwrap(), "203.0.113.7");
        let n = parse_source("203.0.113.0/24", false).unwrap();
        assert_eq!(n.to_string(), "203.0.113.0/24");
        assert_eq!(mariadb_host(&n).unwrap(), "203.0.113.0/255.255.255.0");
        assert_eq!(mariadb_host(&parse_source("10.0.0.0/8", false).unwrap()).unwrap(), "10.0.0.0/255.0.0.0");
        assert_eq!(parse_source("203.0.113.7/32", false).unwrap().to_string(), "203.0.113.7");
        assert!(parse_source("203.0.113.7/24", false).is_err()); // host bits
        assert!(parse_source("0.0.0.0/0", false).is_err());
        assert!(parse_source("0.0.0.0/0", true).is_ok());
        assert!(parse_source("::/0", false).is_err());
        assert!(parse_source("127.0.0.1", false).is_err());
        assert!(parse_source("1.2.3.4/033", false).is_err());
        assert!(parse_source("1.2.3.4/33", false).is_err());
        assert!(parse_source("1.2.3", false).is_err());
        assert!(parse_source("1.2.3.4 ", false).is_ok());
        assert!(parse_source("1.2.3.4; DROP", false).is_err());
        let v6 = parse_source("2001:db8::/48", false).unwrap();
        assert!(mariadb_host(&v6).is_err());
        assert_eq!(mariadb_host(&parse_source("2001:db8::1", false).unwrap()).unwrap(), "2001:db8::1");
        assert!(parse_source("2001:db8::1/48", false).is_err());
    }

    #[test]
    fn ufw_reconcile() {
        let tag = "neximus-db-mariadb";
        assert!(is_tagged(Some("cockpit-db-mariadb"), tag) && is_tagged(Some(tag), tag));
        assert!(!is_tagged(Some("cockpit-db-postgres"), tag) && !is_tagged(Some("mine"), tag) && !is_tagged(None, tag));
        // a rule tagged by release 0.1 (rule 6) is still the panel's: reconciled like the new ones
        let rules = vec![
            UfwRule { number: 1, to: "22/tcp".into(), from: "Anywhere".into(), comment: None },
            UfwRule { number: 5, to: "3306/tcp".into(), from: "203.0.113.7".into(), comment: Some(tag.into()) },
            UfwRule { number: 6, to: "3306/tcp".into(), from: "198.51.100.0/24".into(), comment: Some("cockpit-db-mariadb".into()) },
            UfwRule { number: 7, to: "3306/tcp".into(), from: "10.9.9.9".into(), comment: Some("mine".into()) },
            UfwRule { number: 9, to: "3306/tcp (v6)".into(), from: "2001:db8::1".into(), comment: Some(tag.into()) },
        ];
        let wanted = vec!["203.0.113.7".to_string(), "192.0.2.10".to_string(), "2001:db8::1".to_string()];
        let (add, del) = ufw_diff(&rules, &wanted, 3306, tag);
        assert_eq!(add, vec!["192.0.2.10"]);
        assert_eq!(del, vec![6]);
        let (add, del) = ufw_diff(&rules, &[], 3306, tag);
        assert!(add.is_empty());
        assert_eq!(del, vec![9, 6, 5]);
    }

    #[test]
    fn hba_block() {
        let base = "local all postgres peer\nhost all all 127.0.0.1/32 scram-sha-256\n";
        let e = vec![HbaEntry { db: "shop".into(), user: "shop".into(), source: "203.0.113.7/32".into() }];
        let t = hba_rewrite(base, &e);
        assert!(t.starts_with(base));
        assert!(t.contains("# BEGIN cockpit"));
        assert!(t.contains("hostssl\t\"shop\"\t\"shop\"\t203.0.113.7/32\tscram-sha-256\n# END cockpit\n"));
        // idempotent, then removed
        assert_eq!(hba_rewrite(&t, &e), t);
        assert_eq!(hba_rewrite(&t, &[]), format!("{base}\n"));
    }

    #[test]
    fn privilege_whitelist() {
        assert_eq!(check_privileges(My, &["select".into(), "show  view".into(), "SELECT".into()]).unwrap(), vec!["SELECT", "SHOW VIEW"]);
        assert!(check_privileges(My, &["SUPER".into()]).is_err());
        assert!(check_privileges(My, &["FILE".into()]).is_err());
        assert!(check_privileges(My, &["GRANT OPTION".into()]).is_err());
        assert!(check_privileges(My, &[]).is_err());
        assert_eq!(check_privileges(Pg, &["truncate".into()]).unwrap(), vec!["TRUNCATE"]);
    }
}
