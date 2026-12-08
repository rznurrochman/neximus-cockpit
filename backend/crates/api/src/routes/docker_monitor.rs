//! Container resource monitor: CPU, memory, disk I/O, network and pids of every running container, sampled every
//! 5 s from cgroup v2 files and /proc/<pid>/net/dev (cheap: no Docker stats streams). Live snapshot (GET and a
//! WebSocket), per-minute history (24 h) rolled into 15-minute averages (30 days), and Telegram alerts
//! (sustained CPU/memory, restart loops, OOM) through notify's `container_resource` event.
//! cgroup v1 hosts (RHEL 8 when the installer's switch to cgroup v2 was declined or not rebooted yet): CPU, memory,
//! disk I/O and pids are unavailable (null, no CPU/RAM alerts, no history rows); network, restarts, uptime and OOM
//! events still work, and the answer carries `metrics_unavailable` with the reason.
use super::policy::PROJECT_LABEL;
use crate::auth::{audit, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

pub const INTERVAL_SECS: u64 = 5;
const SPARK_LEN: usize = 60;
const INSPECT_TTL: Duration = Duration::from_secs(60);
const ALERT_COOLDOWN: i64 = 3600;
const MINUTE_KEEP: i64 = 86400;
const ROLLUP_KEEP: i64 = 30 * 86400;
const BUCKET_15M: i64 = 900;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/docker/monitor", get(snapshot))
        .route("/api/ws/docker/monitor", get(snapshot_ws))
        .route("/api/docker/monitor/alerts", get(get_alerts).put(put_alerts))
}

// ---------------------------------------------------------------- pure parsing (cgroup v2, /proc)

/// cpu.max "quota period" → cores; "max ..." = no limit.
pub fn parse_cpu_max(text: &str) -> Option<f64> {
    let mut f = text.split_whitespace();
    let quota = f.next()?;
    let period: f64 = f.next()?.parse().ok()?;
    if quota == "max" || period <= 0.0 {
        return None;
    }
    let q: f64 = quota.parse().ok()?;
    Some(((q / period) * 100.0).round() / 100.0)
}

/// memory.max: bytes, "max" = no limit.
pub fn parse_mem_max(text: &str) -> Option<u64> {
    let t = text.trim();
    if t == "max" || t.is_empty() {
        None
    } else {
        t.parse().ok()
    }
}

/// io.stat: (read bytes, written bytes) summed over every device.
pub fn parse_io_stat(text: &str) -> (u64, u64) {
    let (mut r, mut w) = (0u64, 0u64);
    for line in text.lines() {
        for kv in line.split_whitespace().skip(1) {
            if let Some(v) = kv.strip_prefix("rbytes=") {
                r = r.saturating_add(v.parse().unwrap_or(0));
            } else if let Some(v) = kv.strip_prefix("wbytes=") {
                w = w.saturating_add(v.parse().unwrap_or(0));
            }
        }
    }
    (r, w)
}

/// /proc/<pid>/net/dev: (rx bytes, tx bytes) of every interface but lo.
pub fn parse_net_dev(text: &str) -> (u64, u64) {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name == "lo" || name.contains(char::is_whitespace) || name.contains('|') {
            continue;
        }
        let f: Vec<u64> = rest.split_whitespace().map(|x| x.parse().unwrap_or(0)).collect();
        if f.len() >= 9 {
            rx = rx.saturating_add(f[0]);
            tx = tx.saturating_add(f[8]);
        }
    }
    (rx, tx)
}

/// Bytes per second between two counter readings; a counter that went down (restart, reset) gives 0.
pub fn rate(prev: Option<u64>, cur: u64, secs: f64) -> f64 {
    match prev {
        Some(p) if cur >= p && secs > 0.0 => ((cur - p) as f64 / secs).round(),
        _ => 0.0,
    }
}

/// Start of the 15-minute bucket a time belongs to.
pub fn bucket15(t: i64) -> i64 {
    t - t.rem_euclid(BUCKET_15M)
}

/// Minute rows older than this go into 15-minute buckets; aligned so a bucket is never split.
pub fn rollup_cutoff(now: i64) -> i64 {
    bucket15(now - MINUTE_KEEP)
}

// ---------------------------------------------------------------- raw reading

#[derive(Debug, Clone, Default)]
struct Raw {
    cpu_usec: Option<u64>,
    cpu_limit: Option<f64>,
    mem: Option<u64>,
    mem_limit: Option<u64>,
    io: Option<(u64, u64)>,
    pids: Option<u64>,
    net: Option<(u64, u64)>,
}

static UNREADABLE: AtomicBool = AtomicBool::new(false);

fn read(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Some(s),
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied && !UNREADABLE.swap(true, Ordering::Relaxed) {
                tracing::warn!("container monitor: cannot read {path}: {e} (values stay empty)");
            }
            None
        }
    }
}

/// cgroup v2 directory of a container (systemd driver, then the cgroupfs one).
fn cgroup_dir(id: &str) -> Option<String> {
    [format!("/sys/fs/cgroup/system.slice/docker-{id}.scope"), format!("/sys/fs/cgroup/docker/{id}")].into_iter().find(|d| std::path::Path::new(d).is_dir())
}

fn read_raw(id: &str, pid: Option<i64>, net_host: bool, v2: bool) -> Raw {
    let mut r = Raw::default();
    if let Some(d) = cgroup_dir(id).filter(|_| v2) {
        r.cpu_usec = read(&format!("{d}/cpu.stat")).and_then(|t| crate::routes::metrics::parse_cpu_stat(&t));
        r.cpu_limit = read(&format!("{d}/cpu.max")).and_then(|t| parse_cpu_max(&t));
        r.mem = read(&format!("{d}/memory.current")).and_then(|t| t.trim().parse().ok());
        r.mem_limit = read(&format!("{d}/memory.max")).and_then(|t| parse_mem_max(&t));
        r.io = read(&format!("{d}/io.stat")).map(|t| parse_io_stat(&t));
        r.pids = read(&format!("{d}/pids.current")).and_then(|t| t.trim().parse().ok());
    }
    if !net_host {
        if let Some(p) = pid.filter(|p| *p > 0) {
            r.net = read(&format!("/proc/{p}/net/dev")).map(|t| parse_net_dev(&t));
        }
    }
    r
}

/// Text of `metrics_unavailable` on a cgroup v1 host (frontend i18n key in i18n/id-platform-apps.ts).
pub const CGROUP_V1_REASON: &str = "Container CPU, memory, disk and process figures need cgroup v2. This server runs cgroup v1: switch it to cgroup v2 (grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1, then reboot) to see them. Network, restarts and OOM alerts work meanwhile.";

/// Unified hierarchy (`HostFacts::cgroup_v2`): /sys/fs/cgroup/cgroup.controllers exists. Hybrid hosts (v2 only
/// mounted at /sys/fs/cgroup/unified) count as v1: Docker's controllers are on v1 there. The hierarchy cannot
/// change without a reboot: probed once.
fn cgroup_v2() -> bool {
    static V2: OnceLock<bool> = OnceLock::new();
    *V2.get_or_init(|| {
        let v2 = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        if !v2 {
            tracing::warn!("container monitor: cgroup v1 host, CPU/memory/disk/pids of containers are unavailable");
        }
        v2
    })
}

/// None on cgroup v2 (the answer stays as before the port), the reason on v1.
pub fn metrics_unavailable(v2: bool) -> Option<&'static str> {
    (!v2).then_some(CGROUP_V1_REASON)
}

/// The cgroup figures of a container sample: the value on v2, null on v1 (not a misleading 0).
fn v2_only(v2: bool, v: Value) -> Value {
    if v2 {
        v
    } else {
        Value::Null
    }
}

fn host_cores() -> f64 {
    std::thread::available_parallelism().map(|n| n.get() as f64).unwrap_or(1.0)
}

fn host_mem() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("MemTotal:").and_then(|v| v.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok())))
        .map(|kb| kb * 1024)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- alert settings and state

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AlertDefaults {
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub minutes: i64,
    pub restarts: i64,
    pub restarts_window_min: i64,
    pub oom: bool,
}

impl Default for AlertDefaults {
    fn default() -> Self {
        AlertDefaults { cpu_pct: 90.0, mem_pct: 90.0, minutes: 5, restarts: 3, restarts_window_min: 10, oom: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct AlertOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AlertSettings {
    pub enabled: bool,
    pub defaults: AlertDefaults,
    pub overrides: HashMap<String, AlertOverride>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        AlertSettings { enabled: true, defaults: AlertDefaults::default(), overrides: HashMap::new() }
    }
}

impl AlertSettings {
    pub fn check(&self) -> Result<(), String> {
        let d = &self.defaults;
        let pct = |v: f64| (1.0..=100.0).contains(&v);
        if !pct(d.cpu_pct) || !pct(d.mem_pct) {
            return Err("CPU and memory thresholds: 1-100 %.".into());
        }
        if !(1..=120).contains(&d.minutes) || !(1..=100).contains(&d.restarts) || !(1..=1440).contains(&d.restarts_window_min) {
            return Err("Minutes 1-120, restarts 1-100, restart window 1-1440 minutes.".into());
        }
        if self.overrides.len() > 500 {
            return Err("At most 500 overrides.".into());
        }
        for (name, o) in &self.overrides {
            if name.is_empty() || name.len() > 128 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Err(format!("Override: \"{name}\" is not a container name."));
            }
            if o.cpu_pct.is_some_and(|v| !pct(v)) || o.mem_pct.is_some_and(|v| !pct(v)) {
                return Err(format!("Override {name}: thresholds 1-100 %."));
            }
        }
        Ok(())
    }

    fn for_container(&self, name: &str) -> Option<(f64, f64)> {
        let o = self.overrides.get(name);
        if !self.enabled || o.and_then(|o| o.disabled).unwrap_or(false) {
            return None;
        }
        Some((o.and_then(|o| o.cpu_pct).unwrap_or(self.defaults.cpu_pct), o.and_then(|o| o.mem_pct).unwrap_or(self.defaults.mem_pct)))
    }
}

pub async fn load_alerts(state: &AppState) -> AlertSettings {
    crate::db::setting(state, "container_alerts").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// What a condition did on this sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Fire,
    Recover,
}

/// A condition that must hold for `sustain` seconds before it fires; one message per cooldown; a recovery
/// message only for a condition that was reported.
#[derive(Debug, Clone, Default)]
pub struct Sustain {
    above_since: Option<i64>,
    firing: bool,
    notified: bool,
    last_notified: Option<i64>,
}

impl Sustain {
    pub fn step(&mut self, above: bool, now: i64, sustain: i64) -> Option<Transition> {
        if above {
            let since = *self.above_since.get_or_insert(now);
            if !self.firing && now - since >= sustain {
                self.firing = true;
                if self.last_notified.is_none_or(|t| now - t >= ALERT_COOLDOWN) {
                    self.notified = true;
                    self.last_notified = Some(now);
                    return Some(Transition::Fire);
                }
                self.notified = false;
            }
            None
        } else {
            self.above_since = None;
            if self.firing {
                self.firing = false;
                if std::mem::take(&mut self.notified) {
                    return Some(Transition::Recover);
                }
            }
            None
        }
    }
}

// ---------------------------------------------------------------- live state

#[derive(Debug, Clone)]
struct Inspect {
    pid: Option<i64>,
    net_host: bool,
    restart_count: i64,
    started_at: i64,
    at: Instant,
}

#[derive(Debug, Clone)]
struct Prev {
    at: Instant,
    cpu_usec: Option<u64>,
    io: Option<(u64, u64)>,
    net: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Default)]
struct Acc {
    n: u32,
    cpu: f64,
    mem: f64,
    mem_limit: Option<u64>,
    dr: f64,
    dw: f64,
    rx: f64,
    tx: f64,
    net_n: u32,
    stack: Option<String>,
}

#[derive(Debug, Clone)]
struct Entry {
    owner: Option<String>,
    mon: Value,
}

#[derive(Default)]
struct Snapshot {
    time: i64,
    cores: f64,
    mem_total: u64,
    entries: Vec<Entry>,
}

struct Hub {
    latest: RwLock<Snapshot>,
    tx: broadcast::Sender<()>,
}

fn hub() -> &'static Hub {
    static H: OnceLock<Hub> = OnceLock::new();
    H.get_or_init(|| Hub { latest: RwLock::new(Snapshot::default()), tx: broadcast::channel(4).0 })
}

/// Per-container state kept between samples.
#[derive(Default)]
struct Sampler {
    inspect: HashMap<String, Inspect>,
    prev: HashMap<String, Prev>,
    spark: HashMap<String, VecDeque<(f64, u64)>>,
    acc: HashMap<String, Acc>,
    acc_minute: i64,
    cpu_alert: HashMap<String, Sustain>,
    mem_alert: HashMap<String, Sustain>,
    restart_alert: HashMap<String, Sustain>,
    restarts: HashMap<String, VecDeque<i64>>,
    owners: Option<(Instant, Arc<crate::routes::docker::Owners>)>,
}

pub fn spawn(state: AppState) {
    if state.docker.is_none() {
        return;
    }
    tokio::spawn(sample_loop(state.clone()));
    tokio::spawn(oom_events(state.clone()));
    tokio::spawn(start_events(state));
}

async fn sample_loop(state: AppState) {
    let mut s = Sampler { acc_minute: minute(crate::util::now()), ..Default::default() };
    let mut tick = tokio::time::interval(Duration::from_secs(INTERVAL_SECS));
    let mut last_rollup = 0i64;
    loop {
        tick.tick().await;
        if let Err(e) = sample(&state, &mut s).await {
            tracing::debug!("container monitor: {e}");
        }
        let now = crate::util::now();
        if now - last_rollup >= 3600 {
            last_rollup = now;
            if let Err(e) = rollup(&state).await {
                tracing::warn!("container metrics rollup: {e}");
            }
        }
    }
}

fn minute(t: i64) -> i64 {
    t - t.rem_euclid(60)
}

fn parse_started(s: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(s).map(|d| d.timestamp()).unwrap_or(0)
}

async fn sample(state: &AppState, s: &mut Sampler) -> AppResult<()> {
    let docker = crate::routes::docker::docker(state)?;
    let list = docker.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: false, ..Default::default() })).await?;
    let now = crate::util::now();
    // owners: refreshed every minute
    if s.owners.as_ref().is_none_or(|(at, _)| at.elapsed() > INSPECT_TTL) {
        if let Ok(o) = crate::routes::docker::load_owners(state).await {
            s.owners = Some((Instant::now(), Arc::new(o)));
        }
    }
    let owners = s.owners.as_ref().map(|(_, o)| o.clone());
    let alerts = load_alerts(state).await;
    let cores = host_cores();
    let mem_total = host_mem();
    let v2 = cgroup_v2();

    let mut entries = Vec::new();
    let mut seen = Vec::new();
    for c in list {
        let (Some(id), Some(name)) = (c.id.clone(), c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string())) else { continue };
        seen.push(id.clone());
        let labels = serde_json::to_value(c.labels.clone().unwrap_or_default()).unwrap_or(Value::Null);
        let stack = labels.get(PROJECT_LABEL).and_then(|v| v.as_str()).map(String::from);
        let owner = owners.as_ref().and_then(|o| o.owner_of(&labels, &name));

        // inspect cache (pid, network mode, restarts)
        let stale = s.inspect.get(&id).is_none_or(|i| i.at.elapsed() > INSPECT_TTL);
        if stale {
            if let Ok(v) = docker.inspect_container(&id, None).await {
                let v = serde_json::to_value(v).unwrap_or(Value::Null);
                let fresh = Inspect {
                    pid: v["State"]["Pid"].as_i64(),
                    net_host: v["HostConfig"]["NetworkMode"].as_str() == Some("host"),
                    restart_count: v["RestartCount"].as_i64().unwrap_or(0),
                    started_at: parse_started(v["State"]["StartedAt"].as_str().unwrap_or("")),
                    at: Instant::now(),
                };
                if let Some(old) = s.inspect.get(&id) {
                    let mut n = (fresh.restart_count - old.restart_count).max(0);
                    if n == 0 && fresh.started_at > old.started_at {
                        n = 1;
                    }
                    let q = s.restarts.entry(name.clone()).or_default();
                    for _ in 0..n.min(20) {
                        q.push_back(now);
                    }
                }
                s.inspect.insert(id.clone(), fresh);
            }
        }
        let ins = s.inspect.get(&id).cloned();
        let (pid, net_host) = ins.as_ref().map(|i| (i.pid, i.net_host)).unwrap_or((None, false));
        let id2 = id.clone();
        let raw = tokio::task::spawn_blocking(move || read_raw(&id2, pid, net_host, v2)).await.unwrap_or_default();

        // rates since the previous sample
        let at = Instant::now();
        let prev = s.prev.get(&id);
        let secs = prev.map(|p| at.duration_since(p.at).as_secs_f64()).unwrap_or(0.0);
        let cpu = match (prev.and_then(|p| p.cpu_usec), raw.cpu_usec) {
            (Some(p), Some(c)) => crate::routes::metrics::cpu_pct(p, c, at.duration_since(prev.map(|p| p.at).unwrap_or(at))),
            _ => 0.0,
        };
        let (dr, dw) = match raw.io {
            Some((r, w)) => (rate(prev.and_then(|p| p.io).map(|x| x.0), r, secs), rate(prev.and_then(|p| p.io).map(|x| x.1), w, secs)),
            None => (0.0, 0.0),
        };
        let net = if net_host {
            None
        } else {
            raw.net.map(|(rx, tx)| (rate(prev.and_then(|p| p.net).map(|x| x.0), rx, secs), rate(prev.and_then(|p| p.net).map(|x| x.1), tx, secs)))
        };
        s.prev.insert(id.clone(), Prev { at, cpu_usec: raw.cpu_usec, io: raw.io, net: raw.net });

        let mem = raw.mem.unwrap_or(0);
        let mem_pct = match raw.mem_limit {
            Some(l) if l > 0 => Some(mem as f64 / l as f64 * 100.0),
            _ if mem_total > 0 => Some(mem as f64 / mem_total as f64 * 100.0),
            _ => None,
        };
        let ring = s.spark.entry(id.clone()).or_default();
        ring.push_back((cpu, mem));
        while ring.len() > SPARK_LEN {
            ring.pop_front();
        }
        let r1 = |x: f64| (x * 10.0).round() / 10.0;
        let uptime = ins.as_ref().map(|i| (now - i.started_at).max(0)).unwrap_or(0);
        let mon = json!({
            "id": id, "name": name, "stack": stack, "owner": owner, "state": c.state.as_ref().map(|s| s.to_string()).unwrap_or_else(|| "running".into()),
            "uptime_s": uptime, "restarts": ins.as_ref().map(|i| i.restart_count).unwrap_or(0),
            "cpu_pct": v2_only(v2, json!(r1(cpu))), "cpu_limit_cores": raw.cpu_limit,
            "mem_bytes": v2_only(v2, json!(mem)), "mem_limit_bytes": raw.mem_limit, "mem_pct": v2_only(v2, json!(mem_pct.map(r1))),
            "disk_read_bps": v2_only(v2, json!(dr)), "disk_write_bps": v2_only(v2, json!(dw)),
            "net_rx_bps": net.map(|n| n.0), "net_tx_bps": net.map(|n| n.1), "net_host": net_host,
            "pids": v2_only(v2, json!(raw.pids.unwrap_or(0))),
            "spark": if v2 { json!({"cpu": ring.iter().map(|x| r1(x.0)).collect::<Vec<_>>(), "mem": ring.iter().map(|x| x.1).collect::<Vec<_>>()}) } else { json!({"cpu": [], "mem": []}) },
        });
        entries.push(Entry { owner, mon });

        // minute aggregation (cgroup v1: nothing to store, the figures are unknown)
        if !v2 {
            restart_alert(state, s, &alerts, &name, stack.as_deref(), now).await;
            continue;
        }
        let a = s.acc.entry(name.clone()).or_default();
        a.n += 1;
        a.cpu += cpu;
        a.mem += mem as f64;
        a.mem_limit = raw.mem_limit;
        a.dr += dr;
        a.dw += dw;
        if let Some((rx, tx)) = net {
            a.rx += rx;
            a.tx += tx;
            a.net_n += 1;
        }
        a.stack = stack.clone();

        // alerts
        if let Some((cpu_th, mem_th)) = alerts.for_container(&name) {
            let sustain = alerts.defaults.minutes * 60;
            let cpu_rel = match raw.cpu_limit {
                Some(l) if l > 0.0 => cpu / l,
                _ => cpu / cores.max(1.0),
            };
            let basis = if raw.cpu_limit.is_some() { "limit" } else { "server" };
            let st = stack.as_deref().map(|s| format!(" · stack {s}")).unwrap_or_default();
            match s.cpu_alert.entry(name.clone()).or_default().step(cpu_rel >= cpu_th, now, sustain) {
                Some(Transition::Fire) => {
                    crate::notify::container_resource(state, &format!("CPU tinggi: {name}"), &format!("CPU {cpu_rel:.0}% dari {basis} (batas {cpu_th:.0}%) selama ≥ {} menit{st}", alerts.defaults.minutes)).await
                }
                Some(Transition::Recover) => crate::notify::container_resource(state, &format!("CPU normal kembali: {name}"), &format!("CPU {cpu_rel:.0}% dari {basis}{st}")).await,
                None => {}
            }
            if let Some(mp) = mem_pct {
                let basis = if raw.mem_limit.is_some() { "limit" } else { "RAM server" };
                match s.mem_alert.entry(name.clone()).or_default().step(mp >= mem_th, now, sustain) {
                    Some(Transition::Fire) => {
                        crate::notify::container_resource(state, &format!("RAM tinggi: {name}"), &format!("RAM {mp:.0}% dari {basis} (batas {mem_th:.0}%) selama ≥ {} menit{st}", alerts.defaults.minutes)).await
                    }
                    Some(Transition::Recover) => crate::notify::container_resource(state, &format!("RAM normal kembali: {name}"), &format!("RAM {mp:.0}% dari {basis}{st}")).await,
                    None => {}
                }
            }
        }
        restart_alert(state, s, &alerts, &name, stack.as_deref(), now).await;
    }

    // forget containers that are gone
    s.prev.retain(|id, _| seen.contains(id));
    s.spark.retain(|id, _| seen.contains(id));
    s.inspect.retain(|id, _| seen.contains(id));

    // a new minute: write the averages of the one that ended
    let m = minute(now);
    if m != s.acc_minute {
        let t = s.acc_minute;
        s.acc_minute = m;
        let acc = std::mem::take(&mut s.acc);
        write_minute(state, t, acc).await;
    }

    *hub().latest.write() = Snapshot { time: now, cores, mem_total, entries };
    let _ = hub().tx.send(());
    Ok(())
}

/// Restart loops (from Docker's inspect data, so also on cgroup v1 hosts).
async fn restart_alert(state: &AppState, s: &mut Sampler, alerts: &AlertSettings, name: &str, stack: Option<&str>, now: i64) {
    if alerts.for_container(name).is_none() {
        return;
    }
    let st = stack.map(|s| format!(" · stack {s}")).unwrap_or_default();
    let window = alerts.defaults.restarts_window_min * 60;
    let q = s.restarts.entry(name.to_string()).or_default();
    while q.front().is_some_and(|t| now - t > window) {
        q.pop_front();
    }
    let n = q.len() as i64;
    match s.restart_alert.entry(name.to_string()).or_default().step(n >= alerts.defaults.restarts, now, 0) {
        Some(Transition::Fire) => {
            crate::notify::container_resource(state, &format!("Restart berulang: {name}"), &format!("{n}× restart dalam {} menit{st}", alerts.defaults.restarts_window_min)).await
        }
        Some(Transition::Recover) => crate::notify::container_resource(state, &format!("Restart normal kembali: {name}"), &format!("tidak ada restart berulang lagi{st}")).await,
        None => {}
    }
}

async fn write_minute(state: &AppState, t: i64, acc: HashMap<String, Acc>) {
    let Ok(mut tx) = state.db.begin().await else { return };
    for (name, a) in acc {
        if a.n == 0 {
            continue;
        }
        let n = a.n as f64;
        let net = |v: f64| if a.net_n > 0 { Some((v / a.net_n as f64).round()) } else { None };
        let _ = sqlx::query(
            "INSERT OR REPLACE INTO metrics_container (name, t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx, stack) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&name)
        .bind(t)
        .bind((a.cpu / n * 10.0).round() / 10.0)
        .bind((a.mem / n) as i64)
        .bind(a.mem_limit.map(|l| l as i64))
        .bind((a.dr / n).round())
        .bind((a.dw / n).round())
        .bind(net(a.rx))
        .bind(net(a.tx))
        .bind(&a.stack)
        .execute(&mut *tx)
        .await;
    }
    let _ = tx.commit().await;
}

/// Hourly: minute rows older than 24 h → 15-minute averages; 15-minute rows older than 30 days go.
async fn rollup(state: &AppState) -> AppResult<()> {
    let now = crate::util::now();
    let cutoff = rollup_cutoff(now);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT OR REPLACE INTO metrics_container_15m (name, t, cpu, mem, mem_limit, disk_read, disk_write, net_rx, net_tx, stack)
         SELECT name, (t / 900) * 900 AS b, AVG(cpu), CAST(AVG(mem) AS INTEGER), MAX(mem_limit), AVG(disk_read), AVG(disk_write), AVG(net_rx), AVG(net_tx), MAX(stack)
         FROM metrics_container WHERE t < ? GROUP BY name, b",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM metrics_container WHERE t < ?").bind(cutoff).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM metrics_container_15m WHERE t < ?").bind(now - ROLLUP_KEEP).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Docker `oom` events → an alert right away (when enabled for that container).
async fn oom_events(state: AppState) {
    let Some(docker) = state.docker.clone() else { return };
    loop {
        let mut filters = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert("event".to_string(), vec!["oom".to_string()]);
        let mut events = docker.events(Some(bollard::query_parameters::EventsOptions { filters: Some(filters), ..Default::default() }));
        while let Some(ev) = events.next().await {
            let Ok(ev) = ev else { break };
            let attrs = ev.actor.and_then(|a| a.attributes).unwrap_or_default();
            let name = attrs.get("name").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let alerts = load_alerts(&state).await;
            if alerts.defaults.oom && alerts.for_container(&name).is_some() {
                let st = attrs.get(PROJECT_LABEL).map(|s| format!(" · stack {s}")).unwrap_or_default();
                crate::notify::container_resource(&state, &format!("OOM: {name}"), &format!("Container kehabisan memori dan prosesnya dihentikan kernel{st}")).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Security review X1: every start of a tenant's container (by the panel, by a restart policy, at boot) → the agent
/// checks the bind mounts the kernel actually made and stops the container when one comes from outside the
/// tenant's folders (a symlink swapped in between the panel's check and Docker's start).
async fn start_events(state: AppState) {
    let Some(docker) = state.docker.clone() else { return };
    loop {
        let mut filters = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert("event".to_string(), vec!["start".to_string()]);
        let mut events = docker.events(Some(bollard::query_parameters::EventsOptions { filters: Some(filters), ..Default::default() }));
        while let Some(ev) = events.next().await {
            let Ok(ev) = ev else { break };
            let Some(actor) = ev.actor else { continue };
            let id = actor.id.unwrap_or_default();
            let attrs = actor.attributes.unwrap_or_default();
            let name = attrs.get("name").cloned().unwrap_or_default();
            if id.is_empty() || name.is_empty() {
                continue;
            }
            let labels = serde_json::to_value(&attrs).unwrap_or(Value::Null);
            let Ok(owners) = crate::routes::docker::load_owners(&state).await else { continue };
            let owner = owners.owner_of(&labels, &name);
            let Ok(Some(tenant)) = crate::routes::docker::tenant_owner(&state, owner.as_deref()).await else { continue };
            if let Err(e) = state.agent.call("docker-monitor", cockpit_proto::Op::DockerMountsVerify { owner: tenant.clone(), container: id.clone() }).await {
                tracing::warn!("container {name}: {}", e.message);
                if e.status != axum::http::StatusCode::UNPROCESSABLE_ENTITY {
                    continue;
                }
                crate::auth::audit(&state, None, "docker.container.bind_violation", &name, &e.message, "").await;
                crate::notify::container_resource(&state, &format!("Keamanan: {name} dihentikan"), &e.message).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

// ---------------------------------------------------------------- answers

/// containers, cpu, mem, disk read, disk write, net rx, net tx
type StackSum = (i64, f64, f64, f64, f64, Option<f64>, Option<f64>);

/// Stack totals of a set of container snapshots.
pub fn stack_totals(mons: &[&Value]) -> Vec<Value> {
    let mut by: HashMap<String, StackSum> = HashMap::new();
    for m in mons {
        let Some(stack) = m["stack"].as_str() else { continue };
        let e = by.entry(stack.to_string()).or_insert((0, 0.0, 0.0, 0.0, 0.0, None, None));
        e.0 += 1;
        e.1 += m["cpu_pct"].as_f64().unwrap_or(0.0);
        e.2 += m["mem_bytes"].as_f64().unwrap_or(0.0);
        e.3 += m["disk_read_bps"].as_f64().unwrap_or(0.0);
        e.4 += m["disk_write_bps"].as_f64().unwrap_or(0.0);
        if let Some(rx) = m["net_rx_bps"].as_f64() {
            e.5 = Some(e.5.unwrap_or(0.0) + rx);
        }
        if let Some(tx) = m["net_tx_bps"].as_f64() {
            e.6 = Some(e.6.unwrap_or(0.0) + tx);
        }
    }
    let mut out: Vec<Value> = by
        .into_iter()
        .map(|(name, e)| {
            json!({"name": name, "containers": e.0, "running": e.0, "cpu_pct": (e.1 * 10.0).round() / 10.0, "mem_bytes": e.2 as u64,
                   "disk_read_bps": e.3, "disk_write_bps": e.4, "net_rx_bps": e.5, "net_tx_bps": e.6})
        })
        .collect();
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    out
}

type SharedScope = (std::collections::HashMap<String, crate::access::Level>, std::collections::HashMap<String, crate::access::Level>);

fn answer_for(user: &CurrentUser, shared: &SharedScope) -> Value {
    let snap = hub().latest.read();
    let mons: Vec<&Value> = snap
        .entries
        .iter()
        .filter(|e| {
            let name = e.mon["name"].as_str().unwrap_or("");
            crate::routes::docker::level_in(user, e.owner.as_deref(), name, e.mon["stack"].as_str(), shared) > crate::access::Level::None
        })
        .map(|e| &e.mon)
        .collect();
    let mut v = json!({
        "interval": INTERVAL_SECS,
        "time": snap.time,
        "host": {"cores": snap.cores, "mem_total": snap.mem_total},
        "containers": mons,
        "stacks": stack_totals(&mons),
    });
    if let Some(r) = metrics_unavailable(cgroup_v2()) {
        v["metrics_unavailable"] = json!(r);
    }
    v
}

async fn snapshot(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::Docker)?;
    crate::routes::docker::docker(&state)?;
    let shared = crate::routes::docker::shared_scope(&state, &user).await;
    Ok(Json(answer_for(&user, &shared)))
}

async fn snapshot_ws(State(state): State<AppState>, user: CurrentUser, ws: WebSocketUpgrade) -> AppResult<Response> {
    user.require(Feature::Docker)?;
    crate::routes::docker::docker(&state)?;
    Ok(ws.on_upgrade(move |socket| push(socket, state, user)))
}

async fn push(mut socket: WebSocket, state: AppState, user: CurrentUser) {
    let mut rx = hub().tx.subscribe();
    let mut shared = crate::routes::docker::shared_scope(&state, &user).await;
    let mut shared_at = Instant::now();
    if socket.send(Message::Text(answer_for(&user, &shared).to_string().into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            r = rx.recv() => match r {
                Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    // shares granted or removed meanwhile take effect within a minute
                    if shared_at.elapsed() > Duration::from_secs(60) {
                        shared = crate::routes::docker::shared_scope(&state, &user).await;
                        shared_at = Instant::now();
                    }
                    if socket.send(Message::Text(answer_for(&user, &shared).to_string().into())).await.is_err() { break }
                }
                Err(_) => break,
            },
            m = socket.recv() => match m {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
}

async fn get_alerts(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(serde_json::to_value(load_alerts(&state).await).unwrap_or(Value::Null)))
}

async fn put_alerts(State(state): State<AppState>, user: CurrentUser, Json(b): Json<AlertSettings>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    b.check().map_err(AppError::bad)?;
    crate::db::set_setting(&state, "container_alerts", &serde_json::to_string(&b).unwrap_or_default()).await?;
    audit(&state, Some(&user), "docker.monitor.alerts", "", "", "").await;
    Ok(Json(serde_json::to_value(b).unwrap_or(Value::Null)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_files() {
        assert_eq!(parse_cpu_max("100000 100000\n"), Some(1.0));
        assert_eq!(parse_cpu_max("150000 100000"), Some(1.5));
        assert_eq!(parse_cpu_max("max 100000"), None);
        assert_eq!(parse_mem_max("268435456\n"), Some(268435456));
        assert_eq!(parse_mem_max("max\n"), None);
        let io = "8:0 rbytes=77824 wbytes=16384 rios=13 wios=2 dbytes=0 dios=0\n259:0 rbytes=100 wbytes=4 rios=1 wios=1 dbytes=0 dios=0\n";
        assert_eq!(parse_io_stat(io), (77924, 16388));
        assert_eq!(parse_io_stat(""), (0, 0));
    }

    #[test]
    fn cgroup_v1_fallback() {
        // v2: the answer keeps its shape (no extra field), the figures are the values
        assert_eq!(metrics_unavailable(true), None);
        assert_eq!(v2_only(true, json!(12.5)), json!(12.5));
        assert_eq!(v2_only(true, json!(0)), json!(0));
        // v1: a reason for the UI and null figures (never a misleading 0)
        assert!(metrics_unavailable(false).is_some_and(|r| r.contains("cgroup v2")));
        assert_eq!(v2_only(false, json!(0)), Value::Null);
        // nothing is read from the cgroup tree on v1, even when a v2-looking folder exists (hybrid layout)
        let r = read_raw("0000000000000000000000000000000000000000000000000000000000000000", None, true, false);
        assert!(r.cpu_usec.is_none() && r.mem.is_none() && r.pids.is_none() && r.io.is_none() && r.net.is_none());
        // stack totals of v1 samples: null figures count as 0, network still sums
        let a = json!({"stack": "s", "cpu_pct": null, "mem_bytes": null, "disk_read_bps": null, "disk_write_bps": null, "net_rx_bps": 3.0, "net_tx_bps": 1.0});
        let t = stack_totals(&[&a]);
        assert_eq!(t[0]["cpu_pct"], 0.0);
        assert_eq!(t[0]["net_rx_bps"], 3.0);
    }

    #[test]
    fn net_dev() {
        let t = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:    1000      10    0    0    0     0          0         0     1000      10    0    0    0     0       0          0\n  eth0: 315559455 355916 0 0 0 0 0 0 102737288 30000 0 0 0 0 0 0\n  eth1: 5 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(t), (315559460, 102737295));
    }

    #[test]
    fn rates() {
        assert_eq!(rate(Some(1000), 6000, 5.0), 1000.0);
        assert_eq!(rate(Some(6000), 10, 5.0), 0.0); // counter reset (restart)
        assert_eq!(rate(None, 10, 5.0), 0.0); // new container
        assert_eq!(rate(Some(1), 2, 0.0), 0.0);
    }

    #[test]
    fn buckets() {
        assert_eq!(bucket15(900), 900);
        assert_eq!(bucket15(1799), 900);
        let now = 10 * 86400 + 123;
        let c = rollup_cutoff(now);
        assert_eq!(c % 900, 0);
        assert!(c <= now - 86400 && now - 86400 - c < 900);
    }

    #[test]
    fn sustain_cooldown_recovery() {
        let mut s = Sustain::default();
        // above for less than 5 minutes: nothing
        assert_eq!(s.step(true, 0, 300), None);
        assert_eq!(s.step(true, 299, 300), None);
        // sustained: fires once
        assert_eq!(s.step(true, 300, 300), Some(Transition::Fire));
        assert_eq!(s.step(true, 600, 300), None);
        // back under: recovery
        assert_eq!(s.step(false, 650, 300), Some(Transition::Recover));
        assert_eq!(s.step(false, 700, 300), None);
        // fires again within the hour: no message, and no recovery message for it
        assert_eq!(s.step(true, 800, 300), None);
        assert_eq!(s.step(true, 1100, 300), None);
        assert_eq!(s.step(false, 1200, 300), None);
        // after the cooldown it reports again
        assert_eq!(s.step(true, 4000, 300), None);
        assert_eq!(s.step(true, 4300, 300), Some(Transition::Fire));
        // a dip resets the sustain timer
        let mut d = Sustain::default();
        assert_eq!(d.step(true, 0, 300), None);
        assert_eq!(d.step(false, 100, 300), None);
        assert_eq!(d.step(true, 200, 300), None);
        assert_eq!(d.step(true, 400, 300), None);
        assert_eq!(d.step(true, 500, 300), Some(Transition::Fire));
    }

    #[test]
    fn settings() {
        let mut s = AlertSettings::default();
        assert!(s.check().is_ok());
        assert_eq!(s.for_container("x"), Some((90.0, 90.0)));
        s.overrides.insert("db".into(), AlertOverride { cpu_pct: Some(50.0), mem_pct: None, disabled: None });
        s.overrides.insert("noisy".into(), AlertOverride { disabled: Some(true), ..Default::default() });
        assert_eq!(s.for_container("db"), Some((50.0, 90.0)));
        assert_eq!(s.for_container("noisy"), None);
        s.defaults.cpu_pct = 0.0;
        assert!(s.check().is_err());
        let parsed: AlertSettings = serde_json::from_str(r#"{"defaults":{"cpu_pct":80}}"#).unwrap();
        assert_eq!(parsed.defaults.cpu_pct, 80.0);
        assert_eq!(parsed.defaults.minutes, 5);
        assert!(parsed.enabled);
    }

    #[test]
    fn stacks() {
        let a = json!({"stack": "s", "cpu_pct": 10.0, "mem_bytes": 100, "disk_read_bps": 1.0, "disk_write_bps": 2.0, "net_rx_bps": 3.0, "net_tx_bps": null});
        let b = json!({"stack": "s", "cpu_pct": 5.5, "mem_bytes": 50, "disk_read_bps": 0.0, "disk_write_bps": 0.0, "net_rx_bps": 1.0, "net_tx_bps": 4.0});
        let c = json!({"stack": null, "cpu_pct": 99.0});
        let t = stack_totals(&[&a, &b, &c]);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0]["containers"], 2);
        assert_eq!(t[0]["cpu_pct"], 15.5);
        assert_eq!(t[0]["mem_bytes"], 150);
        assert_eq!(t[0]["net_tx_bps"], 4.0);
    }
}
