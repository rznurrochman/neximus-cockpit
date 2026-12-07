//! Host metrics from /proc (parsers from NeximusAgentCoder src/linux/collect.rs). One sampler task every 2 s;
//! readers get the latest sample (dashboard, WebSocket).
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Stats {
    pub time: i64,
    pub cpu: Cpu,
    pub mem: Mem,
    pub swap: Swap,
    pub load: [f64; 3],
    pub uptime: f64,
    pub net: Net,
    pub disk_io: DiskIo,
    pub disks: Vec<Disk>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Cpu {
    pub pct: f64,
    pub cores: Vec<f64>,
}
#[derive(Debug, Clone, Serialize, Default)]
pub struct Mem {
    pub total: f64,
    pub used: f64,
    pub available: f64,
    pub cached: f64,
    pub pct: f64,
}
#[derive(Debug, Clone, Serialize, Default)]
pub struct Swap {
    pub total: f64,
    pub used: f64,
    pub pct: f64,
}
#[derive(Debug, Clone, Serialize, Default)]
pub struct Net {
    pub rx_rate: f64,
    pub tx_rate: f64,
}
#[derive(Debug, Clone, Serialize, Default)]
pub struct DiskIo {
    pub read_rate: f64,
    pub write_rate: f64,
}
#[derive(Debug, Clone, Serialize, Default)]
pub struct Disk {
    pub mount: String,
    pub fs: String,
    pub total: f64,
    pub used: f64,
    pub pct: f64,
}

#[derive(Clone)]
pub struct StatsHub {
    latest: Arc<RwLock<Stats>>,
    tx: broadcast::Sender<Arc<Stats>>,
}

impl Default for StatsHub {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(4);
        StatsHub { latest: Arc::new(RwLock::new(Stats::default())), tx }
    }
}

impl StatsHub {
    pub fn latest(&self) -> Stats {
        self.latest.read().clone()
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Stats>> {
        self.tx.subscribe()
    }

    pub fn spawn(&self) {
        let hub = self.clone();
        tokio::spawn(async move {
            let mut prev: Option<Raw> = None;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                let raw = match tokio::task::spawn_blocking(read_raw).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let s = build(prev.as_ref(), &raw);
                prev = Some(raw);
                *hub.latest.write() = s.clone();
                let _ = hub.tx.send(Arc::new(s));
            }
        });
    }
}

struct Raw {
    at: Instant,
    cpu: CpuRaw,
    meminfo: String,
    load: String,
    uptime: String,
    net: Vec<(String, f64, f64)>,
    disk: Vec<(String, f64, f64)>,
    disks: Vec<Disk>,
}

#[derive(Default)]
struct CpuRaw {
    total: Option<(f64, f64)>,
    cores: Vec<(f64, f64)>,
}

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn read_raw() -> Raw {
    Raw {
        at: Instant::now(),
        cpu: parse_cpu(&read("/proc/stat")),
        meminfo: read("/proc/meminfo"),
        load: read("/proc/loadavg"),
        uptime: read("/proc/uptime"),
        net: parse_net_dev(&read("/proc/net/dev")),
        disk: parse_diskstats(&read("/proc/diskstats")),
        disks: mounts(),
    }
}

fn num(v: &str) -> f64 {
    v.trim().parse::<f64>().ok().filter(|x| x.is_finite()).unwrap_or(0.0)
}
fn round1(n: f64) -> f64 {
    (n * 10.0).round() / 10.0
}
fn pct(part: f64, whole: f64) -> f64 {
    if whole > 0.0 {
        round1((part / whole * 100.0).clamp(0.0, 100.0))
    } else {
        0.0
    }
}

fn parse_cpu(text: &str) -> CpuRaw {
    let mut total = None;
    let mut cores: Vec<(usize, (f64, f64))> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("cpu") else { continue };
        let idx_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        let idx = &rest[..idx_end];
        let body = &rest[idx_end..];
        if !body.starts_with(char::is_whitespace) {
            continue;
        }
        let f: Vec<f64> = body.split_whitespace().map(num).collect();
        let idle = f.get(3).copied().unwrap_or(0.0) + f.get(4).copied().unwrap_or(0.0);
        let sum: f64 = f.iter().take(8).sum();
        if idx.is_empty() {
            total = Some((idle, sum));
        } else {
            cores.push((idx.parse().unwrap_or(0), (idle, sum)));
        }
    }
    cores.sort_by_key(|c| c.0);
    CpuRaw { total, cores: cores.into_iter().map(|c| c.1).collect() }
}

fn busy(prev: Option<(f64, f64)>, cur: Option<(f64, f64)>) -> f64 {
    match (prev, cur) {
        (Some(p), Some(c)) => {
            let dt = c.1 - p.1;
            if dt > 0.0 {
                pct(dt - (c.0 - p.0), dt)
            } else {
                0.0
            }
        }
        _ => 0.0,
    }
}

fn parse_meminfo(text: &str) -> (Mem, Swap) {
    let mut kb: HashMap<&str, f64> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let n = v.split_whitespace().next().unwrap_or("");
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                kb.insert(k.trim(), num(n));
            }
        }
    }
    let g = |k: &str| kb.get(k).copied();
    let total = g("MemTotal").unwrap_or(0.0) * 1024.0;
    let available = g("MemAvailable").unwrap_or_else(|| g("MemFree").unwrap_or(0.0) + g("Buffers").unwrap_or(0.0) + g("Cached").unwrap_or(0.0)) * 1024.0;
    let cached = (g("Cached").unwrap_or(0.0) + g("SReclaimable").unwrap_or(0.0)) * 1024.0;
    let swap_total = g("SwapTotal").unwrap_or(0.0) * 1024.0;
    let swap_used = (swap_total - g("SwapFree").unwrap_or(0.0) * 1024.0).max(0.0);
    let used = (total - available).max(0.0);
    (Mem { total, used, available, cached, pct: pct(used, total) }, Swap { total: swap_total, used: swap_used, pct: pct(swap_used, swap_total) })
}

fn virtual_iface(name: &str) -> bool {
    ["lo", "veth", "br-", "docker", "virbr", "cni", "flannel", "cali", "vxlan", "kube", "tunl", "dummy"].iter().any(|p| name.starts_with(p))
}

fn parse_net_dev(text: &str) -> Vec<(String, f64, f64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let f: Vec<f64> = rest.split_whitespace().map(num).collect();
        if f.len() < 9 {
            continue;
        }
        out.push((name.to_string(), f[0], f[8]));
    }
    out
}

fn whole_disk(name: &str) -> bool {
    let strip = |p: &str| name.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_lowercase()));
    if strip("sd") || strip("vd") || strip("xvd") || strip("hd") {
        return true;
    }
    if let Some(r) = name.strip_prefix("nvme") {
        return r.contains('n') && !r.contains('p');
    }
    name.starts_with("mmcblk") && !name.contains('p')
}

fn parse_diskstats(text: &str) -> Vec<(String, f64, f64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !whole_disk(f[2]) {
            continue;
        }
        out.push((f[2].to_string(), num(f[5]) * 512.0, num(f[9]) * 512.0));
    }
    out
}

/// Real file systems from /proc/mounts, sizes via statvfs.
fn mounts() -> Vec<Disk> {
    const SKIP: &[&str] = &["tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "squashfs", "devpts", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf", "autofs", "fusectl", "configfs", "hugetlbfs", "nsfs", "ramfs", "efivarfs", "binfmt_misc", "fuse.lxcfs"];
    let mut out: Vec<Disk> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in read("/proc/mounts").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || SKIP.contains(&f[2]) || !f[0].starts_with('/') {
            continue;
        }
        let mount = f[1].replace("\\040", " ");
        if mount.starts_with("/snap/") || mount.starts_with("/var/lib/docker") || mount.starts_with("/boot/efi") || !seen.insert(f[0].to_string()) {
            continue;
        }
        let Ok(c) = std::ffi::CString::new(mount.clone()) else { continue };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            continue;
        }
        let total = st.f_blocks as f64 * st.f_frsize as f64;
        let free = st.f_bavail as f64 * st.f_frsize as f64;
        if total <= 0.0 {
            continue;
        }
        let used = total - st.f_bfree as f64 * st.f_frsize as f64;
        out.push(Disk { mount, fs: f[2].to_string(), total, used, pct: pct(used, used + free) });
    }
    out
}

fn build(prev: Option<&Raw>, cur: &Raw) -> Stats {
    let (mem, swap) = parse_meminfo(&cur.meminfo);
    let lf: Vec<f64> = cur.load.split_whitespace().take(3).map(num).collect();
    let dt = prev.map(|p| cur.at.duration_since(p.at).as_secs_f64()).unwrap_or(0.0);
    let rate = |p: Option<f64>, c: f64| match p {
        Some(p) if dt > 0.0 && c >= p => (c - p) / dt,
        _ => 0.0,
    };
    let (mut rx, mut tx) = (0.0, 0.0);
    for (name, r, t) in cur.net.iter().filter(|n| !virtual_iface(&n.0)) {
        let p = prev.and_then(|p| p.net.iter().find(|x| &x.0 == name));
        rx += rate(p.map(|x| x.1), *r);
        tx += rate(p.map(|x| x.2), *t);
    }
    let (mut rd, mut wr) = (0.0, 0.0);
    for (name, r, w) in &cur.disk {
        let p = prev.and_then(|p| p.disk.iter().find(|x| &x.0 == name));
        rd += rate(p.map(|x| x.1), *r);
        wr += rate(p.map(|x| x.2), *w);
    }
    Stats {
        time: crate::util::now(),
        cpu: Cpu {
            pct: busy(prev.and_then(|p| p.cpu.total), cur.cpu.total),
            cores: cur.cpu.cores.iter().enumerate().map(|(i, c)| busy(prev.and_then(|p| p.cpu.cores.get(i).copied()), Some(*c))).collect(),
        },
        mem,
        swap,
        load: [lf.first().copied().unwrap_or(0.0), lf.get(1).copied().unwrap_or(0.0), lf.get(2).copied().unwrap_or(0.0)],
        uptime: num(cur.uptime.split_whitespace().next().unwrap_or("0")).round(),
        net: Net { rx_rate: rx.round(), tx_rate: tx.round() },
        disk_io: DiskIo { read_rate: rd.round(), write_rate: wr.round() },
        disks: cur.disks.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disks() {
        assert!(whole_disk("sda"));
        assert!(whole_disk("nvme0n1"));
        assert!(!whole_disk("nvme0n1p2"));
        assert!(!whole_disk("sda1"));
        let s = build(None, &read_raw());
        assert!(s.mem.total > 0.0);
    }
}
