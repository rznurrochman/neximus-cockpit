//! firewalld backend (RHEL family). Design §4 of the platform port:
//! - zone Z: the zone of the default-route interface, else the default zone; address blocks use the built-in `drop`
//!   zone (`--zone=drop --add-source=X`);
//! - every change is written twice, runtime then `--permanent` (or once with `firewall-offline-cmd` while firewalld
//!   is stopped). **Never `--reload`**: it would drop Fail2ban's bans, which exist in the runtime configuration only;
//! - the listing is the permanent configuration (Fail2ban's runtime rules never show up), numbered 1..n in the
//!   order blocks, rich rules (by priority), services, ports; each row carries a rule id (`port:80/tcp`,
//!   `service:https`, `rich:<rich rule as firewalld lists it>`, `block:<cidr>`) so a delete can refuse a stale number;
//! - firewalld has no comments: comments and panel tags (`neximus-db-<engine>`, `neximus-bot`) live in
//!   `/var/lib/neximus/firewall-meta.json` (`{"<rule id>": {"comment": "…"}}`), pruned when the rule disappears;
//! - no `limit` (a rich-rule `limit` is a global rate, not per source like ufw's): Fail2ban's sshd jail does that.
use super::{Tagged, TagSync, STALE};
use crate::cmd::cmd;
use crate::fsx;
use crate::sys::{self, R};
use cockpit_proto::dbtune as dt;
use cockpit_proto::paths;
use cockpit_proto::{FwAction, FwProto};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;
use tokio::sync::Mutex;

/// One change at a time (rules and the meta file move together).
static LOCK: Mutex<()> = Mutex::const_new(());

pub const DROP_ZONE: &str = "drop";
pub const UNIT: &str = "firewalld";
/// Deny rules are evaluated before the plain allows (ufw is first-match ordered; firewalld's deny-first is stricter).
pub const DENY_PRIORITY: i32 = -100;
pub const LIMIT_UNSUPPORTED: &str = "Rate limits (ufw \"limit\") are not available with firewalld: protect SSH with Fail2ban's sshd jail (Security → Fail2ban).";

pub fn meta_path() -> String {
    format!("{}/firewall-meta.json", paths::STATE_DIR)
}

// ------------------------------------------------------------------ rule ids and changes

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleId {
    /// "80/tcp", "8000-8100/udp"
    Port(String),
    Service(String),
    /// the rich rule text exactly as `--list-rich-rules` prints it
    Rich(String),
    /// an address or network in the drop zone
    Block(String),
}

impl RuleId {
    pub fn parse(s: &str) -> Option<RuleId> {
        let (kind, v) = s.split_once(':')?;
        if v.is_empty() {
            return None;
        }
        Some(match kind {
            "port" => RuleId::Port(v.into()),
            "service" => RuleId::Service(v.into()),
            "rich" => RuleId::Rich(v.into()),
            "block" => RuleId::Block(v.into()),
            _ => return None,
        })
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleId::Port(v) => write!(f, "port:{v}"),
            RuleId::Service(v) => write!(f, "service:{v}"),
            RuleId::Rich(v) => write!(f, "rich:{v}"),
            RuleId::Block(v) => write!(f, "block:{v}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Add(RuleId),
    Remove(RuleId),
}

impl Change {
    fn inverse(&self) -> Change {
        match self {
            Change::Add(r) => Change::Remove(r.clone()),
            Change::Remove(r) => Change::Add(r.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// firewall-cmd, runtime configuration
    Runtime,
    /// firewall-cmd --permanent
    Permanent,
    /// firewall-offline-cmd (firewalld stopped: permanent configuration only)
    Offline,
}

/// The command line of one change in one configuration.
pub fn argv(change: &Change, zone: &str, mode: Mode) -> (&'static str, Vec<String>) {
    let (verb, id) = match change {
        Change::Add(r) => ("add", r),
        Change::Remove(r) => ("remove", r),
    };
    let (zone, flag) = match id {
        RuleId::Port(p) => (zone, format!("--{verb}-port={p}")),
        // firewall-offline-cmd reads `--remove-service` as the lokkit option (default zone) and refuses it next to
        // --zone ("Can't use lokkit options with other options"): its zone form is --remove-service-from-zone
        RuleId::Service(s) if mode == Mode::Offline && verb == "remove" => (zone, format!("--remove-service-from-zone={s}")),
        RuleId::Service(s) => (zone, format!("--{verb}-service={s}")),
        RuleId::Rich(t) => (zone, format!("--{verb}-rich-rule={t}")),
        RuleId::Block(s) => (DROP_ZONE, format!("--{verb}-source={s}")),
    };
    let mut args = Vec::new();
    if mode == Mode::Permanent {
        args.push("--permanent".to_string());
    }
    args.push(format!("--zone={zone}"));
    args.push(flag);
    (if mode == Mode::Offline { "firewall-offline-cmd" } else { "firewall-cmd" }, args)
}

/// A read of the permanent configuration (`what` like "--list-ports"; zone None = no --zone).
pub fn query_argv(running: bool, zone: Option<&str>, what: &str) -> (&'static str, Vec<String>) {
    let mut args = Vec::new();
    if running {
        args.push("--permanent".to_string());
    }
    if let Some(z) = zone {
        args.push(format!("--zone={z}"));
    }
    args.push(what.to_string());
    (if running { "firewall-cmd" } else { "firewall-offline-cmd" }, args)
}

/// Warnings firewalld answers for a change that is already in place (exit 0 since firewalld 0.9, an error code
/// before): not a failure.
pub fn benign(message: &str) -> bool {
    message.contains("ALREADY_ENABLED") || message.contains("NOT_ENABLED")
}

// ------------------------------------------------------------------ addresses and rich rules

/// "203.0.113.7", "203.0.113.7/32" → "203.0.113.7"; "2001:DB8::/32" → "2001:db8::/32" (firewalld keeps the text as
/// given: one canonical spelling makes ids and comparisons stable). Returns (address, is IPv6).
pub fn canon_source(v: &str) -> Result<(String, bool), String> {
    let v = v.trim();
    let (ip, mask) = match v.split_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (v, None),
    };
    let ip: IpAddr = ip.parse().map_err(|_| format!("\"{v}\" is not an IP address or network."))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let mask = match mask {
        None => None,
        Some(m) => {
            let n: u8 = m.parse().map_err(|_| format!("\"{v}\": bad prefix."))?;
            if n > max {
                return Err(format!("\"{v}\": bad prefix."));
            }
            (n != max).then_some(n)
        }
    };
    let s = match mask {
        Some(n) => format!("{ip}/{n}"),
        None => ip.to_string(),
    };
    Ok((s, ip.is_ipv6()))
}

/// A rich rule in the canonical form firewalld lists (`rule [priority] [family source] port protocol action`).
pub fn rich_text(priority: Option<i32>, source: Option<&str>, port: &str, proto: &str, action: &str) -> String {
    let mut s = String::from("rule");
    if let Some(p) = priority.filter(|p| *p != 0) {
        s.push_str(&format!(" priority=\"{p}\""));
    }
    if let Some(src) = source {
        let v6 = src.contains(':');
        s.push_str(&format!(" family=\"{}\" source address=\"{src}\"", if v6 { "ipv6" } else { "ipv4" }));
    }
    s.push_str(&format!(" port port=\"{port}\" protocol=\"{proto}\" {action}"));
    s
}

/// The parts of a rich rule the panel shows and reasons about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rich {
    pub priority: i32,
    pub family: Option<String>,
    pub source: Option<String>,
    pub source_not: bool,
    pub port: Option<String>,
    pub protocol: Option<String>,
    pub service: Option<String>,
    /// accept | drop | reject | mark (None: log/audit only)
    pub action: Option<String>,
    /// elements the table cannot show as port/source (forward-port, masquerade, icmp-block, destination, …)
    pub other: bool,
}

fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn parse_rich(text: &str) -> Rich {
    let mut r = Rich::default();
    let mut elem = String::from("rule");
    for t in tokens(text) {
        if let Some((k, v)) = t.split_once('=') {
            let v = v.trim_matches('"').to_string();
            match (elem.as_str(), k) {
                ("rule", "priority") => r.priority = v.parse().unwrap_or(0),
                ("rule", "family") => r.family = Some(v),
                ("source", "address") | ("source", "mac") => r.source = Some(v),
                ("source", "ipset") => r.source = Some(format!("ipset:{v}")),
                ("port", "port") => r.port = Some(v),
                ("port", "protocol") => r.protocol = Some(v),
                ("service", "name") => r.service = Some(v),
                _ => {}
            }
            continue;
        }
        match t.as_str() {
            "not" if elem == "source" => r.source_not = true,
            "accept" | "drop" | "reject" | "mark" => {
                r.action = Some(t.clone());
                elem = t;
            }
            "rule" | "source" | "port" | "service" | "log" | "nflog" | "audit" | "limit" => elem = t,
            _ => {
                r.other = true;
                elem = t;
            }
        }
    }
    r
}

// ------------------------------------------------------------------ listing

/// The permanent configuration of zone Z (+ the drop zone's sources).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Listing {
    pub zone: String,
    pub target: String,
    pub services: Vec<String>,
    /// ports of the services used by the zone and its rich rules ("22/tcp")
    pub service_ports: BTreeMap<String, Vec<String>>,
    pub ports: Vec<String>,
    pub rich: Vec<String>,
    pub blocks: Vec<String>,
}

/// `--list-services`, `--list-ports`, `--list-sources`: one line of space-separated words.
pub fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

/// `--list-rich-rules`: one rule per line.
pub fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// The `ports:` line of `--info-service=S`.
pub fn info_ports(text: &str) -> Vec<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("ports:")).map(words).unwrap_or_default()
}

/// `firewall-cmd --state`: "running" with exit 0; "not running" with 252.
pub fn parse_state(ok: bool, stdout: &str) -> bool {
    ok && stdout.trim() == "running"
}

/// The interface of the default route: /proc/net/route (IPv4) first, then /proc/net/ipv6_route (never `lo`).
pub fn default_iface(route: &str, route6: &str) -> Option<String> {
    for l in route.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" && f[0] != "lo" {
            return Some(f[0].to_string());
        }
    }
    for l in route6.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 10 && f[0].chars().all(|c| c == '0') && f[1] == "00" && f[9] != "lo" {
            return Some(f[9].to_string());
        }
    }
    None
}

/// A zone name as firewalld prints it ("public"); "no zone" and anything odd are refused.
pub fn zone_name(stdout: &str) -> Option<String> {
    let z = stdout.trim();
    (!z.is_empty() && z.len() <= 32 && z.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))).then(|| z.to_string())
}

/// One row of the Firewall page (the ufw row shape plus `id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub number: u32,
    pub id: String,
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

pub type Meta = BTreeMap<String, MetaEntry>;

fn v6(addr: &str) -> bool {
    addr.contains(':') && !addr.starts_with("ipset:")
}

fn action_label(a: Option<&str>) -> String {
    match a {
        Some("accept") => "ALLOW IN".into(),
        Some("drop") => "DENY IN".into(),
        Some("reject") => "REJECT IN".into(),
        Some(o) => o.to_ascii_uppercase(),
        None => "LOG".into(),
    }
}

fn service_label(name: &str, l: &Listing) -> String {
    match l.service_ports.get(name).filter(|p| !p.is_empty()) {
        Some(p) => format!("{name} ({})", p.join(", ")),
        None => name.to_string(),
    }
}

/// The table: blocks, rich rules (by priority, then as listed), services, ports; numbered from 1.
pub fn rows(l: &Listing, meta: &Meta) -> Vec<Row> {
    let comment = |id: &str| meta.get(id).and_then(|m| m.comment.clone());
    let mut out: Vec<Row> = Vec::new();
    for b in &l.blocks {
        let id = RuleId::Block(b.clone()).to_string();
        let mark = if v6(b) { " (v6)" } else { "" };
        out.push(Row { number: 0, to: format!("Anywhere{mark}"), action: "DENY IN".into(), from: b.clone(), comment: comment(&id), id });
    }
    let mut rich: Vec<(Rich, &String)> = l.rich.iter().map(|t| (parse_rich(t), t)).collect();
    rich.sort_by_key(|(r, _)| r.priority);
    for (r, text) in rich {
        let id = RuleId::Rich(text.clone()).to_string();
        let is6 = r.family.as_deref() == Some("ipv6") || r.source.as_deref().is_some_and(v6);
        let mark = if is6 { " (v6)" } else { "" };
        let to = if let Some(p) = &r.port {
            format!("{p}/{}", r.protocol.as_deref().unwrap_or("tcp"))
        } else if let Some(s) = &r.service {
            service_label(s, l)
        } else if r.other {
            text.strip_prefix("rule ").unwrap_or(text).to_string()
        } else {
            "Anywhere".into()
        };
        let from = match &r.source {
            Some(s) if r.source_not => format!("not {s}"),
            Some(s) => s.clone(),
            None => "Anywhere".into(),
        };
        out.push(Row { number: 0, to: format!("{to}{mark}"), action: action_label(r.action.as_deref()), from, comment: comment(&id), id });
    }
    for s in &l.services {
        let id = RuleId::Service(s.clone()).to_string();
        out.push(Row { number: 0, to: service_label(s, l), action: "ALLOW IN".into(), from: "Anywhere".into(), comment: comment(&id), id });
    }
    for p in &l.ports {
        let id = RuleId::Port(p.clone()).to_string();
        out.push(Row { number: 0, to: p.clone(), action: "ALLOW IN".into(), from: "Anywhere".into(), comment: comment(&id), id });
    }
    for (i, r) in out.iter_mut().enumerate() {
        r.number = i as u32 + 1;
    }
    out
}

/// Forget comments of rules that no longer exist. True when something was removed.
pub fn prune(meta: &mut Meta, rows: &[Row]) -> bool {
    let before = meta.len();
    meta.retain(|id, _| rows.iter().any(|r| &r.id == id));
    meta.len() != before
}

/// The row to delete: `number` must still be `id` when an id is given.
pub fn pick(rows: &[Row], number: u32, id: Option<&str>) -> R<Row> {
    let row = rows.iter().find(|r| r.number == number);
    match (row, id) {
        (Some(r), Some(id)) if r.id == id => Ok(r.clone()),
        (_, Some(_)) => Err(format!("{STALE}: reload the page and try again.")),
        (Some(r), None) => Ok(r.clone()),
        (None, None) => Err(format!("There is no firewall rule {number}.")),
    }
}

/// The rules an "Add rule" request creates. `port` was validated (`80`, `8000:8100`, `80,443`).
pub fn plan_add(action: FwAction, port: &str, proto: FwProto, from: Option<&str>) -> R<Vec<RuleId>> {
    if action == FwAction::Limit {
        return Err(LIMIT_UNSUPPORTED.into());
    }
    if proto == FwProto::Any && (port.contains(':') || port.contains(',')) {
        return Err("Port ranges and lists need TCP or UDP.".into());
    }
    let protos: &[&str] = match proto {
        FwProto::Tcp => &["tcp"],
        FwProto::Udp => &["udp"],
        FwProto::Any => &["tcp", "udp"],
    };
    let source = match from.map(str::trim).filter(|f| !f.is_empty() && !f.eq_ignore_ascii_case("any")) {
        Some(f) => Some(canon_source(f)?.0),
        None => None,
    };
    let mut out = Vec::new();
    for p in port.split(',') {
        let p = p.trim().replace(':', "-");
        for proto in protos {
            let id = match (action, &source) {
                (FwAction::Allow, None) => RuleId::Port(format!("{p}/{proto}")),
                (FwAction::Allow, Some(s)) => RuleId::Rich(rich_text(None, Some(s), &p, proto, "accept")),
                _ => RuleId::Rich(rich_text(Some(DENY_PRIORITY), source.as_deref(), &p, proto, "drop")),
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    Ok(out)
}

fn port_in(spec: &str, port: u32) -> bool {
    match spec.split_once('-') {
        Some((a, b)) => matches!((a.parse::<u32>(), b.parse::<u32>()), (Ok(a), Ok(b)) if a <= port && port <= b),
        None => spec.parse::<u32>() == Ok(port),
    }
}

/// "22/tcp" or "2200-2300/tcp" covers TCP port `port`?
fn tcp_spec_covers(spec: &str, port: u32) -> bool {
    match spec.split_once('/') {
        Some((p, "tcp")) => port_in(p, port),
        _ => false,
    }
}

/// SSH guard: does the zone let TCP `port` in? (zone target ACCEPT, a service, a port, or an accepting rich rule;
/// like the ufw guard, a rule limited to some sources counts).
pub fn covers_port(l: &Listing, port: &str) -> bool {
    let Ok(port) = port.parse::<u32>() else { return false };
    if l.target.eq_ignore_ascii_case("ACCEPT") {
        return true;
    }
    let service_covers = |s: &str| match l.service_ports.get(s) {
        Some(ps) => ps.iter().any(|p| tcp_spec_covers(p, port)),
        None => s == "ssh" && port == 22,
    };
    if l.ports.iter().any(|p| tcp_spec_covers(p, port)) || l.services.iter().any(|s| service_covers(s)) {
        return true;
    }
    l.rich.iter().map(|t| parse_rich(t)).any(|r| {
        if r.action.as_deref() != Some("accept") || r.source_not || r.other {
            return false;
        }
        match (&r.port, &r.service) {
            (Some(p), _) => r.protocol.as_deref().unwrap_or("tcp") == "tcp" && port_in(p, port),
            (None, Some(s)) => service_covers(s),
            (None, None) => true,
        }
    })
}

/// Panel-owned rich rules of a tag (comment in the meta file).
pub fn tagged_of(l: &Listing, meta: &Meta, tag: &str) -> Vec<Tagged> {
    l.rich
        .iter()
        .filter_map(|text| {
            let id = RuleId::Rich(text.clone()).to_string();
            let c = meta.get(&id).and_then(|m| m.comment.as_deref());
            if !dt::is_tagged(c, tag) {
                return None;
            }
            let r = parse_rich(text);
            let (Some(src), Some(p)) = (r.source, r.port) else { return None };
            Some(Tagged { id, port: format!("{p}/{}", r.protocol.as_deref().unwrap_or("tcp")), source: src })
        })
        .collect()
}

fn canon_or_same(s: &str) -> String {
    canon_source(s).map(|c| c.0).unwrap_or_else(|_| s.to_string())
}

/// What to add (sources) and remove (tagged rules) so exactly `wanted` reach `port`/tcp (dbtune's ufw_diff).
pub fn tagged_plan(existing: &[Tagged], wanted: &[String], port: u16) -> (Vec<String>, Vec<Tagged>) {
    let want: Vec<String> = wanted.iter().map(|w| canon_or_same(w)).collect();
    let port_to = format!("{port}/tcp");
    let mut keep: Vec<String> = Vec::new();
    let mut remove = Vec::new();
    for t in existing {
        let src = canon_or_same(&t.source);
        if t.port == port_to && want.contains(&src) && !keep.contains(&src) {
            keep.push(src);
        } else {
            remove.push(t.clone());
        }
    }
    let mut add = Vec::new();
    for w in want {
        if !keep.contains(&w) && !add.contains(&w) {
            add.push(w);
        }
    }
    (add, remove)
}

// ------------------------------------------------------------------ host side

fn installed() -> bool {
    sys::which("firewall-cmd").is_some()
}

fn need() -> R<()> {
    if installed() {
        Ok(())
    } else {
        Err("firewalld is not installed (System → Packages → Firewall).".into())
    }
}

async fn running() -> bool {
    match cmd("firewall-cmd").arg("--state").timeout(30).output().await {
        Ok(o) => parse_state(o.ok(), &o.stdout),
        Err(_) => false,
    }
}

pub async fn active() -> Option<bool> {
    if !installed() {
        return None;
    }
    Some(running().await)
}

/// firewalld's state and the zone the panel manages.
#[derive(Debug, Clone)]
struct Ctx {
    running: bool,
    zone: String,
}

async fn ctx() -> R<Ctx> {
    need()?;
    let running = running().await;
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let route6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    // the runtime binding (NetworkManager) when firewalld runs; the permanent one otherwise
    let prog = if running { "firewall-cmd" } else { "firewall-offline-cmd" };
    if let Some(dev) = default_iface(&route, &route6) {
        if let Ok(o) = cmd(prog).arg(format!("--get-zone-of-interface={dev}")).timeout(30).output().await {
            if o.ok() {
                if let Some(z) = zone_name(&o.stdout) {
                    return Ok(Ctx { running, zone: z });
                }
            }
        }
    }
    let o = cmd(prog).arg("--get-default-zone").timeout(30).output().await?;
    let zone = zone_name(&o.stdout).filter(|_| o.ok()).ok_or_else(|| format!("firewalld: no default zone ({})", o.message()))?;
    Ok(Ctx { running, zone })
}

async fn read(c: &Ctx, zone: Option<&str>, what: &str) -> R<String> {
    let (prog, args) = query_argv(c.running, zone, what);
    let o = cmd(prog).args(&args).timeout(60).output().await?;
    if !o.ok() {
        return Err(format!("firewalld: {}", o.message()));
    }
    Ok(o.stdout)
}

async fn listing(c: &Ctx) -> R<Listing> {
    let z = Some(c.zone.as_str());
    let mut l = Listing {
        zone: c.zone.clone(),
        target: read(c, z, "--get-target").await.map(|t| t.trim().to_string()).unwrap_or_default(),
        services: words(&read(c, z, "--list-services").await?),
        ports: words(&read(c, z, "--list-ports").await?),
        rich: lines(&read(c, z, "--list-rich-rules").await?),
        blocks: if c.zone == DROP_ZONE { vec![] } else { words(&read(c, Some(DROP_ZONE), "--list-sources").await?) },
        service_ports: BTreeMap::new(),
    };
    let mut names: Vec<String> = l.services.clone();
    names.extend(l.rich.iter().filter_map(|t| parse_rich(t).service));
    names.sort();
    names.dedup();
    for s in names {
        if let Ok(info) = read(c, None, &format!("--info-service={s}")).await {
            l.service_ports.insert(s, info_ports(&info));
        }
    }
    Ok(l)
}

async fn run_one(change: &Change, zone: &str, mode: Mode) -> R<()> {
    let (prog, args) = argv(change, zone, mode);
    let o = cmd(prog).args(&args).timeout(60).output().await?;
    if o.ok() || benign(&o.message()) {
        Ok(())
    } else {
        Err(format!("firewalld: {}", o.message()))
    }
}

/// Runtime then permanent (a failed permanent write takes the runtime change back); offline when stopped.
async fn apply(c: &Ctx, change: &Change) -> R<()> {
    if !c.running {
        return run_one(change, &c.zone, Mode::Offline).await;
    }
    run_one(change, &c.zone, Mode::Runtime).await?;
    if let Err(e) = run_one(change, &c.zone, Mode::Permanent).await {
        let _ = run_one(&change.inverse(), &c.zone, Mode::Runtime).await;
        return Err(e);
    }
    Ok(())
}

fn load_meta() -> Meta {
    std::fs::read_to_string(meta_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_meta(meta: &Meta) -> R<()> {
    let text = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
    fsx::write_atomic(std::path::Path::new(&meta_path()), text.as_bytes(), 0o600, None).map_err(|e| format!("{}: {e}", meta_path()))
}

pub async fn status() -> R<Value> {
    if !installed() {
        return Ok(json!({ "installed": false, "active": false, "rules": [], "added": [] }));
    }
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    let l = listing(&c).await?;
    let mut meta = load_meta();
    let rows = rows(&l, &meta);
    if prune(&mut meta, &rows) {
        if let Err(e) = save_meta(&meta) {
            tracing::warn!("firewall meta: {e}");
        }
    }
    Ok(json!({ "installed": true, "active": c.running, "rules": rows, "added": [], "zone": c.zone }))
}

pub async fn rule(action: FwAction, port: &str, proto: FwProto, from: Option<&str>, comment: Option<&str>) -> R<Value> {
    need()?;
    let ids = plan_add(action, port, proto, from)?;
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    let comment = comment.map(str::trim).filter(|c| !c.is_empty());
    let mut meta = load_meta();
    for id in &ids {
        apply(&c, &Change::Add(id.clone())).await?;
        if let Some(cm) = comment {
            meta.insert(id.to_string(), MetaEntry { comment: Some(cm.to_string()) });
        }
    }
    if comment.is_some() {
        save_meta(&meta)?;
    }
    let ids: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    Ok(json!({ "output": format!("{} rule(s) added to zone {}.", ids.len(), c.zone), "ids": ids }))
}

pub async fn delete(number: u32, id: Option<&str>) -> R<Value> {
    need()?;
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    let l = listing(&c).await?;
    let mut meta = load_meta();
    let row = pick(&rows(&l, &meta), number, id)?;
    let rid = RuleId::parse(&row.id).ok_or_else(|| format!("Bad firewall rule id \"{}\".", row.id))?;
    apply(&c, &Change::Remove(rid)).await?;
    if meta.remove(&row.id).is_some() {
        save_meta(&meta)?;
    }
    Ok(json!({ "output": format!("Rule {number} deleted."), "id": row.id }))
}

/// sshd_config and its drop-ins (EL9+ ship the Include line).
fn sshd_config_text() -> String {
    let mut text = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut files: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "conf")).collect();
        files.sort();
        for f in files {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(f).unwrap_or_default());
        }
    }
    text
}

pub async fn enable(enabled: bool) -> R<Value> {
    need()?;
    // the firewalld backend's unit (sys::unit("firewall") maps to the same on RHEL)
    let unit = UNIT;
    let _g = LOCK.lock().await;
    if enabled {
        let c = ctx().await?;
        let l = listing(&c).await?;
        let missing: Vec<String> = super::ssh_ports(&sshd_config_text()).into_iter().filter(|p| !covers_port(&l, p)).collect();
        if !missing.is_empty() {
            return Err(format!("Add a rule allowing SSH (port {}) to zone {} first, or you would lock yourself out.", missing.join(", "), c.zone));
        }
        cmd("systemctl").args(["unmask", "--", unit]).ok().await?;
        cmd("systemctl").args(["enable", "--now", "--", unit]).timeout(180).ok().await?;
    } else {
        cmd("systemctl").args(["disable", "--now", "--", unit]).timeout(180).ok().await?;
    }
    Ok(json!({ "output": format!("firewalld {}.", if enabled { "enabled" } else { "disabled" }), "active": enabled }))
}

pub async fn tagged_list(tag: &str) -> R<Vec<Tagged>> {
    let c = ctx().await?;
    let l = listing(&c).await?;
    Ok(tagged_of(&l, &load_meta(), tag))
}

pub async fn tagged_sync(tag: &str, sources: &[String], port: u16) -> R<TagSync> {
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    let l = listing(&c).await?;
    let mut meta = load_meta();
    let (add, remove) = tagged_plan(&tagged_of(&l, &meta, tag), sources, port);
    let mut out = TagSync::default();
    let mut result = Ok(());
    for t in remove {
        let Some(rid) = RuleId::parse(&t.id) else { continue };
        if let Err(e) = apply(&c, &Change::Remove(rid)).await {
            result = Err(e);
            break;
        }
        meta.remove(&t.id);
        out.removed.push(t.source);
    }
    if result.is_ok() {
        for src in add {
            let id = RuleId::Rich(rich_text(None, Some(&src), &port.to_string(), "tcp", "accept"));
            if let Err(e) = apply(&c, &Change::Add(id.clone())).await {
                result = Err(e);
                break;
            }
            meta.insert(id.to_string(), MetaEntry { comment: Some(tag.to_string()) });
            out.added.push(src);
        }
    }
    // the meta file follows whatever was applied, also after a failure half-way
    save_meta(&meta)?;
    result.map(|_| out)
}

/// Telegram IP block: the address joins the drop zone (runtime + permanent), tagged `tag`.
pub async fn block(target: &str, tag: &str) -> R<()> {
    let (src, _) = canon_source(target)?;
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    apply(&c, &Change::Add(RuleId::Block(src.clone()))).await?;
    let mut meta = load_meta();
    meta.insert(RuleId::Block(src).to_string(), MetaEntry { comment: Some(tag.to_string()) });
    save_meta(&meta)
}

/// Undo a block. False: the address was not in the drop zone.
pub async fn unblock(target: &str) -> R<bool> {
    let (src, _) = canon_source(target)?;
    let _g = LOCK.lock().await;
    let c = ctx().await?;
    let listed = words(&read(&c, Some(DROP_ZONE), "--list-sources").await?);
    let Some(found) = listed.into_iter().find(|s| canon_or_same(s) == src) else { return Ok(false) };
    apply(&c, &Change::Remove(RuleId::Block(found.clone()))).await?;
    let mut meta = load_meta();
    if meta.remove(&RuleId::Block(found).to_string()).is_some() {
        save_meta(&meta)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fx {
        ($n:literal) => {
            include_str!(concat!("fixtures/el9/", $n, ".txt"))
        };
    }

    fn el9_listing() -> Listing {
        let mut l = Listing {
            zone: zone_name(fx!("default_zone")).unwrap(),
            target: "default".into(),
            services: words(fx!("list_services")),
            ports: words(fx!("list_ports")),
            rich: lines(fx!("list_rich")),
            blocks: words(fx!("drop_sources")),
            service_ports: BTreeMap::new(),
        };
        for (s, t) in [("ssh", fx!("info_ssh")), ("http", fx!("info_http")), ("dhcpv6-client", fx!("info_dhcpv6"))] {
            l.service_ports.insert(s.into(), info_ports(t));
        }
        l
    }

    #[test]
    fn parses_real_listings() {
        assert_eq!(words(fx!("list_services")), ["cockpit", "dhcpv6-client", "http", "ssh"]);
        assert_eq!(words(fx!("list_ports")), ["80/tcp", "2222/tcp", "8000-8100/tcp", "53/udp"]);
        assert_eq!(words(fx!("drop_sources")), ["203.0.113.99", "2001:db8:1::/48"]);
        assert_eq!(lines(fx!("list_rich")).len(), 6);
        assert_eq!(info_ports(fx!("info_ssh")), ["22/tcp"]);
        assert_eq!(info_ports(fx!("info_ftp")), ["21/tcp"]);
        assert_eq!(info_ports(fx!("info_dhcpv6")), ["546/udp"]);
        assert!(info_ports(fx!("info_missing")).is_empty());
        assert!(parse_state(true, fx!("state")));
        assert!(!parse_state(false, fx!("state_stopped")));
        assert!(!parse_state(true, fx!("state_stopped")));
        assert_eq!(zone_name(fx!("default_zone")).as_deref(), Some("public"));
        assert_eq!(zone_name(fx!("zone_of_iface")), None, "\"no zone\" (exit 2) falls back to the default zone");
        assert_eq!(default_iface(fx!("proc_net_route"), fx!("proc_net_ipv6_route")).as_deref(), Some("eth0"));
        // IPv6-only host; the unreachable ::/0 route on lo never counts
        let r6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     ens3\n";
        assert_eq!(default_iface("Iface\tDestination\n", r6).as_deref(), Some("ens3"));
        assert_eq!(default_iface("Iface\tDestination\n", fx!("proc_net_ipv6_route")), None);
        // warnings of a change already in place are not failures; real errors are
        assert!(benign(fx!("add_dup_rt")) && benign(fx!("rm_rich_missing")) && benign(fx!("rm_block_missing")));
        assert!(!benign(fx!("rich_bad")) && !benign(fx!("list_stopped")));
    }

    #[test]
    fn rich_rules() {
        let all: Vec<Rich> = lines(fx!("list_rich_mixed")).iter().map(|t| parse_rich(t)).collect();
        assert_eq!(all[0], Rich { family: Some("ipv4".into()), source: Some("198.51.100.0/24".into()), port: Some("5432".into()), protocol: Some("tcp".into()), action: Some("accept".into()), ..Default::default() });
        assert_eq!(all[2].priority, -100);
        assert_eq!(all[2].action.as_deref(), Some("drop"));
        assert_eq!(all[3].source, None);
        assert_eq!(all[4].port.as_deref(), Some("8000-8100"));
        assert_eq!(all[9], Rich { family: Some("ipv4".into()), source: Some("203.0.113.5".into()), action: Some("accept".into()), ..Default::default() });
        assert_eq!(all[10].service.as_deref(), Some("ssh"));
        assert_eq!(all[11].action.as_deref(), Some("reject"));
        let r = parse_rich(r#"rule family="ipv4" source NOT address="203.0.113.0/24" log prefix="nx test " level="info" limit value="3/m" accept"#);
        assert!(r.other && r.action.as_deref() == Some("accept"), "unknown keyword → other (shown as raw text)");
        let r = parse_rich(r#"rule family="ipv4" source not address="203.0.113.0/24" log prefix="nx test " level="info" limit value="3/m" accept"#);
        assert!(r.source_not && !r.other && r.action.as_deref() == Some("accept"));
        assert!(parse_rich(r#"rule family="ipv4" forward-port port="80" protocol="tcp" to-port="8080""#).other);
    }

    #[test]
    fn built_rich_rules_match_the_listing() {
        // firewalld lists a rich rule with the text it was given: the builder must produce what --list-rich-rules
        // prints, or ids and comments would not match (fixture: the rules the panel adds, as listed)
        let listed = lines(fx!("list_rich"));
        assert!(listed.contains(&rich_text(None, Some("203.0.113.7"), "3306", "tcp", "accept")));
        assert!(listed.contains(&rich_text(None, Some("198.51.100.0/24"), "5432", "tcp", "accept")));
        assert!(listed.contains(&rich_text(None, Some("2001:db8::/32"), "443", "tcp", "accept")));
        assert!(listed.contains(&rich_text(Some(-100), Some("203.0.113.66"), "22", "tcp", "drop")));
        assert!(listed.contains(&rich_text(Some(-100), None, "8080", "tcp", "drop")));
        assert!(listed.contains(&rich_text(None, Some("203.0.113.8"), "8000-8100", "udp", "accept")));
    }

    #[test]
    fn sources_are_canonical() {
        assert_eq!(canon_source("203.0.113.7/32").unwrap(), ("203.0.113.7".into(), false));
        assert_eq!(canon_source("2001:DB8::1").unwrap(), ("2001:db8::1".into(), true));
        assert_eq!(canon_source("2001:DB8:0::/48").unwrap().0, "2001:db8::/48");
        assert_eq!(canon_source(" 198.51.100.0/24 ").unwrap().0, "198.51.100.0/24");
        assert!(canon_source("203.0.113.999").is_err() && canon_source("203.0.113.0/33").is_err() && canon_source("x").is_err());
    }

    #[test]
    fn add_plans() {
        let p = plan_add(FwAction::Allow, "80", FwProto::Tcp, None).unwrap();
        assert_eq!(p, [RuleId::Port("80/tcp".into())]);
        let p = plan_add(FwAction::Allow, "8000:8100", FwProto::Udp, Some("any")).unwrap();
        assert_eq!(p, [RuleId::Port("8000-8100/udp".into())]);
        let p = plan_add(FwAction::Allow, "80,443", FwProto::Tcp, None).unwrap();
        assert_eq!(p, [RuleId::Port("80/tcp".into()), RuleId::Port("443/tcp".into())]);
        let p = plan_add(FwAction::Allow, "53", FwProto::Any, None).unwrap();
        assert_eq!(p, [RuleId::Port("53/tcp".into()), RuleId::Port("53/udp".into())]);
        let p = plan_add(FwAction::Allow, "3306", FwProto::Tcp, Some("203.0.113.7/32")).unwrap();
        assert_eq!(p, [RuleId::Rich(r#"rule family="ipv4" source address="203.0.113.7" port port="3306" protocol="tcp" accept"#.into())]);
        let p = plan_add(FwAction::Deny, "25", FwProto::Tcp, None).unwrap();
        assert_eq!(p, [RuleId::Rich(r#"rule priority="-100" port port="25" protocol="tcp" drop"#.into())]);
        let p = plan_add(FwAction::Deny, "22", FwProto::Tcp, Some("2001:DB8::/32")).unwrap();
        assert_eq!(p, [RuleId::Rich(r#"rule priority="-100" family="ipv6" source address="2001:db8::/32" port port="22" protocol="tcp" drop"#.into())]);
        assert_eq!(plan_add(FwAction::Limit, "22", FwProto::Tcp, None).unwrap_err(), LIMIT_UNSUPPORTED);
        assert!(plan_add(FwAction::Allow, "80,443", FwProto::Any, None).is_err());
    }

    #[test]
    fn command_lines() {
        let add = Change::Add(RuleId::Port("80/tcp".into()));
        assert_eq!(argv(&add, "public", Mode::Runtime), ("firewall-cmd", vec!["--zone=public".to_string(), "--add-port=80/tcp".into()]));
        assert_eq!(argv(&add, "public", Mode::Permanent), ("firewall-cmd", vec!["--permanent".to_string(), "--zone=public".into(), "--add-port=80/tcp".into()]));
        assert_eq!(argv(&add, "public", Mode::Offline), ("firewall-offline-cmd", vec!["--zone=public".to_string(), "--add-port=80/tcp".into()]));
        let rich = r#"rule family="ipv4" source address="203.0.113.7" port port="3306" protocol="tcp" accept"#;
        assert_eq!(argv(&Change::Remove(RuleId::Rich(rich.into())), "external", Mode::Permanent).1, ["--permanent", "--zone=external", &format!("--remove-rich-rule={rich}")]);
        // blocks always go to the drop zone
        assert_eq!(argv(&Change::Add(RuleId::Block("203.0.113.99".into())), "public", Mode::Runtime).1, ["--zone=drop", "--add-source=203.0.113.99"]);
        assert_eq!(argv(&Change::Remove(RuleId::Service("http".into())), "public", Mode::Offline).1, ["--zone=public", "--remove-service-from-zone=http"]);
        assert_eq!(argv(&Change::Add(RuleId::Service("http".into())), "public", Mode::Offline).1, ["--zone=public", "--add-service=http"]);
        assert_eq!(argv(&Change::Remove(RuleId::Service("http".into())), "public", Mode::Permanent).1, ["--permanent", "--zone=public", "--remove-service=http"]);
        assert_eq!(query_argv(true, Some("public"), "--list-ports"), ("firewall-cmd", vec!["--permanent".to_string(), "--zone=public".into(), "--list-ports".into()]));
        assert_eq!(query_argv(false, Some("drop"), "--list-sources"), ("firewall-offline-cmd", vec!["--zone=drop".to_string(), "--list-sources".into()]));
        // never a reload (it would drop Fail2ban's runtime bans)
        for id in [RuleId::Port("1/tcp".into()), RuleId::Service("ssh".into()), RuleId::Rich("rule drop".into()), RuleId::Block("203.0.113.1".into())] {
            for ch in [Change::Add(id.clone()), Change::Remove(id)] {
                for m in [Mode::Runtime, Mode::Permanent, Mode::Offline] {
                    assert!(!argv(&ch, "public", m).1.iter().any(|a| a.contains("reload")));
                }
            }
        }
    }

    #[test]
    fn ids_round_trip() {
        for id in [RuleId::Port("80/tcp".into()), RuleId::Service("https".into()), RuleId::Rich(lines(fx!("list_rich"))[0].clone()), RuleId::Block("2001:db8:1::/48".into())] {
            assert_eq!(RuleId::parse(&id.to_string()), Some(id));
        }
        assert_eq!(RuleId::parse("rich:rule a:b"), Some(RuleId::Rich("rule a:b".into())));
        assert_eq!(RuleId::parse("nope:1"), None);
        assert_eq!(RuleId::parse("port:"), None);
    }

    #[test]
    fn table() {
        let l = el9_listing();
        let mut meta = Meta::new();
        meta.insert(format!("rich:{}", lines(fx!("list_rich"))[0]), MetaEntry { comment: Some("neximus-db-mariadb".into()) });
        meta.insert("block:203.0.113.99".into(), MetaEntry { comment: Some("neximus-bot".into()) });
        meta.insert("port:9/tcp".into(), MetaEntry { comment: Some("gone".into()) });
        let r = rows(&l, &meta);
        // 2 blocks, 6 rich (priority -100 first), 4 services, 4 ports
        assert_eq!(r.len(), 16);
        assert_eq!(r.iter().map(|r| r.number).collect::<Vec<_>>(), (1..=16).collect::<Vec<_>>());
        assert_eq!(r[0], Row { number: 1, id: "block:203.0.113.99".into(), to: "Anywhere".into(), action: "DENY IN".into(), from: "203.0.113.99".into(), comment: Some("neximus-bot".into()) });
        assert_eq!(r[1].to, "Anywhere (v6)");
        assert_eq!((r[2].to.as_str(), r[2].action.as_str(), r[2].from.as_str()), ("22/tcp", "DENY IN", "203.0.113.66"));
        assert_eq!((r[3].to.as_str(), r[3].from.as_str()), ("8080/tcp", "Anywhere"));
        assert_eq!((r[4].to.as_str(), r[4].action.as_str(), r[4].comment.as_deref()), ("3306/tcp", "ALLOW IN", Some("neximus-db-mariadb")));
        assert_eq!(r[6].to, "443/tcp (v6)");
        assert_eq!(r[7].to, "8000-8100/udp");
        assert_eq!(r[8].to, "cockpit");
        assert_eq!(r[11].to, "ssh (22/tcp)");
        assert_eq!(r[12].id, "port:80/tcp");
        assert_eq!(r[15].to, "53/udp");
        assert!(prune(&mut meta, &r));
        assert_eq!(meta.len(), 2);
        assert!(!prune(&mut meta, &r));
        // other shapes
        let m = Listing { rich: lines(fx!("list_rich_mixed")), service_ports: [("ssh".to_string(), vec!["22/tcp".to_string()])].into(), ..Default::default() };
        let r = rows(&m, &Meta::new());
        assert!(r.iter().any(|x| x.to == "Anywhere" && x.from == "203.0.113.5" && x.action == "ALLOW IN"));
        assert!(r.iter().any(|x| x.to == "ssh (22/tcp)" && x.from == "203.0.113.6"));
        assert!(r.iter().any(|x| x.to == "25/tcp" && x.action == "REJECT IN"));
    }

    #[test]
    fn stale_numbers_are_refused() {
        let r = rows(&el9_listing(), &Meta::new());
        assert_eq!(pick(&r, 13, Some("port:80/tcp")).unwrap().id, "port:80/tcp");
        assert_eq!(pick(&r, 13, None).unwrap().id, "port:80/tcp");
        assert!(pick(&r, 12, Some("port:80/tcp")).unwrap_err().starts_with(STALE));
        assert!(pick(&r, 99, Some("port:80/tcp")).unwrap_err().starts_with(STALE));
        assert!(pick(&r, 99, None).is_err());
    }

    #[test]
    fn ssh_guard() {
        let l = el9_listing();
        assert!(covers_port(&l, "22"), "service ssh");
        assert!(covers_port(&l, "2222") && covers_port(&l, "8050") && covers_port(&l, "80"));
        assert!(!covers_port(&l, "53"), "53 is udp only");
        assert!(covers_port(&l, "3306"), "a rich accept for one source counts, like ufw's `allow from X to any port P`");
        assert!(!covers_port(&l, "2200"));
        let mut bare = Listing { target: "default".into(), ..Default::default() };
        assert!(!covers_port(&bare, "22"));
        bare.services = vec!["ssh".into()];
        assert!(covers_port(&bare, "22"), "ssh service without --info-service answer");
        assert!(!covers_port(&bare, "2222"));
        bare.rich = vec![r#"rule family="ipv4" source address="203.0.113.6" service name="ssh" accept"#.into()];
        bare.services.clear();
        assert!(covers_port(&bare, "22"));
        bare.rich = vec![r#"rule priority="-100" port port="22" protocol="tcp" drop"#.into()];
        assert!(!covers_port(&bare, "22"));
        bare.target = "ACCEPT".into();
        assert!(covers_port(&bare, "22"));
    }

    #[test]
    fn tagged_rules() {
        let l = Listing { rich: lines(fx!("list_rich_mixed")), ..Default::default() };
        let mut meta = Meta::new();
        let tag = "neximus-db-mariadb";
        for (i, c) in [(5, tag), (6, "cockpit-db-mariadb"), (7, tag), (8, "mine"), (0, "neximus-db-postgres")] {
            meta.insert(format!("rich:{}", l.rich[i]), MetaEntry { comment: Some(c.into()) });
        }
        let t = tagged_of(&l, &meta, tag);
        assert_eq!(t.iter().map(|t| (t.port.as_str(), t.source.as_str())).collect::<Vec<_>>(), [("3306/tcp", "203.0.113.9"), ("3306/tcp", "203.0.113.7/32"), ("3306/tcp", "2001:DB8::1")]);
        // keep 203.0.113.7 (listed as /32) and 2001:db8::1 (upper case), drop 203.0.113.9, add 198.51.100.0/24
        let wanted = vec!["203.0.113.7".to_string(), "2001:db8::1".into(), "198.51.100.0/24".into()];
        let (add, del) = tagged_plan(&t, &wanted, 3306);
        assert_eq!(add, ["198.51.100.0/24"]);
        assert_eq!(del.iter().map(|d| d.source.as_str()).collect::<Vec<_>>(), ["203.0.113.9"]);
        // another port: everything tagged goes, everything wanted comes
        let (add, del) = tagged_plan(&t, &wanted, 3307);
        assert_eq!((add.len(), del.len()), (3, 3));
        assert_eq!(tagged_plan(&t, &[], 3306).1.len(), 3);
        // the postgres rule (tag of another engine) is never touched
        assert_eq!(tagged_of(&l, &meta, "neximus-db-postgres").len(), 1);
    }

    /// End-to-end against a real firewalld (throwaway privileged systemd container only: it changes the host
    /// firewall and stops/starts firewalld). `NX_FIREWALLD_LIVE=1 cargo test -- --ignored firewalld_live`.
    #[tokio::test]
    #[ignore]
    async fn firewalld_live() {
        if std::env::var("NX_FIREWALLD_LIVE").as_deref() != Ok("1") {
            return;
        }
        async fn sh(prog: &str, args: &[&str]) -> String {
            cmd(prog).args(args).output().await.unwrap().stdout
        }
        async fn rows_now() -> Vec<Row> {
            serde_json::from_value::<Vec<Value>>(status().await.unwrap()["rules"].clone())
                .unwrap()
                .into_iter()
                .map(|v| Row {
                    number: v["number"].as_u64().unwrap() as u32,
                    id: v["id"].as_str().unwrap().into(),
                    to: v["to"].as_str().unwrap().into(),
                    action: v["action"].as_str().unwrap().into(),
                    from: v["from"].as_str().unwrap().into(),
                    comment: v["comment"].as_str().map(str::to_string),
                })
                .collect()
        }
        let _ = cmd("systemctl").args(["start", "firewalld"]).output().await;
        assert_eq!(active().await, Some(true));
        // a Fail2ban-like ban: runtime only; it must survive every panel change
        let ban = r#"rule family="ipv4" source address="203.0.113.250" reject"#;
        cmd("firewall-cmd").args(["--zone=public", &format!("--add-rich-rule={ban}")]).ok().await.unwrap();

        rule(FwAction::Allow, "8443", FwProto::Tcp, None, Some("web alt")).await.unwrap();
        rule(FwAction::Allow, "3307", FwProto::Tcp, Some("203.0.113.0/24"), None).await.unwrap();
        rule(FwAction::Deny, "25", FwProto::Tcp, Some("2001:DB8::/32"), None).await.unwrap();
        assert!(rule(FwAction::Limit, "22", FwProto::Tcp, None, None).await.unwrap_err().contains("Fail2ban"));
        let r = rows_now().await;
        let alt = r.iter().find(|x| x.id == "port:8443/tcp").expect("8443 listed").clone();
        assert_eq!(alt.comment.as_deref(), Some("web alt"));
        assert!(r.iter().any(|x| x.to == "3307/tcp" && x.from == "203.0.113.0/24" && x.action == "ALLOW IN"));
        let deny = r.iter().find(|x| x.to == "25/tcp (v6)").expect("deny listed");
        assert_eq!((deny.action.as_str(), deny.from.as_str()), ("DENY IN", "2001:db8::/32"));
        assert!(deny.number < alt.number, "rich rules before ports");
        // runtime and permanent both have it
        assert!(words(&sh("firewall-cmd", &["--zone=public", "--list-ports"]).await).contains(&"8443/tcp".to_string()));
        assert!(words(&sh("firewall-cmd", &["--permanent", "--zone=public", "--list-ports"]).await).contains(&"8443/tcp".to_string()));

        // a stale number is refused, the right pair deletes in both configurations and forgets the comment
        assert!(delete(alt.number, Some("port:1/tcp")).await.unwrap_err().starts_with(STALE));
        delete(alt.number, Some(&alt.id)).await.unwrap();
        assert!(!sh("firewall-cmd", &["--zone=public", "--list-ports"]).await.contains("8443/tcp"));
        assert!(!sh("firewall-cmd", &["--permanent", "--zone=public", "--list-ports"]).await.contains("8443/tcp"));
        assert!(!load_meta().contains_key("port:8443/tcp"));
        for x in rows_now().await.iter().rev().filter(|x| x.to == "3307/tcp" || x.to == "25/tcp (v6)") {
            delete(x.number, Some(&x.id)).await.unwrap();
        }

        // remote database access contract
        let tag = "neximus-db-mariadb";
        let s = tagged_sync(tag, &["203.0.113.7".into(), "2001:db8::5".into()], 3306).await.unwrap();
        assert_eq!(s.added.len(), 2);
        assert_eq!(tagged_list(tag).await.unwrap().len(), 2);
        let s = tagged_sync(tag, &["203.0.113.7".into()], 3306).await.unwrap();
        assert_eq!((s.added.len(), s.removed.as_slice()), (0, ["2001:db8::5".to_string()].as_slice()));
        let s = tagged_sync(tag, &[], 3306).await.unwrap();
        assert_eq!(s.removed, ["203.0.113.7"]);
        let rt = sh("firewall-cmd", &["--zone=public", "--list-rich-rules"]).await;
        assert!(!rt.contains(r#"address="203.0.113.7" port port="3306""#) && !rt.contains("2001:db8::5"), "{rt}");

        // Telegram block
        block("203.0.113.77", "neximus-bot").await.unwrap();
        assert!(sh("firewall-cmd", &["--zone=drop", "--list-sources"]).await.contains("203.0.113.77"));
        assert!(sh("firewall-cmd", &["--permanent", "--zone=drop", "--list-sources"]).await.contains("203.0.113.77"));
        let b = rows_now().await.into_iter().find(|x| x.id == "block:203.0.113.77").expect("block listed");
        assert_eq!((b.action.as_str(), b.comment.as_deref()), ("DENY IN", Some("neximus-bot")));
        assert!(unblock("203.0.113.77/32").await.unwrap());
        assert!(!unblock("203.0.113.77").await.unwrap());

        // the ban is still there: no reload happened
        assert!(sh("firewall-cmd", &["--zone=public", "--list-rich-rules"]).await.contains("203.0.113.250"));

        // stopped: listing and changes go through firewall-offline-cmd; the SSH guard blocks enabling without SSH
        enable(false).await.unwrap();
        assert_eq!(active().await, Some(false));
        let ssh = rows_now().await.into_iter().find(|x| x.id == "service:ssh").expect("ssh service listed offline");
        delete(ssh.number, Some(&ssh.id)).await.unwrap();
        assert!(enable(true).await.unwrap_err().contains("SSH (port 22)"));
        rule(FwAction::Allow, "22", FwProto::Tcp, None, Some("ssh")).await.unwrap();
        enable(true).await.unwrap();
        assert_eq!(active().await, Some(true));
        assert!(words(&sh("firewall-cmd", &["--zone=public", "--list-ports"]).await).contains(&"22/tcp".to_string()));
        // put the container back
        let p22 = rows_now().await.into_iter().find(|x| x.id == "port:22/tcp").unwrap();
        cmd("firewall-cmd").args(["--permanent", "--zone=public", "--add-service=ssh"]).ok().await.unwrap();
        cmd("firewall-cmd").args(["--zone=public", "--add-service=ssh"]).ok().await.unwrap();
        let p22 = rows_now().await.into_iter().find(|x| x.id == p22.id).unwrap();
        delete(p22.number, Some(&p22.id)).await.unwrap();
    }

    #[test]
    fn meta_file_shape() {
        let mut m = Meta::new();
        m.insert("block:203.0.113.99".into(), MetaEntry { comment: Some("neximus-bot".into()) });
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(s, r#"{"block:203.0.113.99":{"comment":"neximus-bot"}}"#);
        let back: Meta = serde_json::from_str(r#"{"port:80/tcp":{},"rich:x":{"comment":"a","tag":"ignored"}}"#).unwrap();
        assert_eq!(back["port:80/tcp"].comment, None);
        assert_eq!(meta_path(), "/var/lib/neximus/firewall-meta.json");
    }
}
