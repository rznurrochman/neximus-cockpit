//! Traffic statistics from the nginx access logs of every site and proxy (/var/log/nginx/cockpit/<name>.access.log,
//! "combined" format). Each call reads what was appended since the previous one: offsets (with the file's inode, so
//! a rotation is noticed) are kept in /var/lib/neximus/traffic-offsets.json. When a log was rotated, the rest of the
//! old file (now `<name>.access.log.1`) is read first. A line without its trailing newline is left for next time.
//!
//! F13: lines may carry `$request_time` after the user agent (log format `cockpit_access`); old lines without it
//! still parse. Per minute: bots and response times; per call: referrer hosts, countries (DB-IP), bots, methods,
//! extensions, and today's unique visitors as `sha256(daily salt ‖ ip)` (16 hex chars; the salt never leaves the
//! agent and is replaced every UTC day, so hashes of different days cannot be linked).
use crate::sys::{self, R};
use cockpit_proto::protect::{self as pr, GeoDb};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const LOG_DIR: &str = cockpit_proto::render::LOG_DIR;
pub const STATE_FILE: &str = "/var/lib/neximus/traffic-offsets.json";
/// Most bytes read from one file per call (the rest waits for the next call).
pub const MAX_READ: u64 = 50 * 1024 * 1024;
/// Entries kept per counts map in the answer.
pub const TOP: usize = 200;
const SUFFIX: &str = ".access.log";
pub const SALT_FILE: &str = "/var/lib/neximus/traffic-salt";
/// Response-time samples kept per site and minute (for the p95).
const RT_SAMPLES: usize = 5000;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Offset {
    pub inode: u64,
    pub offset: u64,
}

pub type State = HashMap<String, Offset>;

/// One parsed line of the combined format.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub ip: String,
    pub time: i64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub bytes: u64,
    pub referer: String,
    pub ua: String,
    /// `$request_time` in seconds (new log format only)
    pub rt: Option<f64>,
}

/// What `add` needs beyond the line: the country data and today's salt (both optional).
#[derive(Default)]
pub struct Ctx {
    pub geo: Option<std::sync::Arc<GeoDb>>,
    /// (UTC day "YYYY-MM-DD", salt)
    pub salt: Option<(String, Vec<u8>)>,
}

/// Response times of one minute.
#[derive(Debug, Default, Clone)]
pub struct Rt {
    pub count: u64,
    pub sum_ms: u64,
    pub samples: Vec<u32>,
}

impl Rt {
    pub fn p95(&self) -> Option<u32> {
        if self.samples.is_empty() {
            return None;
        }
        let mut v = self.samples.clone();
        v.sort_unstable();
        let idx = ((v.len() as f64) * 0.95).ceil() as usize;
        v.get(idx.saturating_sub(1).min(v.len() - 1)).copied()
    }
}

/// "YYYY-MM-DD" (UTC) of unix seconds.
pub fn utc_day(t: i64) -> String {
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn visitor_hash(salt: &[u8], ip: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(salt);
    h.update(ip.as_bytes());
    hex::encode(&h.finalize()[..8])
}

/// Per-site totals of one call.
#[derive(Debug, Default)]
pub struct SiteStats {
    /// minute → [requests, bytes, 2xx, 3xx, 4xx, 5xx, bots]
    pub minutes: BTreeMap<i64, [u64; 7]>,
    pub rt: BTreeMap<i64, Rt>,
    pub paths: HashMap<String, u64>,
    pub ips: HashMap<String, u64>,
    pub statuses: HashMap<String, u64>,
    pub user_agents: HashMap<String, u64>,
    pub referrers: HashMap<String, u64>,
    pub countries: HashMap<String, u64>,
    pub bots: HashMap<String, u64>,
    pub methods: HashMap<String, u64>,
    pub exts: HashMap<String, u64>,
    /// day → visitor hashes seen in this call
    pub uniques: BTreeMap<String, BTreeSet<String>>,
    pub skipped: u64,
}

impl SiteStats {
    pub fn add_with(&mut self, h: &Hit, ctx: &Ctx) {
        let minute = h.time - h.time.rem_euclid(60);
        let bot = pr::classify_ua(&h.ua);
        let m = self.minutes.entry(minute).or_insert([0; 7]);
        m[0] += 1;
        if bot.is_some() {
            m[6] += 1;
        }
        m[1] += h.bytes;
        match h.status {
            200..=299 => m[2] += 1,
            300..=399 => m[3] += 1,
            400..=499 => m[4] += 1,
            500..=599 => m[5] += 1,
            _ => {}
        }
        *self.paths.entry(clip(h.path.split('?').next().unwrap_or(""), 200)).or_default() += 1;
        *self.ips.entry(h.ip.clone()).or_default() += 1;
        *self.statuses.entry(h.status.to_string()).or_default() += 1;
        *self.user_agents.entry(clip(&h.ua, 200)).or_default() += 1;
        if let Some(t) = h.rt {
            let ms = (t * 1000.0).round().clamp(0.0, u32::MAX as f64) as u32;
            let r = self.rt.entry(minute).or_default();
            r.count += 1;
            r.sum_ms += u64::from(ms);
            if r.samples.len() < RT_SAMPLES {
                r.samples.push(ms);
            }
        }
        let host = pr::referer_host(&h.referer);
        if !host.is_empty() {
            *self.referrers.entry(host).or_default() += 1;
        }
        if let (Some(db), Ok(ip)) = (&ctx.geo, h.ip.parse::<std::net::IpAddr>()) {
            *self.countries.entry(db.lookup(ip).unwrap_or_else(|| "XX".into())).or_default() += 1;
        }
        if let Some((cat, name)) = bot {
            *self.bots.entry(format!("{cat}:{name}")).or_default() += 1;
        }
        let method = if !h.method.is_empty() && h.method.len() <= 10 && h.method.chars().all(|c| c.is_ascii_uppercase()) { h.method.clone() } else { "OTHER".into() };
        *self.methods.entry(method).or_default() += 1;
        *self.exts.entry(pr::path_ext(&h.path)).or_default() += 1;
        if let Some((day, salt)) = &ctx.salt {
            if utc_day(h.time) == *day {
                self.uniques.entry(day.clone()).or_default().insert(visitor_hash(salt, &h.ip));
            }
        }
    }

    #[cfg(test)]
    pub fn add_text(&mut self, text: &str) {
        self.add_text_with(text, &Ctx::default());
    }

    pub fn add_text_with(&mut self, text: &str, ctx: &Ctx) {
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match parse_line(line) {
                Some(h) => self.add_with(&h, ctx),
                None => self.skipped += 1,
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.minutes.is_empty() && self.skipped == 0
    }

    pub fn to_json(&self) -> Value {
        let minutes: Vec<Value> = self
            .minutes
            .iter()
            .map(|(t, c)| {
                let rt = self.rt.get(t);
                json!({"t": t, "requests": c[0], "bytes": c[1], "s2xx": c[2], "s3xx": c[3], "s4xx": c[4], "s5xx": c[5], "bots": c[6],
                    "rt_count": rt.map(|r| r.count).unwrap_or(0), "rt_sum_ms": rt.map(|r| r.sum_ms).unwrap_or(0), "rt_p95_ms": rt.and_then(|r| r.p95())})
            })
            .collect();
        json!({
            "minutes": minutes,
            "paths": top(&self.paths),
            "ips": top(&self.ips),
            "statuses": top(&self.statuses),
            "user_agents": top(&self.user_agents),
            "referrers": top(&self.referrers),
            "countries": top(&self.countries),
            "bots": top(&self.bots),
            "methods": top(&self.methods),
            "exts": top(&self.exts),
            "uniques": self.uniques,
            "skipped": self.skipped,
        })
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect()
    }
}

/// The `TOP` biggest counts as a JSON object.
fn top(m: &HashMap<String, u64>) -> Value {
    let mut v: Vec<(&String, &u64)> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let mut out = Map::new();
    for (k, c) in v.into_iter().take(TOP) {
        out.insert(k.clone(), json!(c));
    }
    Value::Object(out)
}

/// A field between double quotes starting at `s[0] == '"'`; handles `\"` and `\\`. (field, rest after the quote)
fn quoted(s: &str) -> Option<(String, &str)> {
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut out = String::new();
    let mut esc = false;
    for (i, c) in chars {
        if esc {
            out.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            return Some((out, &s[i + 1..]));
        } else {
            out.push(c);
        }
    }
    None
}

/// "04/Dec/2026:21:34:56 +0700" → unix seconds
pub fn parse_time(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (stamp, zone) = s.split_once(' ').unwrap_or((s, "+0000"));
    let mut it = stamp.splitn(4, [':', '/']);
    let d: i64 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let mo = MONTHS.iter().position(|m| *m == mon)? as i64 + 1;
    let y: i64 = it.next()?.parse().ok()?;
    let hms: Vec<i64> = it.next()?.split(':').filter_map(|x| x.parse().ok()).collect();
    if hms.len() != 3 {
        return None;
    }
    let local = sys::unix_time(y, mo, d, hms[0], hms[1], hms[2]);
    let z = zone.trim();
    if z.len() != 5 {
        return Some(local);
    }
    let sign = if z.starts_with('-') { -1 } else { 1 };
    let hh: i64 = z[1..3].parse().ok()?;
    let mm: i64 = z[3..5].parse().ok()?;
    Some(local - sign * (hh * 3600 + mm * 60))
}

/// `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
/// optionally followed by ` $request_time` (log format `cockpit_access`).
pub fn parse_line(line: &str) -> Option<Hit> {
    let (ip, rest) = line.split_once(' ')?;
    if ip.is_empty() {
        return None;
    }
    let open = rest.find('[')?;
    let close = rest[open..].find(']')? + open;
    let time = parse_time(&rest[open + 1..close])?;
    let rest = rest[close + 1..].trim_start();
    let (request, rest) = quoted(rest)?;
    let mut f = rest.split_whitespace();
    let status: u16 = f.next()?.parse().ok()?;
    let bytes: u64 = f.next()?.parse().unwrap_or(0);
    let rest = rest.trim_start();
    // skip "status bytes "
    let after_nums = rest.splitn(3, ' ').nth(2).unwrap_or("").trim_start();
    let (referer, rest) = quoted(after_nums).unwrap_or((String::new(), ""));
    let (ua, rest) = quoted(rest.trim_start()).unwrap_or((String::new(), ""));
    let rt = rest.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()).filter(|x| x.is_finite() && *x >= 0.0);
    let mut r = request.splitn(3, ' ');
    let method = r.next().unwrap_or("").to_string();
    let path = r.next().unwrap_or("").to_string();
    Some(Hit { ip: ip.to_string(), time, method, path, status, bytes, referer, ua, rt })
}

/// The complete lines of `f` from `from` (at most `MAX_READ` bytes); (text, new offset).
fn read_from(path: &Path, from: u64, len: u64) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let want = len.saturating_sub(from).min(MAX_READ);
    if want == 0 {
        return Ok((String::new(), from));
    }
    f.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::with_capacity(want as usize);
    f.take(want).read_to_end(&mut buf)?;
    let Some(last_nl) = buf.iter().rposition(|b| *b == b'\n') else { return Ok((String::new(), from)) };
    buf.truncate(last_nl + 1);
    let consumed = buf.len() as u64;
    Ok((String::from_utf8_lossy(&buf).into_owned(), from + consumed))
}

/// Read one site's log(s) according to `prev`; (text, new offset record).
pub fn read_log(path: &Path, prev: Option<&Offset>) -> std::io::Result<(String, Offset)> {
    let meta = std::fs::metadata(path)?;
    let (inode, len) = (meta.ino(), meta.len());
    let mut text = String::new();
    let start = match prev {
        Some(p) if p.inode == inode && p.offset <= len => p.offset,
        Some(p) => {
            // rotated: finish the old file when it is still there as .1
            let old = PathBuf::from(format!("{}.1", path.display()));
            if let Ok(m) = std::fs::metadata(&old) {
                if m.ino() == p.inode && p.offset <= m.len() {
                    if let Ok((t, _)) = read_from(&old, p.offset, m.len()) {
                        text = t;
                    }
                }
            }
            0
        }
        // first time: skip the history (a big old log would arrive as one huge minute burst)
        None => len,
    };
    let (t, offset) = read_from(path, start, len)?;
    text.push_str(&t);
    Ok((text, Offset { inode, offset }))
}

/// Collect every `<name>.access.log` in `dir`, updating `state`. Returns {name: SiteStats}.
#[cfg(test)]
pub fn collect_dir(dir: &Path, state: &mut State) -> BTreeMap<String, SiteStats> {
    collect_dir_with(dir, state, &Ctx::default())
}

pub fn collect_dir_with(dir: &Path, state: &mut State, ctx: &Ctx) -> BTreeMap<String, SiteStats> {
    let mut out = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    let mut seen = Vec::new();
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().into_owned();
        let Some(site) = fname.strip_suffix(SUFFIX) else { continue };
        if site.is_empty() || !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = e.path();
        let key = path.to_string_lossy().into_owned();
        seen.push(key.clone());
        let Ok((text, off)) = read_log(&path, state.get(&key)) else { continue };
        state.insert(key, off);
        let mut s = SiteStats::default();
        s.add_text_with(&text, ctx);
        if !s.is_empty() {
            out.insert(site.to_string(), s);
        }
    }
    // forget removed sites
    state.retain(|k, _| seen.contains(k));
    out
}

pub fn load_state(path: &Path) -> State {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_state(path: &Path, s: &State) -> R<()> {
    let text = serde_json::to_vec(s).map_err(|e| e.to_string())?;
    crate::fsx::write_atomic(path, &text, 0o600, None).map_err(|e| format!("{}: {e}", path.display()))
}

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Serialize, Deserialize)]
struct Salt {
    day: String,
    salt: String,
}

/// Today's salt (a new random one every UTC day; yesterday's is overwritten).
pub fn daily_salt(path: &Path, today: &str) -> R<Vec<u8>> {
    if let Some(s) = std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<Salt>(&b).ok()) {
        if s.day == today {
            if let Ok(b) = hex::decode(&s.salt) {
                return Ok(b);
            }
        }
    }
    let mut b = vec![0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("/dev/urandom: {e}"))?;
    let text = serde_json::to_vec(&Salt { day: today.to_string(), salt: hex::encode(&b) }).map_err(|e| e.to_string())?;
    crate::fsx::write_atomic(path, &text, 0o600, None).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(b)
}

pub async fn collect() -> R<Value> {
    let _g = LOCK.lock().await;
    tokio::task::spawn_blocking(|| {
        let state_path = Path::new(STATE_FILE);
        let mut state = load_state(state_path);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let today = utc_day(now);
        let ctx = Ctx { geo: crate::protect::geo_db(), salt: daily_salt(Path::new(SALT_FILE), &today).ok().map(|s| (today, s)) };
        let stats = collect_dir_with(Path::new(LOG_DIR), &mut state, &ctx);
        save_state(state_path, &state)?;
        let mut sites = Map::new();
        for (name, s) in &stats {
            sites.insert(name.clone(), s.to_json());
        }
        Ok(json!({ "sites": sites }))
    })
    .await
    .map_err(|e| format!("internal error: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const L1: &str = r#"203.0.113.7 - - [04/Dec/2026:21:34:56 +0700] "GET /index.php?p=1 HTTP/1.1" 200 5120 "https://ref.example/" "Mozilla/5.0 (X11; Linux) \"quoted\"""#;
    const L2: &str = r#"2001:db8::1 - bob [04/Dec/2026:21:34:59 +0700] "POST /api/login HTTP/2.0" 401 31 "-" "curl/8.5.0""#;
    const L3: &str = r#"198.51.100.2 - - [04/Dec/2026:21:35:01 +0700] "\x16\x03\x01" 400 157 "-" "-""#;

    #[test]
    fn parses_lines() {
        let h = parse_line(L1).unwrap();
        assert_eq!(h.ip, "203.0.113.7");
        assert_eq!(h.method, "GET");
        assert_eq!(h.path, "/index.php?p=1");
        assert_eq!(h.status, 200);
        assert_eq!(h.bytes, 5120);
        assert_eq!(h.ua, "Mozilla/5.0 (X11; Linux) \"quoted\"");
        // 21:34:56 +0700 = 14:34:56 UTC
        assert_eq!(h.time, sys::unix_time(2026, 12, 4, 14, 34, 56));
        let h2 = parse_line(L2).unwrap();
        assert_eq!(h2.ip, "2001:db8::1");
        assert_eq!(h2.status, 401);
        assert_eq!(h2.ua, "curl/8.5.0");
        let h3 = parse_line(L3).unwrap();
        assert_eq!(h3.status, 400);
        assert!(parse_line("garbage line").is_none());
    }

    #[test]
    fn aggregates() {
        let mut s = SiteStats::default();
        s.add_text(&format!("{L1}\n{L2}\n{L3}\nnot a log line\n"));
        assert_eq!(s.skipped, 1);
        let j = s.to_json();
        let m = j["minutes"].as_array().unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[0]["requests"], 2);
        assert_eq!(m[0]["s2xx"], 1);
        assert_eq!(m[0]["s4xx"], 1);
        assert_eq!(m[0]["bytes"], 5151);
        assert_eq!(m[1]["s4xx"], 1);
        assert_eq!(j["paths"]["/index.php"], 1);
        assert_eq!(j["statuses"]["401"], 1);
    }

    #[test]
    fn offsets_and_rotation() {
        let dir = crate::testutil::tempdir("traffic");
        let log = dir.join("blog.access.log");
        std::fs::write(&log, format!("{L1}\n")).unwrap();
        let mut state = State::new();
        // first sight: history skipped
        assert!(collect_dir(&dir, &mut state).is_empty());
        // appended: a full line and a partial one
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        write!(f, "{L2}\n{}", &L3[..20]).unwrap();
        drop(f);
        let r = collect_dir(&dir, &mut state);
        assert_eq!(r["blog"].minutes.values().map(|c| c[0]).sum::<u64>(), 1);
        // the rest of the partial line arrives
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        writeln!(f, "{}", &L3[20..]).unwrap();
        drop(f);
        let r = collect_dir(&dir, &mut state);
        assert_eq!(r["blog"].statuses.get("400"), Some(&1));
        // one more line, then rotation: .1 keeps the unread line, the new file has another
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        writeln!(f, "{L1}").unwrap();
        drop(f);
        std::fs::rename(&log, dir.join("blog.access.log.1")).unwrap();
        std::fs::write(&log, format!("{L2}\n")).unwrap();
        let r = collect_dir(&dir, &mut state);
        let total: u64 = r["blog"].minutes.values().map(|c| c[0]).sum();
        assert_eq!(total, 2, "rest of the rotated file + the new file");
        // nothing new
        assert!(collect_dir(&dir, &mut state).is_empty());
        // truncated in place (copytruncate): the size drops below the offset, so reading starts again from 0
        std::fs::write(&log, "").unwrap();
        assert!(collect_dir(&dir, &mut state).is_empty());
        std::fs::write(&log, format!("{L1}\n")).unwrap();
        let r = collect_dir(&dir, &mut state);
        assert_eq!(r["blog"].minutes.values().map(|c| c[0]).sum::<u64>(), 1);
        // state survives a save/load
        let sp = dir.join("state.json");
        save_state(&sp, &state).unwrap();
        assert_eq!(load_state(&sp), state);
    }

    #[test]
    fn new_format_and_analytics() {
        let line = r#"203.0.113.7 - - [04/Dec/2026:21:34:56 +0700] "GET /img/a.PNG HTTP/1.1" 200 10 "https://www.google.com/search?q=x" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" 0.250"#;
        let h = parse_line(line).unwrap();
        assert_eq!(h.rt, Some(0.25));
        assert_eq!(h.referer, "https://www.google.com/search?q=x");
        assert_eq!(parse_line(L1).unwrap().rt, None, "old lines have no response time");
        let geo = GeoDb::parse("203.0.113.0,203.0.113.255,ID\n").unwrap();
        let ctx = Ctx { geo: Some(std::sync::Arc::new(geo)), salt: Some(("2026-12-04".into(), vec![7; 32])) };
        let mut s = SiteStats::default();
        s.add_text_with(&format!("{line}\n{L1}\n{L2}\n"), &ctx);
        let j = s.to_json();
        let m = &j["minutes"][0];
        assert_eq!(m["requests"], 3);
        assert_eq!(m["bots"], 2, "Googlebot and curl");
        assert_eq!(m["rt_count"], 1);
        assert_eq!(m["rt_p95_ms"], 250);
        assert_eq!(j["referrers"]["www.google.com"], 1);
        assert_eq!(j["referrers"]["ref.example"], 1);
        assert_eq!(j["countries"]["ID"], 2);
        assert_eq!(j["countries"]["XX"], 1);
        assert_eq!(j["bots"]["search:Googlebot"], 1);
        assert_eq!(j["bots"]["tool:curl"], 1);
        assert_eq!(j["exts"]["png"], 1);
        assert_eq!(j["methods"]["POST"], 1);
        // 203.0.113.7 twice, the IPv6 visitor once; all on 2026-12-04 (UTC)
        assert_eq!(j["uniques"]["2026-12-04"].as_array().unwrap().len(), 2);
        assert_eq!(visitor_hash(&[7; 32], "203.0.113.7").len(), 16);
        assert_ne!(visitor_hash(&[7; 32], "203.0.113.7"), visitor_hash(&[8; 32], "203.0.113.7"));
        // other days are not counted with today's salt
        let ctx2 = Ctx { geo: None, salt: Some(("2026-12-05".into(), vec![7; 32])) };
        let mut s2 = SiteStats::default();
        s2.add_text_with(line, &ctx2);
        assert!(s2.uniques.is_empty());
    }

    #[test]
    fn percentiles_days_salt() {
        let r = Rt { count: 100, sum_ms: 0, samples: (1..=100).collect() };
        assert_eq!(r.p95(), Some(95));
        assert_eq!(Rt::default().p95(), None);
        assert_eq!(Rt { count: 1, sum_ms: 5, samples: vec![5] }.p95(), Some(5));
        assert_eq!(utc_day(sys::unix_time(2026, 12, 4, 23, 59, 59)), "2026-12-04");
        assert_eq!(utc_day(sys::unix_time(2024, 2, 29, 0, 0, 0)), "2024-02-29");
        let dir = crate::testutil::tempdir("salt");
        let p = dir.join("salt");
        let a = daily_salt(&p, "2026-12-04").unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(daily_salt(&p, "2026-12-04").unwrap(), a, "same day: same salt");
        assert_ne!(daily_salt(&p, "2026-12-05").unwrap(), a, "new day: new salt");
    }
}
