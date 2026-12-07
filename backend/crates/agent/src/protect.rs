//! Per-site protection files (F6) and the IP → country / crawler-range data behind them, also used by the traffic
//! analytics (F13). The nginx side is rendered by `cockpit_proto::protect`; here: files on disk, the country
//! union across sites, DB-IP Lite and crawler range downloads, and a cached in-memory country lookup.
use crate::cmd::cmd;
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::protect::{self as pr, GeoDb};
use cockpit_proto::security::WafSite;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const DBIP_MAX_GZ: usize = 80 * 1024 * 1024;
const DBIP_MAX_CSV: u64 = 600 * 1024 * 1024;
const RANGES_MAX: usize = 4 * 1024 * 1024;
/// sanity floor for a complete DB-IP Lite country file
const MIN_V4: usize = 50_000;
const MIN_V6: usize = 10_000;
const MIN_COUNTRIES: usize = 200;

/// Countries used by each site's rules, and the countries currently written to the geo files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SitesState {
    #[serde(default)]
    pub sites: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub included: Vec<String>,
}

impl SitesState {
    pub fn union(&self) -> BTreeSet<String> {
        self.sites.values().flatten().cloned().collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub source_month: String,
    #[serde(default)]
    pub ranges_v4: usize,
    #[serde(default)]
    pub ranges_v6: usize,
    #[serde(default)]
    pub countries: usize,
    #[serde(default)]
    pub search_updated_at: i64,
    #[serde(default)]
    pub search_prefixes: usize,
}

fn load_state() -> SitesState {
    std::fs::read(pr::SITES_STATE).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn load_meta() -> Meta {
    std::fs::read(pr::META_FILE).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_meta(m: &Meta) -> R<()> {
    let b = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    fsx::write_atomic(Path::new(pr::META_FILE), &b, 0o644, None).map_err(|e| format!("{}: {e}", pr::META_FILE))
}

pub fn db_available() -> bool {
    Path::new(pr::DBIP_FILE).exists() && load_meta().ranges_v4 > 0
}

fn search_loaded() -> bool {
    load_meta().search_prefixes > 0 && Path::new(pr::GEO_SEARCH).exists()
}

/// Addresses in `ip -o addr show` output.
pub fn parse_ip_addr(out: &str) -> Vec<IpAddr> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut it = line.split_whitespace();
        while let Some(t) = it.next() {
            if t == "inet" || t == "inet6" {
                if let Some(a) = it.next().and_then(|a| a.split('/').next()).and_then(|a| a.parse().ok()) {
                    v.push(a);
                }
            }
        }
    }
    v
}

async fn own_ips() -> Vec<IpAddr> {
    let out = cmd("ip").args(["-o", "addr", "show"]).output().await.map(|o| o.stdout).unwrap_or_default();
    parse_ip_addr(&out)
}

fn read_db() -> R<GeoDb> {
    let f = std::fs::File::open(pr::DBIP_FILE).map_err(|e| format!("{}: {e}", pr::DBIP_FILE))?;
    let mut text = String::new();
    flate2::read::GzDecoder::new(f).take(DBIP_MAX_CSV).read_to_string(&mut text).map_err(|e| format!("DB-IP data: {e}"))?;
    GeoDb::parse(&text)
}

static CACHE: Mutex<Option<(SystemTime, Arc<GeoDb>)>> = Mutex::new(None);

/// The parsed DB-IP data (cached; reloaded when the file changes). None when not downloaded.
pub fn geo_db() -> Option<Arc<GeoDb>> {
    let mtime = std::fs::metadata(pr::DBIP_FILE).and_then(|m| m.modified()).ok()?;
    let mut c = CACHE.lock().ok()?;
    if let Some((t, db)) = c.as_ref() {
        if *t == mtime {
            return Some(db.clone());
        }
    }
    let db = Arc::new(read_db().ok()?);
    *c = Some((mtime, db.clone()));
    Some(db)
}

fn changed(path: &str, content: &str) -> Option<(PathBuf, Option<String>)> {
    let cur = std::fs::read_to_string(path).ok();
    (cur.as_deref() != Some(content)).then(|| (PathBuf::from(path), Some(content.to_string())))
}

/// 07-protect.conf for this server: without the variables_hash sizes when nginx.conf already sets them (a
/// duplicate directive would make nginx refuse the configuration).
pub fn global_for(search: bool, nginx_conf: &str) -> String {
    let g = pr::global_file(search);
    if nginx_conf.lines().any(|l| l.trim_start().starts_with("variables_hash_")) {
        g.lines().filter(|l| !l.starts_with("variables_hash_") && !l.contains("room for the per-site")).map(|l| format!("{l}\n")).collect()
    } else {
        g
    }
}

fn global_here(search: bool) -> String {
    global_for(search, &std::fs::read_to_string("/etc/nginx/nginx.conf").unwrap_or_default())
}

/// Shared files (07-protect.conf, self/search/country geo files) that are missing or out of date. When `state` is
/// given, the country files are regenerated if its union differs from what was written last.
async fn global_changes(state: Option<&mut SitesState>) -> R<Vec<(PathBuf, Option<String>)>> {
    let mut out = Vec::new();
    out.extend(changed(pr::GLOBAL_FILE, &global_here(search_loaded())));
    out.extend(changed(pr::GEO_SELF, &pr::self_file(&own_ips().await)));
    if !Path::new(pr::GEO_SEARCH).exists() {
        out.push((PathBuf::from(pr::GEO_SEARCH), Some(pr::search_file(&[]))));
    }
    let empty = format!("{}\n", cockpit_proto::render::MARK);
    let missing = !Path::new(pr::GEO_V4).exists() || !Path::new(pr::GEO_V6).exists();
    match state {
        Some(st) => {
            let union = st.union();
            let included: BTreeSet<String> = st.included.iter().cloned().collect();
            if union != included || missing {
                if union.is_empty() {
                    out.push((PathBuf::from(pr::GEO_V4), Some(empty.clone())));
                    out.push((PathBuf::from(pr::GEO_V6), Some(empty)));
                } else {
                    let db = geo_db().ok_or("The country database is not downloaded yet (Security → Protection → Update country data).")?;
                    let (v4, v6) = pr::country_files(&db, &union);
                    out.push((PathBuf::from(pr::GEO_V4), Some(v4)));
                    out.push((PathBuf::from(pr::GEO_V6), Some(v6)));
                }
                st.included = union.into_iter().collect();
            }
            let b = serde_json::to_string_pretty(st).map_err(|e| e.to_string())?;
            out.extend(changed(pr::SITES_STATE, &b));
        }
        None if missing => {
            out.push((PathBuf::from(pr::GEO_V4), Some(empty.clone())));
            out.push((PathBuf::from(pr::GEO_V6), Some(empty)));
        }
        None => {}
    }
    Ok(out)
}

/// Shared files every site/proxy config relies on (log format, bot/country/trusted maps, geo includes, the WAF
/// globals) that are missing on disk and not part of `changes`: added by `nginx_apply` before each test, so a
/// config written before the first site apply / geo download (bootstrap, a fresh install, a restore) is valid.
/// Placeholders only: the real data replaces them at the next site change or country data download.
pub fn missing_globals(changes: &[(PathBuf, Option<String>)]) -> Vec<(PathBuf, Option<String>)> {
    let pending = |p: &str| changes.iter().any(|(c, _)| c == Path::new(p));
    let mut out: Vec<(PathBuf, Option<String>)> = crate::security::global_defaults_if_missing().into_iter().filter(|(p, _)| !changes.iter().any(|(c, _)| c == p)).collect();
    let empty = format!("{}\n", cockpit_proto::render::MARK);
    for (path, content) in [
        (pr::GLOBAL_FILE, global_here(search_loaded())),
        (pr::GEO_SELF, pr::self_file(&[])),
        (pr::GEO_SEARCH, pr::search_file(&[])),
        (pr::GEO_V4, empty.clone()),
        (pr::GEO_V6, empty.clone()),
    ] {
        if !pending(path) && !Path::new(path).exists() {
            out.push((PathBuf::from(path), Some(content)));
        }
    }
    out
}

/// Write a site's htpasswd files (0640 root:<web group>) and remove stale ones.
async fn write_htpasswd(name: &str, waf: Option<&WafSite>) -> R<()> {
    let dir = Path::new(pr::HTPASSWD_DIR).join(name);
    let files = waf.map(|w| pr::htpasswd_files(name, &w.protection)).unwrap_or_default();
    if files.is_empty() {
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        return Ok(());
    }
    let web_user = web::detect_ctx().await.web_user;
    let gid = sys::group_gid(&web_user).unwrap_or(0);
    fsx::ensure_dir(Path::new(pr::HTPASSWD_DIR), 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    fsx::ensure_dir(&dir, 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    let keep: BTreeSet<PathBuf> = files.iter().map(|(p, _)| PathBuf::from(p)).collect();
    for (p, c) in &files {
        fsx::write_atomic(Path::new(p), c.as_bytes(), 0o640, Some((0, gid))).map_err(|e| format!("{p}: {e}"))?;
    }
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if !keep.contains(&e.path()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

/// Files of one site's protection to apply with its config (called under `web::LOCK`).
pub async fn site_changes(name: &str, waf: &WafSite, enabled: bool) -> R<Vec<(PathBuf, Option<String>)>> {
    let p = &waf.protection;
    if enabled && p.uses_countries() && !db_available() {
        return Err("Country rules need the country database, which is not downloaded yet: an administrator can download it under Security → Protection.".into());
    }
    let mut st = load_state();
    if enabled && p.uses_countries() {
        let mut l = p.countries.list.clone();
        l.sort();
        l.dedup();
        st.sites.insert(name.to_string(), l);
    } else {
        st.sites.remove(name);
    }
    let mut out = global_changes(Some(&mut st)).await?;
    // the site's maps now live in its own config file: drop the separate file of older builds
    if Path::new(&pr::site_file_path(name)).exists() {
        out.push((PathBuf::from(pr::site_file_path(name)), None));
    }
    write_htpasswd(name, enabled.then_some(waf)).await?;
    Ok(out)
}

/// Files to remove with a site or proxy (its rules leave the country union at the next change).
pub fn removal_changes(name: &str) -> Vec<(PathBuf, Option<String>)> {
    let _ = std::fs::remove_dir_all(Path::new(pr::HTPASSWD_DIR).join(name));
    let mut st = load_state();
    let mut out = vec![(PathBuf::from(pr::site_file_path(name)), None)];
    if st.sites.remove(name).is_some() {
        if let Ok(b) = serde_json::to_string_pretty(&st) {
            out.push((PathBuf::from(pr::SITES_STATE), Some(b)));
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------ downloads

fn client() -> R<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("NeximusCockpit-Agent")
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch(c: &reqwest::Client, url: &str, max: usize) -> R<Vec<u8>> {
    let r = c.get(url).send().await.map_err(|e| format!("{url}: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("{url}: HTTP {}", r.status().as_u16()));
    }
    if r.content_length().is_some_and(|l| l as usize > max) {
        return Err(format!("{url}: larger than {} MB", max / 1024 / 1024));
    }
    let b = r.bytes().await.map_err(|e| format!("{url}: {e}"))?;
    if b.len() > max {
        return Err(format!("{url}: larger than {} MB", max / 1024 / 1024));
    }
    Ok(b.to_vec())
}

/// (year, month) of a unix day number (UTC).
fn civil(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m)
}

/// "YYYY-MM" of this month and the previous one (DB-IP publishes at the start of a month).
pub fn months(now: i64) -> [String; 2] {
    let (y, m) = civil(now.div_euclid(86_400));
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

fn check_db(db: &GeoDb) -> R<()> {
    let n = db.countries().len();
    if db.v4.len() < MIN_V4 || db.v6.len() < MIN_V6 || n < MIN_COUNTRIES {
        return Err(format!("DB-IP data looks incomplete ({} IPv4 ranges, {} IPv6 ranges, {n} countries); kept the previous data.", db.v4.len(), db.v6.len()));
    }
    Ok(())
}

pub async fn geo_update(log: &Log) -> R<Value> {
    let c = client()?;
    let mut meta = load_meta();
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut got = None;
    for ym in months(now) {
        let url = format!("https://download.db-ip.com/free/dbip-country-lite-{ym}.csv.gz");
        log.line(format!("Downloading {url}"));
        match fetch(&c, &url, DBIP_MAX_GZ).await {
            Ok(b) => {
                got = Some((ym, b));
                break;
            }
            Err(e) => log.line(format!("  {e}")),
        }
    }
    let mut errors = Vec::new();
    match got {
        Some((ym, gz)) => {
            let parsed = tokio::task::spawn_blocking(move || -> R<(GeoDb, Vec<u8>)> {
                let mut text = String::new();
                flate2::read::GzDecoder::new(&gz[..]).take(DBIP_MAX_CSV).read_to_string(&mut text).map_err(|e| format!("DB-IP data: {e}"))?;
                let db = GeoDb::parse(&text)?;
                check_db(&db)?;
                Ok((db, gz))
            })
            .await
            .map_err(|e| e.to_string())?;
            match parsed {
                Ok((db, gz)) => {
                    fsx::write_atomic(Path::new(pr::DBIP_FILE), &gz, 0o644, None).map_err(|e| format!("{}: {e}", pr::DBIP_FILE))?;
                    meta.updated_at = now;
                    meta.source_month = ym.clone();
                    meta.ranges_v4 = db.v4.len();
                    meta.ranges_v6 = db.v6.len();
                    meta.countries = db.countries().len();
                    log.line(format!("DB-IP {ym}: {} IPv4 and {} IPv6 ranges, {} countries", meta.ranges_v4, meta.ranges_v6, meta.countries));
                }
                Err(e) => {
                    log.line(e.clone());
                    errors.push(e);
                }
            }
        }
        None => errors.push("DB-IP country data could not be downloaded; kept the previous data.".into()),
    }
    // crawler ranges: both lists or none (a half list would flag the other engine's crawlers as fake)
    let mut prefixes = Vec::new();
    let mut ok = true;
    for url in [pr::GOOGLE_RANGES_URL, pr::BING_RANGES_URL] {
        log.line(format!("Downloading {url}"));
        match fetch(&c, url, RANGES_MAX).await.and_then(|b| pr::parse_crawler_ranges(&String::from_utf8_lossy(&b))) {
            Ok(v) => {
                log.line(format!("  {} prefixes", v.len()));
                prefixes.extend(v);
            }
            Err(e) => {
                log.line(format!("  {e}"));
                errors.push(e);
                ok = false;
            }
        }
    }
    let _g = web::LOCK.lock().await;
    let mut changes = Vec::new();
    if ok {
        changes.push((PathBuf::from(pr::GEO_SEARCH), Some(pr::search_file(&prefixes))));
        meta.search_updated_at = now;
        meta.search_prefixes = prefixes.len();
    }
    save_meta(&meta)?;
    {
        let mut c = CACHE.lock().map_err(|e| e.to_string())?;
        *c = None;
    }
    let mut st = load_state();
    // regenerate the country files from the new data
    st.included.clear();
    let mut g = global_changes(Some(&mut st)).await?;
    // the search file just written must win over "missing → empty"
    g.retain(|(p, _)| p != Path::new(pr::GEO_SEARCH));
    changes.extend(g);
    if let Some(pos) = changes.iter().position(|(p, _)| p == Path::new(pr::GLOBAL_FILE)) {
        changes.remove(pos);
    }
    changes.push((PathBuf::from(pr::GLOBAL_FILE), Some(global_here(meta.search_prefixes > 0))));
    web::nginx_apply(changes).await?;
    Ok(json!({
        "source_month": meta.source_month,
        "ranges_v4": meta.ranges_v4,
        "ranges_v6": meta.ranges_v6,
        "countries": meta.countries,
        "search_prefixes": meta.search_prefixes,
        "countries_in_use": st.union(),
        "errors": errors,
    }))
}

pub fn geo_status() -> Value {
    let m = load_meta();
    let st = load_state();
    json!({
        "available": db_available(),
        "updated_at": (m.updated_at > 0).then_some(m.updated_at),
        "source_month": (!m.source_month.is_empty()).then_some(m.source_month),
        "ranges_v4": m.ranges_v4,
        "ranges_v6": m.ranges_v6,
        "countries": m.countries,
        "countries_in_use": st.union(),
        "search_ranges": (m.search_prefixes > 0).then(|| json!({"updated_at": m.search_updated_at, "prefixes": m.search_prefixes})),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_addr_output() {
        let out = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n2: eth0    inet 203.0.113.10/24 brd 76.13.194.255 scope global eth0\n2: eth0    inet6 2a02:4780::1/64 scope global\n";
        let v = parse_ip_addr(out);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1], "203.0.113.10".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn month_names() {
        // 2026-12-06
        assert_eq!(months(sys::unix_time(2026, 12, 6, 10, 0, 0)), ["2026-12".to_string(), "2026-11".to_string()]);
        assert_eq!(months(sys::unix_time(2027, 1, 1, 0, 0, 0)), ["2027-01".to_string(), "2026-12".to_string()]);
    }

    #[test]
    fn state_union() {
        let mut st = SitesState::default();
        st.sites.insert("a".into(), vec!["CN".into(), "RU".into()]);
        st.sites.insert("b".into(), vec!["ID".into(), "CN".into()]);
        assert_eq!(st.union().into_iter().collect::<Vec<_>>(), vec!["CN", "ID", "RU"]);
        let back: SitesState = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
    }

    #[test]
    fn db_sanity() {
        let db = GeoDb::parse("1.0.0.0,1.0.0.255,AU\n").unwrap();
        assert!(check_db(&db).is_err());
    }

    #[test]
    fn hash_sizes_not_duplicated() {
        assert!(global_for(true, "http {\n  include x;\n}").contains("variables_hash_max_size 4096;"));
        let g = global_for(true, "http {\n    variables_hash_max_size 2048;\n}");
        assert!(!g.contains("variables_hash"));
        assert!(g.contains("log_format cockpit_access"));
    }

    #[test]
    fn globals_guard() {
        if Path::new(pr::GLOBAL_FILE).exists() {
            return; // a real server: nothing is missing
        }
        let g = missing_globals(&[]);
        let paths: Vec<&Path> = g.iter().map(|(p, _)| p.as_path()).collect();
        for p in [pr::GLOBAL_FILE, pr::GEO_SELF, pr::GEO_SEARCH, pr::GEO_V4, pr::GEO_V6] {
            assert!(paths.contains(&Path::new(p)), "{p}");
        }
        assert!(g.iter().any(|(p, _)| p.ends_with("10-waf.conf")), "the WAF globals 07-protect.conf relies on");
        let own = g.iter().find(|(p, _)| p == Path::new(pr::GLOBAL_FILE)).unwrap().1.clone().unwrap();
        assert!(own.contains("log_format cockpit_access"));
        // a change that already writes a global file is not duplicated
        let g2 = missing_globals(&[(PathBuf::from(pr::GLOBAL_FILE), Some("x".into()))]);
        assert!(!g2.iter().any(|(p, _)| p == Path::new(pr::GLOBAL_FILE)));
    }
}
