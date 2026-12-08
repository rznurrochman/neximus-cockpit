//! Per-site protection (F6): countries, bots, per-path rate limits, hotlink protection and password-protected
//! paths, rendered as nginx maps/zones (`http/protect-<site>.conf`) plus a few lines in the site's server block.
//! Shared parts (bot lists, the IP → country maps, trusted sources, the `cockpit_access` log format) live in
//! `http/07-protect.conf`. Also: user-agent classification and DB-IP parsing used by the traffic analytics (F13).
//!
//! Never blocked: requests from the server itself and private networks (`geo/self.conf`), the global WAF
//! whitelist, and `/.well-known/acme-challenge/` (certificate renewals).
use crate::paths;
use crate::render::MARK;
use crate::validate::{self, V};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const GLOBAL_FILE: &str = "/etc/nginx/neximus/http/07-protect.conf";
pub const GEO_DIR: &str = "/etc/nginx/neximus/geo";
pub const GEO_V4: &str = "/etc/nginx/neximus/geo/country-v4.conf";
pub const GEO_V6: &str = "/etc/nginx/neximus/geo/country-v6.conf";
pub const GEO_SELF: &str = "/etc/nginx/neximus/geo/self.conf";
pub const GEO_SEARCH: &str = "/etc/nginx/neximus/geo/search-ips.conf";
pub const HTPASSWD_DIR: &str = "/etc/nginx/neximus/htpasswd";
/// Downloaded data (DB-IP Lite, crawler ranges, state).
pub const DATA_DIR: &str = "/var/lib/neximus/geo";
pub const DBIP_FILE: &str = "/var/lib/neximus/geo/dbip-country-lite.csv.gz";
pub const META_FILE: &str = "/var/lib/neximus/geo/meta.json";
pub const SITES_STATE: &str = "/var/lib/neximus/geo/site-countries.json";
pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";
pub const LOG_FORMAT: &str = "cockpit_access";

/// Known abusive crawlers and attack tools (case-insensitive substrings, regex-safe).
pub const BAD_BOTS: &[&str] = &[
    "mj12bot", "ahrefsbot", "semrushbot", "dotbot", "blexbot", "bytespider", "dataforseobot", "serpstatbot", "barkrowler", "megaindex",
    "awariobot", "seekportbot", "zoominfobot", "sqlmap", "nikto", "masscan", "zgrab", "nmap scripting engine", "nuclei", "wpscan",
    "dirbuster", "gobuster", "feroxbuster", "zmeu", "morfeus", "libwww-perl",
];
/// User agents that claim to be a search engine crawler with published IP ranges (Google, Bing).
pub const SEARCH_BOTS: &[&str] = &["googlebot", "google-inspectiontool", "bingbot"];
pub const HOTLINK_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "gif", "webp", "avif", "svg", "mp4", "webm", "mp3"];
pub const GOOGLE_RANGES_URL: &str = "https://developers.google.com/static/search/apis/ipranges/googlebot.json";
pub const BING_RANGES_URL: &str = "https://www.bing.com/toolbox/bingbot.json";

/// ISO 3166-1 alpha-2 codes (+ XK) accepted in country rules; ZZ = reserved/private ranges in DB-IP.
pub const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";

pub fn countries() -> Vec<&'static str> {
    COUNTRIES.split(' ').collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CountryMode {
    #[default]
    Off,
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CountryRule {
    pub mode: CountryMode,
    pub list: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BotRule {
    pub block_bad: bool,
    pub block_empty_ua: bool,
    pub custom_ua: Vec<String>,
    pub allow_verified_search_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathLimit {
    pub pattern: String,
    /// requests per minute per IP
    pub rpm: u32,
    #[serde(default)]
    pub burst: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hotlink {
    pub enabled: bool,
    pub extensions: Vec<String>,
    pub allowed_referers: Vec<String>,
}

impl Default for Hotlink {
    fn default() -> Self {
        Hotlink { enabled: false, extensions: HOTLINK_EXTENSIONS.iter().map(|s| s.to_string()).collect(), allowed_referers: vec![] }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProtectedUser {
    pub name: String,
    /// write-only (API input); never stored
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// crypt(3) hash stored in the panel and written to the htpasswd file; never sent to browsers
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProtectedPath {
    pub path: String,
    #[serde(default)]
    pub users: Vec<ProtectedUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    pub countries: CountryRule,
    pub bots: BotRule,
    pub path_limits: Vec<PathLimit>,
    pub hotlink: Hotlink,
    pub protected_paths: Vec<ProtectedPath>,
}

/// The safe preset (owner's decision): bad bots and empty user agents blocked, WordPress login/XML-RPC rate limited.
impl Default for Protection {
    fn default() -> Self {
        Protection {
            countries: CountryRule::default(),
            bots: BotRule { block_bad: true, block_empty_ua: true, custom_ua: vec![], allow_verified_search_only: false },
            path_limits: preset_paths("wordpress"),
            hotlink: Hotlink::default(),
            protected_paths: vec![],
        }
    }
}

impl Protection {
    /// Everything switched off.
    pub fn off() -> Self {
        Protection { countries: CountryRule::default(), bots: BotRule::default(), path_limits: vec![], hotlink: Hotlink::default(), protected_paths: vec![] }
    }

    pub fn uses_countries(&self) -> bool {
        self.countries.mode != CountryMode::Off && !self.countries.list.is_empty()
    }

    /// Same settings with password hashes removed and `has_password` hints (for browsers).
    pub fn public(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(paths) = v["protected_paths"].as_array_mut() {
            for p in paths {
                if let Some(users) = p["users"].as_array_mut() {
                    for u in users {
                        let has = u.get("hash").and_then(|h| h.as_str()).is_some_and(|h| !h.is_empty());
                        if let Some(o) = u.as_object_mut() {
                            o.remove("hash");
                            o.remove("password");
                            o.insert("has_password".into(), serde_json::json!(has));
                        }
                    }
                }
            }
        }
        v
    }

    pub fn check(&self) -> V {
        let known = countries();
        if self.countries.list.len() > 260 {
            return Err("Protection: too many countries.".into());
        }
        for c in &self.countries.list {
            if !known.contains(&c.as_str()) {
                return Err(format!("Protection: unknown country code \"{c}\" (ISO 3166 alpha-2, upper case)."));
            }
        }
        if self.countries.mode != CountryMode::Off && self.countries.list.is_empty() {
            return Err("Protection: choose at least one country, or switch country rules off.".into());
        }
        if self.bots.custom_ua.len() > 50 {
            return Err("Protection: at most 50 custom user agents.".into());
        }
        for u in &self.bots.custom_ua {
            ua_fragment(u)?;
        }
        if self.path_limits.len() > 20 {
            return Err("Protection: at most 20 path limits.".into());
        }
        for l in &self.path_limits {
            path_pattern(&l.pattern)?;
            if !(1..=6000).contains(&l.rpm) || l.burst > 1000 {
                return Err(format!("Protection: {}: 1-6000 requests per minute, burst 0-1000.", l.pattern));
            }
        }
        if self.hotlink.extensions.len() > 40 || self.hotlink.allowed_referers.len() > 100 {
            return Err("Protection: too many hotlink entries.".into());
        }
        for e in &self.hotlink.extensions {
            if e.is_empty() || e.len() > 10 || !e.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(format!("Protection: bad file extension \"{e}\"."));
            }
        }
        if self.hotlink.enabled && self.hotlink.extensions.is_empty() {
            return Err("Protection: hotlink protection needs at least one file extension.".into());
        }
        for r in &self.hotlink.allowed_referers {
            let d = r.strip_prefix("*.").unwrap_or(r);
            validate::domain(d).map_err(|_| format!("Protection: \"{r}\" is not a domain (example.com or *.example.com)."))?;
        }
        if self.protected_paths.len() > 20 {
            return Err("Protection: at most 20 protected paths.".into());
        }
        let mut seen = BTreeSet::new();
        for p in &self.protected_paths {
            path_pattern(&p.path)?;
            if !seen.insert(p.path.clone()) {
                return Err(format!("Protection: {} is listed twice.", p.path));
            }
            if p.users.is_empty() || p.users.len() > 50 {
                return Err(format!("Protection: {} needs 1-50 users.", p.path));
            }
            let mut names = BTreeSet::new();
            for u in &p.users {
                if u.name.is_empty() || u.name.len() > 64 || !u.name.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c)) {
                    return Err(format!("Protection: user name \"{}\": letters, digits and . _ - @ (1-64).", u.name));
                }
                if !names.insert(u.name.clone()) {
                    return Err(format!("Protection: user {} is listed twice for {}.", u.name, p.path));
                }
                if let Some(pw) = &u.password {
                    if pw.chars().count() < 8 || pw.chars().count() > 128 || pw.chars().any(|c| c.is_control()) {
                        return Err(format!("Protection: password of {}: 8-128 characters.", u.name));
                    }
                }
                if !u.hash.is_empty() && (u.hash.len() > 300 || u.hash.contains(':') || u.hash.chars().any(|c| c.is_whitespace() || c.is_control())) {
                    return Err("Protection: bad password hash.".into());
                }
            }
        }
        Ok(())
    }
}

/// Built-in path limit presets.
pub fn preset_paths(name: &str) -> Vec<PathLimit> {
    let l = |p: &str, rpm, burst| PathLimit { pattern: p.into(), rpm, burst };
    match name {
        "wordpress" => vec![l("/wp-login.php", 20, 10), l("/xmlrpc.php", 10, 5)],
        "api" => vec![l("/api/*", 600, 100)],
        _ => vec![],
    }
}

/// A literal path: starts with `/`, letters, digits and `/ . _ - ~ % *` only (`*` = anything).
pub fn path_pattern(p: &str) -> V {
    if !p.starts_with('/') || p.len() > 200 || p.contains("//") || p.contains("..") {
        return Err(format!("Protection: \"{p}\" must be a path starting with / (no .. or //), at most 200 characters."));
    }
    if !p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-~%*".contains(c)) {
        return Err(format!("Protection: \"{p}\": letters, digits and / . _ - ~ % * only."));
    }
    Ok(())
}

fn ua_fragment(u: &str) -> V {
    if u.trim().is_empty() || u.len() > 100 || !u.chars().all(|c| c.is_ascii_alphanumeric() || " ._-/:+()".contains(c)) {
        return Err(format!("Protection: user agent \"{u}\": 1-100 characters, letters, digits, space and . _ - / : + ( ) only."));
    }
    Ok(())
}

fn regex_escape(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if ".+()[]{}^$|?\\".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// nginx regex (anchored) for a path pattern: exact, or a prefix when it ends with `/` or `*`.
pub fn path_regex(p: &str) -> String {
    let prefix = p.ends_with('/') || p.ends_with('*');
    let mut out = String::from("^");
    for c in p.trim_end_matches('*').chars() {
        match c {
            '*' => out.push_str(".*"),
            c => out.push_str(&regex_escape(&c.to_string())),
        }
    }
    if !prefix {
        out.push('$');
    }
    out
}

/// Protected-path regex: the path itself and everything below it.
fn auth_regex(p: &str) -> String {
    let base = path_regex(p);
    if base.ends_with('$') && !p.ends_with('/') {
        format!("{}(?:/|$)", base.trim_end_matches('$'))
    } else {
        base
    }
}

/// nginx variable-safe form of a site name (slugs only hold a-z 0-9 -).
pub fn var(name: &str) -> String {
    name.replace('-', "_")
}

/// Where older builds wrote the per-site maps (removed when the site is written again).
pub fn site_file_path(name: &str) -> String {
    format!("{}/protect-{name}.conf", paths::NGINX_HTTP)
}

pub fn htpasswd_path(name: &str, i: usize) -> String {
    format!("{HTPASSWD_DIR}/{name}/{i}")
}

fn country_alt(list: &[String]) -> String {
    let mut v: Vec<&String> = list.iter().collect();
    v.sort();
    v.dedup();
    v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("|")
}

fn blocking(p: &Protection) -> bool {
    p.bots.block_bad || p.bots.block_empty_ua || p.bots.allow_verified_search_only || !p.bots.custom_ua.is_empty() || p.uses_countries()
}

/// The site's maps and rate-limit zones, written at the top of its own config file (http level). Empty when the
/// protection needs none.
pub fn site_maps(name: &str, p: &Protection) -> String {
    site_file(name, p).map(|f| f.trim_start_matches(MARK).trim_start_matches('\n').to_string()).unwrap_or_default()
}

/// The site's maps and rate-limit zones as text (None: nothing needed).
fn site_file(name: &str, p: &Protection) -> Option<String> {
    let v = var(name);
    let mut out = format!("{MARK}\n# Protection of {name}.\n");
    let mut any = false;
    if !p.bots.custom_ua.is_empty() {
        let alt: Vec<String> = p.bots.custom_ua.iter().map(|u| regex_escape(u.trim())).collect();
        out.push_str(&format!("map $http_user_agent $cockpit_ua_{v} {{\n    default 0;\n    \"~*(?:{})\" 1;\n}}\n", alt.join("|")));
    }
    if blocking(p) {
        any = true;
        let ua = if p.bots.custom_ua.is_empty() { "0".to_string() } else { format!("$cockpit_ua_{v}") };
        out.push_str(&format!("map \"$cockpit_trusted:$cockpit_bot_bad:$cockpit_ua_empty:$cockpit_bot_fake:{ua}:$cockpit_country\" $cockpit_block_{v} {{\n    default 0;\n    \"~^1:\" 0;\n"));
        if p.bots.block_bad {
            out.push_str("    \"~^0:1:\" 1;\n");
        }
        if p.bots.block_empty_ua {
            out.push_str("    \"~^0:.:1:\" 1;\n");
        }
        if p.bots.allow_verified_search_only {
            out.push_str("    \"~^0:.:.:1:\" 1;\n");
        }
        if !p.bots.custom_ua.is_empty() {
            out.push_str("    \"~^0:.:.:.:1:\" 1;\n");
        }
        if p.uses_countries() {
            let alt = country_alt(&p.countries.list);
            match p.countries.mode {
                CountryMode::Block => out.push_str(&format!("    \"~^0:.:.:.:.:(?:{alt})$\" 1;\n")),
                // no look-ahead: allowed countries (and ZZ, private ranges) answer 0, everything left answers 1
                CountryMode::Allow => out.push_str(&format!("    \"~^0:.:.:.:.:(?:{alt}|ZZ)$\" 0;\n    \"~^0:\" 1;\n")),
                CountryMode::Off => {}
            }
        }
        out.push_str("}\n");
    }
    for (i, l) in p.path_limits.iter().enumerate() {
        any = true;
        out.push_str(&format!(
            "map $uri $cockpit_pl_{v}_{i} {{\n    default \"\";\n    \"~*{}\" $cockpit_rl_key;\n}}\nlimit_req_zone $cockpit_pl_{v}_{i} zone=cockpit_pl_{name}_{i}:1m rate={}r/m;\n",
            path_regex(&l.pattern),
            l.rpm
        ));
    }
    if p.hotlink.enabled {
        any = true;
        let ext: Vec<String> = p.hotlink.extensions.iter().map(|e| regex_escape(&e.to_ascii_lowercase())).collect();
        out.push_str(&format!("map \"$invalid_referer:$uri\" $cockpit_hl_{v} {{\n    default 0;\n    \"~*^1:.*\\.(?:{})$\" 1;\n}}\n", ext.join("|")));
    }
    if !p.protected_paths.is_empty() {
        any = true;
        // the longest (most specific) path first: the first matching regex wins
        let mut idx: Vec<(usize, &ProtectedPath)> = p.protected_paths.iter().enumerate().collect();
        idx.sort_by(|a, b| b.1.path.len().cmp(&a.1.path.len()).then(a.0.cmp(&b.0)));
        out.push_str(&format!("map $uri $cockpit_auth_{v} {{\n    default off;\n    \"~^/\\.well-known/acme-challenge/\" off;\n"));
        for (_, pp) in &idx {
            // case-insensitive: backends that route /Admin like /admin (Express, IIS-style apps) must not get around it
            out.push_str(&format!("    \"~*{}\" \"Restricted\";\n", auth_regex(&pp.path)));
        }
        out.push_str(&format!("}}\nmap $uri $cockpit_authf_{v} {{\n    default /dev/null;\n"));
        for (i, pp) in &idx {
            out.push_str(&format!("    \"~*{}\" {};\n", auth_regex(&pp.path), htpasswd_path(name, *i)));
        }
        out.push_str("}\n");
    }
    any.then_some(out)
}

/// Lines in the site's server block. `has_limit_status`: the WAF already set `limit_req_status`.
pub fn server_lines(name: &str, p: &Protection, has_limit_status: bool) -> Vec<String> {
    let v = var(name);
    let mut out = Vec::new();
    if blocking(p) {
        out.push(format!("if ($cockpit_block_{v}) {{ return 403; }}"));
    }
    if p.hotlink.enabled {
        let mut refs = vec!["none".to_string(), "blocked".into(), "server_names".into()];
        refs.extend(p.hotlink.allowed_referers.iter().cloned());
        out.push(format!("valid_referers {};", refs.join(" ")));
        out.push(format!("if ($cockpit_hl_{v}) {{ return 403; }}"));
    }
    for (i, l) in p.path_limits.iter().enumerate() {
        out.push(format!("limit_req zone=cockpit_pl_{name}_{i} burst={} nodelay;", l.burst));
    }
    if !p.path_limits.is_empty() && !has_limit_status {
        out.push("limit_req_status 429;".into());
    }
    if !p.protected_paths.is_empty() {
        out.push(format!("auth_basic $cockpit_auth_{v};"));
        out.push(format!("auth_basic_user_file $cockpit_authf_{v};"));
    }
    out
}

/// htpasswd files of the protected paths: (path, content).
pub fn htpasswd_files(name: &str, p: &Protection) -> Vec<(String, String)> {
    p.protected_paths
        .iter()
        .enumerate()
        .map(|(i, pp)| {
            let mut s = String::new();
            for u in pp.users.iter().filter(|u| !u.hash.is_empty()) {
                s.push_str(&format!("{}:{}\n", u.name, u.hash));
            }
            (htpasswd_path(name, i), s)
        })
        .collect()
}

/// http/07-protect.conf. `search_loaded`: Google's and Bing's crawler ranges are in geo/search-ips.conf.
pub fn global_file(search_loaded: bool) -> String {
    let bad: Vec<String> = BAD_BOTS.iter().map(|b| regex_escape(b)).collect();
    let search: Vec<String> = SEARCH_BOTS.iter().map(|b| regex_escape(b)).collect();
    let fake = if search_loaded {
        "map \"$cockpit_bot_search$cockpit_search_ip\" $cockpit_bot_fake {\n    default 0;\n    \"10\" 1;\n}\n".to_string()
    } else {
        "# crawler ranges not downloaded yet: nobody counts as a fake search engine\nmap $cockpit_bot_search $cockpit_bot_fake {\n    default 0;\n}\n".to_string()
    };
    format!(
        "{MARK}\n# Protection (shared): access log format, trusted sources, bots, IP → country.\n\
log_format {LOG_FORMAT} '$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" $request_time';\n\
# room for the per-site protection variables\n\
variables_hash_max_size 4096;\nvariables_hash_bucket_size 128;\n\n\
geo $cockpit_self {{\n    default 0;\n    include {GEO_SELF};\n}}\n\
map $uri $cockpit_acme {{\n    default 0;\n    \"~^/\\.well-known/acme-challenge/\" 1;\n}}\n\
map \"$cockpit_waf_whitelisted$cockpit_self$cockpit_acme\" $cockpit_trusted {{\n    default 0;\n    \"~1\" 1;\n}}\n\
map $http_user_agent $cockpit_bot_bad {{\n    default 0;\n    \"~*(?:{})\" 1;\n}}\n\
map $http_user_agent $cockpit_ua_empty {{\n    default 0;\n    \"\" 1;\n    \"-\" 1;\n}}\n\
map $http_user_agent $cockpit_bot_search {{\n    default 0;\n    \"~*(?:{})\" 1;\n}}\n\
geo $cockpit_search_ip {{\n    default 0;\n    include {GEO_SEARCH};\n}}\n\
{fake}\
geo $remote_addr $cockpit_cc4 {{\n    ranges;\n    default \"\";\n    include {GEO_V4};\n}}\n\
geo $cockpit_cc6 {{\n    default \"\";\n    include {GEO_V6};\n}}\n\
map \"$cockpit_cc4:$cockpit_cc6\" $cockpit_country {{\n    default XX;\n    \"~^([A-Z][A-Z]):\" $1;\n    \"~^:([A-Z][A-Z])$\" $1;\n}}\n",
        bad.join("|"),
        search.join("|"),
    )
}

/// Private and loopback networks: always trusted (they cannot come from the internet).
pub const PRIVATE_NETS: &[&str] = &["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"];

/// geo/self.conf: loopback, private networks and the server's own addresses.
pub fn self_file(own: &[IpAddr]) -> String {
    let mut s = format!("{MARK}\n");
    for n in PRIVATE_NETS {
        s.push_str(&format!("{n} 1;\n"));
    }
    let mut seen = BTreeSet::new();
    for ip in own {
        let line = match ip {
            IpAddr::V4(a) => format!("{a}/32 1;\n"),
            IpAddr::V6(a) => format!("{a}/128 1;\n"),
        };
        if seen.insert(line.clone()) {
            s.push_str(&line);
        }
    }
    s
}

/// geo/search-ips.conf from crawler range lists (validated CIDRs).
pub fn search_file(prefixes: &[String]) -> String {
    let mut s = format!("{MARK}\n");
    for p in prefixes {
        s.push_str(&format!("{p} 1;\n"));
    }
    s
}

/// `{"prefixes": [{"ipv4Prefix": ".."}, {"ipv6Prefix": ".."}]}` (Google's and Bing's format) → CIDRs.
pub fn parse_crawler_ranges(json: &str) -> Result<Vec<String>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("crawler ranges: {e}"))?;
    let list = v["prefixes"].as_array().ok_or("crawler ranges: no prefixes")?;
    let mut out = Vec::new();
    for p in list {
        for k in ["ipv4Prefix", "ipv6Prefix"] {
            if let Some(c) = p[k].as_str() {
                let ok = match c.split_once('/') {
                    Some((ip, m)) => match (ip.parse::<IpAddr>(), m.parse::<u8>()) {
                        (Ok(IpAddr::V4(_)), Ok(m)) => m <= 32,
                        (Ok(IpAddr::V6(_)), Ok(m)) => m <= 128,
                        _ => false,
                    },
                    None => false,
                };
                if !ok {
                    return Err(format!("crawler ranges: \"{c}\" is not a network"));
                }
                out.push(c.to_string());
            }
        }
    }
    if out.is_empty() {
        return Err("crawler ranges: empty list".into());
    }
    Ok(out)
}

/// Files a site's protection needs besides its own config (htpasswd files): for config tests.
pub fn sample_files(name: &str, p: &Protection) -> Vec<(String, String)> {
    htpasswd_files(name, p)
}

/// Shared protection files with small sample data: for config tests.
pub fn sample_globals() -> Vec<(String, String)> {
    let db = GeoDb::parse("1.0.1.0,1.0.3.255,CN\n10.0.0.0,10.255.255.255,ZZ\n36.64.0.0,36.95.255.255,ID\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n2400:9800::,2400:9800:ffff:ffff:ffff:ffff:ffff:ffff,ID\n").unwrap();
    let wanted: BTreeSet<String> = ["CN", "ID", "JP", "RU", "SG"].iter().map(|s| s.to_string()).collect();
    let (v4, v6) = country_files(&db, &wanted);
    vec![
        (GLOBAL_FILE.into(), global_file(true)),
        (GEO_SELF.into(), self_file(&["203.0.113.10".parse().unwrap(), "2001:db8::10".parse().unwrap()])),
        (GEO_SEARCH.into(), search_file(&["66.249.64.0/27".into(), "2001:4860:4801:10::/64".into()])),
        (GEO_V4.into(), v4),
        (GEO_V6.into(), v6),
    ]
}

// ------------------------------------------------------------------------------------------------- DB-IP data

/// IP → country ranges (DB-IP Lite CSV: `start,end,CC`), sorted by start.
#[derive(Debug, Default, Clone)]
pub struct GeoDb {
    pub v4: Vec<(u32, u32, [u8; 2])>,
    pub v6: Vec<(u128, u128, [u8; 2])>,
}

fn cc_of(s: &str) -> Option<[u8; 2]> {
    let b = s.trim().trim_matches('"').as_bytes();
    (b.len() == 2 && b.iter().all(|c| c.is_ascii_uppercase())).then(|| [b[0], b[1]])
}

impl GeoDb {
    pub fn parse(text: &str) -> Result<GeoDb, String> {
        let mut db = GeoDb::default();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split(',').map(|x| x.trim().trim_matches('"')).collect();
            if f.len() < 3 {
                return Err(format!("DB-IP line {}: expected start,end,country", n + 1));
            }
            let cc = cc_of(f[2]).ok_or_else(|| format!("DB-IP line {}: bad country \"{}\"", n + 1, f[2]))?;
            match (f[0].parse::<IpAddr>(), f[1].parse::<IpAddr>()) {
                (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) if u32::from(a) <= u32::from(b) => db.v4.push((a.into(), b.into(), cc)),
                (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) if u128::from(a) <= u128::from(b) => db.v6.push((a.into(), b.into(), cc)),
                _ => return Err(format!("DB-IP line {}: bad range", n + 1)),
            }
        }
        db.v4.sort_by_key(|r| r.0);
        db.v6.sort_by_key(|r| r.0);
        Ok(db)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let cc = match ip {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                let i = self.v4.partition_point(|r| r.0 <= x);
                self.v4.get(i.checked_sub(1)?).filter(|r| x <= r.1).map(|r| r.2)
            }
            IpAddr::V6(a) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    return self.lookup(IpAddr::V4(v4));
                }
                let x = u128::from(a);
                let i = self.v6.partition_point(|r| r.0 <= x);
                self.v6.get(i.checked_sub(1)?).filter(|r| x <= r.1).map(|r| r.2)
            }
        }?;
        Some(String::from_utf8_lossy(&cc).into_owned())
    }

    pub fn countries(&self) -> BTreeSet<String> {
        self.v4.iter().map(|r| r.2).chain(self.v6.iter().map(|r| r.2)).map(|c| String::from_utf8_lossy(&c).into_owned()).collect()
    }
}

/// The smallest list of CIDRs covering `start..=end`.
pub fn range_cidrs_v6(start: u128, end: u128) -> Vec<(u128, u8)> {
    let mut out = Vec::new();
    let mut s = start;
    loop {
        // largest aligned block at s that stays within end
        let mut bits: u32 = if s == 0 { 128 } else { s.trailing_zeros() };
        loop {
            let last = if bits == 128 { u128::MAX } else { s + ((1u128 << bits) - 1) };
            if last <= end {
                break;
            }
            bits -= 1;
        }
        out.push((s, (128 - bits) as u8));
        let last = if bits == 128 { u128::MAX } else { s + ((1u128 << bits) - 1) };
        if last >= end {
            break;
        }
        s = last + 1;
    }
    out
}

/// geo/country-v4.conf (`ranges` mode) and geo/country-v6.conf (CIDRs) holding `wanted` countries plus ZZ.
pub fn country_files(db: &GeoDb, wanted: &BTreeSet<String>) -> (String, String) {
    let want = |cc: &[u8; 2]| cc == b"ZZ" || wanted.contains(std::str::from_utf8(cc).unwrap_or(""));
    let mut v4 = format!("{MARK}\n");
    for (a, b, cc) in db.v4.iter().filter(|r| want(&r.2)) {
        v4.push_str(&format!("{}-{} {};\n", Ipv4Addr::from(*a), Ipv4Addr::from(*b), String::from_utf8_lossy(cc)));
    }
    let mut v6 = format!("{MARK}\n");
    for (a, b, cc) in db.v6.iter().filter(|r| want(&r.2)) {
        let cc = String::from_utf8_lossy(cc);
        for (net, len) in range_cidrs_v6(*a, *b) {
            v6.push_str(&format!("{}/{len} {cc};\n", Ipv6Addr::from(net)));
        }
    }
    (v4, v6)
}

// ----------------------------------------------------------------------------------- user agents (analytics)

/// (needle, category, name), first match wins. Categories: search, ai, monitor, tool, unknown.
const UA_TABLE: &[(&str, &str, &str)] = &[
    ("neximuscockpit-uptime", "monitor", "Cockpit Uptime"),
    ("uptimerobot", "monitor", "UptimeRobot"),
    ("pingdom", "monitor", "Pingdom"),
    ("statuscake", "monitor", "StatusCake"),
    ("site24x7", "monitor", "Site24x7"),
    ("better uptime", "monitor", "Better Uptime"),
    ("betteruptime", "monitor", "Better Uptime"),
    ("uptime-kuma", "monitor", "Uptime Kuma"),
    ("datadog", "monitor", "Datadog"),
    ("newrelicpinger", "monitor", "New Relic"),
    ("zabbix", "monitor", "Zabbix"),
    ("freshping", "monitor", "Freshping"),
    ("hetrixtools", "monitor", "HetrixTools"),
    ("checkly", "monitor", "Checkly"),
    ("updown.io", "monitor", "updown.io"),
    ("gptbot", "ai", "GPTBot"),
    ("chatgpt-user", "ai", "ChatGPT-User"),
    ("oai-searchbot", "ai", "OAI-SearchBot"),
    ("claudebot", "ai", "ClaudeBot"),
    ("claude-user", "ai", "Claude-User"),
    ("claude-searchbot", "ai", "Claude-SearchBot"),
    ("anthropic-ai", "ai", "anthropic-ai"),
    ("perplexitybot", "ai", "PerplexityBot"),
    ("perplexity-user", "ai", "Perplexity-User"),
    ("ccbot", "ai", "CCBot"),
    ("bytespider", "ai", "Bytespider"),
    ("amazonbot", "ai", "Amazonbot"),
    ("meta-externalagent", "ai", "Meta-ExternalAgent"),
    ("meta-externalfetcher", "ai", "Meta-ExternalFetcher"),
    ("cohere-ai", "ai", "cohere-ai"),
    ("diffbot", "ai", "Diffbot"),
    ("youbot", "ai", "YouBot"),
    ("applebot-extended", "ai", "Applebot-Extended"),
    ("google-extended", "ai", "Google-Extended"),
    ("imagesiftbot", "ai", "ImagesiftBot"),
    ("timpibot", "ai", "Timpibot"),
    ("ai2bot", "ai", "AI2Bot"),
    ("mistralai-user", "ai", "MistralAI-User"),
    ("googlebot", "search", "Googlebot"),
    ("google-inspectiontool", "search", "Google-InspectionTool"),
    ("adsbot-google", "search", "AdsBot-Google"),
    ("bingbot", "search", "bingbot"),
    ("yandexbot", "search", "YandexBot"),
    ("yandex.com/bots", "search", "Yandex"),
    ("baiduspider", "search", "Baiduspider"),
    ("duckduckbot", "search", "DuckDuckBot"),
    ("applebot", "search", "Applebot"),
    ("yahoo! slurp", "search", "Yahoo Slurp"),
    ("seznambot", "search", "SeznamBot"),
    ("sogou", "search", "Sogou"),
    ("petalbot", "search", "PetalBot"),
    ("yeti/", "search", "Naver Yeti"),
    ("qwantbot", "search", "Qwant"),
    ("mojeekbot", "search", "MojeekBot"),
    ("coccocbot", "search", "coccocbot"),
    ("ahrefsbot", "unknown", "AhrefsBot"),
    ("semrushbot", "unknown", "SemrushBot"),
    ("mj12bot", "unknown", "MJ12bot"),
    ("dotbot", "unknown", "DotBot"),
    ("blexbot", "unknown", "BLEXBot"),
    ("dataforseobot", "unknown", "DataForSeoBot"),
    ("serpstatbot", "unknown", "serpstatbot"),
    ("barkrowler", "unknown", "Barkrowler"),
    ("megaindex", "unknown", "MegaIndex"),
    ("facebookexternalhit", "unknown", "facebookexternalhit"),
    ("twitterbot", "unknown", "Twitterbot"),
    ("slackbot", "unknown", "Slackbot"),
    ("whatsapp", "unknown", "WhatsApp"),
    ("telegrambot", "unknown", "TelegramBot"),
    ("discordbot", "unknown", "Discordbot"),
    ("linkedinbot", "unknown", "LinkedInBot"),
    ("pinterestbot", "unknown", "Pinterestbot"),
    ("skypeuripreview", "unknown", "SkypeUriPreview"),
    ("curl/", "tool", "curl"),
    ("wget/", "tool", "Wget"),
    ("python-requests", "tool", "python-requests"),
    ("python-urllib", "tool", "python-urllib"),
    ("aiohttp", "tool", "aiohttp"),
    ("python-httpx", "tool", "httpx"),
    ("go-http-client", "tool", "Go-http-client"),
    ("okhttp", "tool", "okhttp"),
    ("axios/", "tool", "axios"),
    ("node-fetch", "tool", "node-fetch"),
    ("undici", "tool", "undici"),
    ("java/", "tool", "Java"),
    ("apache-httpclient", "tool", "Apache-HttpClient"),
    ("libwww-perl", "tool", "libwww-perl"),
    ("guzzlehttp", "tool", "Guzzle"),
    ("postmanruntime", "tool", "Postman"),
    ("httpie", "tool", "HTTPie"),
    ("scrapy", "tool", "Scrapy"),
    ("reqwest", "tool", "reqwest"),
];

/// (category, name) of a bot user agent; None for browsers. Empty/"-" user agents count as unknown bots.
pub fn classify_ua(ua: &str) -> Option<(&'static str, String)> {
    let l = ua.trim().to_ascii_lowercase();
    if l.is_empty() || l == "-" {
        return Some(("unknown", "no user agent".into()));
    }
    for (needle, cat, name) in UA_TABLE {
        if l.contains(needle) {
            return Some((cat, name.to_string()));
        }
    }
    if l.contains("crawler") || l.contains("spider") || l.contains("bot/") || l.contains("bot;") || l.contains("bot)") || l.contains("+http") {
        return Some(("unknown", "other bot".into()));
    }
    None
}

/// Host of a referer URL ("" for none, "-", or unparsable).
pub fn referer_host(r: &str) -> String {
    let r = r.trim();
    let Some(rest) = r.strip_prefix("https://").or_else(|| r.strip_prefix("http://")) else { return String::new() };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or("") };
    let h = host.to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.chars().all(|c| c.is_ascii_alphanumeric() || ".-[]:".contains(c)) {
        return String::new();
    }
    h
}

/// File extension of a request path (lower case, ≤ 8 alphanumerics) or "(none)".
pub fn path_ext(path: &str) -> String {
    let p = path.split(['?', '#']).next().unwrap_or("");
    let last = p.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((stem, e)) if !stem.is_empty() && !e.is_empty() && e.len() <= 8 && e.chars().all(|c| c.is_ascii_alphanumeric()) => e.to_ascii_lowercase(),
        _ => "(none)".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_and_serde_defaults() {
        let p: Protection = serde_json::from_str("{}").unwrap();
        assert!(p.bots.block_bad && p.bots.block_empty_ua);
        assert_eq!(p.path_limits.len(), 2);
        assert_eq!(p.countries.mode, CountryMode::Off);
        assert!(p.check().is_ok());
        // an explicit choice survives
        let p: Protection = serde_json::from_str(r#"{"bots":{"block_bad":false},"path_limits":[]}"#).unwrap();
        assert!(!p.bots.block_bad && !p.bots.block_empty_ua && p.path_limits.is_empty());
        assert!(Protection::off().check().is_ok());
        assert!(site_file("x", &Protection::off()).is_none());
        assert!(server_lines("x", &Protection::off(), false).is_empty());
    }

    #[test]
    fn validation() {
        let mut p = Protection::off();
        p.countries = CountryRule { mode: CountryMode::Block, list: vec!["cn".into()] };
        assert!(p.check().is_err());
        p.countries.list = vec!["CN".into(), "RU".into()];
        assert!(p.check().is_ok());
        p.countries.list.clear();
        assert!(p.check().is_err());
        p.countries.mode = CountryMode::Off;
        p.path_limits = vec![PathLimit { pattern: "/a/../b".into(), rpm: 10, burst: 1 }];
        assert!(p.check().is_err());
        p.path_limits = vec![PathLimit { pattern: "/a\"b".into(), rpm: 10, burst: 1 }];
        assert!(p.check().is_err());
        p.path_limits = vec![PathLimit { pattern: "/api/*".into(), rpm: 0, burst: 1 }];
        assert!(p.check().is_err());
        p.path_limits.clear();
        p.bots.custom_ua = vec!["evil\"; return".into()];
        assert!(p.check().is_err());
        p.bots.custom_ua = vec!["BadCrawler/1.0 (+x)".into()];
        assert!(p.check().is_ok());
        p.hotlink = Hotlink { enabled: true, extensions: vec!["jpg".into()], allowed_referers: vec!["*.google.com".into(), "cdn.example.org".into()] };
        assert!(p.check().is_ok());
        p.hotlink.allowed_referers = vec!["not a domain".into()];
        assert!(p.check().is_err());
        p.hotlink.allowed_referers.clear();
        p.protected_paths = vec![ProtectedPath { path: "/admin".into(), users: vec![ProtectedUser { name: "bob".into(), password: Some("short".into()), hash: String::new() }] }];
        assert!(p.check().is_err());
        p.protected_paths[0].users[0].password = Some("long enough pw".into());
        assert!(p.check().is_ok());
        p.protected_paths[0].users[0].name = "bad:name".into();
        assert!(p.check().is_err());
    }

    #[test]
    fn regexes() {
        assert_eq!(path_regex("/wp-login.php"), "^/wp-login\\.php$");
        assert_eq!(path_regex("/api/*"), "^/api/");
        assert_eq!(path_regex("/api/"), "^/api/");
        assert_eq!(path_regex("/a*/b"), "^/a.*/b$");
        assert_eq!(auth_regex("/admin"), "^/admin(?:/|$)");
        assert_eq!(auth_regex("/admin/"), "^/admin/");
        let re = regex::Regex::new(&auth_regex("/admin")).unwrap();
        assert!(re.is_match("/admin") && re.is_match("/admin/x") && !re.is_match("/administrator"));
    }

    #[test]
    fn site_rendering() {
        let mut p = Protection::default();
        p.countries = CountryRule { mode: CountryMode::Allow, list: vec!["ID".into(), "SG".into()] };
        p.bots.custom_ua = vec!["BadBot".into()];
        p.hotlink.enabled = true;
        p.protected_paths = vec![
            ProtectedPath { path: "/admin".into(), users: vec![ProtectedUser { name: "bob".into(), password: None, hash: "$6$abc$def".into() }] },
            ProtectedPath { path: "/admin/secret".into(), users: vec![ProtectedUser { name: "eve".into(), password: None, hash: "$6$x$y".into() }] },
        ];
        let f = site_file("my-shop", &p).unwrap();
        assert!(f.contains("$cockpit_block_my_shop"));
        assert!(f.contains("map $http_user_agent $cockpit_ua_my_shop"));
        assert!(f.contains("\"~^0:.:.:.:.:(?:ID|SG|ZZ)$\" 0;\n    \"~^0:\" 1;"));
        assert!(f.contains("zone=cockpit_pl_my-shop_0:1m rate=20r/m;"));
        assert!(f.contains("$cockpit_hl_my_shop"));
        // the longer path first
        let a = f.find("^/admin/secret(?:/|$)").unwrap();
        let b = f.find("^/admin(?:/|$)").unwrap();
        assert!(a < b);
        assert!(f.contains("/etc/nginx/neximus/htpasswd/my-shop/1;"));
        let l = server_lines("my-shop", &p, false);
        assert!(l.contains(&"if ($cockpit_block_my_shop) { return 403; }".to_string()));
        assert!(l.contains(&"limit_req_status 429;".to_string()));
        assert!(l.iter().any(|x| x.starts_with("valid_referers none blocked server_names")));
        assert!(l.contains(&"auth_basic $cockpit_auth_my_shop;".to_string()));
        assert!(!server_lines("my-shop", &p, true).contains(&"limit_req_status 429;".to_string()));
        let h = htpasswd_files("my-shop", &p);
        assert_eq!(h[0], ("/etc/nginx/neximus/htpasswd/my-shop/0".into(), "bob:$6$abc$def\n".into()));
        // block mode
        p.countries.mode = CountryMode::Block;
        assert!(site_file("s", &p).unwrap().contains("\"~^0:.:.:.:.:(?:ID|SG)$\" 1;"));
        // public view hides hashes
        let pubv = p.public();
        assert!(pubv.to_string().contains("has_password"));
        assert!(!pubv.to_string().contains("$6$abc"));
    }

    #[test]
    fn country_map_semantics() {
        // emulate nginx's first-match over the per-site map with Rust regexes
        let mut p = Protection::off();
        p.countries = CountryRule { mode: CountryMode::Allow, list: vec!["ID".into()] };
        p.bots.block_empty_ua = true;
        let f = site_file("s", &p).unwrap();
        let rules: Vec<(regex::Regex, &str)> = f
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                let rest = l.strip_prefix("\"~")?;
                let (pat, val) = rest.rsplit_once("\" ")?;
                Some((regex::Regex::new(pat).unwrap(), val.trim_end_matches(';')))
            })
            .collect();
        let eval = |key: &str| rules.iter().find(|(r, _)| r.is_match(key)).map(|(_, v)| *v).unwrap_or("0");
        assert_eq!(eval("1:0:1:0:0:US"), "0", "trusted");
        assert_eq!(eval("0:0:0:0:0:ID"), "0");
        assert_eq!(eval("0:0:0:0:0:ZZ"), "0", "private ranges allowed");
        assert_eq!(eval("0:0:0:0:0:US"), "1");
        assert_eq!(eval("0:0:0:0:0:XX"), "1", "unknown country refused in allow mode");
        assert_eq!(eval("0:0:1:0:0:ID"), "1", "empty user agent");
    }

    #[test]
    fn protected_paths_and_limits_ignore_case() {
        let mut p = Protection::off();
        p.protected_paths = vec![ProtectedPath { path: "/admin".into(), users: vec![] }];
        p.path_limits = vec![PathLimit { pattern: "/wp-login.php".into(), rpm: 20, burst: 5 }];
        let f = site_file("s", &p).unwrap();
        assert!(f.contains("\"~*^/admin(?:/|$)\" \"Restricted\";"), "{f}");
        assert!(f.contains("\"~*^/wp\\-login\\.php$\" $cockpit_rl_key;") || f.contains("\"~*^/wp-login\\.php$\" $cockpit_rl_key;"), "{f}");
        // nginx's ~* = case-insensitive PCRE: /Admin and /ADMIN/x are caught like /admin
        let re = regex::RegexBuilder::new(&auth_regex("/admin")).case_insensitive(true).build().unwrap();
        assert!(re.is_match("/Admin") && re.is_match("/ADMIN/x") && re.is_match("/admin"));
        assert!(!re.is_match("/administrator"));
    }

    #[test]
    fn globals() {
        let g = global_file(true);
        assert!(g.contains("log_format cockpit_access"));
        assert!(g.contains("\"10\" 1;"));
        assert!(g.contains("mj12bot"));
        assert!(!global_file(false).contains("\"10\" 1;"));
        let s = self_file(&["203.0.113.10".parse().unwrap(), "2a02::1".parse().unwrap(), "203.0.113.10".parse().unwrap()]);
        assert_eq!(s.matches("203.0.113.10/32 1;").count(), 1);
        assert!(s.contains("2a02::1/128 1;") && s.contains("10.0.0.0/8 1;"));
        let r = parse_crawler_ranges(r#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"}]}"#).unwrap();
        assert_eq!(r.len(), 2);
        assert!(parse_crawler_ranges(r#"{"prefixes":[{"ipv4Prefix":"1.2.3.4/99"}]}"#).is_err());
        assert!(search_file(&r).contains("66.249.64.0/27 1;"));
    }

    #[test]
    fn geodb() {
        let csv = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n10.0.0.0,10.255.255.255,ZZ\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n";
        let db = GeoDb::parse(csv).unwrap();
        assert_eq!(db.lookup("1.0.2.9".parse().unwrap()).as_deref(), Some("CN"));
        assert_eq!(db.lookup("1.0.0.0".parse().unwrap()).as_deref(), Some("AU"));
        assert_eq!(db.lookup("1.0.4.0".parse().unwrap()), None);
        assert_eq!(db.lookup("0.0.0.1".parse().unwrap()), None);
        assert_eq!(db.lookup("2001:200::5".parse().unwrap()).as_deref(), Some("JP"));
        assert_eq!(db.lookup("::ffff:1.0.0.7".parse().unwrap()).as_deref(), Some("AU"));
        assert!(GeoDb::parse("1.0.0.0,1.0.0.255,Australia\n").is_err());
        assert!(GeoDb::parse("1.0.0.9,1.0.0.1,AU\n").is_err());
        let want: BTreeSet<String> = ["CN".to_string(), "JP".to_string()].into();
        let (v4, v6) = country_files(&db, &want);
        assert!(v4.contains("1.0.1.0-1.0.3.255 CN;") && v4.contains("10.0.0.0-10.255.255.255 ZZ;") && !v4.contains(" AU;"));
        assert!(v6.contains("2001:200::/32 JP;"));
        assert_eq!(db.countries().len(), 4);
    }

    #[test]
    fn cidrs() {
        assert_eq!(range_cidrs_v6(0, u128::MAX), vec![(0, 0)]);
        let a: u128 = "2001:db8::".parse::<Ipv6Addr>().unwrap().into();
        assert_eq!(range_cidrs_v6(a, a + 255), vec![(a, 120)]);
        assert_eq!(range_cidrs_v6(a + 1, a + 2), vec![(a + 1, 128), (a + 2, 128)]);
        // every address covered exactly once
        let c = range_cidrs_v6(a + 3, a + 1000);
        let mut next = a + 3;
        for (net, len) in c {
            assert_eq!(net, next);
            next = net + (1u128 << (128 - len as u32));
        }
        assert_eq!(next, a + 1001);
    }

    #[test]
    fn user_agents() {
        assert_eq!(classify_ua("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)").unwrap(), ("search", "Googlebot".to_string()));
        assert_eq!(classify_ua("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)").unwrap().0, "ai");
        assert_eq!(classify_ua("curl/8.5.0").unwrap(), ("tool", "curl".to_string()));
        assert_eq!(classify_ua("NeximusCockpit-Uptime/1.0").unwrap().0, "monitor");
        assert_eq!(classify_ua("").unwrap().0, "unknown");
        assert_eq!(classify_ua("SomeNewCrawler/2.0 (+https://x.example)").unwrap(), ("unknown", "other bot".to_string()));
        assert!(classify_ua("Mozilla/5.0 (Linux; Android 13; CUBOT X30) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36").is_none());
        assert!(classify_ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36").is_none());
        assert_eq!(referer_host("https://www.Google.com/search?q=x"), "www.google.com");
        assert_eq!(referer_host("http://user@example.org:8080/a"), "example.org");
        assert_eq!(referer_host("-"), "");
        assert_eq!(referer_host("android-app://com.x"), "");
        assert_eq!(path_ext("/img/logo.PNG?v=2"), "png");
        assert_eq!(path_ext("/blog/"), "(none)");
        assert_eq!(path_ext("/.env"), "(none)");
        assert_eq!(path_ext("/a.verylongextension"), "(none)");
    }

    fn defs_and_refs(text: &str) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
        let re_def = regex::Regex::new(r#"(?m)^\s*(?:map\s+(?:"[^"]*"|\S+)|geo(?:\s+\$[a-z_]+)?)\s+\$([a-z0-9_]+)\s*\{"#).unwrap();
        let re_set = regex::Regex::new(r"\bset\s+\$([a-z0-9_]+)").unwrap();
        let re_ref = regex::Regex::new(r"\$(cockpit_[a-z0-9_]+)").unwrap();
        let re_fmt_def = regex::Regex::new(r"log_format\s+([a-z0-9_]+)").unwrap();
        let re_fmt_use = regex::Regex::new(r"access_log\s+/[^\s;]+\s+([a-z0-9_]+)").unwrap();
        let re_zone_def = regex::Regex::new(r"zone=([A-Za-z0-9_-]+):").unwrap();
        let re_zone_use = regex::Regex::new(r"limit_req\s+zone=([A-Za-z0-9_-]+)").unwrap();
        let caps = |re: &regex::Regex| re.captures_iter(text).map(|c| c[1].to_string()).collect::<BTreeSet<_>>();
        let mut defs = caps(&re_def);
        defs.extend(caps(&re_set));
        (defs, caps(&re_ref), caps(&re_fmt_def), caps(&re_fmt_use), caps(&re_zone_def), caps(&re_zone_use))
    }

    /// Every `$cockpit_*` variable, log format and rate-limit zone referenced by any vhost the panel renders is
    /// defined by the shared globals (written by the agent before every nginx test) or by the file itself.
    #[test]
    fn every_reference_is_defined() {
        use crate::render::*;
        use crate::spec::*;
        let ctx = Ctx::default();
        let mut globals = String::new();
        for (_, t) in base_files(&ctx) {
            globals.push_str(&t);
        }
        for (_, t) in waf_global_files(&crate::security::WafGlobal::default()) {
            globals.push_str(&t);
        }
        for (_, t) in sample_globals() {
            globals.push_str(&t);
        }
        let full = Protection {
            countries: CountryRule { mode: CountryMode::Allow, list: vec!["ID".into()] },
            bots: BotRule { block_bad: true, block_empty_ua: true, custom_ua: vec!["x".into()], allow_verified_search_only: true },
            path_limits: preset_paths("api"),
            hotlink: Hotlink { enabled: true, ..Hotlink::default() },
            protected_paths: vec![ProtectedPath { path: "/a".into(), users: vec![ProtectedUser { name: "u".into(), password: None, hash: "$6$s$h".into() }] }],
        };
        let mut configs: Vec<(String, String)> = Vec::new();
        let cert = Some(("/c/f.pem".to_string(), "/c/k.pem".to_string()));
        for (i, (prot, rl)) in [(Protection::default(), 0u32), (Protection::off(), 0), (full.clone(), 5)].into_iter().enumerate() {
            let waf = crate::security::WafSite { protection: prot, rate_limit_rps: rl, mode: if i == 2 { crate::security::WafMode::Block } else { crate::security::WafMode::Off }, ..Default::default() };
            for engine in [Engine::Nginx, Engine::Apache, Engine::Ols] {
                for (j, preset) in Preset::all().iter().enumerate() {
                    let site = SiteSpec {
                        id: 1,
                        name: format!("s-{i}-{j}"),
                        owner: "budi".into(),
                        kind: if j % 2 == 0 { SiteKind::Php } else { SiteKind::Static },
                        domains: vec!["a.example.com".into()],
                        web_root: "public_html".into(),
                        php_version: Some("8.3".into()),
                        preset: *preset,
                        php: PhpSettings::default(),
                        tls: Tls { cert: if j % 2 == 0 { Some("demo".into()) } else { None }, letsencrypt: false, force_https: true, http2: true, hsts: true },
                        rewrite: String::new(),
                        enabled: true,
                        client_max_body_mb: None,
                        waf: waf.clone(),
                        engine,
                        lscache: false,
                        hardening: Default::default(),
                        app: None,
                    };
                    configs.push((format!("site {i}/{engine:?}/{preset:?}"), site_config(&site, &ctx)));
                }
            }
            let px = ProxySpec {
                id: 2,
                name: format!("p-{i}"),
                owner: "budi".into(),
                domains: vec!["p.example.com".into()],
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 8080,
                websocket: true,
                tls: Tls { cert: Some("demo".into()), letsencrypt: true, force_https: false, http2: true, hsts: false },
                client_max_body_mb: None,
                block_exploits: true,
                enabled: true,
                waf: waf.clone(),
                streaming: i == 1,
                read_timeout: None,
            };
            configs.push((format!("proxy {i}"), proxy_config(&px, &ctx)));
            // the WAF rate-limit zone file of the site/proxy (written next to the config when the rate limit is on)
            if let Some(z) = waf_zone_file(&px.name, &waf) {
                globals.push_str(&z);
            }
            for (j, _) in Preset::all().iter().enumerate() {
                if let Some(z) = waf_zone_file(&format!("s-{i}-{j}"), &waf) {
                    globals.push_str(&z);
                }
            }
        }
        configs.push(("panel".into(), panel_config(7843, 7800, &ctx)));
        configs.push(("panel domain".into(), panel_domain_config("panel.example.com", cert.clone(), true, true, 7800, &ctx)));
        configs.push(("panel domain http".into(), panel_domain_config("panel.example.com", None, false, false, 7800, &ctx)));
        globals.push_str(&webmail_zone_config());
        configs.push(("webmail".into(), webmail_config("webmail.example.com", cert.clone(), true, 30, &ctx)));
        configs.push(("webmail http".into(), webmail_config("webmail.example.com", None, false, 30, &ctx)));
        configs.push(("status".into(), crate::uptime::status_page_config("status.example.com", cert.clone(), "main", 7800, &ctx)));
        configs.push(("status http".into(), crate::uptime::status_page_config("status.example.com", None, "main", 7800, &ctx)));
        let (gdefs, grefs, gfmt, _, gzones, _) = defs_and_refs(&globals);
        // the globals themselves are closed
        for r in &grefs {
            assert!(gdefs.contains(r), "globals reference ${r} but do not define it");
        }
        for (what, text) in &configs {
            crate::nginxconf::parse(text).unwrap_or_else(|e| panic!("{what}: {e}"));
            let (defs, refs, fmts, fmt_uses, zones, zone_uses) = defs_and_refs(text);
            for r in &refs {
                assert!(gdefs.contains(r) || defs.contains(r), "{what}: ${r} is not defined by the globals or the file");
            }
            for f in &fmt_uses {
                assert!(gfmt.contains(f) || fmts.contains(f) || f == "combined", "{what}: log format {f} is not defined");
            }
            for z in &zone_uses {
                assert!(gzones.contains(z) || zones.contains(z), "{what}: limit_req zone {z} is not defined");
            }
        }
    }

    /// Every protection combination next to render::dump_samples' files, plus a large geo sample for timing
    /// (`COCKPIT_RENDER_DIR=/tmp/x cargo test -p cockpit-proto dump_protect_samples -- --ignored`).
    #[test]
    #[ignore]
    fn dump_protect_samples() {
        use crate::render::{site_config, proxy_config, Ctx};
        use crate::spec::*;
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        for (p, t) in sample_globals() {
            w(&p, &t);
        }
        if std::env::var("COCKPIT_BIG_GEO").is_ok() {
            // ~400k IPv4 ranges and ~100k IPv6 networks: nginx -t time and memory
            let mut v4 = format!("{MARK}\n");
            for i in 0..400_000u32 {
                let a = 0x0100_0000u32 + i * 16;
                v4.push_str(&format!("{}-{} {};\n", Ipv4Addr::from(a), Ipv4Addr::from(a + 15), if i % 2 == 0 { "CN" } else { "ID" }));
            }
            let mut v6 = format!("{MARK}\n");
            for i in 0..100_000u128 {
                v6.push_str(&format!("{}/48 JP;\n", Ipv6Addr::from((0x2400u128 << 112) + (i << 80))));
            }
            w(GEO_V4, &v4);
            w(GEO_V6, &v6);
        }
        let ctx = Ctx::default();
        let user = |n: &str| ProtectedUser { name: n.into(), password: None, hash: "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1".into() };
        let variants: Vec<Protection> = vec![
            Protection::default(),
            Protection::off(),
            Protection {
                countries: CountryRule { mode: CountryMode::Block, list: vec!["CN".into(), "RU".into()] },
                bots: BotRule { block_bad: true, block_empty_ua: false, custom_ua: vec!["EvilBot/1.0".into(), "scan (x)".into()], allow_verified_search_only: true },
                path_limits: vec![PathLimit { pattern: "/api/*".into(), rpm: 600, burst: 100 }],
                hotlink: Hotlink { enabled: true, extensions: vec!["jpg".into(), "png".into()], allowed_referers: vec!["*.google.com".into()] },
                protected_paths: vec![ProtectedPath { path: "/admin".into(), users: vec![user("bob")] }, ProtectedPath { path: "/admin/x/".into(), users: vec![user("eve")] }],
            },
            Protection { countries: CountryRule { mode: CountryMode::Allow, list: vec!["ID".into(), "SG".into()] }, ..Protection::default() },
        ];
        for (i, p) in variants.iter().enumerate() {
            p.check().unwrap();
            let waf = crate::security::WafSite { protection: p.clone(), rate_limit_rps: if i == 2 { 5 } else { 0 }, ..Default::default() };
            let site = SiteSpec {
                id: 900 + i as i64,
                name: format!("prot-{i}"),
                owner: "budi".into(),
                kind: SiteKind::Php,
                domains: vec![format!("prot{i}.example.com")],
                web_root: "public_html".into(),
                php_version: Some("8.3".into()),
                preset: Preset::Wordpress,
                php: PhpSettings::default(),
                tls: Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: false },
                rewrite: String::new(),
                enabled: true,
                client_max_body_mb: None,
                waf: waf.clone(),
                engine: if i == 3 { Engine::Apache } else { Engine::Nginx },
                lscache: false,
                hardening: Default::default(),
                app: None,
            };
            site.check().unwrap();
            w(&format!("/etc/nginx/neximus/sites/{}.conf", site.name), &site_config(&site, &ctx));
            if let Some(z) = crate::render::waf_zone_file(&site.name, &waf) {
                w(&crate::render::waf_zone_path(&site.name), &z);
            }
            for (p, t) in sample_files(&site.name, &site.waf.protection) {
                w(&p, &t);
            }
            let px = ProxySpec {
                id: 950 + i as i64,
                name: format!("protp-{i}"),
                owner: "budi".into(),
                domains: vec![format!("protp{i}.example.com")],
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 5002,
                websocket: true,
                tls: Tls::default(),
                client_max_body_mb: None,
                block_exploits: false,
                enabled: true,
                waf: waf.clone(),
                streaming: false,
                read_timeout: None,
            };
            w(&format!("/etc/nginx/neximus/sites/{}.conf", px.name), &proxy_config(&px, &ctx));
            if let Some(z) = crate::render::waf_zone_file(&px.name, &waf) {
                w(&crate::render::waf_zone_path(&px.name), &z);
            }
            for (p, t) in sample_files(&px.name, &px.waf.protection) {
                w(&p, &t);
            }
        }
    }
}
