//! DNS records for the Cloudflare editor: one normalised shape (`Rec`), validation of what a user submits into the
//! JSON body Cloudflare's v4 API expects, and conflict checks over a zone (CNAME next to other records, duplicates,
//! several SPF/DMARC records, MX → CNAME, mixed proxy state).
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "PTR"];
pub const PROXIABLE: &[&str] = &["A", "AAAA", "CNAME"];
/// TTL 1 = "automatic" at Cloudflare; otherwise 30 s – 1 day.
pub const TTL_MIN: u32 = 30;
pub const TTL_MAX: u32 = 86_400;

/// What the UI (or an imported zone file line) submits.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct RecordInput {
    #[serde(rename = "type")]
    pub typ: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default = "auto_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub priority: Option<u16>,
    #[serde(default)]
    pub comment: Option<String>,
}

pub fn auto_ttl() -> u32 {
    1
}

/// A record as it exists (from Cloudflare's list), normalised for comparisons.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Rec {
    pub id: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub name: String,
    pub content: String,
    pub ttl: u32,
    pub proxied: bool,
    pub priority: Option<u16>,
    pub comment: Option<String>,
}

impl Rec {
    /// From a Cloudflare dns_record object.
    pub fn from_cf(v: &Value) -> Rec {
        let typ = v["type"].as_str().unwrap_or("").to_ascii_uppercase();
        let mut content = v["content"].as_str().unwrap_or("").to_string();
        let mut priority = v["priority"].as_u64().map(|p| p as u16);
        // SRV/CAA: build the text form from `data` when Cloudflare sends it (content formats vary by API version)
        if typ == "SRV" {
            let d = &v["data"];
            if d.is_object() && d["target"].is_string() {
                priority = d["priority"].as_u64().map(|p| p as u16).or(priority);
                content = format!("{} {} {}", d["weight"].as_u64().unwrap_or(0), d["port"].as_u64().unwrap_or(0), d["target"].as_str().unwrap_or(""));
            } else {
                let parts: Vec<&str> = content.split_whitespace().collect();
                if parts.len() == 4 {
                    priority = parts[0].parse().ok().or(priority);
                    content = parts[1..].join(" ");
                }
            }
        }
        if typ == "CAA" {
            let d = &v["data"];
            if d.is_object() && d["tag"].is_string() {
                content = format!("{} {} \"{}\"", d["flags"].as_u64().unwrap_or(0), d["tag"].as_str().unwrap_or(""), d["value"].as_str().unwrap_or(""));
            }
        }
        Rec {
            id: v["id"].as_str().unwrap_or("").to_string(),
            name: norm_name(v["name"].as_str().unwrap_or("")),
            content,
            ttl: v["ttl"].as_u64().unwrap_or(1) as u32,
            proxied: v["proxied"].as_bool().unwrap_or(false),
            priority,
            comment: v["comment"].as_str().filter(|s| !s.is_empty()).map(String::from),
            typ,
        }
    }

    /// The comparison key: type, name, normalised content (+ priority for MX/SRV).
    pub fn key(&self) -> (String, String, String) {
        let mut c = norm_content(&self.typ, &self.content);
        if matches!(self.typ.as_str(), "MX" | "SRV") {
            c = format!("{} {c}", self.priority.unwrap_or(0));
        }
        (self.typ.clone(), self.name.clone(), c)
    }

    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "type": self.typ, "name": self.name, "content": self.content, "ttl": self.ttl, "proxied": self.proxied, "priority": self.priority, "comment": self.comment})
    }

    pub fn input(&self) -> RecordInput {
        RecordInput { typ: self.typ.clone(), name: self.name.clone(), content: self.content.clone(), proxied: self.proxied, ttl: self.ttl, priority: self.priority, comment: self.comment.clone() }
    }
}

pub fn norm_name(n: &str) -> String {
    n.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Content in a comparable form: host names lower case without the final dot, IPv6 canonical, TXT unquoted and
/// joined, CAA `flags tag "value"`.
pub fn norm_content(typ: &str, c: &str) -> String {
    let c = c.trim();
    match typ {
        "A" => c.parse::<Ipv4Addr>().map(|i| i.to_string()).unwrap_or_else(|_| c.to_string()),
        "AAAA" => c.parse::<Ipv6Addr>().map(|i| i.to_string()).unwrap_or_else(|_| c.to_string()),
        "CNAME" | "NS" | "PTR" | "MX" => norm_name(c),
        "TXT" => unquote_txt(c),
        "SRV" => {
            let p: Vec<&str> = c.split_whitespace().collect();
            if p.len() == 3 {
                format!("{} {} {}", p[0], p[1], norm_name(p[2]))
            } else {
                c.to_ascii_lowercase()
            }
        }
        "CAA" => match parse_caa(c) {
            Ok((f, t, v)) => format!("{f} {t} \"{v}\""),
            Err(_) => c.to_string(),
        },
        _ => c.to_string(),
    }
}

/// `"abc" "def"` → `abcdef`; an unquoted value stays as it is. Escapes `\"` and `\\` are resolved.
pub fn unquote_txt(c: &str) -> String {
    let c = c.trim();
    if !c.starts_with('"') {
        return c.to_string();
    }
    let mut out = String::new();
    let mut chars = c.chars().peekable();
    let mut in_q = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_q = !in_q,
            '\\' if in_q => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            _ if in_q => out.push(ch),
            _ => {} // whitespace between strings
        }
    }
    out
}

fn host_label_ok(l: &str, first: bool) -> bool {
    if first && l == "*" {
        return true;
    }
    !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !l.starts_with('-') && !l.ends_with('-')
}

/// A DNS owner or target name (underscores allowed: _dmarc, _domainkey, SRV).
pub fn valid_name(n: &str) -> Result<(), String> {
    let n = norm_name(n);
    if n.is_empty() || n.len() > 253 {
        return Err("A name must be 1–253 characters.".into());
    }
    for (i, l) in n.split('.').enumerate() {
        if !host_label_ok(l, i == 0) {
            return Err(format!("\"{n}\" is not a valid DNS name."));
        }
    }
    Ok(())
}

/// The record's full name inside `zone`: "@" = the zone, a name already ending in the zone stays, anything else
/// is relative to the zone.
pub fn qualify(name: &str, zone: Option<&str>) -> String {
    let n = norm_name(name);
    let Some(z) = zone.map(norm_name) else { return n };
    if n.is_empty() || n == "@" {
        return z;
    }
    if n == z || n.ends_with(&format!(".{z}")) {
        return n;
    }
    format!("{n}.{z}")
}

/// `flags tag value` (value quoted or not).
pub fn parse_caa(c: &str) -> Result<(u8, String, String), String> {
    let c = c.trim();
    let mut it = c.splitn(3, char::is_whitespace);
    let flags: u8 = it.next().and_then(|f| f.parse().ok()).ok_or("CAA: flags must be 0–255.")?;
    let tag = it.next().map(|t| t.to_ascii_lowercase()).ok_or("CAA: missing tag.")?;
    let value = unquote_txt(it.next().unwrap_or("").trim());
    if !["issue", "issuewild", "iodef", "issuemail", "issuevmc"].contains(&tag.as_str()) {
        return Err("CAA tag: issue, issuewild, iodef, issuemail or issuevmc.".into());
    }
    match tag.as_str() {
        "iodef" if !(value.starts_with("mailto:") || value.starts_with("https://") || value.starts_with("http://")) => {
            return Err("CAA iodef: a mailto: or https:// URL.".into());
        }
        "issue" | "issuewild" | "issuemail" | "issuevmc" if value != ";" => {
            let domain = value.split(';').next().unwrap_or("").trim();
            if domain.is_empty() && !value.starts_with(';') {
                return Err("CAA issue: a CA domain (e.g. letsencrypt.org) or \";\" to forbid issuance.".into());
            }
            if !domain.is_empty() {
                valid_name(domain).map_err(|_| format!("CAA: \"{domain}\" is not a CA domain."))?;
            }
        }
        _ => {}
    }
    Ok((flags, tag, value))
}

/// Validate a submitted record and build the Cloudflare request body. `zone` (when known) qualifies relative names.
pub fn to_cf(r: &RecordInput, zone: Option<&str>) -> Result<Value, String> {
    let typ = r.typ.trim().to_ascii_uppercase();
    if !TYPES.contains(&typ.as_str()) {
        return Err(format!("Record type: {}.", TYPES.join(", ")));
    }
    let name = qualify(&r.name, zone);
    valid_name(&name)?;
    if let Some(z) = zone {
        let z = norm_name(z);
        if name != z && !name.ends_with(&format!(".{z}")) {
            return Err(format!("{name} is outside the zone {z}."));
        }
    }
    if r.ttl != 1 && !(TTL_MIN..=TTL_MAX).contains(&r.ttl) {
        return Err(format!("TTL: auto (1) or {TTL_MIN}–{TTL_MAX} seconds."));
    }
    if r.proxied && !PROXIABLE.contains(&typ.as_str()) {
        return Err("Only A, AAAA and CNAME records can go through Cloudflare's proxy.".into());
    }
    let content = r.content.trim();
    if content.is_empty() {
        return Err("Content is required.".into());
    }
    if content.len() > 4096 {
        return Err("Content is too long (4096 characters at most).".into());
    }
    if let Some(c) = &r.comment {
        if c.chars().count() > 100 || c.chars().any(|ch| ch.is_control()) {
            return Err("Comment: up to 100 characters, one line.".into());
        }
    }
    let ttl = if r.proxied { 1 } else { r.ttl };
    let mut v = json!({"type": typ, "name": name, "ttl": ttl, "proxied": r.proxied && PROXIABLE.contains(&typ.as_str())});
    match typ.as_str() {
        "A" => {
            let ip: Ipv4Addr = content.parse().map_err(|_| format!("\"{content}\" is not an IPv4 address."))?;
            v["content"] = json!(ip.to_string());
        }
        "AAAA" => {
            let ip: Ipv6Addr = content.parse().map_err(|_| format!("\"{content}\" is not an IPv6 address."))?;
            v["content"] = json!(ip.to_string());
        }
        "CNAME" | "NS" | "PTR" => {
            valid_name(content)?;
            if typ == "CNAME" && norm_name(content) == name {
                return Err("A CNAME cannot point to itself.".into());
            }
            v["content"] = json!(norm_name(content));
        }
        "MX" => {
            // RFC 7505 null MX: "." with preference 0
            if content == "." {
                v["content"] = json!(".");
                v["priority"] = json!(r.priority.unwrap_or(0));
            } else {
                valid_name(content)?;
                v["content"] = json!(norm_name(content));
                v["priority"] = json!(r.priority.unwrap_or(10));
            }
        }
        "TXT" => {
            let t = unquote_txt(content);
            if t.is_empty() {
                return Err("TXT content is empty.".into());
            }
            if t.len() > 2048 {
                return Err("TXT content: 2048 characters at most.".into());
            }
            v["content"] = json!(t);
        }
        "SRV" => {
            let labels: Vec<&str> = name.split('.').collect();
            if labels.len() < 3 || !labels[0].starts_with('_') || !labels[1].starts_with('_') {
                return Err("SRV name: _service._proto.name (e.g. _sip._tcp.example.com).".into());
            }
            let p: Vec<&str> = content.split_whitespace().collect();
            let (prio, rest) = match p.len() {
                3 => (r.priority.unwrap_or(10), &p[..]),
                4 => (p[0].parse::<u16>().map_err(|_| "SRV priority must be 0–65535.")?, &p[1..]),
                _ => return Err("SRV content: \"weight port target\" (priority in its own field).".into()),
            };
            let weight: u16 = rest[0].parse().map_err(|_| "SRV weight must be 0–65535.")?;
            let port: u16 = rest[1].parse().map_err(|_| "SRV port must be 0–65535.")?;
            let target = norm_name(rest[2]);
            if target != "." && target.is_empty() {
                return Err("SRV target is required.".into());
            }
            if target != "." {
                valid_name(&target)?;
            }
            v["data"] = json!({"priority": prio, "weight": weight, "port": port, "target": target});
            v["priority"] = json!(prio);
            v["content"] = json!(format!("{weight} {port} {target}"));
        }
        "CAA" => {
            let (flags, tag, value) = parse_caa(content)?;
            v["data"] = json!({"flags": flags, "tag": tag, "value": value});
            v["content"] = json!(format!("{flags} {tag} \"{value}\""));
        }
        _ => unreachable!(),
    }
    if let Some(c) = r.comment.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        v["comment"] = json!(c);
    }
    Ok(v)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Conflict {
    /// "error": Cloudflare/DNS will refuse or misbehave; "warn": probably a mistake
    pub level: &'static str,
    pub name: String,
    pub code: &'static str,
    pub message: String,
    pub ids: Vec<String>,
}

/// Problems in a zone's records.
pub fn conflicts(recs: &[Rec]) -> Vec<Conflict> {
    let mut by_name: BTreeMap<&str, Vec<&Rec>> = BTreeMap::new();
    for r in recs {
        by_name.entry(r.name.as_str()).or_default().push(r);
    }
    let mut out = Vec::new();
    let ids = |v: &[&Rec]| v.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    for (name, rs) in &by_name {
        let cnames: Vec<&Rec> = rs.iter().copied().filter(|r| r.typ == "CNAME").collect();
        if cnames.len() > 1 {
            out.push(Conflict { level: "error", name: name.to_string(), code: "cname_multiple", message: format!("{name} has {} CNAME records; only one is allowed.", cnames.len()), ids: ids(&cnames) });
        }
        if !cnames.is_empty() && rs.len() > cnames.len() {
            out.push(Conflict { level: "error", name: name.to_string(), code: "cname_with_others", message: format!("{name} has a CNAME next to other records; a CNAME must be the only record of its name."), ids: ids(rs) });
        }
        // identical records
        let mut seen: BTreeMap<(String, String, String), Vec<&Rec>> = BTreeMap::new();
        for r in rs {
            seen.entry(r.key()).or_default().push(r);
        }
        for ((typ, _, content), dup) in seen.iter().filter(|(_, v)| v.len() > 1) {
            out.push(Conflict { level: "warn", name: name.to_string(), code: "duplicate", message: format!("{typ} {name} → {content} exists {} times.", dup.len()), ids: ids(dup) });
        }
        for typ in ["A", "AAAA"] {
            let v: Vec<&Rec> = rs.iter().copied().filter(|r| r.typ == typ).collect();
            let distinct: std::collections::BTreeSet<String> = v.iter().map(|r| norm_content(typ, &r.content)).collect();
            if distinct.len() > 1 {
                out.push(Conflict {
                    level: "warn",
                    name: name.to_string(),
                    code: "multiple_addresses",
                    message: format!("{name} has {} different {typ} addresses: visitors are spread between them (round robin). Remove the old one if this is a move.", distinct.len()),
                    ids: ids(&v),
                });
            }
            if v.len() > 1 && v.iter().any(|r| r.proxied) && v.iter().any(|r| !r.proxied) {
                out.push(Conflict { level: "warn", name: name.to_string(), code: "mixed_proxy", message: format!("{name}: some {typ} records are proxied by Cloudflare and others are not."), ids: ids(&v) });
            }
        }
        let spf: Vec<&Rec> = rs.iter().copied().filter(|r| r.typ == "TXT" && unquote_txt(&r.content).trim_start().to_ascii_lowercase().starts_with("v=spf1")).collect();
        if spf.len() > 1 {
            out.push(Conflict { level: "error", name: name.to_string(), code: "spf_multiple", message: format!("{name} has {} SPF records; receivers treat that as a permanent error. Merge them into one.", spf.len()), ids: ids(&spf) });
        }
        if name.starts_with("_dmarc.") {
            let d: Vec<&Rec> = rs.iter().copied().filter(|r| r.typ == "TXT" && unquote_txt(&r.content).trim_start().to_ascii_uppercase().starts_with("V=DMARC1")).collect();
            if d.len() > 1 {
                out.push(Conflict { level: "error", name: name.to_string(), code: "dmarc_multiple", message: format!("{name} has {} DMARC records; receivers ignore all of them.", d.len()), ids: ids(&d) });
            }
        }
    }
    // MX / NS targets that are CNAMEs in this zone
    for r in recs.iter().filter(|r| r.typ == "MX" || r.typ == "NS") {
        let target = norm_name(&r.content);
        if let Some(c) = by_name.get(target.as_str()).and_then(|v| v.iter().find(|x| x.typ == "CNAME")) {
            out.push(Conflict {
                level: "warn",
                name: r.name.clone(),
                code: "target_is_cname",
                message: format!("{} {} points to {target}, which is a CNAME; it must point to a name with A/AAAA records.", r.typ, r.name),
                ids: vec![r.id.clone(), c.id.clone()],
            });
        }
    }
    out
}

/// Warnings for one record (attached to each row of the list).
pub fn warnings_by_id(c: &[Conflict]) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for x in c {
        for id in &x.ids {
            m.entry(id.clone()).or_default().push(x.message.clone());
        }
    }
    m
}

/// Would adding/changing `new` (replacing `replacing` when it is an update) break the CNAME rule? An error message.
pub fn blocks(new: &Value, existing: &[Rec], replacing: Option<&str>) -> Option<String> {
    let typ = new["type"].as_str().unwrap_or("");
    let name = norm_name(new["name"].as_str().unwrap_or(""));
    let others: Vec<&Rec> = existing.iter().filter(|r| r.name == name && Some(r.id.as_str()) != replacing).collect();
    if typ == "CNAME" && !others.is_empty() {
        return Some(format!("{name} already has {} record(s); a CNAME must be the only record of its name.", others.len()));
    }
    if typ != "CNAME" && others.iter().any(|r| r.typ == "CNAME") {
        return Some(format!("{name} is a CNAME; remove it before adding other records with that name."));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inp(typ: &str, name: &str, content: &str) -> RecordInput {
        RecordInput { typ: typ.into(), name: name.into(), content: content.into(), proxied: false, ttl: 1, priority: None, comment: None }
    }

    fn rec(id: &str, typ: &str, name: &str, content: &str) -> Rec {
        Rec { id: id.into(), typ: typ.into(), name: name.into(), content: content.into(), ttl: 1, proxied: false, priority: None, comment: None }
    }

    #[test]
    fn qualifies_names() {
        assert_eq!(qualify("@", Some("example.com")), "example.com");
        assert_eq!(qualify("www", Some("example.com")), "www.example.com");
        assert_eq!(qualify("WWW.Example.com.", Some("example.com")), "www.example.com");
        assert_eq!(qualify("www.example.com", None), "www.example.com");
    }

    #[test]
    fn validates_basic_types() {
        let z = Some("example.com");
        assert_eq!(to_cf(&inp("A", "www", "192.0.2.1"), z).unwrap()["name"], "www.example.com");
        assert!(to_cf(&inp("A", "www", "2001:db8::1"), z).is_err());
        assert_eq!(to_cf(&inp("AAAA", "www", "2001:DB8:0::1"), z).unwrap()["content"], "2001:db8::1");
        assert!(to_cf(&inp("CNAME", "www", "www.example.com"), z).is_err(), "self CNAME");
        assert!(to_cf(&inp("A", "bad_label!", "192.0.2.1"), z).is_err());
        assert!(to_cf(&inp("A", "www.other.org", "192.0.2.1"), Some("other.org")).is_ok());
        let mut mx = inp("MX", "@", "Mail.Example.com.");
        assert_eq!(to_cf(&mx, z).unwrap()["priority"], 10);
        mx.priority = Some(5);
        let v = to_cf(&mx, z).unwrap();
        assert_eq!((v["content"].as_str(), v["priority"].as_u64()), (Some("mail.example.com"), Some(5)));
        assert_eq!(to_cf(&inp("MX", "@", "."), z).unwrap()["priority"], 0);
        assert!(to_cf(&inp("XYZ", "@", "x"), z).is_err());
    }

    #[test]
    fn ttl_and_proxy_rules() {
        let z = Some("example.com");
        let mut r = inp("A", "www", "192.0.2.1");
        r.ttl = 10;
        assert!(to_cf(&r, z).is_err());
        r.ttl = 300;
        r.proxied = true;
        assert_eq!(to_cf(&r, z).unwrap()["ttl"], 1, "proxied records are always automatic TTL");
        let mut t = inp("TXT", "@", "hello");
        t.proxied = true;
        assert!(to_cf(&t, z).is_err());
        let mut m = inp("MX", "@", "mail.example.com");
        m.proxied = true;
        assert!(to_cf(&m, z).is_err());
    }

    #[test]
    fn srv_and_caa() {
        let z = Some("example.com");
        let mut s = inp("SRV", "_sip._tcp", "5 5060 sip.example.com.");
        s.priority = Some(20);
        let v = to_cf(&s, z).unwrap();
        assert_eq!(v["data"], json!({"priority": 20, "weight": 5, "port": 5060, "target": "sip.example.com"}));
        assert_eq!(v["name"], "_sip._tcp.example.com");
        let v = to_cf(&inp("SRV", "_imaps._tcp", "0 1 993 mail.example.com"), z).unwrap();
        assert_eq!(v["data"]["priority"], 0);
        assert!(to_cf(&inp("SRV", "sip", "1 2 host"), z).is_err(), "name without _service._proto");
        assert!(to_cf(&inp("SRV", "_sip._tcp", "1 70000 host.example.com"), z).is_err());
        let v = to_cf(&inp("CAA", "@", "0 issue \"letsencrypt.org\""), z).unwrap();
        assert_eq!(v["data"], json!({"flags": 0, "tag": "issue", "value": "letsencrypt.org"}));
        assert!(to_cf(&inp("CAA", "@", "0 issue \";\""), z).is_ok());
        assert!(to_cf(&inp("CAA", "@", "0 iodef \"mailto:sec@example.com\""), z).is_ok());
        assert!(to_cf(&inp("CAA", "@", "0 iodef \"sec@example.com\""), z).is_err());
        assert!(to_cf(&inp("CAA", "@", "300 issue x.org"), z).is_err());
        assert!(to_cf(&inp("CAA", "@", "0 policy x"), z).is_err());
    }

    #[test]
    fn txt_unquoting() {
        assert_eq!(unquote_txt("\"v=spf1 \" \"-all\""), "v=spf1 -all");
        assert_eq!(unquote_txt("plain text"), "plain text");
        assert_eq!(unquote_txt("\"a\\\"b\""), "a\"b");
        assert_eq!(to_cf(&inp("TXT", "@", "\"x\" \"y\""), Some("example.com")).unwrap()["content"], "xy");
    }

    #[test]
    fn conflicts_found() {
        let recs = vec![
            rec("1", "CNAME", "www.example.com", "example.com"),
            rec("2", "A", "www.example.com", "192.0.2.1"),
            rec("3", "A", "example.com", "192.0.2.1"),
            rec("4", "A", "example.com", "192.0.2.9"),
            rec("5", "TXT", "example.com", "v=spf1 mx -all"),
            rec("6", "TXT", "example.com", "\"v=spf1 a ~all\""),
            rec("7", "MX", "example.com", "alias.example.com"),
            rec("8", "CNAME", "alias.example.com", "example.com"),
            rec("9", "TXT", "_dmarc.example.com", "v=DMARC1; p=none"),
            rec("10", "TXT", "_dmarc.example.com", "v=DMARC1; p=reject"),
            rec("11", "A", "dup.example.com", "192.0.2.5"),
            rec("12", "A", "dup.example.com", "192.0.2.5"),
        ];
        let c = conflicts(&recs);
        let codes: Vec<&str> = c.iter().map(|x| x.code).collect();
        for want in ["cname_with_others", "multiple_addresses", "spf_multiple", "target_is_cname", "dmarc_multiple", "duplicate"] {
            assert!(codes.contains(&want), "missing {want}: {codes:?}");
        }
        assert!(!codes.contains(&"cname_multiple"));
        let w = warnings_by_id(&c);
        assert!(w.contains_key("1") && w.contains_key("12"));
        assert!(conflicts(&[rec("1", "A", "a.example.com", "192.0.2.1")]).is_empty());
    }

    #[test]
    fn blocks_cname_rule() {
        let existing = vec![rec("1", "A", "www.example.com", "192.0.2.1"), rec("2", "CNAME", "blog.example.com", "x.example.net")];
        assert!(blocks(&json!({"type": "CNAME", "name": "www.example.com"}), &existing, None).is_some());
        assert!(blocks(&json!({"type": "CNAME", "name": "www.example.com"}), &existing, Some("1")).is_none(), "replacing the only record");
        assert!(blocks(&json!({"type": "TXT", "name": "blog.example.com"}), &existing, None).is_some());
        assert!(blocks(&json!({"type": "A", "name": "new.example.com"}), &existing, None).is_none());
    }

    #[test]
    fn from_cloudflare_shapes() {
        let srv = Rec::from_cf(&json!({"id": "a", "type": "SRV", "name": "_sip._tcp.example.com", "content": "10 5 5060 sip.example.com", "ttl": 1}));
        assert_eq!((srv.priority, srv.content.as_str()), (Some(10), "5 5060 sip.example.com"));
        let srv2 = Rec::from_cf(&json!({"id": "b", "type": "SRV", "name": "_x._tcp.example.com", "content": "", "data": {"priority": 1, "weight": 2, "port": 3, "target": "t.example.com"}}));
        assert_eq!((srv2.priority, srv2.content.as_str()), (Some(1), "2 3 t.example.com"));
        let caa = Rec::from_cf(&json!({"id": "c", "type": "CAA", "name": "example.com", "content": "0 issue letsencrypt.org", "data": {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}}));
        assert_eq!(caa.content, "0 issue \"letsencrypt.org\"");
        assert_eq!(norm_content("CAA", "0 issue letsencrypt.org"), norm_content("CAA", "0 ISSUE \"letsencrypt.org\""));
    }
}
