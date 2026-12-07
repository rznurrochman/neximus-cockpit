//! BIND zone files: export a zone's records, parse an uploaded file (RFC 1035 master file subset: $ORIGIN, $TTL,
//! omitted owners, relative names, parentheses, comments, quoted strings) and plan the changes against the zone.
//! Cloudflare's proxy state travels in `; cf-proxied:true` comments, like Cloudflare's own export.
use super::records::{self, norm_name, Rec, RecordInput};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// One zone file. `generated` = RFC 3339 time for the header comment.
pub fn export(zone: &str, recs: &[Rec], generated: &str) -> String {
    let zone = norm_name(zone);
    let mut s = format!(
        ";; Zone file for {zone}\n;; Exported by Neximus Cockpit, {generated}\n;; TTL 1 = automatic (Cloudflare); \"cf-proxied:true\" marks records proxied by Cloudflare.\n$ORIGIN {zone}.\n$TTL 3600\n"
    );
    let mut sorted: Vec<&Rec> = recs.iter().filter(|r| records::TYPES.contains(&r.typ.as_str())).collect();
    sorted.sort_by(|a, b| (a.name.len(), &a.name, &a.typ, &a.content).cmp(&(b.name.len(), &b.name, &b.typ, &b.content)));
    let mut last_type = "";
    for r in sorted {
        if r.typ != last_type {
            s.push_str(&format!("\n;; {} records\n", r.typ));
            last_type = &r.typ;
        }
        let rdata = match r.typ.as_str() {
            "CNAME" | "NS" | "PTR" => dot(&r.content),
            "MX" => format!("{} {}", r.priority.unwrap_or(0), if r.content.trim() == "." { ".".into() } else { dot(&r.content) }),
            "SRV" => {
                let p: Vec<&str> = r.content.split_whitespace().collect();
                if p.len() == 3 {
                    format!("{} {} {} {}", r.priority.unwrap_or(0), p[0], p[1], dot(p[2]))
                } else {
                    r.content.clone()
                }
            }
            "TXT" => quote_txt(&records::unquote_txt(&r.content)),
            "CAA" => match records::parse_caa(&r.content) {
                Ok((f, t, v)) => format!("{f} {t} {}", quote_txt(&v)),
                Err(_) => r.content.clone(),
            },
            _ => r.content.clone(),
        };
        let mut line = format!("{}.\t{}\tIN\t{}\t{}", r.name, r.ttl, r.typ, rdata);
        if r.proxied {
            line.push_str(" ; cf-proxied:true");
        }
        s.push_str(&line);
        s.push('\n');
    }
    s
}

fn dot(n: &str) -> String {
    let n = norm_name(n);
    if n.is_empty() { ".".into() } else { format!("{n}.") }
}

/// `"…"` strings of at most 255 bytes each (DNS character-string limit), quotes and backslashes escaped.
pub fn quote_txt(t: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for ch in t.chars() {
        if cur.len() + ch.len_utf8() > 255 {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() || parts.is_empty() {
        parts.push(cur);
    }
    parts.iter().map(|p| format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\""))).collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Note {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Parsed {
    pub records: Vec<(usize, RecordInput)>,
    /// lines skipped on purpose (SOA, apex NS, types the editor does not manage)
    pub ignored: Vec<Note>,
    pub errors: Vec<Note>,
}

/// Tokens of one logical entry (parentheses joined), its first physical line, whether it started with a blank
/// (= same owner as before) and its comment text.
struct Entry {
    line: usize,
    blank_owner: bool,
    tokens: Vec<String>,
    comment: String,
}

fn tokenize(text: &str) -> Result<Vec<Entry>, Note> {
    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    let mut depth = 0i32;
    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        let mut chars = raw.chars().peekable();
        if cur.is_none() {
            cur = Some(Entry { line: ln, blank_owner: raw.starts_with(' ') || raw.starts_with('\t'), tokens: vec![], comment: String::new() });
        }
        let e = cur.as_mut().expect("entry");
        let mut tok = String::new();
        let mut in_q = false;
        while let Some(c) = chars.next() {
            if in_q {
                tok.push(c);
                match c {
                    '\\' => {
                        if let Some(n) = chars.next() {
                            tok.push(n);
                        }
                    }
                    '"' => in_q = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => {
                    in_q = true;
                    tok.push(c);
                }
                ';' => {
                    let rest: String = chars.by_ref().collect();
                    e.comment.push_str(rest.trim());
                    e.comment.push(' ');
                    break;
                }
                '(' => {
                    if !tok.is_empty() {
                        e.tokens.push(std::mem::take(&mut tok));
                    }
                    depth += 1;
                }
                ')' => {
                    if !tok.is_empty() {
                        e.tokens.push(std::mem::take(&mut tok));
                    }
                    depth -= 1;
                    if depth < 0 {
                        return Err(Note { line: ln, message: "Unbalanced \")\".".into() });
                    }
                }
                c if c.is_whitespace() => {
                    if !tok.is_empty() {
                        e.tokens.push(std::mem::take(&mut tok));
                    }
                }
                _ => tok.push(c),
            }
        }
        if in_q {
            return Err(Note { line: ln, message: "Unterminated quoted string.".into() });
        }
        if !tok.is_empty() {
            e.tokens.push(tok);
        }
        if depth == 0 {
            let e = cur.take().expect("entry");
            if !e.tokens.is_empty() {
                out.push(e);
            }
        }
    }
    if depth != 0 {
        return Err(Note { line: text.lines().count(), message: "Unclosed \"(\".".into() });
    }
    Ok(out)
}

const CLASSES: &[&str] = &["IN", "CH", "HS", "CS"];
/// Types we recognise but leave to Cloudflare / do not edit.
const OTHER_TYPES: &[&str] = &["SOA", "DS", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "HTTPS", "SVCB", "TLSA", "LOC", "SSHFP", "URI", "NAPTR", "SPF", "CERT", "SMIMEA", "DNAME", "HINFO", "RP", "OPENPGPKEY", "AFSDB", "APL", "DHCID", "IPSECKEY", "KX"];

fn is_type(t: &str) -> bool {
    let u = t.to_ascii_uppercase();
    records::TYPES.contains(&u.as_str()) || OTHER_TYPES.contains(&u.as_str())
}

fn parse_ttl(t: &str) -> Option<u32> {
    // plain seconds or BIND units (1h30m, 1d, 2w)
    if let Ok(n) = t.parse::<u32>() {
        return Some(n);
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    for c in t.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else {
            let n: u64 = num.parse().ok()?;
            num.clear();
            total += n * match c.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return None,
            };
        }
    }
    if !num.is_empty() {
        return None;
    }
    u32::try_from(total).ok()
}

/// Absolute name from a zone-file name: "@" = origin, "name." absolute, else relative to the origin.
fn absolute(n: &str, origin: &str) -> String {
    if n == "@" {
        return origin.to_string();
    }
    if let Some(a) = n.strip_suffix('.') {
        return a.to_ascii_lowercase();
    }
    if origin.is_empty() { n.to_ascii_lowercase() } else { format!("{}.{origin}", n.to_ascii_lowercase()) }
}

/// Parse a zone file for `zone`. Records outside the zone, SOA, NS at the apex and unsupported types are listed as
/// ignored; malformed lines as errors. Each record is validated like a record typed into the editor.
pub fn parse(zone: &str, text: &str) -> Parsed {
    let zone = norm_name(zone);
    let mut p = Parsed::default();
    if text.len() > 2 * 1024 * 1024 {
        p.errors.push(Note { line: 0, message: "The zone file is larger than 2 MB.".into() });
        return p;
    }
    let entries = match tokenize(text) {
        Ok(e) => e,
        Err(n) => {
            p.errors.push(n);
            return p;
        }
    };
    let mut origin = zone.clone();
    let mut default_ttl: Option<u32> = None;
    let mut last_owner: Option<String> = None;
    for e in entries {
        let t = &e.tokens;
        let first = t[0].as_str();
        if first.starts_with('$') {
            match first.to_ascii_uppercase().as_str() {
                "$ORIGIN" => match t.get(1) {
                    Some(o) => origin = absolute(o, &origin),
                    None => p.errors.push(Note { line: e.line, message: "$ORIGIN needs a name.".into() }),
                },
                "$TTL" => match t.get(1).and_then(|v| parse_ttl(v)) {
                    Some(v) => default_ttl = Some(v),
                    None => p.errors.push(Note { line: e.line, message: "$TTL needs a number of seconds.".into() }),
                },
                "$INCLUDE" => p.errors.push(Note { line: e.line, message: "$INCLUDE is not supported: paste the included records instead.".into() }),
                _ => p.errors.push(Note { line: e.line, message: format!("Unknown directive {first}.") }),
            }
            continue;
        }
        let mut i = 0;
        let owner = if e.blank_owner {
            match &last_owner {
                Some(o) => o.clone(),
                None => {
                    p.errors.push(Note { line: e.line, message: "A record without a name before any named record.".into() });
                    continue;
                }
            }
        } else {
            i = 1;
            absolute(first, &origin)
        };
        last_owner = Some(owner.clone());
        // [ttl] [class] type, in either order
        let mut ttl: Option<u32> = None;
        for _ in 0..2 {
            match t.get(i) {
                Some(x) if CLASSES.contains(&x.to_ascii_uppercase().as_str()) => i += 1,
                Some(x) if !is_type(x) && parse_ttl(x).is_some() && ttl.is_none() => {
                    ttl = parse_ttl(x);
                    i += 1;
                }
                _ => {}
            }
        }
        let Some(typ) = t.get(i).map(|x| x.to_ascii_uppercase()) else {
            p.errors.push(Note { line: e.line, message: "Missing record type.".into() });
            continue;
        };
        if let Some(c) = t.get(i).filter(|x| CLASSES.contains(&x.to_ascii_uppercase().as_str())) {
            p.errors.push(Note { line: e.line, message: format!("Unexpected class {c}.") });
            continue;
        }
        let rdata: Vec<&str> = t[i + 1..].iter().map(String::as_str).collect();
        if !is_type(&typ) {
            p.errors.push(Note { line: e.line, message: format!("Unknown record type {typ}.") });
            continue;
        }
        if owner != zone && !owner.ends_with(&format!(".{zone}")) {
            p.ignored.push(Note { line: e.line, message: format!("{owner} is outside the zone {zone}.") });
            continue;
        }
        if typ == "SOA" {
            p.ignored.push(Note { line: e.line, message: "SOA is managed by Cloudflare.".into() });
            continue;
        }
        if typ == "NS" && owner == zone {
            p.ignored.push(Note { line: e.line, message: "NS records at the zone apex are managed by Cloudflare.".into() });
            continue;
        }
        if !records::TYPES.contains(&typ.as_str()) {
            p.ignored.push(Note { line: e.line, message: format!("{typ} records are not managed by this editor.") });
            continue;
        }
        if rdata.is_empty() {
            p.errors.push(Note { line: e.line, message: format!("{typ} record without data.") });
            continue;
        }
        let target = |s: &str| absolute(s, &origin);
        let (content, priority) = match typ.as_str() {
            "CNAME" | "NS" | "PTR" => (target(rdata[0]), None),
            "MX" => {
                let Some(pr) = rdata[0].parse::<u16>().ok().filter(|_| rdata.len() == 2) else {
                    p.errors.push(Note { line: e.line, message: "MX: \"preference host\".".into() });
                    continue;
                };
                (if rdata[1] == "." { ".".to_string() } else { target(rdata[1]) }, Some(pr))
            }
            "SRV" => {
                if rdata.len() != 4 {
                    p.errors.push(Note { line: e.line, message: "SRV: \"priority weight port target\".".into() });
                    continue;
                }
                let Ok(pr) = rdata[0].parse::<u16>() else {
                    p.errors.push(Note { line: e.line, message: "SRV priority must be 0–65535.".into() });
                    continue;
                };
                (format!("{} {} {}", rdata[1], rdata[2], if rdata[3] == "." { ".".into() } else { target(rdata[3]) }), Some(pr))
            }
            "TXT" => (txt_rdata(&rdata), None),
            "CAA" => (rdata.join(" "), None),
            _ => (rdata.join(" "), None),
        };
        let proxied = e.comment.to_ascii_lowercase().contains("cf-proxied:true");
        let ttl = ttl.or(default_ttl).unwrap_or(1);
        // Cloudflare's range; anything else becomes automatic with a note
        let ttl = if ttl == 1 || (records::TTL_MIN..=records::TTL_MAX).contains(&ttl) {
            ttl
        } else {
            p.ignored.push(Note { line: e.line, message: format!("TTL {ttl} is outside Cloudflare's range; automatic TTL is used.") });
            1
        };
        let input = RecordInput { typ: typ.clone(), name: owner.clone(), content, proxied, ttl, priority, comment: None };
        match records::to_cf(&input, Some(&zone)) {
            Ok(_) => p.records.push((e.line, input)),
            Err(m) => p.errors.push(Note { line: e.line, message: m }),
        }
    }
    p
}

/// TXT rdata: quoted strings are concatenated (DNS character-strings); unquoted words are joined with spaces.
fn txt_rdata(rdata: &[&str]) -> String {
    if rdata.iter().all(|r| r.starts_with('"')) {
        rdata.iter().map(|r| records::unquote_txt(r)).collect()
    } else {
        rdata.iter().map(|r| records::unquote_txt(r)).collect::<Vec<_>>().join(" ")
    }
}

/// What applying a zone file would do.
#[derive(Debug, Default, Serialize)]
pub struct Plan {
    pub create: Vec<RecordInput>,
    /// (existing record, new values)
    pub update: Vec<(Rec, RecordInput)>,
    pub delete: Vec<Rec>,
    pub unchanged: usize,
}

impl Plan {
    pub fn to_json(&self) -> Value {
        json!({
            "create": self.create,
            "update": self.update.iter().map(|(r, n)| json!({"id": r.id, "from": r.to_json(), "to": n})).collect::<Vec<_>>(),
            "delete": self.delete.iter().map(Rec::to_json).collect::<Vec<_>>(),
            "unchanged": self.unchanged,
        })
    }
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.create.is_empty() && self.update.is_empty() && self.delete.is_empty()
    }
}

fn input_key(r: &RecordInput, zone: &str) -> (String, String, String) {
    Rec { id: String::new(), typ: r.typ.to_ascii_uppercase(), name: records::qualify(&r.name, Some(zone)), content: r.content.clone(), ttl: r.ttl, proxied: r.proxied, priority: r.priority, comment: None }.key()
}

/// Compare the wanted records with the zone. Identical records are kept (updated only when TTL or proxy state
/// differ); a single changed record of a type+name is an update; the rest are creates. With `delete_missing`,
/// records of managed types absent from the file are deleted.
pub fn plan(zone: &str, current: &[Rec], wanted: &[RecordInput], delete_missing: bool) -> Plan {
    let zone = norm_name(zone);
    let mut plan = Plan::default();
    let managed: Vec<&Rec> = current.iter().filter(|r| records::TYPES.contains(&r.typ.as_str()) && !(r.typ == "NS" && r.name == zone)).collect();
    let mut used = vec![false; managed.len()];
    let mut rest: Vec<&RecordInput> = Vec::new();
    for w in wanted {
        let k = input_key(w, &zone);
        match managed.iter().enumerate().find(|(i, r)| !used[*i] && r.key() == k) {
            Some((i, r)) => {
                used[i] = true;
                let proxied_differs = records::PROXIABLE.contains(&r.typ.as_str()) && r.proxied != w.proxied;
                if r.ttl != w.ttl || proxied_differs {
                    plan.update.push(((*r).clone(), w.clone()));
                } else {
                    plan.unchanged += 1;
                }
            }
            None => rest.push(w),
        }
    }
    // pair leftovers by type+name when both sides have exactly one
    let mut wanted_by: BTreeMap<(String, String), Vec<&RecordInput>> = BTreeMap::new();
    for w in &rest {
        wanted_by.entry((w.typ.to_ascii_uppercase(), records::qualify(&w.name, Some(&zone)))).or_default().push(w);
    }
    for ((typ, name), ws) in wanted_by {
        let left: Vec<usize> = managed.iter().enumerate().filter(|(i, r)| !used[*i] && r.typ == typ && r.name == name).map(|(i, _)| i).collect();
        if ws.len() == 1 && left.len() == 1 {
            used[left[0]] = true;
            plan.update.push((managed[left[0]].clone(), ws[0].clone()));
        } else {
            plan.create.extend(ws.into_iter().cloned());
        }
    }
    if delete_missing {
        for (i, r) in managed.iter().enumerate() {
            if !used[i] {
                plan.delete.push((*r).clone());
            }
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, typ: &str, name: &str, content: &str, prio: Option<u16>) -> Rec {
        Rec { id: id.into(), typ: typ.into(), name: name.into(), content: content.into(), ttl: 1, proxied: false, priority: prio, comment: None }
    }

    const ZONE: &str = r#"
$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. admin.example.com. (
        2026120601 ; serial
        3600 900 604800 300 )
@       IN  NS   ns1.cloudflare.com.
@       300 IN  A    192.0.2.1 ; cf-proxied:true
        IN  AAAA 2001:db8::1
www     IN  CNAME @
mail        A    192.0.2.2
@       IN  MX   10 mail
@       IN  TXT  "v=spf1 mx " "-all"
_dmarc  IN  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
_sip._tcp IN SRV 10 5 5060 sip.example.com.
@       IN  CAA  0 issue "letsencrypt.org"
other.org. IN A 192.0.2.9
@       IN  HTTPS 1 . alpn=h2
bad     IN  A    999.1.1.1
"#;

    #[test]
    fn parses_a_zone_file() {
        let p = parse("example.com", ZONE);
        let recs: Vec<(String, String, String)> = p.records.iter().map(|(_, r)| (r.typ.clone(), r.name.clone(), r.content.clone())).collect();
        assert!(recs.contains(&("A".into(), "example.com".into(), "192.0.2.1".into())));
        assert!(recs.contains(&("AAAA".into(), "example.com".into(), "2001:db8::1".into())), "blank owner = previous owner");
        assert!(recs.contains(&("CNAME".into(), "www.example.com".into(), "example.com".into())));
        assert!(recs.contains(&("A".into(), "mail.example.com".into(), "192.0.2.2".into())), "TTL and class optional");
        assert!(recs.contains(&("MX".into(), "example.com".into(), "mail.example.com".into())));
        assert!(recs.contains(&("TXT".into(), "example.com".into(), "v=spf1 mx -all".into())), "quoted strings joined");
        assert!(recs.contains(&("SRV".into(), "_sip._tcp.example.com".into(), "5 5060 sip.example.com".into())));
        let a = p.records.iter().find(|(_, r)| r.typ == "A" && r.name == "example.com").unwrap();
        assert!(a.1.proxied);
        assert_eq!(a.1.ttl, 300);
        let aaaa = p.records.iter().find(|(_, r)| r.typ == "AAAA").unwrap();
        assert_eq!(aaaa.1.ttl, 3600, "$TTL default");
        let ignored: Vec<&str> = p.ignored.iter().map(|n| n.message.as_str()).collect();
        assert!(ignored.iter().any(|m| m.contains("SOA")));
        assert!(ignored.iter().any(|m| m.contains("NS records at the zone apex")));
        assert!(ignored.iter().any(|m| m.contains("outside the zone")));
        assert!(ignored.iter().any(|m| m.contains("HTTPS")));
        assert_eq!(p.errors.len(), 1, "{:?}", p.errors);
        assert!(p.errors[0].message.contains("999.1.1.1"));
    }

    #[test]
    fn parse_errors() {
        assert!(!parse("example.com", "www IN A (192.0.2.1").errors.is_empty());
        assert!(!parse("example.com", "www IN TXT \"unterminated").errors.is_empty());
        assert!(!parse("example.com", "$INCLUDE other.zone").errors.is_empty());
        assert!(!parse("example.com", "  IN A 192.0.2.1").errors.is_empty(), "no previous owner");
        assert!(!parse("example.com", "www IN MX mail").errors.is_empty());
        assert_eq!(parse_ttl("1h30m"), Some(5400));
        assert_eq!(parse_ttl("1x"), None);
    }

    #[test]
    fn export_round_trip() {
        let recs = vec![
            Rec { proxied: true, ..rec("1", "A", "example.com", "192.0.2.1", None) },
            rec("2", "MX", "example.com", "mail.example.com", Some(10)),
            rec("3", "TXT", "example.com", &format!("v=DKIM1; k=rsa; p={}", "A".repeat(400)), None),
            rec("4", "SRV", "_sip._tcp.example.com", "5 5060 sip.example.com", Some(10)),
            rec("5", "CAA", "example.com", "0 issue \"letsencrypt.org\"", None),
            rec("6", "CNAME", "www.example.com", "example.com", None),
            rec("7", "TXT", "q.example.com", "say \"hi\"", None),
        ];
        let text = export("example.com", &recs, "2026-12-06T00:00:00Z");
        assert!(text.contains("example.com.\t1\tIN\tA\t192.0.2.1 ; cf-proxied:true"));
        let p = parse("example.com", &text);
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        let wanted: Vec<RecordInput> = p.records.into_iter().map(|(_, r)| r).collect();
        let pl = plan("example.com", &recs, &wanted, true);
        assert!(pl.is_empty(), "round trip must be a no-op: {}", pl.to_json());
        assert_eq!(pl.unchanged, recs.len());
    }

    #[test]
    fn plans_changes() {
        let current = vec![
            rec("1", "A", "example.com", "192.0.2.1", None),
            rec("2", "A", "old.example.com", "192.0.2.3", None),
            rec("3", "MX", "example.com", "mail.example.com", Some(10)),
            rec("4", "NS", "example.com", "ns1.cloudflare.com", None),
            rec("5", "TXT", "example.com", "v=spf1 -all", None),
        ];
        let wanted = vec![
            RecordInput { typ: "A".into(), name: "example.com".into(), content: "192.0.2.10".into(), proxied: false, ttl: 1, priority: None, comment: None },
            RecordInput { typ: "MX".into(), name: "@".into(), content: "mail.example.com".into(), proxied: false, ttl: 1, priority: Some(10), comment: None },
            RecordInput { typ: "TXT".into(), name: "example.com".into(), content: "v=spf1 -all".into(), proxied: false, ttl: 300, priority: None, comment: None },
            RecordInput { typ: "CNAME".into(), name: "www".into(), content: "example.com".into(), proxied: false, ttl: 1, priority: None, comment: None },
        ];
        let p = plan("example.com", &current, &wanted, false);
        assert_eq!(p.unchanged, 1, "MX identical");
        assert_eq!(p.update.len(), 2, "A changed address, TXT changed TTL");
        assert_eq!(p.create.len(), 1);
        assert!(p.delete.is_empty());
        let p = plan("example.com", &current, &wanted, true);
        assert_eq!(p.delete.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["2"], "apex NS never deleted");
    }

    #[test]
    fn long_txt_is_split() {
        let q = quote_txt(&"x".repeat(600));
        assert_eq!(q.matches('"').count(), 6);
        assert_eq!(records::unquote_txt(&q).len(), 600);
    }
}
