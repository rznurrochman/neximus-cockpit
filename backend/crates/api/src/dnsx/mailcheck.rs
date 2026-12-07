//! Email DNS checks for one mail domain, read-only: MX → this server, SPF (syntax, RFC 7208 evaluation for the
//! server's addresses, the 10-DNS-lookup limit counted recursively), DKIM (published key = the panel's key), DMARC
//! (policy and the staged none → quarantine → reject progression), PTR/forward-confirmed reverse DNS of the server's
//! addresses and the HELO name. Every failing check carries the exact record to publish.
use super::records::unquote_txt;
use super::Dns;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;

// ---------------------------------------------------------------- SPF

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Qual {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

impl Qual {
    fn from(c: char) -> Option<Qual> {
        match c {
            '+' => Some(Qual::Pass),
            '-' => Some(Qual::Fail),
            '~' => Some(Qual::SoftFail),
            '?' => Some(Qual::Neutral),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Mech {
    All,
    Include(String),
    A { domain: Option<String>, v4: u8, v6: u8 },
    Mx { domain: Option<String>, v4: u8, v6: u8 },
    Ptr(Option<String>),
    Ip4(Ipv4Addr, u8),
    Ip6(Ipv6Addr, u8),
    Exists(String),
}

impl Mech {
    /// Mechanisms that cost a DNS lookup (RFC 7208 §4.6.4).
    fn lookup(&self) -> bool {
        matches!(self, Mech::Include(_) | Mech::A { .. } | Mech::Mx { .. } | Mech::Ptr(_) | Mech::Exists(_))
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Spf {
    pub terms: Vec<(Qual, Mech)>,
    pub redirect: Option<String>,
}

impl Spf {
    pub fn all(&self) -> Option<Qual> {
        self.terms.iter().find(|(_, m)| *m == Mech::All).map(|(q, _)| *q)
    }
}

fn domain_spec(s: &str) -> Result<String, String> {
    let d = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || d.chars().any(|c| c.is_whitespace()) {
        return Err(format!("\"{s}\" is not a domain."));
    }
    Ok(d)
}

/// `[domain][/v4][//v6]`
fn dual_cidr(rest: &str) -> Result<(Option<String>, u8, u8), String> {
    let (body, v6) = match rest.split_once("//") {
        Some((b, c)) => (b, c.parse::<u8>().ok().filter(|n| *n <= 128).ok_or("Bad IPv6 prefix length.")?),
        None => (rest, 128),
    };
    let (dom, v4) = match body.rsplit_once('/') {
        Some((d, c)) => (d, c.parse::<u8>().ok().filter(|n| *n <= 32).ok_or("Bad IPv4 prefix length.")?),
        None => (body, 32),
    };
    let dom = if dom.is_empty() { None } else { Some(domain_spec(dom)?) };
    Ok((dom, v4, v6))
}

/// Parse an SPF record (`v=spf1 …`).
pub fn parse_spf(record: &str) -> Result<Spf, String> {
    let r = unquote_txt(record);
    let mut it = r.split_whitespace();
    if !it.next().is_some_and(|v| v.eq_ignore_ascii_case("v=spf1")) {
        return Err("The record must start with v=spf1.".into());
    }
    let mut spf = Spf::default();
    for term in it {
        // modifiers: name=value
        if let Some((name, value)) = term.split_once('=') {
            if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') && !name.contains(':') {
                match name.to_ascii_lowercase().as_str() {
                    "redirect" => {
                        if spf.redirect.is_some() {
                            return Err("redirect= appears twice.".into());
                        }
                        spf.redirect = Some(domain_spec(value)?);
                    }
                    "exp" => {}
                    _ => {} // unknown modifiers are ignored (RFC 7208 §6)
                }
                continue;
            }
        }
        let (qual, body) = match term.chars().next().and_then(Qual::from) {
            Some(q) => (q, &term[1..]),
            None => (Qual::Pass, term),
        };
        let (name, arg) = match body.find([':', '/']) {
            Some(i) => (&body[..i], &body[i..]),
            None => (body, ""),
        };
        let arg_colon = arg.strip_prefix(':');
        let mech = match name.to_ascii_lowercase().as_str() {
            "all" if arg.is_empty() => Mech::All,
            "include" => Mech::Include(domain_spec(arg_colon.ok_or("include needs a domain.")?)?),
            "exists" => Mech::Exists(domain_spec(arg_colon.ok_or("exists needs a domain.")?)?),
            "a" | "mx" => {
                let rest = arg_colon.unwrap_or(arg);
                let (domain, v4, v6) = dual_cidr(rest)?;
                if name.eq_ignore_ascii_case("a") { Mech::A { domain, v4, v6 } } else { Mech::Mx { domain, v4, v6 } }
            }
            "ptr" => Mech::Ptr(arg_colon.map(domain_spec).transpose()?),
            "ip4" => {
                let v = arg_colon.ok_or("ip4 needs an address.")?;
                let (ip, len) = match v.split_once('/') {
                    Some((i, l)) => (i, l.parse::<u8>().ok().filter(|n| *n <= 32).ok_or("Bad ip4 prefix length.")?),
                    None => (v, 32),
                };
                Mech::Ip4(ip.parse().map_err(|_| format!("\"{ip}\" is not an IPv4 address."))?, len)
            }
            "ip6" => {
                let v = arg_colon.ok_or("ip6 needs an address.")?;
                let (ip, len) = match v.split_once('/') {
                    Some((i, l)) => (i, l.parse::<u8>().ok().filter(|n| *n <= 128).ok_or("Bad ip6 prefix length.")?),
                    None => (v, 128),
                };
                Mech::Ip6(ip.parse().map_err(|_| format!("\"{ip}\" is not an IPv6 address."))?, len)
            }
            _ => return Err(format!("Unknown SPF term \"{term}\".")),
        };
        spf.terms.push((qual, mech));
    }
    Ok(spf)
}

fn in_net(ip: IpAddr, v4: u8, v6: u8, net: IpAddr) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if v4 == 0 { 0 } else { u32::MAX << (32 - u32::from(v4)) };
            (u32::from(a) & m) == (u32::from(b) & m)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if v6 == 0 { 0 } else { u128::MAX << (128 - u32::from(v6)) };
            (u128::from(a) & m) == (u128::from(b) & m)
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "result", content = "detail", rename_all = "lowercase")]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    PermError(String),
    TempError(String),
}

impl From<Qual> for SpfResult {
    fn from(q: Qual) -> Self {
        match q {
            Qual::Pass => SpfResult::Pass,
            Qual::Fail => SpfResult::Fail,
            Qual::SoftFail => SpfResult::SoftFail,
            Qual::Neutral => SpfResult::Neutral,
        }
    }
}

#[derive(Default)]
struct EvalState {
    lookups: u32,
    void: u32,
}

const LOOKUP_LIMIT: u32 = 10;

async fn spf_records<D: Dns>(dns: &D, domain: &str) -> Result<Vec<String>, String> {
    Ok(dns.txt(domain).await?.into_iter().filter(|t| t.trim_start().to_ascii_lowercase().starts_with("v=spf1")).collect())
}

/// RFC 7208 check_host() for one address (no macros, ptr treated as no match).
fn check_host<'a, D: Dns>(dns: &'a D, ip: IpAddr, domain: String, st: &'a mut EvalState, depth: u8) -> Pin<Box<dyn Future<Output = SpfResult> + Send + 'a>> {
    Box::pin(async move {
        if depth > 10 {
            return SpfResult::PermError("include/redirect nesting is too deep (loop?)".into());
        }
        let recs = match spf_records(dns, &domain).await {
            Ok(r) => r,
            Err(e) => return SpfResult::TempError(format!("{domain}: {e}")),
        };
        let rec = match recs.len() {
            0 => return SpfResult::None,
            1 => &recs[0],
            _ => return SpfResult::PermError(format!("{domain} has {} SPF records", recs.len())),
        };
        let spf = match parse_spf(rec) {
            Ok(s) => s,
            Err(e) => return SpfResult::PermError(format!("{domain}: {e}")),
        };
        for (q, m) in &spf.terms {
            if m.lookup() {
                st.lookups += 1;
                if st.lookups > LOOKUP_LIMIT {
                    return SpfResult::PermError("more than 10 DNS lookups".into());
                }
            }
            let matched = match m {
                Mech::All => true,
                Mech::Ip4(n, l) => in_net(ip, *l, 0, IpAddr::V4(*n)),
                Mech::Ip6(n, l) => in_net(ip, 0, *l, IpAddr::V6(*n)),
                Mech::A { domain: d, v4, v6 } => {
                    let target = d.clone().unwrap_or_else(|| domain.clone());
                    match dns.ips(&target).await {
                        Ok(ips) => {
                            if ips.is_empty() {
                                st.void += 1;
                            }
                            ips.iter().any(|x| in_net(ip, *v4, *v6, *x))
                        }
                        Err(e) => return SpfResult::TempError(format!("{target}: {e}")),
                    }
                }
                Mech::Mx { domain: d, v4, v6 } => {
                    let target = d.clone().unwrap_or_else(|| domain.clone());
                    let mx = match dns.mx(&target).await {
                        Ok(m) => m,
                        Err(e) => return SpfResult::TempError(format!("{target}: {e}")),
                    };
                    if mx.is_empty() {
                        st.void += 1;
                    }
                    if mx.len() > 10 {
                        return SpfResult::PermError(format!("{target} has more than 10 MX records"));
                    }
                    let mut hit = false;
                    for (_, host) in &mx {
                        if let Ok(ips) = dns.ips(host).await {
                            if ips.iter().any(|x| in_net(ip, *v4, *v6, *x)) {
                                hit = true;
                                break;
                            }
                        }
                    }
                    hit
                }
                Mech::Exists(d) => match dns.ips(d).await {
                    Ok(ips) => ips.iter().any(|x| x.is_ipv4()),
                    Err(e) => return SpfResult::TempError(format!("{d}: {e}")),
                },
                Mech::Ptr(_) => false,
                Mech::Include(d) => match check_host(dns, ip, d.clone(), st, depth + 1).await {
                    SpfResult::Pass => true,
                    SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => false,
                    SpfResult::None => return SpfResult::PermError(format!("include:{d} has no SPF record")),
                    e @ (SpfResult::PermError(_) | SpfResult::TempError(_)) => return e,
                },
            };
            if st.void > 2 {
                return SpfResult::PermError("more than 2 lookups returned nothing (void lookups)".into());
            }
            if matched {
                return (*q).into();
            }
        }
        if let Some(r) = &spf.redirect {
            st.lookups += 1;
            if st.lookups > LOOKUP_LIMIT {
                return SpfResult::PermError("more than 10 DNS lookups".into());
            }
            return match check_host(dns, ip, r.clone(), st, depth + 1).await {
                SpfResult::None => SpfResult::PermError(format!("redirect={r} has no SPF record")),
                other => other,
            };
        }
        SpfResult::Neutral
    })
}

/// Total DNS-lookup terms of an SPF policy, following every include/redirect (what receivers count in the
/// worst case). Loops are cut off.
fn count_lookups<'a, D: Dns>(dns: &'a D, domain: String, seen: &'a mut BTreeSet<String>, depth: u8) -> Pin<Box<dyn Future<Output = Result<u32, String>> + Send + 'a>> {
    Box::pin(async move {
        if depth > 10 || !seen.insert(domain.clone()) {
            return Ok(0);
        }
        let recs = spf_records(dns, &domain).await?;
        let Some(rec) = recs.first() else { return Ok(0) };
        let spf = parse_spf(rec)?;
        let mut n = 0;
        for (_, m) in &spf.terms {
            if m.lookup() {
                n += 1;
            }
            if let Mech::Include(d) = m {
                n += count_lookups(dns, d.clone(), seen, depth + 1).await?;
            }
        }
        if let Some(r) = &spf.redirect {
            if spf.all().is_none() {
                n += 1 + count_lookups(dns, r.clone(), seen, depth + 1).await?;
            }
        }
        Ok(n)
    })
}

/// The SPF record with the server's addresses added before the `all` term (or a redirect).
pub fn spf_with_ips(record: &str, ips: &[IpAddr]) -> String {
    let r = unquote_txt(record);
    let mut parts: Vec<String> = r.split_whitespace().map(String::from).collect();
    let adds: Vec<String> = ips.iter().map(|ip| if ip.is_ipv4() { format!("ip4:{ip}") } else { format!("ip6:{ip}") }).filter(|a| !parts.iter().any(|p| p.eq_ignore_ascii_case(a))).collect();
    let at = parts
        .iter()
        .position(|p| {
            let l = p.to_ascii_lowercase();
            l.trim_start_matches(['+', '-', '~', '?']) == "all" || l.starts_with("redirect=")
        })
        .unwrap_or(parts.len());
    for (i, a) in adds.into_iter().enumerate() {
        parts.insert(at + i, a);
    }
    parts.join(" ")
}

// ---------------------------------------------------------------- DMARC / DKIM

/// Tags of a `k=v; k=v` record (DMARC, DKIM), keys lower case, values trimmed.
pub fn tags(record: &str) -> Vec<(String, String)> {
    unquote_txt(record)
        .split(';')
        .filter_map(|t| {
            let (k, v) = t.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

fn tag<'a>(t: &'a [(String, String)], k: &str) -> Option<&'a str> {
    t.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Dmarc {
    pub policy: String,
    pub subdomain_policy: Option<String>,
    pub pct: u8,
    pub rua: Vec<String>,
}

pub fn parse_dmarc(record: &str) -> Result<Dmarc, String> {
    let t = tags(record);
    if t.first().map(|(k, v)| (k.as_str(), v.to_ascii_uppercase())) != Some(("v", "DMARC1".into())) {
        return Err("The record must start with v=DMARC1.".into());
    }
    let policy = tag(&t, "p").ok_or("The p= policy tag is missing.")?.to_ascii_lowercase();
    let ok = |p: &str| ["none", "quarantine", "reject"].contains(&p);
    if !ok(&policy) {
        return Err(format!("p={policy}: use none, quarantine or reject."));
    }
    let sp = tag(&t, "sp").map(|s| s.to_ascii_lowercase());
    if let Some(s) = &sp {
        if !ok(s) {
            return Err(format!("sp={s}: use none, quarantine or reject."));
        }
    }
    let pct = match tag(&t, "pct") {
        Some(p) => p.parse::<u8>().ok().filter(|n| *n <= 100).ok_or("pct= must be 0–100.")?,
        None => 100,
    };
    let rua: Vec<String> = tag(&t, "rua").map(|r| r.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    if let Some(bad) = rua.iter().find(|u| !u.to_ascii_lowercase().starts_with("mailto:")) {
        return Err(format!("rua={bad}: report addresses are mailto: URIs."));
    }
    Ok(Dmarc { policy, subdomain_policy: sp, pct, rua })
}

/// The same DMARC record with another policy (other tags kept).
pub fn dmarc_with_policy(record: &str, policy: &str) -> String {
    let t = tags(record);
    let mut out = Vec::new();
    let mut had_p = false;
    for (k, v) in &t {
        if k == "p" {
            out.push(format!("p={policy}"));
            had_p = true;
        } else if k == "v" {
            out.push("v=DMARC1".to_string());
        } else {
            out.push(format!("{k}={v}"));
        }
    }
    if !had_p {
        out.insert(1.min(out.len()), format!("p={policy}"));
    }
    out.join("; ")
}

/// The `p=` public key of a DKIM record, whitespace removed.
pub fn dkim_key(record: &str) -> Option<String> {
    let t = tags(record);
    tag(&t, "p").map(|p| p.chars().filter(|c| !c.is_whitespace()).collect())
}

// ---------------------------------------------------------------- the checks

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    /// ok | warn | error | info | unknown (the lookup failed)
    pub status: &'static str,
    pub title: String,
    pub detail: String,
    pub found: Vec<String>,
    /// the record to publish: {type, name, content, priority?}
    pub recommended: Option<Value>,
    /// content of the existing record the recommendation replaces (SPF, DMARC, DKIM)
    pub replaces: Option<String>,
    /// can the panel publish `recommended` (a record in a Cloudflare zone the caller manages); set by the route
    pub fixable: bool,
}

impl Check {
    fn new(id: &'static str, status: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Check {
        Check { id, status, title: title.into(), detail: detail.into(), found: vec![], recommended: None, replaces: None, fixable: false }
    }
    fn rec(mut self, typ: &str, name: &str, content: &str, priority: Option<u16>) -> Check {
        let mut v = json!({"type": typ, "name": name, "content": content});
        if let Some(p) = priority {
            v["priority"] = json!(p);
        }
        self.recommended = Some(v);
        self
    }
    fn found(mut self, f: Vec<String>) -> Check {
        self.found = f;
        self
    }
}

/// What the checks need to know about this server and domain.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub domain: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// postfix myhostname (= the HELO name)
    pub helo: String,
    /// (selector, published record wanted) from rspamd; None = no key yet
    pub dkim: Option<(String, String)>,
}

impl Ctx {
    fn ips(&self) -> Vec<IpAddr> {
        self.ipv4.map(IpAddr::V4).into_iter().chain(self.ipv6.map(IpAddr::V6)).collect()
    }
    fn is_ours(&self, ip: &IpAddr) -> bool {
        self.ips().contains(ip)
    }
    /// The MX host the panel recommends: the existing target when it already reaches us, else mail.<domain>.
    fn default_mx(&self) -> String {
        format!("mail.{}", self.domain)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DmarcStage {
    /// missing | none | quarantine | reject | invalid
    pub current: String,
    pub next: Option<String>,
    pub next_record: Option<String>,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub domain: String,
    pub checks: Vec<Check>,
    pub dmarc_stage: DmarcStage,
    pub spf_lookups: Option<u32>,
}

fn unknown(id: &'static str, title: &str, e: &str) -> Check {
    Check::new(id, "unknown", title, format!("The DNS lookup failed ({e}); try again in a moment."))
}

pub async fn run<D: Dns>(dns: &D, ctx: &Ctx) -> Report {
    let d = ctx.domain.as_str();
    let mut checks = Vec::new();
    let ips = ctx.ips();

    // ---- MX
    let mut mx_ok = false;
    match dns.mx(d).await {
        Err(e) => checks.push(unknown("mx", "MX", &e)),
        Ok(mut mx) => {
            mx.sort();
            let found: Vec<String> = mx.iter().map(|(p, h)| format!("{p} {h}")).collect();
            if mx.is_empty() {
                checks.push(Check::new("mx", "error", "MX", format!("{d} has no MX record: other servers cannot deliver mail to it.")).rec("MX", d, &ctx.default_mx(), Some(10)));
            } else if mx.len() == 1 && mx[0].1.is_empty() {
                checks.push(Check::new("mx", "error", "MX", format!("{d} publishes a null MX (\".\"): it declares that it receives no mail.")).found(found).rec("MX", d, &ctx.default_mx(), Some(10)));
            } else {
                let mut here = Vec::new();
                for (p, h) in &mx {
                    let points = dns.ips(h).await.map(|v| v.iter().any(|ip| ctx.is_ours(ip))).unwrap_or(false);
                    here.push((*p, h.clone(), points));
                }
                let best = here.iter().map(|x| x.0).min().unwrap_or(0);
                let best_here = here.iter().any(|x| x.0 == best && x.2);
                let any_here = here.iter().any(|x| x.2);
                if best_here {
                    mx_ok = true;
                    let others: Vec<&str> = here.iter().filter(|x| !x.2).map(|x| x.1.as_str()).collect();
                    if others.is_empty() {
                        checks.push(Check::new("mx", "ok", "MX", format!("Mail for {d} is delivered to this server.")).found(found));
                    } else {
                        checks.push(Check::new("mx", "warn", "MX", format!("Mail for {d} comes here first; {} also listed: make sure it forwards to this server or remove it.", others.join(", "))).found(found));
                    }
                } else if any_here {
                    checks.push(Check::new("mx", "warn", "MX", format!("This server is listed, but another MX has a lower preference and receives mail for {d} first.")).found(found));
                } else {
                    checks.push(
                        Check::new("mx", "error", "MX", format!("No MX of {d} points to this server, so its mail goes elsewhere. Publish the MX below and remove the old ones once you have moved the mailboxes.")).found(found).rec("MX", d, &ctx.default_mx(), Some(10)),
                    );
                }
            }
        }
    }
    // the recommended MX host must reach us
    if !mx_ok && checks.last().is_some_and(|c| c.recommended.is_some()) {
        let host = ctx.default_mx();
        let reach = dns.ips(&host).await;
        match reach {
            Ok(v) if v.iter().any(|ip| ctx.is_ours(ip)) => {}
            Ok(v) => {
                if let Some(ip4) = ctx.ipv4 {
                    let c = Check::new("mail_host", "error", "Mail host", format!("{host} must resolve to this server for the MX above.")).found(v.iter().map(|i| i.to_string()).collect()).rec("A", &host, &ip4.to_string(), None);
                    checks.push(c);
                }
            }
            Err(e) => checks.push(unknown("mail_host", "Mail host", &e)),
        }
    }

    // ---- SPF
    let mut spf_lookups = None;
    match spf_records(dns, d).await {
        Err(e) => checks.push(unknown("spf", "SPF", &e)),
        Ok(recs) if recs.is_empty() => {
            let mut parts = vec!["v=spf1".to_string(), "mx".to_string()];
            parts.extend(ips.iter().map(|ip| if ip.is_ipv4() { format!("ip4:{ip}") } else { format!("ip6:{ip}") }));
            parts.push("~all".into());
            checks.push(Check::new("spf", "error", "SPF", format!("{d} has no SPF record: receivers cannot tell which servers may send its mail.")).rec("TXT", d, &parts.join(" "), None));
        }
        Ok(recs) if recs.len() > 1 => {
            checks.push(Check::new("spf", "error", "SPF", format!("{d} has {} SPF records; receivers treat that as a permanent error. Merge them into one record.", recs.len())).found(recs));
        }
        Ok(recs) => {
            let rec = recs[0].clone();
            match parse_spf(&rec) {
                Err(e) => {
                    let mut parts = vec!["v=spf1".to_string(), "mx".to_string()];
                    parts.extend(ips.iter().map(|ip| if ip.is_ipv4() { format!("ip4:{ip}") } else { format!("ip6:{ip}") }));
                    parts.push("~all".into());
                    let mut c = Check::new("spf", "error", "SPF", format!("The SPF record is invalid: {e}")).found(vec![rec.clone()]).rec("TXT", d, &parts.join(" "), None);
                    c.replaces = Some(rec);
                    checks.push(c);
                }
                Ok(spf) => {
                    let mut seen = BTreeSet::new();
                    let lookups = count_lookups(dns, d.to_string(), &mut seen, 0).await;
                    spf_lookups = lookups.as_ref().ok().copied();
                    let mut problems: Vec<(&'static str, String)> = Vec::new();
                    let mut authorized = true;
                    for ip in &ips {
                        let mut st = EvalState::default();
                        let res = check_host(dns, *ip, d.to_string(), &mut st, 0).await;
                        match res {
                            SpfResult::Pass => {}
                            SpfResult::TempError(e) => problems.push(("unknown", format!("Could not evaluate the SPF record for {ip}: {e}."))),
                            SpfResult::PermError(e) => {
                                authorized = false;
                                problems.push(("error", format!("SPF evaluation fails for {ip}: {e}.")));
                            }
                            other => {
                                authorized = false;
                                let what = match other {
                                    SpfResult::Fail => "fail",
                                    SpfResult::SoftFail => "softfail",
                                    _ => "neutral",
                                };
                                problems.push(("error", format!("This server ({ip}) is not allowed by the SPF record (result: {what}); its mail may be rejected or marked as spam.")));
                            }
                        }
                    }
                    if let Ok(n) = lookups {
                        if n > LOOKUP_LIMIT {
                            problems.push(("error", format!("The record needs {n} DNS lookups; the limit is 10. Replace includes with ip4:/ip6: ranges (\"flattening\") or drop services you no longer use.")));
                        } else if n >= 8 {
                            problems.push(("warn", format!("The record needs {n} of the 10 allowed DNS lookups.")));
                        }
                    }
                    match spf.all() {
                        Some(Qual::Pass) => problems.push(("error", "+all lets every server in the world send as this domain; use ~all or -all.".into())),
                        Some(Qual::Neutral) => problems.push(("warn", "?all gives no protection; use ~all (soft) or -all (strict).".into())),
                        None if spf.redirect.is_none() => problems.push(("warn", "The record has no all term: unlisted servers get a neutral result. End it with ~all or -all.".into())),
                        _ => {}
                    }
                    let status = if problems.iter().any(|p| p.0 == "error") {
                        "error"
                    } else if problems.iter().any(|p| p.0 == "warn") {
                        "warn"
                    } else if problems.iter().any(|p| p.0 == "unknown") {
                        "unknown"
                    } else {
                        "ok"
                    };
                    let detail = if problems.is_empty() {
                        let strict = if spf.all() == Some(Qual::Fail) { "strict (-all)" } else { "soft (~all)" };
                        format!("This server may send mail for {d}; policy {strict}, {} DNS lookup(s).", spf_lookups.unwrap_or(0))
                    } else {
                        problems.iter().map(|p| p.1.clone()).collect::<Vec<_>>().join(" ")
                    };
                    let mut c = Check::new("spf", status, "SPF", detail).found(vec![rec.clone()]);
                    if !authorized || spf.all() == Some(Qual::Pass) {
                        let mut fixed = spf_with_ips(&rec, &ips);
                        if spf.all() == Some(Qual::Pass) {
                            fixed = fixed.split_whitespace().map(|t| if t.eq_ignore_ascii_case("+all") || t.eq_ignore_ascii_case("all") { "~all".to_string() } else { t.to_string() }).collect::<Vec<_>>().join(" ");
                        }
                        if fixed != unquote_txt(&rec) {
                            c = c.rec("TXT", d, &fixed, None);
                            c.replaces = Some(rec);
                        }
                    }
                    checks.push(c);
                }
            }
        }
    }

    // ---- DKIM
    match &ctx.dkim {
        None => checks.push(Check::new("dkim", "warn", "DKIM", "This domain has no DKIM key yet: create one in Mail → DKIM, then publish it.")),
        Some((selector, wanted)) => {
            let name = format!("{selector}._domainkey.{d}");
            let want_key = dkim_key(wanted);
            match dns.txt(&name).await {
                Err(e) => checks.push(unknown("dkim", "DKIM", &e)),
                Ok(found) => {
                    let wanted_txt = unquote_txt(wanted);
                    let published: Vec<&String> = found.iter().filter(|t| dkim_key(t).is_some()).collect();
                    if published.is_empty() {
                        checks.push(Check::new("dkim", "error", "DKIM", format!("{name} is not published: receivers cannot verify the signatures this server adds.")).found(found.clone()).rec("TXT", &name, &wanted_txt, None));
                    } else if published.iter().any(|t| dkim_key(t) == want_key) {
                        checks.push(Check::new("dkim", "ok", "DKIM", format!("{name} matches the server's signing key.")).found(found.clone()));
                    } else {
                        let mut c = Check::new("dkim", "error", "DKIM", format!("{name} holds a different key than the one this server signs with: signatures fail.")).found(found.clone()).rec("TXT", &name, &wanted_txt, None);
                        c.replaces = published.first().map(|s| (*s).clone());
                        checks.push(c);
                    }
                }
            }
        }
    }

    // ---- DMARC
    let dname = format!("_dmarc.{d}");
    let fresh = format!("v=DMARC1; p=none; rua=mailto:postmaster@{d}");
    let mut stage = DmarcStage { current: "missing".into(), next: Some("none".into()), next_record: Some(fresh.clone()), explanation: String::new() };
    match dns.txt(&dname).await {
        Err(e) => {
            checks.push(unknown("dmarc", "DMARC", &e));
            stage.next = None;
            stage.next_record = None;
            stage.explanation = "The DMARC record could not be read.".into();
        }
        Ok(found) => {
            let recs: Vec<String> = found.into_iter().filter(|t| t.trim_start().to_ascii_uppercase().starts_with("V=DMARC1")).collect();
            if recs.is_empty() {
                stage.explanation = "Start with p=none: nothing is blocked, and the reports sent to rua show which servers send as your domain.".into();
                checks.push(Check::new("dmarc", "error", "DMARC", format!("{dname} is missing: receivers get no policy and you get no reports.")).rec("TXT", &dname, &fresh, None));
            } else if recs.len() > 1 {
                stage.current = "invalid".into();
                stage.next = None;
                stage.next_record = None;
                stage.explanation = "Keep a single DMARC record.".into();
                checks.push(Check::new("dmarc", "error", "DMARC", format!("{dname} has {} DMARC records; receivers ignore all of them.", recs.len())).found(recs));
            } else {
                let rec = recs[0].clone();
                match parse_dmarc(&rec) {
                    Err(e) => {
                        stage.current = "invalid".into();
                        stage.explanation = "Replace the record with a valid one, starting at p=none.".into();
                        let mut c = Check::new("dmarc", "error", "DMARC", format!("The DMARC record is invalid: {e}")).found(vec![rec.clone()]).rec("TXT", &dname, &fresh, None);
                        c.replaces = Some(rec);
                        checks.push(c);
                    }
                    Ok(dm) => {
                        stage.current = dm.policy.clone();
                        let (status, detail) = match dm.policy.as_str() {
                            "none" => {
                                stage.next = Some("quarantine".into());
                                stage.next_record = Some(dmarc_with_policy(&rec, "quarantine"));
                                stage.explanation = "Monitoring only. When the reports show your own mail passing SPF/DKIM for about two weeks, move to p=quarantine: mail that fails goes to spam.".into();
                                ("warn", "DMARC is in monitoring mode (p=none): spoofed mail is still delivered.".to_string())
                            }
                            "quarantine" => {
                                stage.next = Some("reject".into());
                                stage.next_record = Some(dmarc_with_policy(&rec, "reject"));
                                stage.explanation = "Failing mail goes to spam. After a few quiet weeks move to p=reject: failing mail is refused outright.".into();
                                ("ok", "DMARC sends failing mail to spam (p=quarantine).".to_string())
                            }
                            _ => {
                                stage.next = None;
                                stage.next_record = None;
                                stage.explanation = "Strongest policy: mail that fails SPF and DKIM alignment is refused.".into();
                                ("ok", "DMARC refuses failing mail (p=reject).".to_string())
                            }
                        };
                        let mut detail = detail;
                        let mut status = status;
                        if dm.rua.is_empty() {
                            detail.push_str(" No rua= address: you receive no reports.");
                            if status == "ok" {
                                status = "warn";
                            }
                        }
                        if dm.pct < 100 {
                            detail.push_str(&format!(" Applied to {}% of mail (pct).", dm.pct));
                        }
                        checks.push(Check::new("dmarc", status, "DMARC", detail).found(vec![rec]));
                    }
                }
            }
        }
    }

    // ---- PTR (forward-confirmed reverse DNS) and HELO
    let helo = ctx.helo.trim().trim_end_matches('.').to_ascii_lowercase();
    for ip in &ips {
        let id: &'static str = if ip.is_ipv4() { "ptr4" } else { "ptr6" };
        let title = if ip.is_ipv4() { "Reverse DNS (IPv4)" } else { "Reverse DNS (IPv6)" };
        let rev = reverse_name(ip);
        match dns.ptr(*ip).await {
            Err(e) => checks.push(unknown(id, title, &e)),
            Ok(names) if names.is_empty() => {
                checks.push(Check::new(id, "error", title, format!("{ip} has no reverse DNS (PTR) name; many receivers reject mail from such servers. Set it to {} in your VPS provider's panel.", if helo.is_empty() { "the mail host name".into() } else { helo.clone() })).rec("PTR", &rev, &helo, None));
            }
            Ok(names) => {
                let mut confirmed = Vec::new();
                for n in &names {
                    if dns.ips(n).await.map(|v| v.contains(ip)).unwrap_or(false) {
                        confirmed.push(n.clone());
                    }
                }
                if confirmed.is_empty() {
                    checks.push(Check::new(id, "error", title, format!("{ip} reverse-resolves to {}, but that name does not resolve back to {ip}.", names.join(", "))).found(names.clone()).rec("PTR", &rev, &helo, None));
                } else if !helo.is_empty() && !confirmed.contains(&helo) {
                    checks.push(Check::new(id, "warn", title, format!("{ip} reverse-resolves to {}, while the server introduces itself as {helo}; use the same name for both.", confirmed.join(", "))).found(names.clone()).rec("PTR", &rev, &helo, None));
                } else {
                    checks.push(Check::new(id, "ok", title, format!("{ip} ↔ {} (forward-confirmed).", confirmed.join(", "))).found(names.clone()));
                }
            }
        }
    }
    if helo.is_empty() {
        checks.push(Check::new("helo", "unknown", "HELO name", "Could not read the mail server's host name (postfix myhostname)."));
    } else if !helo.contains('.') {
        checks.push(Check::new("helo", "error", "HELO name", format!("The server introduces itself as \"{helo}\", which is not a full domain name. Set postfix myhostname to a name like mail.{d}.")));
    } else {
        match dns.ips(&helo).await {
            Err(e) => checks.push(unknown("helo", "HELO name", &e)),
            Ok(v) if v.iter().any(|ip| ctx.is_ours(ip)) => checks.push(Check::new("helo", "ok", "HELO name", format!("The server introduces itself as {helo}, which resolves to this server.")).found(v.iter().map(|i| i.to_string()).collect())),
            Ok(v) => {
                let mut c = Check::new("helo", "error", "HELO name", format!("The server introduces itself as {helo}, but that name does not resolve to this server.")).found(v.iter().map(|i| i.to_string()).collect());
                if let Some(ip4) = ctx.ipv4 {
                    c = c.rec("A", &helo, &ip4.to_string(), None);
                }
                checks.push(c);
            }
        }
    }
    Report { domain: ctx.domain.clone(), checks, dmarc_stage: stage, spf_lookups }
}

/// in-addr.arpa / ip6.arpa name of an address.
pub fn reverse_name(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => {
            let hex: String = v.octets().iter().map(|b| format!("{b:02x}")).collect();
            let mut s: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            s.push("ip6.arpa".into());
            s.join(".")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::FakeDns;
    use super::*;

    const IP: &str = "203.0.113.7";

    fn ctx() -> Ctx {
        Ctx {
            domain: "example.com".into(),
            ipv4: Some(IP.parse().unwrap()),
            ipv6: None,
            helo: "mail.example.com".into(),
            dkim: Some(("default".into(), "v=DKIM1; k=rsa; p=MIIBkey".into())),
        }
    }

    fn healthy() -> FakeDns {
        FakeDns::default()
            .with_mx("example.com", 10, "mail.example.com")
            .with_ip("mail.example.com", IP)
            .with_txt("example.com", "v=spf1 mx -all")
            .with_txt("default._domainkey.example.com", "v=DKIM1; k=rsa; p=MIIB key")
            .with_txt("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com")
            .with_ptr(IP, "mail.example.com")
    }

    fn status(r: &Report, id: &str) -> &'static str {
        r.checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("no {id}: {:?}", r.checks)).status
    }

    #[tokio::test]
    async fn healthy_domain_passes() {
        let r = run(&healthy(), &ctx()).await;
        for id in ["mx", "spf", "dkim", "dmarc", "ptr4", "helo"] {
            assert_eq!(status(&r, id), "ok", "{id}: {:?}", r.checks.iter().find(|c| c.id == id));
        }
        assert_eq!(r.spf_lookups, Some(1));
        assert_eq!(r.dmarc_stage.current, "reject");
        assert!(r.dmarc_stage.next.is_none());
    }

    #[tokio::test]
    async fn empty_domain_gets_every_record() {
        let dns = FakeDns::default();
        let r = run(&dns, &ctx()).await;
        assert_eq!(status(&r, "mx"), "error");
        let rec = |id: &str| r.checks.iter().find(|c| c.id == id).unwrap().recommended.clone().unwrap();
        assert_eq!(rec("mx"), json!({"type": "MX", "name": "example.com", "content": "mail.example.com", "priority": 10}));
        assert_eq!(rec("mail_host"), json!({"type": "A", "name": "mail.example.com", "content": IP}));
        assert_eq!(rec("spf")["content"], format!("v=spf1 mx ip4:{IP} ~all"));
        assert_eq!(rec("dkim")["name"], "default._domainkey.example.com");
        assert_eq!(rec("dmarc")["content"], "v=DMARC1; p=none; rua=mailto:postmaster@example.com");
        assert_eq!(status(&r, "ptr4"), "error");
        assert_eq!(rec("ptr4")["name"], "7.113.0.203.in-addr.arpa");
        assert_eq!(status(&r, "helo"), "error");
        assert_eq!(r.dmarc_stage.next.as_deref(), Some("none"));
    }

    #[tokio::test]
    async fn spf_not_authorising_this_server_is_fixed_in_place() {
        let dns = healthy();
        let mut dns2 = dns.clone();
        dns2.txt.insert("example.com".into(), vec!["v=spf1 include:_spf.google.com ~all".into()]);
        dns2 = dns2.with_txt("_spf.google.com", "v=spf1 ip4:35.190.247.0/24 ~all");
        let r = run(&dns2, &ctx()).await;
        let spf = r.checks.iter().find(|c| c.id == "spf").unwrap();
        assert_eq!(spf.status, "error");
        assert_eq!(spf.recommended.as_ref().unwrap()["content"], format!("v=spf1 include:_spf.google.com ip4:{IP} ~all"));
        assert_eq!(spf.replaces.as_deref(), Some("v=spf1 include:_spf.google.com ~all"));
        assert_eq!(r.spf_lookups, Some(1));
    }

    #[tokio::test]
    async fn spf_lookup_limit_is_counted_recursively() {
        let mut dns = healthy();
        let incs: Vec<String> = (0..6).map(|i| format!("include:s{i}.example.net")).collect();
        dns.txt.insert("example.com".into(), vec![format!("v=spf1 mx {} -all", incs.join(" "))]);
        for i in 0..6 {
            dns = dns.with_txt(&format!("s{i}.example.net"), "v=spf1 a mx ip4:198.51.100.0/24 ~all");
        }
        let r = run(&dns, &ctx()).await;
        // mx(1) + 6 includes(6) + 6×(a+mx)(12) = 19
        assert_eq!(r.spf_lookups, Some(19));
        let spf = r.checks.iter().find(|c| c.id == "spf").unwrap();
        assert_eq!(spf.status, "error");
        assert!(spf.detail.contains("19 DNS lookups"), "{}", spf.detail);
    }

    #[tokio::test]
    async fn spf_variants() {
        let dns = healthy();
        let ip: IpAddr = IP.parse().unwrap();
        for (rec, want) in [
            ("v=spf1 ip4:203.0.113.0/24 -all", SpfResult::Pass),
            ("v=spf1 a:mail.example.com -all", SpfResult::Pass),
            ("v=spf1 -all", SpfResult::Fail),
            ("v=spf1 ~all", SpfResult::SoftFail),
            ("v=spf1 redirect=_spf.example.com", SpfResult::Pass),
            ("v=spf1 include:missing.example.com -all", SpfResult::PermError("include:missing.example.com has no SPF record".into())),
        ] {
            // after a redirect the target is the current domain: mx must name example.com explicitly
            let mut d = dns.clone().with_txt("_spf.example.com", "v=spf1 mx:example.com -all");
            d.txt.insert("example.com".into(), vec![rec.into()]);
            let mut st = EvalState::default();
            assert_eq!(check_host(&d, ip, "example.com".into(), &mut st, 0).await, want, "{rec}");
        }
        // loops are cut off
        let mut d = dns.clone().with_txt("loop.example.com", "v=spf1 include:example.com -all");
        d.txt.insert("example.com".into(), vec!["v=spf1 include:loop.example.com -all".into()]);
        let mut st = EvalState::default();
        assert!(matches!(check_host(&d, ip, "example.com".into(), &mut st, 0).await, SpfResult::PermError(_)));
        let mut seen = BTreeSet::new();
        assert_eq!(count_lookups(&d, "example.com".into(), &mut seen, 0).await.unwrap(), 2);
        // a failing lookup is a temporary error, not a verdict
        let mut d = dns.clone();
        d.broken.push("example.com".into());
        let r = run(&d, &ctx()).await;
        assert_eq!(status(&r, "spf"), "unknown");
        assert_eq!(status(&r, "mx"), "unknown");
    }

    #[test]
    fn spf_parsing() {
        assert!(parse_spf("v=spf1 ip4:1.2.3.4/24 ip6:2001:db8::/32 a mx/24 include:x.org ?all exp=e.x.org").is_ok());
        assert!(parse_spf("spf1 -all").is_err());
        assert!(parse_spf("v=spf1 ip4:300.1.1.1 -all").is_err());
        assert!(parse_spf("v=spf1 bogus -all").is_err());
        assert!(parse_spf("v=spf1 redirect=a.org redirect=b.org").is_err());
        let s = parse_spf("\"v=spf1 a:mail.x.org/24//64 -all\"").unwrap();
        assert_eq!(s.terms[0].1, Mech::A { domain: Some("mail.x.org".into()), v4: 24, v6: 64 });
        assert_eq!(s.all(), Some(Qual::Fail));
        assert_eq!(spf_with_ips("v=spf1 mx -all", &[IP.parse().unwrap()]), format!("v=spf1 mx ip4:{IP} -all"));
        assert_eq!(spf_with_ips("v=spf1 mx redirect=x.org", &[IP.parse().unwrap()]), format!("v=spf1 mx ip4:{IP} redirect=x.org"));
        assert_eq!(spf_with_ips(&format!("v=spf1 ip4:{IP} -all"), &[IP.parse().unwrap()]), format!("v=spf1 ip4:{IP} -all"));
    }

    #[tokio::test]
    async fn spf_plus_all_and_missing_all() {
        let mut d = healthy();
        d.txt.insert("example.com".into(), vec!["v=spf1 mx +all".into()]);
        let r = run(&d, &ctx()).await;
        let c = r.checks.iter().find(|c| c.id == "spf").unwrap();
        assert_eq!(c.status, "error");
        assert_eq!(c.recommended.as_ref().unwrap()["content"], format!("v=spf1 mx ip4:{IP} ~all"));
        d.txt.insert("example.com".into(), vec!["v=spf1 mx".into()]);
        assert_eq!(status(&run(&d, &ctx()).await, "spf"), "warn");
    }

    #[tokio::test]
    async fn dkim_and_dmarc_stages() {
        let mut d = healthy();
        d.txt.insert("default._domainkey.example.com".into(), vec!["v=DKIM1; k=rsa; p=OTHERKEY".into()]);
        d.txt.insert("_dmarc.example.com".into(), vec!["v=DMARC1; p=none; rua=mailto:d@example.com; adkim=s".into()]);
        let r = run(&d, &ctx()).await;
        let dk = r.checks.iter().find(|c| c.id == "dkim").unwrap();
        assert_eq!(dk.status, "error");
        assert_eq!(dk.replaces.as_deref(), Some("v=DKIM1; k=rsa; p=OTHERKEY"));
        assert_eq!(status(&r, "dmarc"), "warn");
        assert_eq!(r.dmarc_stage.next.as_deref(), Some("quarantine"));
        assert_eq!(r.dmarc_stage.next_record.as_deref(), Some("v=DMARC1; p=quarantine; rua=mailto:d@example.com; adkim=s"));
        let mut c = ctx();
        c.dkim = None;
        assert_eq!(status(&run(&d, &c).await, "dkim"), "warn");
        assert!(parse_dmarc("v=DMARC1; p=maybe").is_err());
        assert!(parse_dmarc("p=none; v=DMARC1").is_err());
        assert!(parse_dmarc("v=DMARC1; p=none; rua=https://x").is_err());
        assert_eq!(parse_dmarc("v=DMARC1; p=quarantine; pct=50").unwrap().pct, 50);
    }

    #[tokio::test]
    async fn ptr_and_helo() {
        let mut d = healthy();
        d.ptr.insert(IP.parse().unwrap(), vec!["vps-123.provider.net".into()]);
        let r = run(&d, &ctx()).await;
        assert_eq!(status(&r, "ptr4"), "error", "PTR name does not resolve back");
        let d = d.with_ip("vps-123.provider.net", IP);
        let r = run(&d, &ctx()).await;
        assert_eq!(status(&r, "ptr4"), "warn", "confirmed but differs from HELO");
        let mut c = ctx();
        c.helo = "localhost".into();
        assert_eq!(status(&run(&healthy(), &c).await, "helo"), "error");
        assert_eq!(reverse_name(&"2001:db8::1".parse().unwrap()), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
    }

    #[tokio::test]
    async fn backup_mx_and_lower_priority() {
        let d = healthy().with_mx("example.com", 20, "backup.other.net").with_ip("backup.other.net", "198.51.100.1");
        assert_eq!(status(&run(&d, &ctx()).await, "mx"), "warn");
        let mut d = healthy();
        d.mx.insert("example.com".into(), vec![(5, "mx.elsewhere.net".into()), (10, "mail.example.com".into())]);
        assert_eq!(status(&run(&d, &ctx()).await, "mx"), "warn");
    }
}
