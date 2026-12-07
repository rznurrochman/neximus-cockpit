//! Network probes of the uptime monitors (phase 12, F2): HTTP(S), TCP and certificate expiry, with an SSRF guard for
//! monitors made by tenants (checked when connecting, so DNS answers and redirects cannot point inside).
use cockpit_proto::uptime as up;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    pub ok: bool,
    pub latency_ms: Option<i64>,
    /// HTTP status; certificate monitors: days left
    pub status: Option<i64>,
    pub error: Option<String>,
    pub cause: Option<String>,
}

impl Outcome {
    fn fail(cause: &str, error: impl Into<String>, latency_ms: Option<i64>, status: Option<i64>) -> Outcome {
        Outcome { ok: false, latency_ms, status, error: Some(error.into()), cause: Some(cause.to_string()) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Http,
    Tcp,
    Cert,
}

#[derive(Debug, Clone)]
pub struct Spec {
    pub kind: Kind,
    pub target: String,
    pub port: Option<u16>,
    pub expect: Vec<(u16, u16)>,
    pub keyword: Option<String>,
    pub timeout: Duration,
    pub warn_days: i64,
    /// a tenant's monitor: public addresses only (the server's own only for HTTP(S) on 80/443)
    pub guarded: bool,
}

// ------------------------------------------------------------------------------------------- SSRF guard

/// One of this machine's own addresses (binding to it works only when the address is local).
pub fn is_own_address(ip: IpAddr) -> bool {
    if ip.is_unspecified() {
        return true;
    }
    std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// May a guarded monitor connect to `ip`? `allow_own` = HTTP(S) on 80/443 (tenants check their own sites).
pub fn address_allowed(ip: IpAddr, allow_own: bool) -> bool {
    // ::ffff:a.b.c.d and ::a.b.c.d are checked as the IPv4 address they carry (also for "is it this server?")
    let ip = up::canonical(ip);
    if up::ip_blocked(ip) {
        return false;
    }
    allow_own || !is_own_address(ip)
}

/// The DNS answers a guarded monitor may connect to.
fn allowed_addrs(addrs: impl IntoIterator<Item = SocketAddr>, allow_own: bool) -> Vec<SocketAddr> {
    addrs.into_iter().filter(|a| address_allowed(a.ip(), allow_own)).collect()
}

/// DNS for guarded monitors: answers that point inside are dropped; none left = error.
struct GuardResolver {
    allow_own: bool,
}

impl reqwest::dns::Resolve for GuardResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_own = self.allow_own;
        Box::pin(async move {
            let ok = allowed_addrs(tokio::net::lookup_host((host.as_str(), 0)).await?, allow_own);
            if ok.is_empty() {
                return Err(format!("{host} resolves to an address monitors may not reach").into());
            }
            Ok(Box::new(ok.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn literal_blocked(host: &str, allow_own: bool) -> bool {
    host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().map(|ip| !address_allowed(ip, allow_own)).unwrap_or(false)
}

fn redirect_policy(guarded: bool, allow_own: bool) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if guarded {
            if let Some(why) = redirect_refusal(attempt.url(), allow_own) {
                return attempt.error(why);
            }
        }
        attempt.follow()
    })
}

/// Why a guarded monitor may not follow a redirect to `u` (None = it may; names still go through the guarded resolver).
fn redirect_refusal(u: &reqwest::Url, allow_own: bool) -> Option<&'static str> {
    if !matches!(u.scheme(), "http" | "https") {
        return Some("redirect to another scheme");
    }
    let port = u.port_or_known_default().unwrap_or(0);
    if allow_own && port != 80 && port != 443 {
        return Some("redirect to another port");
    }
    // the URL parser already normalised the host: "[::ffff:7f00:1]", "127.0.0.1" (also from 0x7f.1 / 2130706433)
    let blocked = match u.host_str() {
        Some(h) => literal_blocked(h, allow_own),
        None => true,
    };
    blocked.then_some("redirect to an address monitors may not reach")
}

// ------------------------------------------------------------------------------------------- probes

pub async fn run(spec: &Spec) -> Outcome {
    match spec.kind {
        Kind::Http => http(spec).await,
        Kind::Tcp => tcp(spec).await,
        Kind::Cert => cert(spec).await,
    }
}

fn ms(start: Instant) -> i64 {
    start.elapsed().as_millis() as i64
}

/// The short reason of a reqwest error (no URL in it).
fn classify(e: &reqwest::Error) -> (&'static str, String) {
    let mut text = e.to_string();
    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(e);
    while let Some(s) = src {
        text = s.to_string();
        src = s.source();
    }
    let lower = text.to_ascii_lowercase();
    let cause = if e.is_timeout() || lower.contains("timed out") {
        "timeout"
    } else if lower.contains("may not reach") || lower.contains("redirect to") {
        "blocked"
    } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("handshake") || lower.contains("invalidcertificate") {
        "certificate"
    } else if lower.contains("dns") || lower.contains("lookup") || lower.contains("resolve") || lower.contains("name or service") || lower.contains("no address") {
        "dns"
    } else if lower.contains("refused") {
        "refused"
    } else {
        "network"
    };
    (cause, text.chars().take(300).collect())
}

fn client(spec: &Spec, allow_own: bool) -> reqwest::ClientBuilder {
    let mut b = reqwest::Client::builder()
        .timeout(spec.timeout)
        .connect_timeout(spec.timeout)
        .user_agent("NeximusCockpit-Uptime/1.0")
        .redirect(redirect_policy(spec.guarded, allow_own));
    if spec.guarded {
        b = b.dns_resolver(Arc::new(GuardResolver { allow_own }));
    }
    b
}

async fn http(spec: &Spec) -> Outcome {
    let (_, host, port, _) = match up::parse_url(&spec.target) {
        Ok(p) => p,
        Err(e) => return Outcome::fail("network", e, None, None),
    };
    let allow_own = port == 80 || port == 443;
    if spec.guarded && literal_blocked(&host, allow_own) {
        return Outcome::fail("blocked", "This address may not be monitored.", None, None);
    }
    let c = match client(spec, allow_own).build() {
        Ok(c) => c,
        Err(e) => return Outcome::fail("network", e.to_string(), None, None),
    };
    let start = Instant::now();
    let res = match c.get(&spec.target).send().await {
        Ok(r) => r,
        Err(e) => {
            let (cause, text) = classify(&e);
            return Outcome::fail(cause, text, Some(ms(start)), None);
        }
    };
    let code = res.status().as_u16();
    let latency = ms(start);
    if !up::status_matches(&spec.expect, code) {
        return Outcome::fail("status", format!("HTTP {code}"), Some(latency), Some(code as i64));
    }
    if let Some(k) = spec.keyword.as_deref().filter(|k| !k.is_empty()) {
        let body = read_limited(res, 1 << 20).await;
        if !body.to_lowercase().contains(&k.to_lowercase()) {
            return Outcome::fail("keyword", format!("\"{k}\" not found in the page"), Some(latency), Some(code as i64));
        }
    }
    Outcome { ok: true, latency_ms: Some(latency), status: Some(code as i64), error: None, cause: None }
}

async fn read_limited(mut res: reqwest::Response, max: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = res.chunk().await {
        let room = max.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if buf.len() >= max {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn tcp(spec: &Spec) -> Outcome {
    let Some(port) = spec.port else { return Outcome::fail("network", "No port.", None, None) };
    let start = Instant::now();
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(spec.timeout, tokio::net::lookup_host((spec.target.as_str(), port))).await {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(e)) => return Outcome::fail("dns", e.to_string(), Some(ms(start)), None),
        Err(_) => return Outcome::fail("timeout", "DNS lookup timed out", Some(ms(start)), None),
    };
    let addrs: Vec<SocketAddr> = if spec.guarded { addrs.into_iter().filter(|a| address_allowed(a.ip(), false)).collect() } else { addrs };
    let Some(addr) = addrs.first().copied() else {
        return Outcome::fail(if spec.guarded { "blocked" } else { "dns" }, "No address that may be monitored.", Some(ms(start)), None);
    };
    match tokio::time::timeout(spec.timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Outcome { ok: true, latency_ms: Some(ms(start)), status: None, error: None, cause: None },
        Ok(Err(e)) => {
            let cause = if e.kind() == std::io::ErrorKind::ConnectionRefused { "refused" } else { "network" };
            Outcome::fail(cause, e.to_string(), Some(ms(start)), None)
        }
        Err(_) => Outcome::fail("timeout", "Connection timed out", Some(ms(start)), None),
    }
}

async fn cert(spec: &Spec) -> Outcome {
    let port = spec.port.unwrap_or(443);
    let host = spec.target.trim_end_matches('.');
    let url = if host.contains(':') { format!("https://[{host}]:{port}/") } else { format!("https://{host}:{port}/") };
    let allow_own = port == 443;
    if spec.guarded && literal_blocked(host, allow_own) {
        return Outcome::fail("blocked", "This address may not be monitored.", None, None);
    }
    let c = match client(spec, allow_own).redirect(reqwest::redirect::Policy::none()).tls_info(true).build() {
        Ok(c) => c,
        Err(e) => return Outcome::fail("network", e.to_string(), None, None),
    };
    let start = Instant::now();
    let res = match c.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            let (cause, text) = classify(&e);
            return Outcome::fail(cause, text, Some(ms(start)), None);
        }
    };
    let latency = ms(start);
    let Some(der) = res.extensions().get::<reqwest::tls::TlsInfo>().and_then(|t| t.peer_certificate()).map(|d| d.to_vec()) else {
        return Outcome::fail("certificate", "The server sent no certificate.", Some(latency), None);
    };
    let Some(not_after) = not_after(&der) else {
        return Outcome::fail("certificate", "The certificate could not be read.", Some(latency), None);
    };
    let days = (not_after - crate::util::now()).div_euclid(86400);
    if days < spec.warn_days {
        let what = if days < 0 { "The certificate has expired.".to_string() } else { format!("The certificate expires in {days} days.") };
        return Outcome::fail("certificate", what, Some(latency), Some(days));
    }
    Outcome { ok: true, latency_ms: Some(latency), status: Some(days), error: None, cause: None }
}

/// The same site through this server (127.0.0.1 with the site's name for SNI/Host): does it answer below 500?
/// Tells "the site is down" from "it is up but unreachable from outside" (DNS, firewall, network).
pub async fn local_ok(url: &str, timeout: Duration) -> bool {
    let Ok((_, host, port, _)) = up::parse_url(url) else { return false };
    let Ok(c) = reqwest::Client::builder()
        .timeout(timeout)
        .tls_danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, SocketAddr::from(([127, 0, 0, 1], port)))
        .user_agent("NeximusCockpit-Uptime/1.0")
        .build()
    else {
        return false;
    };
    matches!(c.get(url).send().await, Ok(r) if r.status().as_u16() < 500)
}

// ------------------------------------------------------------------------------------------- certificate expiry

/// DER TLV: (tag, content, rest).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn der_time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?;
    let s = s.strip_suffix('Z')?;
    let full = match tag {
        0x17 if s.len() == 12 => {
            let yy: i32 = s[..2].parse().ok()?;
            format!("{}{}", if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => s.to_string(),
        _ => return None,
    };
    chrono::NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").ok().map(|t| t.and_utc().timestamp())
}

/// notAfter of an X.509 certificate (unix seconds).
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (t, cert, _) = tlv(der)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    let (t, _, r) = tlv(rest)?;
    if t == 0xa0 {
        rest = r; // explicit version
    }
    let (_, _, r) = tlv(rest)?; // serial
    let (_, _, r) = tlv(r)?; // signature algorithm
    let (_, _, r) = tlv(r)?; // issuer
    let (t, validity, _) = tlv(r)?;
    if t != 0x30 {
        return None;
    }
    let (_, _, r) = tlv(validity)?; // notBefore
    let (t, v, _) = tlv(r)?;
    der_time(t, v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    // openssl req -x509 … -days 30 (UTCTime) and -not_after 20991231235959Z (GeneralizedTime)
    const SHORT: &str = "MIIBSDCB76ADAgECAgEHMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCXQuZXhhbXBsZTAeFw0yNjEyMDYxNjA2MjFaFw0yNzAxMDUxNjA2MjFaMBQxEjAQBgNVBAMMCXQuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEJkRE90Mq8PyhKncynaB5232qFeLkpZf/Qu2qrCEYSZwdCUxnu/DQ6KXv9swnPq2Ez5b+6btOGxze8uS1tGqcyjMjAwMB0GA1UdDgQWBBRVaRoHJ9SBqp/ZFybPEuZDI4dU3DAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQD4RAqw6ApB+JYdJvIcVOym3kM6rIf1vve0/9aUqfkS9AIgf1gVu8BOZ2OInFId64Eg4V+Pqa8LmZYk6l6oq2K5+1Y=";
    const FAR: &str = "MIIBYjCCAQigAwIBAgIUG4XDnszG///TWJKB4vKUZrifjSgwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLZmFyLmV4YW1wbGUwIBcNMjYwMTAxMDAwMDAwWhgPMjA5OTEyMzEyMzU5NTlaMBYxFDASBgNVBAMMC2Zhci5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7IYWWP/PgA3vanQ4q8O/VQFiDFG70qwfj6F8HcPPLFyEqlrxHz6YjGnXn/6G1Y4rHm2V2yvfm2tL2uartPNAM6MyMDAwHQYDVR0OBBYEFMyDad6OS+/2lNvMk7bKlgIA3wSvMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhANEYXVKJSkoBuYBbDLqByNfmr4VHa24NetMX8X8eN6eFAiAcYnuzHakP5DAQHUwNkz+VgJHXUlYSnFZ/kn4o8mT9aA==";

    fn ts(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
        chrono::NaiveDate::from_ymd_opt(y, mo, d).unwrap().and_hms_opt(h, mi, s).unwrap().and_utc().timestamp()
    }

    #[test]
    fn certificate_expiry() {
        let b = base64::engine::general_purpose::STANDARD;
        assert_eq!(not_after(&b.decode(SHORT).unwrap()), Some(ts(2027, 1, 5, 16, 6, 21)));
        assert_eq!(not_after(&b.decode(FAR).unwrap()), Some(ts(2099, 12, 31, 23, 59, 59)));
        assert_eq!(not_after(b"\x30\x03\x02\x01\x00"), None);
        assert_eq!(not_after(&[]), None);
        // truncated input never panics
        let full = b.decode(FAR).unwrap();
        for n in 0..full.len() {
            let _ = not_after(&full[..n]);
        }
    }

    #[test]
    fn guard() {
        assert!(!address_allowed("127.0.0.1".parse().unwrap(), true));
        assert!(!address_allowed("10.0.0.5".parse().unwrap(), true));
        assert!(!address_allowed("169.254.169.254".parse().unwrap(), true));
        assert!(address_allowed("1.1.1.1".parse().unwrap(), false));
        assert!(literal_blocked("[::1]", true));
        assert!(literal_blocked("192.168.0.1", true));
        assert!(!literal_blocked("example.com", true));
        assert!(is_own_address("127.0.0.1".parse().unwrap()));
        assert!(!is_own_address("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn mapped_and_embedded_forms() {
        let sa = |s: &str| -> SocketAddr { s.parse().unwrap() };
        for b in ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "2002:a9fe:a9fe::", "::ffff:0:a00:1"] {
            let ip: IpAddr = b.parse().unwrap();
            assert!(!address_allowed(ip, true), "{b}");
            assert!(literal_blocked(&format!("[{b}]"), true), "[{b}]");
        }
        // "is this server?" looks at the IPv4 inside a mapped address
        assert!(is_own_address(up::canonical("::ffff:127.0.0.1".parse().unwrap())));
        // DNS answers in mapped/compatible form are dropped like their IPv4 form
        let answers = vec![sa("[::ffff:127.0.0.1]:0"), sa("[::ffff:a9fe:a9fe]:0"), sa("[::10.0.0.1]:0"), sa("[64:ff9b::a00:1]:0"), sa("[::ffff:8.8.8.8]:0"), sa("1.1.1.1:0")];
        let ok = allowed_addrs(answers, false);
        assert_eq!(ok, vec![sa("[::ffff:8.8.8.8]:0"), sa("1.1.1.1:0")]);
        assert!(allowed_addrs(vec![sa("[::ffff:127.0.0.1]:0")], true).is_empty());
        // redirects
        let url = |s: &str| reqwest::Url::parse(s).unwrap();
        for bad in [
            "http://[::ffff:127.0.0.1]/", "http://[::ffff:a9fe:a9fe]/latest/meta-data/", "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::a00:1]/",
            "http://[2002:7f00:1::]/", "http://[::127.0.0.1]/", "http://127.0.0.1/", "http://0x7f.1/", "http://2130706433/", "http://169.254.169.254/",
        ] {
            assert_eq!(redirect_refusal(&url(bad), true), Some("redirect to an address monitors may not reach"), "{bad}");
        }
        assert_eq!(redirect_refusal(&url("https://example.com/next"), true), None);
        assert_eq!(redirect_refusal(&url("http://[::ffff:8.8.8.8]/"), true), None);
        assert_eq!(redirect_refusal(&url("http://example.com:8080/"), true), Some("redirect to another port"));
        assert_eq!(redirect_refusal(&url("ftp://example.com/"), true), Some("redirect to another scheme"));
    }

    fn spec(kind: Kind, target: &str, port: Option<u16>, guarded: bool) -> Spec {
        Spec { kind, target: target.into(), port, expect: up::parse_expect("200-399").unwrap(), keyword: None, timeout: Duration::from_secs(3), warn_days: 14, guarded }
    }

    #[tokio::test]
    async fn guarded_probes_refuse_inside_addresses() {
        let o = run(&spec(Kind::Http, "http://127.0.0.1:9/", None, true)).await;
        assert_eq!(o.cause.as_deref(), Some("blocked"));
        let o = run(&spec(Kind::Http, "http://169.254.169.254/latest/meta-data/", None, true)).await;
        assert_eq!(o.cause.as_deref(), Some("blocked"));
        let o = run(&spec(Kind::Tcp, "127.0.0.1", Some(22), true)).await;
        assert_eq!(o.cause.as_deref(), Some("blocked"));
        // IPv6 literal forms carrying a private IPv4 address
        for t in ["http://[::ffff:127.0.0.1]:9/", "http://[::ffff:169.254.169.254]/", "http://[::ffff:10.0.0.1]/", "http://[::127.0.0.1]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[2002:7f00:1::]/"] {
            let o = run(&spec(Kind::Http, t, None, true)).await;
            assert_eq!(o.cause.as_deref(), Some("blocked"), "{t}: {o:?}");
        }
        let o = run(&spec(Kind::Cert, "::ffff:127.0.0.1", Some(443), true)).await;
        assert_eq!(o.cause.as_deref(), Some("blocked"));
        let o = run(&spec(Kind::Tcp, "::ffff:127.0.0.1", Some(22), true)).await;
        assert_eq!(o.cause.as_deref(), Some("blocked"));
        // "localhost" goes through the guarded resolver
        let o = run(&spec(Kind::Http, "http://localhost:9/", None, true)).await;
        assert!(!o.ok);
        assert_eq!(o.cause.as_deref(), Some("blocked"), "{o:?}");
    }

    #[tokio::test]
    async fn local_http_and_tcp() {
        // a tiny HTTP server on loopback (admin monitors are not guarded)
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (code, body) = if req.starts_with("GET /down") { ("503 Service Unavailable", "nope") } else { ("200 OK", "Hello Cockpit") };
                    let resp = format!("HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let mut s = spec(Kind::Http, &format!("http://127.0.0.1:{port}/"), None, false);
        assert!(run(&s).await.ok);
        s.keyword = Some("cockpit".into());
        assert!(run(&s).await.ok);
        s.keyword = Some("absent".into());
        assert_eq!(run(&s).await.cause.as_deref(), Some("keyword"));
        s.keyword = None;
        s.target = format!("http://127.0.0.1:{port}/down");
        let o = run(&s).await;
        assert_eq!((o.ok, o.status, o.cause.as_deref()), (false, Some(503), Some("status")));
        assert!(run(&spec(Kind::Tcp, "127.0.0.1", Some(port), false)).await.ok);
        // a closed port
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let o = run(&spec(Kind::Tcp, "127.0.0.1", Some(closed), false)).await;
        assert_eq!(o.cause.as_deref(), Some("refused"));
        // the local probe used for website monitors
        assert!(local_ok(&format!("http://cockpit.test:{port}/"), Duration::from_secs(3)).await);
        assert!(!local_ok(&format!("http://cockpit.test:{port}/down"), Duration::from_secs(3)).await);
    }
}
