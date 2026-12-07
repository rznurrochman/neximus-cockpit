//! Uptime monitors (phase 12, F2): the pure rules shared by the API (probing, state machine, SSRF guard) and the
//! nginx server of a status page bound to its own domain (written by the agent).
use crate::paths::{self, NGINX_SNIPPETS};
use crate::render::{Ctx, LOG_DIR, MARK};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ------------------------------------------------------------------------------------------- SSRF guard

/// The address an IPv6 form really stands for: IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`)
/// addresses become the IPv4 address they carry, so every range check sees the real target.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            // ::a.b.c.d (deprecated IPv4-compatible); :: and ::1 stay IPv6
            if s[..6].iter().all(|x| *x == 0) && !(s[6] == 0 && s[7] <= 1) {
                return IpAddr::V4(Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32));
            }
            ip
        }
        v4 => v4,
    }
}

/// The IPv4 address an IPv6 transition prefix embeds: NAT64 64:ff9b::/96 (and the local-use 64:ff9b:1::/48, last 32
/// bits), 6to4 2002::/16 (bits 16-47), Teredo 2001:0::/32 (client address, inverted, last 32 bits), IPv4-translated
/// ::ffff:0:0:0/96.
pub fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from(((hi as u32) << 16) | lo as u32);
    if s[0] == 0x0064 && s[1] == 0xff9b {
        Some(v4(s[6], s[7]))
    } else if s[0] == 0x2002 {
        Some(v4(s[1], s[2]))
    } else if s[0] == 0x2001 && s[1] == 0 {
        Some(v4(!s[6], !s[7]))
    } else if s[..4].iter().all(|x| *x == 0) && s[4] == 0xffff && s[5] == 0 {
        // IPv4-translated ::ffff:0:a.b.c.d (SIIT)
        Some(v4(s[6], s[7]))
    } else {
        None
    }
}

/// Addresses a tenant's monitor may never reach: everything that is not a public unicast address. IPv6 forms that
/// carry an IPv4 address are checked as that address; NAT64/6to4/Teredo addresses are refused whatever they embed
/// (they only work through a translator, and an embedded private address must never pass).
pub fn ip_blocked(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => {
            if embedded_v4(v6).is_some() {
                return true;
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local (deprecated) fec0::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard-only 100::/64
        }
    }
}

fn v4_blocked(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local() // 169.254/16, cloud metadata
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation 192.0.2/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // documentation 198.51.100/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // documentation 203.0.113/24
        || o[0] == 0 // 0/8
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24 protocol assignments
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking 198.18/15
        || o[0] >= 240 // reserved 240/4
}

/// The host part of a monitor target is acceptable as text (an address literal or a host name).
pub fn host(v: &str) -> Result<(), String> {
    let v = v.trim_end_matches('.');
    if v.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if v.is_empty() || v.len() > 253 || v.split('.').any(|l| l.is_empty() || l.len() > 63 || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || l.starts_with('-') || l.ends_with('-')) {
        return Err(format!("\"{v}\" is not a host name."));
    }
    Ok(())
}

/// An http(s) URL for a monitor: scheme, host, optional port and path; no credentials, no fragments.
/// Returns (https, host, port, path_and_query).
pub fn parse_url(u: &str) -> Result<(bool, String, u16, String), String> {
    let u = u.trim();
    if u.len() > 2000 || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("The URL is too long or contains spaces.".into());
    }
    let (https, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("The URL must start with http:// or https://.".into());
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("Credentials in the URL are not allowed.".into());
    }
    if path.contains('#') {
        return Err("Fragments (#) are not allowed.".into());
    }
    let (host_part, port) = if let Some(r) = authority.strip_prefix('[') {
        let end = r.find(']').ok_or("Invalid IPv6 address in the URL.")?;
        let h = &r[..end];
        let after = &r[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "Invalid port.")?,
            None if after.is_empty() => if https { 443 } else { 80 },
            None => return Err("Invalid URL.".into()),
        };
        h.parse::<Ipv6Addr>().map_err(|_| "Invalid IPv6 address in the URL.")?;
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "Invalid port.")?),
            None => (authority.to_string(), if https { 443 } else { 80 }),
        }
    };
    if port == 0 {
        return Err("Invalid port.".into());
    }
    let h = host_part.to_ascii_lowercase();
    host(&h)?;
    Ok((https, h, port, path.to_string()))
}

// ------------------------------------------------------------------------------------------- expected status

/// "200-399", "200,301,302", "2xx,3xx" → ranges.
pub fn parse_expect(spec: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("\"{part}\" is not a status code or range (e.g. 200-399, 2xx, 301).");
        let r = if let Some(d) = part.strip_suffix("xx").or_else(|| part.strip_suffix("XX")) {
            let d: u16 = d.parse().map_err(|_| bad())?;
            if !(1..=5).contains(&d) {
                return Err(bad());
            }
            (d * 100, d * 100 + 99)
        } else if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| bad())?;
            let b: u16 = b.trim().parse().map_err(|_| bad())?;
            (a, b)
        } else {
            let c: u16 = part.parse().map_err(|_| bad())?;
            (c, c)
        };
        if r.0 < 100 || r.1 > 599 || r.0 > r.1 {
            return Err(bad());
        }
        out.push(r);
    }
    if out.is_empty() || out.len() > 20 {
        return Err("Expected status: 1-20 codes or ranges.".into());
    }
    Ok(out)
}

pub fn status_matches(ranges: &[(u16, u16)], code: u16) -> bool {
    ranges.iter().any(|(a, b)| (*a..=*b).contains(&code))
}

/// Default for manual HTTP monitors.
pub const EXPECT_MANUAL: &str = "200-399";
/// Default for website/proxy monitors: any answer below 500 means nginx and the application answered.
pub const EXPECT_AUTO: &str = "100-499";

// ------------------------------------------------------------------------------------------- state machine

/// Consecutive results needed to change state.
pub const FAILS_TO_OPEN: u32 = 2;
pub const OKS_TO_CLOSE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    None,
    /// down: open an incident
    Opened,
    /// back up: close the incident
    Closed,
}

/// One check result applied to (down, fails, oks) → new (down, fails, oks) and what happened.
pub fn step(down: bool, fails: u32, oks: u32, ok: bool) -> (bool, u32, u32, Transition) {
    if ok {
        let oks = oks.saturating_add(1);
        if down && oks >= OKS_TO_CLOSE {
            (false, 0, oks, Transition::Closed)
        } else {
            (down, 0, oks, Transition::None)
        }
    } else {
        let fails = fails.saturating_add(1);
        if !down && fails >= FAILS_TO_OPEN {
            (true, fails, 0, Transition::Opened)
        } else {
            (down, fails, 0, Transition::None)
        }
    }
}

/// "3 jam 12 menit" style duration (Indonesian, for Telegram).
pub fn duration_id(secs: i64) -> String {
    let s = secs.max(0);
    let (d, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d} hari"));
    }
    if h > 0 {
        parts.push(format!("{h} jam"));
    }
    if m > 0 || parts.is_empty() {
        parts.push(if m > 0 { format!("{m} menit") } else { format!("{s} detik") });
    }
    parts.join(" ")
}

// ------------------------------------------------------------------------------------------- status page vhost

/// File of one status page domain.
pub fn status_conf_path(domain: &str) -> String {
    format!("{}/31-status-{}.conf", paths::NGINX_HTTP, domain.replace('.', "-"))
}

/// nginx for a status page on its own domain: only `/` and `/status.json`, proxied to the panel's public status
/// route. `cert` None = HTTP only for the first Let's Encrypt challenge.
pub fn status_page_config(domain: &str, cert: Option<(String, String)>, slug: &str, api_port: u16, ctx: &Ctx) -> String {
    let s = NGINX_SNIPPETS;
    let name = format!("status-{}", domain.replace('.', "-"));
    let v6 = |p: &str| if ctx.ipv6 { format!("    listen [::]:{p};\n") } else { String::new() };
    let proxy = |path: &str| {
        format!(
            "        proxy_pass http://127.0.0.1:{api_port}/status/{path};\n{ps}        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Connection \"\";\n        proxy_read_timeout 30s;\n",
            ps = crate::render::proxy_secret_line(ctx, 8)
        )
    };
    let mut out = format!("{MARK}\n");
    let locations = format!(
        "    location = / {{\n        limit_except GET HEAD {{ deny all; }}\n{}    }}\n    location = /status.json {{\n        limit_except GET HEAD {{ deny all; }}\n{}    }}\n    location / {{ return 404; }}\n",
        proxy(slug),
        proxy(&format!("{slug}.json"))
    );
    let Some((c, k)) = cert else {
        out.push_str(&format!(
            "server {{\n    listen 80;\n{}    server_name {domain};\n    access_log {LOG_DIR}/{name}.access.log;\n    include {s}/acme.conf;\n{locations}}}\n",
            v6("80")
        ));
        return out;
    };
    out.push_str(&format!(
        "server {{\n    listen 80;\n{}    server_name {domain};\n    include {s}/acme.conf;\n    location / {{ return 301 https://$host$request_uri; }}\n}}\n",
        v6("80")
    ));
    let h2 = if ctx.http2_directive { "    http2 on;\n" } else { "" };
    let listen = if ctx.http2_directive { "443 ssl" } else { "443 ssl http2" };
    out.push_str(&format!(
        "server {{\n    listen {listen};\n{}{h2}    server_name {domain};\n    ssl_certificate {c};\n    ssl_certificate_key {k};\n    include {s}/ssl.conf;\n    access_log {LOG_DIR}/{name}.access.log;\n    error_log {LOG_DIR}/{name}.error.log warn;\n    add_header Strict-Transport-Security \"max-age=63072000\" always;\n    add_header X-Content-Type-Options nosniff always;\n    add_header Referrer-Policy no-referrer always;\n    include {s}/acme.conf;\n{locations}}}\n",
        v6(listen)
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ssrf_ranges() {
        for b in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.254",
            "0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "192.0.0.8", "198.18.0.1", "192.0.2.1", "240.0.0.1", "::1", "::",
            "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2001:db8::1", "64:ff9b::a00:1", "2002:a00:1::",
            "::127.0.0.1",
        ] {
            assert!(ip_blocked(ip(b)), "{b} must be blocked");
        }
        for ok in ["1.1.1.1", "8.8.8.8", "9.9.9.9", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!ip_blocked(ip(ok)), "{ok} must be allowed");
        }
    }

    #[test]
    fn ipv6_forms_carrying_ipv4() {
        // canonical form
        assert_eq!(canonical(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
        assert_eq!(canonical(ip("::ffff:7f00:1")), ip("127.0.0.1"));
        assert_eq!(canonical(ip("::7f00:1")), ip("127.0.0.1"));
        assert_eq!(canonical(ip("::a9fe:a9fe")), ip("169.254.169.254"));
        assert_eq!(canonical(ip("::1")), ip("::1"));
        assert_eq!(canonical(ip("::")), ip("::"));
        assert_eq!(canonical(ip("2606:4700::1111")), ip("2606:4700::1111"));
        // embedded IPv4 of transition prefixes
        assert_eq!(embedded_v4("64:ff9b::a9fe:a9fe".parse().unwrap()), Some("169.254.169.254".parse().unwrap()));
        assert_eq!(embedded_v4("64:ff9b:1::a00:1".parse().unwrap()), Some("10.0.0.1".parse().unwrap()));
        assert_eq!(embedded_v4("2002:c0a8:101::1".parse().unwrap()), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(embedded_v4("2001:0:4136:e378:8000:63bf:80ff:fffe".parse().unwrap()), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(embedded_v4("::ffff:0:7f00:1".parse().unwrap()), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(embedded_v4("2606:4700::1111".parse().unwrap()), None);
        // every form of a private / loopback / metadata address is blocked
        for b in [
            "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe", "::ffff:10.0.0.1", "::ffff:192.168.1.1",
            "::ffff:100.64.0.1", "::ffff:0.0.0.0", "::127.0.0.1", "::10.0.0.1", "::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
            "64:ff9b::a00:1", "64:ff9b:1::c0a8:1", "2002:7f00:1::", "2002:a9fe:a9fe::1", "2002:a00:1::", "2001:0:4136:e378:8000:63bf:80ff:fffe",
            "::ffff:0:7f00:1", "100::1",
        ] {
            assert!(ip_blocked(ip(b)), "{b} must be blocked");
        }
        // transition prefixes are refused even with a public address inside (only reachable through a translator)
        assert!(ip_blocked(ip("64:ff9b::808:808")) && ip_blocked(ip("2002:808:808::")));
        // public addresses in mapped/compatible form stay allowed (checked as the IPv4 they are)
        assert!(!ip_blocked(ip("::ffff:8.8.8.8")) && !ip_blocked(ip("::808:808")));
    }

    #[test]
    fn urls() {
        assert_eq!(parse_url("https://Example.com").unwrap(), (true, "example.com".into(), 443, "/".into()));
        assert_eq!(parse_url("http://example.com:8080/health?x=1").unwrap(), (false, "example.com".into(), 8080, "/health?x=1".into()));
        assert_eq!(parse_url("https://[2606:4700::1]:8443/").unwrap(), (true, "2606:4700::1".into(), 8443, "/".into()));
        assert_eq!(parse_url("http://1.2.3.4?q").unwrap(), (false, "1.2.3.4".into(), 80, "?q".into()));
        for bad in ["ftp://x.com", "https://user:pw@x.com/", "https://x.com/#a", "https://x .com", "https://x.com:0/", "https://x.com:99999/", "https://-x.com/", "https://[::1/", "javascript:alert(1)"] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expected_status() {
        let r = parse_expect("200-399").unwrap();
        assert!(status_matches(&r, 200) && status_matches(&r, 301) && !status_matches(&r, 404));
        let r = parse_expect("2xx, 301 ,418").unwrap();
        assert!(status_matches(&r, 204) && status_matches(&r, 418) && !status_matches(&r, 302));
        assert!(status_matches(&parse_expect(EXPECT_AUTO).unwrap(), 403));
        assert!(!status_matches(&parse_expect(EXPECT_AUTO).unwrap(), 502));
        for bad in ["", "abc", "99", "600", "300-200", "6xx", "1,2"] {
            assert!(parse_expect(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn incidents_need_two_in_a_row() {
        // up, one failure: still up
        let (d, f, o, t) = step(false, 0, 5, false);
        assert_eq!((d, f, o, t), (false, 1, 0, Transition::None));
        // a success in between resets the failure count
        let (d, f, o, t) = step(d, f, o, true);
        assert_eq!((d, f, t), (false, 0, Transition::None));
        // two failures: down
        let (d, f, o, _) = step(d, f, o, false);
        let (d, f, o, t) = step(d, f, o, false);
        assert!(d);
        assert_eq!(t, Transition::Opened);
        // more failures: no new incident
        let (d, f, o, t) = step(d, f, o, false);
        assert_eq!(t, Transition::None);
        // one success: still down
        let (d, f, o, t) = step(d, f, o, true);
        assert!(d && t == Transition::None);
        // a failure resets the success count
        let (d, f, o, _) = step(d, f, o, false);
        let (d, f, o, t) = step(d, f, o, true);
        assert!(d && t == Transition::None);
        let (d, _, _, t) = step(d, f, o, true);
        assert!(!d);
        assert_eq!(t, Transition::Closed);
    }

    #[test]
    fn durations() {
        assert_eq!(duration_id(42), "42 detik");
        assert_eq!(duration_id(125), "2 menit");
        assert_eq!(duration_id(3 * 3600 + 12 * 60), "3 jam 12 menit");
        assert_eq!(duration_id(2 * 86400 + 3600), "2 hari 1 jam");
    }

    /// Writes status page servers next to render::dump_samples' files (`nginx -t` in an nxtest container).
    #[test]
    #[ignore]
    fn dump_status_samples() {
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        let ctx = Ctx::default();
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let cert = Some(("/etc/cockpit/ssl/demo/fullchain.pem".to_string(), "/etc/cockpit/ssl/demo/privkey.pem".to_string()));
        w(&status_conf_path("status.example.com"), &status_page_config("status.example.com", cert, "main", 7800, &ctx));
        w(&status_conf_path("status.example.org"), &status_page_config("status.example.org", None, "other-page", 7800, &ctx));
    }

    #[test]
    fn status_vhost() {
        let ctx = Ctx::default();
        let http = status_page_config("status.example.com", None, "main", 7800, &ctx);
        assert!(http.contains("acme.conf") && http.contains("proxy_pass http://127.0.0.1:7800/status/main;"));
        assert!(!http.contains("443"));
        let https = status_page_config("status.example.com", Some(("/c/f.pem".into(), "/c/k.pem".into())), "main", 7800, &ctx);
        assert!(https.contains("listen 443 ssl") && https.contains("return 301 https://"));
        assert!(https.contains("/status/main.json;") && https.contains("location / { return 404; }"));
        assert_eq!(status_conf_path("status.example.com"), "/etc/nginx/cockpit/http/31-status-status-example-com.conf");
    }
}
