//! DNS tooling for phase 12 / F7: a small resolver abstraction (real lookups through hickory-resolver, a map-backed
//! fake for tests), record validation and conflict checks for the Cloudflare editor, BIND zone files, and the email
//! DNS checks (MX, SPF with its 10-lookup limit, DKIM, DMARC, PTR, HELO).
pub mod mailcheck;
pub mod records;
pub mod zonefile;

#[cfg(test)]
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

/// What a lookup can tell us. "No such name" and "no records of that type" are both an empty answer; anything else
/// (timeout, SERVFAIL, refused) is an error the caller shows as "could not check".
pub type Answer<T> = Result<Vec<T>, String>;

pub trait Dns: Send + Sync {
    /// TXT strings of `name`, each record's character-strings joined (as SPF/DKIM/DMARC expect).
    fn txt(&self, name: &str) -> impl Future<Output = Answer<String>> + Send;
    /// (preference, exchange) of `name`, exchange without the trailing dot, lower case.
    fn mx(&self, name: &str) -> impl Future<Output = Answer<(u16, String)>> + Send;
    /// A + AAAA of `name` (CNAMEs followed).
    fn ips(&self, name: &str) -> impl Future<Output = Answer<IpAddr>> + Send;
    /// PTR names of `ip`, without the trailing dot, lower case.
    fn ptr(&self, ip: IpAddr) -> impl Future<Output = Answer<String>> + Send;
}

/// Fully qualified form for the resolver (no search domains, one query).
fn fqdn(name: &str) -> String {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{n}.")
}

fn bare(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// The real resolver: the host's /etc/resolv.conf, no cache (a check right after a fix must see the new record),
/// short timeouts.
pub struct LiveDns {
    r: hickory_resolver::TokioResolver,
}

impl LiveDns {
    pub fn new() -> Result<Self, String> {
        let mut b = hickory_resolver::TokioResolver::builder_tokio().map_err(|e| format!("DNS resolver: {e}"))?;
        let o = b.options_mut();
        o.timeout = Duration::from_secs(3);
        o.attempts = 2;
        o.cache_size = 0;
        o.ndots = 0;
        let r = b.build().map_err(|e| format!("DNS resolver: {e}"))?;
        Ok(LiveDns { r })
    }
}

fn soft<T>(r: Result<hickory_resolver::lookup::Lookup, hickory_resolver::net::NetError>, f: impl Fn(&hickory_resolver::proto::rr::RData) -> Option<T>) -> Answer<T> {
    match r {
        Ok(l) => Ok(l.answers().iter().filter_map(|rec| f(&rec.data)).collect()),
        Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(vec![]),
        Err(e) => Err(e.to_string()),
    }
}

impl Dns for LiveDns {
    async fn txt(&self, name: &str) -> Answer<String> {
        use hickory_resolver::proto::rr::RData;
        soft(self.r.txt_lookup(fqdn(name)).await, |d| match d {
            RData::TXT(t) => Some(t.txt_data.iter().map(|s| String::from_utf8_lossy(s).into_owned()).collect::<String>()),
            _ => None,
        })
    }
    async fn mx(&self, name: &str) -> Answer<(u16, String)> {
        use hickory_resolver::proto::rr::RData;
        soft(self.r.mx_lookup(fqdn(name)).await, |d| match d {
            RData::MX(m) => Some((m.preference, bare(&m.exchange.to_ascii()))),
            _ => None,
        })
    }
    async fn ips(&self, name: &str) -> Answer<IpAddr> {
        use hickory_resolver::proto::rr::RData;
        let a = soft(self.r.ipv4_lookup(fqdn(name)).await, |d| match d {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            _ => None,
        })?;
        let aaaa = soft(self.r.ipv6_lookup(fqdn(name)).await, |d| match d {
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })?;
        Ok(a.into_iter().chain(aaaa).collect())
    }
    async fn ptr(&self, ip: IpAddr) -> Answer<String> {
        use hickory_resolver::proto::rr::RData;
        soft(self.r.reverse_lookup(ip).await, |d| match d {
            RData::PTR(p) => Some(bare(&p.0.to_ascii())),
            _ => None,
        })
    }
}

/// Map-backed resolver for tests.
#[cfg(test)]
#[derive(Default, Clone)]
pub struct FakeDns {
    pub txt: HashMap<String, Vec<String>>,
    pub mx: HashMap<String, Vec<(u16, String)>>,
    pub ips: HashMap<String, Vec<IpAddr>>,
    pub ptr: HashMap<IpAddr, Vec<String>>,
    /// names whose lookups fail (timeout-like)
    pub broken: Vec<String>,
}

#[cfg(test)]
impl FakeDns {
    fn key(name: &str) -> String {
        bare(name)
    }
    fn fail(&self, name: &str) -> bool {
        self.broken.iter().any(|b| *b == Self::key(name))
    }
    pub fn with_txt(mut self, name: &str, v: &str) -> Self {
        self.txt.entry(Self::key(name)).or_default().push(v.to_string());
        self
    }
    pub fn with_mx(mut self, name: &str, pref: u16, host: &str) -> Self {
        self.mx.entry(Self::key(name)).or_default().push((pref, bare(host)));
        self
    }
    pub fn with_ip(mut self, name: &str, ip: &str) -> Self {
        self.ips.entry(Self::key(name)).or_default().push(ip.parse().expect("ip"));
        self
    }
    pub fn with_ptr(mut self, ip: &str, name: &str) -> Self {
        self.ptr.entry(ip.parse().expect("ip")).or_default().push(bare(name));
        self
    }
}

#[cfg(test)]
impl Dns for FakeDns {
    async fn txt(&self, name: &str) -> Answer<String> {
        if self.fail(name) {
            return Err("timeout".into());
        }
        Ok(self.txt.get(&Self::key(name)).cloned().unwrap_or_default())
    }
    async fn mx(&self, name: &str) -> Answer<(u16, String)> {
        if self.fail(name) {
            return Err("timeout".into());
        }
        Ok(self.mx.get(&Self::key(name)).cloned().unwrap_or_default())
    }
    async fn ips(&self, name: &str) -> Answer<IpAddr> {
        if self.fail(name) {
            return Err("timeout".into());
        }
        Ok(self.ips.get(&Self::key(name)).cloned().unwrap_or_default())
    }
    async fn ptr(&self, ip: IpAddr) -> Answer<String> {
        Ok(self.ptr.get(&ip).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_normalised() {
        assert_eq!(fqdn("Example.COM"), "example.com.");
        assert_eq!(fqdn("example.com."), "example.com.");
        assert_eq!(bare("Mail.Example.com."), "mail.example.com");
    }

    /// Real lookups through the host's resolver: `cargo test -p cockpit-api live_resolver -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_resolver() {
        let d = LiveDns::new().unwrap();
        assert!(!d.ips("one.one.one.one").await.unwrap().is_empty());
        assert!(d.txt("gmail.com").await.unwrap().iter().any(|t| t.starts_with("v=spf1")));
        assert!(!d.mx("gmail.com").await.unwrap().is_empty());
        assert!(d.ptr("1.1.1.1".parse().unwrap()).await.unwrap().contains(&"one.one.one.one".to_string()));
        assert!(d.ips("does-not-exist.invalid").await.unwrap().is_empty(), "NXDOMAIN is an empty answer");
        let r = mailcheck::run(&d, &mailcheck::Ctx { domain: "gmail.com".into(), ipv4: Some("192.0.2.1".parse().unwrap()), ipv6: None, helo: "mail.example.com".into(), dkim: None }).await;
        assert!(r.spf_lookups.is_some_and(|n| n > 0), "{:?}", r.spf_lookups);
    }

    #[tokio::test]
    async fn fake_answers() {
        let d = FakeDns::default().with_txt("example.com", "v=spf1 -all").with_mx("example.com.", 10, "Mail.example.com.");
        assert_eq!(d.txt("EXAMPLE.com").await.unwrap(), vec!["v=spf1 -all"]);
        assert_eq!(d.mx("example.com").await.unwrap(), vec![(10, "mail.example.com".into())]);
        assert!(d.ips("nothing.example").await.unwrap().is_empty());
    }
}
