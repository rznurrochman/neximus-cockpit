//! Phase 12 F3 (Telegram bot): the two root actions the bot needs that the panel had no safe op for.
//! - `BotWebService`: reload/restart nginx or a PHP-FPM service after its config test passed.
//! - `BotIpBlock`: block/unblock one address or a narrow network in front of everything (ufw prepend, fail2ban).
use crate::validate::{self, V};
use std::net::IpAddr;

/// nginx, or php<version>-fpm.
pub fn web_service(name: &str) -> V {
    if name == "nginx" {
        return Ok(());
    }
    if let Some(v) = name.strip_prefix("php").and_then(|r| r.strip_suffix("-fpm")) {
        return validate::php_version(v);
    }
    Err(format!("The bot only reloads nginx or PHP-FPM, not \"{name}\"."))
}

/// The PHP version of `php8.3-fpm`.
pub fn php_of(service: &str) -> Option<&str> {
    service.strip_prefix("php").and_then(|r| r.strip_suffix("-fpm"))
}

/// One address or a network not wider than /16 (IPv4) or /48 (IPv6); never loopback, unspecified, link-local or
/// multicast (those would cut the server off from itself or mean nothing).
pub fn block_target(v: &str) -> V {
    validate::cidr(v)?;
    let (ip, mask) = v.split_once('/').unwrap_or((v, ""));
    let ip: IpAddr = ip.parse().map_err(|_| format!("\"{v}\" is not an IP address."))?;
    let ip = ip.to_canonical();
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u8 = if mask.is_empty() { max } else { mask.parse().map_err(|_| format!("\"{v}\": bad prefix."))? };
    if bits > max {
        return Err(format!("\"{v}\": bad prefix."));
    }
    let min = if ip.is_ipv4() { 16 } else { 48 };
    if bits < min {
        return Err(format!("\"{v}\" is too wide: at most a /{min} network."));
    }
    let bad = match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_unspecified() || a.is_link_local() || a.is_multicast() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80,
    };
    if bad {
        return Err(format!("\"{v}\" cannot be blocked (loopback, link-local or multicast)."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services() {
        assert!(web_service("nginx").is_ok());
        assert!(web_service("php8.3-fpm").is_ok());
        assert!(web_service("php7.4-fpm").is_ok());
        assert!(web_service("postfix").is_err());
        assert!(web_service("php8.3-fpm; reboot").is_err());
        assert!(web_service("phpx-fpm").is_err());
        assert_eq!(php_of("php8.3-fpm"), Some("8.3"));
    }

    #[test]
    fn targets() {
        assert!(block_target("203.0.113.7").is_ok());
        assert!(block_target("203.0.113.0/24").is_ok());
        assert!(block_target("198.51.0.0/16").is_ok());
        assert!(block_target("2001:db8::1").is_ok());
        assert!(block_target("2001:db8:1::/48").is_ok());
        assert!(block_target("10.0.0.0/8").is_err());
        assert!(block_target("0.0.0.0/0").is_err());
        assert!(block_target("127.0.0.1").is_err());
        assert!(block_target("::1").is_err());
        assert!(block_target("::ffff:127.0.0.1").is_err());
        assert!(block_target("169.254.1.1").is_err());
        assert!(block_target("fe80::1").is_err());
        assert!(block_target("2001:db8::/32").is_err());
        assert!(block_target("not-an-ip").is_err());
        assert!(block_target("1.2.3.4/33").is_err());
    }
}
