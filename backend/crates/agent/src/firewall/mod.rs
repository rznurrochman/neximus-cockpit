//! The host firewall behind the Firewall page, remote database access and the Telegram IP block: ufw (Debian/Ubuntu,
//! Arch) or firewalld (RHEL family), chosen by `Platform::firewall()`. The ufw backend is release 0.1's code
//! unchanged; firewalld is driven with runtime + `--permanent` writes and never `--reload` (that would drop every
//! Fail2ban ban, which lives in the runtime configuration only).
//!
//! Contract for the other agent modules (dbtune, maintenance, botops): [`active`], [`tagged_list`], [`tagged_sync`].
pub mod firewalld;
pub mod ufw;

use crate::sys::{self, R};
use cockpit_proto::platform::{Feature, FirewallKind};
use cockpit_proto::{FwAction, FwProto};
use serde::Serialize;
use serde_json::{json, Value};

pub use ufw::ssh_ports;

/// The backend of this host.
pub fn backend() -> FirewallKind {
    sys::platform().firewall()
}

/// One panel-owned rule (tag = ufw comment, or firewalld meta entry): `port` like "3306/tcp", `source` an address
/// or network as the firewall lists it. `id`: ufw rule number / firewalld rule id (for logs only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tagged {
    pub id: String,
    pub port: String,
    pub source: String,
}

/// What `tagged_sync` changed: sources added, sources removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TagSync {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Some(true) when the firewall is installed and filtering, Some(false) installed but off, None not installed.
pub async fn active() -> Option<bool> {
    match backend() {
        FirewallKind::Ufw => ufw::active().await,
        FirewallKind::Firewalld => firewalld::active().await,
    }
}

/// Rules tagged `tag` ("neximus-db-mariadb"; the release-0.1 spelling "cockpit-db-mariadb" is recognised too).
pub async fn tagged_list(tag: &str) -> R<Vec<Tagged>> {
    match backend() {
        FirewallKind::Ufw => ufw::tagged_list(tag).await,
        FirewallKind::Firewalld => firewalld::tagged_list(tag).await,
    }
}

/// Make exactly `sources` (canonical: "203.0.113.7", "198.51.100.0/24", "2001:db8::/48") reach `port`/tcp through
/// rules tagged `tag`. Rules without the tag are never touched. The caller checks `active()` first.
pub async fn tagged_sync(tag: &str, sources: &[String], port: u16) -> R<TagSync> {
    match backend() {
        FirewallKind::Ufw => ufw::tagged_sync(tag, sources, port).await,
        FirewallKind::Firewalld => firewalld::tagged_sync(tag, sources, port).await,
    }
}

/// `Op::FirewallStatus`: `{installed, active, rules, added, backend, supports_limit}` (+ `zone` on firewalld).
pub async fn status() -> R<Value> {
    let mut v = match backend() {
        FirewallKind::Ufw => ufw::status().await?,
        FirewallKind::Firewalld => firewalld::status().await?,
    };
    if let Some(o) = v.as_object_mut() {
        o.insert("backend".into(), json!(backend().as_str()));
        o.insert("supports_limit".into(), json!(sys::platform().supports(Feature::FirewallLimit)));
    }
    Ok(v)
}

pub async fn rule(action: FwAction, port: &str, proto: FwProto, from: Option<&str>, comment: Option<&str>) -> R<Value> {
    match backend() {
        FirewallKind::Ufw => ufw::rule(action, port, proto, from, comment).await,
        FirewallKind::Firewalld => firewalld::rule(action, port, proto, from, comment).await,
    }
}

/// `Op::FirewallDelete { number, id }`: ufw deletes by number as before; firewalld re-lists and refuses when the
/// rule at `number` is no longer `id` (the API answers 409).
pub async fn delete_rule(number: u32, id: Option<&str>) -> R<Value> {
    match backend() {
        FirewallKind::Ufw => ufw::delete(number).await,
        FirewallKind::Firewalld => firewalld::delete(number, id).await,
    }
}

pub async fn enable(enabled: bool) -> R<Value> {
    match backend() {
        FirewallKind::Ufw => ufw::enable(enabled).await,
        FirewallKind::Firewalld => firewalld::enable(enabled).await,
    }
}

/// The start of the error a stale delete gets (the API maps it to 409 Conflict).
pub const STALE: &str = "The firewall rules changed since the list was loaded";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_host_is_ufw() {
        // unit tests run as the generic Debian host
        assert_eq!(backend(), FirewallKind::Ufw);
        assert!(sys::platform().supports(Feature::FirewallLimit));
    }
}
