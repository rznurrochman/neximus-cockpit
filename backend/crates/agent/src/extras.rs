//! Mail TLS status and DKIM, traffic statistics from access logs, one-click apps.
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::security::{AppDb, AppKind};
use serde_json::Value;

#[path = "extras/apps.rs"]
mod apps;
#[path = "extras/mailx.rs"]
pub mod mailx;
#[path = "extras/traffic.rs"]
mod traffic;

/// {hostname, cert_file, key_file, dovecot_cert_file, self_signed, expires_at, domains, subject, issuer}
pub async fn mail_tls_status() -> R<Value> {
    mailx::tls_status().await
}

/// {domain, selector, exists, public_record, record_name, key_path}
pub async fn mail_dkim(domain: &str, generate: bool, force: bool) -> R<Value> {
    mailx::dkim(domain, generate, force).await
}

/// {sites: {<name>: {minutes: [{t, requests, bytes, s2xx, s3xx, s4xx, s5xx}], paths, ips, statuses, user_agents, skipped}}}
pub async fn traffic_collect() -> R<Value> {
    traffic::collect().await
}

/// WordPress: {app, path, setup_url}; Laravel: {app, path, url}
pub async fn install_app(name: &str, owner: &str, app: AppKind, db: Option<&AppDb>, site_url: &str, log: &Log) -> R<Value> {
    apps::install(name, owner, app, db, site_url, log).await
}
