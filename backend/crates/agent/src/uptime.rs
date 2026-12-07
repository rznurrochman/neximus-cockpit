//! nginx server of an uptime status page bound to its own domain (phase 12, F2).
use crate::sys::R;
use crate::web::{detect_ctx, nginx_apply, LOCK};
use cockpit_proto::{paths, uptime};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub async fn status_vhost_apply(domain: &str, cert: Option<&str>, slug: &str) -> R<Value> {
    let _g = LOCK.lock().await;
    let ctx = detect_ctx().await;
    let cert_paths = match cert {
        Some(c) => {
            let (f, k) = paths::cert_paths(c, true);
            if !Path::new(&f).exists() || !Path::new(&k).exists() {
                return Err(format!("The certificate {c} has no files yet: issue it first."));
            }
            Some((f, k))
        }
        None => None,
    };
    let content = uptime::status_page_config(domain, cert_paths, slug, crate::config::load().api_port, &ctx);
    nginx_apply(vec![(PathBuf::from(uptime::status_conf_path(domain)), Some(content))]).await?;
    Ok(json!({ "domain": domain, "https": cert.is_some() }))
}

pub async fn status_vhost_remove(domain: &str) -> R<Value> {
    let _g = LOCK.lock().await;
    nginx_apply(vec![(PathBuf::from(uptime::status_conf_path(domain)), None)]).await?;
    Ok(json!({ "removed": domain }))
}
