//! Background work of the API: certificate status, scheduled backups, proxies that follow containers, disk
//! usage of tenants, old sessions.
use crate::state::AppState;
use cockpit_proto::Op;
use futures_util::StreamExt;
use std::time::Duration;

pub fn spawn_all(state: AppState) {
    tokio::spawn(certificates(state.clone()));
    tokio::spawn(backups(state.clone()));
    // phase 7: full server backup schedule, verification, missed-backup alert
    crate::routes::backup_full::spawn(state.clone());
    tokio::spawn(container_proxies(state.clone()));
    tokio::spawn(disk_usage(state.clone()));
    tokio::spawn(cleanup(state.clone()));
    // phase 2: monitors + Telegram, metrics/traffic collection, WAF statistics
    crate::notify::spawn(state.clone());
    crate::routes::metrics::spawn(state.clone());
    // phase 12 F1/F14: automatic reboot + report, health watch, scheduled Redis migration, cleanup
    crate::routes::maintenance::spawn(state.clone());
    // phase 11: log pattern alerts
    crate::routes::log_alerts::spawn(state.clone());
    // phase 12: uptime monitors
    crate::routes::uptime::spawn(state.clone());
    // phase 12 F6: country data refresh + the one-time protection preset
    crate::routes::protection::spawn(state.clone());
    // phase 12 F11: daily image update check, weekly Trivy scan
    crate::routes::docker_updates::spawn(state.clone());
    // phase 12 F3: Telegram bot (long polling, daily summary, link sweep)
    crate::tgbot::spawn(state.clone());
    // phase 12 F5/F12: weekly malware scan, daily mail deliverability check
    crate::routes::malware::spawn(state.clone());
    crate::routes::mail_ops::spawn(state.clone());
    // phase 12 F9: app ports held by their own unit (SocketBind* is ignored by systemd 249)
    crate::routes::app_sites::spawn(state.clone());
    crate::routes::security::spawn(state);
}

/// Expiry and status of every certificate, from the agent (certbot renews by itself; we only reflect it).
async fn certificates(state: AppState) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    loop {
        if let Err(e) = crate::routes::certificates::refresh_status(&state).await {
            tracing::warn!("certificate status: {e}");
        }
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}

async fn backups(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let now = crate::util::now();
        let minute = now - now % 60;
        let due: Vec<(i64, String, Option<i64>)> = sqlx::query_as("SELECT id, schedule, last_run_at FROM backup_schedules WHERE enabled = 1").fetch_all(&state.db).await.unwrap_or_default();
        for (id, schedule, last) in due {
            let Some(s) = crate::cronexpr::parse(&schedule) else { continue };
            let Some(t) = chrono::DateTime::from_timestamp(minute, 0) else { continue };
            if !s.matches(t) || last.is_some_and(|l| l >= minute) {
                continue;
            }
            let _ = sqlx::query("UPDATE backup_schedules SET last_run_at = ? WHERE id = ?").bind(minute).bind(id).execute(&state.db).await;
            let st = state.clone();
            tokio::spawn(async move {
                if let Err(e) = crate::routes::backups::run_schedule(&st, id).await {
                    tracing::warn!("scheduled backup {id}: {e}");
                }
            });
        }
    }
}

/// Proxies aimed at a container by name: when it starts again (new IP), write the proxy again.
async fn container_proxies(state: AppState) {
    let Some(docker) = state.docker.clone() else { return };
    loop {
        let mut filters = std::collections::HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert("event".to_string(), vec!["start".to_string()]);
        let opts = bollard::query_parameters::EventsOptions { filters: Some(filters), ..Default::default() };
        let mut events = docker.events(Some(opts));
        while let Some(ev) = events.next().await {
            let Ok(ev) = ev else { break };
            let name = ev.actor.and_then(|a| a.attributes).and_then(|a| a.get("name").cloned()).unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM proxy_hosts WHERE target_kind = 'container' AND container_name = ? AND enabled = 1")
                .bind(&name)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
            for id in ids {
                if let Err(e) = crate::routes::proxies::reapply(&state, id).await {
                    tracing::warn!("proxy {id} after {name} started: {e}");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn disk_usage(state: AppState) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let users: Vec<(i64, String)> = sqlx::query_as("SELECT id, username FROM users WHERE linux_ready = 1").fetch_all(&state.db).await.unwrap_or_default();
        for (id, name) in users {
            if let Ok(v) = state.agent.call("system", Op::TenantDiskUsage { username: name }).await {
                if let Some(bytes) = v["bytes"].as_u64() {
                    let _ = crate::db::set_setting(&state, &format!("disk_mb:{id}"), &(bytes / 1_048_576).to_string()).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1800)).await;
    }
}

async fn cleanup(state: AppState) {
    loop {
        let now = crate::util::now();
        let _ = sqlx::query("DELETE FROM refresh_tokens WHERE expires_at < ? OR (revoked = 1 AND created_at < ?)").bind(now).bind(now - 30 * 86400).execute(&state.db).await;
        let _ = sqlx::query("DELETE FROM audit_log WHERE created_at < ?").bind(now - 365 * 86400).execute(&state.db).await;
        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    }
}
