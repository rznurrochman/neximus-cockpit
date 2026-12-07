//! What a user has: counts for quotas and the dashboard.
use crate::error::AppResult;
use crate::state::AppState;
use serde::Serialize;

#[derive(Debug, Serialize, Default)]
pub struct Usage {
    pub websites: i64,
    pub databases: i64,
    pub ftp_accounts: i64,
    pub containers: i64,
    pub mail_domains: i64,
    pub disk_mb: i64,
}

async fn count(state: &AppState, sql: &'static str, id: i64) -> AppResult<i64> {
    Ok(sqlx::query_scalar(sql).bind(id).fetch_one(&state.db).await?)
}

pub async fn usage(state: &AppState, user_id: i64) -> AppResult<Usage> {
    let sites = count(state, "SELECT COUNT(*) FROM websites WHERE owner_id = ?", user_id).await?;
    let proxies = count(state, "SELECT COUNT(*) FROM proxy_hosts WHERE owner_id = ?", user_id).await?;
    let disk: Option<String> = crate::db::setting(state, &format!("disk_mb:{user_id}")).await;
    Ok(Usage {
        websites: sites + proxies,
        databases: count(state, "SELECT COUNT(*) FROM databases WHERE owner_id = ?", user_id).await?,
        ftp_accounts: count(state, "SELECT COUNT(*) FROM ftp_accounts WHERE owner_id = ?", user_id).await?,
        containers: count(state, "SELECT COUNT(*) FROM docker_containers WHERE owner_id = ?", user_id).await?,
        mail_domains: count(state, "SELECT COUNT(*) FROM mail_domains WHERE owner_id = ?", user_id).await?,
        disk_mb: disk.and_then(|d| d.parse().ok()).unwrap_or(0),
    })
}

/// Username of a user id (owner names in answers).
pub async fn username(state: &AppState, id: i64) -> AppResult<String> {
    Ok(sqlx::query_scalar("SELECT username FROM users WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}
