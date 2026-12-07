//! The panel's SQLite database: open, migrate, a few shared queries.
use crate::state::AppState;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;
use std::path::Path;
use std::str::FromStr;

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Create an administrator, or reset its password (and re-activate it).
pub async fn upsert_admin(state: &AppState, username: &str, password: &str, email: Option<&str>) -> anyhow::Result<i64> {
    cockpit_proto::validate::username(username).map_err(anyhow::Error::msg)?;
    cockpit_proto::validate::password(password).map_err(anyhow::Error::msg)?;
    let hash = crate::crypto::hash_password(password);
    let now = crate::util::now();
    let existing: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE username = ?").bind(username).fetch_optional(&state.db).await?;
    let id = match existing {
        Some(id) => {
            sqlx::query("UPDATE users SET password_hash = ?, role = 'admin', active = 1, email = COALESCE(?, email) WHERE id = ?")
                .bind(&hash)
                .bind(email)
                .bind(id)
                .execute(&state.db)
                .await?;
            id
        }
        None => {
            let id = sqlx::query("INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)")
                .bind(username)
                .bind(email)
                .bind(&hash)
                .bind(now)
                .execute(&state.db)
                .await?
                .last_insert_rowid();
            sqlx::query("INSERT INTO user_permissions (user_id) VALUES (?)").bind(id).execute(&state.db).await?;
            id
        }
    };
    Ok(id)
}

pub async fn setting(state: &AppState, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key = ?").bind(key).fetch_optional(&state.db).await.ok().flatten()
}

pub async fn set_setting(state: &AppState, key: &str, value: &str) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(&state.db)
        .await?;
    Ok(())
}
