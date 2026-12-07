//! Phase 12 F3: Telegram pairing (QR / key), linked chats, bot settings. The bot itself: `crate::tgbot`.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::tgbot::{self, BotSettings, ALL_ACTIONS};
use crate::util::now;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/telegram/bot", get(bot_get).put(bot_put))
        .route("/api/telegram/pairing", post(pairing_create))
        .route("/api/telegram/pairing/{id}", get(pairing_status))
        .route("/api/telegram/links", get(links))
        .route("/api/telegram/links/{id}", delete(unlink))
}

async fn bot_json(state: &AppState) -> AppResult<Value> {
    let s = tgbot::load_settings(state).await;
    let links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM telegram_links").fetch_one(&state.db).await?;
    Ok(json!({
        "configured": crate::notify::bot_token(state).await.is_some(),
        "enabled": s.enabled,
        "bot_username": tgbot::bot_username(state).await,
        "polling": tgbot::poll_status(),
        "actions": s.actions,
        "summary_enabled": s.summary_enabled,
        "summary_time": s.summary_time,
        "links": links,
    }))
}

async fn bot_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if tgbot::bot_username(&state).await.is_none() {
        if let Some(tg) = tgbot::client(&state).await {
            let _ = tgbot::refresh_username(&state, &tg).await;
        }
    }
    Ok(Json(bot_json(&state).await?))
}

#[derive(Deserialize)]
pub struct BotBody {
    enabled: Option<bool>,
    actions: Option<Vec<String>>,
    summary_enabled: Option<bool>,
    summary_time: Option<String>,
}

/// Validate and merge a settings change.
pub fn apply(mut s: BotSettings, b: BotBody) -> Result<BotSettings, String> {
    if let Some(e) = b.enabled {
        s.enabled = e;
    }
    if let Some(a) = b.actions {
        let mut out: Vec<String> = Vec::new();
        for x in a {
            if !ALL_ACTIONS.contains(&x.as_str()) {
                return Err(format!("Unknown action \"{x}\"."));
            }
            if !out.contains(&x) {
                out.push(x);
            }
        }
        s.actions = out;
    }
    if let Some(e) = b.summary_enabled {
        s.summary_enabled = e;
    }
    if let Some(t) = b.summary_time {
        if !tgbot::valid_hhmm(&t) {
            return Err("Summary time: HH:MM (WIB).".into());
        }
        s.summary_time = t;
    }
    Ok(s)
}

async fn bot_put(State(state): State<AppState>, user: CurrentUser, Json(b): Json<BotBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let s = apply(tgbot::load_settings(&state).await, b).map_err(AppError::bad)?;
    tgbot::save_settings(&state, &s).await?;
    auth::audit(&state, Some(&user), "telegram.bot_settings", "", &serde_json::to_string(&s).unwrap_or_default(), "").await;
    Ok(Json(bot_json(&state).await?))
}

async fn pairing_create(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.refuse_token()?;
    if user.viewed_by.is_some() {
        return Err(AppError::forbidden("Not while viewing as another user."));
    }
    let settings = tgbot::load_settings(&state).await;
    let Some(tg) = tgbot::client(&state).await else {
        return Err(AppError::conflict("The Telegram bot is not set up yet: an admin saves the bot token in Notifications."));
    };
    if !settings.enabled {
        return Err(AppError::conflict("The Telegram bot is switched off."));
    }
    let name = match tgbot::bot_username(&state).await {
        Some(n) => n,
        None => tgbot::refresh_username(&state, &tg).await.map_err(|e| AppError::conflict(format!("The bot cannot be reached right now: {e}")))?,
    };
    let (id, code, expires_at) = tgbot::create_pairing(&state, user.id).await?;
    auth::audit(&state, Some(&user), "telegram.pairing", "", "", "").await;
    Ok(Json(json!({
        "id": id,
        "code": tgbot::display_code(&code),
        "deep_link": format!("https://t.me/{name}?start={code}"),
        "bot_username": name,
        "expires_at": expires_at,
    })))
}

async fn pairing_status(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    let row: Option<(i64, i64, Option<i64>, Option<i64>)> =
        sqlx::query_as("SELECT user_id, expires_at, used_at, link_id FROM telegram_pairings WHERE id = ?").bind(&id).fetch_optional(&state.db).await?;
    let Some((owner, expires_at, used_at, link_id)) = row.filter(|r| r.0 == user.id) else {
        return Err(AppError::not_found("No such pairing code."));
    };
    let _ = owner;
    let link: Option<(i64, Option<String>, Option<String>, i64)> = match link_id {
        Some(l) => sqlx::query_as("SELECT id, tg_username, first_name, linked_at FROM telegram_links WHERE id = ?").bind(l).fetch_optional(&state.db).await?,
        None => None,
    };
    let status = match (used_at, &link) {
        (Some(_), Some(_)) => "linked",
        _ if expires_at < now() || used_at.is_some() => "expired",
        _ => "pending",
    };
    Ok(Json(json!({
        "status": status,
        "expires_at": expires_at,
        "link": link.map(|l| json!({"id": l.0, "tg_username": l.1, "first_name": l.2, "linked_at": l.3})),
    })))
}

#[derive(Deserialize)]
struct LinksQuery {
    all: Option<String>,
}

async fn links(State(state): State<AppState>, user: CurrentUser, Query(q): Query<LinksQuery>) -> AppResult<Json<Value>> {
    let all = q.all.as_deref().is_some_and(|v| v == "1" || v == "true");
    if all {
        user.require_admin()?;
    }
    let rows: Vec<(i64, i64, String, i64, Option<String>, Option<String>, i64, Option<i64>)> = sqlx::query_as(
        "SELECT l.id, l.user_id, u.username, l.chat_id, l.tg_username, l.first_name, l.linked_at, l.last_used_at FROM telegram_links l JOIN users u ON u.id = l.user_id
         WHERE (?1 = 1 OR l.user_id = ?2) ORDER BY l.linked_at DESC",
    )
    .bind(all as i64)
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|r| json!({"id": r.0, "user_id": r.1, "username": r.2, "chat_id": r.3, "tg_username": r.4, "first_name": r.5, "linked_at": r.6, "last_used_at": r.7}))
            .collect(),
    )))
}

async fn unlink(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    if user.viewed_by.is_some() {
        return Err(AppError::forbidden("Not while viewing as another user."));
    }
    let row: Option<(i64, i64)> = sqlx::query_as("SELECT user_id, chat_id FROM telegram_links WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let Some((owner, chat)) = row.filter(|r| r.0 == user.id || user.is_admin()) else {
        return Err(AppError::not_found("No such link."));
    };
    sqlx::query("DELETE FROM telegram_links WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "telegram.unlink", &chat.to_string(), &format!("user {owner}"), "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_merge() {
        let s = apply(BotSettings::default(), BotBody { enabled: Some(false), actions: Some(vec!["backup".into(), "backup".into()]), summary_enabled: None, summary_time: Some("21:30".into()) }).unwrap();
        assert!(!s.enabled);
        assert_eq!(s.actions, vec!["backup"]);
        assert_eq!(s.summary_time, "21:30");
        assert!(apply(BotSettings::default(), BotBody { enabled: None, actions: Some(vec!["reboot".into()]), summary_enabled: None, summary_time: None }).is_err());
        assert!(apply(BotSettings::default(), BotBody { enabled: None, actions: None, summary_enabled: None, summary_time: Some("7:00".into()) }).is_err());
    }
}
