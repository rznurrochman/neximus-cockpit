//! Notification settings (Telegram), test message, log. Admins only.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::notify::{self, NotifySettings, Quiet, Thresholds};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/notifications/settings", get(settings).put(save))
        .route("/api/notifications/test", post(test))
        .route("/api/notifications/log", get(log))
}

pub(crate) async fn settings_json(state: &AppState) -> AppResult<Value> {
    let s = notify::load_settings(state).await;
    let chat = crate::db::setting(state, "telegram_chat_id").await.unwrap_or_default();
    let token = match crate::db::setting(state, "telegram_bot_token").await.filter(|t| !t.is_empty()) {
        Some(enc) => state.vault.decrypt(&enc).ok(),
        None => None,
    };
    let hint = token.as_deref().map(|t| format!("…{}", &t[t.len().saturating_sub(4)..])).unwrap_or_default();
    // recipients: the optional chat id plus every admin chat linked by QR/key (F3); a chat id is no longer required
    let recipients = notify::admin_recipients(state).await.map(|(_, c)| c.len()).unwrap_or(0);
    Ok(json!({
        "telegram": {
            "configured": token.is_some() && recipients > 0,
            "bot_saved": token.is_some(),
            "recipients": recipients,
            "bot_username": crate::tgbot::bot_username(state).await,
            "chat_id": chat,
            "bot_hint": hint,
        },
        "events": s.events_json(),
        "thresholds": s.thresholds,
        "quiet": s.quiet,
    }))
}

async fn settings(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(settings_json(&state).await?))
}

#[derive(Deserialize)]
struct SaveBody {
    telegram_bot_token: Option<String>,
    telegram_chat_id: Option<String>,
    events: Option<Map<String, Value>>,
    thresholds: Option<Thresholds>,
    quiet: Option<Quiet>,
}

/// Bot tokens look like "123456789:AA...": digits, a colon, then [A-Za-z0-9_-].
pub fn valid_bot_token(t: &str) -> bool {
    let Some((id, secret)) = t.split_once(':') else { return false };
    !id.is_empty() && id.len() <= 20 && id.chars().all(|c| c.is_ascii_digit()) && (20..=100).contains(&secret.len()) && secret.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Chat ids: a number (negative for groups) or "@channelname".
pub fn valid_chat_id(c: &str) -> bool {
    if let Some(name) = c.strip_prefix('@') {
        return (5..=32).contains(&name.len()) && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    }
    let digits = c.strip_prefix('-').unwrap_or(c);
    !digits.is_empty() && digits.len() <= 20 && digits.chars().all(|ch| ch.is_ascii_digit())
}

fn check_hhmm(s: &str) -> bool {
    s.is_empty() || s.split_once(':').is_some_and(|(h, m)| h.len() == 2 && m.len() == 2 && h.parse::<u32>().is_ok_and(|h| h < 24) && m.parse::<u32>().is_ok_and(|m| m < 60))
}

async fn save(State(state): State<AppState>, user: CurrentUser, Json(b): Json<SaveBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    if let Some(t) = b.telegram_bot_token.as_deref().map(str::trim) {
        if t.is_empty() {
            crate::db::set_setting(&state, "telegram_bot_token", "").await?;
        } else if !valid_bot_token(t) {
            return Err(AppError::bad("That does not look like a Telegram bot token (123456:ABC...)."));
        } else {
            crate::db::set_setting(&state, "telegram_bot_token", &state.vault.encrypt(t)).await?;
        }
    }
    if let Some(c) = b.telegram_chat_id.as_deref().map(str::trim) {
        if !c.is_empty() && !valid_chat_id(c) {
            return Err(AppError::bad("Chat id: a number (groups start with -) or @channel."));
        }
        crate::db::set_setting(&state, "telegram_chat_id", c).await?;
    }
    let mut s: NotifySettings = notify::load_settings(&state).await;
    if let Some(ev) = b.events {
        for (k, v) in ev {
            if !notify::EVENTS.contains(&k.as_str()) {
                return Err(AppError::bad(format!("Unknown event \"{k}\".")));
            }
            let on = v.as_bool().ok_or_else(|| AppError::bad(format!("{k}: true or false.")))?;
            s.events.insert(k, on);
        }
    }
    if let Some(t) = b.thresholds {
        let ok = (50.0..=100.0).contains(&t.disk_pct)
            && (1..=90).contains(&t.cert_days)
            && (1..=10_000).contains(&t.login_failures)
            && (1..=1_000_000).contains(&t.waf_blocks_per_10min)
            && (50.0..=100.0).contains(&t.mem_pct)
            && (0.5..=100.0).contains(&t.load_per_core);
        if !ok {
            return Err(AppError::bad("Thresholds: disk/memory 50-100 %, certificates 1-90 days, positive counts, load 0.5-100 per core."));
        }
        s.thresholds = t;
    }
    if let Some(q) = b.quiet {
        if !check_hhmm(&q.from) || !check_hhmm(&q.to) {
            return Err(AppError::bad("Quiet hours: HH:MM (WIB), or empty."));
        }
        s.quiet = q;
    }
    crate::db::set_setting(&state, "notify_settings", &serde_json::to_string(&s).unwrap_or_default()).await?;
    auth::audit(&state, Some(&user), "notifications.update", "", "", "").await;
    Ok(Json(settings_json(&state).await?))
}

async fn test(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if notify::bot_token(&state).await.is_none() {
        return Err(AppError::bad("Save the bot token first."));
    }
    let (token, chats) = notify::admin_recipients(&state)
        .await
        .ok_or_else(|| AppError::bad("No chat to send to yet: link your chat from Account → Connect Telegram (QR code or key), or fill in a chat ID."))?;
    let text = notify::format_message("panel_update", "Tes notifikasi", "Notifikasi Telegram dari Neximus Cockpit sudah tersambung.");
    let mut errors = Vec::new();
    for chat in &chats {
        if let Err(e) = notify::telegram_send(&token, chat, &text).await {
            errors.push(e);
        }
    }
    if errors.len() == chats.len() {
        return Err(AppError::bad(errors.swap_remove(0)));
    }
    let _ = sqlx::query("INSERT INTO notification_log (event, title, body, status, created_at) VALUES ('test', 'Tes notifikasi', '', 'sent', ?)").bind(crate::util::now()).execute(&state.db).await;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct LogQuery {
    limit: Option<i64>,
}

async fn log(State(state): State<AppState>, user: CurrentUser, Query(q): Query<LogQuery>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let rows: Vec<(i64, String, String, String, String, Option<String>, i64)> =
        sqlx::query_as("SELECT id, event, title, body, status, error, created_at FROM notification_log ORDER BY id DESC LIMIT ?").bind(q.limit.unwrap_or(100).clamp(1, 1000)).fetch_all(&state.db).await?;
    Ok(Json(json!(rows
        .into_iter()
        .map(|r| json!({"id": r.0, "event": r.1, "title": r.2, "body": r.3, "status": r.4, "error": r.5, "created_at": r.6}))
        .collect::<Vec<_>>())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_ids() {
        assert!(valid_bot_token("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"));
        assert!(!valid_bot_token("nope"));
        assert!(!valid_bot_token("123:short"));
        assert!(valid_chat_id("-1001234567890"));
        assert!(valid_chat_id("123456"));
        assert!(valid_chat_id("@my_channel"));
        assert!(!valid_chat_id("12a"));
        assert!(check_hhmm("01:30") && check_hhmm("") && !check_hhmm("25:00"));
    }
}
