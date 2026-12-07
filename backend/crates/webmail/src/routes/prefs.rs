//! Settings and identities.
use crate::compose::valid_email;
use crate::error::{ApiError, ApiResult};
use crate::sanitize::sanitize_user_html;
use crate::session::Auth;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub language: String,
    pub theme: String,
    pub density: String,
    pub reading_pane: String,
    pub threads: bool,
    pub page_size: u32,
    pub mark_read_after_s: i32,
    pub remote_images: String,
    pub compose_format: String,
    pub undo_send_s: u32,
    pub signature_on_reply: bool,
    pub notifications: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: "id".into(),
            theme: "system".into(),
            density: "comfortable".into(),
            reading_pane: "right".into(),
            threads: true,
            page_size: 50,
            mark_read_after_s: 0,
            remote_images: "ask".into(),
            compose_format: "html".into(),
            undo_send_s: 5,
            signature_on_reply: true,
            notifications: false,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        let one_of = |v: &str, allowed: &[&str], name: &str| {
            if allowed.contains(&v) { Ok(()) } else { Err(format!("{name} must be one of {}.", allowed.join(", "))) }
        };
        one_of(&self.language, &["id", "en"], "language")?;
        one_of(&self.theme, &["system", "light", "dark"], "theme")?;
        one_of(&self.density, &["comfortable", "compact"], "density")?;
        one_of(&self.reading_pane, &["right", "bottom", "off"], "reading_pane")?;
        one_of(&self.remote_images, &["ask", "contacts", "always"], "remote_images")?;
        one_of(&self.compose_format, &["html", "text"], "compose_format")?;
        if ![25, 50, 100].contains(&self.page_size) {
            return Err("page_size must be 25, 50 or 100.".into());
        }
        if !(-1..=60).contains(&self.mark_read_after_s) {
            return Err("mark_read_after_s must be -1 … 60.".into());
        }
        if ![0, 5, 10].contains(&self.undo_send_s) {
            return Err("undo_send_s must be 0, 5 or 10.".into());
        }
        Ok(())
    }
}

pub async fn load_settings(db: &SqlitePool, owner: &str) -> anyhow::Result<Settings> {
    let row: Option<(String,)> = sqlx::query_as("SELECT json FROM settings WHERE owner = ?").bind(owner).fetch_optional(db).await?;
    Ok(row.and_then(|(j,)| serde_json::from_str::<Settings>(&j).ok()).filter(|s| s.validate().is_ok()).unwrap_or_default())
}

pub async fn get_settings(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Settings>> {
    Ok(Json(load_settings(&st.db, &auth.email).await?))
}

pub async fn put_settings(State(st): State<Arc<AppState>>, auth: Auth, Json(s): Json<Settings>) -> ApiResult<Json<Settings>> {
    s.validate().map_err(ApiError::bad)?;
    sqlx::query("INSERT INTO settings (owner, json) VALUES (?, ?) ON CONFLICT(owner) DO UPDATE SET json = excluded.json")
        .bind(&auth.email)
        .bind(serde_json::to_string(&s)?)
        .execute(&st.db)
        .await?;
    Ok(Json(s))
}

// ---- identities ----

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Identity {
    pub id: i64,
    pub name: String,
    #[sqlx(skip)]
    pub email: String,
    pub reply_to: Option<String>,
    pub signature_html: String,
    pub is_default: bool,
}

pub async fn identities_of(db: &SqlitePool, owner: &str) -> anyhow::Result<Vec<Identity>> {
    let mut rows: Vec<Identity> = sqlx::query_as("SELECT id, name, reply_to, signature_html, is_default FROM identities WHERE owner = ? ORDER BY is_default DESC, id")
        .bind(owner)
        .fetch_all(db)
        .await?;
    if rows.is_empty() {
        sqlx::query("INSERT INTO identities (owner, name, signature_html, is_default) VALUES (?, '', '', 1)").bind(owner).execute(db).await?;
        rows = sqlx::query_as("SELECT id, name, reply_to, signature_html, is_default FROM identities WHERE owner = ? ORDER BY id")
            .bind(owner)
            .fetch_all(db)
            .await?;
    }
    for r in rows.iter_mut() {
        r.email = owner.to_string();
    }
    Ok(rows)
}

/// The identity to send as (requested one, or the default).
pub async fn identity_for(db: &SqlitePool, owner: &str, id: Option<i64>) -> ApiResult<Identity> {
    let all = identities_of(db, owner).await?;
    match id {
        Some(id) => all.into_iter().find(|i| i.id == id).ok_or_else(|| ApiError::bad("Unknown identity.")),
        None => Ok(all.into_iter().next().expect("default identity")),
    }
}

#[derive(Deserialize)]
pub struct IdentityReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    reply_to: Option<String>,
    #[serde(default)]
    signature_html: String,
    #[serde(default)]
    is_default: bool,
}

fn check_identity(r: &IdentityReq) -> ApiResult<(String, Option<String>, String)> {
    let name = r.name.replace(['\r', '\n'], " ").trim().to_string();
    if name.chars().count() > 100 {
        return Err(ApiError::bad("Name too long."));
    }
    let reply_to = r.reply_to.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(rt) = &reply_to {
        if !valid_email(rt) {
            return Err(ApiError::bad("Invalid reply-to address."));
        }
    }
    if r.signature_html.len() > 20_000 {
        return Err(ApiError::bad("Signature too long."));
    }
    Ok((name, reply_to, sanitize_user_html(&r.signature_html)))
}

pub async fn identities(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Vec<Identity>>> {
    Ok(Json(identities_of(&st.db, &auth.email).await?))
}

async fn set_default(db: &SqlitePool, owner: &str, id: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE identities SET is_default = (id = ?) WHERE owner = ?").bind(id).bind(owner).execute(db).await?;
    Ok(())
}

pub async fn create_identity(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<IdentityReq>) -> ApiResult<Json<Vec<Identity>>> {
    let (name, reply_to, sig) = check_identity(&r)?;
    let existing = identities_of(&st.db, &auth.email).await?;
    if existing.len() >= 20 {
        return Err(ApiError::bad("Too many identities (max 20)."));
    }
    let id = sqlx::query("INSERT INTO identities (owner, name, reply_to, signature_html, is_default) VALUES (?, ?, ?, ?, 0)")
        .bind(&auth.email)
        .bind(name)
        .bind(reply_to)
        .bind(sig)
        .execute(&st.db)
        .await?
        .last_insert_rowid();
    if r.is_default {
        set_default(&st.db, &auth.email, id).await?;
    }
    Ok(Json(identities_of(&st.db, &auth.email).await?))
}

pub async fn update_identity(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>, Json(r): Json<IdentityReq>) -> ApiResult<Json<Vec<Identity>>> {
    let (name, reply_to, sig) = check_identity(&r)?;
    let n = sqlx::query("UPDATE identities SET name = ?, reply_to = ?, signature_html = ? WHERE id = ? AND owner = ?")
        .bind(name)
        .bind(reply_to)
        .bind(sig)
        .bind(id)
        .bind(&auth.email)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Identity not found."));
    }
    if r.is_default {
        set_default(&st.db, &auth.email, id).await?;
    }
    Ok(Json(identities_of(&st.db, &auth.email).await?))
}

pub async fn remove_identity(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let all = identities_of(&st.db, &auth.email).await?;
    let Some(target) = all.iter().find(|i| i.id == id) else { return Err(ApiError::not_found("Identity not found.")) };
    if all.len() == 1 {
        return Err(ApiError::bad("The last identity cannot be deleted."));
    }
    let was_default = target.is_default;
    sqlx::query("DELETE FROM identities WHERE id = ? AND owner = ?").bind(id).bind(&auth.email).execute(&st.db).await?;
    if was_default {
        if let Some(next) = all.iter().find(|i| i.id != id) {
            set_default(&st.db, &auth.email, next.id).await?;
        }
    }
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_validation() {
        let s = Settings::default();
        assert!(s.validate().is_ok());
        let bad = Settings { page_size: 30, ..Settings::default() };
        assert!(bad.validate().is_err());
        let bad = Settings { remote_images: "sometimes".into(), ..Settings::default() };
        assert!(bad.validate().is_err());
        let partial: Settings = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert_eq!(partial.theme, "dark");
        assert_eq!(partial.page_size, 50);
    }
}
