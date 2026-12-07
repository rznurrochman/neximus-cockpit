//! Uploads, drafts and sending.
use super::contacts::collect;
use super::folders::{enc, find_special, special_or_create};
use super::prefs::identity_for;
use crate::compose::{self, Compose, Part};
use crate::error::{ApiError, ApiResult};
use crate::imap::ops::Special;
use crate::imap::Imap;
use crate::mailview::{self, Addr};
use crate::session::Auth;
use crate::state::{now, AppState};
use crate::{crypto, smtp};
use axum::extract::{Multipart, State};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

pub async fn upload(State(st): State<Arc<AppState>>, auth: Auth, mut mp: Multipart) -> ApiResult<Json<Value>> {
    let max = st.cfg.max_upload_bytes();
    let count: (i64,) = sqlx::query_as("SELECT count(*) FROM uploads WHERE session_id = ?").bind(&auth.sid).fetch_one(&st.db).await?;
    if count.0 >= 100 {
        return Err(ApiError::bad("Too many uploads in this session."));
    }
    while let Some(mut field) = mp.next_field().await.map_err(|e| ApiError::bad(e.to_string()))? {
        if field.name() != Some("file") {
            continue;
        }
        let filename = mailview::safe_filename(field.file_name().unwrap_or("attachment"));
        let mime = field
            .content_type()
            .map(str::to_string)
            .filter(|m| m.contains('/') && !m.contains(['\r', '\n', ';']))
            .unwrap_or_else(|| mime_guess::from_path(&filename).first_or_octet_stream().to_string());
        let id = crypto::token(16);
        let path = st.upload_path(&id);
        let mut file = std::fs::File::create(&path)?;
        let mut size: u64 = 0;
        loop {
            let chunk = match field.chunk().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    return Err(ApiError::bad(format!("Upload failed: {e}")));
                }
            };
            size += chunk.len() as u64;
            if size > max {
                drop(file);
                let _ = std::fs::remove_file(&path);
                return Err(ApiError::new(axum::http::StatusCode::PAYLOAD_TOO_LARGE, format!("Attachments are limited to {} MB.", st.cfg.max_upload_mb)));
            }
            file.write_all(&chunk)?;
        }
        sqlx::query("INSERT INTO uploads (id, session_id, filename, mime, size, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(&id)
            .bind(&auth.sid)
            .bind(&filename)
            .bind(&mime)
            .bind(size as i64)
            .bind(now())
            .execute(&st.db)
            .await?;
        return Ok(Json(json!({"id": id, "filename": filename, "size": size, "mime": mime})));
    }
    Err(ApiError::bad("No file."))
}

/// Uploads + forwarded attachments for a compose request.
async fn gather_parts(st: &AppState, auth: &Auth, imap: &mut Imap, c: &Compose) -> ApiResult<Vec<Part>> {
    let mut parts = Vec::new();
    let mut total: u64 = 0;
    for id in &c.attachments {
        if id.len() > 64 || !id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
            return Err(ApiError::bad("Unknown attachment."));
        }
        let row: Option<(String, String)> = sqlx::query_as("SELECT filename, mime FROM uploads WHERE id = ? AND session_id = ?")
            .bind(id)
            .bind(&auth.sid)
            .fetch_optional(&st.db)
            .await?;
        let Some((filename, mime)) = row else { return Err(ApiError::bad("An attachment expired. Attach it again.")) };
        let data = std::fs::read(st.upload_path(id)).map_err(|_| ApiError::bad("An attachment expired. Attach it again."))?;
        total += data.len() as u64;
        parts.push(Part { mime, filename, data });
    }
    let mut cache: HashMap<(String, u32), Vec<u8>> = HashMap::new();
    for r in &c.forward_attachments {
        let raw = enc(&r.folder)?;
        let key = (raw.clone(), r.uid);
        if !cache.contains_key(&key) {
            imap.ensure_selected(&raw).await?;
            let row = imap.uid_fetch(&[r.uid], "(UID BODY.PEEK[])").await?.into_iter().next().ok_or_else(|| ApiError::bad("A forwarded message no longer exists."))?;
            let bytes = row.get("BODY[]").and_then(|v| v.bytes()).map(|b| b.to_vec()).unwrap_or_default();
            cache.insert(key.clone(), bytes);
        }
        let part: u32 = r.part.parse().map_err(|_| ApiError::bad("Unknown attachment."))?;
        let (filename, mime, data) = mailview::attachment(&cache[&key], part).ok_or_else(|| ApiError::bad("A forwarded attachment no longer exists."))?;
        total += data.len() as u64;
        parts.push(Part { mime, filename, data });
    }
    if total > st.cfg.max_upload_bytes() {
        return Err(ApiError::new(axum::http::StatusCode::PAYLOAD_TOO_LARGE, format!("Attachments are limited to {} MB in total.", st.cfg.max_upload_mb)));
    }
    Ok(parts)
}

/// Message-ID + References of the message being answered.
async fn parent_ids(imap: &mut Imap, c: &Compose) -> ApiResult<Option<(String, Vec<String>)>> {
    let Some(r) = &c.in_reply_to else { return Ok(None) };
    let raw = enc(&r.folder)?;
    imap.ensure_selected(&raw).await?;
    let row = imap.uid_fetch(&[r.uid], "(UID BODY.PEEK[HEADER])").await?.into_iter().next();
    Ok(row.and_then(|row| row.starting("BODY[HEADER").and_then(|v| v.bytes()).and_then(mailview::reply_ids)))
}

struct Prepared {
    built: compose::Built,
}

async fn prepare(st: &AppState, auth: &Auth, imap: &mut Imap, c: &Compose, draft: bool) -> ApiResult<Prepared> {
    let ident = identity_for(&st.db, &auth.email, c.identity_id).await?;
    let from = Addr { name: Some(ident.name.clone()).filter(|n| !n.trim().is_empty()), email: auth.email.clone() };
    let parent = parent_ids(imap, c).await?;
    let parts = gather_parts(st, auth, imap, c).await?;
    let built = compose::build(&from, ident.reply_to.as_deref(), c, parent.as_ref(), &parts, draft).map_err(ApiError::bad)?;
    Ok(Prepared { built })
}

async fn remove_draft(imap: &mut Imap, uid: Option<u32>) -> ApiResult<()> {
    let Some(uid) = uid else { return Ok(()) };
    if let Some(drafts) = find_special(imap, Special::Drafts).await? {
        imap.ensure_selected(&drafts.raw).await?;
        imap.delete_uids(&[uid]).await?;
    }
    Ok(())
}

pub async fn save_draft(State(st): State<Arc<AppState>>, auth: Auth, Json(c): Json<Compose>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let p = prepare(&st, &auth, &mut imap, &c, true).await?;
    let drafts = special_or_create(&mut imap, Special::Drafts).await?;
    let uid = imap.append(&drafts, &["\\Draft", "\\Seen"], &p.built.copy).await?;
    remove_draft(&mut imap, c.draft_uid).await?;
    Ok(Json(json!({"uid": uid, "folder": crate::utf7::decode(&drafts)})))
}

pub async fn send(State(st): State<Arc<AppState>>, auth: Auth, Json(c): Json<Compose>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let p = prepare(&st, &auth, &mut imap, &c, false).await?;
    smtp::send(&st.smtp_ep, &auth.email, &auth.password, &auth.email, &p.built.recipients, &p.built.send).await?;
    tracing::info!("webmail sent user={} recipients={}", auth.email, p.built.recipients.len());
    // Everything below is best effort: the message is already on its way.
    let mut saved = false;
    match special_or_create(&mut imap, Special::Sent).await {
        Ok(sent) => match imap.append(&sent, &["\\Seen"], &p.built.copy).await {
            Ok(_) => saved = true,
            Err(e) => tracing::warn!("could not save to Sent: {e:#}"),
        },
        Err(e) => tracing::warn!("no Sent folder: {}", e.message),
    }
    if let Some(r) = &c.in_reply_to {
        if let Ok(raw) = enc(&r.folder) {
            if imap.ensure_selected(&raw).await.is_ok() {
                let _ = imap.uid_store(&[r.uid], "+FLAGS.SILENT", &["\\Answered"]).await;
            }
        }
    }
    if let Some(r) = &c.forward_of {
        if let Ok(raw) = enc(&r.folder) {
            if imap.ensure_selected(&raw).await.is_ok() {
                let _ = imap.uid_store(&[r.uid], "+FLAGS.SILENT", &["$Forwarded"]).await;
            }
        }
    }
    if let Err(e) = remove_draft(&mut imap, c.draft_uid).await {
        tracing::warn!("could not remove the draft: {}", e.message);
    }
    drop(imap);
    for id in &c.attachments {
        let _ = std::fs::remove_file(st.upload_path(id));
        let _ = sqlx::query("DELETE FROM uploads WHERE id = ? AND session_id = ?").bind(id).bind(&auth.sid).execute(&st.db).await;
    }
    let all: Vec<Addr> = c.to.iter().chain(&c.cc).chain(&c.bcc).cloned().collect();
    collect(&st.db, &auth.email, &all).await?;
    Ok(Json(json!({"ok": true, "saved": saved})))
}
