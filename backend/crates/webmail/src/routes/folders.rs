//! Folder list / create / rename / delete / empty.
use crate::error::{ApiError, ApiResult};
use crate::imap::ops::{FolderInfo, Special};
use crate::imap::Imap;
use crate::session::Auth;
use crate::state::AppState;
use crate::utf7;
use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Serialize)]
pub struct FolderOut {
    path: String,
    name: String,
    parent: Option<String>,
    delimiter: Option<String>,
    special: Option<Special>,
    unread: u32,
    total: u32,
    subscribed: bool,
    selectable: bool,
}

/// Encoded mailbox name for a decoded API path.
pub fn enc(path: &str) -> ApiResult<String> {
    let p = path.trim();
    if p.is_empty() || p.len() > 500 || p.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad("Invalid folder."));
    }
    if p.eq_ignore_ascii_case("INBOX") {
        return Ok("INBOX".into());
    }
    Ok(utf7::encode(p))
}

/// The folder with this special use; when several exist the one with the usual name wins.
pub async fn find_special(imap: &mut Imap, kind: Special) -> ApiResult<Option<FolderInfo>> {
    let folders = imap.folders(false).await?;
    let canonical = match kind {
        Special::Inbox => "INBOX",
        Special::Sent => "Sent",
        Special::Drafts => "Drafts",
        Special::Junk => "Junk",
        Special::Trash => "Trash",
        Special::Archive => "Archive",
    };
    let mut matches: Vec<FolderInfo> = folders.into_iter().filter(|f| f.special.as_ref() == Some(&kind) && !f.noselect).collect();
    matches.sort_by_key(|f| (!f.path.eq_ignore_ascii_case(canonical), !f.subscribed));
    Ok(matches.into_iter().next())
}

/// Special folder, created with its usual name when missing.
pub async fn special_or_create(imap: &mut Imap, kind: Special) -> ApiResult<String> {
    if let Some(f) = find_special(imap, kind.clone()).await? {
        return Ok(f.raw);
    }
    let name = match kind {
        Special::Sent => "Sent",
        Special::Drafts => "Drafts",
        Special::Junk => "Junk",
        Special::Trash => "Trash",
        Special::Archive => "Archive",
        Special::Inbox => return Ok("INBOX".into()),
    };
    imap.create(name).await?;
    Ok(name.to_string())
}

fn delimiter(folders: &[FolderInfo]) -> char {
    folders.iter().find_map(|f| f.delimiter).unwrap_or('.')
}

pub async fn list(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Vec<FolderOut>>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let folders = imap.folders(true).await?;
    Ok(Json(
        folders
            .into_iter()
            .map(|f| FolderOut {
                name: f.name(),
                parent: f.parent(),
                delimiter: f.delimiter.map(|d| d.to_string()),
                special: f.special.clone(),
                unread: f.unread,
                total: f.total,
                subscribed: f.subscribed,
                selectable: !f.noselect,
                path: f.path,
            })
            .collect(),
    ))
}

fn check_name(name: &str, delim: char) -> ApiResult<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.contains(delim) || n.chars().any(|c| c.is_control() || c == '/' || c == '*' || c == '%') {
        return Err(ApiError::bad(format!("Invalid folder name (no {delim} / * %).")));
    }
    Ok(n.to_string())
}

#[derive(Deserialize)]
pub struct CreateReq {
    name: String,
    #[serde(default)]
    parent: Option<String>,
}

pub async fn create(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<CreateReq>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let folders = imap.folders(false).await?;
    let d = delimiter(&folders);
    let name = check_name(&r.name, d)?;
    let path = match r.parent.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => {
            if !folders.iter().any(|f| f.path == p) {
                return Err(ApiError::bad("Parent folder not found."));
            }
            format!("{p}{d}{name}")
        }
        None => name,
    };
    if folders.iter().any(|f| f.path.eq_ignore_ascii_case(&path)) {
        return Err(ApiError::conflict("A folder with this name already exists."));
    }
    imap.create(&enc(&path)?).await?;
    Ok(Json(json!({"path": path})))
}

#[derive(Deserialize)]
pub struct RenameReq {
    path: String,
    new_name: String,
    #[serde(default)]
    new_parent: Option<String>,
}

pub async fn rename(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<RenameReq>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let folders = imap.folders(false).await?;
    let d = delimiter(&folders);
    let Some(f) = folders.iter().find(|f| f.path == r.path) else { return Err(ApiError::not_found("Folder not found.")) };
    if f.special.is_some() {
        return Err(ApiError::bad("System folders cannot be renamed."));
    }
    let name = check_name(&r.new_name, d)?;
    let parent = match r.new_parent {
        Some(p) => Some(p.trim().to_string()).filter(|p| !p.is_empty()),
        None => f.parent(),
    };
    if let Some(p) = &parent {
        if p == &f.path || p.starts_with(&format!("{}{d}", f.path)) {
            return Err(ApiError::bad("A folder cannot be moved into itself."));
        }
        if !folders.iter().any(|x| &x.path == p) {
            return Err(ApiError::bad("Parent folder not found."));
        }
    }
    let new_path = match parent {
        Some(p) => format!("{p}{d}{name}"),
        None => name,
    };
    if new_path != f.path {
        imap.rename(&f.raw, &enc(&new_path)?).await?;
    }
    Ok(Json(json!({"path": new_path})))
}

#[derive(Deserialize)]
pub struct PathQuery {
    path: String,
}

pub async fn remove(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<PathQuery>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let folders = imap.folders(false).await?;
    let Some(f) = folders.iter().find(|f| f.path == q.path) else { return Err(ApiError::not_found("Folder not found.")) };
    if f.special.is_some() {
        return Err(ApiError::bad("System folders cannot be deleted."));
    }
    let d = f.delimiter.unwrap_or('.');
    if folders.iter().any(|x| x.path.starts_with(&format!("{}{d}", f.path))) {
        return Err(ApiError::bad("Delete or move the sub-folders first."));
    }
    let raw = f.raw.clone();
    imap.delete_mailbox(&raw).await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn empty(State(st): State<Arc<AppState>>, auth: Auth, Json(q): Json<PathQuery>) -> ApiResult<Json<Value>> {
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let folders = imap.folders(false).await?;
    let Some(f) = folders.iter().find(|f| f.path == q.path) else { return Err(ApiError::not_found("Folder not found.")) };
    if !matches!(f.special, Some(Special::Trash) | Some(Special::Junk)) {
        return Err(ApiError::bad("Only Trash and Junk can be emptied."));
    }
    let raw = f.raw.clone();
    imap.select(&raw).await?;
    let uids = imap.uid_search(vec![crate::imap::a("ALL")]).await?;
    for chunk in uids.chunks(2000) {
        imap.delete_uids(chunk).await?;
    }
    Ok(Json(json!({"ok": true, "deleted": uids.len()})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(check_name("Proyek", '.').is_ok());
        assert!(check_name("a.b", '.').is_err());
        assert!(check_name("", '.').is_err());
        assert!(check_name("x*", '/').is_err());
        assert_eq!(enc("inbox").unwrap(), "INBOX");
        assert_eq!(enc("Entwürfe").unwrap(), "Entw&APw-rfe");
        assert!(enc("a\r\nb").is_err());
    }
}
