//! Message list, reading, attachments and bulk actions.
use super::contacts::collect;
use super::folders::{enc, find_special, special_or_create};
use super::load_settings;
use crate::error::{ApiError, ApiResult};
use crate::imap::ops::Special;
use crate::imap::{a, s, Arg, Imap};
use crate::mailview::{self, FullMeta, MessageSummary, FULL_ITEMS, SUMMARY_ITEMS};
use crate::session::Auth;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;

const MAX_UIDS: usize = 5000;

/// IMAP search criteria for the list filters.
pub fn criteria(q: Option<&str>, scope: Option<&str>, filter: Option<&str>) -> ApiResult<Vec<Arg>> {
    let mut c = Vec::new();
    match filter.unwrap_or_default() {
        "" | "all" => {}
        "unread" => c.push(a("UNSEEN")),
        "flagged" => c.push(a("FLAGGED")),
        "attachments" => c.extend([a("HEADER"), s("Content-Type"), s("multipart/mixed")]),
        other => return Err(ApiError::bad(format!("Unknown filter {other}."))),
    }
    let q = q.map(str::trim).unwrap_or_default();
    if q.chars().count() > 200 {
        return Err(ApiError::bad("Search text too long."));
    }
    if !q.is_empty() {
        match scope.unwrap_or("all") {
            "all" => c.extend([a("TEXT"), s(q)]),
            "subject" => c.extend([a("SUBJECT"), s(q)]),
            "from" => c.extend([a("FROM"), s(q)]),
            "to" => c.extend([a("OR"), a("TO"), s(q), a("CC"), s(q)]),
            "body" => c.extend([a("BODY"), s(q)]),
            other => return Err(ApiError::bad(format!("Unknown search scope {other}."))),
        }
    }
    if c.is_empty() {
        c.push(a("ALL"));
    }
    Ok(c)
}

/// UIDs in display order (SORT when available, otherwise UID order).
async fn ordered(imap: &mut Imap, key: &str, reverse: bool, crit: Vec<Arg>) -> anyhow::Result<Vec<u32>> {
    if let Some(v) = imap.uid_sort(key, reverse, crit.clone()).await? {
        return Ok(v);
    }
    let mut v = imap.uid_search(crit).await?;
    v.sort_unstable();
    if reverse {
        v.reverse();
    }
    Ok(v)
}

pub async fn summaries(imap: &mut Imap, uids: &[u32], folder: &str) -> anyhow::Result<HashMap<u32, MessageSummary>> {
    let mut out = HashMap::new();
    for chunk in uids.chunks(200) {
        for row in imap.uid_fetch(chunk, SUMMARY_ITEMS).await? {
            if let Some(s) = mailview::summary(&row, folder) {
                out.insert(s.uid, s);
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
pub struct ListQ {
    folder: String,
    page: Option<usize>,
    size: Option<usize>,
    q: Option<String>,
    scope: Option<String>,
    filter: Option<String>,
    sort: Option<String>,
    order: Option<String>,
    threads: Option<String>,
}

pub async fn list(State(st): State<Arc<AppState>>, auth: Auth, Query(p): Query<ListQ>) -> ApiResult<Json<Value>> {
    let raw = enc(&p.folder)?;
    let crit = criteria(p.q.as_deref(), p.scope.as_deref(), p.filter.as_deref())?;
    let size = p.size.unwrap_or(50).clamp(1, 200);
    let page = p.page.unwrap_or(1).max(1);
    let key = match p.sort.as_deref().unwrap_or("date") {
        "date" => "DATE",
        "from" => "FROM",
        "subject" => "SUBJECT",
        "size" => "SIZE",
        other => return Err(ApiError::bad(format!("Unknown sort {other}."))),
    };
    let reverse = p.order.as_deref() != Some("asc");
    let threads = matches!(p.threads.as_deref(), Some("1") | Some("true"));
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    imap.select(&raw).await?;

    if threads {
        if let Some(mut groups) = imap.uid_thread(crit.clone()).await? {
            let order = ordered(&mut imap, "DATE", true, crit).await?;
            let rank: HashMap<u32, usize> = order.iter().enumerate().map(|(i, u)| (*u, i)).collect();
            let r = |u: &u32| rank.get(u).copied().unwrap_or(usize::MAX);
            for g in groups.iter_mut() {
                g.sort_by_key(r);
            }
            groups.sort_by_key(|g| g.first().map(r).unwrap_or(usize::MAX));
            let total = groups.len();
            let page_groups: Vec<Vec<u32>> = groups.into_iter().skip((page - 1) * size).take(size).collect();
            let heads: Vec<u32> = page_groups.iter().filter_map(|g| g.first().copied()).collect();
            let mut map = summaries(&mut imap, &heads, &p.folder).await?;
            let items: Vec<MessageSummary> = page_groups
                .into_iter()
                .filter_map(|g| {
                    let mut s = map.remove(g.first()?)?;
                    s.thread_count = Some(g.len());
                    s.thread_uids = Some(g);
                    Some(s)
                })
                .collect();
            return Ok(Json(json!({"total": total, "page": page, "items": items})));
        }
    }
    let uids = ordered(&mut imap, key, reverse, crit).await?;
    let total = uids.len();
    let slice: Vec<u32> = uids.into_iter().skip((page - 1) * size).take(size).collect();
    let mut map = summaries(&mut imap, &slice, &p.folder).await?;
    let items: Vec<MessageSummary> = slice.iter().filter_map(|u| map.remove(u)).collect();
    Ok(Json(json!({"total": total, "page": page, "items": items})))
}

async fn images_allowed(db: &SqlitePool, owner: &str, sender: Option<&str>, setting: &str) -> anyhow::Result<bool> {
    if setting == "always" {
        return Ok(true);
    }
    let Some(sender) = sender else { return Ok(false) };
    let allowed: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM allowed_senders WHERE owner = ? AND sender = ?").bind(owner).bind(sender).fetch_optional(db).await?;
    if allowed.is_some() {
        return Ok(true);
    }
    if setting == "contacts" {
        let needle = format!("\"{sender}\"");
        let c: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM contacts WHERE owner = ? AND instr(lower(emails), ?) > 0 LIMIT 1")
            .bind(owner)
            .bind(needle)
            .fetch_optional(db)
            .await?;
        return Ok(c.is_some());
    }
    Ok(false)
}

#[derive(Deserialize)]
pub struct OneQ {
    folder: String,
    #[serde(default)]
    peek: Option<String>,
    #[serde(default)]
    images: Option<String>,
}

fn truthy(v: &Option<String>) -> bool {
    matches!(v.as_deref(), Some("1") | Some("true"))
}

/// Raw bytes of one message (and its FETCH row).
async fn fetch_raw(imap: &mut Imap, raw_folder: &str, uid: u32) -> ApiResult<(Vec<u8>, crate::imap::ops::FetchRow)> {
    imap.ensure_selected(raw_folder).await?;
    let row = imap.uid_fetch(&[uid], FULL_ITEMS).await?.into_iter().find(|r| r.uid() == Some(uid)).ok_or_else(|| ApiError::not_found("Message not found."))?;
    let bytes = row.get("BODY[]").and_then(|v| v.bytes()).map(|b| b.to_vec()).ok_or_else(|| ApiError::not_found("Message not found."))?;
    Ok((bytes, row))
}

pub async fn get_one(State(st): State<Arc<AppState>>, auth: Auth, Path(uid): Path<u32>, Query(q): Query<OneQ>) -> ApiResult<Json<Value>> {
    let raw_folder = enc(&q.folder)?;
    let settings = load_settings(&st.db, &auth.email).await?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    imap.select(&raw_folder).await?;
    let (bytes, row) = fetch_raw(&mut imap, &raw_folder, uid).await?;
    let sender = mailview::sender_of(&bytes);
    let allow = truthy(&q.images) || images_allowed(&st.db, &auth.email, sender.as_deref(), &settings.remote_images).await?;
    let meta = FullMeta {
        uid,
        folder: &q.folder,
        flags: row.flags(),
        size: row.get("RFC822.SIZE").and_then(|v| v.num()).unwrap_or(bytes.len() as u64),
        internaldate: mailview::internaldate(row.get("INTERNALDATE")),
    };
    let mut view = mailview::full(&bytes, meta, allow).ok_or_else(|| ApiError::bad("This message cannot be read."))?;
    if !truthy(&q.peek) && !view.summary.seen {
        imap.uid_store(&[uid], "+FLAGS.SILENT", &["\\Seen"]).await?;
        view.summary.seen = true;
    }
    if let Some(threads) = imap.uid_thread(vec![a("ALL")]).await? {
        if let Some(group) = threads.into_iter().find(|g| g.contains(&uid)) {
            let others: Vec<u32> = group.into_iter().filter(|u| *u != uid).take(50).collect();
            let mut list: Vec<MessageSummary> = summaries(&mut imap, &others, &q.folder).await?.into_values().collect();
            list.sort_by_key(|m| m.date);
            view.thread = list;
        }
    }
    drop(imap);
    if let Some(from) = &view.summary.from {
        collect(&st.db, &auth.email, std::slice::from_ref(from)).await?;
    }
    Ok(Json(serde_json::to_value(view)?))
}

#[derive(Deserialize)]
pub struct AttQ {
    folder: String,
    #[serde(default)]
    inline: Option<String>,
}

pub async fn attachment(State(st): State<Arc<AppState>>, auth: Auth, Path((uid, part)): Path<(u32, u32)>, Query(q): Query<AttQ>) -> ApiResult<Response> {
    let raw_folder = enc(&q.folder)?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let (bytes, _) = fetch_raw(&mut imap, &raw_folder, uid).await?;
    drop(imap);
    let (name, mime, data) = mailview::attachment(&bytes, part).ok_or_else(|| ApiError::not_found("Attachment not found."))?;
    let viewable = (mime.starts_with("image/") && mime != "image/svg+xml") || mime == "application/pdf";
    let inline = truthy(&q.inline) && viewable;
    Ok(file_response(data, if viewable { &mime } else { "application/octet-stream" }, &name, inline, mime != "application/pdf"))
}

pub fn file_response(data: Vec<u8>, mime: &str, filename: &str, inline: bool, sandbox: bool) -> Response {
    let name = mailview::safe_filename(filename);
    let ascii: String = name.chars().map(|c| if c.is_ascii() && c != '%' { c } else { '_' }).collect();
    let disp = format!("{}; filename=\"{ascii}\"; filename*=UTF-8''{}", if inline { "inline" } else { "attachment" }, mailview::urlenc(&name));
    let mut resp = Response::new(Body::from(data));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(mime).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&disp).unwrap_or(HeaderValue::from_static("attachment")));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=300"));
    if sandbox {
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"));
    }
    resp
}

#[derive(Deserialize)]
pub struct RawQ {
    folder: String,
}

pub async fn raw(State(st): State<Arc<AppState>>, auth: Auth, Path(uid): Path<u32>, Query(q): Query<RawQ>) -> ApiResult<Response> {
    let raw_folder = enc(&q.folder)?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let (bytes, _) = fetch_raw(&mut imap, &raw_folder, uid).await?;
    let subject = mail_parser::MessageParser::new().parse_headers(&bytes).and_then(|m| m.subject().map(str::to_string)).unwrap_or_else(|| format!("message-{uid}"));
    Ok(file_response(bytes, "message/rfc822", &format!("{subject}.eml"), false, true))
}

fn check_uids(uids: &[u32]) -> ApiResult<()> {
    if uids.is_empty() || uids.len() > MAX_UIDS || uids.contains(&0) {
        return Err(ApiError::bad("Select between 1 and 5000 messages."));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct FlagsReq {
    folder: String,
    uids: Vec<u32>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

fn flag_name(f: &str) -> ApiResult<&'static str> {
    Ok(match f {
        "seen" => "\\Seen",
        "flagged" => "\\Flagged",
        "answered" => "\\Answered",
        "forwarded" => "$Forwarded",
        other => return Err(ApiError::bad(format!("Unknown flag {other}."))),
    })
}

pub async fn flags(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<FlagsReq>) -> ApiResult<Json<Value>> {
    check_uids(&r.uids)?;
    let add: Vec<&str> = r.add.iter().map(|f| flag_name(f)).collect::<ApiResult<_>>()?;
    let remove: Vec<&str> = r.remove.iter().map(|f| flag_name(f)).collect::<ApiResult<_>>()?;
    let raw = enc(&r.folder)?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    imap.ensure_selected(&raw).await?;
    imap.uid_store(&r.uids, "+FLAGS.SILENT", &add).await?;
    imap.uid_store(&r.uids, "-FLAGS.SILENT", &remove).await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct MoveReq {
    folder: String,
    uids: Vec<u32>,
    to: String,
}

pub async fn move_(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<MoveReq>) -> ApiResult<Json<Value>> {
    transfer(&st, &auth, r, true).await
}

pub async fn copy(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<MoveReq>) -> ApiResult<Json<Value>> {
    transfer(&st, &auth, r, false).await
}

async fn transfer(st: &AppState, auth: &Auth, r: MoveReq, mv: bool) -> ApiResult<Json<Value>> {
    check_uids(&r.uids)?;
    let (from, to) = (enc(&r.folder)?, enc(&r.to)?);
    if mv && from == to {
        return Ok(Json(json!({"ok": true})));
    }
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    imap.ensure_selected(&from).await?;
    if mv {
        imap.uid_move(&r.uids, &to).await?;
    } else {
        imap.uid_copy(&r.uids, &to).await?;
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct UidsReq {
    folder: String,
    uids: Vec<u32>,
}

pub async fn delete(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<UidsReq>) -> ApiResult<Json<Value>> {
    check_uids(&r.uids)?;
    let raw = enc(&r.folder)?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    let trash = special_or_create(&mut imap, Special::Trash).await?;
    let junk = find_special(&mut imap, Special::Junk).await?;
    let permanent = trash == raw || junk.as_ref().map(|j| j.raw == raw).unwrap_or(false);
    imap.ensure_selected(&raw).await?;
    if permanent {
        imap.delete_uids(&r.uids).await?;
    } else {
        imap.uid_move(&r.uids, &trash).await?;
    }
    Ok(Json(json!({"ok": true, "permanent": permanent})))
}

#[derive(Deserialize)]
pub struct SpamReq {
    folder: String,
    uids: Vec<u32>,
    spam: bool,
}

pub async fn spam(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<SpamReq>) -> ApiResult<Json<Value>> {
    check_uids(&r.uids)?;
    let raw = enc(&r.folder)?;
    let mut imap = st.imap(&auth.sid, &auth.email, &auth.password).await?;
    // dovecot imapsieve reports messages copied into / out of Junk to rspamd.
    let dest = if r.spam { special_or_create(&mut imap, Special::Junk).await? } else { "INBOX".to_string() };
    if dest != raw {
        imap.ensure_selected(&raw).await?;
        imap.uid_move(&r.uids, &dest).await?;
    }
    Ok(Json(json!({"ok": true, "folder": crate::utf7::decode(&dest)})))
}

#[derive(Deserialize)]
pub struct AllowReq {
    sender: String,
}

pub async fn allow_images(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<AllowReq>) -> ApiResult<Json<Value>> {
    let sender = r.sender.trim().to_lowercase();
    if !crate::compose::valid_email(&sender) {
        return Err(ApiError::bad("Invalid sender."));
    }
    sqlx::query("INSERT OR IGNORE INTO allowed_senders (owner, sender) VALUES (?, ?)").bind(&auth.email).bind(sender).execute(&st.db).await?;
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atoms(v: &[Arg]) -> Vec<String> {
        v.iter()
            .map(|x| match x {
                Arg::Atom(t) => t.clone(),
                Arg::Str(b) | Arg::Lit(b) => format!("\"{}\"", String::from_utf8_lossy(b)),
            })
            .collect()
    }

    #[test]
    fn search_criteria() {
        assert_eq!(atoms(&criteria(None, None, None).unwrap()), ["ALL"]);
        assert_eq!(atoms(&criteria(Some(" invoice "), Some("subject"), Some("unread")).unwrap()), ["UNSEEN", "SUBJECT", "\"invoice\""]);
        assert_eq!(atoms(&criteria(Some("bob"), Some("to"), None).unwrap()), ["OR", "TO", "\"bob\"", "CC", "\"bob\""]);
        assert!(criteria(Some("x"), Some("nope"), None).is_err());
        assert!(criteria(None, None, Some("weird")).is_err());
        assert!(check_uids(&[]).is_err());
        assert!(flag_name("deleted").is_err(), "\\Deleted only through delete");
    }
}
