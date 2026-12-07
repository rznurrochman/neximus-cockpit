//! Server-sent events: IMAP IDLE on INBOX plus a status poll of every folder.
use crate::error::ApiResult;
use crate::imap::{a, Imap};
use crate::session::Auth;
use crate::state::AppState;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;

const POLL: Duration = Duration::from_secs(60);

pub async fn events(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Response> {
    let (tx, rx) = mpsc::channel::<Value>(32);
    tokio::spawn(async move {
        if let Err(e) = watch(&st, &auth, &tx).await {
            tracing::debug!("event stream for {} ended: {e:#}", auth.email);
            let _ = tx.send(json!({"type": "error"})).await;
        }
    });
    let stream = ReceiverStream::new(rx).map(|v| Ok::<Event, Infallible>(Event::default().data(v.to_string())));
    let mut resp = Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(25))).into_response();
    resp.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp.headers_mut().insert("cache-control", HeaderValue::from_static("no-cache"));
    Ok(resp)
}

async fn counts(imap: &mut Imap) -> anyhow::Result<HashMap<String, (u32, u32)>> {
    Ok(imap.folders(true).await?.into_iter().filter(|f| !f.noselect).map(|f| (f.path, (f.unread, f.total))).collect())
}

fn counts_event(c: &HashMap<String, (u32, u32)>) -> Value {
    let folders: Vec<Value> = c.iter().map(|(p, (u, t))| json!({"path": p, "unread": u, "total": t})).collect();
    json!({"type": "counts", "folders": folders})
}

async fn watch(st: &AppState, auth: &Auth, tx: &mpsc::Sender<Value>) -> anyhow::Result<()> {
    let mut imap = st.connect_login(&auth.email, &auth.password).await?;
    let info = imap.examine("INBOX").await?;
    let mut last_next = info.uidnext;
    let mut last = counts(&mut imap).await?;
    tx.send(counts_event(&last)).await?;
    let idle = imap.has("IDLE");
    while !tx.is_closed() {
        if idle {
            let tag = imap.idle_start().await?;
            let wait = imap.idle_wait(POLL).await;
            imap.idle_done(&tag).await?;
            wait?;
        } else {
            tokio::time::sleep(POLL / 2).await;
            imap.run(&[a("NOOP")]).await?;
        }
        let now = counts(&mut imap).await?;
        let mut changed = false;
        for (path, v) in &now {
            if last.get(path) != Some(v) {
                changed = true;
                tx.send(json!({"type": "changed", "folder": path})).await?;
            }
        }
        if changed || now.len() != last.len() {
            tx.send(counts_event(&now)).await?;
        }
        last = now;
        let (_, _, next) = imap.status("INBOX").await?;
        if next > last_next {
            let mut uids = imap.uid_search(vec![a("UID"), a(format!("{last_next}:*"))]).await?;
            uids.retain(|u| *u >= last_next);
            uids.sort_unstable();
            for uid in uids.into_iter().rev().take(20) {
                tx.send(json!({"type": "new", "folder": "INBOX", "uid": uid})).await?;
            }
            last_next = next;
        }
    }
    imap.logout().await;
    Ok(())
}
