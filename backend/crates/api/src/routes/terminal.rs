//! Web terminal: a login shell as the caller's Linux user (admins: scope=server → root). The agent forks the
//! shell and hands over the PTY master; this side bridges it to the WebSocket (protocol from NeximusAgentCoder
//! src/server/ws.rs: {t:"in"|"resize"} in, {t:"out"|"exit"} out).
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};
use std::os::fd::{AsRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/ws/terminal", get(terminal))
}

#[derive(Deserialize)]
struct Q {
    cols: Option<u16>,
    rows: Option<u16>,
    scope: Option<String>,
    /// start folder: relative to the user's home (to / with scope=server), as the file manager shows it
    cwd: Option<String>,
}

async fn terminal(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Q>, ws: WebSocketUpgrade) -> AppResult<Response> {
    user.require(Feature::Terminal)?;
    user.refuse_token()?;
    let target = if q.scope.as_deref() == Some("server") {
        user.require_admin()?;
        "root".to_string()
    } else {
        user.username.clone()
    };
    let cols = q.cols.unwrap_or(120).clamp(10, 500);
    let rows = q.rows.unwrap_or(32).clamp(4, 300);
    let cwd = match q.cwd.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => {
            cockpit_proto::validate::rel_path(c).map_err(AppError::bad)?;
            Some(cockpit_proto::validate::clean_rel(c)).filter(|c| !c.is_empty())
        }
        None => None,
    };
    let (_, fd) = state.agent.call_fd(&user.username, Op::TerminalOpen { user: target.clone(), cols, rows, cwd }).await?;
    auth::audit(&state, Some(&user), "terminal.open", &target, "", "").await;
    Ok(ws.on_upgrade(move |socket| bridge(socket, fd)))
}

pub fn set_size(fd: &impl AsRawFd, cols: u16, rows: u16) {
    let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    unsafe {
        libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ, &ws);
    }
}

fn set_nonblocking(fd: &OwnedFd) {
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// Text of complete UTF-8 characters at the front of `carry` (the rest waits for the next read).
pub fn take_utf8(carry: &mut Vec<u8>) -> String {
    let whole = match std::str::from_utf8(carry) {
        Ok(s) => s.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => carry.len(),
    };
    let text = String::from_utf8_lossy(&carry[..whole]).into_owned();
    carry.drain(..whole);
    text
}

async fn bridge(mut socket: WebSocket, fd: OwnedFd) {
    set_nonblocking(&fd);
    // SAFETY: `fd` is an OwnedFd we own exclusively (the PTY master the agent passed us); AsyncFd keeps it
    // open for its whole registration and closes it on drop.
    let Ok(pty) = (unsafe { AsyncFd::register(fd) }) else { return };
    let mut carry = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            r = pty.readable() => {
                let Ok(mut guard) = r else { break };
                match guard.try_io(|inner| {
                    let n = unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
                    if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
                }) {
                    Ok(Ok(0)) | Ok(Err(_)) => break, // EIO: the shell exited
                    Ok(Ok(n)) => {
                        carry.extend_from_slice(&buf[..n]);
                        let text = take_utf8(&mut carry);
                        if !text.is_empty() && socket.send(Message::Text(json!({"t": "out", "d": text}).to_string().into())).await.is_err() {
                            return;
                        }
                    }
                    Err(_would_block) => continue,
                }
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Text(t))) => {
                    let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                    match v["t"].as_str() {
                        Some("in") => if let Some(d) = v["d"].as_str() {
                            let mut data = d.as_bytes();
                            while !data.is_empty() {
                                let n = unsafe { libc::write(pty.get_ref().as_raw_fd(), data.as_ptr() as *const _, data.len()) };
                                if n <= 0 {
                                    let e = std::io::Error::last_os_error();
                                    if e.kind() == std::io::ErrorKind::WouldBlock { tokio::task::yield_now().await; continue; }
                                    break;
                                }
                                data = &data[n as usize..];
                            }
                        },
                        Some("resize") => {
                            let n = |k: &str, lo: u64, hi: u64| v[k].as_u64().filter(|x| (lo..=hi).contains(x)).map(|x| x as u16);
                            if let (Some(c), Some(r)) = (n("cols", 10, 500), n("rows", 4, 300)) { set_size(pty.get_ref(), c, r); }
                        }
                        _ => {}
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
    let _ = socket.send(Message::Text(json!({"t": "exit"}).to_string().into())).await;
    // dropping the master hangs up the shell (SIGHUP)
}
