//! Client of the root agent: one Unix-socket connection per request (see `cockpit_proto::wire`).
use crate::error::{AppError, AppResult};
use cockpit_proto::wire::{Frame, Request};
use cockpit_proto::Op;
use serde_json::Value;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Clone)]
pub struct AgentClient {
    pub socket: PathBuf,
}

/// Where a long op's log lines go (a job's log).
pub type LogSink = Box<dyn FnMut(String) + Send>;

impl AgentClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        AgentClient { socket: socket.into() }
    }

    async fn connect(&self) -> AppResult<UnixStream> {
        UnixStream::connect(&self.socket)
            .await
            .map_err(|e| AppError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, format!("The Cockpit agent is not reachable ({}): {e}. Is neximus-agent running?", self.socket.display())))
    }

    /// Run an op; its result data.
    pub async fn call(&self, actor: &str, op: Op) -> AppResult<Value> {
        self.call_logged(actor, op, None).await
    }

    /// Run an op, passing its log lines (apt, certbot...) to `sink`.
    pub async fn call_logged(&self, actor: &str, op: Op, mut sink: Option<LogSink>) -> AppResult<Value> {
        op.check().map_err(AppError::bad)?;
        let stream = self.connect().await?;
        let (read, mut write) = stream.into_split();
        let mut line = serde_json::to_string(&Request { actor: actor.to_string(), op }).map_err(|e| AppError::internal(e.to_string()))?;
        line.push('\n');
        write.write_all(line.as_bytes()).await?;
        write.flush().await?;
        let mut reader = BufReader::new(read);
        let mut buf = String::new();
        loop {
            buf.clear();
            let n = reader.read_line(&mut buf).await?;
            if n == 0 {
                return Err(AppError::internal("The agent closed the connection without an answer."));
            }
            match serde_json::from_str::<Frame>(buf.trim_end()) {
                Ok(Frame::Log { line }) => {
                    if let Some(s) = sink.as_mut() {
                        s(line);
                    }
                }
                Ok(Frame::Done { ok: true, data, .. }) => return Ok(data),
                Ok(Frame::Done { ok: false, error, .. }) => return Err(AppError::bad(error.unwrap_or_else(|| "The agent refused.".into()))),
                Err(e) => return Err(AppError::internal(format!("Bad answer from the agent: {e}"))),
            }
        }
    }

    /// Run an op that answers with a file descriptor (FsOpen, TerminalOpen). Blocking socket work on a thread:
    /// recvmsg with SCM_RIGHTS is simplest with std.
    pub async fn call_fd(&self, actor: &str, op: Op) -> AppResult<(Value, OwnedFd)> {
        op.check().map_err(AppError::bad)?;
        let socket = self.socket.clone();
        let req = serde_json::to_string(&Request { actor: actor.to_string(), op }).map_err(|e| AppError::internal(e.to_string()))? + "\n";
        tokio::task::spawn_blocking(move || -> AppResult<(Value, OwnedFd)> {
            use std::io::Write;
            let mut s = std::os::unix::net::UnixStream::connect(&socket)
                .map_err(|e| AppError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, format!("The Cockpit agent is not reachable: {e}")))?;
            s.write_all(req.as_bytes())?;
            let (line, fd) = recv_line_with_fd(&s)?;
            match serde_json::from_str::<Frame>(line.trim_end()) {
                Ok(Frame::Done { ok: true, data, fd: true, .. }) => {
                    let fd = fd.ok_or_else(|| AppError::internal("The agent did not pass the file."))?;
                    Ok((data, fd))
                }
                Ok(Frame::Done { ok: false, error, .. }) => Err(AppError::bad(error.unwrap_or_else(|| "The agent refused.".into()))),
                Ok(_) => Err(AppError::internal("Unexpected answer from the agent.")),
                Err(e) => Err(AppError::internal(format!("Bad answer from the agent: {e}"))),
            }
        })
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    }
}

/// Read one line; the first recvmsg may carry one fd (SCM_RIGHTS).
fn recv_line_with_fd(s: &std::os::unix::net::UnixStream) -> AppResult<(String, Option<OwnedFd>)> {
    use std::os::fd::AsRawFd;
    let mut out = Vec::new();
    let mut fd: Option<OwnedFd> = None;
    loop {
        let mut buf = [0u8; 8192];
        let mut cmsg = [0u8; 64];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg.len() as _;
        let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if n == 0 {
            break;
        }
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let raw: RawFd = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const RawFd);
                    if fd.is_none() {
                        fd = Some(OwnedFd::from_raw_fd(raw));
                    } else {
                        libc::close(raw);
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.contains(&b'\n') {
            break;
        }
        if out.len() > 1 << 20 {
            return Err(AppError::internal("Answer too long."));
        }
    }
    let end = out.iter().position(|b| *b == b'\n').unwrap_or(out.len());
    Ok((String::from_utf8_lossy(&out[..end]).into_owned(), fd))
}
