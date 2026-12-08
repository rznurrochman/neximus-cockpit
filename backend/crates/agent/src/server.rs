//! The Unix socket: SO_PEERCRED check (root or the `neximus` user), one request per connection, log frames while
//! the op runs, then the Done frame — carrying a file descriptor (SCM_RIGHTS) for FsOpen and TerminalOpen.
use crate::dispatch::{self, Answer};
use crate::log::Log;
use crate::sys;
use cockpit_proto::paths;
use cockpit_proto::wire::{Frame, Request, MAX_REQUEST};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::net::{UnixListener, UnixStream};

pub async fn serve() -> anyhow::Result<()> {
    // installed PHP slots (Arch: php/php-legacy versions are only known after a probe) and the repository's offer,
    // so the first PhpVersions answer and every php-fpm unit lookup are right from the start
    crate::web::php_installed();
    crate::php::spawn_repo_refresh();
    // a runtime service mask left behind by a package transaction that crashed (RHEL/Arch hold mechanism)
    crate::pkg::release_stale_masks();
    // COCKPIT_AGENT_SOCKET: another socket path (development and tests; systemd never sets it)
    let sock_path = std::env::var("COCKPIT_AGENT_SOCKET").unwrap_or_else(|_| paths::AGENT_SOCKET.to_string());
    let sock = Path::new(&sock_path);
    let dir = sock.parent().expect("socket dir");
    let root = unsafe { libc::geteuid() } == 0;
    let api_gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
    std::fs::create_dir_all(dir)?;
    use std::os::unix::fs::PermissionsExt;
    if root {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))?;
        std::os::unix::fs::chown(dir, Some(0), Some(api_gid))?;
    }
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock)?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o660))?;
    if root {
        std::os::unix::fs::chown(sock, Some(0), Some(api_gid))?;
    }
    tracing::info!("neximus-agent {} listening on {}", env!("CARGO_PKG_VERSION"), sock.display());
    if root {
        // phase 12: nginx proves to the API that a request came through it (see web::proxy_secret_upgrade)
        tokio::spawn(async {
            match crate::web::proxy_secret_upgrade(crate::config::load().api_port).await {
                Ok(v) => tracing::info!("proxy secret: {v}"),
                Err(e) => tracing::error!("proxy secret: {e}"),
            }
        });
    }
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("accept: {e}");
                continue;
            }
        };
        tokio::spawn(async move {
            if let Err(e) = connection(stream).await {
                tracing::debug!("connection: {e}");
            }
        });
    }
}

/// root, the `neximus` user, or the agent's own uid (an agent started by a normal user for tests can do nothing
/// that user could not already do).
fn allowed(uid: u32) -> bool {
    uid == 0 || uid == unsafe { libc::geteuid() } || sys::user(paths::API_USER).is_some_and(|u| u.uid == uid)
}

async fn write_frame(stream: &mut UnixStream, f: &Frame) -> std::io::Result<()> {
    stream.write_all(f.line().as_bytes()).await
}

async fn connection(mut stream: UnixStream) -> std::io::Result<()> {
    let cred = stream.peer_cred()?;
    if !allowed(cred.uid()) {
        tracing::warn!("refused a connection from uid {}", cred.uid());
        let _ = write_frame(&mut stream, &Frame::err("Not allowed.")).await;
        return Ok(());
    }
    let mut line = String::new();
    {
        let mut reader = BufReader::new((&mut stream).take(MAX_REQUEST as u64));
        reader.read_line(&mut line).await?;
    }
    let req: Request = match serde_json::from_str(line.trim_end()) {
        Ok(r) => r,
        Err(e) => {
            return write_frame(&mut stream, &Frame::err(format!("Bad request: {e}"))).await;
        }
    };
    if let Err(e) = req.op.check() {
        return write_frame(&mut stream, &Frame::err(e)).await;
    }
    let name = req.op.name();
    tracing::info!(actor = %req.actor, uid = cred.uid(), op = %name, "request");
    let fd_op = dispatch::passes_fd(&req.op);
    let timeout = dispatch::timeout_of(&req.op);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let log = if fd_op { Log::none() } else { Log::new(tx) };
    let op = req.op;
    let mut task = tokio::spawn(async move { tokio::time::timeout(timeout, dispatch::handle(op, log)).await });
    let mut client_gone = false;
    let mut logs_open = true;
    let result = loop {
        tokio::select! {
            l = rx.recv(), if logs_open && !client_gone => match l {
                Some(l) => {
                    if write_frame(&mut stream, &Frame::Log { line: l }).await.is_err() {
                        client_gone = true;
                    }
                }
                None => logs_open = false,
            },
            r = &mut task => break r,
        }
    };
    while let Ok(l) = rx.try_recv() {
        if !client_gone && write_frame(&mut stream, &Frame::Log { line: l }).await.is_err() {
            client_gone = true;
        }
    }
    let answer = match result {
        Ok(Ok(Ok(a))) => Ok(a),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_)) => Err(format!("The operation took longer than {} s and was stopped.", timeout.as_secs())),
        Err(e) => Err(format!("The operation crashed: {e}")),
    };
    match &answer {
        Ok(_) => tracing::info!(op = %name, "done"),
        Err(e) => tracing::warn!(op = %name, "failed: {e}"),
    }
    if client_gone {
        return Ok(());
    }
    match answer {
        Ok(Answer::Data(v)) => write_frame(&mut stream, &Frame::ok(v)).await,
        Ok(Answer::Fd(v, fd)) => {
            let f = Frame::Done { ok: true, data: v, error: None, fd: true };
            send_with_fd(&mut stream, f.line().as_bytes(), fd.as_raw_fd()).await
            // `fd` closes here: the API now holds its own copy
        }
        Err(e) => write_frame(&mut stream, &Frame::err(e)).await,
    }
}

fn sendmsg_fd(sock: RawFd, data: &[u8], fd: RawFd) -> std::io::Result<usize> {
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let mut cbuf = vec![0u8; space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut _;
    msg.msg_controllen = space as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, fd);
    }
    let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// The first bytes go with the descriptor; any rest is written normally.
async fn send_with_fd(stream: &mut UnixStream, data: &[u8], fd: RawFd) -> std::io::Result<()> {
    let raw = stream.as_raw_fd();
    let sent = loop {
        stream.writable().await?;
        match stream.try_io(Interest::WRITABLE, || sendmsg_fd(raw, data, fd)) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    };
    if sent < data.len() {
        stream.write_all(&data[sent..]).await?;
    }
    Ok(())
}

/// `neximus-agent op '<json>'`: the same handling, frames printed on stdout.
pub async fn run_local(json: &str) -> i32 {
    let op: cockpit_proto::Op = match serde_json::from_str(json) {
        Ok(o) => o,
        Err(e) => {
            print!("{}", Frame::err(format!("Bad op: {e}")).line());
            return 2;
        }
    };
    if let Err(e) = op.check() {
        print!("{}", Frame::err(e).line());
        return 2;
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let printer = tokio::spawn(async move {
        while let Some(l) = rx.recv().await {
            print!("{}", Frame::Log { line: l }.line());
        }
    });
    let timeout = dispatch::timeout_of(&op);
    let r = tokio::time::timeout(timeout, dispatch::handle(op, Log::new(tx))).await;
    let _ = printer.await;
    match r {
        Ok(Ok(Answer::Data(v))) => {
            print!("{}", Frame::ok(v).line());
            0
        }
        Ok(Ok(Answer::Fd(v, _fd))) => {
            print!("{}", Frame::ok(v).line());
            0
        }
        Ok(Err(e)) => {
            print!("{}", Frame::err(e).line());
            1
        }
        Err(_) => {
            print!("{}", Frame::err("timed out").line());
            1
        }
    }
}
