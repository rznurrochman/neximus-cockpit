//! Minimal async IMAP4rev1 client (LITERAL+, UIDPLUS, MOVE, SORT, THREAD, LIST-STATUS, SPECIAL-USE, IDLE when offered).
pub mod ops;
pub mod parse;

use crate::error::MailError;
use crate::net::{Conn, Endpoint};
use parse::{needs_literal, quote, tokenize, trailing_literal, V};
use std::collections::HashSet;
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// One command argument.
#[derive(Debug, Clone)]
pub enum Arg {
    /// Sent as is (keywords, numbers, sequence sets, flag lists).
    Atom(String),
    /// Quoted, or a literal when it contains 8-bit / CRLF / is long.
    Str(Vec<u8>),
    /// Always a literal (APPEND data, scripts).
    Lit(Vec<u8>),
}

pub fn a(s: impl Into<String>) -> Arg {
    Arg::Atom(s.into())
}

pub fn s(v: impl AsRef<[u8]>) -> Arg {
    Arg::Str(v.as_ref().to_vec())
}

/// Result of a completed command.
#[derive(Debug, Default)]
pub struct Done {
    /// Untagged responses without the leading `*`.
    pub untagged: Vec<Vec<V>>,
    /// Text of the tagged OK (may contain a response code like `[APPENDUID 1 5]`).
    pub text: String,
}

pub struct Imap {
    conn: Conn,
    tag: u32,
    pub caps: HashSet<String>,
    pub selected: Option<String>,
    pub broken: bool,
    pub last_used: Instant,
}

fn io_err(e: impl std::fmt::Display) -> anyhow::Error {
    MailError::Unavailable(format!("IMAP: {e}")).into()
}

impl Imap {
    pub async fn connect(ep: &Endpoint, tls: bool) -> anyhow::Result<Self> {
        if !tls && !ep.is_loopback() {
            anyhow::bail!(MailError::Unavailable("plain IMAP is only allowed to a loopback address".into()));
        }
        let conn = Conn::connect(ep, tls).await?;
        let mut me = Self { conn, tag: 0, caps: HashSet::new(), selected: None, broken: false, last_used: Instant::now() };
        let greeting = tokio::time::timeout(Duration::from_secs(15), me.read_response()).await.map_err(|_| io_err("no greeting"))??;
        let toks = tokenize(&greeting).unwrap_or_default();
        if toks.get(1).map(|t| t.is("BYE")).unwrap_or(false) {
            anyhow::bail!(MailError::Unavailable("IMAP server refused the connection".into()));
        }
        me.refresh_caps().await?;
        Ok(me)
    }

    pub async fn refresh_caps(&mut self) -> anyhow::Result<()> {
        let done = self.run(&[a("CAPABILITY")]).await?;
        let mut caps = HashSet::new();
        for u in &done.untagged {
            if u.first().map(|t| t.is("CAPABILITY")).unwrap_or(false) {
                caps.extend(u[1..].iter().filter_map(|t| t.text()).map(|t| t.to_ascii_uppercase()));
            }
        }
        self.caps = caps;
        Ok(())
    }

    pub fn has(&self, cap: &str) -> bool {
        self.caps.contains(cap)
    }

    pub async fn login(&mut self, user: &str, pass: &str) -> anyhow::Result<()> {
        if user.is_empty() || pass.is_empty() {
            anyhow::bail!(MailError::Auth);
        }
        match self.run(&[a("LOGIN"), s(user), s(pass)]).await {
            Ok(_) => {}
            Err(e) => {
                if matches!(e.downcast_ref::<MailError>(), Some(MailError::Refused(_))) {
                    anyhow::bail!(MailError::Auth);
                }
                return Err(e);
            }
        }
        self.refresh_caps().await
    }

    pub async fn logout(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.run(&[a("LOGOUT")])).await;
    }

    /// Reads one complete response, following literals.
    async fn read_response(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line = self.conn.read_line().await.map_err(|e| {
                self.broken = true;
                io_err(e)
            })?;
            let lit = trailing_literal(&line);
            out.extend_from_slice(&line);
            match lit {
                Some(n) => {
                    if n > 200 * 1024 * 1024 {
                        self.broken = true;
                        return Err(io_err("literal too large"));
                    }
                    let data = self.conn.read_exact(n).await.map_err(|e| {
                        self.broken = true;
                        io_err(e)
                    })?;
                    out.extend_from_slice(&data);
                }
                None => return Ok(out),
            }
        }
    }

    async fn write(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.conn.write_all(data).await.map_err(|e| {
            self.broken = true;
            io_err(e)
        })
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("W{}", self.tag)
    }

    /// Runs a command and collects its untagged responses. NO/BAD become `MailError::Refused`.
    pub async fn run(&mut self, args: &[Arg]) -> anyhow::Result<Done> {
        match tokio::time::timeout(COMMAND_TIMEOUT, self.run_inner(args)).await {
            Ok(r) => r,
            Err(_) => {
                self.broken = true;
                Err(io_err("command timed out"))
            }
        }
    }

    async fn run_inner(&mut self, args: &[Arg]) -> anyhow::Result<Done> {
        if self.broken {
            return Err(io_err("connection lost"));
        }
        self.last_used = Instant::now();
        let tag = self.next_tag();
        let plus = self.has("LITERAL+");
        let mut cur: Vec<u8> = tag.as_bytes().to_vec();
        for arg in args {
            cur.push(b' ');
            let literal = match arg {
                Arg::Atom(t) => {
                    cur.extend_from_slice(t.as_bytes());
                    None
                }
                Arg::Str(v) if !needs_literal(v) => {
                    cur.extend_from_slice(&quote(v));
                    None
                }
                Arg::Str(v) | Arg::Lit(v) => Some(v),
            };
            if let Some(data) = literal {
                if plus {
                    cur.extend_from_slice(format!("{{{}+}}\r\n", data.len()).as_bytes());
                    cur.extend_from_slice(data);
                } else {
                    cur.extend_from_slice(format!("{{{}}}\r\n", data.len()).as_bytes());
                    self.write(&cur).await?;
                    cur.clear();
                    let resp = self.read_response().await?;
                    if !resp.starts_with(b"+") {
                        return self.finish_with(&tag, Some(resp)).await;
                    }
                    cur.extend_from_slice(data);
                }
            }
        }
        cur.extend_from_slice(b"\r\n");
        self.write(&cur).await?;
        self.finish_with(&tag, None).await
    }

    async fn finish_with(&mut self, tag: &str, first: Option<Vec<u8>>) -> anyhow::Result<Done> {
        let mut done = Done::default();
        let mut pending = first;
        loop {
            let resp = match pending.take() {
                Some(r) => r,
                None => self.read_response().await?,
            };
            if resp.starts_with(b"* ") {
                match tokenize(&resp) {
                    Ok(mut t) => {
                        t.remove(0);
                        if t.first().map(|x| x.is("BYE")).unwrap_or(false) && !tag.is_empty() {
                            self.broken = true;
                        }
                        done.untagged.push(t);
                    }
                    Err(e) => tracing::debug!("unparsed IMAP response ({}): {}", e.0, String::from_utf8_lossy(&resp[..resp.len().min(200)])),
                }
                continue;
            }
            if resp.starts_with(b"+") {
                continue;
            }
            let line = String::from_utf8_lossy(&resp).into_owned();
            let mut parts = line.trim_end().splitn(3, ' ');
            let t = parts.next().unwrap_or_default();
            if t != tag {
                continue;
            }
            let status = parts.next().unwrap_or_default().to_ascii_uppercase();
            let text = parts.next().unwrap_or_default().to_string();
            return match status.as_str() {
                "OK" => {
                    done.text = text;
                    Ok(done)
                }
                _ => Err(MailError::Refused(text).into()),
            };
        }
    }

    // ---- IDLE ----

    pub async fn idle_start(&mut self) -> anyhow::Result<String> {
        let tag = self.next_tag();
        self.write(format!("{tag} IDLE\r\n").as_bytes()).await?;
        loop {
            let resp = tokio::time::timeout(Duration::from_secs(30), self.read_response()).await.map_err(|_| io_err("IDLE not accepted"))??;
            if resp.starts_with(b"+") {
                return Ok(tag);
            }
            if resp.starts_with(tag.as_bytes()) {
                return Err(MailError::Refused(String::from_utf8_lossy(&resp).into_owned()).into());
            }
        }
    }

    /// Waits up to `dur` for something to arrive; returns whether anything did (and consumes it).
    pub async fn idle_wait(&mut self, dur: Duration) -> anyhow::Result<bool> {
        if !self.conn.has_buffered() {
            match tokio::time::timeout(dur, self.conn_fill()).await {
                Err(_) => return Ok(false),
                Ok(r) => r?,
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(30), self.read_response()).await.map_err(|_| io_err("stalled"))??;
        Ok(true)
    }

    async fn conn_fill(&mut self) -> anyhow::Result<()> {
        // read_line on a partial buffer is cancel safe: bytes stay in the buffer for the next call.
        let line = self.conn.read_line().await.map_err(|e| {
            self.broken = true;
            io_err(e)
        })?;
        self.conn.unread(line);
        Ok(())
    }

    pub async fn idle_done(&mut self, tag: &str) -> anyhow::Result<()> {
        self.write(b"DONE\r\n").await?;
        let tag = tag.to_string();
        tokio::time::timeout(Duration::from_secs(30), self.finish_with(&tag, None)).await.map_err(|_| io_err("IDLE did not end"))??;
        Ok(())
    }
}
