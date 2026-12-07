//! ManageSieve client (RFC 5804): STARTTLS when offered, AUTHENTICATE PLAIN, LISTSCRIPTS, GETSCRIPT, CHECKSCRIPT,
//! PUTSCRIPT, SETACTIVE, LOGOUT.
use crate::error::MailError;
use crate::imap::parse::{quote, tokenize, trailing_literal, V};
use crate::net::{Conn, Endpoint};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Sieve {
    conn: Conn,
}

struct Resp {
    ok: bool,
    data: Vec<Vec<V>>,
    text: String,
}

fn unavailable(e: impl std::fmt::Display) -> anyhow::Error {
    MailError::Unavailable(format!("ManageSieve: {e}")).into()
}

async fn read_one(conn: &mut Conn) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = conn.read_line().await.map_err(unavailable)?;
        let lit = trailing_literal(&line);
        out.extend_from_slice(&line);
        match lit {
            Some(n) if n <= 4 * 1024 * 1024 => out.extend_from_slice(&conn.read_exact(n).await.map_err(unavailable)?),
            Some(_) => return Err(unavailable("script too large")),
            None => return Ok(out),
        }
    }
}

async fn read_resp(conn: &mut Conn) -> anyhow::Result<Resp> {
    let mut data = Vec::new();
    loop {
        let raw = read_one(conn).await?;
        let toks = tokenize(&raw).map_err(|e| unavailable(e.0))?;
        let Some(first) = toks.first() else { continue };
        if first.is("OK") || first.is("NO") || first.is("BYE") {
            let text = toks[1..].iter().filter_map(|t| t.text()).collect::<Vec<_>>().join(" ");
            return Ok(Resp { ok: first.is("OK"), data, text });
        }
        data.push(toks);
    }
}

impl Sieve {
    pub async fn connect(ep: &Endpoint, user: &str, pass: &str) -> anyhow::Result<Self> {
        tokio::time::timeout(TIMEOUT, Self::connect_inner(ep, user, pass)).await.map_err(|_| unavailable("timed out"))?
    }

    async fn connect_inner(ep: &Endpoint, user: &str, pass: &str) -> anyhow::Result<Self> {
        let mut conn = Conn::connect(ep, false).await?;
        let greeting = read_resp(&mut conn).await?;
        if !greeting.ok {
            return Err(unavailable(greeting.text));
        }
        let has = |r: &Resp, cap: &str| r.data.iter().any(|l| l.first().and_then(|t| t.text()).map(|t| t.eq_ignore_ascii_case(cap)).unwrap_or(false));
        if has(&greeting, "STARTTLS") {
            conn.write_all(b"STARTTLS\r\n").await.map_err(unavailable)?;
            let r = read_resp(&mut conn).await?;
            if !r.ok {
                return Err(unavailable(r.text));
            }
            conn = conn.starttls(ep).await?;
            let _caps = read_resp(&mut conn).await?;
        } else if !ep.is_loopback() {
            return Err(unavailable("server does not offer STARTTLS"));
        }
        let mut me = Self { conn };
        let mut auth = vec![0u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(0);
        auth.extend_from_slice(pass.as_bytes());
        let line = format!("AUTHENTICATE \"PLAIN\" \"{}\"\r\n", crate::crypto::b64(&auth));
        let r = me.command(line.as_bytes()).await?;
        if !r.ok {
            anyhow::bail!(MailError::Auth);
        }
        Ok(me)
    }

    async fn command(&mut self, line: &[u8]) -> anyhow::Result<Resp> {
        tokio::time::timeout(TIMEOUT, async {
            self.conn.write_all(line).await.map_err(unavailable)?;
            read_resp(&mut self.conn).await
        })
        .await
        .map_err(|_| unavailable("timed out"))?
    }

    fn refused(r: Resp) -> anyhow::Error {
        MailError::Refused(r.text).into()
    }

    /// (name, active)
    pub async fn list(&mut self) -> anyhow::Result<Vec<(String, bool)>> {
        let r = self.command(b"LISTSCRIPTS\r\n").await?;
        if !r.ok {
            return Err(Self::refused(r));
        }
        Ok(r.data
            .iter()
            .filter_map(|l| {
                let name = l.first()?.text()?;
                Some((name, l.get(1).map(|t| t.is("ACTIVE")).unwrap_or(false)))
            })
            .collect())
    }

    pub async fn get(&mut self, name: &str) -> anyhow::Result<String> {
        let mut line = b"GETSCRIPT ".to_vec();
        line.extend_from_slice(&quote(name.as_bytes()));
        line.extend_from_slice(b"\r\n");
        let r = self.command(&line).await?;
        if !r.ok {
            return Err(Self::refused(r));
        }
        Ok(r.data.first().and_then(|l| l.first()).and_then(|t| t.bytes()).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default())
    }

    fn with_script(cmd: &str, name: Option<&str>, script: &str) -> Vec<u8> {
        let mut line = cmd.as_bytes().to_vec();
        if let Some(n) = name {
            line.push(b' ');
            line.extend_from_slice(&quote(n.as_bytes()));
        }
        line.extend_from_slice(format!(" {{{}+}}\r\n", script.len()).as_bytes());
        line.extend_from_slice(script.as_bytes());
        line.extend_from_slice(b"\r\n");
        line
    }

    pub async fn check(&mut self, script: &str) -> anyhow::Result<()> {
        let r = self.command(&Self::with_script("CHECKSCRIPT", None, script)).await?;
        if !r.ok {
            return Err(Self::refused(r));
        }
        Ok(())
    }

    pub async fn put(&mut self, name: &str, script: &str) -> anyhow::Result<()> {
        let r = self.command(&Self::with_script("PUTSCRIPT", Some(name), script)).await?;
        if !r.ok {
            return Err(Self::refused(r));
        }
        Ok(())
    }

    pub async fn set_active(&mut self, name: &str) -> anyhow::Result<()> {
        let mut line = b"SETACTIVE ".to_vec();
        line.extend_from_slice(&quote(name.as_bytes()));
        line.extend_from_slice(b"\r\n");
        let r = self.command(&line).await?;
        if !r.ok {
            return Err(Self::refused(r));
        }
        Ok(())
    }

    pub async fn logout(mut self) {
        let _ = self.command(b"LOGOUT\r\n").await;
    }
}

/// Whether ManageSieve answers (greeting only).
pub async fn probe(ep: &Endpoint) -> bool {
    let fut = async {
        let mut conn = Conn::connect(ep, false).await?;
        let r = read_resp(&mut conn).await?;
        let _ = conn.write_all(b"LOGOUT\r\n").await;
        anyhow::Ok(r.ok)
    };
    matches!(tokio::time::timeout(Duration::from_secs(5), fut).await, Ok(Ok(true)))
}
