//! Minimal SMTP submission client: EHLO, STARTTLS (or implicit TLS on 465), AUTH PLAIN as the user, one message.
use crate::error::MailError;
use crate::net::{Conn, Endpoint};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(120);

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        self.lines.join(" ")
    }
}

async fn read_reply(c: &mut Conn) -> anyhow::Result<Reply> {
    let mut lines = Vec::new();
    loop {
        let line = c.read_line().await.map_err(|e| MailError::Unavailable(format!("SMTP: {e}")))?;
        let line = String::from_utf8_lossy(&line).trim_end().to_string();
        if line.len() < 3 {
            anyhow::bail!(MailError::Unavailable(format!("SMTP: bad reply {line:?}")));
        }
        let code: u16 = line[..3].parse().map_err(|_| MailError::Unavailable(format!("SMTP: bad reply {line:?}")))?;
        let more = line.as_bytes().get(3) == Some(&b'-');
        lines.push(line.get(4..).unwrap_or_default().to_string());
        if !more {
            return Ok(Reply { code, lines });
        }
    }
}

async fn cmd(c: &mut Conn, line: &str, ok: &[u16]) -> anyhow::Result<Reply> {
    c.write_all(format!("{line}\r\n").as_bytes()).await.map_err(|e| MailError::Unavailable(format!("SMTP: {e}")))?;
    expect(c, ok).await
}

async fn expect(c: &mut Conn, ok: &[u16]) -> anyhow::Result<Reply> {
    let r = read_reply(c).await?;
    if !ok.contains(&r.code) {
        anyhow::bail!(MailError::Refused(format!("{} {}", r.code, r.text())));
    }
    Ok(r)
}

/// CRLF line endings and dot-stuffing.
pub fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut at_line_start = true;
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n';
        prev = b;
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

pub async fn send(ep: &Endpoint, user: &str, pass: &str, from: &str, rcpts: &[String], data: &[u8]) -> anyhow::Result<()> {
    tokio::time::timeout(TIMEOUT, send_inner(ep, user, pass, from, rcpts, data))
        .await
        .map_err(|_| MailError::Unavailable("SMTP: timed out".into()))?
}

fn safe_addr(a: &str) -> anyhow::Result<&str> {
    if a.is_empty() || a.chars().any(|c| c.is_control() || c == '<' || c == '>' || c == ' ') {
        anyhow::bail!(MailError::Refused(format!("Invalid address: {a}")));
    }
    Ok(a)
}

async fn send_inner(ep: &Endpoint, user: &str, pass: &str, from: &str, rcpts: &[String], data: &[u8]) -> anyhow::Result<()> {
    let implicit = ep.port == 465;
    let mut c = Conn::connect(ep, implicit).await?;
    expect(&mut c, &[220]).await?;
    let mut ehlo = cmd(&mut c, "EHLO webmail", &[250]).await?;
    let caps = |r: &Reply| r.lines.iter().map(|l| l.to_ascii_uppercase()).collect::<Vec<_>>();
    if !c.stream.is_tls() {
        if caps(&ehlo).iter().any(|l| l == "STARTTLS") {
            cmd(&mut c, "STARTTLS", &[220]).await?;
            c = c.starttls(ep).await?;
            ehlo = cmd(&mut c, "EHLO webmail", &[250]).await?;
        } else if !ep.is_loopback() {
            anyhow::bail!(MailError::Unavailable("SMTP server does not offer STARTTLS".into()));
        }
    }
    let caps = caps(&ehlo);
    let mut auth = Vec::new();
    auth.push(0u8);
    auth.extend_from_slice(user.as_bytes());
    auth.push(0);
    auth.extend_from_slice(pass.as_bytes());
    match cmd(&mut c, &format!("AUTH PLAIN {}", crate::crypto::b64(&auth)), &[235]).await {
        Ok(_) => {}
        Err(e) => {
            if let Some(MailError::Refused(t)) = e.downcast_ref::<MailError>() {
                if t.starts_with("535") {
                    anyhow::bail!(MailError::Refused("The mail server did not accept your login for sending.".into()));
                }
            }
            return Err(e);
        }
    }
    let size = if caps.iter().any(|l| l.starts_with("SIZE")) { format!(" SIZE={}", data.len()) } else { String::new() };
    cmd(&mut c, &format!("MAIL FROM:<{}>{size}", safe_addr(from)?), &[250]).await?;
    for r in rcpts {
        cmd(&mut c, &format!("RCPT TO:<{}>", safe_addr(r)?), &[250, 251]).await?;
    }
    cmd(&mut c, "DATA", &[354]).await?;
    c.write_all(&dot_stuff(data)).await.map_err(|e| MailError::Unavailable(format!("SMTP: {e}")))?;
    expect(&mut c, &[250]).await?;
    let _ = cmd(&mut c, "QUIT", &[221]).await;
    Ok(())
}

/// For `neximus-webmail check`: greeting + EHLO only.
pub async fn probe(ep: &Endpoint) -> bool {
    let fut = async {
        let mut c = Conn::connect(ep, ep.port == 465).await?;
        expect(&mut c, &[220]).await?;
        cmd(&mut c, "EHLO webmail", &[250]).await?;
        let _ = cmd(&mut c, "QUIT", &[221]).await;
        anyhow::Ok(())
    };
    matches!(tokio::time::timeout(Duration::from_secs(15), fut).await, Ok(Ok(())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuffing() {
        assert_eq!(dot_stuff(b"a\n.b\r\n..c"), b"a\r\n..b\r\n...c\r\n.\r\n");
        assert_eq!(dot_stuff(b".x\r\n"), b"..x\r\n.\r\n");
    }
}
