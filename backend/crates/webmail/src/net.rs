//! TCP / TLS plumbing shared by the IMAP, SMTP and ManageSieve clients.
//! Certificates are only left unverified for loopback servers (the local dovecot/postfix use self-signed ones).
use crate::error::MailError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LINE: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            let (h, p) = rest.split_once("]:").ok_or_else(|| anyhow::anyhow!("bad address {s}"))?;
            (h.to_string(), p)
        } else {
            let (h, p) = s.rsplit_once(':').ok_or_else(|| anyhow::anyhow!("bad address {s} (host:port)"))?;
            (h.to_string(), p)
        };
        Ok(Self { host, port: port.parse().map_err(|_| anyhow::anyhow!("bad port in {s}"))? })
    }

    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost") || self.host.parse::<IpAddr>().map(|i| i.is_loopback()).unwrap_or(false)
    }
}

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Stream {
    pub fn is_tls(&self) -> bool {
        matches!(self, Stream::Tls(_))
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[derive(Debug)]
struct LoopbackNoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for LoopbackNoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(loopback: bool) -> Arc<ClientConfig> {
    static LOOPBACK: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if loopback {
        LOOPBACK
            .get_or_init(|| {
                let p = provider();
                Arc::new(
                    ClientConfig::builder_with_provider(p.clone())
                        .with_safe_default_protocol_versions()
                        .expect("tls versions")
                        .dangerous()
                        .with_custom_certificate_verifier(Arc::new(LoopbackNoVerify(p)))
                        .with_no_client_auth(),
                )
            })
            .clone()
    } else {
        VERIFIED
            .get_or_init(|| {
                let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
                Arc::new(
                    ClientConfig::builder_with_provider(provider())
                        .with_safe_default_protocol_versions()
                        .expect("tls versions")
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
            })
            .clone()
    }
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> anyhow::Error {
    MailError::Unavailable(format!("{what}: {e}")).into()
}

pub async fn tcp(ep: &Endpoint) -> anyhow::Result<TcpStream> {
    let addr = format!("{}:{}", ep.host, ep.port);
    let s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr.as_str()))
        .await
        .map_err(|_| unavailable(&addr, "connection timed out"))?
        .map_err(|e| unavailable(&addr, e))?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

pub async fn upgrade(tcp: TcpStream, ep: &Endpoint) -> anyhow::Result<Stream> {
    let name = ServerName::try_from(ep.host.clone()).map_err(|e| unavailable(&ep.host, e))?;
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(tls_config(ep.is_loopback())).connect(name, tcp))
        .await
        .map_err(|_| unavailable(&ep.host, "TLS handshake timed out"))?
        .map_err(|e| unavailable(&ep.host, e))?;
    Ok(Stream::Tls(Box::new(tls)))
}

/// Buffered line-oriented connection.
pub struct Conn {
    pub stream: Stream,
    buf: Vec<u8>,
    start: usize,
}

impl Conn {
    pub fn new(stream: Stream) -> Self {
        Self { stream, buf: Vec::with_capacity(16 * 1024), start: 0 }
    }

    pub async fn connect(ep: &Endpoint, tls: bool) -> anyhow::Result<Self> {
        let s = tcp(ep).await?;
        let stream = if tls { upgrade(s, ep).await? } else { Stream::Plain(s) };
        Ok(Self::new(stream))
    }

    /// STARTTLS: only valid when nothing is buffered.
    pub async fn starttls(self, ep: &Endpoint) -> anyhow::Result<Self> {
        if self.buf.len() > self.start {
            anyhow::bail!(MailError::Unavailable("unexpected data before TLS negotiation".into()));
        }
        match self.stream {
            Stream::Plain(tcp) => Ok(Self::new(upgrade(tcp, ep).await?)),
            Stream::Tls(_) => Ok(self),
        }
    }

    async fn fill(&mut self) -> io::Result<()> {
        if self.start > 0 && self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        } else if self.start > 64 * 1024 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let mut tmp = [0u8; 16 * 1024];
        let n = self.stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed by the server"));
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }

    /// One line including its CRLF.
    pub async fn read_line(&mut self) -> io::Result<Vec<u8>> {
        // Offset relative to `start`: fill() may compact the buffer.
        let mut scanned = 0;
        loop {
            let from = self.start + scanned;
            if let Some(i) = self.buf[from..].iter().position(|b| *b == b'\n') {
                let end = from + i + 1;
                let line = self.buf[self.start..end].to_vec();
                self.start = end;
                return Ok(line);
            }
            scanned = self.buf.len() - self.start;
            if scanned > MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            self.fill().await?;
        }
    }

    pub async fn read_exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() - self.start < n {
            self.fill().await?;
        }
        let out = self.buf[self.start..self.start + n].to_vec();
        self.start += n;
        Ok(out)
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await?;
        self.stream.flush().await
    }

    /// Puts a line back in front of the buffer (used by IDLE after waiting for data).
    pub fn unread(&mut self, line: Vec<u8>) {
        let mut rest = line;
        rest.extend_from_slice(&self.buf[self.start..]);
        self.buf = rest;
        self.start = 0;
    }

    /// Something already received but not read yet (used by IDLE).
    pub fn has_buffered(&self) -> bool {
        self.buf.len() > self.start
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lines_across_buffer_resets() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = Endpoint { host: "127.0.0.1".into(), port: l.local_addr().unwrap().port() };
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"first line\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            s.write_all(b"a\r\nbb\r\nliteral{3}\r\nxyzrest\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let mut c = Conn::connect(&ep, false).await.unwrap();
        assert_eq!(c.read_line().await.unwrap(), b"first line\r\n");
        assert_eq!(c.read_line().await.unwrap(), b"a\r\n");
        assert_eq!(c.read_line().await.unwrap(), b"bb\r\n");
        assert_eq!(c.read_line().await.unwrap(), b"literal{3}\r\n");
        assert_eq!(c.read_exact(3).await.unwrap(), b"xyz");
        assert_eq!(c.read_line().await.unwrap(), b"rest\r\n");
    }

    #[test]
    fn endpoints() {
        let e = Endpoint::parse("127.0.0.1:993").unwrap();
        assert!(e.is_loopback());
        assert_eq!(e.port, 993);
        let e = Endpoint::parse("[::1]:4190").unwrap();
        assert_eq!(e.host, "::1");
        assert!(e.is_loopback());
        assert!(!Endpoint::parse("mail.example.com:587").unwrap().is_loopback());
        assert!(Endpoint::parse("nohost").is_err());
    }
}
