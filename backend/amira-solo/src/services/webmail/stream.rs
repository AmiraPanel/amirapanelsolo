//! TCP transport with optional STARTTLS, shared by IMAP and ManageSieve.
//!
//! The mail services listen on loopback and present the panel certificate
//! (issued for the panel host name, not 127.0.0.1). On a loopback address
//! the connection is encrypted without certificate verification — the
//! traffic never leaves the machine; any other host is verified normally.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_native_tls::TlsStream;

/// Connect timeout for every mail service connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A plain or TLS-upgraded TCP stream.
pub enum MailStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl std::fmt::Debug for MailStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("MailStream::Plain"),
            Self::Tls(_) => f.write_str("MailStream::Tls"),
        }
    }
}

impl AsyncRead for MailStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MailStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// True for 127.0.0.0/8, ::1 and `localhost`.
#[must_use]
pub fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Source address of every loopback connection to the mail services.
///
/// Dovecot trusts `ID x-originating-ip` only from `login_trusted_networks
/// = 127.0.0.2/32` (installer/solo/lib/webmail.sh): trusting 127.0.0.1 would let
/// any hosting tenant on the box claim another address. Tenants are
/// firewalled from 127.0.0.2; the Dovecot master user is allowed from it
/// (`allow_real_nets`).
pub const TRUSTED_SOURCE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 0, 0, 2);

/// Open a TCP connection with [`CONNECT_TIMEOUT`]. IPv4 loopback targets
/// are reached from [`TRUSTED_SOURCE`] (unbound if that address cannot be
/// bound, e.g. on a non-Linux development machine).
pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    connect_from(host, port, true).await
}

/// [`connect`]; `trusted_source = false` never binds [`TRUSTED_SOURCE`].
pub async fn connect_from(host: &str, port: u16, trusted_source: bool) -> io::Result<TcpStream> {
    let host = host.trim_matches(['[', ']']);
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect_addrs(host, port, trusted_source))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect to {host}:{port} timed out")))??;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

async fn connect_addrs(host: &str, port: u16, trusted_source: bool) -> io::Result<TcpStream> {
    let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    // `localhost` may resolve to ::1 first: the trusted source is IPv4.
    addrs.sort_by_key(|a| !(a.is_ipv4() && a.ip().is_loopback()));
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{host} has no address"));
    for addr in addrs {
        match connect_one(addr, trusted_source).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn connect_one(addr: std::net::SocketAddr, trusted_source: bool) -> io::Result<TcpStream> {
    if trusted_source && addr.is_ipv4() && addr.ip().is_loopback() {
        let sock = tokio::net::TcpSocket::new_v4()?;
        match sock.bind(std::net::SocketAddr::from((TRUSTED_SOURCE, 0))) {
            Ok(()) => return sock.connect(addr).await,
            Err(e) => {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    tracing::warn!(target: super::LOG_TARGET, error = %e, "cannot bind {TRUSTED_SOURCE}; mail connections go out unbound (Dovecot will not trust the client address)");
                });
            }
        }
    }
    TcpStream::connect(addr).await
}

/// Upgrade a connection after the protocol's STARTTLS exchange.
pub async fn upgrade(tcp: TcpStream, host: &str) -> io::Result<MailStream> {
    let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
    if is_loopback(host) {
        builder.danger_accept_invalid_certs(true).danger_accept_invalid_hostnames(true);
    }
    let connector = builder.build().map_err(io::Error::other)?;
    let connector = tokio_native_tls::TlsConnector::from(connector);
    let domain = host.trim_matches(['[', ']']);
    let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(domain, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
        .map_err(io::Error::other)?;
    Ok(MailStream::Tls(Box::new(tls)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("::1"));
        assert!(is_loopback("[::1]"));
        assert!(is_loopback("localhost"));
        assert!(!is_loopback("mail.example.com"));
        assert!(!is_loopback("10.0.0.1"));
    }

    #[tokio::test]
    async fn loopback_connections_come_from_the_trusted_source() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.map(|(_, peer)| peer) });
        let _client = connect("127.0.0.1", port).await.unwrap();
        let peer = accept.await.unwrap().unwrap();
        // Linux routes all of 127/8 to lo, so the bind succeeds there.
        if cfg!(target_os = "linux") {
            assert_eq!(peer.ip(), std::net::IpAddr::V4(TRUSTED_SOURCE));
        }
    }
}
