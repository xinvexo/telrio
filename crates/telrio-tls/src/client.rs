//! TLS 1.3 client connections with this crate's provider, to servers whose certificates the
//! web's authorities vouch for: what the hub speaks to Apple's push service and to a push
//! relay, and what a node or a client speaks to a hub that stands behind a TLS proxy.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// The certificate authorities trusted besides the web's (`trust_also`).
static ALSO_TRUSTED: Mutex<Vec<CertificateDer<'static>>> = Mutex::new(Vec::new());

/// Trust a certificate authority (its certificate, DER) besides the web's, in every connector
/// this process makes from now on. For tests: their servers have certificates of the tests'
/// own making.
pub fn trust_also(authority_der: &[u8]) {
    assert!(
        authority_der.first() == Some(&0x30) && authority_der.len() > 32,
        "a certificate authority's DER certificate"
    );
    ALSO_TRUSTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(CertificateDer::from(authority_der.to_vec()));
}

/// Additional DER trust anchors registered via [`trust_also`].
pub fn extra_roots() -> Vec<CertificateDer<'static>> {
    ALSO_TRUSTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// A TLS 1.3 connector for a client that speaks `alpn` on its connections.
pub fn connector(alpn: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for authority in extra_roots() {
        let _ = roots.add(authority);
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(crate::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider speaks TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// RFC 1928 SOCKS5 `CONNECT` to `host:port` through `proxy`, without authentication. The name
/// is handed to the proxy as it is, so the proxy resolves it.
pub async fn socks5_connect(proxy: (&str, u16), host: &str, port: u16) -> io::Result<TcpStream> {
    let refused = |why: String| io::Error::new(io::ErrorKind::ConnectionRefused, why);
    let mut stream = TcpStream::connect(proxy).await?;

    stream.write_all(&[5, 1, 0]).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice != [5, 0] {
        return Err(refused("SOCKS5 proxy requires authentication".into()));
    }

    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            let len = u8::try_from(name.len())
                .map_err(|_| refused("target host name too long for SOCKS5".into()))?;
            request.extend_from_slice(&[3, len]);
            request.extend_from_slice(name);
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(refused(format!(
            "SOCKS5 proxy refused the connection (reply {})",
            head[1]
        )));
    }
    let bound_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        other => return Err(refused(format!("SOCKS5 reply with address type {other}"))),
    };
    let mut bound = [0u8; 255 + 2];
    stream.read_exact(&mut bound[..bound_len + 2]).await?;
    Ok(stream)
}

/// A stream as it is, or with TLS on it: the way to a server that may stand behind a TLS
/// proxy, for a client that speaks the same on it either way.
pub enum MaybeTls<S> {
    Plain(S),
    Tls(Box<TlsStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> MaybeTls<S> {
    /// `io` as it is (`tls_to`: `None`), or with TLS on it, to the server of that name, for
    /// HTTP/1.1 and what it upgrades to.
    pub async fn over(io: S, tls_to: Option<&str>) -> io::Result<Self> {
        let Some(server) = tls_to else {
            return Ok(Self::Plain(io));
        };
        let name = ServerName::try_from(server.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let tls = connector(b"http/1.1").connect(name, io).await?;
        Ok(Self::Tls(Box::new(tls)))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaybeTls<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaybeTls<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_flush(cx),
            Self::Tls(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Self::Tls(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}
