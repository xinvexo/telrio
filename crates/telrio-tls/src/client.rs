//! TLS 1.3 client connections with this crate's provider, to servers whose certificates the
//! web's authorities vouch for: what the hub speaks to Apple's push service and to a push
//! relay, and what a node or a client speaks to a hub that stands behind a TLS proxy.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// The certificate authorities trusted besides the web's (`trust_also`).
static ALSO_TRUSTED: Mutex<Vec<CertificateDer<'static>>> = Mutex::new(Vec::new());

/// Trust a certificate authority (its certificate, DER) besides the web's, in every connector
/// this process makes from now on. For tests: their servers have certificates of the tests'
/// own making.
pub fn trust_also(authority_der: &[u8]) {
    let authority = CertificateDer::from(authority_der.to_vec());
    RootCertStore::empty().add(authority.clone()).expect("a certificate authority's certificate");
    ALSO_TRUSTED.lock().unwrap_or_else(|e| e.into_inner()).push(authority);
}

/// A connector for a client that speaks `alpn` on its connections.
pub fn connector(alpn: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for authority in ALSO_TRUSTED.lock().unwrap_or_else(|e| e.into_inner()).iter() {
        roots.add(authority.clone()).expect("checked when it was added");
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(crate::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider speaks TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    TlsConnector::from(Arc::new(config))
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
        let name = ServerName::try_from(server.to_string()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let tls = connector(b"http/1.1").connect(name, io).await?;
        Ok(Self::Tls(Box::new(tls)))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaybeTls<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
            Self::Tls(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaybeTls<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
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
