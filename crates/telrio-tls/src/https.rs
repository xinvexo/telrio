//! Minimal HTTP/1.1-over-TLS framing (`HttpsUrl`, `HttpConn`) and signed release downloads.

use std::io;
use std::path::Path;
use std::time::Duration;

use rustls::pki_types::ServerName;
use telrio_proto::release::{
    NewestRelease, Package, ReleaseManifest, ReleaseSource, Staged, UpdateFailure,
    MAX_MANIFEST_BYTES,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::connector;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
/// Per-read idle timeout.
pub const READ_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_REDIRECTS: usize = 5;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_HEAD_LINES: usize = 100;

/// The newest release: its manifest, from the first of the source's places that gives one
/// its key signed.
pub async fn latest_release(source: &ReleaseSource) -> Result<NewestRelease, UpdateFailure> {
    let mut first = None;
    for (nth, place) in source.at.iter().enumerate() {
        match manifest_at(place, &source.key).await {
            Ok((published, manifest)) => {
                // The place that answers is the one to ask for the release's packages first.
                let mut at = source.at.clone();
                at[..=nth].rotate_right(1);
                return Ok(NewestRelease {
                    published,
                    manifest,
                    at,
                });
            }
            Err(reason) => first = first.or(Some(reason)),
        }
    }
    Err(first.unwrap_or_else(|| failed("no place to ask")))
}

/// The manifest at `place`: as it is published, and as it reads.
async fn manifest_at(
    place: &str,
    key: &[u8; 65],
) -> Result<(String, ReleaseManifest), UpdateFailure> {
    let mut published = Vec::new();
    get(&ReleaseSource::manifest_url(place), |bytes| {
        if published.len() + bytes.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateFailure::InvalidManifest);
        }
        published.extend_from_slice(bytes);
        Ok(())
    })
    .await?;
    let manifest = ReleaseManifest::verified(&published, key)?;
    let published = String::from_utf8(published).map_err(|_| UpdateFailure::InvalidManifest)?;
    Ok((published, manifest))
}

/// A package of `release`, staged for the file at `path`: from the first of the release's
/// places that gives all of it, as the manifest says.
pub async fn download(
    release: &NewestRelease,
    package: &Package,
    path: &Path,
    mut progress: impl FnMut(u64),
) -> Result<Staged, UpdateFailure> {
    let mut first = None;
    for url in release.urls_of(package) {
        let mut staged = Staged::create(path, package)?;
        let fetched = get(&url, |bytes| {
            staged.write(bytes)?;
            progress(staged.written());
            Ok(())
        })
        .await;
        let reason = match fetched {
            Ok(()) if staged.is_the_package() => return Ok(staged),
            Ok(()) => UpdateFailure::Corrupt,
            Err(reason @ (UpdateFailure::Unreachable(_) | UpdateFailure::Corrupt)) => reason,
            Err(reason) => return Err(reason),
        };
        first = first.or(Some(reason));
    }
    Err(first.unwrap_or_else(|| failed("no place to ask")))
}

fn failed(what: impl Into<String>) -> UpdateFailure {
    UpdateFailure::Unreachable(what.into())
}

/// Parsed `https://` request target (`host`, `port`, `path`).
pub struct HttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl HttpsUrl {
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (v6, after) = bracketed.split_once(']')?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok()?,
                None if after.is_empty() => 443,
                None => return None,
            };
            (v6, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, port.parse().ok()?),
                None => (authority, 443),
            }
        };
        (!host.is_empty() && port > 0).then(|| Self {
            host: host.into(),
            port,
            path: path.into(),
        })
    }

    pub fn host_header(&self) -> String {
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            443 => formatted_host,
            port => format!("{formatted_host}:{port}"),
        }
    }

    /// Resolves an absolute or path-relative `Location` redirect header.
    pub fn redirected(&self, to: &str) -> Option<Self> {
        if !to.starts_with('/') {
            return Self::parse(to);
        }
        Some(Self {
            host: self.host.clone(),
            port: self.port,
            path: to.into(),
        })
    }
}

/// Lookup a response header case-insensitively.
pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

async fn get(
    url: &str,
    mut sink: impl FnMut(&[u8]) -> Result<(), UpdateFailure>,
) -> Result<(), UpdateFailure> {
    let mut at = HttpsUrl::parse(url).ok_or_else(|| failed("bad URL"))?;
    for _ in 0..=MAX_REDIRECTS {
        let connect = async {
            let tcp = TcpStream::connect((at.host.as_str(), at.port)).await?;
            let name = ServerName::try_from(at.host.clone()).map_err(io::Error::other)?;
            let tls = connector(b"http/1.1").connect(name, tcp).await?;
            let host = at.host_header();
            let head = format!(
                "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: telrio\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                at.path
            );
            HttpConn::send(tls, head.as_bytes(), &[]).await
        };
        let mut conn = timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| failed(format!("{}: timeout", at.host)))?
            .map_err(|e| failed(format!("{}: {e}", at.host)))?;
        let (status, headers) = conn.read_head().await?;
        match status {
            200 => return conn.read_body(&headers, u64::MAX, &mut sink).await,
            301 | 302 | 303 | 307 | 308 => {
                at = header_value(&headers, "location")
                    .and_then(|to| at.redirected(to))
                    .ok_or_else(|| failed("bad redirect"))?;
            }
            other => return Err(failed(format!("HTTP {other}"))),
        }
    }
    Err(failed("too many redirects"))
}

/// Single HTTP/1.1 response reader shared across release downloads (`GET`) and GSMA `ES9+` (`POST`).
pub struct HttpConn<S> {
    io: S,
    read: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> HttpConn<S> {
    pub async fn send(mut io: S, head: &[u8], body: &[u8]) -> io::Result<Self> {
        if body.is_empty() {
            io.write_all(head).await?;
        } else {
            let mut wire = Vec::with_capacity(head.len() + body.len());
            wire.extend_from_slice(head);
            wire.extend_from_slice(body);
            io.write_all(&wire).await?;
        }
        io.flush().await?;
        Ok(Self {
            io,
            read: Vec::new(),
        })
    }

    /// Reads the HTTP/1.x status code and response headers.
    pub async fn read_head(&mut self) -> Result<(u16, Vec<(String, String)>), UpdateFailure> {
        let status = self.line().await?;
        let status = status
            .strip_prefix("HTTP/1.")
            .and_then(|rest| rest.split(' ').nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| failed("bad HTTP"))?;
        let mut headers = Vec::new();
        for _ in 0..MAX_HEAD_LINES {
            let line = self.line().await?;
            let Some((name, value)) = line.split_once(':') else {
                return if line.is_empty() {
                    Ok((status, headers))
                } else {
                    Err(failed("bad HTTP"))
                };
            };
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        Err(failed("bad HTTP"))
    }

    /// Streams the response body (`chunked`, `Content-Length`, or EOF-delimited up to `max_bytes`).
    pub async fn read_body(
        &mut self,
        headers: &[(String, String)],
        max_bytes: u64,
        sink: &mut impl FnMut(&[u8]) -> Result<(), UpdateFailure>,
    ) -> Result<(), UpdateFailure> {
        if status_has_chunked(headers) {
            self.chunked(max_bytes, sink).await
        } else if let Some(length) = header_value(headers, "content-length") {
            let length: u64 = length.parse().map_err(|_| failed("bad HTTP"))?;
            if length > max_bytes {
                return Err(failed("response body exceeds limit"));
            }
            if length > 0 {
                self.exactly(length, sink).await?;
            }
            Ok(())
        } else {
            let passed = self.pass(max_bytes, sink).await?;
            if passed == max_bytes && (!self.read.is_empty() || self.more().await?) {
                return Err(failed("response body exceeds limit"));
            }
            Ok(())
        }
    }

    async fn more(&mut self) -> Result<bool, UpdateFailure> {
        let mut buf = [0u8; 16 * 1024];
        let n = timeout(READ_TIMEOUT, self.io.read(&mut buf))
            .await
            .map_err(|_| failed("timeout"))?
            .map_err(|e| failed(e.to_string()))?;
        self.read.extend_from_slice(&buf[..n]);
        Ok(n > 0)
    }

    async fn line(&mut self) -> Result<String, UpdateFailure> {
        loop {
            if let Some(end) = self.read.windows(2).position(|pair| pair == b"\r\n") {
                if end > MAX_LINE_BYTES {
                    return Err(failed("HTTP line exceeds limit"));
                }
                let line = String::from_utf8_lossy(&self.read[..end]).into_owned();
                self.read.drain(..end + 2);
                return Ok(line);
            }
            if self.read.len() > MAX_LINE_BYTES + 1 || !self.more().await? {
                return Err(failed("bad HTTP"));
            }
        }
    }

    async fn pass(
        &mut self,
        most: u64,
        sink: &mut impl FnMut(&[u8]) -> Result<(), UpdateFailure>,
    ) -> Result<u64, UpdateFailure> {
        let mut passed = 0;
        while passed < most {
            if self.read.is_empty() && !self.more().await? {
                break;
            }
            let take = (self.read.len() as u64).min(most - passed) as usize;
            sink(&self.read[..take])?;
            self.read.drain(..take);
            passed += take as u64;
        }
        Ok(passed)
    }

    async fn exactly(
        &mut self,
        length: u64,
        sink: &mut impl FnMut(&[u8]) -> Result<(), UpdateFailure>,
    ) -> Result<(), UpdateFailure> {
        match self.pass(length, sink).await? {
            passed if passed == length => Ok(()),
            _ => Err(failed("truncated")),
        }
    }

    async fn chunked(
        &mut self,
        mut remaining: u64,
        sink: &mut impl FnMut(&[u8]) -> Result<(), UpdateFailure>,
    ) -> Result<(), UpdateFailure> {
        loop {
            let line = self.line().await?;
            let length = line.split(';').next().unwrap_or_default().trim();
            let length = u64::from_str_radix(length, 16).map_err(|_| failed("bad HTTP"))?;
            if length == 0 {
                for _ in 0..MAX_HEAD_LINES {
                    let trailer = self.line().await?;
                    if trailer.is_empty() {
                        return Ok(());
                    }
                    if !trailer.contains(':') {
                        return Err(failed("bad HTTP trailer"));
                    }
                }
                return Err(failed("too many HTTP trailers"));
            }
            remaining = remaining.checked_sub(length).ok_or_else(|| failed("response body exceeds limit"))?;
            self.exactly(length, sink).await?;
            if !self.line().await?.is_empty() {
                return Err(failed("bad chunk terminator"));
            }
        }
    }
}

fn status_has_chunked(headers: &[(String, String)]) -> bool {
    header_value(headers, "transfer-encoding")
        .is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn all_body_framings_enforce_the_limit_before_delivering_bytes() {
        let cases: &[(&str, &[u8], bool)] = &[
            ("Content-Length: 3", b"abc", true),
            ("Content-Length: 4", b"abcd", false),
            ("Content-Length: 3", b"ab", false),
            ("Connection: close", b"abc", true),
            ("Connection: close", b"abcd", false),
            ("Transfer-Encoding: chunked", b"1;ext=test\r\na\r\n2\r\nbc\r\n0\r\nX-Test: ok\r\n\r\n", true),
            ("Transfer-Encoding: chunked", b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n", false),
            ("Transfer-Encoding: chunked", b"3\r\nabcX\r\n0\r\n\r\n", false),
            ("Transfer-Encoding: chunked", b"3\r\nabc\r\n0\r\n", false),
        ];
        for &(header, body, valid) in cases {
            let (mut server, client) = tokio::io::duplex(256);
            let head = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n");
            server.write_all(head.as_bytes()).await.unwrap();
            server.write_all(body).await.unwrap();
            drop(server);
            let mut conn = HttpConn { io: client, read: Vec::new() };
            let (_, headers) = conn.read_head().await.unwrap();
            let mut received = Vec::new();
            let status = conn.read_body(&headers, 3, &mut |part| {
                received.extend_from_slice(part);
                Ok(())
            }).await;
            assert_eq!(status.is_ok(), valid, "{header} {body:?}");
            assert!(received.len() <= 3);
            if valid {
                assert_eq!(received, b"abc");
            }
        }
    }

    #[test]
    fn a_url_is_taken_apart_and_a_redirect_followed_from_it() {
        let github = ReleaseSource::manifest_url(telrio_proto::release::PUBLISHED_AT[0]);
        let at = HttpsUrl::parse(&github).unwrap();
        assert_eq!((at.host.as_str(), at.port), ("github.com", 443));
        assert_eq!(at.path, "/xinvexo/telrio/releases/latest/download/manifest.json");
        let bare = HttpsUrl::parse("https://localhost:8443").unwrap();
        assert_eq!(
            (bare.host.as_str(), bare.port, bare.path.as_str()),
            ("localhost", 8443, "/")
        );
        let v6 = HttpsUrl::parse("https://[::1]:9443/gsma/rsp2/es9plus/initiateAuthentication").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 9443));
        for not_https in [
            "http://github.com/x",
            "github.com/x",
            "https://",
            "https://:443/x",
            "https://host:0/x",
            "https://host:port/x",
        ] {
            assert!(HttpsUrl::parse(not_https).is_none(), "{not_https}");
        }

        let same_server = at
            .redirected("/xinvexo/telrio/releases/download/v0.2.0/manifest.json")
            .unwrap();
        assert_eq!((same_server.host.as_str(), same_server.port), ("github.com", 443));
        assert_eq!(
            same_server.path,
            "/xinvexo/telrio/releases/download/v0.2.0/manifest.json"
        );
        let elsewhere = at
            .redirected("https://release-assets.githubusercontent.com/asset/1?sig=2")
            .unwrap();
        assert_eq!(elsewhere.host, "release-assets.githubusercontent.com");
        assert_eq!(elsewhere.path, "/asset/1?sig=2");
        assert!(at
            .redirected("http://release-assets.githubusercontent.com/asset/1")
            .is_none());
    }
}
