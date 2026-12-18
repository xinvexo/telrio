//! Releases, read where they are published: HTTPS `GET`s, as far as a release's manifest and
//! its packages ask for them. One request to a connection, redirects followed, and the body
//! passed on as it arrives, in whichever of HTTP/1.1's three ways it is sent.
//!
//! A release is published at more than one place. Each is asked in turn until one gives what
//! was asked for, and what kept the first from it is what is said when none does.

use std::io;
use std::path::Path;
use std::time::Duration;

use rustls::pki_types::ServerName;
use telrio_proto::release::{
    NewestRelease, Package, ReleaseManifest, ReleaseSource, Staged, UpdateFailure, MAX_MANIFEST_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

use crate::connector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a server may send nothing.
const READ_TIMEOUT: Duration = Duration::from_secs(20);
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
                return Ok(NewestRelease { published, manifest, at });
            }
            Err(reason) => first = first.or(Some(reason)),
        }
    }
    Err(first.unwrap_or_else(|| failed("no place to ask")))
}

/// The manifest at `place`: as it is published, and as it reads.
async fn manifest_at(place: &str, key: &[u8; 65]) -> Result<(String, ReleaseManifest), UpdateFailure> {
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
/// places that gives all of it, as the manifest says. It is begun anew at each place, and
/// told to `progress` as it grows. What stands in its way at this end (no room for it, no
/// permission to write it) is no better at another place, and ends it.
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

/// What went wrong on the way, in a few words that are the same in every language: they
/// go beside the user's own words for it, for whoever looks into it.
fn failed(what: impl Into<String>) -> UpdateFailure {
    UpdateFailure::Unreachable(what.into())
}

/// Where a request goes: an `https` URL, taken apart.
struct Location {
    host: String,
    port: u16,
    path: String,
}

impl Location {
    fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (authority, 443),
        };
        (!host.is_empty()).then(|| Self {
            host: host.into(),
            port,
            path: path.into(),
        })
    }

    /// Where a redirect leads from here: another URL, or another path of this server.
    fn redirected(&self, to: &str) -> Option<Self> {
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

async fn get(url: &str, mut sink: impl FnMut(&[u8]) -> Result<(), UpdateFailure>) -> Result<(), UpdateFailure> {
    let mut at = Location::parse(url).ok_or_else(|| failed("bad URL"))?;
    for _ in 0..=MAX_REDIRECTS {
        let mut conn = Conn::open(&at).await?;
        let (status, headers) = conn.head().await?;
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        match status {
            200 => {
                return if header("transfer-encoding").is_some_and(|coding| coding.eq_ignore_ascii_case("chunked")) {
                    conn.chunked(&mut sink).await
                } else if let Some(length) = header("content-length") {
                    let length = length.parse().map_err(|_| failed("bad HTTP"))?;
                    conn.exactly(length, &mut sink).await
                } else {
                    conn.pass(u64::MAX, &mut sink).await.map(drop)
                };
            }
            301 | 302 | 303 | 307 | 308 => {
                at = header("location")
                    .and_then(|to| at.redirected(to))
                    .ok_or_else(|| failed("bad redirect"))?;
            }
            other => return Err(failed(format!("HTTP {other}"))),
        }
    }
    Err(failed("too many redirects"))
}

/// A connection with its request sent, and what has been read of the answer and not yet used.
struct Conn {
    tls: TlsStream<TcpStream>,
    read: Vec<u8>,
}

impl Conn {
    async fn open(at: &Location) -> Result<Self, UpdateFailure> {
        let connect = async {
            let tcp = TcpStream::connect((at.host.as_str(), at.port)).await?;
            let name = ServerName::try_from(at.host.clone()).map_err(io::Error::other)?;
            let mut tls = connector(b"http/1.1").connect(name, tcp).await?;
            let host = match at.port {
                443 => at.host.clone(),
                port => format!("{}:{port}", at.host),
            };
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: telrio\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                at.path
            );
            tls.write_all(request.as_bytes()).await?;
            tls.flush().await?;
            io::Result::Ok(tls)
        };
        let tls = timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| failed(format!("{}: timeout", at.host)))?
            .map_err(|e| failed(format!("{}: {e}", at.host)))?;
        Ok(Self { tls, read: Vec::new() })
    }

    /// Read more of what the server sends; `false` at its end.
    async fn more(&mut self) -> Result<bool, UpdateFailure> {
        let mut buf = [0u8; 16 * 1024];
        let n = timeout(READ_TIMEOUT, self.tls.read(&mut buf))
            .await
            .map_err(|_| failed("timeout"))?
            .map_err(|e| failed(e.to_string()))?;
        self.read.extend_from_slice(&buf[..n]);
        Ok(n > 0)
    }

    /// The next line, without its end.
    async fn line(&mut self) -> Result<String, UpdateFailure> {
        loop {
            if let Some(end) = self.read.windows(2).position(|pair| pair == b"\r\n") {
                let line = String::from_utf8_lossy(&self.read[..end]).into_owned();
                self.read.drain(..end + 2);
                return Ok(line);
            }
            if self.read.len() > MAX_LINE_BYTES || !self.more().await? {
                return Err(failed("bad HTTP"));
            }
        }
    }

    /// The answer's status and its headers.
    async fn head(&mut self) -> Result<(u16, Vec<(String, String)>), UpdateFailure> {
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
                return if line.is_empty() { Ok((status, headers)) } else { Err(failed("bad HTTP")) };
            };
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        Err(failed("bad HTTP"))
    }

    /// Pass on up to `most` bytes of what comes next, as they arrive: how many there were.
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

    /// A body sent in chunks: each after a line with its length, up to the one of no length.
    async fn chunked(&mut self, sink: &mut impl FnMut(&[u8]) -> Result<(), UpdateFailure>) -> Result<(), UpdateFailure> {
        loop {
            let line = self.line().await?;
            let length = line.split(';').next().unwrap_or_default().trim();
            let length = u64::from_str_radix(length, 16).map_err(|_| failed("bad HTTP"))?;
            if length == 0 {
                return Ok(());
            }
            self.exactly(length, sink).await?;
            self.line().await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_taken_apart_and_a_redirect_followed_from_it() {
        let github = ReleaseSource::manifest_url(telrio_proto::release::PUBLISHED_AT[0]);
        let at = Location::parse(&github).unwrap();
        assert_eq!((at.host.as_str(), at.port), ("github.com", 443));
        assert_eq!(at.path, "/xinvexo/telrio/releases/latest/download/manifest.json");
        let bare = Location::parse("https://localhost:8443").unwrap();
        assert_eq!((bare.host.as_str(), bare.port, bare.path.as_str()), ("localhost", 8443, "/"));
        for not_https in ["http://github.com/x", "github.com/x", "https://", "https://:443/x", "https://host:port/x"] {
            assert!(Location::parse(not_https).is_none(), "{not_https}");
        }

        let same_server = at.redirected("/xinvexo/telrio/releases/download/v0.2.0/manifest.json").unwrap();
        assert_eq!((same_server.host.as_str(), same_server.port), ("github.com", 443));
        assert_eq!(same_server.path, "/xinvexo/telrio/releases/download/v0.2.0/manifest.json");
        let elsewhere = at.redirected("https://release-assets.githubusercontent.com/asset/1?sig=2").unwrap();
        assert_eq!(elsewhere.host, "release-assets.githubusercontent.com");
        assert_eq!(elsewhere.path, "/asset/1?sig=2");
        assert!(at.redirected("http://release-assets.githubusercontent.com/asset/1").is_none());
    }
}
