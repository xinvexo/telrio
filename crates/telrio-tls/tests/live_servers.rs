//! The provider against servers on the Internet. Run with `cargo test -p telrio-tls -- --ignored`.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn handshake(host: &str, alpn: &[u8]) -> Result<(String, Option<Vec<u8>>), String> {
    handshake_as(host, host, alpn).await
}

/// Connect to `host` and expect it to be `name`.
async fn handshake_as(host: &str, name: &str, alpn: &[u8]) -> Result<(String, Option<Vec<u8>>), String> {
    let tcp = TcpStream::connect((host, 443)).await.map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    let mut tls = telrio_tls::connector(alpn).connect(name, tcp).await.map_err(|e| e.to_string())?;
    let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let mut first_line = String::new();
    if alpn == b"http/1.1" {
        // Application data in both directions, not just the handshake.
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut answer = vec![0u8; 256];
        let n = tls.read(&mut answer).await.map_err(|e| e.to_string())?;
        first_line = String::from_utf8_lossy(&answer[..n]).lines().next().unwrap_or("").to_string();
    }
    Ok((first_line, negotiated))
}

#[tokio::test]
#[ignore = "needs the network"]
async fn apple_push_and_public_web_servers_complete_a_handshake() {
    // Apple's push service, both environments, as the hub connects to it.
    for host in ["api.push.apple.com", "api.sandbox.push.apple.com"] {
        let (_, alpn) = handshake(host, b"h2").await.unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]), "{host}");
    }
    // Web servers with certificates of different kinds (RSA and ECDSA, different authorities).
    for host in ["www.cloudflare.com", "www.apple.com", "github.com", "www.microsoft.com", "letsencrypt.org"] {
        let (line, _) = handshake(host, b"http/1.1").await.unwrap_or_else(|e| panic!("{host}: {e}"));
        assert!(line.starts_with("HTTP/1.1 "), "{host}: {line}");
        println!("{host}: {line}");
    }
    // A server that is not the one asked for is turned away by its certificate.
    let refused = handshake_as("github.com", "www.apple.com", b"http/1.1").await.unwrap_err();
    assert!(refused.contains("certificate"), "{refused}");
    println!("github.com posing as www.apple.com: {refused}");
}

/// Each place the releases are published at is asked for the newest one by itself, and gives
/// it: the manifest, and a package of it that is what the manifest says.
#[tokio::test]
#[ignore = "needs the network"]
async fn the_newest_release_is_read_at_each_place_it_is_published_at() {
    use telrio_proto::release::ReleaseSource;

    let telrio = ReleaseSource::telrio();
    let dir = std::env::temp_dir().join(format!("telrio-live-release-{}", telrio_proto::random_nonzero_u64()));
    for place in &telrio.at {
        let only = ReleaseSource { at: vec![place.clone()], key: telrio.key };
        let newest = telrio_tls::https::latest_release(&only).await.unwrap_or_else(|e| panic!("{place}: {e:?}"));
        let (target, package) = newest.manifest.packages.iter().min_by_key(|(_, package)| package.size).unwrap();
        let path = dir.join(&package.file);
        let fetched = telrio_tls::https::download(&newest, package, &path, |_| {}).await;
        fetched.and_then(|staged| staged.commit()).unwrap_or_else(|e| panic!("{place}: {target}: {e:?}"));
        assert!(package.is_at(&path), "{place}: {target}");
        println!("{place}: release {}, {} packages; {target}: {} bytes", newest.manifest.version, newest.manifest.packages.len(), package.size);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
