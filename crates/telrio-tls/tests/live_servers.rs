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

/// GitHub is asked for the newest release: it answers with the manifest, or that nothing is
/// published there, and either way in HTTP that is read to its end.
#[tokio::test]
#[ignore = "needs the network"]
async fn the_newest_release_is_asked_for_where_it_is_published() {
    use telrio_proto::release::{ReleaseSource, UpdateFailure};

    match telrio_tls::https::latest_release(&ReleaseSource::github()).await {
        Ok((_, manifest)) => println!("release {}: {} packages", manifest.version, manifest.packages.len()),
        Err(UpdateFailure::Unreachable(answer)) if answer == "HTTP 404" => println!("nothing is published"),
        Err(other) => panic!("{other:?}"),
    }
}
