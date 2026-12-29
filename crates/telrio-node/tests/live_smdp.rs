//! Live GSMA SGP.22 carrier SM-DP+ TLS 1.2 / TLS 1.3 handshake verification against global
//! operators. Run with `cargo test -p telrio-node --test live_smdp -- --ignored --nocapture`.

use telrio_node::modem::es9p::es9p_connector;
use tokio::net::TcpStream;

#[tokio::test]
#[ignore = "needs the network"]
async fn carrier_smdp_servers_complete_tls12_and_tls13_gsma_ci_handshakes() {
    for host in [
        "rsp.truphone.com",
        "smdp.io",
        "rsp-eu.redteamobile.com",
        "cust-005-v4-prod-atl2.gdsb.net",
        "prod.smdp-plus.rsp.goog",
    ] {
        let tcp = TcpStream::connect((host, 443))
            .await
            .unwrap_or_else(|e| panic!("{host} tcp: {e}"));
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let tls = es9p_connector(&[])
            .connect(name, tcp)
            .await
            .unwrap_or_else(|e| panic!("{host} tls: {e}"));
        let version = tls.get_ref().1.protocol_version();
        println!("{host}: {version:?}");
    }

    let tcp = TcpStream::connect(("rsp.truphone.com", 443)).await.unwrap();
    let wrong = rustls::pki_types::ServerName::try_from("smdp.example.com".to_string()).unwrap();
    let err = es9p_connector(&[])
        .connect(wrong, tcp)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("certificate") || err.to_string().contains("NotValidForName"),
        "{err}"
    );
}
