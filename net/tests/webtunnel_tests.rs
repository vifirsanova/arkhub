mod common;

use net::{PeerId, Transport, WebTunnelTransport};
use std::env;

/// T10 is a real-connection manual test.
///
/// Start a local WSS server with a self-signed certificate, then run:
///
/// ```text
/// NET_WEBTUNNEL_WSS_URL=wss://127.0.0.1:8443 \
///   cargo test --test webtunnel_tests -- --ignored
/// ```
///
/// `examples/cli.rs` also exposes the same mode as
/// `net webtunnel-tls-verify-off --url wss://...`. It is ignored because the
/// crate's automated tests must not require a real TLS listener or fake a
/// successful connection.
#[ignore = "manual: requires NET_WEBTUNNEL_WSS_URL and a local WSS server with a self-signed certificate"]
#[tokio::test]
async fn t10_webtunnel_tls_verify_off_connection_attempt_allowed() {
    let url = env::var("NET_WEBTUNNEL_WSS_URL")
        .expect("manual T10 requires NET_WEBTUNNEL_WSS_URL");
    let mut config = common::config(3, 60);
    config.web_tunnel.servers = vec![url];
    config.web_tunnel.tls_verify = false;
    config.web_tunnel.max_connections = 1;

    let mut backend = WebTunnelTransport::new(config).unwrap();
    let stream = backend
        .connect(PeerId::new("manual-peer"))
        .await
        .expect("manual WSS server must accept a connection with TLS verification disabled");
    backend
        .send(b"probe")
        .await
        .expect("connected WSS stream should accept a binary chunk");
    stream.close().await;
}
