mod common;

use std::sync::{Arc, atomic::Ordering};

use common::*;
use futures_util::SinkExt;
use ipc::{BindAddress, Handler, IpcConfig, IpcServer, Zeroizing};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

fn noop_handler() -> Arc<dyn Handler> {
    Arc::new(|_method: &str, _params: Value| Ok(Value::Null))
}

/// T3 — token file is created with 0600 (Unix only, per task spec).
#[cfg(unix)]
#[tokio::test]
async fn t3_token_file_created_with_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("t3");
    let path = dir.join("ark.token");
    let config = IpcConfig {
        bind: BindAddress::TcpLoopback(0),
        token_file: Some(path.clone()),
        ..base_config()
    };
    let server = IpcServer::bind(config, noop_handler()).await.expect("bind");

    let metadata = std::fs::metadata(&path).expect("token file exists");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let contents = std::fs::read_to_string(&path).expect("read token file");
    assert_eq!(contents.trim().len(), 64, "hex-encoded 32-byte token");
    assert_eq!(contents.trim(), server.token_hex().as_str());
    assert!(contents.trim().chars().all(|c| c.is_ascii_hexdigit()));

    server.shutdown_handle().shutdown();
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}

/// T4 — connecting and sending an RPC instead of the auth frame is closed.
#[tokio::test]
async fn t4_connect_without_auth_is_closed_unauthorized() {
    let server = start(base_config()).await;
    let mut ws = connect_tcp(server.port(), None, None)
        .await
        .expect("connect");

    send_rpc(&mut ws, "echo", json!({"x": 1})).await;
    assert_eq!(
        recv_close_reason(&mut ws).await.as_deref(),
        Some("unauthorized")
    );
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);
    assert!(server.events().is_empty(), "no RPC call was dispatched");
    server.shutdown.shutdown();
}

/// T4b — no first frame at all: auth timeout also closes as Unauthorized.
#[tokio::test]
async fn t4b_missing_auth_frame_times_out_as_unauthorized() {
    let mut config = base_config();
    config.idle_timeout_secs = 1;
    let server = start(config).await;
    let mut ws = connect_tcp(server.port(), None, None)
        .await
        .expect("connect");

    assert_eq!(
        recv_close_reason(&mut ws).await.as_deref(),
        Some("unauthorized")
    );
    server.shutdown.shutdown();
}

/// T5 — wrong / malformed / padded auth payloads are rejected.
#[tokio::test]
async fn t5_wrong_token_is_closed_unauthorized() {
    let server = start(base_config()).await;

    for bad_payload in [
        json!({"auth": "00".repeat(32)}),
        json!({"auth": "not-hex"}),
        json!({"auth": ""}),
        json!({"auth": "00".repeat(32), "extra": 1}),
        json!({"token": server.token}),
        Value::Null,
    ] {
        let mut ws = connect_tcp(server.port(), None, None)
            .await
            .expect("connect");
        ws.send(Message::text(bad_payload.to_string()))
            .await
            .expect("send auth frame");
        assert_eq!(
            recv_close_reason(&mut ws).await.as_deref(),
            Some("unauthorized"),
            "payload: {bad_payload}"
        );
    }
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);
    server.shutdown.shutdown();
}

#[test]
fn config_debug_redacts_supplied_token() {
    let config = IpcConfig {
        token: Some(Zeroizing::new([0x01u8; 32])),
        ..base_config()
    };
    let rendered = format!("{config:?}");
    assert!(rendered.contains("REDACTED"));
    assert!(!rendered.contains("01010101"));
}

#[test]
fn generated_tokens_are_32_bytes_of_hex() {
    // The public token accessor is exercised through a bound server in the
    // other tests; here we verify the pure hex helpers used for comparison.
    let bytes = [0xABu8; 32];
    let hex = ipc::encode_hex(&bytes);
    assert_eq!(hex.len(), 64);
    assert_eq!(ipc::decode_hex_32(&hex), Some(bytes));
    assert!(ipc::constant_time_eq(&bytes, &bytes));
    assert!(!ipc::constant_time_eq(&bytes, &[0u8; 32]));
}
