mod common;

use std::{sync::atomic::Ordering, time::Duration};

use common::*;
use ipc::{BindAddress, IpcConfig};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Error as WsError, http::StatusCode};

/// T1 — TCP bind is loopback and `local_addr` reports the real port.
#[tokio::test]
async fn t1_bind_tcp_loopback() {
    let server = start(IpcConfig {
        bind: BindAddress::TcpLoopback(0),
        ..base_config()
    })
    .await;
    assert!(matches!(server.bind, BindAddress::TcpLoopback(port) if port > 0));

    let mut ws = authed_client(&server).await;
    send_rpc(&mut ws, "ping", Value::Null).await;
    let text = recv_text(&mut ws).await.expect("response");
    assert_eq!(
        serde_json::from_str::<Value>(&text).expect("json")["result"],
        "pong"
    );
    server.shutdown.shutdown();
}

/// T2 — Unix socket file is created, is a socket, and accepts a connection.
#[cfg(unix)]
#[tokio::test]
async fn t2_bind_unix_socket() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let dir = temp_dir("t2");
    let path = dir.join("ark.sock");
    let server = start(IpcConfig {
        bind: BindAddress::UnixSocket(path.clone()),
        ..base_config()
    })
    .await;

    let metadata = std::fs::symlink_metadata(&path).expect("socket file exists");
    assert!(metadata.file_type().is_socket());
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o600,
        "socket is not world-accessible"
    );

    // Origin/Host validation is skipped for Unix sockets: even a bogus Origin
    // must be accepted (the token is the gate here).
    let mut ws = connect_unix(&path, Some("https://evil.example"))
        .await
        .expect("connect over unix socket");
    send_auth(&mut ws, &server.token).await;
    send_rpc(&mut ws, "ping", Value::Null).await;
    let text = recv_text(&mut ws).await.expect("response");
    assert_eq!(
        serde_json::from_str::<Value>(&text).expect("json")["result"],
        "pong"
    );

    server.shutdown.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), server.run).await;
    let _ = std::fs::remove_dir(&dir);
}

/// T8 — forbidden Origin is rejected at the WebSocket handshake.
#[tokio::test]
async fn t8_forbidden_origin_handshake_rejected() {
    let mut config = base_config();
    config.allowed_origins = vec![ALLOWED_ORIGIN.to_owned()];
    let server = start(config).await;

    for bad_origin in [
        "https://evil.example",
        "http://localhost:1420.evil.example",
        "null",
    ] {
        let err = connect_tcp(server.port(), Some(bad_origin), None)
            .await
            .expect_err("handshake must be rejected");
        match err {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::FORBIDDEN),
            other => panic!("expected HTTP 403, got {other:?}"),
        }
    }
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);
    server.shutdown.shutdown();
}

/// T9 — allowed Origin is accepted and the session works end-to-end.
#[tokio::test]
async fn t9_allowed_origin_handshake_accepted() {
    let mut config = base_config();
    config.allowed_origins = vec![ALLOWED_ORIGIN.to_owned(), "file://".to_owned()];
    let server = start(config).await;

    for origin in [ALLOWED_ORIGIN, "file:///opt/ark/ui/index.html"] {
        let mut ws = connect_tcp(server.port(), Some(origin), None)
            .await
            .expect("handshake accepted");
        send_auth(&mut ws, &server.token).await;
        send_rpc(&mut ws, "ping", Value::Null).await;
        let text = recv_text(&mut ws).await.expect("response");
        assert_eq!(
            serde_json::from_str::<Value>(&text).expect("json")["result"],
            "pong"
        );
    }
    server.shutdown.shutdown();
}

/// Host must be exactly the loopback address with the bound port.
#[tokio::test]
async fn tcp_host_validation() {
    let server = start(base_config()).await;
    let err = connect_tcp(server.port(), None, Some("evil.example"))
        .await
        .expect_err("bad Host must be rejected");
    assert!(matches!(err, WsError::Http(_)), "got {err:?}");

    let localhost = format!("localhost:{}", server.port());
    let mut ws = connect_tcp(server.port(), None, Some(&localhost))
        .await
        .expect("localhost Host accepted");
    send_auth(&mut ws, &server.token).await;
    send_rpc(&mut ws, "ping", Value::Null).await;
    assert!(recv_text(&mut ws).await.is_some());
    server.shutdown.shutdown();
}

/// T10 — a message larger than `max_message_bytes` is closed with 1009.
#[tokio::test]
async fn t10_message_larger_than_limit_is_closed() {
    let mut config = base_config();
    config.max_message_bytes = 1024;
    let server = start(config).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, "echo", json!({"blob": "A".repeat(4096)})).await;
    assert_eq!(
        recv_close_reason(&mut ws).await.as_deref(),
        Some("message too large")
    );
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);
    server.shutdown.shutdown();
}

/// T11 — no incoming frame for `idle_timeout_secs` closes the connection.
#[tokio::test]
async fn t11_idle_timeout_closes_connection() {
    let mut config = base_config();
    config.idle_timeout_secs = 1;
    let server = start(config).await;
    let mut ws = authed_client(&server).await;

    assert_eq!(
        recv_close_reason(&mut ws).await.as_deref(),
        Some("idle timeout")
    );
    server.shutdown.shutdown();
}

/// T14 — two concurrent sessions both work and get separate audit session ids.
#[tokio::test]
async fn t14_two_concurrent_sessions_have_separate_ids() {
    let server = start(base_config()).await;
    let mut first = authed_client(&server).await;
    let mut second = authed_client(&server).await;

    send_rpc(&mut first, "echo", json!({"n": 1})).await;
    send_rpc(&mut second, "echo", json!({"n": 2})).await;
    let first_text = recv_text(&mut first).await.expect("first response");
    let second_text = recv_text(&mut second).await.expect("second response");
    assert_eq!(
        serde_json::from_str::<Value>(&first_text).expect("json")["result"],
        json!({"n": 1})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&second_text).expect("json")["result"],
        json!({"n": 2})
    );

    let events = server.events();
    let echo_events: Vec<_> = events.iter().filter(|e| e.method == "echo").collect();
    assert_eq!(echo_events.len(), 2);
    assert_ne!(echo_events[0].session_id, echo_events[1].session_id);
    assert!(echo_events.iter().all(|e| e.session_id.len() == 32));
    server.shutdown.shutdown();
}

/// T15 — shutdown stops accepting and closes existing connections.
#[tokio::test]
async fn t15_shutdown_handle_stops_server_and_closes_sessions() {
    let server = start(base_config()).await;
    let port = server.port();
    let mut ws = authed_client(&server).await;

    server.shutdown.shutdown();
    assert_eq!(
        recv_close_reason(&mut ws).await.as_deref(),
        Some("server shutdown")
    );

    let outcome = tokio::time::timeout(Duration::from_secs(5), server.run)
        .await
        .expect("run() returned")
        .expect("run task joined");
    assert!(outcome.is_ok(), "run returned {outcome:?}");

    // Listener is gone: a new TCP connection must fail.
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "server still accepts connections"
    );
}
