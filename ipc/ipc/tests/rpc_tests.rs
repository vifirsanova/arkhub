mod common;

use std::sync::atomic::Ordering;

use common::*;
use ipc::{AuditStatus, error_codes};
use serde_json::{Value, json};

/// T6 — valid token + allowed method reaches the handler, response is `ok`.
#[tokio::test]
async fn t6_valid_token_and_allowed_method() {
    let server = start(base_config()).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, "echo", json!({"x": 1})).await;
    let text = recv_text(&mut ws).await.expect("json-rpc response");
    let response: Value = serde_json::from_str(&text).expect("valid json");
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    assert_eq!(response["result"], json!({"x": 1}));
    assert!(response.get("error").is_none());
    assert_eq!(server.calls.load(Ordering::SeqCst), 1);

    let events = server.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].method, "echo");
    assert_eq!(events[0].status, AuditStatus::Ok);
    assert_eq!(events[0].error_code, None);
    assert!(!events[0].session_id.is_empty());
    server.shutdown.shutdown();
}

/// T7 — method outside the allowlist is rejected before the handler runs.
#[tokio::test]
async fn t7_disallowed_method_never_reaches_handler() {
    let server = start(base_config()).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, "sign_document", json!({"doc": "top-secret"})).await;
    let text = recv_text(&mut ws).await.expect("json-rpc response");
    let response: Value = serde_json::from_str(&text).expect("valid json");
    assert_eq!(response["error"]["code"], error_codes::METHOD_NOT_ALLOWED);
    assert_eq!(response["error"]["message"], "method not allowed");
    assert!(!text.contains("top-secret"));
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);

    let events = server.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].method, "sign_document");
    assert_eq!(events[0].status, AuditStatus::Error);
    assert_eq!(events[0].error_code, Some(error_codes::METHOD_NOT_ALLOWED));
    server.shutdown.shutdown();
}

/// T12 — malformed JSON-RPC gets an InvalidJsonRpc error response.
#[tokio::test]
async fn t12_invalid_json_rpc_returns_error_response() {
    let server = start(base_config()).await;
    let mut ws = authed_client(&server).await;

    let malformed = [
        "not json",
        "{}",
        "[]",
        "null",
        r#"{"jsonrpc":"1.0","id":1,"method":"echo"}"#,
        r#"{"jsonrpc":"2.0","method":"echo"}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"echo"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":""}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":42}"#,
    ];
    for frame in malformed {
        send_text(&mut ws, frame).await;
        let text = recv_text(&mut ws).await.expect("error response");
        let response: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(
            response["error"]["code"],
            error_codes::INVALID_JSON_RPC,
            "frame: {frame}"
        );
        assert_eq!(response["error"]["message"], "invalid json-rpc");
        assert_eq!(response["id"], Value::Null);
    }
    assert_eq!(server.calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.events().len(), malformed.len());
    assert!(
        server
            .events()
            .iter()
            .all(|event| event.status == AuditStatus::Error)
    );

    // The connection is still usable after malformed input (no panics).
    send_rpc(&mut ws, "ping", Value::Null).await;
    let text = recv_text(&mut ws).await.expect("response");
    assert_eq!(
        serde_json::from_str::<Value>(&text).expect("json")["result"],
        "pong"
    );
    server.shutdown.shutdown();
}

/// T13 — handler errors become a sanitized JSON-RPC error + audit `error`.
#[tokio::test]
async fn t13_handler_error_is_sanitized_and_audited() {
    let server = start(base_config()).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, "fail", json!({"secret": "SECRET_PARAM_VALUE"})).await;
    let text = recv_text(&mut ws).await.expect("error response");
    let response: Value = serde_json::from_str(&text).expect("valid json");
    assert_eq!(response["error"]["code"], error_codes::HANDLER_ERROR);
    assert_eq!(response["error"]["message"], "handler error");
    assert!(!text.contains(SECRET_HANDLER_DETAIL));
    assert!(!text.contains("SECRET_PARAM_VALUE"));

    let events = server.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].status, AuditStatus::Error);
    assert_eq!(events[0].error_code, Some(error_codes::HANDLER_ERROR));
    assert_eq!(events[0].method, "fail");
    let rendered = format!("{events:?}");
    assert!(!rendered.contains(SECRET_HANDLER_DETAIL));
    assert!(!rendered.contains("SECRET_PARAM_VALUE"));
    assert!(!rendered.contains(&server.token));
    server.shutdown.shutdown();
}
