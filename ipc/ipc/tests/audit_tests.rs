mod common;

use common::*;
use ipc::AuditStatus;
use serde_json::{Value, json};

/// Audit lines carry only metadata: no token, no params, no handler text.
#[tokio::test]
async fn audit_records_contain_only_metadata() {
    let server = start(base_config()).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, "echo", json!({"token": "SECRET_PARAM_VALUE"})).await;
    let _ = recv_text(&mut ws).await;
    send_rpc(&mut ws, "fail", Value::Null).await;
    let _ = recv_text(&mut ws).await;
    send_text(&mut ws, "not json at all").await;
    let _ = recv_text(&mut ws).await;

    let events = server.events();
    assert_eq!(events.len(), 3);
    for event in &events {
        let rendered = format!("{event:?}");
        assert!(!rendered.contains(&server.token));
        assert!(!rendered.contains("SECRET_PARAM_VALUE"));
        assert!(!rendered.contains(SECRET_HANDLER_DETAIL));
        assert!(!rendered.contains("not json at all"));
        assert!(event.timestamp > 0);
        assert_eq!(event.session_id.len(), 32);
    }
    assert_eq!(events[0].status, AuditStatus::Ok);
    assert_eq!(events[0].error_code, None);
    assert_eq!(events[1].status, AuditStatus::Error);
    assert_eq!(events[2].status, AuditStatus::Error);
    assert_eq!(events[2].method, "<invalid>");
    server.shutdown.shutdown();
}

/// Client-controlled method names cannot forge new audit log lines.
#[tokio::test]
async fn audit_method_names_are_sanitized_and_bounded() {
    let mut config = base_config();
    let forged = "bad\nmethod\r";
    config.allowed_methods.push(forged.to_owned());
    let server = start(config).await;
    let mut ws = authed_client(&server).await;

    send_rpc(&mut ws, forged, Value::Null).await;
    let _ = recv_text(&mut ws).await;
    let events = server.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].method, "bad_method_");
    assert!(!events[0].method.contains('\n'));
    server.shutdown.shutdown();
}
