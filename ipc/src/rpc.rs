//! JSON-RPC 2.0 parsing, method allowlist, and dispatch.
//!
//! The allowlist is checked **before** the [`Handler`] is invoked. Error
//! responses use fixed, static messages: a handler's `IpcError::HandlerError`
//! text is never echoed back to the client and never written to the audit sink.

use std::{collections::HashSet, sync::Arc};

use serde_json::{Value, json};

use crate::{Handler, IpcError, audit::AuditEvent, error_codes};

/// A parsed JSON-RPC 2.0 request.
#[derive(Debug, Clone)]
pub struct RpcRequest {
    /// Client-supplied id, echoed in the response.
    pub id: Value,
    /// Method name.
    pub method: String,
    /// Params or `Value::Null` when omitted.
    pub params: Value,
}

/// What [`Dispatcher::dispatch`] produced.
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    /// Serialized JSON-RPC response frame (success or error object).
    pub response: String,
    /// The audit record the server must emit for this call.
    pub event: AuditEvent,
}

/// Validates requests, enforces the allowlist, and calls the application handler.
pub struct Dispatcher {
    allowlist: Arc<HashSet<String>>,
    handler: Arc<dyn Handler>,
}

impl Dispatcher {
    /// Build a dispatcher from the configured method list.
    pub fn new(allowed_methods: &[String], handler: Arc<dyn Handler>) -> Self {
        Self {
            allowlist: Arc::new(allowed_methods.iter().cloned().collect()),
            handler,
        }
    }

    /// Whether `method` may be dispatched.
    pub fn is_allowed(&self, method: &str) -> bool {
        self.allowlist.contains(method)
    }

    /// Parse one text frame, dispatch it if allowed, and build response + audit.
    ///
    /// This function never panics on malformed input: every parse path returns a
    /// JSON-RPC `-32600` error response instead.
    pub fn dispatch(&self, text: &str, session_id: &str) -> DispatchOutcome {
        let request = match parse_request(text) {
            Ok(request) => request,
            Err(err) => {
                return DispatchOutcome {
                    response: error_response(Value::Null, &err),
                    event: AuditEvent::rpc(session_id, "<invalid>", Err(&err)),
                };
            }
        };

        if !self.is_allowed(&request.method) {
            let err = IpcError::MethodNotAllowed(request.method.clone());
            return DispatchOutcome {
                response: error_response(request.id.clone(), &err),
                event: AuditEvent::rpc(session_id, &request.method, Err(&err)),
            };
        }

        match self.handler.handle(&request.method, request.params) {
            Ok(result) => DispatchOutcome {
                response: success_response(request.id.clone(), result),
                event: AuditEvent::rpc(session_id, &request.method, Ok(())),
            },
            Err(err) => DispatchOutcome {
                response: error_response(request.id.clone(), &err),
                event: AuditEvent::rpc(session_id, &request.method, Err(&err)),
            },
        }
    }
}

/// Parse and shape-check a JSON-RPC 2.0 request.
pub fn parse_request(text: &str) -> Result<RpcRequest, IpcError> {
    let value: Value = serde_json::from_str(text).map_err(|_| IpcError::InvalidJsonRpc)?;
    let object = value.as_object().ok_or(IpcError::InvalidJsonRpc)?;
    if object
        .get("jsonrpc")
        .and_then(Value::as_str)
        .map(|v| v != "2.0")
        .unwrap_or(true)
    {
        return Err(IpcError::InvalidJsonRpc);
    }
    let id = object.get("id").cloned().ok_or(IpcError::InvalidJsonRpc)?;
    if !matches!(id, Value::String(_) | Value::Number(_) | Value::Null) {
        return Err(IpcError::InvalidJsonRpc);
    }
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or(IpcError::InvalidJsonRpc)?
        .to_owned();
    if method.is_empty() || method.len() > 256 {
        return Err(IpcError::InvalidJsonRpc);
    }
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    Ok(RpcRequest { id, method, params })
}

/// Map an error to a JSON-RPC code. `ForbiddenOrigin`, `BindFailed`, etc. are
/// never sent to clients; they collapse to the generic internal code.
pub(crate) fn jsonrpc_code(err: &IpcError) -> i32 {
    match err {
        IpcError::InvalidJsonRpc => error_codes::INVALID_JSON_RPC,
        IpcError::MethodNotAllowed(_) => error_codes::METHOD_NOT_ALLOWED,
        IpcError::HandlerError(_) => error_codes::HANDLER_ERROR,
        IpcError::Unauthorized => error_codes::UNAUTHORIZED,
        IpcError::MessageTooLarge => error_codes::MESSAGE_TOO_LARGE,
        IpcError::Timeout => error_codes::TIMEOUT,
        _ => error_codes::INTERNAL,
    }
}

/// Fixed, non-secret message for an error response.
pub(crate) fn jsonrpc_message(err: &IpcError) -> &'static str {
    match err {
        IpcError::InvalidJsonRpc => "invalid json-rpc",
        IpcError::MethodNotAllowed(_) => "method not allowed",
        IpcError::HandlerError(_) => "handler error",
        IpcError::Unauthorized => "unauthorized",
        IpcError::MessageTooLarge => "message too large",
        IpcError::Timeout => "timeout",
        _ => "internal error",
    }
}

fn success_response(id: Value, result: Value) -> String {
    // serde_json::Value implements Display, so serialization is infallible here.
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn error_response(id: Value, err: &IpcError) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": jsonrpc_code(err), "message": jsonrpc_message(err) }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditStatus;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn test_dispatcher(calls: &Arc<AtomicUsize>) -> Dispatcher {
        let counter = Arc::clone(calls);
        let handler: Arc<dyn Handler> = Arc::new(move |method: &str, params: Value| {
            counter.fetch_add(1, Ordering::SeqCst);
            match method {
                "echo" => Ok(params),
                "fail" => Err(IpcError::HandlerError("SECRET_DETAIL".into())),
                _ => Err(IpcError::MethodNotAllowed(method.to_owned())),
            }
        });
        Dispatcher::new(&["echo".to_owned(), "fail".to_owned()], handler)
    }

    #[test]
    fn t6_allowed_method_calls_handler() {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = test_dispatcher(&calls);
        let outcome = dispatcher.dispatch(
            r#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"x":1}}"#,
            "s1",
        );
        let response: Value = serde_json::from_str(&outcome.response).expect("valid json");
        assert_eq!(response["id"], 7);
        assert_eq!(response["result"], json!({"x": 1}));
        assert_eq!(response.get("error"), None);
        assert_eq!(outcome.event.status, AuditStatus::Ok);
        assert_eq!(outcome.event.error_code, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn t7_disallowed_method_never_calls_handler() {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = test_dispatcher(&calls);
        let outcome = dispatcher.dispatch(
            r#"{"jsonrpc":"2.0","id":1,"method":"sign_document","params":{}}"#,
            "s1",
        );
        let response: Value = serde_json::from_str(&outcome.response).expect("valid json");
        assert_eq!(response["error"]["code"], error_codes::METHOD_NOT_ALLOWED);
        assert_eq!(response["error"]["message"], "method not allowed");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(outcome.event.status, AuditStatus::Error);
    }

    #[test]
    fn t12_invalid_json_rpc_returns_error_response() {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = test_dispatcher(&calls);
        for bad in [
            "not json",
            "{}",
            r#"{"jsonrpc":"1.0","id":1,"method":"echo"}"#,
            r#"{"jsonrpc":"2.0","method":"echo"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"echo"}"#,
            "[]",
            "null",
        ] {
            let outcome = dispatcher.dispatch(bad, "s1");
            let response: Value = serde_json::from_str(&outcome.response).expect("valid json");
            assert_eq!(
                response["error"]["code"],
                error_codes::INVALID_JSON_RPC,
                "{bad}"
            );
            assert_eq!(response["error"]["message"], "invalid json-rpc");
            assert_eq!(response["id"], Value::Null);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn t13_handler_error_is_sanitized_and_audited() {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = test_dispatcher(&calls);
        let outcome = dispatcher.dispatch(
            r#"{"jsonrpc":"2.0","id":"a","method":"fail","params":{}}"#,
            "s1",
        );
        let response: Value = serde_json::from_str(&outcome.response).expect("valid json");
        assert_eq!(response["error"]["code"], error_codes::HANDLER_ERROR);
        assert_eq!(response["error"]["message"], "handler error");
        assert!(!outcome.response.contains("SECRET_DETAIL"));
        assert_eq!(outcome.event.status, AuditStatus::Error);
        assert_eq!(outcome.event.error_code, Some(error_codes::HANDLER_ERROR));
        assert!(!format!("{:?}", outcome.event).contains("SECRET_DETAIL"));
    }

    #[test]
    fn parse_request_defaults_params_to_null() {
        let request =
            parse_request(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).expect("valid request");
        assert_eq!(request.params, Value::Null);
        assert_eq!(request.method, "ping");
    }
}
