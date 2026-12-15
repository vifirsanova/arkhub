//! Call audit: one record per JSON-RPC call, never params/results/tokens.
//!
//! Audit output is *logging*, not a tamper-evident ledger. Client-controlled
//! method names are length-limited and stripped of control/whitespace characters
//! before they reach any sink, so log forging is not possible through `method`.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::IpcError;

/// Result status of an audited RPC call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditStatus {
    /// Handler returned `Ok`.
    Ok,
    /// Parse/allowlist/handler failure.
    Error,
}

impl AuditStatus {
    /// Wire/log representation: `"ok"` or `"error"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

/// One audit record. Contains no payloads, no results and no token material.
///
/// It is `Serialize`/`Deserialize` so a caller-supplied [`AuditSink`] can emit
/// structured JSON-lines without rebuilding the event by hand.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditEvent {
    /// Unix timestamp in seconds (UTC).
    pub timestamp: u64,
    /// Random per-connection identifier (hex).
    pub session_id: String,
    /// Sanitized method name (or a fixed placeholder such as `<invalid>`).
    pub method: String,
    /// `ok` / `error`.
    pub status: AuditStatus,
    /// JSON-RPC error code on failure, `None` on success.
    pub error_code: Option<i32>,
}

impl AuditEvent {
    /// Build an audit record for one RPC call.
    pub fn rpc(session_id: &str, method: &str, result: Result<(), &IpcError>) -> Self {
        let (status, error_code) = match result {
            Ok(()) => (AuditStatus::Ok, None),
            Err(err) => (AuditStatus::Error, Some(crate::rpc::jsonrpc_code(err))),
        };
        Self {
            timestamp: now_unix_secs(),
            session_id: session_id.to_owned(),
            method: sanitize_for_log(method),
            status,
            error_code,
        }
    }
}

/// Receives audit records. Implement this to forward them to an app logger.
///
/// Closures `Fn(AuditEvent) + Send + Sync` implement this trait automatically.
pub trait AuditSink: Send + Sync {
    /// Record one RPC call.
    fn record(&self, event: AuditEvent);
}

impl<F> AuditSink for F
where
    F: Fn(AuditEvent) + Send + Sync,
{
    fn record(&self, event: AuditEvent) {
        self(event);
    }
}

/// Default sink: one `tracing::info!` line per RPC call with structured fields.
pub struct TracingAudit;

impl AuditSink for TracingAudit {
    fn record(&self, event: AuditEvent) {
        tracing::info!(
            target: "ipc::audit",
            timestamp = event.timestamp,
            session_id = %event.session_id,
            method = %event.method,
            status = event.status.as_str(),
            error_code = event.error_code.unwrap_or(0),
            "rpc call"
        );
    }
}

/// Dispatcher of audit records to the configured sink.
pub struct Audit {
    sink: Arc<dyn AuditSink>,
}

impl Audit {
    /// Use `sink`, or [`TracingAudit`] when `None`.
    pub fn new(sink: Option<Arc<dyn AuditSink>>) -> Self {
        Self {
            sink: sink.unwrap_or_else(|| Arc::new(TracingAudit)),
        }
    }

    /// Emit one record.
    pub fn record(&self, event: AuditEvent) {
        self.sink.record(event);
    }
}

/// Length-limit and neutralize any client-controlled string used in logs.
pub(crate) fn sanitize_for_log(input: &str) -> String {
    const MAX_CHARS: usize = 128;
    let mut out = String::with_capacity(input.len().min(MAX_CHARS));
    for (index, ch) in input.chars().enumerate() {
        if index >= MAX_CHARS {
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "<empty>".to_owned()
    } else {
        out
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_blocks_log_forging_and_bounds_length() {
        assert_eq!(sanitize_for_log("echo"), "echo");
        assert_eq!(sanitize_for_log("bad\nmethod\r"), "bad_method_");
        assert_eq!(sanitize_for_log(""), "<empty>");
        assert_eq!(sanitize_for_log(&"x".repeat(500)).chars().count(), 128);
    }

    #[test]
    fn event_contains_no_payload_fields() {
        let event = AuditEvent::rpc(
            "session-1",
            "echo",
            Err(&IpcError::HandlerError("SECRET".into())),
        );
        assert_eq!(event.status, AuditStatus::Error);
        assert_eq!(event.error_code, Some(crate::error_codes::HANDLER_ERROR));
        let rendered = format!("{event:?}");
        assert!(!rendered.contains("SECRET"));
        assert!(rendered.contains("session-1"));
    }
}
