#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(missing_docs)]
//! # `ipc` — local trusted channel between the «Арк» UI and the agent
//!
//! This crate is the **trust boundary** of the «Арк» desktop application. It owns
//! exactly one thing: a local WebSocket channel that the UI can use to call a
//! caller-supplied [`Handler`]. It deliberately contains no business logic, no
//! signing, no secret sharing, no storage, no UI, and no networking stack.
//!
//! Properties:
//!
//! * binds **only** to `127.0.0.1:<port>` or to a Unix domain socket path;
//!   `0.0.0.0` is not expressible through [`BindAddress`];
//! * no TLS (loopback / Unix socket only);
//! * a fresh 32-byte token from the OS CSPRNG per server instance, optionally
//!   written to a `0600` file; the first WebSocket frame must be `{"auth":"<hex>"}`;
//! * `Origin` (prefix match) and `Host` validation at the WebSocket handshake;
//!   both checks are skipped for Unix sockets (documented in `AUDIT.md`);
//! * a JSON-RPC 2.0 dispatcher with a method allowlist that is checked **before**
//!   the [`Handler`] is called;
//! * per-connection message-size limit, idle timeout, and graceful shutdown;
//! * a one-line audit record per RPC call (timestamp, session id, method,
//!   status, error code) — never params, results, or the token.
//!
//! The crate never echoes caller-supplied error strings into RPC responses or
//! audit records: handler failures become a fixed `"handler error"` message.

mod audit;
mod auth;
mod rpc;
mod server;

use std::{fmt, path::PathBuf, sync::Arc};

pub use audit::{Audit, AuditEvent, AuditSink, AuditStatus, TracingAudit};
pub use auth::{AuthToken, constant_time_eq, decode_hex_32, encode_hex};
pub use server::{IpcServer, ShutdownHandle};
pub use zeroize::Zeroizing;

/// JSON-RPC error codes used by this crate.
///
/// Standard codes (`-32600`, `-32603`) plus application codes in the
/// `-32000..=-32099` server-error range.
pub mod error_codes {
    /// Malformed or non-2.0 JSON-RPC request.
    pub const INVALID_JSON_RPC: i32 = -32600;
    /// Reserved for an internal dispatcher error.
    pub const INTERNAL: i32 = -32603;
    /// [`crate::IpcError::HandlerError`] (message is always a fixed string).
    pub const HANDLER_ERROR: i32 = -32000;
    /// Method was not in `IpcConfig::allowed_methods`.
    pub const METHOD_NOT_ALLOWED: i32 = -32001;
    /// Authentication failed or was not attempted.
    pub const UNAUTHORIZED: i32 = -32002;
    /// Incoming frame exceeded `max_message_bytes`.
    pub const MESSAGE_TOO_LARGE: i32 = -32003;
    /// Idle/auth timeout.
    pub const TIMEOUT: i32 = -32004;
}

/// Where the server listens. There is intentionally no wildcard-address variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindAddress {
    /// TCP on `127.0.0.1` only. Port `0` asks the OS for an ephemeral port.
    TcpLoopback(u16),
    /// Unix domain socket at this path (Unix only).
    UnixSocket(PathBuf),
}

/// Configuration for [`IpcServer::bind`].
///
/// Use [`IpcConfig::default`] plus struct-update syntax. [`fmt::Debug`] is
/// implemented manually and redacts the optional caller-supplied token.
#[derive(Clone)]
pub struct IpcConfig {
    /// Loopback TCP port or Unix socket path.
    pub bind: BindAddress,
    /// If `Some`, the hex token is written here at startup with mode `0600` on Unix.
    pub token_file: Option<PathBuf>,
    /// Allowed `Origin` prefixes for TCP handshakes. Empty = Origin check disabled.
    /// Example: `["file://", "http://localhost:1420"]`. Skipped for Unix sockets.
    pub allowed_origins: Vec<String>,
    /// Maximum size of an incoming WebSocket message in bytes.
    pub max_message_bytes: usize,
    /// Close a connection after this many seconds without any incoming frame.
    /// The same value bounds how long the first (auth) frame may take.
    pub idle_timeout_secs: u64,
    /// JSON-RPC methods the [`Handler`] may be called for. Anything else is
    /// rejected before dispatch with [`IpcError::MethodNotAllowed`].
    pub allowed_methods: Vec<String>,
    /// Optional caller-supplied 32-byte token. When `None`, a fresh token is
    /// generated from `SysRng` at bind time.
    pub token: Option<Zeroizing<[u8; 32]>>,
    /// Optional caller-supplied audit sink. When `None`, [`TracingAudit`] logs
    /// one `tracing::info!` line per RPC call.
    pub audit_sink: Option<Arc<dyn AuditSink>>,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            bind: BindAddress::TcpLoopback(0),
            token_file: None,
            allowed_origins: Vec::new(),
            max_message_bytes: 64 * 1024,
            idle_timeout_secs: 300,
            allowed_methods: Vec::new(),
            token: None,
            audit_sink: None,
        }
    }
}

impl fmt::Debug for IpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcConfig")
            .field("bind", &self.bind)
            .field("token_file", &self.token_file)
            .field("allowed_origins", &self.allowed_origins)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("allowed_methods", &self.allowed_methods)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("audit_sink", &self.audit_sink.as_ref().map(|_| "[sink]"))
            .finish()
    }
}

/// Errors surfaced by this crate.
///
/// Error strings are never sent to the client verbatim: the JSON-RPC layer maps
/// each variant to a fixed message and numeric code (see [`error_codes`]).
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Could not bind / invalid configuration.
    #[error("bind failed: {0}")]
    BindFailed(String),
    /// Could not create, chmod, write, or fsync the token file.
    #[error("token file error: {0}")]
    TokenFileError(String),
    /// First frame was missing, malformed, or carried the wrong token.
    #[error("unauthorized")]
    Unauthorized,
    /// Handshake `Origin` or `Host` was not allowed.
    #[error("forbidden origin")]
    ForbiddenOrigin,
    /// Method is not in the allowlist.
    #[error("method not allowed: {0}")]
    MethodNotAllowed(String),
    /// Incoming message exceeded `max_message_bytes`.
    #[error("message too large")]
    MessageTooLarge,
    /// Request was not a well-formed JSON-RPC 2.0 request.
    #[error("invalid json-rpc")]
    InvalidJsonRpc,
    /// The caller-supplied handler failed. The payload is never logged or echoed.
    #[error("handler error: {0}")]
    HandlerError(String),
    /// Idle or authentication timeout.
    #[error("timeout")]
    Timeout,
    /// Underlying I/O failure.
    #[error("io error: {0}")]
    Io(String),
}

/// Business-logic callback supplied by the application.
///
/// This crate only validates and routes; every allowed method is forwarded here
/// verbatim. The handler is synchronous — long-running work must be offloaded by
/// the caller. Errors are converted to a fixed JSON-RPC error message.
pub trait Handler: Send + Sync {
    /// Handle one allowlisted JSON-RPC method.
    fn handle(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, IpcError>;
}

impl<F> Handler for F
where
    F: Fn(&str, serde_json::Value) -> Result<serde_json::Value, IpcError> + Send + Sync,
{
    fn handle(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, IpcError> {
        self(method, params)
    }
}
