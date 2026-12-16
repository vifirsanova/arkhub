//! Bind, WebSocket handshake, authentication, limits, idle timeout, shutdown.
//!
//! The listener is either `127.0.0.1:<port>` or a Unix socket — never
//! `0.0.0.0`. Each connection is an independent task with its own session id,
//! message-size budget, idle timer, and shutdown watcher.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config,
    tungstenite::{
        Error as WsError,
        handshake::server::{Callback, ErrorResponse, Request, Response},
        http::{Response as HttpResponse, StatusCode},
        protocol::{
            CloseFrame, Message, WebSocketConfig,
            frame::{Utf8Bytes, coding::CloseCode},
        },
    },
};
use zeroize::Zeroizing;

use crate::{
    BindAddress, Handler, IpcConfig, IpcError,
    audit::{Audit, sanitize_for_log},
    auth::{AuthToken, encode_hex},
    rpc::Dispatcher,
};

/// Headroom above `max_message_bytes` for tungstenite's hard frame cap.
/// The exact application limit is enforced on every received message, while
/// this cap bounds memory before our check and lets us emit a proper 1009 close.
const FRAME_HEADROOM: usize = 64 * 1024;

/// The bound server. Call [`IpcServer::run`] to start accepting connections.
pub struct IpcServer {
    listener: Listener,
    bound: BindAddress,
    ctx: Arc<ServerContext>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    _socket_guard: Option<SocketCleanup>,
}

/// A cloneable handle that stops the server and closes existing sessions.
#[derive(Clone, Debug)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
}

impl ShutdownHandle {
    /// Stop accepting connections and close all current ones.
    pub fn shutdown(&self) {
        let _ = self.tx.send_replace(true);
    }

    /// Whether shutdown has been requested.
    pub fn is_shutdown(&self) -> bool {
        *self.tx.borrow()
    }

    /// Resolve once shutdown has been requested.
    pub async fn closed(&self) {
        let mut rx = self.tx.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

impl IpcServer {
    /// Validate configuration, generate/write the token, and bind the listener.
    ///
    /// Note: unlike the short form in the task description, `bind` also takes
    /// the `Arc<dyn Handler>` from the API contract; there is no business logic
    /// in this crate, so the handler must be supplied by the caller.
    pub async fn bind(config: IpcConfig, handler: Arc<dyn Handler>) -> Result<Self, IpcError> {
        validate_config(&config)?;
        let IpcConfig {
            bind,
            token_file,
            allowed_origins,
            max_message_bytes,
            idle_timeout_secs,
            allowed_methods,
            token,
            audit_sink,
        } = config;

        let token = Arc::new(match token {
            Some(bytes) => AuthToken::from_bytes(bytes),
            None => AuthToken::generate()?,
        });
        if let Some(path) = token_file.as_ref() {
            token.write_to_file(path)?;
        }

        let (listener, bound, guard) = bind_listener(&bind).await?;
        let tcp_port = match &bound {
            BindAddress::TcpLoopback(port) => Some(*port),
            BindAddress::UnixSocket(_) => None,
        };
        let expected_hosts = match tcp_port {
            Some(port) => vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            None => Vec::new(),
        };
        let headers = HeaderCheck {
            // Unix sockets are not reachable from browsers: skip Origin/Host.
            enforce: tcp_port.is_some(),
            allowed_origins: Arc::new(allowed_origins),
            expected_hosts: Arc::new(expected_hosts),
        };

        let ctx = Arc::new(ServerContext {
            token,
            dispatcher: Dispatcher::new(&allowed_methods, handler),
            audit: Audit::new(audit_sink),
            headers,
            ws_limit: max_message_bytes.saturating_add(FRAME_HEADROOM),
            max_message_bytes,
            idle_timeout: Duration::from_secs(idle_timeout_secs),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            listener,
            bound,
            ctx,
            shutdown_tx,
            shutdown_rx,
            _socket_guard: guard,
        })
    }

    /// The address actually bound (with the real port when `0` was requested).
    pub fn local_addr(&self) -> Result<BindAddress, IpcError> {
        Ok(self.bound.clone())
    }

    /// Hex token for this server instance, zeroizing on drop. Never logged.
    pub fn token_hex(&self) -> Zeroizing<String> {
        self.ctx.token.to_hex()
    }

    /// A handle that stops this server from another task.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Accept connections until [`ShutdownHandle::shutdown`] is called.
    ///
    /// When it returns, the listener is closed and all connection tasks have
    /// been joined, i.e. existing sessions have been sent a close frame.
    pub async fn run(self) -> Result<(), IpcError> {
        let Self {
            listener,
            ctx,
            mut shutdown_rx,
            shutdown_tx,
            _socket_guard,
            ..
        } = self;
        let mut tasks: JoinSet<()> = JoinSet::new();

        let result = match listener {
            Listener::Tcp(listener) => {
                accept_tcp(
                    listener,
                    Arc::clone(&ctx),
                    &shutdown_tx,
                    &mut shutdown_rx,
                    &mut tasks,
                )
                .await
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                accept_unix(
                    listener,
                    Arc::clone(&ctx),
                    &shutdown_tx,
                    &mut shutdown_rx,
                    &mut tasks,
                )
                .await
            }
        };

        // The listener was consumed by the accept loop and is dropped here.
        // Make sure every remaining connection task observes the shutdown.
        let _ = shutdown_tx.send_replace(true);
        while tasks.join_next().await.is_some() {}
        drop(_socket_guard);
        drop(shutdown_tx);
        result
    }
}

struct ServerContext {
    token: Arc<AuthToken>,
    dispatcher: Dispatcher,
    audit: Audit,
    headers: HeaderCheck,
    ws_limit: usize,
    max_message_bytes: usize,
    idle_timeout: Duration,
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

/// One raw connection, unified for the TCP and Unix accept paths.
enum Connection {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Connection::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Connection::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Connection::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Connection::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Connection::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Connection::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Connection::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Connection::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

type Ws = WebSocketStream<Connection>;

#[derive(Clone)]
struct HeaderCheck {
    enforce: bool,
    allowed_origins: Arc<Vec<String>>,
    expected_hosts: Arc<Vec<String>>,
}

impl Callback for HeaderCheck {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        // Unix socket: no browser can reach it, so Origin/Host are skipped.
        if !self.enforce {
            return Ok(response);
        }

        if !self.allowed_origins.is_empty() {
            let origin_ok = header_value(request, "origin").is_some_and(|origin| {
                self.allowed_origins
                    .iter()
                    .any(|prefix| origin_matches(origin, prefix))
            });
            if !origin_ok {
                tracing::debug!(target: "ipc::handshake", "rejected: forbidden origin");
                return Err(http_error(StatusCode::FORBIDDEN, "forbidden origin"));
            }
        }

        let host_ok = header_value(request, "host").is_some_and(|host| {
            self.expected_hosts
                .iter()
                .any(|expected| host.eq_ignore_ascii_case(expected))
        });
        if !host_ok {
            tracing::debug!(target: "ipc::handshake", "rejected: forbidden host");
            return Err(http_error(StatusCode::FORBIDDEN, "forbidden host"));
        }
        Ok(response)
    }
}

fn header_value<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

/// Prefix match with a boundary check, so `http://localhost:1420` does not
/// also allow `http://localhost:1420.evil.example`. `file://` still matches
/// `file:///...` as required by the configuration example.
fn origin_matches(origin: &str, allowed: &str) -> bool {
    if !origin.starts_with(allowed) {
        return false;
    }
    let rest = &origin[allowed.len()..];
    rest.is_empty() || rest.starts_with('/') || rest.starts_with(':') || rest.starts_with('?')
}

fn http_error(status: StatusCode, reason: &'static str) -> ErrorResponse {
    let mut response = HttpResponse::new(Some(reason.to_owned()));
    *response.status_mut() = status;
    response
}

fn validate_config(config: &IpcConfig) -> Result<(), IpcError> {
    if config.max_message_bytes == 0 {
        return Err(IpcError::BindFailed(
            "max_message_bytes must be greater than zero".to_owned(),
        ));
    }
    if config.idle_timeout_secs == 0 {
        return Err(IpcError::BindFailed(
            "idle_timeout_secs must be greater than zero".to_owned(),
        ));
    }
    if config
        .allowed_origins
        .iter()
        .any(|origin| origin.is_empty())
    {
        return Err(IpcError::BindFailed(
            "allowed_origins must not contain an empty prefix".to_owned(),
        ));
    }
    if config
        .allowed_methods
        .iter()
        .any(|method| method.is_empty() || method.len() > 256)
    {
        return Err(IpcError::BindFailed(
            "allowed_methods contains an empty or over-long method name".to_owned(),
        ));
    }
    #[cfg(not(unix))]
    if matches!(&config.bind, BindAddress::UnixSocket(_)) {
        return Err(IpcError::BindFailed(
            "unix sockets are unsupported on this platform".to_owned(),
        ));
    }
    Ok(())
}

async fn bind_listener(
    bind: &BindAddress,
) -> Result<(Listener, BindAddress, Option<SocketCleanup>), IpcError> {
    match bind {
        BindAddress::TcpLoopback(port) => {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let listener = TcpListener::bind(address)
                .await
                .map_err(|e| IpcError::BindFailed(format!("127.0.0.1:{port}: {e}")))?;
            let actual_port = listener
                .local_addr()
                .map_err(|e| IpcError::BindFailed(format!("local_addr: {e}")))?
                .port();
            Ok((
                Listener::Tcp(listener),
                BindAddress::TcpLoopback(actual_port),
                None,
            ))
        }
        #[cfg(unix)]
        BindAddress::UnixSocket(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| IpcError::BindFailed(format!("socket directory: {e}")))?;
            }
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    use std::os::unix::fs::FileTypeExt;
                    if metadata.file_type().is_socket() {
                        std::fs::remove_file(path).map_err(|e| {
                            IpcError::BindFailed(format!("stale socket removal: {e}"))
                        })?;
                    } else {
                        return Err(IpcError::BindFailed(
                            "unix socket path exists and is not a socket".to_owned(),
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(IpcError::BindFailed(format!("unix socket path: {err}")));
                }
            }
            let listener = UnixListener::bind(path)
                .map_err(|e| IpcError::BindFailed(format!("unix socket: {e}")))?;
            set_socket_permissions(path)?;
            Ok((
                Listener::Unix(listener),
                BindAddress::UnixSocket(path.clone()),
                Some(SocketCleanup { path: path.clone() }),
            ))
        }
        #[cfg(not(unix))]
        BindAddress::UnixSocket(_) => Err(IpcError::BindFailed(
            "unix sockets are unsupported on this platform".to_owned(),
        )),
    }
}

#[cfg(unix)]
fn set_socket_permissions(path: &Path) -> Result<(), IpcError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| IpcError::BindFailed(format!("chmod socket 0600: {e}")))
}

#[cfg(unix)]
struct SocketCleanup {
    path: PathBuf,
}

#[cfg(unix)]
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(unix))]
struct SocketCleanup;

fn build_ws_config(limit: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit))
        .accept_unmasked_frames(false)
}

async fn accept_tcp(
    listener: TcpListener,
    ctx: Arc<ServerContext>,
    shutdown_tx: &watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> Result<(), IpcError> {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            accepted = listener.accept() => {
                let (stream, _peer) = accepted
                    .map_err(|e| IpcError::Io(format!("tcp accept failed: {e}")))?;
                let ctx = Arc::clone(&ctx);
                let rx = shutdown_tx.subscribe();
                tasks.spawn(async move {
                    serve_connection(Connection::Tcp(stream), ctx, rx).await;
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn accept_unix(
    listener: UnixListener,
    ctx: Arc<ServerContext>,
    shutdown_tx: &watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> Result<(), IpcError> {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            accepted = listener.accept() => {
                let (stream, _addr) = accepted
                    .map_err(|e| IpcError::Io(format!("unix accept failed: {e}")))?;
                let ctx = Arc::clone(&ctx);
                let rx = shutdown_tx.subscribe();
                tasks.spawn(async move {
                    serve_connection(Connection::Unix(stream), ctx, rx).await;
                });
            }
        }
    }
    Ok(())
}

enum Incoming {
    Message(Message),
    Closed,
    Shutdown,
    Timeout,
    TooLarge,
    Error,
}

async fn wait_message(
    ws: &mut Ws,
    idle_timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Incoming {
    // A connection task may have subscribed after shutdown was already
    // signalled; in that case `changed()` would never fire.
    if *shutdown.borrow_and_update() {
        return Incoming::Shutdown;
    }
    tokio::select! {
        _ = shutdown.changed() => Incoming::Shutdown,
        item = tokio::time::timeout(idle_timeout, ws.next()) => match item {
            Err(_) => Incoming::Timeout,
            Ok(Some(Ok(message))) => Incoming::Message(message),
            Ok(Some(Err(err))) => {
                if matches!(err, WsError::Capacity(_)) {
                    Incoming::TooLarge
                } else if matches!(err, WsError::ConnectionClosed | WsError::AlreadyClosed) {
                    Incoming::Closed
                } else {
                    tracing::debug!(
                        target: "ipc::server",
                        reason = %sanitize_for_log(&err.to_string()),
                        "websocket read error"
                    );
                    Incoming::Error
                }
            }
            Ok(None) => Incoming::Closed,
        }
    }
}

async fn serve_connection(
    stream: Connection,
    ctx: Arc<ServerContext>,
    mut shutdown: watch::Receiver<bool>,
) {
    let session_id = new_session_id();
    let headers = ctx.headers.clone();
    let config = Some(build_ws_config(ctx.ws_limit));
    let mut ws = match accept_hdr_async_with_config(stream, headers, config).await {
        Ok(ws) => ws,
        Err(err) => {
            tracing::debug!(
                target: "ipc::server",
                session_id = %session_id,
                reason = %sanitize_for_log(&err.to_string()),
                "handshake rejected"
            );
            return;
        }
    };

    // ---- First frame must be {"auth":"<hex>"} -------------------------------
    loop {
        match wait_message(&mut ws, ctx.idle_timeout, &mut shutdown).await {
            Incoming::Message(Message::Ping(payload)) => {
                let _ = try_send(&mut ws, Message::Pong(payload)).await;
            }
            Incoming::Message(Message::Pong(_)) => {}
            Incoming::Message(message) => {
                if message.len() > ctx.max_message_bytes {
                    close_with(&mut ws, CloseCode::Size, "message too large").await;
                    return;
                }
                let text = match &message {
                    Message::Text(text) => Some(text.as_str()),
                    Message::Binary(bytes) => std::str::from_utf8(bytes).ok(),
                    _ => None,
                };
                let authorized = text.is_some_and(|text| verify_auth_frame(text, &ctx.token));
                if !authorized {
                    tracing::debug!(
                        target: "ipc::server",
                        session_id = %session_id,
                        "authentication failed"
                    );
                    close_with(&mut ws, CloseCode::Policy, "unauthorized").await;
                    return;
                }
                tracing::debug!(
                    target: "ipc::server",
                    session_id = %session_id,
                    "session authenticated"
                );
                break;
            }
            Incoming::Timeout => {
                // Spec: a missing/timed-out auth frame is Unauthorized.
                close_with(&mut ws, CloseCode::Policy, "unauthorized").await;
                return;
            }
            Incoming::TooLarge => {
                close_with(&mut ws, CloseCode::Size, "message too large").await;
                return;
            }
            Incoming::Shutdown => {
                close_with(&mut ws, CloseCode::Away, "server shutdown").await;
                return;
            }
            Incoming::Closed => return,
            Incoming::Error => {
                close_with(&mut ws, CloseCode::Protocol, "protocol error").await;
                return;
            }
        }
    }

    // ---- Authenticated JSON-RPC loop ---------------------------------------
    loop {
        match wait_message(&mut ws, ctx.idle_timeout, &mut shutdown).await {
            Incoming::Message(Message::Ping(payload)) => {
                let _ = try_send(&mut ws, Message::Pong(payload)).await;
            }
            Incoming::Message(Message::Pong(_)) => {}
            Incoming::Message(Message::Close(_)) | Incoming::Closed => break,
            Incoming::Message(message) => {
                if message.len() > ctx.max_message_bytes {
                    close_with(&mut ws, CloseCode::Size, "message too large").await;
                    break;
                }
                let text = match &message {
                    Message::Text(text) => text.as_str(),
                    Message::Binary(bytes) => std::str::from_utf8(bytes).unwrap_or(""),
                    _ => "",
                };
                let outcome = ctx.dispatcher.dispatch(text, &session_id);
                ctx.audit.record(outcome.event);
                if outcome.response.len() > ctx.max_message_bytes {
                    close_with(&mut ws, CloseCode::Size, "message too large").await;
                    break;
                }
                if !try_send(&mut ws, Message::text(outcome.response)).await {
                    break;
                }
            }
            Incoming::Timeout => {
                close_with(&mut ws, CloseCode::Away, "idle timeout").await;
                break;
            }
            Incoming::TooLarge => {
                close_with(&mut ws, CloseCode::Size, "message too large").await;
                break;
            }
            Incoming::Shutdown => {
                close_with(&mut ws, CloseCode::Away, "server shutdown").await;
                break;
            }
            Incoming::Error => {
                close_with(&mut ws, CloseCode::Protocol, "protocol error").await;
                break;
            }
        }
    }
}

fn verify_auth_frame(text: &str, token: &AuthToken) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.len() != 1 {
        return false;
    }
    let Some(candidate) = object.get("auth").and_then(serde_json::Value::as_str) else {
        return false;
    };
    token.verify(candidate)
}

async fn try_send(ws: &mut Ws, message: Message) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(5), ws.send(message)).await,
        Ok(Ok(()))
    )
}

async fn close_with(ws: &mut Ws, code: CloseCode, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: Utf8Bytes::from_static(reason),
    };
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        ws.send(Message::Close(Some(frame))),
    )
    .await;
    // Best-effort close handshake: give the peer a chance to read our frame.
    let _ = tokio::time::timeout(Duration::from_millis(150), ws.next()).await;
}

fn new_session_id() -> String {
    crate::auth::random_bytes::<16>()
        .map(|bytes| encode_hex(&bytes))
        .unwrap_or_else(|_| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("fallback-{nanos}")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_prefix_has_a_boundary() {
        assert!(origin_matches(
            "http://localhost:1420",
            "http://localhost:1420"
        ));
        assert!(origin_matches("file:///home/ui/index.html", "file://"));
        assert!(origin_matches("file://", "file://"));
        assert!(!origin_matches(
            "http://localhost:1420.evil.example",
            "http://localhost:1420"
        ));
        assert!(!origin_matches("https://evil.example", "file://"));
    }

    #[tokio::test]
    async fn tcp_bind_is_loopback_only() {
        let (listener, bound, _) = bind_listener(&BindAddress::TcpLoopback(0))
            .await
            .expect("bind");
        assert!(matches!(bound, BindAddress::TcpLoopback(port) if port > 0));
        let is_loopback = match listener {
            Listener::Tcp(tcp) => tcp
                .local_addr()
                .map(|addr| addr.ip() == Ipv4Addr::LOCALHOST)
                .unwrap_or(false),
            #[cfg(unix)]
            Listener::Unix(_) => false,
        };
        assert!(is_loopback);
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let config = IpcConfig {
            max_message_bytes: 0,
            ..IpcConfig::default()
        };
        assert!(matches!(
            validate_config(&config),
            Err(IpcError::BindFailed(_))
        ));

        let config = IpcConfig {
            idle_timeout_secs: 0,
            ..IpcConfig::default()
        };
        assert!(matches!(
            validate_config(&config),
            Err(IpcError::BindFailed(_))
        ));

        let config = IpcConfig {
            allowed_origins: vec![String::new()],
            ..IpcConfig::default()
        };
        assert!(matches!(
            validate_config(&config),
            Err(IpcError::BindFailed(_))
        ));
    }
}
