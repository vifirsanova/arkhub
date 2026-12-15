#![allow(dead_code)] // Shared helpers: each integration-test binary uses a subset.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use ipc::{
    AuditEvent, AuditSink, BindAddress, Handler, IpcConfig, IpcError, IpcServer, ShutdownHandle,
};
use serde_json::{Value, json};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Error as WsError, Message, client::IntoClientRequest, http::HeaderValue},
};

pub const ALLOWED_ORIGIN: &str = "http://localhost:1420";
pub const SECRET_HANDLER_DETAIL: &str = "SECRET_HANDLER_DETAIL";

pub type TcpWs = WebSocketStream<TcpStream>;
#[cfg(unix)]
pub type UnixWs = WebSocketStream<UnixStream>;

/// Deterministic audit sink for assertions.
pub struct CollectingAudit {
    pub events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl AuditSink for CollectingAudit {
    fn record(&self, event: AuditEvent) {
        self.events.lock().expect("audit mutex").push(event);
    }
}

/// Demo handler: no business logic, just enough to observe dispatch.
pub struct EchoHandler {
    pub calls: Arc<AtomicUsize>,
}

impl Handler for EchoHandler {
    fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match method {
            "echo" => Ok(params),
            "ping" => Ok(json!("pong")),
            "fail" => Err(IpcError::HandlerError(SECRET_HANDLER_DETAIL.to_owned())),
            other => Err(IpcError::MethodNotAllowed(other.to_owned())),
        }
    }
}

pub struct TestServer {
    pub bind: BindAddress,
    pub token: String,
    pub shutdown: ShutdownHandle,
    pub events: Arc<Mutex<Vec<AuditEvent>>>,
    pub calls: Arc<AtomicUsize>,
    pub run: JoinHandle<Result<(), IpcError>>,
}

impl TestServer {
    pub fn port(&self) -> u16 {
        match &self.bind {
            BindAddress::TcpLoopback(port) => *port,
            BindAddress::UnixSocket(_) => 0,
        }
    }

    #[cfg(unix)]
    pub fn path(&self) -> Option<&PathBuf> {
        match &self.bind {
            BindAddress::UnixSocket(path) => Some(path),
            BindAddress::TcpLoopback(_) => None,
        }
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit mutex").clone()
    }
}

pub fn base_config() -> IpcConfig {
    IpcConfig {
        bind: BindAddress::TcpLoopback(0),
        max_message_bytes: 64 * 1024,
        idle_timeout_secs: 30,
        allowed_methods: vec!["echo".to_owned(), "ping".to_owned(), "fail".to_owned()],
        ..IpcConfig::default()
    }
}

/// Bind a server with a collecting audit sink and spawn `run()`.
pub async fn start(mut config: IpcConfig) -> TestServer {
    let events = Arc::new(Mutex::new(Vec::new()));
    config.audit_sink = Some(Arc::new(CollectingAudit {
        events: Arc::clone(&events),
    }));
    let calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(EchoHandler {
        calls: Arc::clone(&calls),
    });
    let server = IpcServer::bind(config, handler).await.expect("bind");
    let bind = server.local_addr().expect("local_addr");
    let token = server.token_hex().to_string();
    let shutdown = server.shutdown_handle();
    let run = tokio::spawn(server.run());
    TestServer {
        bind,
        token,
        shutdown,
        events,
        calls,
        run,
    }
}

pub async fn connect_tcp(
    port: u16,
    origin: Option<&str>,
    host: Option<&str>,
) -> Result<TcpWs, WsError> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let default_host = format!("127.0.0.1:{port}");
    let host = host.unwrap_or(default_host.as_str());
    // `IntoClientRequest` fills in Upgrade/Connection/Sec-WebSocket-* headers;
    // a hand-built `http::Request` would be rejected by the handshake.
    let mut request = format!("ws://127.0.0.1:{port}/")
        .into_client_request()
        .expect("valid base handshake request");
    request
        .headers_mut()
        .insert("Host", HeaderValue::from_str(host).expect("valid host"));
    if let Some(origin) = origin {
        request.headers_mut().insert(
            "Origin",
            HeaderValue::from_str(origin).expect("valid origin"),
        );
    }
    let (ws, _response) = client_async(request, stream).await?;
    Ok(ws)
}

#[cfg(unix)]
pub async fn connect_unix(path: &std::path::Path, origin: Option<&str>) -> Result<UnixWs, WsError> {
    let stream = UnixStream::connect(path).await?;
    let mut request = "ws://localhost/"
        .into_client_request()
        .expect("valid base handshake request");
    if let Some(origin) = origin {
        request.headers_mut().insert(
            "Origin",
            HeaderValue::from_str(origin).expect("valid origin"),
        );
    }
    let (ws, _response) = client_async(request, stream).await?;
    Ok(ws)
}

pub async fn send_auth<S>(ws: &mut WebSocketStream<S>, token: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = json!({ "auth": token }).to_string();
    ws.send(Message::text(frame))
        .await
        .expect("send auth frame");
}

pub async fn send_rpc<S>(ws: &mut WebSocketStream<S>, method: &str, params: Value)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();
    ws.send(Message::text(frame)).await.expect("send rpc frame");
}

pub async fn send_text<S>(ws: &mut WebSocketStream<S>, text: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws.send(Message::text(text.to_owned()))
        .await
        .expect("send text frame");
}

pub async fn recv_text<S>(ws: &mut WebSocketStream<S>) -> Option<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(Duration::from_secs(3), ws.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => Some(text.as_str().to_owned()),
        _ => None,
    }
}

pub async fn recv_close_reason<S>(ws: &mut WebSocketStream<S>) -> Option<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(6), ws.next()).await {
            Ok(Some(Ok(Message::Close(Some(frame))))) => {
                return Some(frame.reason.as_str().to_owned());
            }
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

pub async fn authed_client(server: &TestServer) -> TcpWs {
    let mut ws = connect_tcp(server.port(), None, None)
        .await
        .expect("connect");
    send_auth(&mut ws, &server.token).await;
    ws
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ark-ipc-{tag}-{}-{nanos}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod temp dir 0700");
    }
    path
}
