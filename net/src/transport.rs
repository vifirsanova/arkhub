//! Core transport API and opaque byte-stream handles.
//!
//! This module moves `Bytes` between peer IDs. It never interprets payloads,
//! wraps them in Noise, stores them, or applies policy.

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use libp2p::quic;
use quinn;
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, mpsc};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::Message,
};

/// Largest framed chunk accepted on a byte stream (16 MiB).
const MAX_CHUNK: usize = 16 * 1024 * 1024;

/// WebSocket stream produced by the WSS client backend.
pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Opaque peer identifier supplied by the caller.
///
/// The QUIC backend parses this as a libp2p base58 `PeerId` when it needs TLS
/// peer verification; mock transports and the manager only compare strings.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PeerId(String);

impl PeerId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for PeerId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for PeerId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for PeerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Supported transport backends.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportType {
    #[serde(alias = "quic", alias = "direct-quic")]
    DirectQuic,
    #[serde(alias = "wss", alias = "webtunnel")]
    WebTunnel,
}

impl TransportType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectQuic => "direct_quic",
            Self::WebTunnel => "web_tunnel",
        }
    }
}

impl fmt::Display for TransportType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// All errors are returned to the caller; network and interface failures never panic.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("no healthy transport available")]
    NoHealthyTransport,

    #[error("invalid config signature")]
    InvalidConfigSignature,

    #[error("config parse error: {0}")]
    ConfigParse(String),

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    #[error("required VPN interface is absent or down")]
    VpnInterfaceUnavailable,

    #[error("interface binding is unsupported on this OS")]
    InterfaceBindingUnsupported,

    #[error("SO_BINDTODEVICE failed for {interface}: {reason}")]
    InterfaceBindingFailed { interface: String, reason: String },

    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    #[error("QUIC error: {0}")]
    Quic(String),

    #[error("WebTunnel error: {0}")]
    WebTunnel(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("transport protocol error: {0}")]
    Protocol(String),

    #[error("no bootstrap address configured for peer {0}")]
    NoBootstrapAddress(String),

    #[error("no WebTunnel server configured")]
    NoWebTunnelServer,

    #[error("WebTunnel maximum connection count reached")]
    TooManyConnections,

    #[error("transport is not connected")]
    NotConnected,

    #[error("stream is closed")]
    StreamClosed,

    #[error("health check error: {0}")]
    Health(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Byte-moving transport contract.
///
/// `async-trait` boxes the returned futures so `Box<dyn Transport>` remains
/// usable with the exact `async fn` API shape.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn connect(&self, peer_id: PeerId) -> Result<Stream, TransportError>;
    async fn send(&mut self, chunk: &[u8]) -> Result<(), TransportError>;
    async fn recv(&mut self) -> Result<Bytes, TransportError>;
    fn is_healthy(&self) -> bool;
    fn get_type(&self) -> TransportType;
}

/// Cloneable handle to one active byte stream.
///
/// Backends keep one clone for their own `send`/`recv` trait methods; the
/// manager uses the returned clone. The crate does not interpret the bytes.
#[derive(Clone)]
pub struct Stream {
    transport_type: TransportType,
    inner: Arc<Mutex<StreamInner>>,
}

enum StreamInner {
    Memory {
        tx: mpsc::UnboundedSender<Bytes>,
        rx: mpsc::UnboundedReceiver<Bytes>,
    },
    Libp2pQuic {
        _transport: Box<quic::tokio::Transport>,
        _connection: quic::Connection,
        stream: quic::Stream,
    },
    BoundQuic {
        _endpoint: quinn::Endpoint,
        _connection: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    WebSocket {
        stream: WsStream,
        _permit: OwnedSemaphorePermit,
    },
    Closed,
}

impl Stream {
    /// In-memory echo stream for tests, examples, and caller-supplied mocks.
    pub fn memory_echo(transport_type: TransportType) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            transport_type,
            inner: Arc::new(Mutex::new(StreamInner::Memory { tx, rx })),
        }
    }

    pub fn from_libp2p_quic(
        transport_type: TransportType,
        transport: quic::tokio::Transport,
        connection: quic::Connection,
        stream: quic::Stream,
    ) -> Self {
        Self {
            transport_type,
            inner: Arc::new(Mutex::new(StreamInner::Libp2pQuic {
                _transport: Box::new(transport),
                _connection: connection,
                stream,
            })),
        }
    }

    pub fn from_bound_quic(
        transport_type: TransportType,
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> Self {
        Self {
            transport_type,
            inner: Arc::new(Mutex::new(StreamInner::BoundQuic {
                _endpoint: endpoint,
                _connection: connection,
                send,
                recv,
            })),
        }
    }

    pub fn from_web_socket(
        transport_type: TransportType,
        stream: WsStream,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            transport_type,
            inner: Arc::new(Mutex::new(StreamInner::WebSocket {
                stream,
                _permit: permit,
            })),
        }
    }

    pub fn transport_type(&self) -> TransportType {
        self.transport_type
    }

    pub async fn send(&self, chunk: &[u8]) -> Result<(), TransportError> {
        let mut guard = self.inner.lock().await;
        match &mut *guard {
            StreamInner::Memory { tx, .. } => tx
                .send(Bytes::copy_from_slice(chunk))
                .map_err(|_| TransportError::StreamClosed),
            StreamInner::Libp2pQuic { stream, .. } => {
                let len = encode_len(chunk.len())?;
                futures_util::io::AsyncWriteExt::write_all(&mut *stream, &len).await?;
                futures_util::io::AsyncWriteExt::write_all(&mut *stream, chunk).await?;
                futures_util::io::AsyncWriteExt::flush(&mut *stream).await?;
                Ok(())
            }
            StreamInner::BoundQuic { send, .. } => {
                let len = encode_len(chunk.len())?;
                tokio::io::AsyncWriteExt::write_all(&mut *send, &len).await?;
                tokio::io::AsyncWriteExt::write_all(&mut *send, chunk).await?;
                tokio::io::AsyncWriteExt::flush(&mut *send).await?;
                Ok(())
            }
            StreamInner::WebSocket { stream, .. } => {
                SinkExt::send(&mut *stream, Message::Binary(Bytes::copy_from_slice(chunk)))
                    .await
                    .map_err(|e| TransportError::WebTunnel(e.to_string()))?;
                SinkExt::flush(&mut *stream)
                    .await
                    .map_err(|e| TransportError::WebTunnel(e.to_string()))?;
                Ok(())
            }
            StreamInner::Closed => Err(TransportError::StreamClosed),
        }
    }

    pub async fn recv(&self) -> Result<Bytes, TransportError> {
        let mut guard = self.inner.lock().await;
        match &mut *guard {
            StreamInner::Memory { rx, .. } => {
                rx.recv().await.ok_or(TransportError::StreamClosed)
            }
            StreamInner::Libp2pQuic { stream, .. } => {
                let mut len_buf = [0_u8; 4];
                futures_util::io::AsyncReadExt::read_exact(&mut *stream, &mut len_buf).await?;
                let len = decode_len(len_buf)?;
                let mut buf = vec![0_u8; len];
                futures_util::io::AsyncReadExt::read_exact(&mut *stream, &mut buf).await?;
                Ok(Bytes::from(buf))
            }
            StreamInner::BoundQuic { recv, .. } => {
                let mut len_buf = [0_u8; 4];
                tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut len_buf).await?;
                let len = decode_len(len_buf)?;
                let mut buf = vec![0_u8; len];
                tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut buf).await?;
                Ok(Bytes::from(buf))
            }
            StreamInner::WebSocket { stream, .. } => loop {
                match StreamExt::next(&mut *stream).await {
                    Some(Ok(Message::Binary(payload))) => return Ok(payload),
                    Some(Ok(Message::Ping(payload))) => {
                        SinkExt::send(&mut *stream, Message::Pong(payload))
                            .await
                            .map_err(|e| TransportError::WebTunnel(e.to_string()))?;
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => continue,
                    Some(Ok(Message::Text(_))) => {
                        return Err(TransportError::Protocol(
                            "unexpected text WebSocket message".to_owned(),
                        ));
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Err(TransportError::StreamClosed);
                    }
                    Some(Err(e)) => return Err(TransportError::WebTunnel(e.to_string())),
                }
            },
            StreamInner::Closed => Err(TransportError::StreamClosed),
        }
    }

    pub async fn close(&self) {
        let mut guard = self.inner.lock().await;
        *guard = StreamInner::Closed;
    }
}

fn encode_len(len: usize) -> Result<[u8; 4], TransportError> {
    if len > MAX_CHUNK {
        return Err(TransportError::Protocol(format!(
            "chunk larger than {MAX_CHUNK} bytes"
        )));
    }
    let len = u32::try_from(len)
        .map_err(|_| TransportError::Protocol("chunk length overflow".to_owned()))?;
    Ok(len.to_be_bytes())
}

fn decode_len(bytes: [u8; 4]) -> Result<usize, TransportError> {
    let len = u32::from_be_bytes(bytes) as usize;
    if len > MAX_CHUNK {
        return Err(TransportError::Protocol(format!(
            "peer announced chunk larger than {MAX_CHUNK} bytes"
        )));
    }
    Ok(len)
}
