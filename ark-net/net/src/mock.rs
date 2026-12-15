//! Public in-memory test/demo helpers. They do not open sockets.

use crate::{
    manager::Clock,
    transport::{PeerId, Stream, Transport, TransportError, TransportType},
    vpn::InterfaceProbe,
};
use async_trait::async_trait;
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct MockTransport {
    transport_type: TransportType,
    healthy: Arc<AtomicBool>,
    failures_remaining: Arc<AtomicUsize>,
    connect_count: Arc<AtomicUsize>,
    active: Arc<Mutex<Option<Stream>>>,
}

impl MockTransport {
    pub fn new(transport_type: TransportType) -> Self {
        Self::failing(transport_type, 0)
    }

    pub fn failing(transport_type: TransportType, failures: usize) -> Self {
        Self {
            transport_type,
            healthy: Arc::new(AtomicBool::new(true)),
            failures_remaining: Arc::new(AtomicUsize::new(failures)),
            connect_count: Arc::new(AtomicUsize::new(0)),
            active: Arc::new(Mutex::new(None)),
        }
    }

    pub fn always_failing(transport_type: TransportType) -> Self {
        Self::failing(transport_type, usize::MAX)
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }

    pub fn fail_next(&self, failures: usize) {
        self.failures_remaining.store(failures, Ordering::Release);
    }

    pub fn connect_count(&self) -> usize {
        self.connect_count.load(Ordering::Acquire)
    }

    pub fn connect_count_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.connect_count)
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn connect(&self, _peer_id: PeerId) -> Result<Stream, TransportError> {
        self.connect_count.fetch_add(1, Ordering::AcqRel);
        if !self.healthy.load(Ordering::Acquire) {
            return Err(TransportError::ConnectionFailed(
                "mock backend unhealthy".to_owned(),
            ));
        }
        let remaining = self.failures_remaining.load(Ordering::Acquire);
        if remaining > 0 {
            self.failures_remaining
                .store(remaining.saturating_sub(1), Ordering::Release);
            return Err(TransportError::ConnectionFailed(
                "mock connect failure".to_owned(),
            ));
        }
        let stream = Stream::memory_echo(self.transport_type);
        *self.active.lock().await = Some(stream.clone());
        Ok(stream)
    }

    async fn send(&mut self, chunk: &[u8]) -> Result<(), TransportError> {
        let guard = self.active.lock().await;
        let stream = guard.as_ref().ok_or(TransportError::NotConnected)?;
        stream.send(chunk).await
    }

    async fn recv(&mut self) -> Result<bytes::Bytes, TransportError> {
        let guard = self.active.lock().await;
        let stream = guard.as_ref().ok_or(TransportError::NotConnected)?;
        stream.recv().await
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    fn get_type(&self) -> TransportType {
        self.transport_type
    }
}

#[derive(Clone, Debug, Default)]
pub struct MockClock {
    now_ms: Arc<AtomicU64>,
}

impl MockClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(now_ms)),
        }
    }

    pub fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::AcqRel);
    }

    pub fn set_ms(&self, value: u64) {
        self.now_ms.store(value, Ordering::Release);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub struct MockInterfaceProbe {
    up: HashSet<String>,
    supports_binding: bool,
}

impl MockInterfaceProbe {
    pub fn new<I, S>(up: I, supports_binding: bool) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            up: up.into_iter().map(Into::into).collect(),
            supports_binding,
        }
    }

    /// Simulates the non-Linux binding case on any host.
    pub fn non_linux<I, S>(up: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(up, false)
    }
}

impl InterfaceProbe for MockInterfaceProbe {
    fn interface_exists_and_up(&self, name: &str) -> bool {
        self.up.contains(name)
    }

    fn binding_supported(&self) -> bool {
        self.supports_binding
    }
}
