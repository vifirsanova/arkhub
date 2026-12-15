//! Ordered backend selection, health tracking, hysteresis, and VPN preflight.

use crate::{
    config::TransportConfig,
    transport::{PeerId, Stream, Transport, TransportError, TransportType},
    vpn::{InterfaceProbe, SystemInterfaceProbe},
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

/// Injectable monotonic clock for deterministic cooldown tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Monotonic process-clock backed by `std::time::Instant`.
#[derive(Clone, Copy, Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Point-in-time health view for demos and operators.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportHealth {
    pub transport_type: TransportType,
    pub manager_healthy: bool,
    pub backend_reports_healthy: bool,
    pub consecutive_failures: u32,
    pub high_rtt_strikes: u32,
    pub cooldown_remaining_ms: u64,
    pub next_check_due_ms: u64,
}

#[derive(Clone, Debug)]
struct BackendState {
    transport_type: TransportType,
    healthy: bool,
    consecutive_failures: u32,
    high_rtt_strikes: u32,
    cooldown_until_ms: Option<u64>,
    last_check_ms: u64,
}

pub struct TransportManager {
    config: TransportConfig,
    backends: Vec<Box<dyn Transport>>,
    states: Vec<BackendState>,
    index_by_type: HashMap<TransportType, usize>,
    probe: Arc<dyn InterfaceProbe>,
    clock: Arc<dyn Clock>,
    events: Vec<String>,
    selected_transport: Option<TransportType>,
}

impl TransportManager {
    /// Production constructor: real OS probe and monotonic clock.
    pub fn new(
        config: TransportConfig,
        backends: Vec<Box<dyn Transport>>,
    ) -> Result<Self, TransportError> {
        Self::with_probe_and_clock(
            config,
            backends,
            Arc::new(SystemInterfaceProbe),
            Arc::new(SystemClock::new()),
        )
    }

    /// Constructor with injectable OS/clock facts for portable tests.
    pub fn with_probe_and_clock(
        config: TransportConfig,
        backends: Vec<Box<dyn Transport>>,
        probe: Arc<dyn InterfaceProbe>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        if backends.is_empty() {
            return Err(TransportError::NoHealthyTransport);
        }

        let mut index_by_type = HashMap::new();
        for (index, backend) in backends.iter().enumerate() {
            if index_by_type.insert(backend.get_type(), index).is_some() {
                return Err(TransportError::InvalidConfig(format!(
                    "duplicate backend type: {}",
                    backend.get_type()
                )));
            }
        }
        for kind in &config.priority {
            if !index_by_type.contains_key(kind) {
                return Err(TransportError::InvalidConfig(format!(
                    "priority {kind} has no backend"
                )));
            }
        }

        let now = clock.now_ms();
        let states = backends
            .iter()
            .map(|backend| BackendState {
                transport_type: backend.get_type(),
                healthy: backend.is_healthy(),
                consecutive_failures: 0,
                high_rtt_strikes: 0,
                cooldown_until_ms: None,
                last_check_ms: now,
            })
            .collect();

        let manager = Self {
            config,
            backends,
            states,
            index_by_type,
            probe,
            clock,
            events: Vec::new(),
            selected_transport: None,
        };
        manager.check_vpn_configuration()?;
        Ok(manager)
    }

    /// Connect using the first selectable backend in priority order.
    ///
    /// A backend is marked down after `failure_threshold` consecutive failed
    /// connection attempts, then the same call continues to the next priority.
    /// Cooldown is hysteresis: the failed backend is not primary again until
    /// cooldown expires or `reset` is called. All-down is fail-closed.
    pub async fn connect(&mut self, peer_id: PeerId) -> Result<Stream, TransportError> {
        self.check_vpn_configuration()?;
        let priority = self.config.priority.clone();
        let now = self.clock.now_ms();
        self.refresh_cooldowns(now);

        for kind in priority {
            let Some(&index) = self.index_by_type.get(&kind) else {
                continue;
            };
            let now = self.clock.now_ms();
            let cooldown_remaining = self.cooldown_remaining(index, now);
            let manager_healthy = self.states[index].healthy;
            let backend_healthy = self.backends[index].is_healthy();
            if !manager_healthy || cooldown_remaining > 0 || !backend_healthy {
                self.events.push(format!(
                    "skipped {kind}: manager_healthy={manager_healthy}, cooldown_remaining_ms={cooldown_remaining}, backend_healthy={backend_healthy}"
                ));
                continue;
            }

            let started = self.clock.now_ms();
            let result = self.backends[index].connect(peer_id.clone()).await;
            let finished = self.clock.now_ms();
            match result {
                Ok(stream) => {
                    self.states[index].consecutive_failures = 0;
                    self.states[index].high_rtt_strikes = 0;
                    self.states[index].healthy = true;
                    self.states[index].last_check_ms = finished;
                    self.selected_transport = Some(kind);
                    self.events.push(format!("selected {kind}"));
                    self.observe_rtt_index(
                        index,
                        Duration::from_millis(finished.saturating_sub(started)),
                        finished,
                    );
                    return Ok(stream);
                }
                Err(error) => {
                    let became_down = self.note_failure(index, finished, &error);
                    if !became_down {
                        return Err(error);
                    }
                    self.events
                        .push(format!("{kind} down; trying next priority"));
                }
            }
        }

        Err(TransportError::NoHealthyTransport)
    }

    pub async fn send(
        &mut self,
        stream: &mut Stream,
        chunk: &[u8],
    ) -> Result<(), TransportError> {
        let kind = stream.transport_type();
        let started = self.clock.now_ms();
        let result = stream.send(chunk).await;
        self.finish_io(kind, started, &result);
        result
    }

    pub async fn recv(&mut self, stream: &mut Stream) -> Result<Bytes, TransportError> {
        let kind = stream.transport_type();
        let started = self.clock.now_ms();
        let result = stream.recv().await;
        self.finish_io(kind, started, &result);
        result
    }

    /// Caller-driven sustained-RTT observation. No background monitor is spawned.
    pub fn record_rtt(
        &mut self,
        transport_type: TransportType,
        rtt: Duration,
    ) -> Result<(), TransportError> {
        let Some(&index) = self.index_by_type.get(&transport_type) else {
            return Err(TransportError::InvalidConfig(format!(
                "no backend for {transport_type}"
            )));
        };
        let now = self.clock.now_ms();
        self.observe_rtt_index(index, rtt, now);
        Ok(())
    }

    /// Manual reset clears manager-side cooldown/health state. The backend's
    /// own `is_healthy()` remains authoritative.
    pub fn reset(&mut self, transport_type: TransportType) -> Result<(), TransportError> {
        let Some(&index) = self.index_by_type.get(&transport_type) else {
            return Err(TransportError::InvalidConfig(format!(
                "no backend for {transport_type}"
            )));
        };
        let now = self.clock.now_ms();
        let backend_healthy = self.backends[index].is_healthy();
        let state = &mut self.states[index];
        state.healthy = backend_healthy;
        state.consecutive_failures = 0;
        state.high_rtt_strikes = 0;
        state.cooldown_until_ms = None;
        state.last_check_ms = now;
        self.events.push(format!(
            "manual reset {transport_type}; backend_healthy={backend_healthy}"
        ));
        Ok(())
    }

    pub fn health_snapshot(&self) -> Vec<TransportHealth> {
        let now = self.clock.now_ms();
        let interval_ms = self
            .config
            .health_check
            .interval_seconds
            .saturating_mul(1_000);
        self.states
            .iter()
            .enumerate()
            .map(|(index, state)| TransportHealth {
                transport_type: state.transport_type,
                manager_healthy: state.healthy,
                backend_reports_healthy: self.backends[index].is_healthy(),
                consecutive_failures: state.consecutive_failures,
                high_rtt_strikes: state.high_rtt_strikes,
                cooldown_remaining_ms: self.cooldown_remaining(index, now),
                next_check_due_ms: state.last_check_ms.saturating_add(interval_ms),
            })
            .collect()
    }

    pub fn selected_transport(&self) -> Option<TransportType> {
        self.selected_transport
    }

    pub fn events(&self) -> &[String] {
        &self.events
    }

    pub fn take_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.events)
    }

    /// Init/connect VPN preflight. `require_vpn_interface` is fail-closed, and
    /// a binding request on non-Linux returns `InterfaceBindingUnsupported`.
    fn check_vpn_configuration(&self) -> Result<(), TransportError> {
        if let Some(name) = self.config.effective_outbound_interface() {
            self.probe.check_binding(name)?;
        }
        if let Some(name) = self.config.require_vpn_interface.as_deref()
            && !self.probe.interface_exists_and_up(name)
        {
            return Err(TransportError::VpnInterfaceUnavailable);
        }
        Ok(())
    }

    fn finish_io<T>(&mut self, kind: TransportType, started: u64, result: &Result<T, TransportError>) {
        let now = self.clock.now_ms();
        let Some(&index) = self.index_by_type.get(&kind) else {
            return;
        };
        match result {
            Ok(_) => self.observe_rtt_index(
                index,
                Duration::from_millis(now.saturating_sub(started)),
                now,
            ),
            Err(error) => {
                let _ = self.note_failure(index, now, error);
            }
        }
    }

    fn note_failure(&mut self, index: usize, now: u64, error: &TransportError) -> bool {
        let threshold = self.config.health_check.failure_threshold;
        let (kind, failures) = {
            let state = &mut self.states[index];
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_check_ms = now;
            (state.transport_type, state.consecutive_failures)
        };
        self.events.push(format!(
            "{kind} failure {failures}/{threshold}: {error}"
        ));
        if failures >= threshold {
            self.mark_down(index, now, "consecutive failures");
            true
        } else {
            false
        }
    }

    fn mark_down(&mut self, index: usize, now: u64, reason: &str) {
        let cooldown_ms = self
            .config
            .health_check
            .cool_down_seconds
            .saturating_mul(1_000);
        let state = &mut self.states[index];
        state.healthy = false;
        state.consecutive_failures = 0;
        state.high_rtt_strikes = 0;
        state.cooldown_until_ms = Some(now.saturating_add(cooldown_ms));
        let kind = state.transport_type;
        self.events.push(format!(
            "{kind} marked down ({reason}); cooldown={cooldown_ms}ms"
        ));
    }

    fn observe_rtt_index(&mut self, index: usize, rtt: Duration, now: u64) {
        let Some(threshold_ms) = self.config.health_check.rtt_threshold_ms else {
            self.states[index].last_check_ms = now;
            return;
        };
        let sustained = self.config.health_check.rtt_sustained_periods;
        let high = rtt.as_millis() >= u128::from(threshold_ms);
        let kind = self.states[index].transport_type;
        if high {
            self.states[index].high_rtt_strikes =
                self.states[index].high_rtt_strikes.saturating_add(1);
            let strikes = self.states[index].high_rtt_strikes;
            self.events.push(format!(
                "{kind} high RTT {}/{} ({}ms >= {}ms)",
                strikes,
                sustained,
                rtt.as_millis(),
                threshold_ms
            ));
            if strikes >= sustained {
                self.mark_down(index, now, "sustained high RTT");
                return;
            }
        } else {
            self.states[index].high_rtt_strikes = 0;
        }
        self.states[index].last_check_ms = now;
    }

    fn refresh_cooldowns(&mut self, now: u64) {
        for state in &mut self.states {
            if let Some(until) = state.cooldown_until_ms
                && now >= until
            {
                state.cooldown_until_ms = None;
                if !state.healthy {
                    state.healthy = true;
                    state.consecutive_failures = 0;
                    state.high_rtt_strikes = 0;
                    self.events.push(format!(
                        "{} cooldown expired; eligible again",
                        state.transport_type
                    ));
                }
            }
        }
    }

    fn cooldown_remaining(&self, index: usize, now: u64) -> u64 {
        self.states[index]
            .cooldown_until_ms
            .map(|until| until.saturating_sub(now))
            .unwrap_or(0)
    }
}
