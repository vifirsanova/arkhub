// Shared helpers are intentionally not used by every integration-test crate.
#![allow(dead_code)]

use net::{
    Clock, InterfaceProbe, MockClock, MockInterfaceProbe, Transport, TransportConfig,
    TransportError, TransportManager,
};
use serde_json::{Value, json};
use std::sync::Arc;

pub fn config(failure_threshold: u32, cool_down_seconds: u64) -> TransportConfig {
    let mut config = TransportConfig::default();
    config.health_check.failure_threshold = failure_threshold;
    config.health_check.cool_down_seconds = cool_down_seconds;
    config
}

pub fn manager_with_clock(
    config: TransportConfig,
    backends: Vec<Box<dyn Transport>>,
    up: &[&str],
    supports_binding: bool,
    clock: MockClock,
) -> Result<TransportManager, TransportError> {
    let probe: Arc<dyn InterfaceProbe> = Arc::new(MockInterfaceProbe::new(
        up.iter().copied(),
        supports_binding,
    ));
    let clock: Arc<dyn Clock> = Arc::new(clock);
    TransportManager::with_probe_and_clock(config, backends, probe, clock)
}

pub fn manager(
    config: TransportConfig,
    backends: Vec<Box<dyn Transport>>,
    up: &[&str],
    supports_binding: bool,
) -> (TransportManager, MockClock) {
    let clock = MockClock::new(0);
    let manager = manager_with_clock(
        config,
        backends,
        up,
        supports_binding,
        clock.clone(),
    )
    .expect("manager construction should succeed");
    (manager, clock)
}

pub fn config_payload() -> Value {
    json!({
        "priority": ["direct_quic", "web_tunnel"],
        "health_check": {
            "interval_seconds": 30,
            "failure_threshold": 3,
            "cool_down_seconds": 60,
            "rtt_threshold_ms": null,
            "rtt_sustained_periods": 3
        },
        "web_tunnel": {
            "servers": [],
            "tls_verify": true,
            "max_connections": 4
        },
        "direct": {
            "listen_addresses": [],
            "bootstrap_nodes": []
        },
        "outbound_interface": null,
        "require_vpn_interface": null
    })
}

pub fn signed_json(payload: &Value, signature_hex: &str) -> Vec<u8> {
    let payload_bytes = serde_json::to_vec(payload).expect("test payload serializes");
    let envelope = json!({
        "payload": hex(&payload_bytes),
        "signature": signature_hex
    });
    serde_json::to_vec(&envelope).expect("test envelope serializes")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
