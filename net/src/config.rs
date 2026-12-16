//! Signed transport config parsing.
//!
//! The envelope is `{"payload": "<hex JSON bytes>", "signature": "<hex>"}`.
//! The caller-supplied `verify(signature, payload)` closure decides whether the
//! exact payload bytes are authentic. This crate implements no signature
//! algorithm, FROST verification, key parsing, or public-key storage.

use crate::{
    transport::{PeerId, TransportError, TransportType},
    vpn::is_safe_interface_name,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

fn default_priority() -> Vec<TransportType> {
    vec![TransportType::DirectQuic, TransportType::WebTunnel]
}

fn default_true() -> bool {
    true
}

fn default_max_connections() -> usize {
    4
}

fn default_interval_seconds() -> u64 {
    30
}

fn default_failure_threshold() -> u32 {
    3
}

fn default_cool_down_seconds() -> u64 {
    60
}

fn default_rtt_sustained_periods() -> u32 {
    3
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedConfigEnvelope {
    /// Hex-encoded UTF-8 JSON bytes that are covered by `signature`.
    payload: String,
    /// Hex-encoded opaque signature. The crate does not interpret it.
    signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Caller-driven health cadence hint. The crate spawns no monitor.
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    /// Consecutive failed connection attempts before a backend is marked down.
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Hysteresis window. Zero is allowed: no hard minimum is enforced.
    #[serde(default = "default_cool_down_seconds")]
    pub cool_down_seconds: u64,
    /// Optional sustained-RTT threshold supplied by the caller via `record_rtt`.
    #[serde(default)]
    pub rtt_threshold_ms: Option<u64>,
    /// Consecutive above-threshold RTT observations before marking down.
    #[serde(default = "default_rtt_sustained_periods")]
    pub rtt_sustained_periods: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_interval_seconds(),
            failure_threshold: default_failure_threshold(),
            cool_down_seconds: default_cool_down_seconds(),
            rtt_threshold_ms: None,
            rtt_sustained_periods: default_rtt_sustained_periods(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebTunnelConfig {
    /// Only WSS relay URLs from signed config; no built-in relay list.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Production config must set this true. False disables CA verification.
    #[serde(default = "default_true")]
    pub tls_verify: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

impl Default for WebTunnelConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            tls_verify: true,
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapNode {
    pub peer_id: PeerId,
    /// libp2p QUIC multiaddrs, for example `/ip4/.../udp/.../quic-v1/p2p/...`.
    #[serde(default, alias = "addrs")]
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectConfig {
    #[serde(default)]
    pub listen_addresses: Vec<String>,
    /// Bootstrap nodes come only from signed config; no discovery and no
    /// hard-coded nodes are implemented.
    #[serde(default)]
    pub bootstrap_nodes: Vec<BootstrapNode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    #[serde(default = "default_priority")]
    pub priority: Vec<TransportType>,
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    #[serde(default)]
    pub web_tunnel: WebTunnelConfig,
    #[serde(default)]
    pub direct: DirectConfig,
    /// Linux interface used for `SO_BINDTODEVICE` on outbound sockets.
    #[serde(default)]
    pub outbound_interface: Option<String>,
    /// Interface that must exist and be up. To avoid default-route fallback,
    /// it is also used as the effective binding interface when
    /// `outbound_interface` is absent.
    #[serde(default)]
    pub require_vpn_interface: Option<String>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            priority: default_priority(),
            health_check: HealthCheckConfig::default(),
            web_tunnel: WebTunnelConfig::default(),
            direct: DirectConfig::default(),
            outbound_interface: None,
            require_vpn_interface: None,
        }
    }
}

impl TransportConfig {
    /// Parse a signed envelope, verify the exact payload bytes, then parse and
    /// validate the config. Invalid signatures are rejected before payload
    /// deserialization; malformed input returns an error rather than panicking.
    pub fn from_signed_json(
        json: &[u8],
        verify: impl Fn(&[u8], &[u8]) -> bool,
    ) -> Result<Self, TransportError> {
        let envelope: SignedConfigEnvelope = serde_json::from_slice(json)
            .map_err(|e| TransportError::ConfigParse(format!("signed envelope: {e}")))?;
        let signature = decode_hex(&envelope.signature)
            .map_err(|e| TransportError::ConfigParse(format!("signature hex: {e}")))?;
        let payload = decode_hex(&envelope.payload)
            .map_err(|e| TransportError::ConfigParse(format!("payload hex: {e}")))?;

        if !verify(&signature, &payload) {
            return Err(TransportError::InvalidConfigSignature);
        }

        let config: Self = serde_json::from_slice(&payload)
            .map_err(|e| TransportError::ConfigParse(format!("payload JSON: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Effective interface used for socket binding. `require_vpn_interface`
    /// participates so a merely-present VPN interface cannot be "verified"
    /// while traffic silently uses the default route.
    pub fn effective_outbound_interface(&self) -> Option<&str> {
        self.outbound_interface
            .as_deref()
            .or(self.require_vpn_interface.as_deref())
    }

    pub fn validate(&self) -> Result<(), TransportError> {
        if self.priority.is_empty() {
            return Err(TransportError::InvalidConfig(
                "priority must not be empty".to_owned(),
            ));
        }
        let mut seen = HashSet::new();
        for kind in &self.priority {
            if !seen.insert(*kind) {
                return Err(TransportError::InvalidConfig(format!(
                    "duplicate priority entry: {kind}"
                )));
            }
        }
        if self.health_check.failure_threshold == 0 {
            return Err(TransportError::InvalidConfig(
                "failure_threshold must be greater than zero".to_owned(),
            ));
        }
        if self.health_check.interval_seconds == 0 {
            return Err(TransportError::InvalidConfig(
                "interval_seconds must be greater than zero".to_owned(),
            ));
        }
        if self.health_check.rtt_sustained_periods == 0 {
            return Err(TransportError::InvalidConfig(
                "rtt_sustained_periods must be greater than zero".to_owned(),
            ));
        }
        if self.health_check.rtt_threshold_ms == Some(0) {
            return Err(TransportError::InvalidConfig(
                "rtt_threshold_ms must be greater than zero when set".to_owned(),
            ));
        }
        if self.web_tunnel.max_connections == 0 {
            return Err(TransportError::InvalidConfig(
                "web_tunnel.max_connections must be greater than zero".to_owned(),
            ));
        }
        for name in [
            self.outbound_interface.as_deref(),
            self.require_vpn_interface.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !is_safe_interface_name(name) {
                return Err(TransportError::InvalidConfig(format!(
                    "unsafe interface name: {name:?}"
                )));
            }
        }
        if let (Some(outbound), Some(required)) = (
            self.outbound_interface.as_deref(),
            self.require_vpn_interface.as_deref(),
        ) && outbound != required
        {
            return Err(TransportError::InvalidConfig(
                "outbound_interface must match require_vpn_interface when both are set".to_owned(),
            ));
        }
        Ok(())
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let input = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd number of hex digits".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_value(pair[0]).ok_or_else(|| "non-hex byte".to_owned())?;
        let lo = hex_value(pair[1]).ok_or_else(|| "non-hex byte".to_owned())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
