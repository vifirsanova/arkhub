//! `net` — transport abstraction, failover, and minimal VPN-interface
//! awareness for «Арк».
//!
//! Internal API only. This crate moves opaque byte chunks between peer IDs.
//! It does not implement Noise XX, peer discovery/DHT, DLP, TTL, UI, storage,
//! DKG, FROST, SSS, Tor, SOCKS5, obfs4, Snowflake, a VPN tunnel, a kill-switch
//! daemon, interface detection heuristics, or background interface monitoring.

pub mod config;
pub mod manager;
pub mod mock;
pub mod quic;
pub mod transport;
pub mod vpn;
pub mod webtunnel;

pub use config::{
    BootstrapNode, DirectConfig, HealthCheckConfig, TransportConfig, WebTunnelConfig,
};
pub use manager::{Clock, SystemClock, TransportHealth, TransportManager};
pub use mock::{MockClock, MockInterfaceProbe, MockTransport};
pub use quic::QuicTransport;
pub use transport::{PeerId, Stream, Transport, TransportError, TransportType, WsStream};
pub use vpn::{InterfaceProbe, SystemInterfaceProbe};
pub use webtunnel::WebTunnelTransport;
