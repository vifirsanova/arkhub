# `net` — «Арк» transport crate

Isolated Rust crate implementing the transport abstraction, ordered failover, and minimal Linux VPN-interface awareness. Internal API only: the crate moves opaque byte chunks between `PeerId`s and does not interpret them.

- Version checks and exact pins: [`DEPENDENCIES.md`](DEPENDENCIES.md)
- Threat/consequence tables after each submodule: [`AUDIT.md`](AUDIT.md)
- Executed build/test/audit report: [`VERIFICATION.md`](VERIFICATION.md)
- Manual CLI: `examples/cli.rs`, sample signed config: `examples/signed-config.json`

## API shape

```rust
pub trait Transport: Send + Sync {
    async fn connect(&self, peer_id: PeerId) -> Result<Stream, TransportError>;
    async fn send(&mut self, chunk: &[u8]) -> Result<(), TransportError>;
    async fn recv(&mut self) -> Result<Bytes, TransportError>;
    fn is_healthy(&self) -> bool;
    fn get_type(&self) -> TransportType;
}
```

`async-trait` boxes the trait futures so `Box<dyn Transport>` works. `Stream` is a cloneable handle with in-memory, libp2p-QUIC, bound-QUIC, and WSS variants. Network variants use a 4-byte big-endian length frame for QUIC streams and one binary WebSocket message per chunk for WSS.

`TransportManager::new(config, backends)` keeps priority order, per-backend health, consecutive-failure counts, high-RTT strike counts, and cooldown timestamps. `connect()` marks a backend down after `failure_threshold` consecutive failures (default 3), applies `cool_down_seconds`, then continues to the next priority in the same call. If everything is down it returns `NoHealthyTransport`. `record_rtt` is caller-driven; no background monitor is spawned. `reset` is the manual hysteresis override.

## Signed config

The envelope is:

```json
{
  "payload": "<hex-encoded UTF-8 JSON bytes>",
  "signature": "<hex-encoded opaque signature>"
}
```

`TransportConfig::from_signed_json(json, verify)` calls `verify(&signature, &payload)` on the exact payload bytes before parsing. A false result returns `InvalidConfigSignature`; malformed JSON/hex returns `ConfigParse`; invalid field values return `InvalidConfig`. No signature algorithm, FROST verification, key parsing, or storage is implemented. The CLI's `config-check` verifier is explicitly **DEMO ONLY** and accepts all signatures.

`direct.bootstrap_nodes` and `web_tunnel.servers` come only from signed config. There are no hard-coded bootstrap nodes, DHT, or peer discovery.

## VPN-interface awareness

On Linux, `SystemInterfaceProbe` checks `if_nametoindex`, `/sys/class/net/<name>/operstate`, and `IFF_UP`; `vpn::bind_socket_to_interface()` applies `SO_BINDTODEVICE` to outbound UDP/TCP sockets. `TransportManager` checks at construction and before every `connect()`; backends check again immediately before creating a socket.

- `require_vpn_interface` fail-closes with `VpnInterfaceUnavailable` when absent/down.
- `outbound_interface` fail-closes with `InterfaceBindingUnsupported` on non-Linux.
- To avoid default-route fallback, `require_vpn_interface` is also used as the effective binding interface when `outbound_interface` is absent. If both are set they must match.
- No tunnel creation, kill-switch daemon, detection heuristics, background monitoring, or cross-platform binding abstraction is provided.

## Backends

- `QuicTransport`: unbound dials use `libp2p::quic::tokio::Transport` (QUIC v1, libp2p TLS, no Noise). When interface binding is requested, `GenTransport` has no socket hook, so the backend constructs a Quinn endpoint over a `UdpSocket` with `SO_BINDTODEVICE` already applied, using libp2p TLS certificates and expected peer IDs. Local two-node QUIC handshake is a manual test; automated tests use mocks.
- `WebTunnelTransport`: strict `wss://` client with `tokio-tungstenite`, rustls/webpki-roots CA verification by default, a configurable connection semaphore, and per-socket interface binding. `tls_verify=false` installs a documented no-certificate verifier for manual/demo use; T10 is `#[ignore]` for that reason.

## Non-goals

No Noise XX handshake (protocol core wraps the stream), peer discovery/DHT, DLP, TTL, UI, storage, DKG, FROST, SSS, Tor, SOCKS5, obfs4, Snowflake, VPN tunnel establishment, kill-switch daemon, detection heuristics, background interface monitoring, or cross-platform binding abstraction.

## Commands

```text
cd net
cargo build --release
cargo test
cargo audit

cargo run --example net-cli -- config-check --file examples/signed-config.json --pubkey deadbeef
cargo run --example net-cli -- failover-demo
cargo run --example net-cli -- vpn-check --interface wg0
```

Manual T10 (real local WSS listener with self-signed cert):

```text
NET_WEBTUNNEL_WSS_URL=wss://127.0.0.1:8443 \
  cargo test --test webtunnel_tests -- --ignored
# or
cargo run --example net-cli -- webtunnel-tls-verify-off --url wss://127.0.0.1:8443
```

Real QUIC connection is also manual: run a separate libp2p QUIC listener and put its caller-owned bootstrapping multiaddr in a signed config. No automated test needs real network access.

## Dependency-graph note

`libp2p-core 0.44.0` normally enables `libp2p-identity/ed25519` and would pull `ed25519-dalek -> curve25519-dalek`; `libp2p 0.57.1`'s `tokio` feature also leaves unused optional DNS/mDNS/TCP/TLS/UPnP entries in the lockfile. `Cargo.toml` uses three minimal local patches in `vendor/`: remove that feature request, provide an ECDSA-backed compatibility shim for libp2p's `SwarmBuilder` identity helper, and remove unused optional discovery/transport dependencies while keeping `quic` + `tokio`. This keeps `curve25519-dalek`, `frost-ed25519`, `shamir_share`, and `libp2p-mdns` out of `Cargo.lock` while using current stable `libp2p 0.57.1` with `quic` and `tokio`.
