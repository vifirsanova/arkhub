# Threat / consequence audit — `net`

Scope: internal transport crate only. It moves opaque `Bytes` between peer IDs. It does not implement Noise XX, DHT/discovery, DLP, TTL, UI, storage, DKG, FROST, SSS, Tor, SOCKS5, obfs4, Snowflake, VPN tunnel establishment, a kill-switch daemon, interface detection heuristics, background monitoring, or cross-platform binding.

The eight required scenarios are repeated after each submodule. Every "Current protection" cell names a concrete mechanism in this crate or explicitly states a caller/deployment responsibility.

## 1. `transport` — trait, `PeerId`, `Stream`, `TransportError`

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| DPI detects QUIC | Direct blocked | Connection fails | `Transport::connect()` returns a `TransportError`; `TransportManager::connect()` fails over to WebTunnel after 3 failures. |
| WebTunnel server down | All WSS servers unreachable | No connection | `TransportError::NoHealthyTransport`; caller config must list multiple servers in `WebTunnelConfig.servers`. |
| Config spoofing | Attacker supplies signed config with own key | Bootstrap to attacker nodes | `TransportConfig::from_signed_json()` calls caller-supplied `verify(&signature, &payload)` and returns `TransportError::InvalidConfigSignature` on `false`. |
| TLS cert pinning bypass | `tls_verify=false` | MITM possible | `WebTunnelTransport::connector()` installs `NoCertificateVerification`; documented as demo/manual only, production config must set `tls_verify=true`. |
| Cooldown too short | Flapping transport re-selected early | Unstable connection | `HealthCheckConfig.cool_down_seconds` maps to `BackendState.cooldown_until_ms`; configurable, no hard minimum enforced by crate. |
| VPN interface down | Traffic would leave via default route | Perimeter bypass | `require_vpn_interface` fail-closed through `TransportManager::check_vpn_configuration()` and `TransportError::VpnInterfaceUnavailable`; no fallback. |
| Interface binding unsupported (non-Linux) | Traffic may use default route | Perimeter bypass | `vpn::binding_supported()` returns false and `TransportError::InterfaceBindingUnsupported`; production deployment must be Linux or use an OS-level VPN kill-switch. |
| WebTunnel relay outside contour | Traffic exits perimeter | Data leaves office network | `WebTunnelConfig.servers` has no built-in relays; signed config is caller-verified and must list only corporate relays. |

## 2. `manager` — priority, health, failover, hysteresis

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| DPI detects QUIC | Direct blocked | Connection fails | `TransportManager::note_failure()` increments `consecutive_failures`; on `failure_threshold` (default 3) `mark_down()` applies cooldown and `connect()` selects the next priority. |
| WebTunnel server down | All WSS servers unreachable | No connection | `TransportManager::connect()` returns `TransportError::NoHealthyTransport` after every backend is skipped or fails; caller config must list multiple servers. |
| Config spoofing | Attacker supplies signed config with own key | Bootstrap to attacker nodes | `TransportManager::new()` calls `TransportConfig::validate()`; authenticity is enforced earlier by caller-supplied `verify` in `from_signed_json()`. |
| TLS cert pinning bypass | `tls_verify=false` | MITM possible | `WebTunnelTransport::connector()` is the only bypass; `TransportManager` does not override TLS policy, production config must set `tls_verify=true`. |
| Cooldown too short | Flapping transport re-selected early | Unstable connection | `BackendState.cooldown_until_ms` + `refresh_cooldowns()` + `reset()` implement hysteresis; `cool_down_seconds` is configurable with no hard minimum. |
| VPN interface down | Traffic would leave via default route | Perimeter bypass | `check_vpn_configuration()` runs at manager init and before every `connect()`; required interface absence/down returns `VpnInterfaceUnavailable` with no fallback. |
| Interface binding unsupported (non-Linux) | Traffic may use default route | Perimeter bypass | `InterfaceProbe::check_binding()` returns `InterfaceBindingUnsupported`; production deployment must be Linux or use an OS-level VPN kill-switch. |
| WebTunnel relay outside contour | Traffic exits perimeter | Data leaves office network | Manager only uses `WebTunnelConfig.servers` from verified signed config; no discovery or built-in relay list exists. |

## 3. `config` — signed JSON, verification hook, VPN fields

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| DPI detects QUIC | Direct blocked | Connection fails | `priority` is explicitly ordered in signed config; manager failover is driven by `failure_threshold`. |
| WebTunnel server down | All WSS servers unreachable | No connection | `WebTunnelConfig.servers` is caller-owned; manager fail-closes with `NoHealthyTransport` and config should list multiple corporate relays. |
| Config spoofing | Attacker supplies signed config with own key | Bootstrap to attacker nodes | `from_signed_json(json, verify)` verifies exact hex `payload` bytes with `verify(&signature, &payload)` before parsing; false yields `InvalidConfigSignature`. No signature algorithm is implemented. |
| TLS cert pinning bypass | `tls_verify=false` | MITM possible | `WebTunnelConfig.tls_verify` defaults to `true`; false is accepted only for documented manual/demo use and is visible in `config-check`. |
| Cooldown too short | Flapping transport re-selected early | Unstable connection | `HealthCheckConfig.cool_down_seconds` is configurable and may be zero; `validate()` enforces no hard minimum. |
| VPN interface down | Traffic would leave via default route | Perimeter bypass | `require_vpn_interface` is config-driven fail-closed state; `effective_outbound_interface()` also binds to that interface when `outbound_interface` is absent. |
| Interface binding unsupported (non-Linux) | Traffic may use default route | Perimeter bypass | `outbound_interface`/`require_vpn_interface` are validated as safe names; non-Linux binding returns `InterfaceBindingUnsupported`; production deployment must be Linux or use an OS-level VPN kill-switch. |
| WebTunnel relay outside contour | Traffic exits perimeter | Data leaves office network | `web_tunnel.servers` and `direct.bootstrap_nodes` come only from signed config; there are no hard-coded bootstrap nodes and the caller verifies the signature. |

## 4. `quic` — libp2p QUIC and bound UDP sockets

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| DPI detects QUIC | Direct blocked | Connection fails | `QuicTransport::connect()` returns `TransportError::Quic`/`InvalidConfig`; manager counts 3 failures and selects WebTunnel. |
| WebTunnel server down | All WSS servers unreachable | No connection | Manager returns `NoHealthyTransport`; QUIC backend never invents relay servers and config must list multiple corporate WSS servers. |
| Config spoofing | Attacker supplies signed config with own key | Bootstrap to attacker nodes | Bootstrap multiaddrs come only from `DirectConfig.bootstrap_nodes` in signed config; spoofed config is rejected by caller-supplied `verify`. |
| TLS cert pinning bypass | `tls_verify=false` | MITM possible | This flag belongs to WebTunnel only; QUIC uses libp2p TLS peer verification (`libp2p_tls::make_client_config` with expected `PeerId`). Production WebTunnel config must set `tls_verify=true`. |
| Cooldown too short | Flapping transport re-selected early | Unstable connection | Manager `BackendState.cooldown_until_ms` uses configured `cool_down_seconds`; QUIC backend does not bypass manager hysteresis. |
| VPN interface down | Traffic would leave via default route | Perimeter bypass | `vpn::check_binding_request()` at construction and connect plus `vpn::bind_socket_to_interface()` on the UDP socket fail closed with `VpnInterfaceUnavailable`; no unbound fallback. |
| Interface binding unsupported (non-Linux) | Traffic may use default route | Perimeter bypass | `vpn::bind_socket_to_interface()` returns `InterfaceBindingUnsupported` on non-Linux; production deployment must be Linux or use an OS-level VPN kill-switch. |
| WebTunnel relay outside contour | Traffic exits perimeter | Data leaves office network | QUIC backend uses only signed `DirectConfig.bootstrap_nodes`; no DHT/discovery and no hard-coded bootstrap nodes. |

## 5. `webtunnel` — WSS client, rustls, interface binding

| Scenario | Condition | Consequence | Current protection |
|---|---|---|---|
| DPI detects QUIC | Direct blocked | Connection fails | Manager failover reaches `WebTunnelTransport` after 3 direct failures; WSS uses TLS over TCP. |
| WebTunnel server down | All WSS servers unreachable | No connection | `WebTunnelTransport::connect()` tries each configured `wss://` server and returns an error; manager eventually returns `NoHealthyTransport`; config must list multiple servers. |
| Config spoofing | Attacker supplies signed config with own key | Bootstrap to attacker nodes | `WebTunnelConfig.servers` comes only from signed config; `from_signed_json()` rejects a false caller `verify` result with `InvalidConfigSignature`. |
| TLS cert pinning bypass | `tls_verify=false` | MITM possible | `connector()` uses `Connector::Rustls` with `NoCertificateVerification` only when false; `true` uses tokio-tungstenite's rustls/webpki-roots CA verification. Production config must set `tls_verify=true`. |
| Cooldown too short | Flapping transport re-selected early | Unstable connection | Manager `BackendState.cooldown_until_ms` gates re-selection; `cool_down_seconds` is configurable with no hard minimum. |
| VPN interface down | Traffic would leave via default route | Perimeter bypass | `check_binding_request()` and `bind_socket_to_interface()` apply `SO_BINDTODEVICE` to each outbound `TcpSocket`; absence/down fails closed and no unbound fallback is attempted. |
| Interface binding unsupported (non-Linux) | Traffic may use default route | Perimeter bypass | `vpn::bind_socket_to_interface()` returns `InterfaceBindingUnsupported` on non-Linux; production deployment must be Linux or use an OS-level VPN kill-switch. |
| WebTunnel relay outside contour | Traffic exits perimeter | Data leaves office network | Only strict `wss://` URLs from verified signed config are accepted; no hard-coded relays, discovery, Tor, SOCKS5, obfs4, or Snowflake path exists. |

## Verification

Executed with Rust 1.100.1 / Cargo 1.100.1. `cargo build --release` is clean, `cargo test` reports 14 passed / 0 failed / 1 ignored (only manual T10), and the CLI demos run without real network access.

`cargo audit 0.23.0` loaded 1,645 advisories and scanned 275 crate dependencies: **0 vulnerabilities**, exit status 0. It emitted one allowed non-security warning, `paste 1.0.15` unmaintained (`RUSTSEC-2024-0436`), from `netlink-packet-core -> if-watch -> libp2p-quic`; no fixed upgrade is available. `Cargo.lock` contains no `curve25519-dalek`, `ed25519-dalek`, `frost-ed25519`, `shamir_share`, `libp2p-noise`, `libp2p-kad`, `libp2p-mdns`, or `libp2p-relay`.

See `VERIFICATION.md` for command-by-command results and exact test mapping.
