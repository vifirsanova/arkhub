# Dependency version report

Checked on **2026-12-14**. Versions below are exact (`=`) pins in `Cargo.toml`.

| Component | Current stable checked | Crate pin | Notes |
|---|---:|---:|---|
| Rust | 1.100.1 | `rust-version = 1.88.0`, Edition 2024 | [Stable channel manifest](https://static.rust-lang.org/dist/channel-rust-stable.toml) reports 1.100.1 (2026-11-27); libp2p 0.57.1 declares MSRV 1.88.0. |
| `libp2p` | 0.57.1 | `=0.57.1` | `default-features = false`, only `quic`, `tokio`, `ecdsa`. No `noise`, KAD/DHT, mDNS, relay, or discovery feature. [crates.io](https://crates.io/api/v1/crates/libp2p) |
| `tokio` | 1.54.2 | `=1.54.2` | `rt-multi-thread`, `net`, `time`, `sync`; also `macros` and `io-util` for examples/framed I/O. [crates.io](https://crates.io/api/v1/crates/tokio) |
| `tokio-tungstenite` | 0.30.0 | `=0.30.0` | WSS client; `connect`, `handshake`, `rustls-tls-webpki-roots`. [crates.io](https://crates.io/api/v1/crates/tokio-tungstenite) |
| `rustls` | 0.23.49 | `=0.23.49` | WebTunnel TLS and custom `tls_verify=false` connector; 0.24 is dev-only. [crates.io](https://crates.io/api/v1/crates/rustls) |
| `tokio-rustls` | 0.26.6 | `=0.26.6` | Pinned to the 0.26 line required by `tokio-tungstenite` 0.30.0. [crates.io](https://crates.io/api/v1/crates/tokio-rustls) |
| `serde` | 1.0.230 | `=1.0.230` | Config parsing with `derive`. [crates.io](https://crates.io/api/v1/crates/serde) |
| `serde_json` | 1.0.157 | `=1.0.157` | Signed-envelope/payload parsing. [crates.io](https://crates.io/api/v1/crates/serde_json) |
| `thiserror` | 2.0.21 | `=2.0.21` | Typed, fail-closed errors. [crates.io](https://crates.io/api/v1/crates/thiserror) |
| `libc` | 0.2.191 | `=0.2.191` | Linux `if_nametoindex` and `SO_BINDTODEVICE`. [crates.io](https://crates.io/api/v1/crates/libc) |
| `quinn` | 0.11.12 | `=0.11.12` | Used with libp2p TLS certificates for the bound-socket QUIC path; `runtime-tokio` + `rustls-aws-lc-rs`. [crates.io](https://crates.io/api/v1/crates/quinn) |
| `bytes` | 1.12.2 | `=1.12.2` | Opaque byte chunks. |
| `futures-util` | 0.3.34 | `=0.3.34` | WebSocket sink/stream and libp2p QUIC framed I/O. |
| `async-trait` | 0.1.92 | `=0.1.92` | Makes the `async fn` `Transport` trait dyn-compatible. |
| `url` | 2.5.9 | `=2.5.9` | Strict `wss://` URL parsing. |

## QUIC/WebTunnel TLS constraint

`libp2p 0.57.1` with feature `quic` depends on `libp2p-quic 0.14.0`. That crate uses `quinn 0.11` with `rustls-aws-lc-rs`, `libp2p-tls 0.7.0`, and `rustls 0.23`; `tokio-tungstenite 0.30.0` independently requires `rustls ^0.23` and `tokio-rustls ^0.26`. Cargo therefore resolves one `rustls 0.23.49` and one `tokio-rustls 0.26.6` in this crate. This is a transitive-version constraint, not a public API requirement, but pinning both avoids an accidental second TLS stack.

## Local patch for the curve25519-dalek exclusion

`libp2p-core 0.44.0` requests `libp2p-identity/ed25519` as a normal dependency feature, and `libp2p 0.57.1`'s `SwarmBuilder` identity helper calls `Keypair::generate_ed25519()`. Enabling that feature would pull `ed25519-dalek 3` and `curve25519-dalek 5`. `Cargo.toml` therefore patches two crates locally under `vendor/`:

1. `libp2p-core`: remove `"ed25519"` from its normal `libp2p-identity` feature list (no source/API change).
2. `libp2p-identity`: add an ECDSA-backed `generate_ed25519()` compatibility shim that is compiled only when the `ed25519` feature is disabled.
3. `libp2p`: remove unused optional DNS/mDNS/TCP/TLS/UPnP dependency declarations and their weak `tokio` references, so no discovery implementation enters `Cargo.lock`. The `quic` and `tokio` features remain.

All three patches are manifest/feature-only except the small identity compatibility shim; no public API of `net` changes. The crate uses ECDSA identities only. `cargo tree -i curve25519-dalek` reports no matching package and `Cargo.lock` contains no `curve25519-dalek` entry.

The `noise` feature is **not** enabled: protocol core wraps the resulting byte stream with its own Noise XX handshake. No `frost-ed25519`, `curve25519-dalek`, `shamir_share`, FROST, DKG or SSS code is included.

`cargo audit 0.23.0` result: 0 vulnerabilities, exit status 0; one allowed unmaintained warning for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`) with no fixed upgrade. See `VERIFICATION.md`.
