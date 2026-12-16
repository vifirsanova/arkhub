# Verification report

Executed inside `/home/user/workspace/net` on 2026-12-14.

## Toolchain

| Tool | Version |
|---|---|
| `rustc` | 1.100.1 (20ddd0171 2026-11-25) |
| `cargo` | 1.100.1 (3acc79c0c 2026-11-05) |
| `cargo-audit` | 0.23.0 |
| RustSec advisory DB | `65a1036c9`, 1,645 advisories loaded |
| Crate manifest | Edition 2024, `rust-version = 1.88.0` |

## `cargo check --all-targets`

Clean: no errors and no warnings. Resolved 274 lockfile packages before the root package is counted.

## `cargo test`

Clean: no compiler warnings; **14 passed, 0 failed, 1 ignored**, plus 0 doc tests.

| Test | Result |
|---|---|
| T1 trait object works | pass |
| T2 priority order | pass |
| T3 failover after 3 failures | pass |
| T4 hysteresis / active cooldown | pass |
| T5 recovery after cooldown | pass |
| T6 all transports down | pass (`NoHealthyTransport`, no panic) |
| T7 valid signed config | pass |
| T8 invalid signature | pass (`InvalidConfigSignature`) |
| T9 malformed JSON | pass (`ConfigParse`, no panic) |
| T10 WebTunnel TLS verify off | **ignored**, reason: `manual: requires NET_WEBTUNNEL_WSS_URL and a local WSS server with a self-signed certificate` |
| T11 stream send/recv roundtrip | pass |
| T12 required VPN interface present | pass |
| T13 required VPN interface absent/down | pass (`VpnInterfaceUnavailable`, no fallback) |
| T14 binding unsupported OS | pass (`InterfaceBindingUnsupported`, no panic) |
| Linux unit check: `lo` exists, `wg-nonexistent` does not | pass |

T10 is documented in `tests/webtunnel_tests.rs`, `examples/cli.rs`, and `README.md`. It is not faked and no automated test requires a real network.

## `cargo build --release`

Clean: `Finished release profile [optimized]`, no warnings.

## `cargo audit`

Exit status **0**.

```text
Loaded 1645 security advisories
Scanning Cargo.lock for vulnerabilities (275 crate dependencies)
warning: 1 allowed warning found
```

**Vulnerabilities: 0.** The single allowed warning is not a vulnerability:

```text
Crate:     paste
Version:   1.0.15
Warning:   unmaintained
ID:        RUSTSEC-2024-0436
Solution:  No fixed upgrade is available!
```

`paste` is a transitive proc-macro from `netlink-packet-core -> if-watch -> libp2p-quic`. `cargo audit` reports no security vulnerability for it or any other dependency.

## Dependency constraints

Final `Cargo.lock` contains none of:

```text
curve25519-dalek, ed25519-dalek, frost-ed25519, shamir_share,
libp2p-noise, libp2p-kad, libp2p-mdns, libp2p-relay
```

`cargo tree -i curve25519-dalek` reports no matching package. `Cargo.toml` enables only `libp2p` features `quic`, `tokio`, and `ecdsa`; no Noise, KAD/DHT, mDNS, relay, or other discovery feature is enabled. The three local `vendor/` patches are described in `DEPENDENCIES.md` and `README.md`.

## Manual CLI smoke checks

All exited 0 and required no real network:

```text
cargo run --quiet --example net-cli -- config-check --file examples/signed-config.json --pubkey deadbeef
  DEMO ONLY: verifier accepts ALL signatures; --pubkey is only hex-validated
  priority: [direct_quic, web_tunnel]
  health: interval_seconds=30, failure_threshold=3, cool_down_seconds=60, ...
  vpn: outbound_interface=None, require_vpn_interface=None, effective_outbound_interface=None

cargo run --quiet --example net-cli -- failover-demo
  attempts 1-2: direct_quic failure 1/3, 2/3
  attempt 3: direct_quic marked down; cooldown=2000ms; selected web_tunnel
  attempt 4: skipped direct_quic during cooldown; selected web_tunnel
  clock +2100ms: direct_quic cooldown expired; selected direct_quic

cargo run --quiet --example net-cli -- vpn-check --interface lo
  interface lo: exists+up
  SO_BINDTODEVICE supported on this OS: true
```
