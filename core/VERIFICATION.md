# Verification record — flat workspace + `core`

**Run date:** 2026-12-17  
**Upstream baseline:** `dd39de4` (`origin/main`)  
**Toolchain:** Rust 1.100.1 (`core` declares Rust 1.100).

## Required checks

| Check | Result |
|---|---|
| `cargo metadata --locked --format-version 1` | Passed; 350 locked workspace packages. |
| `python3 scripts/check-risk-policy.py` | Passed. |
| `cargo fmt --manifest-path core/Cargo.toml -- --check` | Passed for `core`. |
| `cargo test -p core` | Passed: 11 unit tests, 1 protocol-flow integration test, and doc tests. |
| `cargo test --workspace --locked` | Passed: all active unit, integration, and doc tests. One manual WSS test is ignored in an ordinary run. |
| `cargo build --release --workspace` | Passed. |
| `cargo audit --deny warnings` | Passed; no vulnerability advisory findings in the 350-package lock graph. |
| `cargo deny --locked --offline check` | Passed: advisories, bans, licenses, and sources. cargo-deny reports duplicate-version warnings for transitive packages; these do not fail policy checks. |
| `./scripts/security-check.sh` | Passed with exit status 0. The current upstream script runs the risk-policy check, cargo-audit, and cargo-deny; the tests and release build above were run separately. |

The core tests cover Noise-backed DKG/message flow, pinned peer identities,
trusted-threshold checks, share transfer and reconstruction, and encrypted
storage. Since the updated `net::Stream` API no longer has `memory_pair`,
test-only paired streams are built over loopback WebSockets in `core/src/test_support.rs`;
no dependency crate was changed for this fixture.

## Manual WSS check

The ignored WSS test passed against a temporary local server with a self-signed
certificate:

```text
NET_WEBTUNNEL_WSS_URL=wss://127.0.0.1:8443 \
cargo test -p net --test webtunnel_tests --locked -- --ignored
```

Result: **1 passed**. This exercises the explicit `tls_verify = false` test
mode, not production certificate validation or VPN routing.

## Compatibility note: conditional storage writes

The flat-layout `storage` crate exposes `get` and `put`, but not the atomic
no-overwrite operation used by the earlier core integration. To keep duplicate
rejection without changing `storage`, `core` serializes its check-then-write
helper with a process-wide mutex. This protects concurrent callers through
`core` in one process; it **cannot guarantee atomic duplicate rejection across
multiple processes**. For that stronger guarantee, `storage` would need to
provide a transactional conditional-insert API.

## Outstanding environmental verification

A real VPN-bound QUIC/WSS test remains unavailable here. The environment has no
WireGuard interface or `wg` command (only `lo`, `dummy0`, and `eth0` were
present). Automated VPN tests check fail-closed behavior, but do not establish
routing through a deployed tunnel, a real peer, or a kill-switch. Direct QUIC
connectivity over a real VPN remains unverified.
