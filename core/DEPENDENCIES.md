# Dependency inventory — `core`

`core` is an internal workspace crate (edition 2024, declared Rust version
1.100, `publish = false`). All direct third-party versions are exact-pinned in
`core/Cargo.toml`; `Cargo.lock` locks the complete workspace graph.

## Local workspace dependencies

| Name in `core` | Package / path | Pinned package version | Purpose |
|---|---|---:|---|
| `frost` | `frost`, `../frost` | `0.2.0` | FROST signing, DKG, refresh, key and public-package types. |
| `sss` | `sss`, `../sss` | `0.1.0` | Shamir share split, validation, and reconstruction primitives. |
| `storage` | `storage`, `../storage` | `0.1.0` | Existing encrypted local storage used for message/share values. |
| `dlp` | `dlp`, `../dlp` | `0.1.0` | Workspace DLP primitives; `core` does not invoke DLP policy in its current protocol paths. |
| `net` | `net`, `../net` | `0.1.0` | Peer IDs, authenticated transport streams, and signed transport configuration parsing. |

## Direct runtime dependencies

| Crate | Exact version | Use in `core` |
|---|---:|---|
| `getrandom` (`sys_rng`) | `0.4.4` | OS-backed entropy support for identity/message randomness. |
| `rand_core` | `0.10.1` | Cryptographic RNG traits used by the SSS bridge. |
| `serde` (`derive`) | `1.0.230` | Typed protocol and storage serialization. |
| `serde_json` | `1.0.157` | JSON protocol payloads and envelopes. |
| `serde_json_canonicalizer` | `0.4.1` | RFC 8785/JCS canonical JSON for signed messages and protocol frames. |
| `sha2` | `0.11.3` | SHA-256 domain-separated opaque storage keys and DKG manifests. |
| `snow` (defaults off; `std`, `use-curve25519`, `use-chacha20poly1305`, `use-sha2`, `use-getrandom`) | `0.10.3` | Noise XX handshake and authenticated transport AEAD. |
| `thiserror` | `2.0.21` | Typed core errors. |
| `tokio` (`sync`) | `1.54.2` | Locks and async session coordination. |
| `zeroize` | `1.9.2` | Best-effort clearing of sensitive owned buffers and values. |

## Development-only dependencies

| Crate | Exact version | Use |
|---|---:|---|
| `futures-util` (`std`) | `0.3.34` | Async test helpers. |
| `rand` | `0.10.5` | Test-only CSPRNG construction for SSS. |
| `rand_core_06` (`rand_core`) | `0.6.4` | Compatibility with test APIs that still use the older RNG trait version. |
| `tempfile` | `3.27.0` | Isolated temporary storage in tests. |
| `tokio` (`macros`, `net`, `rt-multi-thread`, `time`) | `1.54.2` | Async tests and loopback TCP test fixtures. |
| `tokio-tungstenite` (`handshake`) | `0.30.0` | Test-only paired `net::Stream` fixture, using the existing WebSocket stream constructor without changing `net`. |

## Supply-chain and maintenance notes

- Local path dependencies are exact-pinned to the package versions shown above;
  wildcard path-dependency requirements are not used.
- The workspace lockfile contains 350 packages in the verified flat-layout build.
  `cargo audit --deny warnings` reported no vulnerability advisories; duplicate
  versions of some transitive crates are still reported as lockfile warnings.
- `cargo deny --locked --offline check` passed advisory, ban, license, and
  source-policy checks. The root `deny.toml` defines the license allow-list and
  ignores unpublished private workspace members for third-party license
  classification.
- `hmac` and `hkdf` are not direct `core` dependencies. They may remain in the
  workspace lockfile because other workspace packages use them. Share transfer
  in `core` relies on Noise transport AEAD, not a second session-key HMAC.
- Security-critical behavior should be reviewed together with the local
  `frost`, `net`, `sss`, `storage`, and `dlp` crates; the dependency inventory
  is not a claim that those implementations have had an independent audit.
- The declared minimum Rust version is 1.100. The recorded workspace
  verification used Rust 1.100.1.
