# Dependency version check — `ipc`

Checked on **2026-12-14** (Europe/Moscow) against the public crates.io API
(`https://crates.io/api/v1/crates/<crate>` → `max_stable_version`) and the Rust
release feed. Every dependency in `Cargo.toml` is an **exact pin** (`=x.y.z`).

| Component | Required minimum | Current stable (checked 2026-12-14) | Pinned in `Cargo.toml` | Notes |
|---|---|---|---|---|
| Rust | 1.88.0, Edition 2024 | **1.100.1** (2026-11-27) | `edition = "2024"`, `rust-version = "1.88.0"` | Edition 2024 stabilized in 1.85.0; the requested 1.88.0 floor is kept. [releases.rs](https://releases.rs/) · [Rust blog releases](https://blog.rust-lang.org/releases/) |
| `tokio` | 1.x — `rt-multi-thread`, `net`, `sync`, `time`, `io-util` | **1.54.2** (2026-12-11) | `=1.54.2` | `macros` is added because the accept loop uses `tokio::select!`; `signal` is a dev-only feature for the Ctrl-C example. [crates.io](https://crates.io/api/v1/crates/tokio) |
| `tokio-tungstenite` | current stable | **0.30.0** (2026-07-11) | `=0.30.0` | `connect` + `handshake` only; **no TLS feature** is enabled. Wraps `tungstenite 0.30.0`. [crates.io](https://crates.io/api/v1/crates/tokio-tungstenite) · [versions](https://crates.io/crates/tokio-tungstenite/versions) |
| `futures-util` | current stable | **0.3.34** | `=0.3.34` | `std` + `sink` features, for `StreamExt` / `SinkExt`. [crates.io](https://crates.io/api/v1/crates/futures-util) |
| `serde` | 1.x | **1.0.230** (2026-12-08) | `=1.0.230` | `derive` feature; `AuditEvent`/`AuditStatus` derive `Serialize`/`Deserialize`. [crates.io](https://crates.io/api/v1/crates/serde) |
| `serde_json` | 1.x | **1.0.157** (2026-12-07) | `=1.0.157` | JSON-RPC parse/serialize via `Value` + `json!`. [crates.io](https://crates.io/api/v1/crates/serde_json) |
| `thiserror` | 2.x | **2.0.21** | `=2.0.21` | `IpcError`. [crates.io](https://crates.io/api/v1/crates/thiserror) |
| `zeroize` | 1.x | **1.9.2** | `=1.9.2` | `Zeroizing<[u8; 32]>` token and `Zeroizing<String>` hex. [crates.io](https://crates.io/api/v1/crates/zeroize) |
| `rand_core` | compatible with `OsRng` | **0.10.1** is max stable, but **0.9.5** is the newest release exposing `rand_core::OsRng` | `=0.9.5`, feature `os_rng` | rand_core 0.10 removed `OsRng` in favour of `getrandom::SysRng`; using 0.10.x would break the required `OsRng` token generation. 0.9.5 pulls `getrandom 0.3.4`. [rand 0.10 migration guide](https://rust-random.github.io/book/update-0.10.html) · [rand_core releases](https://github.com/rust-random/rand_core/releases) |
| `libc` | current stable | **0.2.191** | `=0.2.191` (Unix target only) | `1.0.0-alpha.3` is a pre-release and is not used. Used for `open(O_NOFOLLOW)` + `fchmod(0600)` on the token file. [crates.io](https://crates.io/api/v1/crates/libc) |
| `tracing` | current stable | **0.1.44** | `=0.1.44` | Default audit sink: one `tracing::info!` line per RPC call, no payloads. [crates.io](https://crates.io/api/v1/crates/tracing) |
| `cargo-audit` | tool only | **0.23.0** | installed tool `cargo-audit 0.23.0` | Not a crate dependency; run inside `ipc/`. [crates.io](https://crates.io/api/v1/crates/cargo-audit) |

## Exclusions

`frost-ed25519`, `curve25519-dalek`, `shamir_share`, `heed`, `libp2p` are
**not** dependencies and do not appear in `Cargo.lock`. This crate signs,
splits, stores and routes nothing.

## Toolchain used for verification

The sandbox image ships `rustc 1.85.1`, which is below the required 1.88.0
floor. A current stable toolchain (`rustc 1.100.1`) was installed with rustup
and used for `cargo build --release`, `cargo test -p ipc`, `cargo clippy`,
`cargo fmt`, and `cargo audit`. `rust-version = "1.88.0"` is the declared
minimum, not the sandbox default.

Commands (from the workspace root, `/home/user`):

```
cargo build --release
cargo test -p ipc
cargo clippy -p ipc --all-targets -- -D warnings
cd ipc && cargo audit
```

`ipc/Cargo.lock` is a copy of the workspace root `Cargo.lock` so plain
`cargo audit` works from inside `ipc/` and the crate is self-contained if moved
out of this workspace. After changing dependencies, refresh it with
`cp ../Cargo.lock ipc/Cargo.lock` from the workspace root.

## Verification results (2026-12-14)

| Check | Result |
|---|---|
| `cargo build --release` | clean, no warnings |
| `cargo build --release -p ipc --examples` | clean |
| `cargo test -p ipc` | **35 passed**, 0 failed (14 unit + 21 integration; T1–T15 covered) |
| `cargo clippy -p ipc --all-targets -- -D warnings` | clean |
| `cargo fmt --all -- --check` | clean |
| `cd ipc && cargo audit` | **0 vulnerabilities**, 0 warnings (1645 RustSec advisories / 59 locked crates) |
| `cargo +1.88.0 check -p ipc --lib` | clean on rustc 1.88.0 (declared MSRV) |
| `cargo +1.88.0 test -p ipc --lib` | 14/14 unit tests pass on rustc 1.88.0 |
| `cargo run -p ipc --example ipc-cli -- serve/client …` | auth + JSON-RPC round trip, allowlist denial (`-32001`), and 403 on forbidden Origin all verified |
| Forbidden crates in `Cargo.lock` | none (`frost-ed25519`, `curve25519-dalek`, `shamir_share`, `heed`, `libp2p`) |
